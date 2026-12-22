//! The sans-I/O node: identity, local destinations, heard announces,
//! handshakes and sessions, tied together behind one state machine.
//!
//! The caller owns all I/O. It feeds the node received packets ([`Node::handle_packet`]) and
//! the time ([`Node::handle_timeout`] at [`Node::poll_timeout`]), and after every input drains
//! [`Node::poll_transmit`] and [`Node::poll_event`] until both return `None`.
//!
//! # Interfaces and peers
//!
//! The node never sees socket addresses. An interface is a small number ([`IfaceId`]) and a
//! peer on it is a 16-bit handle ([`PeerId`]) the platform maps to an address (on std:
//! `kin_std::udp::PeerTable`). [`Transmit::dest`] is either `Unicast(peer)` on
//! [`Transmit::iface`] or `Broadcast`, which goes out on **every** interface (`iface` is 0 and
//! meaningless then; M1 announces are one-hop LAN broadcasts).
//!
//! # Sessions
//!
//! A session slot holds the handshake state, then the [`Session`] (keys, packet numbers, replay
//! window) and a [`SessionTransport`] (streams, ACKs, recovery). Slots are keyed by the **local
//! link ID**, which this node picks at random with a fixed length ([`NodeConfig::link_id_len`]:
//! 4 bytes on a PC, 1–2 on a sensor), so every incoming data packet and handshake response is
//! routed by those bytes alone. A data packet that authenticates also updates the slot's
//! interface and peer, so a session follows a peer that changes address (roaming).
//!
//! - Initiator: [`Node::connect`] looks the address up in the announce table (key, name hash,
//!   interface, peer), builds the transport, and sends the Noise IK initiation, retrying with
//!   exponential backoff ([`NodeConfig::handshake_retry_ms`], [`NodeConfig::handshake_tries`]).
//! - Responder: accepts initiations only for its own destinations, rate-limited because each
//!   costs five DH operations: a large token bucket per (interface, peer) before any of them
//!   ([`NodeConfig::handshake_hop_burst`]; behind a relay every initiator shares one hop), then
//!   a small one per initiator static key once the first three have revealed it
//!   ([`NodeConfig::handshake_burst`], [`NodeConfig::handshake_refill_ms`]). A
//!   retransmitted initiation (same ephemeral key) gets the stored response again instead of a
//!   new session.
//! - Transport parameters in the handshake come from [`SessionTransport::local_params`], plus
//!   our link ID and maximum packet size.
//! - Keepalive: a PING after [`NodeConfig::keepalive_ms`] without sending; the session is
//!   dropped (no CLOSE, the peer is presumably gone) after [`NodeConfig::idle_timeout_ms`]
//!   without receiving anything that authenticates.
//!
//! Malformed, unknown, unsupported, unauthenticated or unwanted packets are dropped silently
//! (and counted in [`NodeStats`]).
//!
//! # Events
//!
//! Stream and datagram events are level-style hints, generated lazily so a bulk transfer
//! doesn't fill a queue: [`Event::StreamReadable`] means "some stream of this session has data
//! or a FIN to read: read each stream you know (from [`Event::StreamOpened`] or
//! [`Node::open_stream`]) until it returns 0 bytes". It is raised again only after another
//! packet arrives. [`Event::Datagram`] likewise means "call [`Node::recv_datagram`] until
//! `None`". Message events ([`Event::MessageStarted`], [`Event::Message`],
//! [`Event::MessageDropped`]) and
//! [`Event::StreamReset`] are generated from transport state too, but each is raised exactly
//! once per stream.
//!
//! # Messages and priorities
//!
//! [`Node::send_message`] sends one message as a unidirectional stream, with an urgency and an
//! optional deadline after which it is abandoned (both sides then drop it). The receiver gets
//! [`Event::Message`] once it is complete and reads it with [`Node::read_message`], or
//! [`Event::MessageDropped`] if the sender abandoned it. A message still arriving is announced
//! once by [`Event::MessageStarted`], so the receiver can [`Node::refuse_message`] it early. [`Node::set_stream_urgency`] orders ordinary streams, and
//! [`Node::send_datagram_with`] gives datagrams an urgency and deadline. All priority is
//! local to the sender. [`Event::SessionClosed`] is the last event for a session; its slot is freed when it
//! is returned, so read what you need before. Announce events go through a small queue and
//! are dropped when it is full (announces repeat).
//!
//! # Memory
//!
//! No allocation in here. Capacities are const generics on [`Node`]: `W` replay-window words,
//! `S` session slots, `D` local destinations, `A` announce-table entries. Transports come
//! from a [`TransportFactory`]: [`InlineFactory`] builds them by value from arrays (MCU), and
//! with the `alloc` feature [`StdNode`] uses boxed transports whose stream buffers are
//! allocated per stream, up to megabyte windows.

use crate::announce::{
    AnnounceEntry, AnnounceTable, Observe, Route, build_announce_area, build_announce_chain,
    verify_announce,
};
use crate::area::{
    AREA_NAME_HASH, AreaCert, AreaId, AreaInfo, Location, LocationGrant, MAX_AREA_APP,
    check_area_announce, dht_node_id,
};
use crate::identity::{Address, Identity, NameHash};
use crate::noise::{Initiator, Responder, Suite};
#[cfg(feature = "alloc")]
use crate::path_seg::write_source_path;
use crate::path_seg::{
    KIND_SOURCE_PATH, PathSegment, SOURCE_PATH_HEADER_LEN, TransitPolicy, parse_source_path,
};
pub use crate::relay::RelayPolicy;
pub use crate::relay::RelayedLabel;
use crate::relay::{
    Hop, LABEL_LEN, LabelTable, Policer, QUEUE_MAX_MS, QUEUE_PACKETS, RELAY_LABELS, RelayQueue,
};
use crate::rng::Rng;
use crate::session::{LinkId, Session};
use crate::stream::{
    self, DatagramError, Params, Payload, RecvError, State, Stats, Storage, StreamBuffers,
    StreamError, StreamEvent, StreamRead, Transport,
};
use crate::time::Instant;
use crate::wire::frame::FrameIter;
use crate::wire::packet::{
    ANNOUNCE_CAP_AES_GCM, ANNOUNCE_CAP_EARLY_DATA, ANNOUNCE_CAP_PQ, ANNOUNCE_CAP_PQ_AUTH,
    ANNOUNCE_CAP_PQ_REQUIRED, AREA_ID_LEN, Announce, HOP_FLAG_ARQ, HOP_FLAG_REROUTE, HandshakeFrag,
    HandshakeInit, HandshakeResp, INIT_MTU_OFFSET, INIT_RATE_OFFSET, InitHeader,
    KEM_REPLY_HEADER_LEN, KemReply, KemRequest, MAX_ANNOUNCE_SEQUENCE, MAX_HOPS, MAX_LINK_ID_LEN,
    MIN_LINK_ID_LEN, NO_MTU, PATH_FLAG_FRAG, PATH_FLAG_KEM, PATH_FLAG_KEM_REPLY, PATH_FLAG_REFUSED,
    PATH_FLAG_REPLY, PATH_FLAG_TRACE, PUNCH_TOKEN_LEN, PacketType, PathMetric, PathRefused,
    PathRequest, REQUEST_ID_LEN, REROUTE_INIT_BODY, REROUTE_RESP_BODY, RefuseReason, RespHeader,
    TAG_LEN, TRACE_PROBE_LEN, TraceReply, TraceRequest, TransportParams, handshake_frag_header_len,
    insert_init_area, parse_punch, peek_type, resp_header_len, trace_kind,
    write_handshake_init_header_area, write_handshake_resp_header, write_punch,
};
use crate::zero_opt::ZeroOpt;
use kin_crypto::kdf::{hkdf2, hmac_blake2s};
use kin_crypto::util::{ct_eq, zeroize};

pub use crate::stream::MessageOpts;

mod arq;
mod group;
mod hop_seal;
mod liveness;
mod pq;
pub use arq::{ArqStats, HOP_HEADER};
pub use group::{GROUP_HEADER, GROUP_LEN, Group, KIND_GROUP, parse_group, write_group};
pub use hop_seal::{HOP_SEAL_OVERHEAD, KIND_SEALED_HOP, unseal_hop};
#[cfg(feature = "dht")]
mod boundary;
#[cfg(feature = "dht")]
pub use boundary::{
    BoundaryStats, DHT_MAC_LEN, LOCATOR_CACHE_MS, LOOKUPS_PER_NEIGHBOUR_S, LOOKUPS_TOTAL_S,
    MISS_CACHE_MS, PqRecords, SiteLookup,
};

/// An interface, as numbered by the platform.
pub type IfaceId = u8;
/// A peer on an interface, as numbered by the platform (e.g. a UDP address handle).
pub type PeerId = u16;

/// Most app data a local destination can carry in its announces.
pub const MAX_APP_DATA: usize = 64;
/// Announce events queued before new ones are dropped.
const EVENT_QUEUE: usize = 8;
/// Token buckets for the handshake rate limiter (per hop and per initiator, least recently
/// used evicted).
#[cfg(feature = "alloc")]
const LIMITER_SLOTS: usize = 32;
/// An MCU sees few hops and initiators: the pre-M3.5 size.
#[cfg(not(feature = "alloc"))]
const LIMITER_SLOTS: usize = 16;
/// Room for a stored handshake packet (initiation with every parameter is 163 B). With `alloc`,
/// room for a hybrid PQ initiation (~1 240 B) or early data; with `pq`, for one that also carries
/// our ML-KEM key (suites 5 and 7, ~2 500 B).
const HS_BUF: usize = if cfg!(feature = "pq") {
    2640
} else if cfg!(feature = "alloc") {
    1400
} else {
    192
};
/// Minimum path MTU on which hybrid post-quantum key exchange is enabled by default without the
/// destination explicitly requiring it.
const PQ_DEFAULT_MIN_MTU: u16 = 1280;
/// Minimum announced path rate (bit/s) for using PQ by default without `ANNOUNCE_CAP_PQ_REQUIRED`
/// (LoRa-class links below 50 kbit/s default to classical unless PQ is required).
const PQ_DEFAULT_MIN_RATE_BPS: u64 = 50_000;
/// Fallback body chunk size when a relay returns `PathRefused(TooBig)` for a `PQ_REQUIRED`
/// initiation (fits a 251-byte LoRa frame including header and optional area ID).
const PQ_FALLBACK_FRAG_CHUNK: u16 = 180;
/// The largest initiation an initiator builds with early data, and the largest initiation
/// payload a responder decrypts.
const EARLY_INIT_MAX: usize = 1280;
/// Early data: how far the initiator's Unix time may be from ours,
/// and how long after we learn the time we wait before accepting any (the replay filter is
/// empty after a restart).
pub const EARLY_WINDOW_MS: u64 = 10_000;
/// Initiations whose early data was accepted, remembered for [`EARLY_WINDOW_MS`] (replays
/// are refused; a full filter refuses all early data).
#[cfg(feature = "alloc")]
const EARLY_FILTER: usize = 256;
#[cfg(not(feature = "alloc"))]
const EARLY_FILTER: usize = 8;
/// Room for encoded transport parameters (link ID + five integers: at most 60 B).
const PARAMS_BUF: usize = 64;
/// Worst-case data-packet header: type + 8-byte link ID + 4-byte packet number.
const MAX_DATA_HEADER: usize = 1 + MAX_LINK_ID_LEN + 4;
/// Interfaces the node keeps parameters for ([`Node::set_interface`]); relaying uses the
/// first this many.
pub const MAX_NODE_IFACES: usize = 16;
/// Interfaces with relay budgets and timers: with the `relay` feature all of them on a PC
/// (`alloc`) and the first 4 on an MCU (later ones relay without a budget); none without it
/// (an endpoint-only build relays nothing, so it pays nothing for it).
const RELAY_IFACES: usize = match (cfg!(feature = "relay"), cfg!(feature = "alloc")) {
    (false, _) => 0,
    (true, true) => MAX_NODE_IFACES,
    (true, false) => 4,
};
/// Announces and path requests waiting for their relay delay (without the `relay` feature:
/// only our own path requests).
const FWD_SLOTS: usize = if cfg!(feature = "relay") { 16 } else { 2 };
/// Packet size the announce budget's bucket is sized for (it holds 4 of them).
const ANNOUNCE_BURST_PACKET: usize = 200;
/// Path request IDs remembered for duplicate suppression.
const RECENT_REQUESTS: usize = if cfg!(feature = "relay") { 32 } else { 4 };
/// Requests a relay passed on and waits to answer.
const PENDING_REQUESTS: usize = if cfg!(feature = "relay") { 16 } else { 0 };
/// Announces queued as unicast answers to path requests.
const ANSWER_SLOTS: usize = 8;
/// Destinations this node itself asked for recently (rate limit).
const ASKED_SLOTS: usize = 8;
/// A forwarded path request is answered for this long.
const PENDING_REQUEST_MS: u64 = 10_000;
/// How often the path table is checked for expired entries.
const EXPIRY_CHECK_MS: u64 = 10_000;
/// Unanswered rounds of ack-eliciting packets before a session can be closed as
/// [`CloseReason::PathLost`], at least (four probe timeouts) and at most.
const PATH_LOST_ROUNDS: (u32, u32) = (4, 24);

/// How many unanswered rounds make a dead path likelier than random loss: with `lost` of
/// `sent` packets lost, a round fails when its packets or its ACK are lost (about
/// `1 - (1 - loss)^2`), and that many failures in a row must be under 1 in 1000.
fn path_lost_rounds(lost: u64, sent: u64) -> u32 {
    let (min, max) = PATH_LOST_ROUNDS;
    if sent == 0 {
        return min;
    }
    let ok = 1_000_000 - (lost.min(sent) * 1_000_000 / sent); // ppm
    let fail = 1_000_000 - ok * ok / 1_000_000;
    let mut p = 1_000_000u64;
    for n in 1..=max {
        p = p * fail / 1_000_000;
        if p < 1_000 {
            return n.max(min);
        }
    }
    max
}
/// How often a relay looks for dead next hops of its relayed sessions.
const HOP_CHECK_MS: u64 = 250;
/// A relayed announce or request waits a random 0..=this many ms, so neighbours that heard the
/// same packet don't all send at once and can cancel on overhearing.
const RELAY_DELAY_MS: u64 = 20;
/// A newer announce of a destination is forwarded at most this often on fast interfaces: the
/// first sequence number of each window this long (sequences are the origin's clock in ms, so
/// every relay picks the same ones; that's why it isn't a per-node setting).
const FORWARD_INTERVAL_MS: u64 = 30_000;
/// At most one path request per this long for initiations from the backbone to destinations
/// of our area we never heard.
const BB_ASK_MS: u64 = 500;
/// At most one re-announce per this long from [`Node::neighbour_lost`].
pub const LOST_ANNOUNCE_MS: u64 = 30_000;
/// The same on interfaces below [`SLOW_IFACE_BPS`].
const SLOW_FORWARD_INTERVAL_MS: u64 = 600_000;
/// A relay answers a path request from its table if the entry is at most this old.
const PATH_FRESH_MS: u64 = 300_000;
/// At most one path request per destination this often (sent, forwarded or answered by
/// re-announcing).
pub const PATH_REQUEST_INTERVAL_MS: u64 = 1000;
/// [`IfaceParams::area`] of a backbone interface.
pub const AREA_BACKBONE: u8 = u8::MAX;
/// Routes to areas a backbone node keeps (one per boundary heard on the backbone).
const BB_AREA_SLOTS: usize = match (cfg!(feature = "relay"), cfg!(feature = "alloc")) {
    (false, _) => 0,
    (true, true) => 2048,
    (true, false) => 4,
};
/// `kin.area` announces of the boundaries of our own area(s), kept to relay them in the area.
const LOCAL_AREA_SLOTS: usize = match (cfg!(feature = "relay"), cfg!(feature = "alloc")) {
    (false, _) => 0,
    (true, true) => 16,
    (true, false) => 2,
};
/// Being a boundary (holding an area certificate) needs the `relay` feature.
const OWN_AREA_SLOTS: usize = if cfg!(feature = "relay") { 1 } else { 0 };
/// A boundary announces its area this often.
pub const AREA_ANNOUNCE_MS: u64 = 300_000;
/// Type-5 envelope header: `[type][hops][to area 8][to node 16]
/// [from area 8][from node 16]`; relays read only `to`.
const ENV_HEADER: usize = 50;

/// Interfaces below this rate are "slow": announces are forwarded on them at most every
/// `SLOW_FORWARD_INTERVAL_MS` per destination.
pub const SLOW_IFACE_BPS: u64 = 10_000_000;

/// Interfaces below this rate never carry reserved values ([`NodeConfig::grease`]): they cost
/// airtime on LoRa and slow serial links.
pub const GREASE_MIN_BPS: u64 = 1_000_000;

/// Spreads a liveness probe's nonce over 64 bits (SplitMix64's finalizer), for the choices
/// made when greasing ([`NodeConfig::grease`]).
const fn grease_mix(nonce: u32) -> u64 {
    let mut z = (nonce as u64).wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

/// Run-time node settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeConfig {
    /// Length of the link IDs this node picks (1–8). Longer = fewer collisions and harder to
    /// guess; shorter = less overhead per packet.
    pub link_id_len: usize,
    /// Largest packet this node sends or accepts (sent to peers as `MAX_PACKET_SIZE`).
    pub max_packet_size: usize,
    /// Drop a session after this long without an authenticated packet from the peer.
    pub idle_timeout_ms: u64,
    /// Send a PING after this long without sending anything.
    pub keepalive_ms: u64,
    /// Drop a session with [`CloseReason::PathLost`] when nothing at all arrived for this long
    /// and something sent has waited at least half as long for an ACK: the path (a relay, a cable) is
    /// gone, so the app can reconnect long before the idle timeout. Only on paths of at least
    /// [`SLOW_IFACE_BPS`]. 0 turns it off.
    pub path_lost_ms: u64,
    /// Use a second path at once when there is one: a validated
    /// new address of the peer while the first still works, or a second direct link to it.
    pub multipath: bool,
    /// Accept early data in initiations: advertised in our
    /// announces; needs the Unix time ([`Node::set_unix_time`]).
    pub early_data: bool,
    /// After [`Self::path_lost_ms`], keep the session this long while it moves to another
    /// path: the initiator asks for a route and re-routes, the
    /// responder waits. [`CloseReason::PathLost`] only when it runs out. 0 = close at once.
    pub repair_ms: u64,
    /// Answer trace probes (`kin trace`) as a relay and as a
    /// session's far end, at most [`TRACE_ANSWERS_PER_S`] per second as a relay.
    pub answer_traces: bool,
    /// First handshake retransmission delay; doubles each try.
    pub handshake_retry_ms: u64,
    /// Handshake initiations sent before giving up.
    pub handshake_tries: u8,
    /// Handshake initiations a single initiator (static key) may send in a burst.
    pub handshake_burst: u32,
    /// One more initiation allowed per initiator every this many ms.
    pub handshake_refill_ms: u64,
    /// Handshake initiations a single hop (interface, peer) may deliver in a burst: every
    /// initiator behind a relay comes from the relay's hop.
    pub handshake_hop_burst: u32,
    /// One more initiation allowed per hop every this many ms.
    pub handshake_hop_refill_ms: u64,
    /// Added to `now` to form announce sequence numbers, so they keep increasing across
    /// restarts: a PC passes Unix time in ms minus its monotonic clock; an MCU can pass
    /// `boot_count << 40`.
    pub announce_epoch: u64,
    /// Transport settings (`initiator` is set per session; `max_payload` is capped to fit
    /// `max_packet_size`).
    pub transport: stream::Config,
    /// `(count, index)`: pick only link IDs whose first byte is `index` modulo `count`, so a
    /// platform running `count` nodes behind one socket can route packets by that byte (see
    /// `kin_std::driver`). `(1, 0)`, the default, leaves link IDs fully random. `count`
    /// must be 1–128 and `index < count`.
    pub link_id_shard: (u8, u8),
    /// Relay: forward others' announces and path requests on the interfaces marked
    /// [`IfaceParams::relay`]. Off by default in the core; the
    /// platform turns it on from its configuration.
    pub relay: bool,
    /// Path-table entries not refreshed for this long are dropped (3 slow announce periods).
    pub route_expiry_ms: u64,
    /// Relay sessions: forward handshakes and data for others by label switching
    /// ([`Node::relay_packet`]). Needs the `relay` feature (otherwise
    /// the label table has no room) and 4-byte link IDs. Separate from [`Self::relay`] so a
    /// platform running several nodes behind one socket can let all of them forward while
    /// one handles announces.
    pub relay_sessions: bool,
    /// New destinations ([`Node::add_destination`]) are **global**:
    /// their announces carry the signed global flag and the area ID learnt from the
    /// area's `kin.area` announce, so boundaries may publish them beyond the area. Off by
    /// default; [`Node::set_destination_global`] sets it per destination.
    pub global: bool,
    /// Added to `now` (in ms) to give Unix time, for area certificate expiry; 0 = no wall
    /// clock (an MCU), and expiry isn't checked.
    pub unix_epoch_ms: u64,
    /// Run a DHT node (`dht` feature) on a node with backbone
    /// interfaces but no area certificate: it makes itself a one-node area. Boundaries (with a
    /// certificate, [`Node::set_area_cert`]) always run one.
    #[cfg(feature = "dht")]
    pub dht: bool,
    /// What a boundary resolving a destination asks of its post-quantum records
    /// ([`PqRecords`]).
    #[cfg(feature = "dht")]
    pub pq_records: PqRecords,
    /// Allow the AES-256-GCM data-packet suite (suite 2/3) when this
    /// build and CPU have hardware AES support. Inactive on MCUs and portable-only builds.
    pub allow_aes_gcm: bool,
    /// Encrypt handshake initiations to the next hop's X25519 key when known and MTU allows,
    /// hiding the destination address on the access link.
    pub hide_destination: bool,
    /// Enable hybrid post-quantum key exchange (X25519 + ML-KEM-768, suites 1 and 3). Defaults to
    /// true when built with the `pq` feature (all PC builds), false on MCUs built without `pq`.
    pub pq: bool,
    /// Require hybrid post-quantum key exchange even on small-MTU paths (< 1 280 B, using
    /// fragmented handshakes). Signed in announces and enforced on
    /// incoming handshakes (classical suites `0`/`2` are refused).
    pub pq_required: bool,
    /// Give this node's destinations **version-2 addresses**, which also hash its post-quantum
    /// keys, so a fetched ML-KEM key is checked by hash, not only by an Ed25519 signature. Every
    /// address of the node changes. Needs `pq`; off by default until the Kin rename breaks
    /// addresses anyway.
    pub address_v2: bool,
    /// Put a hash-chain token in the announces of this node's version-2 destinations, so a node
    /// that has heard one takes a newer sequence only from the destination, even against a
    /// quantum attacker ("Post-quantum announces"). Sequences become
    /// 8 s slots. Building a year's chain takes about 1.2 s per destination, at its first
    /// announce and once a year. Needs `pq`, `alloc` and [`Self::address_v2`]; off by default.
    pub announce_chain: bool,
    /// As initiator, use the suites that also authenticate us with ML-KEM (5 and 7) when the
    /// destination accepts them. The initiation grows to ~2.5 KB (two fragments on UDP) and
    /// carries no early data. Needs `pq`; off by default.
    pub pq_auth: bool,
    /// Send reserved values now and then, so that peers keep ignoring unknown ones
    /// (`docs/spec/transport.md` §7.1): a reserved transport parameter in about half the
    /// handshakes, and a reserved hop packet with about one liveness probe in eight. Only on
    /// interfaces of at least [`GREASE_MIN_BPS`]. On by default.
    pub grease: bool,
}

impl NodeConfig {
    /// All-zero placeholder for `.bss` storage in [`NodeSlot`].
    const ZERO: Self = NodeConfig {
        link_id_len: 0,
        max_packet_size: 0,
        idle_timeout_ms: 0,
        keepalive_ms: 0,
        path_lost_ms: 0,
        multipath: false,
        early_data: false,
        repair_ms: 0,
        answer_traces: false,
        handshake_retry_ms: 0,
        handshake_tries: 0,
        handshake_burst: 0,
        handshake_refill_ms: 0,
        handshake_hop_burst: 0,
        handshake_hop_refill_ms: 0,
        announce_epoch: 0,
        transport: stream::Config::ZERO,
        link_id_shard: (0, 0),
        relay: false,
        route_expiry_ms: 0,
        relay_sessions: false,
        global: false,
        unix_epoch_ms: 0,
        #[cfg(feature = "dht")]
        dht: false,
        #[cfg(feature = "dht")]
        pq_records: PqRecords::Off,
        allow_aes_gcm: false,
        hide_destination: false,
        pq: false,
        pq_required: false,
        address_v2: false,
        announce_chain: false,
        pq_auth: false,
        grease: false,
    };

    /// PC defaults: 4-byte link IDs, 1400-byte packets, 60 s idle timeout, 15 s keepalive,
    /// path lost after 2 s without an answer (fast paths),
    /// handshake retries at 1, 2, 4, 8 s (5 sends), 4 initiations per peer then 4/s.
    pub const fn new() -> Self {
        NodeConfig {
            link_id_len: 4,
            max_packet_size: 1400,
            idle_timeout_ms: 60_000,
            keepalive_ms: 15_000,
            path_lost_ms: 2_000,
            multipath: true,
            early_data: true,
            repair_ms: 10_000,
            answer_traces: true,
            handshake_retry_ms: 1000,
            handshake_tries: 5,
            handshake_burst: 4,
            handshake_refill_ms: 250,
            handshake_hop_burst: 64,
            handshake_hop_refill_ms: 16,
            announce_epoch: 0,
            transport: stream::Config::new(true),
            link_id_shard: (1, 0),
            relay: false,
            route_expiry_ms: 900_000,
            relay_sessions: false,
            global: false,
            unix_epoch_ms: 0,
            #[cfg(feature = "dht")]
            dht: false,
            #[cfg(feature = "dht")]
            pq_records: if cfg!(feature = "pq") {
                PqRecords::On
            } else {
                PqRecords::Off
            },
            allow_aes_gcm: true,
            hide_destination: true,
            pq: cfg!(feature = "pq"),
            pq_required: false,
            address_v2: cfg!(feature = "pq"),
            announce_chain: false,
            pq_auth: cfg!(feature = "pq"),
            grease: true,
        }
    }
}

/// What the node knows about one of its interfaces ([`Node::set_interface`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct IfaceParams {
    /// Routing cost of a hop over this interface.
    pub cost: u64,
    /// Link rate ([`crate::wire::rate`] byte, rounded down).
    pub rate: u8,
    /// Relay others' traffic over this interface (with [`NodeConfig::relay`]).
    pub relay: bool,
    /// Every peer on it hears every broadcast (a LAN segment): something heard on it is not
    /// sent back onto it, and hearing a neighbour relay a packet there cancels our copy.
    /// False for point-to-point links (TCP) and media with hidden nodes.
    pub shared: bool,
    /// Percentage of `rate` that relayed sessions may use, 1–100:
    /// handshakes asking for more than what's left are refused, and relayed packets beyond it
    /// are dropped (fairly across sessions). [`Self::default_share`] picks 100 on fast links
    /// and 10 below [`SLOW_IFACE_BPS`]. Below 100 also caps relayed announces and path
    /// requests at 2 % of the rate.
    pub relay_share: u8,
    /// Largest packet the medium carries (a LoRa frame: ~255 B). Sessions over it are told
    /// at the handshake (path MTU), so both ends keep their packets that small. `u16::MAX`:
    /// no limit beyond [`NodeConfig::max_packet_size`].
    pub mtu: u16,
    /// How `relay_share` applies: a hard cap, or a guarantee plus whatever this node's own
    /// traffic leaves idle ([`RelayPolicy`]).
    pub relay_policy: RelayPolicy,
    /// Which flooding domain the interface belongs to (`relay`
    /// feature): announces and path requests heard on it go on only to interfaces with the
    /// same value. 0 is the implicit area of a network with no areas configured;
    /// [`AREA_BACKBONE`] marks a backbone interface, which carries only area announces and
    /// initiations routed by area ID.
    pub area: u8,
    /// Hop recovery: unicast frames on this interface are
    /// numbered, acknowledged by the neighbour and resent once if lost. For lossy radio and
    /// serial links; the neighbours must both turn it on. It adds 4 bytes to each frame:
    /// [`Node::set_interface`] keeps a finite `mtu` 4 bytes smaller.
    pub arq: bool,
    /// Maximum hierarchical [`Location`] depth flooded across this backbone interface:
    /// `0` disables prefix filtering (M5 flat areas and all
    /// hierarchical depths pass); `1` passes only region prefixes `R` (inter-region core);
    /// `2` passes `R` and provider prefixes `R.P` (intra-region backbone); `3` passes `R`,
    /// `R.P` and leaf areas `R.P.A` (provider backbone). Ignored on non-backbone interfaces.
    pub prefix_depth: u8,
}

impl IfaceParams {
    /// All-zero placeholder for `.bss` storage in [`NodeSlot`].
    const ZERO: IfaceParams = IfaceParams {
        cost: 0,
        rate: 0,
        relay: false,
        shared: false,
        relay_share: 0,
        mtu: 0,
        relay_policy: RelayPolicy::Cap,
        area: 0,
        arq: false,
        prefix_depth: 0,
    };

    /// Cost 1, no rate limit, relaying allowed, shared: an unconfigured interface.
    pub const DEFAULT: IfaceParams = IfaceParams {
        cost: 1,
        rate: crate::wire::rate::UNLIMITED,
        relay: true,
        shared: true,
        relay_share: 100,
        mtu: NO_MTU,
        relay_policy: RelayPolicy::Cap,
        area: 0,
        arq: false,
        prefix_depth: 0,
    };

    /// The default relay share for a link of `bps`: 100 % from [`SLOW_IFACE_BPS`] up, else
    /// 10 % (a slow relay keeps most of its airtime for its own traffic).
    pub const fn default_share(bps: u64) -> u8 {
        if bps >= SLOW_IFACE_BPS { 100 } else { 10 }
    }

    /// What relayed sessions may count on in bit/s (`u64::MAX`: unlimited): the share of
    /// the rate under [`RelayPolicy::Cap`], the whole rate under [`RelayPolicy::Share`]
    /// (best effort beyond the guaranteed share: idle capacity may be taken back by the
    /// node's own traffic). Minimum rates are admitted against it.
    pub fn relay_budget(&self) -> u64 {
        let r = crate::wire::rate::decode(self.rate);
        if r == u64::MAX || self.relay_policy == RelayPolicy::Share {
            return r;
        }
        self.share_of_rate()
    }

    /// `relay_share` % of the rate.
    fn share_of_rate(&self) -> u64 {
        let r = crate::wire::rate::decode(self.rate);
        let sh = u64::from(self.relay_share.min(100));
        r / 100 * sh + r % 100 * sh / 100
    }
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------------------------
// Transport abstraction
// ---------------------------------------------------------------------------------------------

/// What the node needs from a per-session transport: [`Transport`] by value or boxed.
#[allow(missing_docs)] // Each method is the `Transport` method of the same name.
pub trait SessionTransport {
    fn local_params(&self) -> Params;
    fn set_peer_params(&mut self, peer: Params);
    fn set_max_rate(&mut self, bytes_per_s: u64);
    fn set_hop_recovery(&mut self, extra_us: u64);
    fn set_handshake_rtt(&mut self, us: u64);
    fn state(&self) -> State;
    fn stats(&self) -> Stats;
    fn close(&mut self, error_code: u64);
    fn ping(&mut self);
    /// The session moved to a new path: see [`crate::stream::Transport::path_changed`].
    fn path_changed(&mut self, now: Instant);
    fn watch_ack(&mut self, pn: Option<u64>);
    fn send_path_hint(&mut self, hint: &[u8]);
    fn take_path_hint(&mut self) -> Option<([u8; crate::wire::frame::MAX_PATH_HINT], usize)>;
    fn take_watched_ack(&mut self) -> bool;
    fn largest_acked(&self) -> Option<u64>;
    fn unacked_since(&self) -> Option<Instant>;
    fn unacked_rounds(&self) -> u32;
    fn last_active_recv(&self) -> Option<Instant>;
    fn active_gap_ms(&self) -> u64;
    fn has_readable(&self) -> bool;
    fn has_datagram(&self) -> bool;
    fn discard_datagrams(&mut self);
    fn deliver_datagram(&mut self, data: &[u8]) -> bool;
    fn open_stream(&mut self) -> Result<u64, StreamError>;
    fn accept_stream(&mut self) -> Option<u64>;
    fn stream_write(&mut self, id: u64, data: &[u8]) -> Result<usize, StreamError>;
    fn stream_writable(&self, id: u64) -> Option<usize>;
    fn stream_finish(&mut self, id: u64) -> Result<(), StreamError>;
    fn stream_read(&mut self, id: u64, buf: &mut [u8]) -> Result<StreamRead, StreamError>;
    fn set_stream_priority(
        &mut self,
        id: u64,
        urgency: u8,
        incremental: bool,
    ) -> Result<(), StreamError>;
    fn stream_reset(&mut self, id: u64, error_code: u64) -> Result<(), StreamError>;
    fn stream_stop(&mut self, id: u64, error_code: u64) -> Result<(), StreamError>;
    fn send_message(&mut self, data: &[u8], opts: MessageOpts) -> Result<u64, StreamError>;
    fn send_latest_message(
        &mut self,
        data: &[u8],
        opts: MessageOpts,
        key: u64,
    ) -> Result<u64, StreamError>;
    fn read_message(&mut self, id: u64, buf: &mut [u8]) -> Result<usize, StreamError>;
    fn refuse_message(&mut self, id: u64) -> Result<(), StreamError>;
    fn poll_stream_event(&mut self) -> Option<StreamEvent>;
    fn send_datagram(&mut self, data: &[u8]) -> Result<(), DatagramError>;
    fn send_datagram_with(&mut self, data: &[u8], opts: MessageOpts) -> Result<(), DatagramError>;
    fn recv_datagram(&mut self, buf: &mut [u8]) -> Option<usize>;
    fn handle_frames(
        &mut self,
        now: Instant,
        pn: u64,
        frames: FrameIter<'_>,
    ) -> Result<(), RecvError>;
    fn handle_frames_batched(
        &mut self,
        now: Instant,
        pn: u64,
        frames: FrameIter<'_>,
    ) -> Result<(), RecvError> {
        self.handle_frames(now, pn, frames)
    }
    fn finish_recv_batch(&mut self, _now: Instant) {}
    fn poll_timeout(&self) -> Option<Instant>;
    fn handle_timeout(&mut self, now: Instant);
    fn poll_payload(&mut self, now: Instant, pn: u64, out: &mut [u8]) -> Option<Payload>;
    /// Multipath: see [`crate::stream::Transport::add_path`] and
    /// the methods after it.
    fn add_path(&mut self) -> Option<u8>;
    fn remove_path(&mut self, k: u8);
    fn promote_path(&mut self, k: u8);
    fn path_suspect(&mut self, k: u8) -> bool;
    fn poll_payload_on(&mut self, now: Instant, k: u8, pn: u64, out: &mut [u8]) -> Option<Payload>;
}

macro_rules! forward_transport {
    ($t:ty) => {
        fn local_params(&self) -> Params {
            <$t>::local_params(self)
        }
        fn set_peer_params(&mut self, peer: Params) {
            <$t>::set_peer_params(self, peer)
        }
        fn set_max_rate(&mut self, bytes_per_s: u64) {
            <$t>::set_max_rate(self, bytes_per_s)
        }
        fn set_hop_recovery(&mut self, extra_us: u64) {
            <$t>::set_hop_recovery(self, extra_us)
        }
        fn set_handshake_rtt(&mut self, us: u64) {
            <$t>::set_handshake_rtt(self, us)
        }
        fn state(&self) -> State {
            <$t>::state(self)
        }
        fn stats(&self) -> Stats {
            <$t>::stats(self)
        }
        fn close(&mut self, error_code: u64) {
            <$t>::close(self, error_code)
        }
        fn ping(&mut self) {
            <$t>::ping(self)
        }
        fn path_changed(&mut self, now: Instant) {
            <$t>::path_changed(self, now)
        }
        fn watch_ack(&mut self, pn: Option<u64>) {
            <$t>::watch_ack(self, pn)
        }
        fn send_path_hint(&mut self, hint: &[u8]) {
            <$t>::send_path_hint(self, hint)
        }
        fn take_path_hint(&mut self) -> Option<([u8; crate::wire::frame::MAX_PATH_HINT], usize)> {
            <$t>::take_path_hint(self)
        }
        fn take_watched_ack(&mut self) -> bool {
            <$t>::take_watched_ack(self)
        }
        fn largest_acked(&self) -> Option<u64> {
            <$t>::largest_acked(self)
        }
        fn unacked_since(&self) -> Option<Instant> {
            <$t>::unacked_since(self)
        }
        fn unacked_rounds(&self) -> u32 {
            <$t>::unacked_rounds(self)
        }
        fn last_active_recv(&self) -> Option<Instant> {
            <$t>::last_active_recv(self)
        }
        fn active_gap_ms(&self) -> u64 {
            <$t>::active_gap_ms(self)
        }
        fn has_readable(&self) -> bool {
            <$t>::has_readable(self)
        }
        fn has_datagram(&self) -> bool {
            <$t>::has_datagram(self)
        }
        fn discard_datagrams(&mut self) {
            <$t>::discard_datagrams(self)
        }
        fn deliver_datagram(&mut self, data: &[u8]) -> bool {
            <$t>::deliver_datagram(self, data)
        }
        fn open_stream(&mut self) -> Result<u64, StreamError> {
            <$t>::open_stream(self)
        }
        fn accept_stream(&mut self) -> Option<u64> {
            <$t>::accept_stream(self)
        }
        fn stream_write(&mut self, id: u64, data: &[u8]) -> Result<usize, StreamError> {
            <$t>::stream_write(self, id, data)
        }
        fn stream_writable(&self, id: u64) -> Option<usize> {
            <$t>::stream_writable(self, id)
        }
        fn stream_finish(&mut self, id: u64) -> Result<(), StreamError> {
            <$t>::stream_finish(self, id)
        }
        fn stream_read(&mut self, id: u64, buf: &mut [u8]) -> Result<StreamRead, StreamError> {
            <$t>::stream_read(self, id, buf)
        }
        fn set_stream_priority(
            &mut self,
            id: u64,
            urgency: u8,
            incremental: bool,
        ) -> Result<(), StreamError> {
            <$t>::set_stream_priority(self, id, urgency, incremental)
        }
        fn stream_reset(&mut self, id: u64, error_code: u64) -> Result<(), StreamError> {
            <$t>::stream_reset(self, id, error_code)
        }
        fn stream_stop(&mut self, id: u64, error_code: u64) -> Result<(), StreamError> {
            <$t>::stream_stop(self, id, error_code)
        }
        fn send_message(&mut self, data: &[u8], opts: MessageOpts) -> Result<u64, StreamError> {
            <$t>::send_message(self, data, opts)
        }
        fn send_latest_message(
            &mut self,
            data: &[u8],
            opts: MessageOpts,
            key: u64,
        ) -> Result<u64, StreamError> {
            <$t>::send_latest_message(self, data, opts, key)
        }
        fn read_message(&mut self, id: u64, buf: &mut [u8]) -> Result<usize, StreamError> {
            <$t>::read_message(self, id, buf)
        }
        fn refuse_message(&mut self, id: u64) -> Result<(), StreamError> {
            <$t>::refuse_message(self, id)
        }
        fn poll_stream_event(&mut self) -> Option<StreamEvent> {
            <$t>::poll_stream_event(self)
        }
        fn send_datagram(&mut self, data: &[u8]) -> Result<(), DatagramError> {
            <$t>::send_datagram(self, data)
        }
        fn send_datagram_with(
            &mut self,
            data: &[u8],
            opts: MessageOpts,
        ) -> Result<(), DatagramError> {
            <$t>::send_datagram_with(self, data, opts)
        }
        fn recv_datagram(&mut self, buf: &mut [u8]) -> Option<usize> {
            <$t>::recv_datagram(self, buf)
        }
        fn handle_frames(
            &mut self,
            now: Instant,
            pn: u64,
            frames: FrameIter<'_>,
        ) -> Result<(), RecvError> {
            <$t>::handle_frames(self, now, pn, frames)
        }
        fn handle_frames_batched(
            &mut self,
            now: Instant,
            pn: u64,
            frames: FrameIter<'_>,
        ) -> Result<(), RecvError> {
            <$t>::handle_frames_batched(self, now, pn, frames)
        }
        fn finish_recv_batch(&mut self, now: Instant) {
            <$t>::finish_recv_batch(self, now)
        }
        fn poll_timeout(&self) -> Option<Instant> {
            <$t>::poll_timeout(self)
        }
        fn handle_timeout(&mut self, now: Instant) {
            <$t>::handle_timeout(self, now)
        }
        fn poll_payload(&mut self, now: Instant, pn: u64, out: &mut [u8]) -> Option<Payload> {
            <$t>::poll_payload(self, now, pn, out)
        }
        fn add_path(&mut self) -> Option<u8> {
            <$t>::add_path(self)
        }
        fn remove_path(&mut self, k: u8) {
            <$t>::remove_path(self, k)
        }
        fn promote_path(&mut self, k: u8) {
            <$t>::promote_path(self, k)
        }
        fn path_suspect(&mut self, k: u8) -> bool {
            <$t>::path_suspect(self, k)
        }
        fn poll_payload_on(
            &mut self,
            now: Instant,
            k: u8,
            pn: u64,
            out: &mut [u8],
        ) -> Option<Payload> {
            <$t>::poll_payload_on(self, now, k, pn, out)
        }
    };
}

impl<B: Storage, const N: usize, const P: usize, const R: usize> SessionTransport
    for Transport<B, N, P, R>
{
    forward_transport!(Transport<B, N, P, R>);
}

#[cfg(feature = "alloc")]
impl<T: SessionTransport + ?Sized> SessionTransport for alloc::boxed::Box<T> {
    forward_transport!(T);
}

/// Makes a transport for each new session (initiated or accepted).
pub trait TransportFactory {
    /// The transport type.
    type Transport: SessionTransport;
    /// A fresh transport with `cfg`, peer parameters still unset (zero). `None` refuses the
    /// session (e.g. out of memory).
    fn create(&mut self, cfg: stream::Config) -> Option<Self::Transport>;
}

/// Builds `Transport<[u8; BUF], N, P, R>` by value: every stream gets a `BUF`-byte send and
/// receive buffer, and datagrams get `BUF`-byte queues. For no-alloc builds.
#[derive(Debug, Default, Clone, Copy)]
pub struct InlineFactory<const BUF: usize, const N: usize, const P: usize, const R: usize>;

impl<const BUF: usize, const N: usize, const P: usize, const R: usize> TransportFactory
    for InlineFactory<BUF, N, P, R>
{
    type Transport = Transport<[u8; BUF], N, P, R>;
    fn create(&mut self, cfg: stream::Config) -> Option<Self::Transport> {
        let bufs = core::array::from_fn(|_| StreamBuffers {
            send: [0u8; BUF],
            recv: [0u8; BUF],
        });
        Some(Transport::new(
            cfg,
            ZERO_PARAMS,
            bufs,
            [0u8; BUF],
            [0u8; BUF],
        ))
    }
}

const ZERO_PARAMS: Params = Params {
    initial_max_data: 0,
    initial_max_stream_data: 0,
    max_streams: 0,
    max_streams_uni: 0,
};

// ---------------------------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------------------------

/// A local destination handle from [`Node::add_destination`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DestinationId(pub u8);

/// A session handle. Stays unique across slot reuse (index + generation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId {
    index: u16,
    generation: u16,
}

impl SessionId {
    /// The handle as one number (index and generation), e.g. to name a session across a
    /// process boundary. [`Self::from_raw`] turns it back.
    pub const fn to_raw(self) -> u32 {
        ((self.index as u32) << 16) | self.generation as u32
    }

    /// The handle [`Self::to_raw`] returned.
    pub const fn from_raw(raw: u32) -> Self {
        SessionId {
            index: (raw >> 16) as u16,
            generation: raw as u16,
        }
    }
}

impl core::fmt::Display for SessionId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "#{}.{}", self.index, self.generation)
    }
}

/// Where a packet goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dest {
    /// One peer on [`Transmit::iface`].
    Unicast(PeerId),
    /// Everyone on every interface.
    Broadcast,
    /// Everyone on [`Transmit::iface`] except `except` (a relay passing a packet on).
    Iface {
        /// The peer not to send to (the one it came from, or our next hop towards the
        /// destination of an announce).
        except: Option<PeerId>,
    },
}

/// A packet to send: `buf[..len]` from [`Node::poll_transmit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transmit {
    /// Interface (ignored for [`Dest::Broadcast`]).
    pub iface: IfaceId,
    /// Destination.
    pub dest: Dest,
    /// Packet length.
    pub len: usize,
}

/// Time in ms for `bytes` on a link of rate byte `rate` (0 when unlimited).
fn airtime_ms(rate: u8, bytes: u64) -> u64 {
    match crate::wire::rate::decode(rate) {
        u64::MAX | 0 => 0,
        bps => bytes.saturating_mul(8000) / bps,
    }
}

/// How long a relayed session's next hop may stay quiet before it counts as dead
/// ([`LabelTable::dead_next_hops`]): half the path-loss timer, and never on a slow path (like
/// the endpoints' own path-loss timer).
fn relay_quiet_ms(cfg: &NodeConfig, rate: u8) -> u64 {
    if crate::wire::rate::decode(rate) < SLOW_IFACE_BPS {
        u64::MAX
    } else {
        cfg.path_lost_ms / 2
    }
}

/// A second path suspect this long is dropped (at least; `path_lost_ms` if longer).
const EXTRA_DEAD_MS: u64 = 2_000;

/// How often the set of neighbours watched for liveness is refreshed.
const LIVE_REFRESH_MS: u64 = 10_000;

/// A small packet (a PING, an ACK, with headers) for [`Timers`].
const SMALL_PACKET: u64 = 64;

/// A session's timers: the configured ones, longer where the path is too slow for them.
/// At 40 bit/s a 64-byte PING takes 13 s and an initiation half a
/// minute, so the handshake would give up before its first response could arrive, and a
/// 15 s keepalive would fill the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Timers {
    /// First handshake (and re-route) retry; doubles per try.
    retry_ms: u64,
    /// Keepalives use at most ~1 % of the path (a PING and its ACK per period).
    keepalive_ms: u64,
    /// Four keepalive periods.
    idle_ms: u64,
}

impl Timers {
    /// For a path whose bottleneck is the rate byte `rate`, over `hops` links (store and
    /// forward: each carries the whole packet in turn), with a handshake of `hs_bytes`.
    fn new(cfg: &NodeConfig, rate: u8, hops: u8, hs_bytes: u64) -> Timers {
        let h = u64::from(hops.max(1));
        let keepalive_ms = cfg.keepalive_ms.max(200 * airtime_ms(rate, SMALL_PACKET));
        Timers {
            // Twice the time for the initiation and a response of the same size.
            retry_ms: cfg
                .handshake_retry_ms
                .max(2 * h * airtime_ms(rate, 2 * hs_bytes)),
            keepalive_ms,
            idle_ms: cfg.idle_timeout_ms.max(4 * keepalive_ms),
        }
    }
}

/// The pacing cap in bytes/s for a path rate byte (0: none).
fn pace_cap(rate: u8) -> u64 {
    match crate::wire::rate::decode(rate) {
        u64::MAX | 0 => 0,
        bps => (bps / 8).max(1),
    }
}

/// Extra end-to-end loss-detection wait (µs) when at least one hop on the path recovers frames
/// per hop (`arq=on`): covers a hop resend (fast resend after
/// [`arq::FAST_RESEND`] later frames plus the resent frame and radio queue) and hop ACK delay.
fn hop_recovery_us(path_arq: bool, rate: u8, max_pkt: usize) -> u64 {
    if !path_arq {
        return 0;
    }
    let frame_us = match crate::wire::rate::decode(rate) {
        u64::MAX | 0 => 0,
        bps => (max_pkt as u64).saturating_mul(8_000_000) / bps,
    };
    frame_us.saturating_mul(2).saturating_add(arq::ACK_DELAY_US)
}

/// What [`Node::relay_packet`] did with a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relayed {
    /// Not a relayed session's packet: hand it to [`Node::handle_packet`].
    No,
    /// A relayed session's packet over its interface's relay budget: gone.
    Dropped,
    /// A relayed session's packet waiting for its interface's relay budget: it comes out of
    /// [`Node::poll_transmit`] later.
    Queued,
    /// Send the rewritten packet (in `out`) here.
    Send(Transmit),
}

/// Why a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CloseReason {
    /// The handshake got no valid response.
    HandshakeTimeout,
    /// Nothing authenticated arrived for [`NodeConfig::idle_timeout_ms`].
    IdleTimeout,
    /// The peer sent CLOSE with this code.
    Remote(u64),
    /// We closed (via [`Node::close`] or a protocol violation by the peer) with this code.
    Local(u64),
    /// Packet numbers ran out, or another internal limit.
    Error,
    /// A relay refused the handshake (unauthenticated: "try again later or elsewhere").
    PathRefused(RefuseReason),
    /// Nothing came back for [`NodeConfig::path_lost_ms`] while data waited for an ACK: the
    /// path is presumably gone (no CLOSE sent).
    PathLost,
}

impl CloseReason {
    /// Whether a new session to the same destination may work: the path or the peer went
    /// away, or a relay refused, rather than either side closing on purpose. Not when a link's
    /// MTU is too small for a handshake: retrying the same path can't help.
    pub fn may_reconnect(self) -> bool {
        match self {
            CloseReason::PathRefused(r) => r != RefuseReason::TooBig,
            _ => matches!(
                self,
                CloseReason::HandshakeTimeout | CloseReason::IdleTimeout | CloseReason::PathLost
            ),
        }
    }
}

/// Groups an owner may join ([`Node::join_group`]).
pub const MAX_GROUPS: usize = if cfg!(feature = "alloc") {
    256
} else {
    FIXED_GROUPS
};
/// Group values kept until [`Node::recv_group_into`]; older ones are dropped first.
pub const GROUP_IN: usize = if cfg!(feature = "alloc") {
    256
} else {
    FIXED_IN
};
/// Own group values waiting to be sent.
pub const GROUP_OUT: usize = if cfg!(feature = "alloc") {
    64
} else {
    FIXED_OUT
};
/// Without `alloc`, the largest group value packet kept or sent, header included (a LoRa
/// frame; CAN FD frames are smaller).
pub const GROUP_SLOT: usize = 256;
/// The fixed tables' sizes (without `alloc`).
const FIXED_GROUPS: usize = 8;
const FIXED_IN: usize = 2;
const FIXED_OUT: usize = 2;

/// Why [`Node::send_group`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupError {
    /// No such interface.
    NoInterface,
    /// Not an interface where every neighbour hears a broadcast
    /// ([`Node::set_group_capable`]).
    NotShared,
    /// Over the interface's MTU.
    TooLarge,
    /// [`GROUP_OUT`] values are already waiting.
    Full,
}

#[cfg(feature = "alloc")]
#[derive(Debug, Default)]
struct Groups {
    /// Interfaces besides shared ones where every neighbour hears a broadcast
    /// ([`Node::set_group_capable`]).
    capable: u64,
    joined: alloc::vec::Vec<Group>,
    inbox: alloc::collections::VecDeque<(IfaceId, Group, alloc::vec::Vec<u8>)>,
    out: alloc::collections::VecDeque<(IfaceId, alloc::vec::Vec<u8>)>,
}

#[cfg(feature = "alloc")]
impl Groups {
    const fn new() -> Groups {
        Groups {
            capable: 0,
            joined: alloc::vec::Vec::new(),
            inbox: alloc::collections::VecDeque::new(),
            out: alloc::collections::VecDeque::new(),
        }
    }
    fn joined(&self, g: &Group) -> bool {
        self.joined.contains(g)
    }
    fn join(&mut self, g: &Group) -> bool {
        if self.joined(g) {
            return true;
        }
        if self.joined.len() >= MAX_GROUPS {
            return false;
        }
        self.joined.push(*g);
        true
    }
    fn leave(&mut self, g: &Group) {
        self.joined.retain(|x| x != g);
    }
    fn in_len(&self) -> usize {
        self.inbox.len()
    }
    /// Keeps a received value, dropping the oldest when full; true if one was dropped.
    fn push_in(&mut self, iface: IfaceId, g: &Group, payload: &[u8]) -> bool {
        let dropped = self.inbox.len() >= GROUP_IN && self.inbox.pop_front().is_some();
        self.inbox.push_back((iface, *g, payload.to_vec()));
        dropped
    }
    fn pop_in(&mut self, buf: &mut [u8]) -> Option<(IfaceId, Group, usize)> {
        let (iface, g, p) = self.inbox.front()?;
        let n = p.len();
        let out = buf.get_mut(..n)?;
        out.copy_from_slice(p);
        let r = (*iface, *g, n);
        self.inbox.pop_front();
        Some(r)
    }
    fn out_full(&self) -> bool {
        self.out.len() >= GROUP_OUT
    }
    fn push_out(&mut self, iface: IfaceId, g: &Group, payload: &[u8]) -> Option<()> {
        let mut packet = alloc::vec![0u8; GROUP_HEADER + payload.len()];
        write_group(&mut packet, g, payload)?;
        self.out.push_back((iface, packet));
        Some(())
    }
    fn pop_out(&mut self, buf: &mut [u8]) -> Option<(IfaceId, usize)> {
        let (iface, p) = self.out.front()?;
        let n = p.len();
        buf.get_mut(..n)?.copy_from_slice(p);
        let r = (*iface, n);
        self.out.pop_front();
        Some(r)
    }
}

/// A fixed ring of `N` slots of up to [`GROUP_SLOT`] bytes each.
#[cfg(any(test, not(feature = "alloc")))]
#[derive(Debug)]
struct Slots<const N: usize> {
    slot: [(IfaceId, Group, u16, [u8; GROUP_SLOT]); N],
    head: usize,
    len: usize,
}

#[cfg(any(test, not(feature = "alloc")))]
impl<const N: usize> Slots<N> {
    const fn new() -> Self {
        Slots {
            slot: [(0, [0; GROUP_LEN], 0, [0; GROUP_SLOT]); N],
            head: 0,
            len: 0,
        }
    }
    /// The slot to fill next, after making room (dropping the oldest); true if one was dropped.
    fn push(&mut self) -> (&mut (IfaceId, Group, u16, [u8; GROUP_SLOT]), bool) {
        let dropped = self.len == N;
        if dropped {
            self.head = (self.head + 1) % N;
            self.len -= 1;
        }
        let i = (self.head + self.len) % N;
        self.len += 1;
        (&mut self.slot[i], dropped)
    }
    fn front(&self) -> Option<&(IfaceId, Group, u16, [u8; GROUP_SLOT])> {
        (self.len > 0).then(|| &self.slot[self.head])
    }
    fn pop(&mut self) {
        if self.len > 0 {
            self.head = (self.head + 1) % N;
            self.len -= 1;
        }
    }
}

/// [`Groups`] without `alloc`: fixed tables (about 1 KB).
#[cfg(not(feature = "alloc"))]
type Groups = FixedGroups;

#[cfg(any(test, not(feature = "alloc")))]
#[derive(Debug)]
#[cfg_attr(test, allow(dead_code))]
struct FixedGroups {
    capable: u64,
    joined: [Group; FIXED_GROUPS],
    n: usize,
    inbox: Slots<FIXED_IN>,
    out: Slots<FIXED_OUT>,
}

#[cfg(any(test, not(feature = "alloc")))]
impl FixedGroups {
    const fn new() -> FixedGroups {
        FixedGroups {
            capable: 0,
            joined: [[0; GROUP_LEN]; FIXED_GROUPS],
            n: 0,
            inbox: Slots::new(),
            out: Slots::new(),
        }
    }
    fn joined(&self, g: &Group) -> bool {
        self.joined[..self.n].contains(g)
    }
    fn join(&mut self, g: &Group) -> bool {
        if self.joined(g) {
            return true;
        }
        if self.n >= FIXED_GROUPS {
            return false;
        }
        self.joined[self.n] = *g;
        self.n += 1;
        true
    }
    fn leave(&mut self, g: &Group) {
        if let Some(i) = self.joined[..self.n].iter().position(|x| x == g) {
            self.joined[i] = self.joined[self.n - 1];
            self.n -= 1;
        }
    }
    fn in_len(&self) -> usize {
        self.inbox.len
    }
    fn push_in(&mut self, iface: IfaceId, g: &Group, payload: &[u8]) -> bool {
        if payload.len() > GROUP_SLOT {
            return false; // can't keep it: as if not heard
        }
        let (s, dropped) = self.inbox.push();
        s.0 = iface;
        s.1 = *g;
        s.2 = payload.len() as u16;
        s.3[..payload.len()].copy_from_slice(payload);
        dropped
    }
    fn pop_in(&mut self, buf: &mut [u8]) -> Option<(IfaceId, Group, usize)> {
        let (iface, g, n, data) = self.inbox.front()?;
        let n = usize::from(*n);
        buf.get_mut(..n)?.copy_from_slice(&data[..n]);
        let r = (*iface, *g, n);
        self.inbox.pop();
        Some(r)
    }
    fn out_full(&self) -> bool {
        self.out.len >= FIXED_OUT
    }
    fn push_out(&mut self, iface: IfaceId, g: &Group, payload: &[u8]) -> Option<()> {
        if GROUP_HEADER + payload.len() > GROUP_SLOT {
            return None;
        }
        let (s, _) = self.out.push();
        let n = write_group(&mut s.3, g, payload)?;
        s.0 = iface;
        s.2 = n as u16;
        Some(())
    }
    fn pop_out(&mut self, buf: &mut [u8]) -> Option<(IfaceId, usize)> {
        let (iface, _, n, data) = self.out.front()?;
        let n = usize::from(*n);
        buf.get_mut(..n)?.copy_from_slice(&data[..n]);
        let r = (*iface, n);
        self.out.pop();
        Some(r)
    }
}

/// Something the application should know about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A valid announce with a new address or a higher sequence number.
    AnnounceHeard {
        /// The announced destination.
        address: Address,
        /// Its application name hash.
        name_hash: NameHash,
        /// Where it came from.
        iface: IfaceId,
        /// Who sent it.
        peer: PeerId,
    },
    /// A handshake completed (either side). See [`Node::session_info`].
    SessionUp(SessionId),
    /// The session's path died; it is moving to another one (the initiator re-routes, the
    /// responder waits, for up to [`NodeConfig::repair_ms`]). Streams stay open.
    PathRepairing(SessionId),
    /// The session works again, on a new path or the old one.
    PathRepaired(SessionId),
    /// The peer told us how it may be reached directly: see
    /// [`Node::path_hint`] and [`Node::punch_packet`].
    PathHint(SessionId),
    /// The session is gone; the handle is now invalid.
    SessionClosed(SessionId, CloseReason),
    /// The peer opened a stream.
    StreamOpened(SessionId, u64),
    /// Some stream of the session has data or a FIN to read (see module docs).
    StreamReadable(SessionId),
    /// Datagrams are waiting: [`Node::recv_datagram`] until `None`.
    Datagram(SessionId),
    /// Group values are waiting: [`Node::recv_group`] until `None`.
    Group,
    /// A message from the peer started arriving and isn't complete yet; [`Event::Message`] or
    /// [`Event::MessageDropped`] follows, unless [`Node::refuse_message`] gives up on it now.
    /// Not raised for a message already complete when first seen.
    MessageStarted {
        /// The session.
        session: SessionId,
        /// The message's stream.
        stream: u64,
        /// Bytes received so far (up to the highest offset seen).
        len_so_far: u64,
    },
    /// A message arrived complete: [`Node::read_message`] it (it holds a stream slot, and so
    /// the peer's message credit, until read or refused).
    Message {
        /// The session.
        session: SessionId,
        /// The message's stream.
        stream: u64,
        /// Its length in bytes.
        len: u64,
    },
    /// The peer abandoned a message before it was complete (its deadline passed, typically);
    /// whatever had arrived is gone.
    MessageDropped {
        /// The session.
        session: SessionId,
        /// The message's stream.
        stream: u64,
        /// The peer's code ([`stream::reset_code::EXPIRED`] for a deadline).
        error_code: u64,
    },
    /// The peer reset its direction of a bidirectional stream: unread data is gone and reads
    /// fail with [`StreamError::Reset`].
    StreamReset {
        /// The session.
        session: SessionId,
        /// The stream.
        stream: u64,
        /// The peer's code.
        error_code: u64,
    },
}

/// Who a session is with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionInfo {
    /// We sent the initiation.
    pub initiator: bool,
    /// The handshake has completed.
    pub established: bool,
    /// Initiator: the destination we connected to. Responder: our destination they reached.
    pub address: Address,
    /// Responder only: the initiator's static X25519 key (authenticated by the handshake).
    pub peer_static: Option<[u8; 32]>,
    /// Responder only, suites 5 and 7: the initiator's post-quantum ID, authenticated by ML-KEM.
    /// An app that knows its peers' IDs checks this as well as
    /// `peer_static`: a quantum attacker could forge the X25519 part alone.
    pub peer_pq: Option<crate::identity::PqId>,
    /// Current interface and peer (follows roaming).
    pub iface: IfaceId,
    /// Current peer.
    pub peer: PeerId,
}

/// Trace answers a relay sends per second at most.
pub const TRACE_ANSWERS_PER_S: u8 = 10;
/// Own trace packets waiting to be sent.
const TRACE_OUT: usize = 2;
/// Trace probes remembered, with their answers.
const TRACE_SLOTS: usize = 4;
/// Longest trace packet: a reply with an 8-byte link ID.
const TRACE_PKT_MAX: usize = 1 + MAX_LINK_ID_LEN + TRACE_PROBE_LEN + 4;

#[derive(Debug, Clone, Copy)]
struct TraceOut {
    len: u8,
    iface: IfaceId,
    peer: PeerId,
    buf: [u8; TRACE_PKT_MAX],
}

impl TraceOut {
    const EMPTY: Self = TraceOut {
        len: 0,
        iface: 0,
        peer: 0,
        buf: [0; TRACE_PKT_MAX],
    };
}

#[derive(Debug, Clone, Copy)]
struct TraceSlot {
    probe: u32,
    session: ZeroOpt<SessionId>,
    answer: ZeroOpt<TraceHop>,
}

impl TraceSlot {
    const EMPTY: Self = TraceSlot {
        probe: 0,
        session: ZeroOpt::NONE,
        answer: ZeroOpt::NONE,
    };
}

/// One answer to a trace probe ([`Node::trace`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceHop {
    /// The session's far end answered (else a relay on the path).
    pub destination: bool,
    /// Rate of the answering node's link onward, bits/s (`u64::MAX`: unknown).
    pub rate_bps: u64,
    /// That link's cost.
    pub cost: u8,
    /// Queue delay there, ms.
    pub queue_ms: u8,
}

/// Command errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The address isn't in the announce table.
    UnknownDestination,
    /// No such local destination.
    UnknownLocalDestination,
    /// No such session (closed, or never existed).
    UnknownSession,
    /// The session's handshake hasn't completed yet.
    NotEstablished,
    /// A fixed table is full.
    NoSlot,
    /// The transport factory refused.
    OutOfMemory,
    /// App data longer than [`MAX_APP_DATA`].
    AppDataTooLarge,
    /// The announced key can't be used for a handshake.
    InvalidKey,
    /// A stream call failed.
    Stream(StreamError),
    /// A datagram call failed.
    Datagram(DatagramError),
    /// No known route carries the requested minimum rate.
    NoRouteForRate,
    /// The first hop's MTU can't carry a handshake initiation.
    PathMtuTooSmall,
    /// An area certificate that isn't for this node, is invalid or expired, or a node built
    /// without the `relay` feature.
    InvalidCert,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::UnknownDestination => f.write_str("destination not heard (no announce)"),
            Error::UnknownLocalDestination => f.write_str("no such local destination"),
            Error::UnknownSession => f.write_str("no such session"),
            Error::NotEstablished => f.write_str("session not established yet"),
            Error::NoSlot => f.write_str("table full"),
            Error::NoRouteForRate => f.write_str("no route carries the requested rate"),
            Error::PathMtuTooSmall => f.write_str("path MTU too small for a handshake"),
            Error::InvalidCert => f.write_str("area certificate not usable here"),
            Error::OutOfMemory => f.write_str("cannot allocate a transport"),
            Error::AppDataTooLarge => f.write_str("announce app data too large"),
            Error::InvalidKey => f.write_str("announced key unusable"),
            Error::Stream(e) => write!(f, "stream: {e:?}"),
            Error::Datagram(e) => write!(f, "datagram: {e:?}"),
        }
    }
}

/// Counters of dropped input, for tests and diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeStats {
    /// Packets dropped: malformed, unsupported, unknown link ID, failed authentication,
    /// handshakes for other destinations, and so on.
    pub packets_dropped: u64,
    /// Group values of joined groups dropped because [`GROUP_IN`] were waiting.
    pub group_values_dropped: u64,
    /// Handshake initiations refused by the rate limiter.
    pub handshakes_rate_limited: u64,
    /// Announce events dropped because the queue was full.
    pub events_dropped: u64,
    /// Announces sent on for others (one per interface).
    pub announces_relayed: u64,
    /// Path requests sent on for others (one per interface).
    pub requests_relayed: u64,
    /// Path requests answered from the path table or by re-announcing.
    pub requests_answered: u64,
    /// Relay work dropped because a fixed queue was full.
    pub relay_queue_full: u64,
    /// Relayed packets dropped over an interface's relay budget.
    pub relay_dropped: u64,
    /// Packets forwarded for relayed sessions (handshakes and data).
    pub packets_relayed: u64,
    /// Initiations this node refused to relay (a `path refused` went back).
    pub relay_refused: u64,
    /// Re-route initiations sent.
    pub reroutes_sent: u64,
    /// Re-routes accepted as responder.
    pub reroutes_accepted: u64,
    /// Repairs finished by a re-route as initiator.
    pub reroutes_done: u64,
    /// New peer addresses seen on a session (Q3).
    pub path_candidates: u64,
    /// Sessions moved to a new peer address after validating it.
    pub paths_validated: u64,
    /// Valid hole punches received (Q7).
    pub punches_received: u64,
    /// Secondary paths taken into use.
    pub paths_added: u64,
    /// Secondary paths that took over after the primary path failed.
    pub paths_promoted: u64,
    /// Initiations whose early data the receiver delivered.
    pub early_accepted: u64,
    /// Initiations whose early data the receiver declined.
    pub early_refused: u64,
    /// Neighbours that stopped answering liveness probes, each
    /// reported as [`Node::neighbour_lost`].
    pub neighbours_lost: u64,
    /// Announces, path requests and initiations dropped or refused for leaving their area
    /// (ordinary announces on a backbone interface, for instance).
    pub scope_dropped: u64,
    /// `kin.area` announces rejected: bad, expired or mismatched certificate.
    pub area_rejected: u64,
    /// Announces with a newer sequence that didn't continue the destination's hash chain
    /// (forged, or a token too far ahead).
    pub chain_refused: u64,
    /// Signed inter-area path segments rejected (forged, expired, wrong area key, or
    /// out-of-policy).
    pub path_seg_rejected: u64,
    /// Initiations forwarded along a verified sender-chosen signed path segment.
    pub path_seg_routed: u64,
}

impl NodeStats {
    const ZERO: Self = NodeStats {
        packets_dropped: 0,
        group_values_dropped: 0,
        handshakes_rate_limited: 0,
        events_dropped: 0,
        announces_relayed: 0,
        requests_relayed: 0,
        requests_answered: 0,
        relay_queue_full: 0,
        relay_dropped: 0,
        packets_relayed: 0,
        relay_refused: 0,
        reroutes_sent: 0,
        reroutes_accepted: 0,
        reroutes_done: 0,
        path_candidates: 0,
        paths_validated: 0,
        punches_received: 0,
        paths_added: 0,
        paths_promoted: 0,
        early_accepted: 0,
        early_refused: 0,
        neighbours_lost: 0,
        scope_dropped: 0,
        area_rejected: 0,
        chain_refused: 0,
        path_seg_rejected: 0,
        path_seg_routed: 0,
    };
}

// ---------------------------------------------------------------------------------------------
// Internal state
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
struct LocalDest {
    name_hash: NameHash,
    address: Address,
    last_seq: u64,
    announce_pending: bool,
    app_data: [u8; MAX_APP_DATA],
    app_len: usize,
    /// When a path request last made us re-announce.
    requested: Option<Instant>,
    /// The peer whose path request is answered next, directly: it may not be among the peers
    /// a broadcast reaches (a client that only knows this node's address).
    answer_to: Option<(IfaceId, PeerId)>,
    /// Announced as global.
    global: bool,
    /// Interfaces still to send the pending announce on, when it can't be a broadcast (a node
    /// with backbone interfaces keeps it off them).
    scoped: u16,
    /// This destination's announce hash chain for the current epoch
    /// ([`NodeConfig::announce_chain`]), built at its first chained announce.
    #[cfg(all(feature = "pq", feature = "alloc"))]
    chain: Option<alloc::boxed::Box<crate::chain::AnnounceChain>>,
}

/// The next announce sequence after `last` at time `base` (`announce_epoch + now`): strictly
/// increasing, and for a chained destination ([`NodeConfig::announce_chain`]) a multiple of
/// [`crate::chain::CHAIN_SLOT_MS`], at least the current slot.
fn next_sequence(last: u64, base: u64, chained: bool) -> u64 {
    let seq = if chained {
        let slot = crate::chain::CHAIN_SLOT_MS;
        let after = last.saturating_add(1).div_ceil(slot).saturating_mul(slot);
        after.max(base / slot * slot)
    } else {
        last.saturating_add(1).max(base)
    };
    seq.min(MAX_ANNOUNCE_SEQUENCE)
}

/// Which path table an announce lives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tbl {
    /// Destinations.
    Main,
    /// `kin.area` announces heard inside an area.
    Local,
    /// `kin.area` announces heard on the backbone.
    Backbone,
}

/// The area this node is in, from the nearest `kin.area` announce (or its own certificate).
#[derive(Debug, Clone, Copy)]
struct MyArea {
    id: AreaId,
    /// The area hash its `kin.area` announce carries ([`crate::area::AREA_FLAG_PQ`]).
    pq_hash: Option<[u8; 32]>,
    /// Path cost to the nearest of its boundaries heard.
    cost: u64,
    heard: Instant,
}

/// A boundary's own area: its certificate and `kin.area` announce.
#[derive(Debug, Clone, Copy)]
struct OwnArea {
    id: AreaId,
    /// Ed25519 area owner public key from our [`AreaCert`] (verified against signed path hops).
    area_key: crate::identity::PublicKey,
    /// The area hash of the area's post-quantum certificate ([`Node::set_area_pq`]).
    pq_hash: Option<[u8; 32]>,
    /// Local transit policy enforced on incoming signed path segments.
    policy: TransitPolicy,
    app: [u8; MAX_AREA_APP],
    app_len: usize,
    address: Address,
    seq: u64,
    pending: bool,
    /// Interfaces still to send this area announce on when at least one backbone interface
    /// filters it out via [`IfaceParams::prefix_depth`].
    scoped: u16,
    /// A backbone neighbour to send it to once, directly (a boundary that just became our
    /// neighbour, e.g. over a direct IP link:
    unicast: Option<(IfaceId, PeerId)>,
    next: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FwdKind {
    Announce(Address, Tbl),
    Request {
        dest: Address,
        id: [u8; REQUEST_ID_LEN],
        hops: u8,
    },
}

/// Relay work waiting for its random delay: sent once on each interface in `mask`.
#[derive(Debug, Clone, Copy)]
struct Forward {
    kind: FwdKind,
    due: Instant,
    mask: u16,
    /// Where it came from (not sent back there).
    from: Option<(IfaceId, PeerId)>,
    /// Our own path request: one `Dest::Broadcast`.
    broadcast: bool,
    /// Waited for an interface's announce budget: competes (fewest hops first) whenever a
    /// budget has room, `due` being only the wake-up time.
    held: bool,
}

/// A path request a relay passed on: the announce goes back to `from` when it shows up.
#[derive(Debug, Clone, Copy)]
struct PendingRequest {
    dest: Address,
    iface: IfaceId,
    peer: PeerId,
    created: Instant,
}

/// What a handshake token bucket limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Limited {
    Hop(IfaceId, PeerId),
    /// The first 8 bytes of the initiator's static key: forging another initiator's
    /// bucket would take 2^64 key generations.
    Initiator(u64),
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    key: Limited,
    /// Thousandths of a token.
    milli: u64,
    last: Instant,
}

// Not boxed: the node lives in a zeroed static on boards without an allocator.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum Phase<const W: usize> {
    /// Initiator waiting for the peer's signed ML-KEM-768 key record (cache miss). Encoded
    /// `TransportParams` are kept in `Slot::hs_buf[..hs_len]`.
    #[cfg(feature = "pq")]
    FetchingKem {
        peer_pk: crate::identity::PublicKey,
        rs: [u8; 32],
        name_hash: NameHash,
        area: Option<[u8; AREA_ID_LEN]>,
        min_rate: u64,
        suite: Suite,
    },
    Initiating {
        hs: Initiator,
        next_retx: Instant,
        tries: u8,
    },
    Established(Session<W>),
}

const EV_OPENED: u8 = 1;
const EV_READABLE: u8 = 2;
const EV_DGRAM: u8 = 4;
const EV_STREAM: u8 = 8;

#[derive(Debug)]
struct Slot<T, const W: usize> {
    phase: Phase<W>,
    transport: T,
    local_link_id: LinkId,
    initiator: bool,
    address: Address,
    peer_static: Option<[u8; 32]>,
    #[cfg(feature = "pq")]
    peer_pq: Option<crate::identity::PqId>,
    iface: IfaceId,
    peer: PeerId,
    peer_max_packet: usize,
    /// The neighbour this session's packets go to was reported lost
    /// ([`Node::neighbour_lost`]): repair (or close) as on [`CloseReason::PathLost`].
    hop_lost: bool,
    /// A second path in use, and which path sends next.
    extra: Option<Extra>,
    next_path: u8,
    /// When something last arrived over the first path, `(iface, peer)`.
    primary_recv: Instant,
    /// Since when the transport has the first path suspect while a second exists.
    primary_suspect: Option<Instant>,
    last_recv: Instant,
    last_send: Instant,
    /// Stored handshake packet (our initiation, or our response until the initiator is
    /// confirmed) and whether to (re)send it.
    hs_buf: [u8; HS_BUF],
    hs_len: usize,
    hs_tx: bool,
    /// When non-zero, send `hs_buf[..hs_len]` as `HandshakeFrag` packets with this body chunk
    /// size (small-MTU PQ handshake).
    frag_chunk: u16,
    /// Next fragment index to transmit when `frag_chunk > 0`.
    frag_next: u8,
    /// Initiator: peer's signed announce set `ANNOUNCE_CAP_PQ_REQUIRED` (forbid classical
    /// fallback on `PathRefused(TooBig)`).
    pq_required: bool,
    /// Initiator: cached route metadata for classical fallback / PQ frag retry on `TooBig`.
    init_rs: [u8; 32],
    init_name_hash: NameHash,
    init_area: Option<[u8; AREA_ID_LEN]>,
    init_min_rate: u64,
    /// Send `hs_buf` to `extra`'s `(iface, peer)` instead of `(iface, peer)` (an add-path
    /// re-route response).
    hs_extra: bool,
    /// Responder: the initiation's ephemeral key, to recognise retransmissions.
    init_e: [u8; 32],
    /// Responder: an authenticated data packet arrived, so the response got through.
    confirmed: bool,
    /// Responder: the label the peer's data actually arrives with when a relay got our link ID
    /// wrong (the response's clear-text forward label was corrupted on the way); see
    /// [`Node::on_data`].
    alias: Option<LinkId>,
    up_pending: bool,
    ev: u8,
    closed: Option<CloseReason>,
    /// The peer's last activity ([`SessionTransport::last_active_recv`]) we sent a silence
    /// probe for, so one silence costs one PING.
    probed: Option<Instant>,
    /// The path is at least [`SLOW_IFACE_BPS`] (both directions' bottleneck known from the
    /// handshake): only such paths get [`CloseReason::PathLost`] and silence probes. On slow
    /// links seconds of silence are normal and probes cost airtime; the idle timeout applies.
    fast_path: bool,
    /// At least one hop on the path recovers frames per hop (`arq=on`).
    path_arq: bool,
    /// Key for re-routes: HKDF of the handshake hash.
    reroute_key: [u8; 32],
    /// Re-route counter: the last one sent (initiator) or accepted (responder).
    reroute_ctr: u32,
    /// Since when the path is lost and the session is being repaired.
    repair: Option<Instant>,
    /// Initiator: when to try (another) re-route.
    repair_retry: Instant,
    /// Handshake, keepalive and idle timers for this path's rate.
    timers: Timers,
    /// Initiator: send a re-route as soon as there is a route.
    reroute_due: bool,
    /// Initiator: a re-route was sent and its response hasn't been applied.
    reroute_wait: bool,
    /// Initiator: send an add-path re-route for a second relayed path.
    add_path_due: bool,
    /// Initiator: an add-path re-route was sent and its response hasn't arrived yet.
    add_path_wait: bool,
    /// Initiator: add-path attempts made on this session, and earliest time for the next one.
    add_path_tries: u8,
    add_path_at: Instant,
    /// Events to raise: [`REPAIR_EV_START`], [`REPAIR_EV_DONE`].
    repair_ev: u8,
    /// A new address the peer's packets come from, not yet validated.
    cand: Option<Candidate>,
    /// The peer's own link ID and public address, from its PATH_HINT (Q7).
    peer_link: Option<LinkId>,
    peer_public: [u8; PUBLIC_ADDR_MAX],
    peer_public_len: u8,
    hint_ev: bool,
    /// Hole punching started (a punch made or received): a new address may be the peer's
    /// direct one, to reach with its own link ID.
    punched: bool,
    /// PATH_HINTs still to send, and when the next one goes.
    hint_sends: u8,
    hint_at: Instant,
}

/// Longest public address a driver hands to [`Node::set_public_address`].
pub const PUBLIC_ADDR_MAX: usize = 19;
/// PATH_HINTs sent per session when our public address becomes known or changes.
const HINT_SENDS: u8 = 3;

/// A path the peer seems to have moved to: authenticated packets arrived from it, but the
/// session moves only once the peer acknowledges a probe sent there (it is really there, not
/// just someone replaying or re-addressing its packets). Until then at most
/// [`AMPLIFICATION`]× what arrived from it is sent to it.
/// A session's second path.
#[derive(Debug, Clone, Copy)]
struct Extra {
    iface: IfaceId,
    peer: PeerId,
    /// Its path in the transport.
    tp: u8,
    /// Send label for a relayed second path (distinct from the session's primary label);
    /// `None` for a direct second path (uses the session's own send label).
    label: Option<LinkId>,
    /// When something last arrived over it.
    last_recv: Instant,
    /// Since when the transport has it suspect.
    suspect_since: Option<Instant>,
}

#[derive(Debug, Clone, Copy)]
struct Candidate {
    iface: IfaceId,
    peer: PeerId,
    /// Bytes received from / sent to the address.
    recv: usize,
    sent: usize,
    /// The packet number of the last probe, and when to send another.
    probe_pn: Option<u64>,
    probe_at: Instant,
    tries: u8,
    /// When it was first heard from.
    seen: Instant,
    /// Send label to use towards it: the peer's own link ID for a direct path found by
    /// hole punching (Q7); `None`: the session's.
    label: Option<LinkId>,
}

/// Anti-amplification limit for an unvalidated address (Q3).
const AMPLIFICATION: usize = 3;
/// Probes to a candidate address before giving up on it.
const CANDIDATE_TRIES: u8 = 4;

const REPAIR_EV_START: u8 = 1;
const REPAIR_EV_DONE: u8 = 2;

/// The hole-punching token of a session (Q7): both ends derive it from the handshake.
fn punch_token(key: &[u8; 32]) -> [u8; PUNCH_TOKEN_LEN] {
    let mut t = [0u8; PUNCH_TOKEN_LEN];
    t.copy_from_slice(&hmac_blake2s(key, &[b"punch"])[..PUNCH_TOKEN_LEN]);
    t
}

/// The key a session's re-routes and hole-punching tokens are authenticated with, from the
/// handshake's secret `path_key` (never from the public handshake hash).
fn reroute_key(path_key: &[u8; 32]) -> [u8; 32] {
    hkdf2(path_key, b"kin reroute").0
}

/// The token naming a session in its re-route number `ctr`: new each time (Q4), so two repairs
/// can't be linked by it.
fn reroute_token(key: &[u8; 32], ctr: u32) -> [u8; 8] {
    let h = hmac_blake2s(key, &[b"token", &ctr.to_le_bytes()]);
    let mut t = [0u8; 8];
    t.copy_from_slice(&h[..8]);
    t
}

/// The MAC of a re-route initiation (`kind` = "init") or response ("resp").
fn reroute_mac(key: &[u8; 32], kind: &[u8], dest: &[u8; 16], ctr: u32) -> [u8; 16] {
    let h = hmac_blake2s(key, &[kind, dest, &ctr.to_le_bytes()]);
    let mut m = [0u8; 16];
    m.copy_from_slice(&h[..16]);
    m
}

/// Whether an area announce for `area` may cross a backbone interface with `prefix_depth`.
/// `prefix_depth == 0` disables filtering (M5 flat areas and all hierarchical depths pass).
fn area_allowed_on_iface(area: &[u8; AREA_ID_LEN], prefix_depth: u8) -> bool {
    if prefix_depth == 0 {
        return true;
    }
    Location::from_area_id(&AreaId(*area)).is_some_and(|l| l.depth <= prefix_depth)
}

/// Which of `ifaces` a relayed announce in entry `e` (heard on `in_iface`, in area `zone`)
/// goes out on, under the per-destination forwarding interval when `limited`; records the
/// sequence as forwarded. `None`: nowhere.
fn fwd_mask<const C: usize>(
    e: &mut AnnounceEntry<C>,
    ifaces: &[IfaceParams],
    in_iface: IfaceId,
    zone: u8,
    limited: bool,
) -> Option<(u16, Route)> {
    if e.hops >= MAX_HOPS || e.app_data().is_none() {
        return None;
    }
    let mut mask = 0u16;
    let (mut fast, mut slow) = (false, false);
    for (i, p) in ifaces.iter().enumerate() {
        if !p.relay || p.area != zone || (i == usize::from(in_iface) && p.shared) {
            continue;
        }
        if zone == AREA_BACKBONE
            && let Some(a) = e.area()
            && !area_allowed_on_iface(&a, p.prefix_depth)
        {
            continue;
        }
        let is_slow = crate::wire::rate::decode(p.rate) < SLOW_IFACE_BPS;
        let (last, every) = if is_slow {
            (e.fwd_slow, SLOW_FORWARD_INTERVAL_MS)
        } else {
            (e.fwd_fast, FORWARD_INTERVAL_MS)
        };
        // Sequence numbers are the origin's clock in ms, so "the first sequence of each
        // `every`-long window" is the same choice at every relay: a node never gets a newer
        // sequence only along a long path because the short path's relay skipped it.
        if limited && last.is_some_and(|l| e.sequence / every.max(1) <= l / every.max(1)) {
            continue;
        }
        mask |= 1 << i;
        if is_slow {
            slow = true;
        } else {
            fast = true;
        }
    }
    if mask == 0 {
        return None;
    }
    if fast {
        e.fwd_fast = Some(e.sequence);
    }
    if slow {
        e.fwd_slow = Some(e.sequence);
    }
    Some((mask, e.route()))
}

/// How far DHT envelopes may run ahead of an interface's 2 % announce budget
/// ([`Policer::take_ahead`]): [`ENVELOPE_DEBT_S`] of it. A lookup's replies (a few KB) then
/// cross a slow link at its line rate, and the announces behind wait; averaged over that time
/// the budget holds.
fn envelope_debt(b: &Policer) -> usize {
    (b.bps() / 8).saturating_mul(ENVELOPE_DEBT_S) as usize
}

/// [`envelope_debt`]'s window, in seconds.
const ENVELOPE_DEBT_S: u64 = 60;

/// Rebuilds a relayed announce from entry `e` for interface `iface`: its length and the peer
/// not to send it to (split horizon: never back to our own next hop towards it).
/// `Err(true)`: the entry is gone; `Err(false)`: it can't be written.
fn fwd_write<const C: usize>(
    e: Option<&AnnounceEntry<C>>,
    iface: IfaceId,
    iface_arq: bool,
    buf: &mut [u8],
) -> Result<(usize, Option<PeerId>), bool> {
    let e = e.ok_or(true)?;
    let except = (e.iface == iface).then_some(e.peer);
    let mut m = e.route().metric();
    m.arq |= iface_arq;
    e.write_packet(buf, &m)
        .map(|len| (len, except))
        .ok_or(false)
}

/// Lock-free `no_std` cache for [`Node::poll_timeout`]: all-zero when uncached so [`NodeSlot`]
/// stays in `.bss`. Zero-sized on targets without 64-bit atomics (e.g. Cortex-M0+).
struct TimeoutCache {
    #[cfg(target_has_atomic = "64")]
    val: core::sync::atomic::AtomicU64,
}

impl TimeoutCache {
    #[cfg(target_has_atomic = "64")]
    const UNCACHED: u64 = 0;
    #[cfg(target_has_atomic = "64")]
    const NONE: u64 = 1;

    const fn empty() -> Self {
        Self {
            #[cfg(target_has_atomic = "64")]
            val: core::sync::atomic::AtomicU64::new(Self::UNCACHED),
        }
    }

    #[inline]
    fn get(&self) -> Option<Option<Instant>> {
        #[cfg(target_has_atomic = "64")]
        {
            match self.val.load(core::sync::atomic::Ordering::Relaxed) {
                Self::UNCACHED => None,
                Self::NONE => Some(None),
                v => Some(Some(Instant(v - 2))),
            }
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            None
        }
    }

    #[inline]
    fn set(&self, t: Option<Instant>) {
        #[cfg(target_has_atomic = "64")]
        {
            let encoded = match t {
                None => Self::NONE,
                Some(Instant(us)) if us <= u64::MAX - 2 => us + 2,
                Some(_) => Self::UNCACHED,
            };
            self.val
                .store(encoded, core::sync::atomic::Ordering::Relaxed);
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            let _ = t;
        }
    }

    #[inline]
    fn clear(&self) {
        #[cfg(target_has_atomic = "64")]
        self.val
            .store(Self::UNCACHED, core::sync::atomic::Ordering::Relaxed);
    }
}

/// The node. See the module docs; [`StdNode`] (feature `alloc`) is the PC configuration.
pub struct Node<
    F: TransportFactory,
    G: Rng,
    const W: usize,
    const S: usize,
    const D: usize,
    const A: usize,
> {
    cfg: NodeConfig,
    identity: ZeroOpt<Identity>,
    x_secret: [u8; 32],
    x_pub: [u8; 32],
    rng: G,
    factory: F,
    dests: [ZeroOpt<LocalDest>; D],
    announces: AnnounceTable<A>,
    /// Our area, all builds: global announces carry its ID.
    my_area: ZeroOpt<MyArea>,
    /// Our certificate when we are a boundary (`relay` feature).
    own_area: [ZeroOpt<OwnArea>; OWN_AREA_SLOTS],
    /// Backbone path table: boundaries' `kin.area` announces, routes per area ID.
    bb_areas: AnnounceTable<BB_AREA_SLOTS, MAX_AREA_APP>,
    /// Verified signed inter-area path segments offered for sender path selection
    /// (`alloc` + `relay` only, 0 B on endpoint MCUs).
    #[cfg(feature = "alloc")]
    path_segs: alloc::vec::Vec<PathSegment>,
    /// `kin.area` announces heard inside our area(s), relayed there.
    local_areas: AnnounceTable<LOCAL_AREA_SLOTS, MAX_AREA_APP>,
    slots: [ZeroOpt<Slot<F::Transport, W>>; S],
    /// Indices of occupied entries in `slots`, dense in `0..n_active_slots`.
    active_slots: [u16; S],
    n_active_slots: usize,
    generations: [u16; S],
    limiter: [ZeroOpt<Bucket>; LIMITER_SLOTS],
    queue: [ZeroOpt<Event>; EVENT_QUEUE],
    queue_head: usize,
    queue_len: usize,
    rr: usize,
    stats: NodeStats,
    /// Our address as a neighbour sees it (opaque, from the driver), for PATH_HINTs (Q7).
    public_addr: [u8; PUBLIC_ADDR_MAX],
    public_len: usize,
    ifaces: [IfaceParams; MAX_NODE_IFACES],
    // A UDP socket can serve both a broadcast LAN and unicast peers on
    // different ports. Track exceptions by the driver's bounded peer IDs.
    #[cfg(feature = "std")]
    off_segment: alloc::collections::BTreeSet<(IfaceId, PeerId)>,
    iface_count: usize,
    fwd: [ZeroOpt<Forward>; FWD_SLOTS],
    recent: [[u8; REQUEST_ID_LEN]; RECENT_REQUESTS],
    recent_next: usize,
    pending: [ZeroOpt<PendingRequest>; PENDING_REQUESTS],
    answers: [ZeroOpt<(Address, IfaceId, PeerId)>; ANSWER_SLOTS],
    asked: [ZeroOpt<(Address, Instant)>; ASKED_SLOTS],
    next_expiry: Instant,
    next_hop_check: Instant,
    /// Neighbour liveness probes, and when its watched set was
    /// last refreshed.
    live: liveness::Liveness,
    live_refresh: Instant,
    /// A reserved hop packet to send to this neighbour ([`NodeConfig::grease`]).
    grease_hop: ZeroOpt<(IfaceId, PeerId, u64)>,
    /// When [`Node::neighbour_lost`] last re-announced (`None`: never).
    lost_announce: ZeroOpt<Instant>,
    /// When a boundary last asked its area for a destination it never heard, for an
    /// initiation from the backbone (`None`: never).
    bb_ask: ZeroOpt<Instant>,
    labels: LabelTable<RELAY_LABELS>,
    /// Relay budget per interface (relayed session packets): the cap, or the guaranteed
    /// share.
    policers: [Policer; RELAY_IFACES],
    /// [`RelayPolicy::Share`] interfaces: everything sent, at the link rate (the idle part
    /// relayed sessions may use).
    link_budget: [Policer; RELAY_IFACES],
    /// [`RelayPolicy::Share`] with a share of 1–99 %: our own session data's guaranteed part.
    own_budget: [Policer; RELAY_IFACES],
    /// Own session data held back by `own_budget`/`link_budget`, per interface: when to try
    /// again (the held sessions' timers wait for it too, or they'd be due over and over).
    own_hold: [ZeroOpt<Instant>; RELAY_IFACES],
    /// Set when [`Self::poll_transmit`]'s control scans (hop recovery, liveness, announces,
    /// traces, relay queues, re-routes, handshakes) found nothing to send at this instant; any
    /// other mutating call clears it. A driver filling a batch calls `poll_transmit` many times
    /// with one `now`, and then only the first call scans.
    ctl_idle: Option<Instant>,
    /// Groups joined ([`Self::join_group`]), group values received for them and our own to send.
    groups: Groups,
    /// Cached result of [`Self::poll_timeout`], cleared whenever node state changes.
    timeout_cache: TimeoutCache,
    /// Bumped when a session is established or removed ([`Self::sessions_version`]).
    sessions_version: u64,
    /// [`Self::poll_transmit_unsealed`] in progress: session data is left unsealed and its
    /// [`SealJob`] put in `unsealed`.
    #[cfg(feature = "alloc")]
    defer_seal: bool,
    #[cfg(feature = "alloc")]
    unsealed: Option<crate::session::SealJob>,
    /// Relayed packets waiting for their interface's budget.
    rqueue: RelayQueue<QUEUE_PACKETS>,
    /// Hop recovery on `arq=on` interfaces.
    arq: arq::Arq,
    /// Trace packets of our own to send (requests, and answers as a session's far end).
    trace_out: [TraceOut; TRACE_OUT],
    /// Our trace probes and their answers.
    traces: [TraceSlot; TRACE_SLOTS],
    trace_next: usize,
    /// Trace answers left this second as a relay, and when the second started.
    trace_budget: (u8, Instant),
    /// Per interface: when we last sent our own session data (idle capacity is lent to
    /// relayed sessions only after a link-bucket window without any).
    own_last: [ZeroOpt<Instant>; RELAY_IFACES],
    /// Per interface: when its queue's head may go.
    queue_wake: [ZeroOpt<Instant>; RELAY_IFACES],
    /// Relayed announce / path request budget per interface (slow interfaces only); also
    /// type-5 envelopes.
    ann_budget: [Policer; RELAY_IFACES],
    /// Unix time (ms) minus our clock (ms), once known ([`Node::set_unix_time`]).
    unix_offset: ZeroOpt<i64>,
    /// No early data accepted before this Unix time (ms): one window after we learn the time.
    early_open: u64,
    /// Accepted early data: the initiation's ephemeral key (first 8 bytes) and when to forget it.
    early_seen: [ZeroOpt<([u8; 8], u64)>; EARLY_FILTER],
    /// Relay-side pending table for on-demand `KemRequest` / `KemReply` forwarding.
    kem_relay: pq::KemRelayTable,
    /// Post-quantum keypair, peer key cache, and fragment reassembly (zero-sized without `pq`).
    #[cfg_attr(not(feature = "pq"), allow(dead_code))]
    pq: pq::PqState,
    /// The DHT node of a boundary.
    #[cfg(feature = "dht")]
    bnd: Option<alloc::boxed::Box<boundary::Boundary>>,
    /// Settings for it, kept across [`Self::set_area_cert`] calls.
    #[cfg(feature = "dht")]
    dht_setup: boundary::Setup,
}

/// Static storage for a [`Node`] that stays in `.bss` and is initialized in place without
/// building the node on the stack (for microcontrollers).
///
/// Put it in a `static_cell::ConstStaticCell`, take a `&'static mut NodeSlot`, and call
/// [`NodeSlot::init`]: the ~75 KiB node never touches the stack at boot, and every field of
/// [`NodeSlot::new`] is all-zero so the static stays in `.bss` rather than `.data`.
pub struct NodeSlot<
    F: TransportFactory,
    G: Rng,
    const W: usize,
    const S: usize,
    const D: usize,
    const A: usize,
> {
    ready: bool,
    node: Node<F, G, W, S, D, A>,
}

impl<F: TransportFactory, G: Rng, const W: usize, const S: usize, const D: usize, const A: usize>
    core::fmt::Debug for NodeSlot<F, G, W, S, D, A>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeSlot")
            .field("ready", &self.ready)
            .finish_non_exhaustive()
    }
}

impl<F: TransportFactory, G: Rng, const W: usize, const S: usize, const D: usize, const A: usize>
    NodeSlot<F, G, W, S, D, A>
{
    /// An empty slot suitable for a `static` in `.bss`. Pass all-zero placeholder `rng` and
    /// `factory` values so the static contains no non-zero bytes; [`Self::init`] installs the
    /// real `rng`, `identity` and `cfg`.
    pub const fn new(rng: G, factory: F) -> Self {
        NodeSlot {
            ready: false,
            node: Node::empty(rng, factory),
        }
    }

    /// Initializes the node in place and returns a mutable reference to it.
    ///
    /// # Panics
    /// If already initialized, or if `cfg.link_id_len` isn't 1–8, `cfg.link_id_shard` is
    /// invalid, or `S` exceeds 65535.
    pub fn init(
        &mut self,
        identity: Identity,
        rng: G,
        cfg: NodeConfig,
    ) -> &mut Node<F, G, W, S, D, A> {
        assert!(!self.ready, "NodeSlot::init called twice");
        self.node.rng = rng;
        self.node.setup(identity, cfg);
        self.ready = true;
        &mut self.node
    }
}

impl<F: TransportFactory, G: Rng, const W: usize, const S: usize, const D: usize, const A: usize>
    core::fmt::Debug for Node<F, G, W, S, D, A>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Node")
            .field("identity", &self.identity)
            .field("sessions", &self.slots.iter().flatten().count())
            .field("announces", &self.announces.len())
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl<F: TransportFactory, G: Rng, const W: usize, const S: usize, const D: usize, const A: usize>
    Drop for Node<F, G, W, S, D, A>
{
    fn drop(&mut self) {
        zeroize(&mut self.x_secret);
    }
}

fn params_of(tp: &TransportParams<'_>) -> Params {
    Params {
        initial_max_data: tp.initial_max_data.unwrap_or(0),
        initial_max_stream_data: tp.initial_max_stream_data.unwrap_or(0),
        max_streams: tp.max_streams.unwrap_or(0),
        max_streams_uni: tp.max_streams_uni.unwrap_or(0),
    }
}

impl<F: TransportFactory, G: Rng, const W: usize, const S: usize, const D: usize, const A: usize>
    Node<F, G, W, S, D, A>
{
    /// A node for `identity`. `rng` supplies link IDs and handshake ephemerals.
    ///
    /// # Panics
    /// If `cfg.link_id_len` isn't 1–8, `cfg.link_id_shard` is invalid, or `S` exceeds 65535.
    pub fn new(identity: Identity, rng: G, factory: F, cfg: NodeConfig) -> Self {
        let mut node = Self::empty(rng, factory);
        node.setup(identity, cfg);
        node
    }

    /// A node with every field zero (no identity, no configuration): a `const` value that a
    /// `static` keeps in `.bss` ([`NodeSlot`]). [`Node::setup`] makes it a working node.
    const fn empty(rng: G, factory: F) -> Self {
        Node {
            cfg: NodeConfig::ZERO,
            identity: ZeroOpt::NONE,
            x_secret: [0; 32],
            x_pub: [0; 32],
            rng,
            factory,
            dests: [const { ZeroOpt::NONE }; D],
            announces: AnnounceTable::new(),
            my_area: ZeroOpt::NONE,
            own_area: [ZeroOpt::NONE; OWN_AREA_SLOTS],
            bb_areas: AnnounceTable::new(),
            #[cfg(feature = "alloc")]
            path_segs: alloc::vec::Vec::new(),
            local_areas: AnnounceTable::new(),
            slots: [const { ZeroOpt::NONE }; S],
            active_slots: [0; S],
            n_active_slots: 0,
            generations: [0; S],
            limiter: [ZeroOpt::NONE; LIMITER_SLOTS],
            queue: [ZeroOpt::NONE; EVENT_QUEUE],
            queue_head: 0,
            queue_len: 0,
            rr: 0,
            stats: NodeStats::ZERO,
            public_addr: [0; PUBLIC_ADDR_MAX],
            public_len: 0,
            ifaces: [IfaceParams::ZERO; MAX_NODE_IFACES],
            #[cfg(feature = "std")]
            off_segment: alloc::collections::BTreeSet::new(),
            iface_count: 0,
            fwd: [ZeroOpt::NONE; FWD_SLOTS],
            recent: [[0; REQUEST_ID_LEN]; RECENT_REQUESTS],
            recent_next: 0,
            pending: [ZeroOpt::NONE; PENDING_REQUESTS],
            answers: [ZeroOpt::NONE; ANSWER_SLOTS],
            asked: [ZeroOpt::NONE; ASKED_SLOTS],
            next_expiry: Instant(0),
            next_hop_check: Instant(0),
            live: liveness::Liveness::ZERO,
            live_refresh: Instant(0),
            grease_hop: ZeroOpt::NONE,
            lost_announce: ZeroOpt::NONE,
            bb_ask: ZeroOpt::NONE,
            labels: LabelTable::new(),
            policers: [Policer::ZERO; RELAY_IFACES],
            link_budget: [Policer::ZERO; RELAY_IFACES],
            own_budget: [Policer::ZERO; RELAY_IFACES],
            own_hold: [ZeroOpt::NONE; RELAY_IFACES],
            ctl_idle: None,
            groups: Groups::new(),
            timeout_cache: TimeoutCache::empty(),
            sessions_version: 0,
            #[cfg(feature = "alloc")]
            defer_seal: false,
            #[cfg(feature = "alloc")]
            unsealed: None,
            rqueue: RelayQueue::new(),
            arq: arq::Arq::new(),
            trace_out: [TraceOut::EMPTY; TRACE_OUT],
            traces: [TraceSlot::EMPTY; TRACE_SLOTS],
            trace_next: 0,
            trace_budget: (0, Instant(0)),
            own_last: [ZeroOpt::NONE; RELAY_IFACES],
            queue_wake: [ZeroOpt::NONE; RELAY_IFACES],
            ann_budget: [Policer::ZERO; RELAY_IFACES],
            unix_offset: ZeroOpt::NONE,
            early_open: 0,
            early_seen: [ZeroOpt::NONE; EARLY_FILTER],
            kem_relay: pq::KemRelayTable::new(),
            pq: pq::PqState::empty(),
            #[cfg(feature = "dht")]
            bnd: None,
            #[cfg(feature = "dht")]
            dht_setup: boundary::Setup::EMPTY,
        }
    }

    /// Installs the identity and configuration into an [`Node::empty`] node: everything
    /// [`Node::new`] sets that isn't zero.
    fn setup(&mut self, identity: Identity, cfg: NodeConfig) {
        assert!((MIN_LINK_ID_LEN..=MAX_LINK_ID_LEN).contains(&cfg.link_id_len));
        assert!(
            (1..=128).contains(&cfg.link_id_shard.0) && cfg.link_id_shard.1 < cfg.link_id_shard.0
        );
        assert!(S <= u16::MAX as usize);
        self.x_secret = identity.x25519_secret();
        self.x_pub = kin_crypto::x25519::x25519_base(&self.x_secret);
        self.pq = pq::PqState::new(&identity);
        self.identity = ZeroOpt::Some(identity);
        self.cfg = cfg;
        self.ifaces.fill(IfaceParams::DEFAULT);
        self.live.init();
        self.policers.fill(Policer::OFF);
        self.link_budget.fill(Policer::OFF);
        self.own_budget.fill(Policer::OFF);
        self.ann_budget.fill(Policer::OFF);
        self.trace_budget = (TRACE_ANSWERS_PER_S, Instant(0));
        self.early_open = u64::MAX;
    }

    /// The node's identity.
    pub fn identity(&self) -> &Identity {
        self.identity.as_ref().expect("node initialized")
    }

    /// The configuration.
    pub fn config(&self) -> &NodeConfig {
        &self.cfg
    }

    /// Dropped-input counters.
    pub fn stats(&self) -> NodeStats {
        self.stats
    }

    /// Destinations heard so far.
    pub fn announces(&self) -> impl Iterator<Item = &AnnounceEntry> {
        self.announces.iter()
    }

    /// Whether this node advertises and accepts suite 2 (AES-256-GCM data packets): true only
    /// when configured and this build + CPU have hardware AES support. Always false on MCUs.
    fn aes_gcm_enabled(&self) -> bool {
        #[cfg(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        ))]
        {
            self.cfg.allow_aes_gcm && kin_crypto::aes_gcm::has_hardware_aes()
        }
        #[cfg(not(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        )))]
        {
            false
        }
    }

    /// Whether hybrid post-quantum key exchange (X25519 + ML-KEM-768) is active on this node.
    pub fn pq_enabled(&self) -> bool {
        cfg!(feature = "pq") && self.cfg.pq
    }

    /// Whether this node's version-2 destinations announce with hash-chain tokens
    /// ([`NodeConfig::announce_chain`]).
    pub fn chain_on(&self) -> bool {
        cfg!(all(feature = "pq", feature = "alloc"))
            && self.cfg.announce_chain
            && self.own_pq_id().is_some()
    }

    /// This node's post-quantum ID when its destinations have version-2 addresses
    /// ([`NodeConfig::address_v2`]).
    pub fn own_pq_id(&self) -> Option<crate::identity::PqId> {
        #[cfg(feature = "pq")]
        if self.pq_enabled() && self.cfg.address_v2 {
            return Some(self.pq.local_pq_id().0);
        }
        None
    }

    /// Pre-fetches and caches the ML-KEM-768 key record of `to` (if it advertises PQ and is not
    /// already cached) so a later [`Self::connect`] or [`Self::connect_early`] completes in one
    /// round trip. Returns `true` if a request was queued (or already cached).
    #[cfg(feature = "pq")]
    pub fn request_kem(&mut self, now: Instant, to: &Address) -> bool {
        self.invalidate();
        if !self.pq_enabled() {
            return false;
        }
        let Some(entry) = self.announces.get(to).filter(|e| !e.broken).copied() else {
            return false;
        };
        if !entry.supports_pq() {
            return false;
        }
        if self
            .pq
            .cache_get(&entry.public_key, entry.pq_id().as_ref(), now)
            .is_some()
        {
            return true;
        }
        let Ok((route, area)) = self.route_for(&entry, 0) else {
            return false;
        };
        let first_mtu = self.interface(route.iface).mtu;
        let max_chunk = if first_mtu == NO_MTU {
            crate::wire::packet::KEM_RECORD_LEN as u16
        } else {
            usize::from(first_mtu)
                .saturating_sub(KEM_REPLY_HEADER_LEN)
                .min(crate::wire::packet::KEM_RECORD_LEN) as u16
        };
        let mut req_id = [0u8; REQUEST_ID_LEN];
        self.rng.fill_bytes(&mut req_id);
        let timers = Timers::new(
            &self.cfg,
            entry.rate,
            entry.hops,
            crate::wire::packet::KEM_RECORD_LEN as u64,
        );
        let kem_retry_ms = (timers.retry_ms / 2).max(250);
        self.pq.start_fetch(
            entry.public_key,
            entry.pq_id(),
            *to,
            area,
            route.iface,
            route.peer,
            req_id,
            max_chunk,
            now,
            kem_retry_ms,
            self.cfg.handshake_tries,
        )
    }

    /// The cipher suite active on an established session, or `None` if unknown / not yet up.
    pub fn session_suite(&self, id: SessionId) -> Option<Suite> {
        let s = self.slot(id)?;
        match &s.phase {
            Phase::Established(sess) => Some(sess.suite()),
            Phase::Initiating { hs, .. } => Some(hs.suite()),
            #[cfg(feature = "pq")]
            Phase::FetchingKem { suite, .. } => Some(*suite),
        }
    }

    /// Sets what the node knows about interface `iface` (cost, rate, relaying, whether it is
    /// a shared segment). Interfaces never set behave as [`IfaceParams::DEFAULT`]; relaying
    /// considers interfaces `0..` up to the highest one set. Errors: [`Error::NoSlot`] for
    /// `iface >= MAX_NODE_IFACES`.
    pub fn set_interface(&mut self, iface: IfaceId, mut params: IfaceParams) -> Result<(), Error> {
        self.invalidate();
        let i = usize::from(iface);
        if params.arq && params.mtu != NO_MTU {
            params.mtu = params.mtu.saturating_sub(arq::HOP_HEADER as u16);
        }
        *self.ifaces.get_mut(i).ok_or(Error::NoSlot)? = params;
        self.iface_count = self.iface_count.max(i + 1);
        let rate = crate::wire::rate::decode(params.rate);
        let finite = rate != u64::MAX && rate != 0;
        let limited = params.relay_share < 100 && finite;
        let pkt = self.cfg.max_packet_size.min(usize::from(params.mtu));
        let share = params.share_of_rate();
        let (cap, link) = match params.relay_policy {
            RelayPolicy::Cap => (if limited { share.max(1) } else { 0 }, 0),
            // A 100 % guarantee is no limit; otherwise the guarantee plus the link bucket.
            RelayPolicy::Share if !limited => (0, 0),
            // At least 2 % (as for announces), so relayed sessions stay alive even under
            // "own traffic first" while we're busy.
            RelayPolicy::Share => (share.max(rate / 50).max(1), rate),
        };
        if let Some(p) = self.policers.get_mut(i) {
            *p = Policer::new(cap, pkt);
        }
        if let Some(l) = self.link_budget.get_mut(i) {
            *l = Policer::new(link, pkt);
        }
        let own = match params.relay_policy {
            RelayPolicy::Share if limited && share > 0 => rate - share,
            _ => 0,
        };
        if let Some(o) = self.own_budget.get_mut(i) {
            *o = Policer::new(own, pkt);
        }
        if let Some(a) = self.ann_budget.get_mut(i) {
            *a = Policer::new(
                if limited { (rate / 50).max(1) } else { 0 },
                ANNOUNCE_BURST_PACKET,
            );
        }
        #[cfg(feature = "dht")]
        self.update_dht_mode();
        Ok(())
    }

    /// Tell the relay whether a peer can hear broadcasts on this interface.
    /// Update this when reusing a peer ID for another address.
    #[cfg(feature = "std")]
    pub fn set_peer_on_segment(&mut self, iface: IfaceId, peer: PeerId, on_segment: bool) {
        if on_segment {
            self.off_segment.remove(&(iface, peer));
        } else {
            self.off_segment.insert((iface, peer));
        }
    }

    fn shares_segment(&self, iface: IfaceId, _peer: PeerId) -> bool {
        #[cfg(feature = "std")]
        if self.off_segment.contains(&(iface, _peer)) {
            return false;
        }
        self.interface(iface).shared
    }

    /// The parameters of interface `iface`.
    pub fn interface(&self, iface: IfaceId) -> IfaceParams {
        self.ifaces
            .get(usize::from(iface))
            .copied()
            .unwrap_or(IfaceParams::DEFAULT)
    }

    // -----------------------------------------------------------------------------------------
    // Commands
    // -----------------------------------------------------------------------------------------

    /// Asks the network for a path to `to` (a path request): the
    /// destination or a relay that knows it answers with its announce, which arrives as
    /// [`Event::AnnounceHeard`]. At most one request per destination per
    /// [`PATH_REQUEST_INTERVAL_MS`]; extra calls do nothing.
    pub fn request_path(&mut self, now: Instant, to: &Address) -> Result<(), Error> {
        self.invalidate();
        if self.dests.iter().flatten().any(|d| d.address == *to) {
            return Ok(());
        }
        let interval = PATH_REQUEST_INTERVAL_MS;
        if self
            .asked
            .iter()
            .flatten()
            .any(|(a, t)| a == to && now.since_ms(*t) < interval)
        {
            return Ok(());
        }
        let k = self
            .asked
            .iter()
            .position(|e| e.is_none_or(|(a, _)| a == *to))
            .or_else(|| {
                (0..ASKED_SLOTS).min_by_key(|&i| self.asked[i].map_or(Instant(0), |(_, t)| t))
            })
            .unwrap_or(0);
        self.asked[k] = ZeroOpt::Some((*to, now));
        let mut id = [0u8; REQUEST_ID_LEN];
        self.rng.fill_bytes(&mut id);
        self.remember_request(&id);
        // A node with backbone interfaces keeps it in its area.
        let mask = self.area_ifaces_mask();
        if mask == Some(0) {
            return Ok(()); // Only backbone interfaces: nowhere to ask.
        }
        self.queue_forward(Forward {
            kind: FwdKind::Request {
                dest: *to,
                id,
                hops: 0,
            },
            due: now,
            mask: mask.unwrap_or(0),
            from: None,
            broadcast: mask.is_none(),
            held: false,
        });
        Ok(())
    }

    /// Hosts `app_name` (e.g. `"kin.files"`) on this node's identity. Adding the same name
    /// twice returns the same ID.
    pub fn add_destination(&mut self, app_name: &str) -> Result<DestinationId, Error> {
        self.invalidate();
        let name_hash = NameHash::of(app_name);
        let address = Address::derive_any(
            &self.identity().public_key(),
            self.own_pq_id().as_ref(),
            &name_hash,
        );
        if let Some(i) = self
            .dests
            .iter()
            .position(|d| d.as_ref().is_some_and(|d| d.address == address))
        {
            return Ok(DestinationId(i as u8));
        }
        let i = self
            .dests
            .iter()
            .position(ZeroOpt::is_none)
            .filter(|&i| i <= u8::MAX as usize)
            .ok_or(Error::NoSlot)?;
        self.dests[i] = ZeroOpt::Some(LocalDest {
            name_hash,
            address,
            last_seq: 0,
            announce_pending: false,
            app_data: [0; MAX_APP_DATA],
            app_len: 0,
            requested: None,
            answer_to: None,
            global: self.cfg.global,
            scoped: 0,
            #[cfg(all(feature = "pq", feature = "alloc"))]
            chain: None,
        });
        Ok(DestinationId(i as u8))
    }

    /// Stops hosting a local destination: no more announces of it, and initiations for it
    /// are dropped like any other unknown destination. Sessions already up with it stay up
    /// (close them first if they should go too). Its [`DestinationId`] may be reused.
    pub fn remove_destination(&mut self, dest: DestinationId) -> Result<(), Error> {
        self.invalidate();
        let d = self
            .dests
            .get_mut(usize::from(dest.0))
            .ok_or(Error::UnknownLocalDestination)?;
        if d.take().is_none() {
            return Err(Error::UnknownLocalDestination);
        }
        Ok(())
    }

    /// The address of a local destination.
    pub fn destination_address(&self, dest: DestinationId) -> Option<Address> {
        self.dests
            .get(usize::from(dest.0))?
            .as_ref()
            .map(|d| d.address)
    }

    /// Preloads a cached announce hash chain for `dest` so its next chained announce in that
    /// epoch does not rebuild [`crate::chain::EPOCH_SLOTS`] hashes. Ignored if `dest` is
    /// unknown or `chain.address()` does not match.
    #[cfg(all(feature = "pq", feature = "alloc"))]
    pub fn set_announce_chain(&mut self, dest: DestinationId, chain: crate::chain::AnnounceChain) {
        if let Some(d) = self
            .dests
            .get_mut(usize::from(dest.0))
            .and_then(ZeroOpt::as_mut)
            && d.address == chain.address()
        {
            d.chain = Some(alloc::boxed::Box::new(chain));
        }
    }

    /// Whether `dest` already holds an announce hash chain for `epoch`.
    #[cfg(all(feature = "pq", feature = "alloc"))]
    pub fn has_announce_chain(&self, dest: DestinationId, epoch: u32) -> bool {
        self.dests
            .get(usize::from(dest.0))
            .and_then(ZeroOpt::as_ref)
            .and_then(|d| d.chain.as_ref())
            .is_some_and(|c| c.epoch() == epoch)
    }

    /// Makes a local destination global or local; one already
    /// announced is announced again at once ([`NodeConfig::global`] is the default for new ones). A global announce
    /// carries the signed global flag and our [`Self::area`]; until the area is known it goes
    /// out local, and it is announced again (new sequence) once the area is learnt or changes.
    pub fn set_destination_global(
        &mut self,
        dest: DestinationId,
        global: bool,
    ) -> Result<(), Error> {
        self.invalidate();
        let chained = self.chain_on();
        let d = self
            .dests
            .get_mut(usize::from(dest.0))
            .and_then(ZeroOpt::as_mut)
            .ok_or(Error::UnknownLocalDestination)?;
        // Already announced: announce again now (next sequence), so the area's boundary sees the
        // change at once rather than at the next periodic announce.
        if d.global != global && d.last_seq > 0 {
            d.last_seq = next_sequence(d.last_seq, 0, chained && d.name_hash != AREA_NAME_HASH);
            d.announce_pending = true;
        }
        d.global = global;
        Ok(())
    }

    /// The area this node is in: its own certificate's on a
    /// boundary, else the one of the nearest boundary whose `kin.area` announce it heard.
    pub fn area(&self) -> Option<AreaId> {
        self.my_area.map(|m| m.id)
    }

    /// The area hash of this node's area, when the area has a post-quantum certificate:
    /// what this node's pq-dest records name.
    pub fn area_pq_hash(&self) -> Option<[u8; 32]> {
        self.my_area.as_ref().and_then(|m| m.pq_hash)
    }

    /// The pq-dest records of this node's global destinations, each with its address
    /// ([`Self::pq_dest_record`]): what a node without a DHT node publishes through its area's
    /// DHT gateway. Empty without version-2 addresses or an area.
    #[cfg(all(feature = "pq", feature = "alloc"))]
    pub fn pq_dest_records(
        &self,
        issued: u64,
        expires: u64,
    ) -> alloc::vec::Vec<(Address, alloc::vec::Vec<u8>)> {
        let mut out = alloc::vec::Vec::new();
        for (i, d) in self.dests.iter().enumerate() {
            if let Some(d) = d.as_ref()
                && d.global
                && let Some(r) = self.pq_dest_record(DestinationId(i as u8), issued, expires)
            {
                out.push((d.address, r));
            }
        }
        out
    }

    /// The pq-dest record of this node's global destination `dest` (
    /// [`crate::dht::pq`]): for its version-2 address, in this node's area, valid from
    /// `issued` to `expires` (unix seconds). `None` without version-2 addresses, an area, or the
    /// destination. Publish it through a DHT node (a boundary, or a DHT gateway).
    #[cfg(all(feature = "pq", feature = "alloc"))]
    pub fn pq_dest_record(
        &self,
        dest: DestinationId,
        issued: u64,
        expires: u64,
    ) -> Option<alloc::vec::Vec<u8>> {
        self.own_pq_id()?;
        let area = self.my_area.as_ref()?;
        let d = self.dests.get(usize::from(dest.0))?.as_ref()?;
        // The announce chain's checkpoint: the slot announced last (its token is out already).
        let checkpoint = crate::chain::slot(d.last_seq)
            .filter(|_| d.last_seq % crate::chain::CHAIN_SLOT_MS == 0)
            .and_then(|s| Some((s, d.chain.as_ref()?.token(s)?)));
        Some(crate::pqrec::build_dest(
            self.identity(),
            &d.name_hash,
            &area.id,
            area.pq_hash.as_ref(),
            checkpoint,
            issued,
            expires,
        ))
    }

    /// Unix time in seconds, when [`NodeConfig::unix_epoch_ms`] gives one.
    fn unix_s(&self, now: Instant) -> Option<u64> {
        (self.cfg.unix_epoch_ms != 0).then(|| (self.cfg.unix_epoch_ms + now.as_ms()) / 1000)
    }

    /// Makes this node a **boundary** of `cert`'s area (`relay`
    /// feature): it announces the well-known destination [`crate::area::AREA_APP_NAME`] with
    /// the certificate, `flags` ([`crate::area::AREA_FLAG_DHT`]) and an optional IP contact
    /// `hint` on every interface (inside the area and on the backbone) now and every
    /// [`AREA_ANNOUNCE_MS`], and initiations routed by its area ID enter the area here.
    /// Errors: [`Error::InvalidCert`] for a certificate of another node, a bad signature, an
    /// expired one, a hint over [`crate::area::MAX_HINT`] bytes, or an endpoint build.
    pub fn set_area_cert(
        &mut self,
        now: Instant,
        cert: &AreaCert,
        flags: u8,
        hint: &[u8],
    ) -> Result<(), Error> {
        self.install_area(now, cert, None, flags, hint)
    }

    /// Makes this node a boundary (or tier border) for a hierarchical [`Location`]
    /// (`relay` feature): like [`Self::set_area_cert`], but announces
    /// `grant.location.to_area_id()` with the signed [`LocationGrant`] attached so backbone
    /// relays can aggregate prefixes (`R.P.A → R.P → R`) and route by longest-prefix match.
    pub fn set_area_location(
        &mut self,
        now: Instant,
        cert: &AreaCert,
        grant: &LocationGrant,
        flags: u8,
        hint: &[u8],
    ) -> Result<(), Error> {
        self.install_area(now, cert, Some(grant), flags, hint)
    }

    fn install_area(
        &mut self,
        now: Instant,
        cert: &AreaCert,
        grant: Option<&LocationGrant>,
        flags: u8,
        hint: &[u8],
    ) -> Result<(), Error> {
        self.invalidate();
        let unix = self.unix_s(now);
        if cert.boundary != self.identity().public_key() || !cert.valid_at(unix) {
            return Err(Error::InvalidCert);
        }
        if let Some(g) = grant
            && !g.valid_at(&cert.area_key, unix)
        {
            return Err(Error::InvalidCert);
        }
        let mut app = [0u8; MAX_AREA_APP];
        // A boundary built with the DHT always runs a DHT node.
        let mut flags = if cfg!(feature = "dht") {
            flags | crate::area::AREA_FLAG_DHT
        } else {
            flags
        };
        if grant.is_some() {
            flags |= crate::area::AREA_FLAG_LOCATION;
        } else {
            flags &= !crate::area::AREA_FLAG_LOCATION;
        }
        // The area's post-quantum certificate stays while the area key does.
        let pq_hash = self
            .own_area
            .iter()
            .flatten()
            .next()
            .filter(|o| o.area_key == cert.area_key)
            .and_then(|o| o.pq_hash);
        let app_len = AreaInfo {
            cert: *cert,
            flags,
            grant: grant.copied(),
            pq_hash,
            hint,
        }
        .write(&mut app)
        .ok_or(Error::InvalidCert)?;
        let address = Address::derive(&self.identity().public_key(), &AREA_NAME_HASH);
        let id = grant.map_or_else(|| cert.area_id(), |g| g.location.to_area_id());
        let epoch = self.cfg.announce_epoch;
        // The next one after half a period to a whole one: boundaries started together
        // (a power cut, a simulator) don't all announce in the same instant ever after.
        let first = AREA_ANNOUNCE_MS / 2 + self.area_jitter_ms(AREA_ANNOUNCE_MS / 2);
        let slot = self.own_area.first_mut().ok_or(Error::InvalidCert)?;
        let seq = slot
            .as_ref()
            .map_or(0, |o| o.seq)
            .saturating_add(1)
            .max(epoch.saturating_add(now.as_ms()))
            .min(MAX_ANNOUNCE_SEQUENCE);
        let prev_policy = slot
            .as_ref()
            .map_or(TransitPolicy::TRANSIT_ANY, |o| o.policy);
        *slot = ZeroOpt::Some(OwnArea {
            id,
            area_key: cert.area_key,
            pq_hash,
            policy: prev_policy,
            app,
            app_len,
            address,
            seq,
            pending: true,
            scoped: 0,
            unicast: None,
            next: now.add_ms(first),
        });
        let changed = self.my_area.is_none_or(|m| m.id != id);
        self.my_area = ZeroOpt::Some(MyArea {
            id,
            pq_hash,
            cost: 0,
            heard: now,
        });
        if changed {
            self.bump_announces(now, true);
        }
        #[cfg(feature = "dht")]
        {
            let mut cert_bytes = alloc::vec::Vec::with_capacity(
                crate::area::CERT_LEN
                    + if grant.is_some() {
                        crate::area::GRANT_LEN
                    } else {
                        0
                    },
            );
            cert_bytes.extend_from_slice(&cert.to_bytes());
            if let Some(g) = grant {
                cert_bytes.extend_from_slice(&g.to_bytes());
            }
            self.dht_start(now, id, cert_bytes);
            self.update_dht_mode();
        }
        Ok(())
    }

    /// A neighbour we never heard announced: maybe a node that just
    /// joined the area, or moved here from another one, and doesn't know its area yet, so its
    /// global destinations can't be published. It gets the area's `kin.area` announce from us
    /// at once, to it alone: a boundary sends its own, a relay the one it holds for our area.
    fn area_to_newcomer(&mut self, iface: IfaceId, peer: PeerId) {
        if !cfg!(feature = "relay") {
            return;
        }
        if let Some(o) = self.own_area.iter_mut().flatten().next() {
            if o.unicast.is_none() {
                o.unicast = Some((iface, peer));
            }
            return;
        }
        let Some(mine) = self.my_area.map(|m| m.id.0) else {
            return;
        };
        let best = self
            .local_areas
            .iter()
            .filter(|e| !e.broken && e.area() == Some(mine))
            .min_by_key(|e| e.cost)
            .map(|e| e.address);
        if let Some(a) = best {
            self.queue_answer(a, iface, peer);
        }
    }

    /// Sends our `kin.area` announce on every interface now (a boundary; nothing otherwise),
    /// e.g. after the driver opened a direct backbone link to another boundary from its
    /// contact hint ([`Self::area_hints`]).
    pub fn reannounce_area(&mut self) {
        self.invalidate();
        for o in self.own_area.iter_mut().flatten() {
            o.pending = true;
        }
    }

    /// The IP contact hints of the other areas' boundaries heard on the backbone:
    /// `(area, boundary key, hint)` in the driver's address
    /// encoding. A driver with an IP backbone interface may open a direct backbone link to one
    /// and call [`Self::reannounce_area`]; the link is then used when its cost is lower than
    /// the routed backbone's (the other boundary answers a boundary newly heard directly with
    /// its own area announce).
    pub fn area_hints(
        &self,
    ) -> impl Iterator<Item = (AreaId, crate::identity::PublicKey, &[u8])> + '_ {
        let own = self.own_area.iter().flatten().next().map(|o| o.id.0);
        self.bb_areas.iter().filter_map(move |e| {
            let area = e.area().filter(|a| Some(*a) != own)?;
            let info = AreaInfo::parse(e.app_data()?)?;
            (!info.hint.is_empty() && !e.broken).then_some((AreaId(area), e.public_key, info.hint))
        })
    }

    /// Routes to areas: the boundaries' `kin.area` announces heard on the backbone.
    pub fn area_routes(&self) -> impl Iterator<Item = &AnnounceEntry<MAX_AREA_APP>> {
        self.bb_areas.iter()
    }

    /// Number of area / prefix routes currently held in the backbone routing table.
    pub fn bb_area_count(&self) -> usize {
        self.bb_areas.len()
    }

    /// Sets this boundary/border relay's local [`TransitPolicy`] enforced on incoming signed
    /// path segments. Default is [`TransitPolicy::TRANSIT_ANY`].
    pub fn set_transit_policy(&mut self, policy: TransitPolicy) {
        for o in self.own_area.iter_mut().flatten() {
            o.policy = policy;
        }
    }

    /// This boundary's hierarchical [`Location`], if configured via [`Self::set_area_location`].
    pub fn own_location(&self) -> Option<Location> {
        self.own_area
            .iter()
            .flatten()
            .next()
            .and_then(|o| Location::from_area_id(&o.id))
    }

    /// Looks up the verified Ed25519 area owner key for `loc` from our own certificate or our
    /// verified `bb_areas` backbone table.
    fn known_area_key(&self, loc: Location) -> Option<crate::identity::PublicKey> {
        let target = loc.to_area_id().0;
        if let Some(o) = self.own_area.iter().flatten().find(|o| o.id.0 == target) {
            return Some(o.area_key);
        }
        for e in self.bb_areas.iter() {
            if !e.broken
                && e.area() == Some(target)
                && let Some(info) = e.app_data().and_then(AreaInfo::parse)
            {
                return Some(info.cert.area_key);
            }
        }
        None
    }

    /// Installs a signed inter-area [`PathSegment`] for sender path selection.
    /// Rejects forged, tampered, expired, looped, or wrong-key
    /// segments ([`Error::InvalidCert`], increments [`NodeStats::path_seg_rejected`]).
    #[cfg(feature = "alloc")]
    pub fn add_path_segment(&mut self, now: Instant, seg: &PathSegment) -> Result<(), Error> {
        if !cfg!(feature = "relay") {
            return Err(Error::InvalidCert);
        }
        if !seg.verify_with_keys(self.unix_s(now), |loc| self.known_area_key(loc)) {
            self.stats.path_seg_rejected += 1;
            return Err(Error::InvalidCert);
        }
        if self.path_segs.contains(seg) {
            return Ok(());
        }
        const MAX_PATH_SEGS: usize = 64;
        if self.path_segs.len() >= MAX_PATH_SEGS {
            // Evict the highest-cost stored segment if the new one is cheaper, else oldest.
            if let Some((idx, _)) = self
                .path_segs
                .iter()
                .enumerate()
                .max_by_key(|(_, s)| s.total_cost())
            {
                self.path_segs.swap_remove(idx);
            }
        }
        self.path_segs.push(*seg);
        Ok(())
    }

    /// Removes all stored signed path segments.
    #[cfg(feature = "alloc")]
    pub fn clear_path_segments(&mut self) {
        self.path_segs.clear();
    }

    /// Picks the cheapest valid, unexpired, policy-compliant signed [`PathSegment`] from `src`
    /// toward `dst` whose first hop is reachable on the backbone and whose last hop matches `dst`.
    #[cfg(feature = "alloc")]
    pub fn select_path_segment(
        &self,
        now: Instant,
        src: Location,
        dst: Location,
    ) -> Option<PathSegment> {
        let unix = self.unix_s(now);
        let mut best: Option<(u64, usize, PathSegment)> = None;
        for seg in &self.path_segs {
            if !seg.allows_transit(src, dst) {
                continue;
            }
            if !seg.last().is_some_and(|h| h.location.matches(dst)) {
                continue;
            }
            let Some(first) = seg.first() else {
                continue;
            };
            // Determine the first hop we must route to (skip hop 0 if it is our own location).
            let target_hop = if first.location == src {
                let Some(h1) = seg.hop(1) else {
                    continue;
                };
                h1.location
            } else {
                first.location
            };
            if self.route_to_area(&target_hop.to_area_id().0, 0).is_err() {
                continue;
            }
            if !seg.verify_with_keys(unix, |loc| self.known_area_key(loc)) {
                continue;
            }
            let cost = seg.total_cost();
            let hops = seg.len();
            if best.is_none_or(|(bc, bh, _)| (cost, hops) < (bc, bh)) {
                best = Some((cost, hops, *seg));
            }
        }
        best.map(|(_, _, s)| s)
    }

    /// The backbone route to `area` (the cheapest over all its boundaries, or longest-prefix
    /// match for a hierarchical [`Location`]), if any.
    pub fn area_route(&self, area: &AreaId) -> Option<Route> {
        self.route_to_area(&area.0, 0).ok()
    }

    /// Exact-match backbone lookup for `area`. `None` if no live entry matches `area`;
    /// `Some(Ok(r))` for the cheapest matching route meeting `min`; `Some(Err(MinRate))` when
    /// entries exist but none is fast enough.
    fn route_to_exact_area(
        &self,
        area: &[u8; AREA_ID_LEN],
        min: u64,
    ) -> Option<Result<Route, RefuseReason>> {
        let mut best: Option<Route> = None;
        let mut any = false;
        for e in self.bb_areas.iter() {
            if e.broken || e.area().as_ref() != Some(area) {
                continue;
            }
            any = true;
            for r in [Some(e.route()), e.wide].into_iter().flatten() {
                if crate::wire::rate::decode(r.rate) >= min
                    && best.is_none_or(|b| r.cost < b.cost)
                    && self.is_backbone(r.iface)
                {
                    best = Some(r);
                }
            }
        }
        if !any {
            return None;
        }
        Some(best.ok_or(RefuseReason::MinRate))
    }

    /// Longest prefix of `area` (`R.P.A → R.P → R`) that currently has a live backbone entry.
    fn matched_area_prefix(&self, area: &[u8; AREA_ID_LEN]) -> Option<[u8; AREA_ID_LEN]> {
        if self
            .bb_areas
            .iter()
            .any(|e| !e.broken && e.area().as_ref() == Some(area))
        {
            return Some(*area);
        }
        let mut loc = Location::from_area_id(&AreaId(*area))?;
        while let Some(parent) = loc.parent() {
            let pid = parent.to_area_id().0;
            if self
                .bb_areas
                .iter()
                .any(|e| !e.broken && e.area().as_ref() == Some(&pid))
            {
                return Some(pid);
            }
            loc = parent;
        }
        None
    }

    /// The cheapest backbone route to `area` (exact match, then hierarchical longest-prefix
    /// match `R.P.A → R.P → R`, then stub default) that carries `min` bit/s, else the widest
    /// that does: [`RefuseReason::NoRoute`] with no route at all, [`RefuseReason::MinRate`]
    /// when none is fast enough.
    fn route_to_area(&self, area: &[u8; AREA_ID_LEN], min: u64) -> Result<Route, RefuseReason> {
        if let Some(res) = self.route_to_exact_area(area, min) {
            return res;
        }
        if let Some(mut loc) = Location::from_area_id(&AreaId(*area)) {
            while let Some(parent) = loc.parent() {
                let pid = parent.to_area_id().0;
                if let Some(res) = self.route_to_exact_area(&pid, min) {
                    return res;
                }
                loc = parent;
            }
        }
        self.stub_route(min)
    }

    /// The backbone neighbour `hop` can reach `area` only through us: our routes to that area
    /// (or its matched hierarchical prefix) through it fail (an area keeps at least one working
    /// entry).
    fn fail_area_via(&mut self, area: &[u8; AREA_ID_LEN], hop: (IfaceId, PeerId)) {
        if !cfg!(feature = "relay") {
            return;
        }
        let target = self.matched_area_prefix(area).unwrap_or(*area);
        loop {
            let live = self
                .bb_areas
                .iter()
                .filter(|e| !e.broken && e.area().as_ref() == Some(&target))
                .count();
            let next = self
                .bb_areas
                .iter()
                .find(|e| {
                    !e.broken
                        && e.area().as_ref() == Some(&target)
                        && (e.route().iface, e.route().peer) == hop
                })
                .map(|e| e.address);
            match next {
                Some(a) if live >= 2 => {
                    // Its wide route may take over (then it no longer goes through `hop`).
                    self.bb_areas.route_failed(&a, hop.0, hop.1);
                    if self
                        .bb_areas
                        .get(&a)
                        .is_some_and(|e| !e.broken && (e.route().iface, e.route().peer) == hop)
                    {
                        break;
                    }
                }
                _ => break,
            }
        }
    }

    /// Whether we have backbone interfaces and all are slow (below [`SLOW_IFACE_BPS`]): a
    /// stub boundary on a radio-like link.
    fn slow_backbone_only(&self) -> bool {
        let mut any = false;
        for p in &self.ifaces[..self.iface_count.min(self.ifaces.len())] {
            if p.area == AREA_BACKBONE {
                any = true;
                let r = crate::wire::rate::decode(p.rate);
                if r == 0 || r >= SLOW_IFACE_BPS {
                    return false;
                }
            }
        }
        any
    }

    /// A **stub** boundary's default route: when every area
    /// route we hold leaves through the same backbone neighbour, an area we haven't heard
    /// (its announce lost to a slow link's 2 % budget) can only be reached through that
    /// neighbour too, so it goes there. Anything else: no route.
    fn stub_route(&self, min: u64) -> Result<Route, RefuseReason> {
        // Only behind slow backbone links (where announces get lost to the budget): on fast
        // ones an area we never heard doesn't exist.
        if !self.slow_backbone_only() {
            return Err(RefuseReason::NoRoute);
        }
        let mut via: Option<Route> = None;
        for e in self.bb_areas.iter() {
            let r = e.route();
            if e.broken || e.area().is_none() || !self.is_backbone(r.iface) {
                continue;
            }
            match via {
                Some(v) if (v.iface, v.peer) != (r.iface, r.peer) => {
                    return Err(RefuseReason::NoRoute);
                }
                Some(v) if v.cost <= r.cost => {}
                _ => via = Some(r),
            }
        }
        match via {
            Some(v) if crate::wire::rate::decode(v.rate) >= min => Ok(v),
            Some(_) => Err(RefuseReason::MinRate),
            None => Err(RefuseReason::NoRoute),
        }
    }

    /// Records a destination of another area (`relay` feature): its
    /// signed **global** `announce`, reached over the backbone through its area's route. The
    /// entry acts like any other: [`Self::connect`] to it sends the initiation with the area
    /// ID, a relay routes initiations for it into the backbone, and path requests for it in
    /// our area are answered from it. (Step 4 feeds it from DHT lookups.) Errors:
    /// [`Error::InvalidKey`] for an announce that doesn't verify, [`Error::UnknownDestination`]
    /// for a local announce or one whose area has no backbone route, [`Error::NoSlot`].
    pub fn add_remote_destination(
        &mut self,
        now: Instant,
        announce: &[u8],
    ) -> Result<Address, Error> {
        self.invalidate();
        let v = verify_announce(announce).map_err(|_| Error::InvalidKey)?;
        let area = v.area.ok_or(Error::UnknownDestination)?;
        if v.sequence > MAX_ANNOUNCE_SEQUENCE || self.my_area.is_some_and(|m| m.id.0 == area) {
            return Err(Error::UnknownDestination);
        }
        let r = self
            .route_to_area(&area, 0)
            .map_err(|_| Error::UnknownDestination)?;
        if self.announces.observe(&v, now, r) == Observe::NoRoom {
            return Err(Error::NoSlot);
        }
        self.answer_pending(&v.address);
        Ok(v.address)
    }

    /// Whether `iface` is a backbone interface (only with the `relay` feature).
    fn is_backbone(&self, iface: IfaceId) -> bool {
        cfg!(feature = "relay") && self.interface(iface).area == AREA_BACKBONE
    }

    /// Interfaces that are not backbone ones, as a mask, when there is any backbone
    /// interface; `None` without one (everything may be broadcast).
    fn area_ifaces_mask(&self) -> Option<u16> {
        if !cfg!(feature = "relay") {
            return None;
        }
        let n = self.iface_count.min(MAX_NODE_IFACES);
        if !self.ifaces[..n].iter().any(|p| p.area == AREA_BACKBONE) {
            return None;
        }
        let mut m = 0u16;
        for (i, p) in self.ifaces[..n].iter().enumerate() {
            if p.area != AREA_BACKBONE {
                m |= 1 << i;
            }
        }
        Some(m)
    }

    /// `None` when `area` may be broadcast on every interface; `Some(mask)` when at least one
    /// backbone interface filters out `area` via [`IfaceParams::prefix_depth`].
    fn own_area_ifaces_mask(&self, area: &[u8; AREA_ID_LEN]) -> Option<u16> {
        if !cfg!(feature = "relay") {
            return None;
        }
        let n = self.iface_count.min(MAX_NODE_IFACES);
        if !self.ifaces[..n]
            .iter()
            .any(|p| p.area == AREA_BACKBONE && !area_allowed_on_iface(area, p.prefix_depth))
        {
            return None;
        }
        let mut m = 0u16;
        for (i, p) in self.ifaces[..n].iter().enumerate() {
            if p.area != AREA_BACKBONE || area_allowed_on_iface(area, p.prefix_depth) {
                m |= 1 << i;
            }
        }
        Some(m)
    }

    /// We heard a valid `kin.area` announce inside an area: keep the nearest boundary's area
    /// (a fresh nearer one replaces it; a new one takes over once ours went quiet), and
    /// announce our global destinations again when it changes.
    fn note_area(&mut self, now: Instant, id: AreaId, cost: u64, pq_hash: Option<[u8; 32]>) {
        if self.own_area.iter().any(ZeroOpt::is_some) {
            return;
        }
        if let Some(m) = self.my_area.as_mut() {
            if m.id == id {
                m.cost = m.cost.min(cost);
                m.heard = now;
                m.pq_hash = pq_hash;
                return;
            }
            if cost >= m.cost && now.since_ms(m.heard) < PATH_FRESH_MS {
                return;
            }
        }
        self.my_area = ZeroOpt::Some(MyArea {
            id,
            pq_hash,
            cost,
            heard: now,
        });
        self.bump_announces(now, true);
    }

    /// Queues a broadcast announce of `dest` carrying `app_data`. The sequence number is
    /// `announce_epoch + now`, bumped if needed to stay strictly increasing.
    pub fn announce(
        &mut self,
        now: Instant,
        dest: DestinationId,
        app_data: &[u8],
    ) -> Result<(), Error> {
        self.invalidate();
        let chained = self.chain_on();
        let d = self
            .dests
            .get_mut(usize::from(dest.0))
            .and_then(ZeroOpt::as_mut)
            .ok_or(Error::UnknownLocalDestination)?;
        if app_data.len() > MAX_APP_DATA {
            return Err(Error::AppDataTooLarge);
        }
        d.app_data[..app_data.len()].copy_from_slice(app_data);
        d.app_len = app_data.len();
        d.last_seq = next_sequence(
            d.last_seq,
            self.cfg.announce_epoch.saturating_add(now.as_ms()),
            chained && d.name_hash != AREA_NAME_HASH,
        );
        d.announce_pending = true;
        Ok(())
    }

    /// Our address as a neighbour (a relay, a server) sees it, in the driver's encoding (at
    /// most [`PUBLIC_ADDR_MAX`] bytes). On a change, every session
    /// tells its peer, with our own link ID, in a few PATH_HINT frames; a peer behind
    /// another NAT can then punch a hole to us ([`Self::punch_packet`]).
    pub fn set_public_address(&mut self, now: Instant, addr: &[u8]) {
        self.invalidate();
        let n = addr.len().min(PUBLIC_ADDR_MAX);
        if self.public_addr[..self.public_len] == addr[..n] {
            return;
        }
        self.public_addr[..n].copy_from_slice(&addr[..n]);
        self.public_len = n;
        for s in self.slots.iter_mut().flatten() {
            if s.closed.is_none() && matches!(s.phase, Phase::Established(_)) {
                s.hint_sends = HINT_SENDS;
                s.hint_at = now;
            }
        }
    }

    /// The public address the peer of `id` sent in its last PATH_HINT (driver encoding).
    pub fn path_hint(&self, id: SessionId) -> Option<&[u8]> {
        let s = self.slot(id)?;
        (s.peer_public_len > 0).then(|| &s.peer_public[..usize::from(s.peer_public_len)])
    }

    /// A hole punch for session `id` (a control packet, Q7) into `buf`: the driver sends it
    /// straight to the peer's public address ([`Self::path_hint`]) a few times. `None`
    /// before the peer's PATH_HINT.
    pub fn punch_packet(&mut self, id: SessionId, buf: &mut [u8]) -> Option<usize> {
        self.invalidate();
        let s = self.slot_mut(id).ok()?;
        let link = s.peer_link?;
        let n = write_punch(buf, link.as_bytes(), &punch_token(&s.reroute_key)).ok()?;
        s.punched = true;
        Some(n)
    }

    fn on_punch(&mut self, now: Instant, iface: IfaceId, peer: PeerId, data: &[u8]) -> bool {
        let Some((link, token)) = parse_punch(data, self.cfg.link_id_len) else {
            return false;
        };
        let Some(s) = self.slots.iter_mut().flatten().find(|s| {
            s.closed.is_none()
                && s.local_link_id.as_bytes() == link
                && matches!(s.phase, Phase::Established(_))
        }) else {
            return false;
        };
        if !ct_eq(token, &punch_token(&s.reroute_key)) || s.peer_link.is_none() {
            return false;
        }
        self.stats.punches_received += 1;
        s.punched = true;
        if (iface, peer) == (s.iface, s.peer)
            || s.cand.is_some_and(|c| (c.iface, c.peer) == (iface, peer))
        {
            return true;
        }
        // Authenticated by the token: probe it now (without waiting for more bytes from it).
        s.transport.watch_ack(None);
        s.cand = Some(Candidate {
            iface,
            peer,
            recv: 64,
            sent: 0,
            probe_pn: None,
            probe_at: now,
            tries: 0,
            seen: now,
            label: s.peer_link,
        });
        self.stats.path_candidates += 1;
        true
    }

    /// Announces every own destination again at the next transmit, with a new sequence: a
    /// new neighbour appeared (LAN discovery) and should not wait
    /// for the periodic re-announce.
    pub fn reannounce(&mut self, now: Instant) {
        self.invalidate();
        for o in self.own_area.iter_mut().flatten() {
            o.seq = o
                .seq
                .saturating_add(1)
                .max(self.cfg.announce_epoch.saturating_add(now.as_ms()))
                .min(MAX_ANNOUNCE_SEQUENCE);
            o.pending = true;
        }
        self.bump_announces(now, false);
    }

    /// New sequence and a pending announce for every destination announced before (only the
    /// global ones with `global_only`).
    fn bump_announces(&mut self, now: Instant, global_only: bool) {
        let chained = self.chain_on();
        for d in self.dests.iter_mut().flatten() {
            if d.last_seq > 0 && (d.global || !global_only) {
                d.last_seq = next_sequence(
                    d.last_seq,
                    self.cfg.announce_epoch.saturating_add(now.as_ms()),
                    chained && d.name_hash != AREA_NAME_HASH,
                );
                d.announce_pending = true;
            }
        }
    }

    /// This node's own address changed (the driver saw a new local
    /// address, e.g. a laptop that moved to another network). Every destination announced
    /// before is announced again (a new sequence number, so relays take the new path), and
    /// sessions don't wait for the loss to show: an initiator re-routes at once (a direct
    /// peer moves on the re-route; a relay gives it fresh labels), a responder pings so its
    /// peer sees, and validates, the new address (Q3). With `repair_ms` 0 initiators only ping.
    pub fn local_address_changed(&mut self, now: Instant) {
        self.invalidate();
        self.reannounce(now);
        let mut ask = [None; S];
        for (k, s) in self.slots.iter_mut().enumerate() {
            let Some(s) = s.as_mut() else { continue };
            if s.closed.is_some() || !matches!(s.phase, Phase::Established(_)) {
                continue;
            }
            if s.initiator && self.cfg.repair_ms > 0 {
                if s.repair.is_none() {
                    s.repair = Some(now);
                    s.repair_ev |= REPAIR_EV_START;
                }
                s.repair_retry = now.add_ms(s.timers.retry_ms);
                s.reroute_due = true;
                ask[k] = Some(s.address);
            } else {
                s.transport.ping();
            }
        }
        for a in ask.into_iter().flatten() {
            let _ = self.request_path(now, &a);
        }
    }

    fn new_link_id(&mut self) -> Option<LinkId> {
        let len = self.cfg.link_id_len;
        for _ in 0..16 {
            let mut b = [0u8; MAX_LINK_ID_LEN];
            self.rng.fill_bytes(&mut b[..len]);
            let (count, index) = self.cfg.link_id_shard;
            if count > 1 {
                // Random multiple of `count` below 256, plus `index`.
                let per = 256 / u16::from(count);
                b[0] = ((u16::from(b[0]) % per) * u16::from(count) + u16::from(index)) as u8;
            }
            let id = LinkId::new(&b[..len]).ok()?;
            if !self
                .slots
                .iter()
                .flatten()
                .any(|s| s.local_link_id == id || s.alias == Some(id))
                && self.labels.find(id.as_bytes()).is_none()
            {
                return Some(id);
            }
        }
        None
    }

    #[inline]
    fn invalidate(&mut self) {
        self.ctl_idle = None;
        self.timeout_cache.clear();
    }

    fn insert_slot(&mut self, i: usize, slot: Slot<F::Transport, W>) {
        if self.slots[i].is_none() {
            self.active_slots[self.n_active_slots] = i as u16;
            self.n_active_slots += 1;
        }
        self.slots[i] = ZeroOpt::Some(slot);
        self.timeout_cache.clear();
    }

    fn remove_slot(&mut self, i: usize) {
        self.slots[i].clear();
        if let Some(pos) = self.active_slots[..self.n_active_slots]
            .iter()
            .position(|&x| usize::from(x) == i)
        {
            self.n_active_slots -= 1;
            self.active_slots[pos] = self.active_slots[self.n_active_slots];
        }
        self.timeout_cache.clear();
    }

    fn handle(&self, index: usize) -> SessionId {
        SessionId {
            index: index as u16,
            generation: self.generations[index],
        }
    }

    fn slot_index(&self, id: SessionId) -> Option<usize> {
        let i = usize::from(id.index);
        (self.slots.get(i)?.is_some() && self.generations[i] == id.generation).then_some(i)
    }

    fn slot(&self, id: SessionId) -> Option<&Slot<F::Transport, W>> {
        self.slots[self.slot_index(id)?].as_ref()
    }

    fn slot_mut(&mut self, id: SessionId) -> Result<&mut Slot<F::Transport, W>, Error> {
        let i = self.slot_index(id).ok_or(Error::UnknownSession)?;
        self.slots[i].as_mut().ok_or(Error::UnknownSession)
    }

    fn established_mut(&mut self, id: SessionId) -> Result<&mut F::Transport, Error> {
        let s = self.slot_mut(id)?;
        match s.phase {
            Phase::Established(_) if s.closed.is_none() => Ok(&mut s.transport),
            Phase::Established(_) => Err(Error::UnknownSession),
            #[cfg(feature = "pq")]
            Phase::FetchingKem { .. } => Err(Error::NotEstablished),
            Phase::Initiating { .. } => Err(Error::NotEstablished),
        }
    }

    fn encode_params(
        &self,
        t: &F::Transport,
        link: &LinkId,
        iface: IfaceId,
        hop_recovery: bool,
        out: &mut [u8],
    ) -> Option<usize> {
        self.encode_params_with(t, link, iface, hop_recovery, None, false, out)
    }

    /// Whether reserved values may be sent on `iface` ([`NodeConfig::grease`]).
    fn grease_on(&self, iface: IfaceId) -> bool {
        self.cfg.grease && crate::wire::rate::decode(self.interface(iface).rate) >= GREASE_MIN_BPS
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_params_with(
        &self,
        t: &F::Transport,
        link: &LinkId,
        iface: IfaceId,
        hop_recovery: bool,
        early: Option<(u64, &[u8])>,
        early_accepted: bool,
        out: &mut [u8],
    ) -> Option<usize> {
        let p = t.local_params();
        let len = TransportParams {
            link_id: link.as_bytes(),
            max_packet_size: Some(self.cfg.max_packet_size as u64),
            initial_max_data: Some(p.initial_max_data),
            initial_max_stream_data: Some(p.initial_max_stream_data),
            max_streams: Some(p.max_streams),
            max_streams_uni: Some(p.max_streams_uni),
            hop_recovery,
            early,
            early_accepted,
            // 1.0.0 defines no extensions (docs/spec/transport.md §7).
            extensions: &[],
        }
        .encode(out)
        .ok()?;
        if !self.grease_on(iface) {
            return Some(len);
        }
        // A reserved parameter in about half the handshakes, its ID, length and value taken
        // from the link ID (random, and sent in the same parameters).
        let h = link.as_bytes().iter().fold(0x811c_9dc5u32, |h, &b| {
            (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
        });
        if h & 1 == 0 {
            return Some(len);
        }
        let id = crate::wire::packet::param::grease((h >> 1) & 1);
        let vlen = ((h >> 2) % 5) as usize;
        // Left out if it doesn't fit: the parameters are complete without it.
        let Some(o) = out.get_mut(len..len + 2 + vlen) else {
            return Some(len);
        };
        o[0] = id as u8;
        o[1] = vlen as u8;
        for (i, b) in o[2..].iter_mut().enumerate() {
            *b = (h >> (8 + 6 * i)) as u8;
        }
        Some(len + 2 + vlen)
    }

    /// The transport settings for a new session whose path takes packets of up to `mtu`
    /// bytes (as far as known when it starts).
    fn transport_cfg(&self, initiator: bool, mtu: u16) -> stream::Config {
        let mut c = self.cfg.transport;
        c.initiator = initiator;
        let packet = self.cfg.max_packet_size.min(usize::from(mtu));
        let room = packet.saturating_sub(MAX_DATA_HEADER + TAG_LEN);
        // Jumbo frames: a node configured past the default packet size fills them (the
        // transport's default payload fits the default packet).
        c.max_payload = if packet > NodeConfig::new().max_packet_size {
            c.max_payload.max(room)
        } else {
            c.max_payload.min(room)
        };
        c
    }

    /// Starts a handshake with a destination heard in an announce. The session reports
    /// [`Event::SessionUp`] or [`Event::SessionClosed`] (`HandshakeTimeout`).
    pub fn connect(&mut self, now: Instant, to: &Address) -> Result<SessionId, Error> {
        self.invalidate();
        self.connect_min_rate(now, to, 0)
    }

    /// Like [`Self::connect`], asking relays for a path of at least `min_rate` bit/s (0: any).
    /// A relay that has none answers with a refusal: [`CloseReason::PathRefused`].
    pub fn connect_min_rate(
        &mut self,
        now: Instant,
        to: &Address,
        min_rate: u64,
    ) -> Result<SessionId, Error> {
        self.invalidate();
        self.connect_inner(now, to, min_rate, None)
    }

    /// Like [`Self::connect_min_rate`], with a datagram for the destination's application that
    /// goes in the first packet when it can: the destination
    /// advertises early data, we know the Unix time ([`Self::set_unix_time`]), and the
    /// initiation fits `EARLY_INIT_MAX` and the first hop's MTU. Otherwise, or if the
    /// destination refuses it, it is sent as an ordinary datagram once the session is up. Either
    /// way it is delivered at most once per session; but early data can be replayed to the
    /// destination by someone who recorded it, within [`EARLY_WINDOW_MS`] if it restarted, so
    /// only send what is safe to repeat (idempotent requests, or ones with their own deadline).
    pub fn connect_early(
        &mut self,
        now: Instant,
        to: &Address,
        min_rate: u64,
        data: &[u8],
    ) -> Result<SessionId, Error> {
        self.invalidate();
        self.connect_inner(now, to, min_rate, Some(data))
    }

    /// The Unix time (ms) at `now`, `unix_ms` as the caller's wall clock reads it. Needed to
    /// accept early data; a node without a clock never accepts any (initiators still connect
    /// to it, and their data comes after the handshake).
    pub fn set_unix_time(&mut self, now: Instant, unix_ms: u64) {
        self.invalidate();
        let first = self.unix_offset.is_none();
        self.unix_offset = ZeroOpt::Some(unix_ms as i64 - now.as_ms() as i64);
        if first {
            self.early_open = unix_ms.saturating_add(EARLY_WINDOW_MS);
        }
    }

    fn unix_ms(&self, now: Instant) -> Option<u64> {
        self.unix_offset
            .map(|o| (now.as_ms() as i64 + o).max(0) as u64)
    }

    /// Whether to accept early data sent at Unix time `sent` by the initiation with
    /// ephemeral key `e`; if so, it is remembered so a replay is refused.
    fn early_ok(&mut self, now: Instant, sent: u64, e: &[u8; 32]) -> bool {
        if !self.cfg.early_data {
            return false;
        }
        let Some(t) = self.unix_ms(now) else {
            return false;
        };
        if t < self.early_open || t.abs_diff(sent) > EARLY_WINDOW_MS {
            return false;
        }
        let key: [u8; 8] = e[..8].try_into().unwrap_or_default();
        let mut free = None;
        for (k, slot) in self.early_seen.iter_mut().enumerate() {
            match slot {
                ZeroOpt::Some((seen, until)) if *until > t => {
                    if *seen == key {
                        return false;
                    }
                }
                _ => {
                    slot.clear();
                    free.get_or_insert(k);
                }
            }
        }
        let Some(k) = free else {
            return false;
        };
        // Remembered until no copy of it can pass the time check any more.
        self.early_seen[k] = ZeroOpt::Some((key, sent.max(t) + EARLY_WINDOW_MS));
        true
    }

    fn connect_inner(
        &mut self,
        now: Instant,
        to: &Address,
        min_rate: u64,
        early: Option<&[u8]>,
    ) -> Result<SessionId, Error> {
        let entry = *self
            .announces
            .get(to)
            .filter(|e| !e.broken)
            .ok_or(Error::UnknownDestination)?;
        if entry.requires_pq() && !self.pq_enabled() {
            return Err(Error::InvalidKey);
        }
        let rs = entry.public_key.x25519().ok_or(Error::InvalidKey)?;
        // The cheapest route that carries `min_rate`, else the widest if it does; to a
        // destination of another area, its area's over the backbone.
        let (route, area) = self.route_for(&entry, min_rate)?;
        let i = self
            .slots
            .iter()
            .position(ZeroOpt::is_none)
            .ok_or(Error::NoSlot)?;
        let link = self.new_link_id().ok_or(Error::NoSlot)?;
        let mut transport = self
            .factory
            .create(self.transport_cfg(true, self.interface(route.iface).mtu))
            .ok_or(Error::OutOfMemory)?;
        // Early data waits in the datagram queue too: sent after the handshake unless the
        // response says it was delivered.
        if let Some(d) = early {
            transport.send_datagram(d).map_err(Error::Datagram)?;
        }
        let first = self.interface(route.iface);
        let first_mtu = first.mtu;
        let path_arq = route.arq || first.arq;
        let want_pq = self.pq_enabled()
            && entry.supports_pq()
            && (entry.requires_pq()
                || (first_mtu >= PQ_DEFAULT_MIN_MTU
                    && crate::wire::rate::decode(entry.rate) >= PQ_DEFAULT_MIN_RATE_BPS));
        let use_aes = self.aes_gcm_enabled() && entry.supports_aes_gcm();
        // Suites 5/7 (initiator authenticated by ML-KEM too): their
        // ~1.2 KB response isn't fragmented, so only where it fits.
        let want_auth = want_pq
            && self.cfg.pq_auth
            && entry.supports_pq_auth()
            && (first_mtu == NO_MTU || first_mtu >= PQ_DEFAULT_MIN_MTU);
        let suite = match (want_auth, want_pq) {
            (true, _) => Suite::HybridAuthChaCha20Poly1305,
            (false, true) => Suite::HybridChaCha20Poly1305,
            (false, false) => Suite::ChaCha20Poly1305,
        }
        .with_aes_gcm(use_aes);
        // The initiation's limit: the first hop's MTU, and never more than the largest packet
        // the node sends (`max_packet_size`), which also bounds a link without an MTU: a
        // longer one would be dropped (the ~2.5 KB suite 5/7 initiation over plain UDP).
        let hs_limit = usize::from(first_mtu).min(self.cfg.max_packet_size);
        let room = HS_BUF.min(hs_limit);
        let early_in = early
            .filter(|_| {
                // Not in suites 5/7: early data would be delivered before the initiator's
                // ML-KEM key is proven.
                entry.supports_early_data()
                    && !suite.is_pq_auth()
                    && !(suite.is_pq() && first_mtu < PQ_DEFAULT_MIN_MTU)
            })
            .zip(self.unix_ms(now))
            .map(|(d, t)| (t, d));
        let mut params = [0u8; HS_BUF];
        let mut plen = self
            .encode_params_with(
                &transport,
                &link,
                route.iface,
                path_arq,
                early_in,
                false,
                &mut params,
            )
            // With early data, the initiation (longest link ID, an area ID, slack) must fit;
            // without, a too-small MTU is refused below (`PathMtuTooSmall`).
            .filter(|&n| {
                early_in.is_none()
                    || crate::noise::init_len_for_suite(suite, MAX_LINK_ID_LEN, n) + AREA_ID_LEN + 2
                        <= room
            });
        if plen.is_none() && early_in.is_some() {
            plen = self.encode_params(&transport, &link, route.iface, path_arq, &mut params);
        }
        let plen = plen.ok_or(Error::NoSlot)?;
        let area_extra = if area.is_some() && cfg!(feature = "relay") {
            AREA_ID_LEN
        } else {
            0
        };
        let expected_len =
            crate::noise::init_len_for_suite(suite, link.as_bytes().len(), plen) + area_extra;
        let frag_chunk = if suite.is_pq() && expected_len > hs_limit {
            // A PQ initiation longer than the limit (a small-MTU path with `CAP_PQ_REQUIRED`,
            // Q2, or suites 5/7 anywhere): fragment it. Reserve room for an 8-byte area ID in
            // case a downstream boundary inserts one.
            let hdr = handshake_frag_header_len(link.as_bytes().len()) + AREA_ID_LEN;
            let chunk = hs_limit.saturating_sub(hdr);
            if chunk < 64 {
                return Err(Error::PathMtuTooSmall);
            }
            chunk as u16
        } else {
            if expected_len > hs_limit {
                return Err(Error::PathMtuTooSmall);
            }
            0
        };
        let timers = Timers::new(&self.cfg, entry.rate, entry.hops, expected_len as u64);

        #[cfg(feature = "pq")]
        if suite.is_pq() {
            if let Some(remote_ek) =
                self.pq
                    .cache_get(&entry.public_key, entry.pq_id().as_ref(), now)
            {
                let mut e = [0u8; 32];
                self.rng.fill_bytes(&mut e);
                let mut kem_rand = [0u8; 32];
                self.rng.fill_bytes(&mut kem_rand);
                let mut hs =
                    Initiator::new_with_suite(&self.x_secret, &rs, &entry.name_hash.0, e, suite);
                zeroize(&mut e);
                let mut hs_buf = [0u8; HS_BUF];
                let (_, dsa_hash) = self.pq.local_pq_id();
                let local_auth = suite
                    .is_pq_auth()
                    .then(|| (self.pq.local_kem().0, &dsa_hash));
                let hs_len = hs
                    .write_init_pq(
                        &remote_ek,
                        &kem_rand,
                        local_auth,
                        &params[..plen],
                        &mut hs_buf,
                        &to.0,
                        link.as_bytes(),
                        crate::wire::rate::encode_ceil(min_rate),
                    )
                    .map_err(|_| Error::InvalidKey)?;
                zeroize(&mut kem_rand);
                let hs_len = match area {
                    Some(a) if cfg!(feature = "relay") => {
                        insert_init_area(&mut hs_buf, hs_len, &a).map_err(|_| Error::NoSlot)?
                    }
                    _ => hs_len,
                };
                hs_buf[INIT_RATE_OFFSET] = first.rate;
                hs_buf[INIT_RATE_OFFSET + 1] = first.rate;
                hs_buf[INIT_MTU_OFFSET..INIT_MTU_OFFSET + 2]
                    .copy_from_slice(&first_mtu.to_le_bytes());
                self.announces.pin(to);
                self.insert_slot(
                    i,
                    Slot {
                        timers,
                        phase: Phase::Initiating {
                            hs,
                            next_retx: now.add_ms(timers.retry_ms),
                            tries: 1,
                        },
                        transport,
                        local_link_id: link,
                        initiator: true,
                        address: *to,
                        peer_static: None,
                        #[cfg(feature = "pq")]
                        peer_pq: None,
                        iface: route.iface,
                        peer: route.peer,
                        peer_max_packet: self.cfg.max_packet_size.min(usize::from(first_mtu)),
                        hop_lost: false,
                        extra: None,
                        next_path: 0,
                        primary_recv: now,
                        primary_suspect: None,
                        last_recv: now,
                        last_send: now,
                        hs_buf,
                        hs_len,
                        hs_tx: true,
                        frag_chunk,
                        frag_next: 0,
                        pq_required: entry.requires_pq(),
                        init_rs: rs,
                        init_name_hash: entry.name_hash,
                        init_area: area,
                        init_min_rate: min_rate,
                        hs_extra: false,
                        init_e: [0; 32],
                        confirmed: true,
                        alias: None,
                        up_pending: false,
                        ev: 0,
                        closed: None,
                        probed: None,
                        fast_path: false,
                        path_arq,
                        reroute_key: [0; 32],
                        reroute_ctr: 0,
                        repair: None,
                        repair_retry: now,
                        reroute_due: false,
                        reroute_wait: false,
                        add_path_due: false,
                        add_path_wait: false,
                        add_path_tries: 0,
                        add_path_at: now,
                        cand: None,
                        peer_link: None,
                        peer_public: [0; PUBLIC_ADDR_MAX],
                        peer_public_len: 0,
                        hint_ev: false,
                        punched: false,
                        hint_sends: 0,
                        hint_at: now,
                        repair_ev: 0,
                    },
                );
                return Ok(SessionId {
                    index: i as u16,
                    generation: self.generations[i],
                });
            }
            // Cache miss: fetch the peer's signed ML-KEM-768 key record on demand.
            let max_chunk = if first_mtu == NO_MTU {
                crate::wire::packet::KEM_RECORD_LEN as u16
            } else {
                usize::from(first_mtu)
                    .saturating_sub(KEM_REPLY_HEADER_LEN)
                    .min(crate::wire::packet::KEM_RECORD_LEN) as u16
            };
            let mut req_id = [0u8; REQUEST_ID_LEN];
            self.rng.fill_bytes(&mut req_id);
            let kem_retry_ms = (timers.retry_ms / 2).max(250);
            if !self.pq.start_fetch(
                entry.public_key,
                entry.pq_id(),
                *to,
                area,
                route.iface,
                route.peer,
                req_id,
                max_chunk,
                now,
                kem_retry_ms,
                self.cfg.handshake_tries,
            ) {
                return Err(Error::NoSlot);
            }
            let mut hs_buf = [0u8; HS_BUF];
            hs_buf[..plen].copy_from_slice(&params[..plen]);
            self.announces.pin(to);
            self.insert_slot(
                i,
                Slot {
                    timers,
                    phase: Phase::FetchingKem {
                        peer_pk: entry.public_key,
                        rs,
                        name_hash: entry.name_hash,
                        area,
                        min_rate,
                        suite,
                    },
                    transport,
                    local_link_id: link,
                    initiator: true,
                    address: *to,
                    peer_static: None,
                    #[cfg(feature = "pq")]
                    peer_pq: None,
                    iface: route.iface,
                    peer: route.peer,
                    peer_max_packet: self.cfg.max_packet_size.min(usize::from(first_mtu)),
                    hop_lost: false,
                    extra: None,
                    next_path: 0,
                    primary_recv: now,
                    primary_suspect: None,
                    last_recv: now,
                    last_send: now,
                    hs_buf,
                    hs_len: plen,
                    hs_tx: false,
                    frag_chunk,
                    frag_next: 0,
                    pq_required: entry.requires_pq(),
                    init_rs: rs,
                    init_name_hash: entry.name_hash,
                    init_area: area,
                    init_min_rate: min_rate,
                    hs_extra: false,
                    init_e: [0; 32],
                    confirmed: true,
                    alias: None,
                    up_pending: false,
                    ev: 0,
                    closed: None,
                    probed: None,
                    fast_path: false,
                    path_arq,
                    reroute_key: [0; 32],
                    reroute_ctr: 0,
                    repair: None,
                    repair_retry: now,
                    reroute_due: false,
                    reroute_wait: false,
                    add_path_due: false,
                    add_path_wait: false,
                    add_path_tries: 0,
                    add_path_at: now,
                    cand: None,
                    peer_link: None,
                    peer_public: [0; PUBLIC_ADDR_MAX],
                    peer_public_len: 0,
                    hint_ev: false,
                    punched: false,
                    hint_sends: 0,
                    hint_at: now,
                    repair_ev: 0,
                },
            );
            return Ok(SessionId {
                index: i as u16,
                generation: self.generations[i],
            });
        }

        let mut e = [0u8; 32];
        self.rng.fill_bytes(&mut e);
        let mut hs = Initiator::new_with_suite(&self.x_secret, &rs, &entry.name_hash.0, e, suite);
        zeroize(&mut e);
        let mut hs_buf = [0u8; HS_BUF];
        let hs_len = hs
            .write_init(
                &params[..plen],
                &mut hs_buf,
                &to.0,
                link.as_bytes(),
                crate::wire::rate::encode_ceil(min_rate),
            )
            .map_err(|_| Error::InvalidKey)?;
        let hs_len = match area {
            Some(a) if cfg!(feature = "relay") => {
                insert_init_area(&mut hs_buf, hs_len, &a).map_err(|_| Error::NoSlot)?
            }
            _ => hs_len,
        };
        // Path rate and MTU: start at our first hop's.
        // Fail now rather than time out on drops for size.
        if first_mtu != NO_MTU && hs_len > usize::from(first_mtu) {
            return Err(Error::PathMtuTooSmall);
        }
        hs_buf[INIT_RATE_OFFSET] = first.rate;
        hs_buf[INIT_RATE_OFFSET + 1] = first.rate;
        hs_buf[INIT_MTU_OFFSET..INIT_MTU_OFFSET + 2].copy_from_slice(&first_mtu.to_le_bytes());
        // If this boundary holds a verified signed path segment toward the remote hierarchical
        // area, wrap the initiation in a `KIND_SOURCE_PATH` envelope and route via the chosen hop.
        #[cfg(feature = "alloc")]
        let (mut route, mut hs_len) = (route, hs_len);
        #[cfg(not(feature = "alloc"))]
        let (route, hs_len) = (route, hs_len);
        #[cfg(feature = "alloc")]
        if cfg!(feature = "relay")
            && self.is_backbone(route.iface)
            && let (Some(a), Some(src_loc)) = (area, self.own_location())
            && let Some(dst_loc) = Location::from_area_id(&AreaId(a))
            && let Some(seg) = self.select_path_segment(now, src_loc, dst_loc)
        {
            let cursor = if seg.first().is_some_and(|h| h.location == src_loc) {
                1u8
            } else {
                0u8
            };
            if let Some(target_hop) = seg.hop(usize::from(cursor))
                && let Ok(seg_route) =
                    self.route_to_area(&target_hop.location.to_area_id().0, min_rate)
            {
                let seg_mtu = self.interface(seg_route.iface).mtu;
                let wrapped_len = SOURCE_PATH_HEADER_LEN + seg.encoded_len() + hs_len;
                if wrapped_len <= HS_BUF
                    && (seg_mtu == NO_MTU || wrapped_len <= usize::from(seg_mtu))
                {
                    let mut wrapped = [0u8; HS_BUF];
                    if let Some(n) = write_source_path(
                        cursor,
                        src_loc,
                        dst_loc,
                        &seg,
                        &hs_buf[..hs_len],
                        &mut wrapped,
                    ) {
                        hs_buf = wrapped;
                        hs_len = n;
                        route = seg_route;
                        self.stats.path_seg_routed += 1;
                    }
                }
            }
        }
        self.announces.pin(to);
        self.insert_slot(
            i,
            Slot {
                timers,
                phase: Phase::Initiating {
                    hs,
                    next_retx: now.add_ms(timers.retry_ms),
                    tries: 1,
                },
                transport,
                local_link_id: link,
                initiator: true,
                address: *to,
                peer_static: None,
                #[cfg(feature = "pq")]
                peer_pq: None,
                iface: route.iface,
                peer: route.peer,
                peer_max_packet: self.cfg.max_packet_size.min(usize::from(first_mtu)),
                hop_lost: false,
                extra: None,
                next_path: 0,
                primary_recv: now,
                primary_suspect: None,
                last_recv: now,
                last_send: now,
                hs_buf,
                hs_len,
                hs_tx: true,
                frag_chunk,
                frag_next: 0,
                pq_required: entry.requires_pq(),
                init_rs: rs,
                init_name_hash: entry.name_hash,
                init_area: area,
                init_min_rate: min_rate,
                hs_extra: false,
                init_e: [0; 32],
                confirmed: true,
                alias: None,
                up_pending: false,
                ev: 0,
                closed: None,
                probed: None,
                fast_path: false,
                path_arq,
                reroute_key: [0; 32],
                reroute_ctr: 0,
                repair: None,
                repair_retry: now,
                reroute_due: false,
                reroute_wait: false,
                add_path_due: false,
                add_path_wait: false,
                add_path_tries: 0,
                add_path_at: now,
                cand: None,
                peer_link: None,
                peer_public: [0; PUBLIC_ADDR_MAX],
                peer_public_len: 0,
                hint_ev: false,
                punched: false,
                hint_sends: 0,
                hint_at: now,
                repair_ev: 0,
            },
        );
        Ok(self.handle(i))
    }

    /// The route to use for path-table entry `e` with `min_rate` bit/s, and the area ID the
    /// initiation must carry (a destination of another area, reached over the backbone).
    fn route_for(
        &self,
        e: &AnnounceEntry,
        min_rate: u64,
    ) -> Result<(Route, Option<[u8; AREA_ID_LEN]>), Error> {
        if self.is_backbone(e.iface)
            && let Some(a) = e.area()
        {
            return match self.route_to_area(&a, min_rate) {
                Ok(r) => Ok((r, Some(a))),
                Err(RefuseReason::MinRate) => Err(Error::NoRouteForRate),
                Err(_) => Err(Error::UnknownDestination),
            };
        }
        [Some(e.route()), e.wide]
            .into_iter()
            .flatten()
            .find(|r| crate::wire::rate::decode(r.rate) >= min_rate)
            .map(|r| (r, None))
            .ok_or(Error::NoRouteForRate)
    }

    /// Closes a session gracefully (CLOSE with code 0). [`Event::SessionClosed`] follows.
    pub fn close(&mut self, id: SessionId) -> Result<(), Error> {
        self.invalidate();
        let idx = self.slot_index(id).ok_or(Error::UnknownSession)?;
        let s = self.slots[idx].as_mut().ok_or(Error::UnknownSession)?;
        match s.phase {
            Phase::Established(_) => s.transport.close(stream::error_code::NO_ERROR),
            #[cfg(feature = "pq")]
            Phase::FetchingKem { peer_pk, .. } => {
                s.closed
                    .get_or_insert(CloseReason::Local(stream::error_code::NO_ERROR));
                let still_needed = self.slots.iter().flatten().any(|other| {
                    other.closed.is_none()
                        && matches!(other.phase, Phase::FetchingKem { peer_pk: pk, .. } if pk == peer_pk)
                });
                if !still_needed {
                    self.pq.cancel_peer(&peer_pk);
                }
            }
            Phase::Initiating { .. } => {
                s.closed
                    .get_or_insert(CloseReason::Local(stream::error_code::NO_ERROR));
            }
        }
        Ok(())
    }

    /// Who a session is with.
    pub fn session_info(&self, id: SessionId) -> Option<SessionInfo> {
        let s = self.slots[self.slot_index(id)?].as_ref()?;
        Some(SessionInfo {
            initiator: s.initiator,
            established: matches!(s.phase, Phase::Established(_)),
            address: s.address,
            peer_static: s.peer_static,
            #[cfg(feature = "pq")]
            peer_pq: s.peer_pq,
            #[cfg(not(feature = "pq"))]
            peer_pq: None,
            iface: s.iface,
            peer: s.peer,
        })
    }

    /// Transport counters of a session.
    pub fn session_stats(&self, id: SessionId) -> Option<Stats> {
        Some(self.slots[self.slot_index(id)?].as_ref()?.transport.stats())
    }

    /// Opens a stream on an established session.
    pub fn open_stream(&mut self, id: SessionId) -> Result<u64, Error> {
        self.invalidate();
        self.established_mut(id)?
            .open_stream()
            .map_err(Error::Stream)
    }

    /// Queues stream data; returns how much fit (possibly 0: try again after more input).
    pub fn stream_write(
        &mut self,
        id: SessionId,
        stream: u64,
        data: &[u8],
    ) -> Result<usize, Error> {
        self.invalidate();
        self.established_mut(id)?
            .stream_write(stream, data)
            .map_err(Error::Stream)
    }

    /// Room in a stream's send buffer.
    pub fn stream_writable(&mut self, id: SessionId, stream: u64) -> Option<usize> {
        self.invalidate();
        self.established_mut(id).ok()?.stream_writable(stream)
    }

    /// Ends our direction of a stream.
    pub fn stream_finish(&mut self, id: SessionId, stream: u64) -> Result<(), Error> {
        self.invalidate();
        self.established_mut(id)?
            .stream_finish(stream)
            .map_err(Error::Stream)
    }

    /// Reads in-order stream data.
    pub fn stream_read(
        &mut self,
        id: SessionId,
        stream: u64,
        buf: &mut [u8],
    ) -> Result<StreamRead, Error> {
        self.invalidate();
        self.established_mut(id)?
            .stream_read(stream, buf)
            .map_err(Error::Stream)
    }

    /// Sets a stream's urgency (0 = most urgent … 7, default 3) and incremental flag
    /// (round-robin with other incremental streams of the same urgency, rather than one at a
    /// time in open order). Streams from [`Self::open_stream`] start incremental.
    pub fn set_stream_urgency(
        &mut self,
        id: SessionId,
        stream: u64,
        urgency: u8,
        incremental: bool,
    ) -> Result<(), Error> {
        self.invalidate();
        self.established_mut(id)?
            .set_stream_priority(stream, urgency, incremental)
            .map_err(Error::Stream)
    }

    /// Abandons our direction of a stream (RESET_STREAM): nothing more of it is sent.
    pub fn reset_stream(
        &mut self,
        id: SessionId,
        stream: u64,
        error_code: u64,
    ) -> Result<(), Error> {
        self.invalidate();
        self.established_mut(id)?
            .stream_reset(stream, error_code)
            .map_err(Error::Stream)
    }

    /// Stops receiving a stream (STOP_SENDING): its data is discarded and the peer is asked
    /// to reset it.
    pub fn stop_sending(
        &mut self,
        id: SessionId,
        stream: u64,
        error_code: u64,
    ) -> Result<(), Error> {
        self.invalidate();
        self.established_mut(id)?
            .stream_stop(stream, error_code)
            .map_err(Error::Stream)
    }

    /// Sends `data` as one message (a unidirectional stream) and returns its stream ID. With
    /// a deadline, the message is abandoned if not fully acknowledged by then; the receiver
    /// then gets [`Event::MessageDropped`] instead of [`Event::Message`]. Fails with
    /// [`StreamError::NoSlot`] while the peer's message credit is used up (try again after
    /// more input) and [`StreamError::TooLarge`] for a message larger than the peer's stream
    /// window.
    pub fn send_message(
        &mut self,
        id: SessionId,
        data: &[u8],
        opts: MessageOpts,
    ) -> Result<u64, Error> {
        self.invalidate();
        self.established_mut(id)?
            .send_message(data, opts)
            .map_err(Error::Stream)
    }

    /// [`Self::send_message`] superseding earlier messages with the same `key`: those not yet
    /// fully acknowledged are reset with `reset_code::SUPERSEDED` (the receiver gets
    /// [`Event::MessageDropped`] for them).
    pub fn send_latest_message(
        &mut self,
        id: SessionId,
        data: &[u8],
        opts: MessageOpts,
        key: u64,
    ) -> Result<u64, Error> {
        self.invalidate();
        self.established_mut(id)?
            .send_latest_message(data, opts, key)
            .map_err(Error::Stream)
    }

    /// Reads a complete message (see [`Event::Message`]) into `buf`, returning its length.
    /// `buf` must hold the whole message ([`StreamError::TooLarge`] otherwise, nothing
    /// consumed).
    pub fn read_message(
        &mut self,
        id: SessionId,
        stream: u64,
        buf: &mut [u8],
    ) -> Result<usize, Error> {
        self.invalidate();
        self.established_mut(id)?
            .read_message(stream, buf)
            .map_err(Error::Stream)
    }

    /// Refuses a message (complete or still arriving): it is discarded and the sender is
    /// asked to stop sending it.
    pub fn refuse_message(&mut self, id: SessionId, stream: u64) -> Result<(), Error> {
        self.invalidate();
        self.established_mut(id)?
            .refuse_message(stream)
            .map_err(Error::Stream)
    }

    /// The largest datagram the session can send: it travels in one packet, so the path MTU
    /// learned at the handshake bounds it (about 200 bytes over LoRa) as well as the transport.
    pub fn max_datagram_len(&self, id: SessionId) -> Option<usize> {
        let room = self
            .slot(id)?
            .peer_max_packet
            .checked_sub(MAX_DATA_HEADER + TAG_LEN + 1)?;
        Some(room.saturating_sub(crate::wire::varint::encoded_len(room as u64)))
    }

    /// `TooLarge` for a datagram the session's path can't carry: queued, it would never go out.
    fn check_datagram_len(&self, id: SessionId, len: usize) -> Result<(), Error> {
        match self.max_datagram_len(id) {
            Some(max) if len > max => Err(Error::Datagram(DatagramError::TooLarge)),
            _ => Ok(()),
        }
    }

    /// Queues an unreliable datagram (urgency 3, no deadline).
    pub fn send_datagram(&mut self, id: SessionId, data: &[u8]) -> Result<(), Error> {
        self.invalidate();
        self.check_datagram_len(id, data.len())?;
        self.established_mut(id)?
            .send_datagram(data)
            .map_err(Error::Datagram)
    }

    /// Queues an unreliable datagram with an urgency and an optional deadline (dropped unsent
    /// if still queued then).
    pub fn send_datagram_with(
        &mut self,
        id: SessionId,
        data: &[u8],
        opts: MessageOpts,
    ) -> Result<(), Error> {
        self.invalidate();
        self.check_datagram_len(id, data.len())?;
        self.established_mut(id)?
            .send_datagram_with(data, opts)
            .map_err(Error::Datagram)
    }

    /// Receives the group values of `group` from now on ([`Event::Group`], [`Self::recv_group`]).
    /// False if [`MAX_GROUPS`] are joined already.
    pub fn join_group(&mut self, group: &Group) -> bool {
        self.invalidate();
        self.groups.join(group)
    }

    /// Says whether every neighbour on `iface` hears one broadcast, so group values may be sent
    /// on it, for media that aren't marked [`IfaceParams::shared`] (a bus with hidden nodes, a
    /// radio channel). Shared interfaces always may.
    pub fn set_group_capable(&mut self, iface: IfaceId, capable: bool) {
        if usize::from(iface) < 64 {
            if capable {
                self.groups.capable |= 1 << iface;
            } else {
                self.groups.capable &= !(1 << iface);
            }
        }
    }

    /// Whether group values may be sent on `iface`.
    pub fn group_capable(&self, iface: IfaceId) -> bool {
        usize::from(iface) < self.iface_count
            && (self.ifaces[usize::from(iface)].shared
                || (usize::from(iface) < 64 && self.groups.capable & (1 << iface) != 0))
    }

    /// Stops receiving `group`'s values.
    pub fn leave_group(&mut self, group: &Group) {
        self.invalidate();
        self.groups.leave(group);
    }

    /// Queues `payload` as a group value for every neighbour on `iface` (graph.md §8.3). Fails
    /// if the interface doesn't exist, isn't shared (a point-to-point link), the packet is over
    /// its MTU, or [`GROUP_OUT`] values are already waiting.
    pub fn send_group(
        &mut self,
        iface: IfaceId,
        group: &Group,
        payload: &[u8],
    ) -> Result<(), GroupError> {
        self.invalidate();
        let p = self
            .ifaces
            .get(usize::from(iface))
            .filter(|_| usize::from(iface) < self.iface_count)
            .ok_or(GroupError::NoInterface)?;
        if !p.shared && self.groups.capable & (1 << iface) == 0 {
            return Err(GroupError::NotShared);
        }
        let len = GROUP_HEADER + payload.len();
        if len > self.group_mtu(iface) {
            return Err(GroupError::TooLarge);
        }
        if self.groups.out_full() {
            return Err(GroupError::Full);
        }
        self.groups
            .push_out(iface, group, payload)
            .ok_or(GroupError::TooLarge)
    }

    /// The largest group value `iface` carries, header included.
    pub fn group_mtu(&self, iface: IfaceId) -> usize {
        let mtu = self
            .ifaces
            .get(usize::from(iface))
            .map_or(0, |p| usize::from(p.mtu));
        let mtu = mtu.min(self.cfg.max_packet_size);
        #[cfg(not(feature = "alloc"))]
        let mtu = mtu.min(GROUP_SLOT);
        mtu
    }

    /// Pops a received group value: the interface it came in on, its group and its payload.
    #[cfg(feature = "alloc")]
    pub fn recv_group(&mut self) -> Option<(IfaceId, Group, alloc::vec::Vec<u8>)> {
        self.invalidate();
        self.groups.inbox.pop_front()
    }

    /// Pops a received group value into `buf`: the interface it came in on, its group and the
    /// payload's length. `None` if there is none, or it doesn't fit `buf` (it stays queued).
    pub fn recv_group_into(&mut self, buf: &mut [u8]) -> Option<(IfaceId, Group, usize)> {
        self.invalidate();
        self.groups.pop_in(buf)
    }

    /// A group value heard: kept if its group is joined.
    fn on_group(&mut self, iface: IfaceId, data: &[u8]) -> bool {
        let Some((group, payload)) = parse_group(data) else {
            return false;
        };
        if !self.groups.joined(group) {
            return false;
        }
        let first = self.groups.in_len() == 0;
        if self.groups.push_in(iface, group, payload) {
            self.stats.group_values_dropped += 1;
        }
        if first && self.groups.in_len() > 0 {
            self.push_event(Event::Group);
        }
        true
    }

    /// Pops a received datagram (also works while the session is closing).
    pub fn recv_datagram(&mut self, id: SessionId, buf: &mut [u8]) -> Option<usize> {
        self.invalidate();
        self.slot_mut(id).ok()?.transport.recv_datagram(buf)
    }

    // -----------------------------------------------------------------------------------------
    // Input
    // -----------------------------------------------------------------------------------------

    /// Processes one received packet. `data` is decrypted in place (no second buffer), so its
    /// contents are unspecified afterwards.
    pub fn handle_packet(&mut self, now: Instant, iface: IfaceId, peer: PeerId, data: &mut [u8]) {
        self.invalidate();
        self.live.heard(now, iface, peer);
        if !self.relays_sessions() {
            self.count_heard(now, iface, data.len());
        }
        self.dispatch(now, iface, peer, data, false);
    }

    /// Starts a receive batch at `now`. Amortises neighbour liveness, byte accounting,
    /// session lookup, ACK scheduling, and timeout-cache invalidation across packets handed to
    /// the returned [`RecvBatch`]. Dropping the batch (or calling [`RecvBatch::finish`])
    /// finalises deferred session bookkeeping.
    pub fn recv_batch(&mut self, now: Instant) -> RecvBatch<'_, F, G, W, S, D, A> {
        self.invalidate();
        RecvBatch {
            node: self,
            now,
            last_live: None,
            heard: None,
            last_slot: None,
            touched: [0; 8],
            n_touched: 0,
            overflow: false,
            finished: false,
        }
    }

    /// A re-route initiation for one of this node's destinations (routing.md §5), hop-sealed
    /// or not: its plain bytes are written to `out` and their length returned. It belongs to an
    /// existing session, which only the node holding the session can recognise (by its token).
    /// A driver that splits sessions over several nodes gives it to all of them.
    pub fn reroute_init(&self, data: &[u8], out: &mut [u8]) -> Option<usize> {
        let len = match arq::hop_kind(data) {
            Some(hop_seal::KIND_SEALED_HOP) => {
                hop_seal::unseal_hop(&self.x_secret, &self.x_pub, data, out)?
            }
            None => {
                out.get_mut(..data.len())?.copy_from_slice(data);
                data.len()
            }
            Some(_) => return None,
        };
        let plain = &out[..len];
        let tb = peek_type(plain).ok()?;
        if tb.packet_type != PacketType::HandshakeInit
            || plain.get(1).is_none_or(|b| b & HOP_FLAG_REROUTE == 0)
        {
            return None;
        }
        let (h, _) = InitHeader::parse(plain).ok()?;
        let ours = self
            .dests
            .iter()
            .flatten()
            .any(|d| d.address.0 == *h.destination);
        ours.then_some(len)
    }

    /// For a platform running several nodes (shards) behind one socket: if `data` is a handshake
    /// initiation for one of our destinations, plain or hop-sealed, returns its ephemeral key
    /// and, if it was sealed, the unsealed initiation's length in `out` (`out` needs
    /// `data.len()` bytes). The platform then picks the shard that takes the new session (the
    /// same one for a retransmission, which carries the same key) and hands it the initiation;
    /// see `kin_std::driver`. `None` for anything else.
    pub fn own_init(&self, data: &[u8], out: &mut [u8]) -> Option<([u8; 32], Option<usize>)> {
        let (inner, sealed) = match arq::hop_kind(data) {
            Some(hop_seal::KIND_SEALED_HOP) => {
                let len = hop_seal::unseal_hop(&self.x_secret, &self.x_pub, data, out)?;
                (&out[..len], Some(len))
            }
            None => (data, None),
            Some(_) => return None,
        };
        let (dest, key) = if let Ok(init) = HandshakeInit::parse(inner) {
            (*init.destination, *init.ephemeral)
        } else if let Ok(frag) = HandshakeFrag::parse(inner) {
            let mut k = [0u8; 32];
            let n = frag.reverse_label.len().min(8);
            k[..n].copy_from_slice(&frag.reverse_label[..n]);
            k[8..24].copy_from_slice(frag.destination);
            (*frag.destination, k)
        } else {
            return None;
        };
        let ours = self.dests.iter().flatten().any(|d| d.address.0 == dest);
        ours.then_some((key, sealed))
    }

    /// Like [`Self::handle_packet`] for a data packet another thread already opened with a
    /// session's [`OpenShare`](crate::session::OpenShare) (`pn` and `id` as
    /// [`OpenShare::open_into`](crate::session::OpenShare::open_into) returned them): the
    /// packet number still goes through the session's replay window.
    #[cfg(all(feature = "alloc", target_has_atomic = "64"))]
    pub fn handle_opened(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &mut [u8],
        pn: u64,
        id: u64,
    ) {
        self.invalidate();
        self.live.heard(now, iface, peer);
        if !self.relays_sessions() {
            self.count_heard(now, iface, data.len());
        }
        if !self.on_data(now, iface, peer, data, Some((pn, id))) {
            self.stats.packets_dropped += 1;
        }
    }

    /// Changes whenever a session is established or removed: when it differs from the last
    /// value seen, [`Self::open_shares`] has changed.
    pub fn sessions_version(&self) -> u64 {
        self.sessions_version
    }

    /// Calls `f` with the receive key of every open established session, for another thread
    /// to open their packets ([`Self::handle_opened`]).
    #[cfg(all(feature = "alloc", target_has_atomic = "64"))]
    pub fn open_shares(&mut self, mut f: impl FnMut(alloc::sync::Arc<crate::session::OpenShare>)) {
        for s in self.slots.iter_mut().flatten() {
            if s.closed.is_none()
                && let Phase::Established(session) = &mut s.phase
            {
                f(session.open_share());
            }
        }
    }

    fn dispatch(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &mut [u8],
        from_arq: bool,
    ) {
        let ok = match peek_type(data).map(|t| t.packet_type) {
            Ok(PacketType::Announce) => self.on_announce(now, iface, peer, data),
            Ok(PacketType::HandshakeInit) => self.on_init(now, iface, peer, data, from_arq),
            Ok(PacketType::HandshakeResp) => self.on_resp(now, iface, peer, data, from_arq),
            Ok(PacketType::Data) => self.on_data(now, iface, peer, data, None),
            Ok(PacketType::Path) => self.on_path(now, iface, peer, data, from_arq),
            Ok(PacketType::Routed) if cfg!(feature = "relay") => {
                self.on_envelope(now, iface, peer, data)
            }
            Ok(PacketType::Control) if arq::hop_kind(data).is_some() => {
                return self.on_hop(now, iface, peer, data, from_arq);
            }
            // Echoes are the driver's; only punches reach the node.
            Ok(PacketType::Control) => self.on_punch(now, iface, peer, data),
            Ok(PacketType::Routed) | Err(_) => false,
        };
        if !ok {
            self.stats.packets_dropped += 1;
        }
    }

    /// A hop-recovery frame or acknowledgement, liveness probe,
    /// hop-sealed initiation, or source-routed initiation.
    /// Accepted on any interface.
    fn on_hop(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &mut [u8],
        from_arq: bool,
    ) {
        match arq::hop_kind(data) {
            Some(0) => match self.arq.on_frame(now, iface, peer, data) {
                // Never nested ARQ or wrapped liveness; hop-sealed (kind 4) and source-path
                // (kind 5) initiations are allowed.
                Some(at) if !matches!(arq::hop_kind(&data[at..]), Some(0..=3)) => {
                    self.dispatch(now, iface, peer, &mut data[at..], true);
                }
                _ => self.stats.packets_dropped += 1,
            },
            Some(1) => {
                if !self.arq.on_ack(now, iface, peer, data) {
                    self.stats.packets_dropped += 1;
                }
            }
            Some(hop_seal::KIND_SEALED_HOP) => {
                let mut plain = [0u8; HS_BUF];
                if let Some(len) =
                    hop_seal::unseal_hop(&self.x_secret, &self.x_pub, data, &mut plain)
                {
                    let ok = match peek_type(&plain[..len]) {
                        Ok(tb) if tb.packet_type == PacketType::HandshakeInit => {
                            self.on_init(now, iface, peer, &plain[..len], from_arq)
                        }
                        Ok(tb) if tb.packet_type == PacketType::Path => {
                            self.on_path(now, iface, peer, &plain[..len], from_arq)
                        }
                        _ => false,
                    };
                    if !ok {
                        self.stats.packets_dropped += 1;
                    }
                } else {
                    self.stats.packets_dropped += 1;
                }
            }
            Some(group::KIND_GROUP) => {
                if !self.on_group(iface, data) {
                    self.stats.packets_dropped += 1;
                }
            }
            Some(KIND_SOURCE_PATH) if cfg!(feature = "relay") => {
                let Some(env) = parse_source_path(data) else {
                    self.stats.path_seg_rejected += 1;
                    self.stats.packets_dropped += 1;
                    return;
                };
                let ok_seg = env
                    .segment
                    .verify_with_keys(self.unix_s(now), |loc| self.known_area_key(loc))
                    && env.segment.allows_transit(env.src, env.dst);
                let ok_final = ok_seg
                    && env.cursor + 1 == env.segment.len()
                    && env.segment.hop(env.cursor).is_some_and(|h| {
                        self.own_area.iter().flatten().next().is_some_and(|o| {
                            Location::from_area_id(&o.id) == Some(h.location)
                                && h.area_key == o.area_key
                        })
                    });
                if ok_final {
                    if !self.on_init(now, iface, peer, env.inner, from_arq) {
                        self.stats.packets_dropped += 1;
                    }
                } else {
                    self.stats.path_seg_rejected += 1;
                    self.stats.packets_dropped += 1;
                }
            }
            _ => {
                // Reserved sub-kinds (`grease_hop_kind`) are dropped like any unknown one, but
                // not counted: they are expected.
                let reserved = arq::hop_kind(data).is_some_and(|k| k % 31 == 27);
                if !self.live.on_packet(iface, peer, data) && !reserved {
                    self.stats.packets_dropped += 1;
                }
            }
        }
    }

    /// Watch the neighbours we route through: next hops of our routes and of the sessions we
    /// relay, and of our own sessions.
    fn refresh_liveness(&mut self, now: Instant) {
        let mut rate = [crate::wire::rate::UNLIMITED; MAX_NODE_IFACES];
        for (k, r) in rate.iter_mut().enumerate().take(self.iface_count) {
            *r = self.ifaces[k].rate;
        }
        let period = |iface: IfaceId| {
            liveness::period_ms(crate::wire::rate::decode(
                rate.get(usize::from(iface))
                    .copied()
                    .unwrap_or(crate::wire::rate::UNLIMITED),
            ))
        };
        self.live.begin_refresh();
        for e in self.announces.iter().filter(|e| !e.broken) {
            self.live.watch(now, e.iface, e.peer, period(e.iface));
        }
        for l in self.labels.iter(now) {
            self.live
                .watch(now, l.to.iface, l.to.peer, period(l.to.iface));
        }
        for s in self.slots.iter().flatten().filter(|s| s.closed.is_none()) {
            self.live.watch(now, s.iface, s.peer, period(s.iface));
        }
        self.live.end_refresh();
    }

    /// Hop-recovery counters.
    pub fn arq_stats(&self) -> arq::ArqStats {
        self.arq.stats
    }

    fn push_event(&mut self, e: Event) {
        if self.queue_len == EVENT_QUEUE {
            self.stats.events_dropped += 1;
            return;
        }
        self.queue[(self.queue_head + self.queue_len) % EVENT_QUEUE] = ZeroOpt::Some(e);
        self.queue_len += 1;
    }

    /// The sessions relayed through this node, one item per direction (label).
    pub fn relayed(&self, now: Instant) -> impl Iterator<Item = RelayedLabel> + '_ {
        self.labels.iter(now)
    }

    /// The driver lost the link to `(iface, peer)` (a TCP or BLE connection closed, or its
    /// link-level keepalives stopped): every route through that neighbour fails at once, so
    /// initiations and re-routes take another way (a boundary dies).
    /// Our own destinations (and area, on a boundary) are announced again, at most every
    /// [`LOST_ANNOUNCE_MS`]: routes to us through that neighbour broke elsewhere too, and a
    /// fresh announce mends them all at once instead of path request by path request.
    pub fn neighbour_lost(&mut self, now: Instant, iface: IfaceId, peer: PeerId) {
        self.invalidate();
        self.arq.forget(iface, peer);
        self.live.forget(iface, peer);
        for s in self.slots.iter_mut().flatten() {
            // A session with a second path drops the path through it, or moves to the
            // second if it was the first.
            if s.closed.is_none()
                && let Some(x) = s.extra
            {
                if (x.iface, x.peer) == (iface, peer) {
                    s.transport.remove_path(x.tp);
                    s.extra = None;
                    s.next_path = 0;
                    continue;
                }
                if (s.iface, s.peer) == (iface, peer) {
                    s.transport.promote_path(x.tp);
                    s.transport.remove_path(x.tp);
                    (s.iface, s.peer, s.primary_recv) = (x.iface, x.peer, x.last_recv);
                    if let (Phase::Established(session), Some(xl)) = (&mut s.phase, x.label) {
                        let _ = session.set_send_label(xl.as_bytes());
                    }
                    s.extra = None;
                    s.next_path = 0;
                    self.stats.paths_promoted += 1;
                    continue;
                }
            }
            // (Not during a handshake, which retries on its own, nor during a repair; not
            // with path-loss detection off, `NodeConfig::path_lost_ms` 0.)
            if self.cfg.path_lost_ms > 0
                && s.closed.is_none()
                && s.repair.is_none()
                && matches!(s.phase, Phase::Established(_))
                && (s.iface, s.peer) == (iface, peer)
            {
                s.hop_lost = true;
            }
        }
        self.announces.fail_via(iface, peer);
        if cfg!(feature = "relay") {
            self.bb_areas.fail_via(iface, peer);
        }
        if self
            .lost_announce
            .is_none_or(|t| now.since_ms(t) >= LOST_ANNOUNCE_MS)
        {
            self.lost_announce = ZeroOpt::Some(now);
            self.reannounce(now);
        }
    }

    /// Labels of sessions relayed through this node (two per session).
    pub fn relay_labels(&self) -> usize {
        self.labels.len()
    }

    /// Forwards `data` if it belongs to a session relayed through this node, or starts
    /// relaying one: writes the relabelled packet to `out` and returns
    /// where it goes. `None`: not for relaying, hand it to [`Self::handle_packet`].
    ///
    /// - An initiation for a destination that isn't ours, with
    ///   [`NodeConfig::relay_sessions`] on, goes to the path table's next hop under a new
    ///   reverse label, with `hops + 1`. If there is no usable route (none, hop limit, no
    ///   route fast enough for its minimum rate, or the interface doesn't relay) a
    ///   `path refused` goes back instead.
    /// - A response carrying one of our reverse labels goes back with the upstream's label,
    ///   and a new forward label.
    /// - Data and refusals carrying one of our labels go on with the next hop's label.
    ///
    /// No decryption, no copies but the one into `out` (give it `max_packet_size` + 8, + 4 for
    /// the hop-recovery wrapper: [`HOP_HEADER`]).
    /// Data over the outgoing interface's relay budget is dropped ([`Relayed::Dropped`]).
    pub fn relay_packet(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
        out: &mut [u8],
    ) -> Relayed {
        self.invalidate();
        if !self.relays_sessions() {
            return Relayed::No;
        }
        self.live.heard(now, iface, peer);
        if arq::hop_kind(data) == Some(0) {
            return match self.arq.check_frame(iface, peer, data) {
                // A duplicate (its ack was lost): acknowledge again, drop it.
                Some(None) => {
                    let _ = self.arq.on_frame(now, iface, peer, data);
                    Relayed::Dropped
                }
                Some(Some(at)) if !matches!(arq::hop_kind(&data[at..]), Some(0..=3)) => {
                    let r = self.relay_packet(now, iface, peer, &data[at..], out);
                    // Not ours to relay: `handle_packet` gets the frame and records it.
                    if !matches!(r, Relayed::No) {
                        let _ = self.arq.on_frame(now, iface, peer, data);
                    }
                    r
                }
                _ => Relayed::No,
            };
        }
        if arq::hop_kind(data) == Some(hop_seal::KIND_SEALED_HOP) {
            let mut plain = [0u8; HS_BUF];
            let Some(len) = hop_seal::unseal_hop(&self.x_secret, &self.x_pub, data, &mut plain)
            else {
                return Relayed::No;
            };
            let r = self.relay_unwrapped(now, iface, peer, &plain[..len], out);
            if let Relayed::Send(mut t) = r {
                self.hop_seal(&mut t, out);
                self.hop_wrap(now, &mut t, out);
                return Relayed::Send(t);
            }
            return r;
        }
        if arq::hop_kind(data) == Some(KIND_SOURCE_PATH) {
            let r = self.relay_source_path(now, iface, peer, data, out);
            if let Relayed::Send(mut t) = r {
                self.hop_seal(&mut t, out);
                self.hop_wrap(now, &mut t, out);
                return Relayed::Send(t);
            }
            return r;
        }
        let r = self.relay_unwrapped(now, iface, peer, data, out);
        if let Relayed::Send(mut t) = r {
            self.hop_seal(&mut t, out);
            self.hop_wrap(now, &mut t, out);
            return Relayed::Send(t);
        }
        r
    }

    /// Encrypts an outgoing unicast `HandshakeInit` to the next hop's X25519 key when known and
    /// within the interface MTU. Leaves `buf` untouched on fallback.
    fn hop_seal(&mut self, t: &mut Transmit, buf: &mut [u8]) {
        if !self.cfg.hide_destination {
            return;
        }
        let Dest::Unicast(peer) = t.dest else {
            return;
        };
        if !hop_seal::is_sealable_inner(&buf[..t.len]) {
            return;
        }
        let ifc = self.interface(t.iface);
        // Ultra-slow links (< 1 kbit/s, e.g. 40 bit/s) skip the 50-byte hop envelope so
        // 2-hop connect time stays within their airtime budget.
        if crate::wire::rate::decode(ifc.rate) < 1_000 {
            return;
        }
        let arq_extra = if ifc.arq { HOP_HEADER } else { 0 };
        let needed = t
            .len
            .saturating_add(hop_seal::HOP_SEAL_OVERHEAD + arq_extra);
        if buf.len() < needed || (ifc.mtu != NO_MTU && needed > usize::from(ifc.mtu)) {
            return;
        }
        let hop_key = self.live.hop_key(t.iface, peer).or_else(|| {
            let (h, _) = InitHeader::parse(&buf[..t.len]).ok()?;
            let e = self.announces.get(&Address(*h.destination))?;
            if e.hops == 1 && (e.iface, e.peer) == (t.iface, peer) {
                e.public_key.x25519()
            } else {
                None
            }
        });
        if let Some(key) = hop_key
            && let Some(new_len) = hop_seal::seal_hop_in_place(&mut self.rng, &key, buf, t.len)
        {
            t.len = new_len;
        }
    }

    /// On an `arq=on` interface, wraps a unicast for hop recovery (in place in `buf`).
    fn hop_wrap(&mut self, now: Instant, t: &mut Transmit, buf: &mut [u8]) {
        if let Dest::Unicast(peer) = t.dest
            && self.ifaces.get(usize::from(t.iface)).is_some_and(|p| p.arq)
            && let Some(len) = self.arq.wrap(
                now,
                t.iface,
                peer,
                crate::wire::rate::decode(self.interface(t.iface).rate),
                buf,
                t.len,
            )
        {
            t.len = len;
        }
    }

    fn relay_unwrapped(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
        out: &mut [u8],
    ) -> Relayed {
        // Counted here for everything (relayed or not): `handle_packet` doesn't count again.
        self.count_heard(now, iface, data.len());
        if let Some(first) = data.first()
            && (first >> 3) & 7 == 0
            && !self.labels.is_empty()
            && let Some(slot) = self.labels.find(data.get(1..).unwrap_or(&[]))
        {
            // Only from the hop the label is bound to (anything else isn't ours to forward).
            if !self.labels.from_ok(slot, iface, peer) {
                return Relayed::No;
            }
            return self.relay_data(now, slot, data, out);
        }
        if data.first().is_some_and(|f| f >> 3 == 5) {
            return self.relay_envelope(now, iface, peer, data, out);
        }
        match self.relay_other(now, iface, peer, data, out) {
            Some(t) => Relayed::Send(t),
            None => Relayed::No,
        }
    }

    /// Where a type-5 envelope goes: `Some(None)` = to this node's
    /// DHT, `Some(Some(route))` = on over the backbone, `None` = nowhere (dropped). A named DHT
    /// node that is a boundary we heard on the backbone is routed to directly; anything else
    /// goes to the cheapest boundary of `to area`, and the boundary of that area delivers it
    /// to its own DHT node.
    fn envelope_route(&self, data: &[u8]) -> Option<Option<Route>> {
        let h = data.get(..ENV_HEADER)?;
        if h[1] & 0xc0 != 0 {
            return None;
        }
        let area: [u8; AREA_ID_LEN] = h[2..10].try_into().ok()?;
        let node: [u8; 16] = h[10..26].try_into().ok()?;
        if self.dht_id_here() == Some(node) {
            return Some(None);
        }
        if node != [0; 16] {
            for e in self.bb_areas.iter() {
                if !e.broken
                    && e.area() == Some(area)
                    && dht_node_id(&e.public_key) == node
                    && self.is_backbone(e.iface)
                {
                    return Some(Some(e.route()));
                }
            }
        }
        if self.own_area.iter().flatten().any(|o| o.id.0 == area) {
            return self.dht_id_here().map(|_| None);
        }
        self.route_to_area(&area, 0).ok().map(Some)
    }

    /// Our DHT node's ID, when we run one.
    fn dht_id_here(&self) -> Option<[u8; 16]> {
        #[cfg(feature = "dht")]
        if let Some(b) = self.bnd.as_ref() {
            return Some(b.dht.contact().id.0);
        }
        None
    }

    /// A backbone relay passes a type-5 envelope on toward its area (one more hop, within the
    /// outgoing interface's 2 % announce budget on slow links); anything for us or not
    /// routable goes to [`Self::handle_packet`].
    fn relay_envelope(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
        out: &mut [u8],
    ) -> Relayed {
        if !self.is_backbone(iface) {
            return Relayed::No;
        }
        let Some(Some(r)) = self.envelope_route(data) else {
            return Relayed::No;
        };
        let hops = data[1];
        if hops >= MAX_HOPS || (r.iface, r.peer) == (iface, peer) {
            return Relayed::No;
        }
        let Some(o) = out.get_mut(..data.len()) else {
            return Relayed::No;
        };
        // DHT envelopes go ahead of announces in the 2 % budget (a lookup is someone
        // waiting; an announce repeats).
        if let Some(b) = self.ann_budget.get_mut(usize::from(r.iface))
            && !b.take_ahead(now, data.len(), envelope_debt(b))
        {
            self.stats.relay_dropped += 1;
            return Relayed::Dropped;
        }
        o.copy_from_slice(data);
        o[1] = hops + 1;
        self.stats.packets_relayed += 1;
        Relayed::Send(Transmit {
            iface: r.iface,
            dest: Dest::Unicast(r.peer),
            len: data.len(),
        })
    }

    /// A type-5 envelope that wasn't relayed: to our DHT node if it is ours, else dropped.
    fn on_envelope(&mut self, now: Instant, iface: IfaceId, peer: PeerId, data: &mut [u8]) -> bool {
        if !self.is_backbone(iface) {
            self.stats.scope_dropped += 1;
            return false;
        }
        #[cfg(feature = "dht")]
        if self.envelope_route(data) == Some(None) {
            return self.deliver_envelope(now, iface, peer, data);
        }
        let _ = (now, peer, data);
        false
    }

    fn relay_data(&mut self, now: Instant, slot: u16, data: &[u8], out: &mut [u8]) -> Relayed {
        let Some(to) = self.labels.touch(slot, now) else {
            return Relayed::No;
        };
        self.labels.count(slot, data.len(), now);
        let label = to.label();
        let Some(body) = data.get(1 + LABEL_LEN..) else {
            return Relayed::No;
        };
        let len = 1 + label.len() + body.len();
        let Some(o) = out.get_mut(..len) else {
            return Relayed::No;
        };
        o[0] = data[0];
        o[1..1 + label.len()].copy_from_slice(label);
        o[1 + label.len()..].copy_from_slice(body);
        let k = usize::from(to.iface);
        let lend = self.own_idle(now, k);
        if let (Some(p), Some(l)) = (self.policers.get_mut(k), self.link_budget.get_mut(k))
            && (p.is_on() || l.is_on())
        {
            // Behind others already waiting, or over the budget: wait in the queue (short:
            // QUEUE_MAX_MS of budget, at least 2 packets); too big to queue: dropped.
            let busy = self.rqueue.busy(to.iface);
            if busy
                || !self
                    .labels
                    .police(slot, p, (l.is_on() && lend).then_some(l), now, len)
            {
                let bps = if p.is_on() { p.bps() } else { 0 }.max(l.bps());
                let pkt = self
                    .cfg
                    .max_packet_size
                    .min(usize::from(self.ifaces[k].mtu));
                let limit = ((bps / 8).saturating_mul(QUEUE_MAX_MS) / 1000) as usize;
                if self.rqueue.push(slot, to, o, limit.max(2 * pkt)) {
                    return Relayed::Queued;
                }
                self.stats.relay_dropped += 1;
                return Relayed::Dropped;
            }
        }
        self.stats.packets_relayed += 1;
        Relayed::Send(Self::unicast(to, len))
    }

    fn relay_other(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
        out: &mut [u8],
    ) -> Option<Transmit> {
        let first = *data.first()?;
        if first >> 6 != 0 {
            return None;
        }
        match (first >> 3) & 7 {
            1 => self.relay_init(now, iface, peer, data, out),
            2 => {
                if self.labels.is_empty() {
                    return None;
                }
                let slot = self.labels.find(data.get(1..)?)?;
                if !self.labels.from_ok(slot, iface, peer) {
                    return None;
                }
                let (resp, resp_hl) = RespHeader::parse(data, LABEL_LEN).ok()?;
                let down = Hop::new(iface, peer, resp.forward_label)?;
                let fwd = match self.labels.pair(slot) {
                    // Paired already: only the same response again (the initiator's retry
                    // made the responder resend it). Never re-pointed.
                    Some(f) if self.labels.to(f) == Some(down) => f,
                    Some(_) => return None,
                    None => {
                        let up = self.labels.to(slot)?;
                        let f = self.new_label(down, now)?;
                        self.labels.bind(f, up.iface, up.peer);
                        self.labels.link(slot, f);
                        f
                    }
                };
                let up = self.labels.touch(slot, now)?;
                // The session's path rate: its labels live as long as its endpoints' timers.
                self.labels.set_rate(slot, resp.path_rate);
                self.labels.set_rate(fwd, resp.path_rate);
                let lf = self.labels.label(fwd)?;
                let hl = resp_header_len(up.label().len(), LABEL_LEN);
                let tail = data.get(resp_hl..)?;
                let o = out.get_mut(..hl + tail.len())?;
                let mtu = resp.path_mtu.min(self.hop_mtu(up.iface));
                write_handshake_resp_header(o, up.label(), &lf, resp.path_rate, mtu).ok()?;
                o[hl..].copy_from_slice(tail);
                self.stats.packets_relayed += 1;
                Some(Self::unicast(up, hl + tail.len()))
            }
            4 if first & 0b111 == PATH_FLAG_KEM => {
                self.relay_kem_request(now, iface, peer, data, out)
            }
            4 if first & 0b111 == PATH_FLAG_KEM_REPLY => {
                self.relay_kem_reply(now, iface, peer, data, out)
            }
            4 if first & 0b111 == PATH_FLAG_FRAG => self.relay_frag(now, iface, peer, data, out),
            4 if first & 0b111 == PATH_FLAG_TRACE
                || first & 0b111 == (PATH_FLAG_TRACE | PATH_FLAG_REPLY) =>
            {
                self.relay_trace(now, iface, peer, data, out)
            }
            4 if first & 0b111 == PATH_FLAG_REFUSED => {
                let slot = self.labels.find(data.get(1..)?)?;
                // Only for a pending label, from the hop its initiation went to.
                if self.labels.pair(slot).is_some() || !self.labels.from_ok(slot, iface, peer) {
                    return None;
                }
                let r = PathRefused::parse(data, LABEL_LEN).ok()?;
                // The next hop can't reach the area but back through us: route that area
                // another way (never failing its last entry); the hop before us only hears
                // that the path didn't work.
                let mut reason = r.reason;
                if reason == RefuseReason::AreaRoute {
                    if let Some(a) = self.labels.area(slot) {
                        self.fail_area_via(&a, (iface, peer));
                        // Another way there: the initiator's retransmission takes it (the
                        // label stays pending), so the refusal stops here.
                        let back = self.labels.to(slot).map(|h| (h.iface, h.peer));
                        if self.route_to_area(&a, 0).is_ok_and(|n| {
                            (n.iface, n.peer) != (iface, peer) && Some((n.iface, n.peer)) != back
                        }) {
                            return None;
                        }
                    }
                    // Back over the backbone it stays an area refusal (each hop there tries
                    // its other ways); into an area it is a plain "no route".
                    let up_bb = self
                        .labels
                        .to(slot)
                        .is_some_and(|h| self.is_backbone(h.iface));
                    if !up_bb {
                        reason = RefuseReason::NoRoute;
                    }
                }
                // Refused by another area: what we learnt from the DHT about it is stale
                // (moved away, or no longer global).
                #[cfg(feature = "dht")]
                if self.is_backbone(iface)
                    && let Some(d) = self.labels.dest(slot)
                {
                    self.boundary_forget(&Address(d));
                }
                let up = self.labels.touch(slot, now)?;
                self.labels.remove(slot);
                let len = PathRefused {
                    label: up.label(),
                    reason,
                }
                .write(out)
                .ok()?;
                self.stats.packets_relayed += 1;
                Some(Self::unicast(up, len))
            }
            _ => None,
        }
    }

    /// A relay's MTU for the next hop over `iface`: the interface's, less what a label rewrite
    /// can add further on (a 4-byte label becoming an 8-byte link ID).
    fn hop_mtu(&self, iface: IfaceId) -> u16 {
        let m = self.interface(iface).mtu;
        if m == NO_MTU {
            m
        } else {
            m.saturating_sub((crate::wire::packet::MAX_LINK_ID_LEN - LABEL_LEN) as u16)
        }
    }

    /// What a relay forwards over `iface` ([`IfaceParams::relay_budget`]), as a rate byte.
    fn hop_rate(&self, iface: IfaceId) -> u8 {
        crate::wire::rate::encode_floor(self.interface(iface).relay_budget())
    }

    /// Whether [`Self::relay_packet`] looks at packets at all.
    fn relays_sessions(&self) -> bool {
        self.cfg.relay_sessions && cfg!(feature = "relay") && self.cfg.link_id_len == LABEL_LEN
    }

    /// A packet heard on `iface` used the medium too (a radio is half-duplex): charge the link
    /// bucket of a [`RelayPolicy::Share`] interface, so "idle" means idle.
    fn count_heard(&mut self, now: Instant, iface: IfaceId, len: usize) {
        if let Some(l) = self.link_budget.get_mut(usize::from(iface))
            && l.is_on()
        {
            l.force(now, len);
        }
    }

    /// Whether relayed sessions may use idle link capacity on interface `k` now: our own
    /// session data has been quiet there for a link-bucket window.
    fn own_idle(&self, now: Instant, k: usize) -> bool {
        let gap = self.link_budget.get(k).map_or(0, Policer::window_ms);
        self.own_last
            .get(k)
            .and_then(ZeroOpt::as_ref)
            .copied()
            .is_none_or(|t| now.since_ms(t) >= gap)
    }

    fn unicast(to: Hop, len: usize) -> Transmit {
        Transmit {
            iface: to.iface,
            dest: Dest::Unicast(to.peer),
            len,
        }
    }

    fn new_label(&mut self, to: Hop, now: Instant) -> Option<u16> {
        let mut b = [0u8; 2];
        self.rng.fill_bytes(&mut b);
        let (count, index) = self.cfg.link_id_shard;
        let mut first = b[0];
        if count > 1 {
            let per = 256 / u16::from(count);
            first = ((u16::from(first) % per) * u16::from(count) + u16::from(index)) as u8;
        }
        let slots = &self.slots;
        self.labels.insert(to, now, first, b[1], |l| {
            slots
                .iter()
                .flatten()
                .any(|s| s.local_link_id.as_bytes() == l)
        })
    }

    /// Verifies and forwards an incoming [`KIND_SOURCE_PATH`] initiation.
    /// Forged, expired, wrong-key, or out-of-policy segments are refused immediately.
    fn relay_source_path(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
        out: &mut [u8],
    ) -> Relayed {
        let Some(env) = parse_source_path(data) else {
            self.stats.path_seg_rejected += 1;
            return Relayed::Dropped;
        };
        let refuse_inner = |s: &mut Self, out: &mut [u8]| -> Relayed {
            s.stats.path_seg_rejected += 1;
            let Ok((init, _)) = InitHeader::parse(env.inner) else {
                return Relayed::Dropped;
            };
            let Some(up) = Hop::new(iface, peer, init.reverse_label) else {
                return Relayed::Dropped;
            };
            s.stats.relay_refused += 1;
            let Ok(len) = PathRefused {
                label: init.reverse_label,
                reason: RefuseReason::NoRoute,
            }
            .write(out) else {
                return Relayed::Dropped;
            };
            Relayed::Send(Self::unicast(up, len))
        };
        if !env
            .segment
            .verify_with_keys(self.unix_s(now), |loc| self.known_area_key(loc))
            || !env.segment.allows_transit(env.src, env.dst)
        {
            return refuse_inner(self, out);
        }
        let Some(cur_hop) = env.segment.hop(env.cursor) else {
            return refuse_inner(self, out);
        };
        // Check our own area's key and transit policy when we are a hierarchical border/boundary.
        if let Some(own) = self.own_area.iter().flatten().next().copied()
            && let Some(own_loc) = Location::from_area_id(&own.id)
        {
            let is_transit = !own_loc.matches(env.src) && !own_loc.matches(env.dst);
            if !own.policy.allows(own_loc, env.src, env.dst, is_transit) {
                return refuse_inner(self, out);
            }
            if cur_hop.location == own_loc {
                if cur_hop.area_key != own.area_key {
                    return refuse_inner(self, out);
                }
                if env.cursor + 1 >= env.segment.len() {
                    // Final hop of the signed segment: unwrap to plain HandshakeInit and deliver
                    // down toward `env.dst` (or return `Relayed::No` if `dest` is hosted here).
                    self.stats.path_seg_routed += 1;
                    return self.relay_unwrapped(now, iface, peer, env.inner, out);
                }
                let next_cursor = (env.cursor + 1) as u8;
                let Some(next_hop) = env.segment.hop(usize::from(next_cursor)) else {
                    return refuse_inner(self, out);
                };
                self.stats.path_seg_routed += 1;
                return match self.relay_init_inner(
                    now,
                    iface,
                    peer,
                    env.inner,
                    Some((
                        next_cursor,
                        env.src,
                        env.dst,
                        env.segment,
                        next_hop.location.to_area_id().0,
                    )),
                    out,
                ) {
                    Some(t) => Relayed::Send(t),
                    None => Relayed::No,
                };
            }
        }
        // Intermediate relay carrying the packet toward `cur_hop.location`.
        self.stats.path_seg_routed += 1;
        match self.relay_init_inner(
            now,
            iface,
            peer,
            env.inner,
            Some((
                env.cursor as u8,
                env.src,
                env.dst,
                env.segment,
                cur_hop.location.to_area_id().0,
            )),
            out,
        ) {
            Some(t) => Relayed::Send(t),
            None => Relayed::No,
        }
    }

    fn relay_init(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
        out: &mut [u8],
    ) -> Option<Transmit> {
        self.relay_init_inner(now, iface, peer, data, None, out)
    }

    fn relay_init_inner(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
        source_path: Option<(u8, Location, Location, PathSegment, [u8; AREA_ID_LEN])>,
        out: &mut [u8],
    ) -> Option<Transmit> {
        let (init, init_hl) = InitHeader::parse(data).ok()?;
        let dest = Address(*init.destination);
        let in_bb = self.is_backbone(iface);
        // Ours; from the backbone only if it is global.
        let local_only = match self.dests.iter().flatten().find(|d| d.address == dest) {
            Some(d) if in_bb && !d.global => true,
            Some(_) => return None,
            None => false,
        };
        let up = Hop::new(iface, peer, init.reverse_label)?;
        let refuse = |s: &mut Self, out: &mut [u8], reason| {
            s.stats.relay_refused += 1;
            let len = PathRefused {
                label: init.reverse_label,
                reason,
            }
            .write(out)
            .ok()?;
            Some(Self::unicast(up, len))
        };
        if !self.interface(iface).relay || local_only {
            return refuse(self, out, RefuseReason::NoRoute);
        }
        if init.hops >= MAX_HOPS {
            return refuse(self, out, RefuseReason::HopLimit);
        }
        let min = crate::wire::rate::decode(init.min_rate);
        let own_area = self.own_area.iter().flatten().next().map(|o| o.id.0);
        // Signed path segment chosen by us (when entering the backbone) or carried in `source_path`.
        let mut out_seg: Option<(u8, Location, Location, PathSegment)> = None;
        let mut route_area_override: Option<[u8; AREA_ID_LEN]> = None;
        // Where it goes, and the area ID it carries there.
        let (r, area_out) = if let Some((cursor, src, dst, seg, route_area)) = source_path {
            out_seg = Some((cursor, src, dst, seg));
            route_area_override = Some(route_area);
            match self.route_to_area(&route_area, min) {
                Ok(r) => (r, Some(dst.to_area_id().0)),
                Err(RefuseReason::NoRoute) if in_bb => {
                    return refuse(self, out, RefuseReason::AreaRoute);
                }
                Err(reason) => return refuse(self, out, reason),
            }
        } else {
            match init.area {
                // For another area: the backbone routes it by area ID.
                Some(a) if Some(*a) != own_area => {
                    // From our own area, the area we hold for the destination wins over the one
                    // the initiator was told: we may have looked it up again since it moved
                    // (roaming).
                    let a = match self.announces.get(&dest) {
                        Some(e) if !in_bb && !e.broken && self.is_backbone(e.iface) => {
                            e.area().unwrap_or(*a)
                        }
                        _ => *a,
                    };
                    #[cfg(feature = "alloc")]
                    if !in_bb
                        && let (Some(src_loc), Some(dst_loc)) =
                            (self.own_location(), Location::from_area_id(&AreaId(a)))
                        && let Some(seg) = self.select_path_segment(now, src_loc, dst_loc)
                    {
                        let cursor = if seg.first().is_some_and(|h| h.location == src_loc) {
                            1u8
                        } else {
                            0u8
                        };
                        if let Some(target_hop) = seg.hop(usize::from(cursor)) {
                            out_seg = Some((cursor, src_loc, dst_loc, seg));
                            route_area_override = Some(target_hop.location.to_area_id().0);
                        }
                    }
                    let target = route_area_override.unwrap_or(a);
                    match self.route_to_area(&target, min) {
                        Ok(r) => (r, Some(a)),
                        Err(RefuseReason::NoRoute) if in_bb => {
                            return refuse(self, out, RefuseReason::AreaRoute);
                        }
                        Err(reason) => return refuse(self, out, reason),
                    }
                }
                _ => {
                    if in_bb && init.area.is_none() {
                        // The backbone carries only initiations routed by area.
                        self.stats.scope_dropped += 1;
                        return refuse(self, out, RefuseReason::NoRoute);
                    }
                    let Some(e) = self.announces.get(&dest).filter(|e| !e.broken) else {
                        // From the backbone, for our area (the initiation carries its ID): a
                        // destination whose route broke (a relay or boundary of it died), or one we
                        // never heard: we ask our area. An unknown one at most every BB_ASK_MS:
                        // anyone on the backbone can ask.
                        if in_bb && own_area.is_some() {
                            match self.announces.get(&dest) {
                                Some(e) if e.area() == own_area && !self.is_backbone(e.iface) => {
                                    let _ = self.request_path(now, &dest);
                                }
                                None if self
                                    .bb_ask
                                    .is_none_or(|t| now.since_ms(t) >= BB_ASK_MS) =>
                                {
                                    self.bb_ask = ZeroOpt::Some(now);
                                    let _ = self.request_path(now, &dest);
                                }
                                _ => {}
                            }
                        }
                        // Ask the network now, so the initiator's next try (or its own path
                        // request) finds us knowing a route.
                        if !in_bb {
                            let _ = self.request_path(now, &dest);
                            // A boundary also looks it up in the DHT (a remote route that broke,
                            // e.g. refused while its app was down, is otherwise kept: in-area relays
                            // that still know it answer the path requests, which never reach us).
                            #[cfg(feature = "dht")]
                            self.boundary_resolve(now, dest, (iface, peer));
                        }
                        return refuse(self, out, RefuseReason::NoRoute);
                    };
                    // From the backbone: only into our area, to its global destinations (a
                    // boundary is never an open relay into its area).
                    if in_bb && (own_area.is_none() || e.area() != own_area) {
                        self.stats.scope_dropped += 1;
                        return refuse(self, out, RefuseReason::NoRoute);
                    }
                    // A boundary sends a destination of another area into the backbone even when
                    // its own entry for it came from our area (a path answer after its backbone
                    // route broke): back into the area it could loop.
                    let other_area =
                        own_area.is_some() && e.area().is_some_and(|a| Some(a) != own_area);
                    if self.is_backbone(e.iface) || other_area {
                        // A destination of another area: into the backbone with its area ID
                        // (never from the backbone back into it).
                        let Some(a) = e.area().filter(|_| !in_bb) else {
                            return refuse(self, out, RefuseReason::NoRoute);
                        };
                        #[cfg(feature = "alloc")]
                        if let (Some(src_loc), Some(dst_loc)) =
                            (self.own_location(), Location::from_area_id(&AreaId(a)))
                            && let Some(seg) = self.select_path_segment(now, src_loc, dst_loc)
                        {
                            let cursor = if seg.first().is_some_and(|h| h.location == src_loc) {
                                1u8
                            } else {
                                0u8
                            };
                            if let Some(target_hop) = seg.hop(usize::from(cursor)) {
                                out_seg = Some((cursor, src_loc, dst_loc, seg));
                                route_area_override = Some(target_hop.location.to_area_id().0);
                            }
                        }
                        let target = route_area_override.unwrap_or(a);
                        match self.route_to_area(&target, min) {
                            Ok(r) => (r, Some(a)),
                            Err(reason) => return refuse(self, out, reason),
                        }
                    } else {
                        // The cheapest route that meets the minimum rate, else the widest that
                        // does.
                        let meets = |r: &Route| crate::wire::rate::decode(r.rate) >= min;
                        let Some(r) = [Some(e.route()), e.wide].into_iter().flatten().find(meets)
                        else {
                            return refuse(self, out, RefuseReason::MinRate);
                        };
                        // Within the area it came from (from the backbone: into our own area).
                        if !in_bb && self.interface(r.iface).area != self.interface(iface).area {
                            self.stats.scope_dropped += 1;
                            return refuse(self, out, RefuseReason::NoRoute);
                        }
                        (r, None)
                    }
                }
            }
        };
        // A retransmitted initiation reuses its label.
        let known = if init.reroute {
            self.labels.find_pending_to(&up)
        } else {
            self.labels.find_to(&up)
        };
        // An area we would route back to the backbone neighbour that sent it: it routes that
        // area through us, so our routes to it through that neighbour are stale (a boundary
        // died). They fail, and another way is tried.
        let mut r = r;
        if let Some(a) = route_area_override.or(area_out)
            && in_bb
            && (r.iface, r.peer) == (iface, peer)
        {
            self.fail_area_via(&a, (iface, peer));
            if let Ok(r2) = self.route_to_area(&a, min) {
                r = r2;
            }
        }
        let out_iface = self.interface(r.iface);
        if !out_iface.relay || (r.iface, r.peer) == (iface, peer) {
            if let Some(k) = known
                && self.labels.pair(k).is_none()
            {
                self.labels.remove(k);
            }
            let why = if area_out.is_some() && in_bb {
                RefuseReason::AreaRoute
            } else {
                RefuseReason::NoRoute
            };
            return refuse(self, out, why);
        }
        // Admission: the minimum rate must fit in what's left of the outgoing interface's relay
        // budget.
        let budget = out_iface.relay_budget();
        if min > budget {
            return refuse(self, out, RefuseReason::MinRate);
        }
        // (A re-route carries the same reverse label as the session's handshake did: it needs a
        // label of its own, not the old one, paired and bound to the hop that died: `known`.)
        if min > 0 && self.labels.reserved(r.iface, known).saturating_add(min) > budget {
            return refuse(self, out, RefuseReason::Busy);
        }
        // A retransmitted initiation reuses its label.
        let slot = match known {
            Some(s) => {
                self.labels.touch(s, now);
                // Still no response, toward another area: the destination may have moved
                // areas since we resolved it, so a boundary looks it up again.
                #[cfg(feature = "dht")]
                if !in_bb && area_out.is_some() && self.labels.pair(s).is_none() {
                    self.boundary_recheck(now, dest, (iface, peer));
                }
                s
            }
            None => match self.new_label(up, now) {
                Some(s) => s,
                None => return refuse(self, out, RefuseReason::Busy),
            },
        };
        // The response and data for this label must come from where the initiation goes (a
        // retry may take a new route while the label is still pending).
        if self.labels.pair(slot).is_none() {
            self.labels.bind(slot, r.iface, r.peer);
        }
        let watch = self.cfg.path_lost_ms > 0
            && crate::wire::rate::decode(self.interface(r.iface).rate) >= SLOW_IFACE_BPS
            && crate::wire::rate::decode(self.interface(iface).rate) >= SLOW_IFACE_BPS;
        self.labels.set_dest(slot, dest.0, watch);
        self.labels.set_area(slot, area_out);
        self.announces.pin(&dest);
        self.labels.set_reserve(slot, r.iface, min);
        let lr = self.labels.label(slot)?;
        let tail = data.get(init_hl..)?;
        let hl = write_handshake_init_header_area(
            out,
            init.hops + 1,
            init.min_rate,
            [
                init.path_rate.min(self.hop_rate(r.iface)),
                init.reverse_rate.min(self.hop_rate(iface)),
            ],
            init.path_mtu.min(self.hop_mtu(r.iface)),
            &dest.0,
            area_out.as_ref(),
            &lr,
        )
        .ok()?;
        if init.reroute {
            out[1] |= HOP_FLAG_REROUTE;
        }
        let mtu = self.interface(r.iface).mtu;
        if mtu != NO_MTU && hl + tail.len() > usize::from(mtu) {
            // The next hop can't carry it: say so now instead of dropping it (L5).
            return refuse(self, out, RefuseReason::TooBig);
        }
        out.get_mut(hl..hl + tail.len())?.copy_from_slice(tail);
        let mut total_len = hl + tail.len();
        if let Some((cursor, src, dst, seg)) = out_seg {
            let prefix_len = SOURCE_PATH_HEADER_LEN + seg.encoded_len();
            let wrapped_len = prefix_len.checked_add(total_len)?;
            if wrapped_len <= out.len() && (mtu == NO_MTU || wrapped_len <= usize::from(mtu)) {
                out.copy_within(..total_len, prefix_len);
                // Write header + segment in front of the shifted inner HandshakeInit.
                let mut hdr_seg =
                    [0u8; SOURCE_PATH_HEADER_LEN + crate::path_seg::MAX_SEGMENT_BYTES];
                let seg_len = seg.write(&mut hdr_seg[SOURCE_PATH_HEADER_LEN..])?;
                hdr_seg[0] = arq::type_byte();
                hdr_seg[1] = KIND_SOURCE_PATH;
                hdr_seg[2] = cursor;
                hdr_seg[3..11].copy_from_slice(&src.to_area_id().0);
                hdr_seg[11..19].copy_from_slice(&dst.to_area_id().0);
                hdr_seg[19..21].copy_from_slice(&(seg_len as u16).to_le_bytes());
                out[..prefix_len].copy_from_slice(&hdr_seg[..prefix_len]);
                total_len = wrapped_len;
                if source_path.is_none() {
                    self.stats.path_seg_routed += 1;
                }
            }
        }
        self.stats.packets_relayed += 1;
        Some(Transmit {
            iface: r.iface,
            dest: Dest::Unicast(r.peer),
            len: total_len,
        })
    }

    /// Relays an on-demand `KemRequest` towards `dest` and remembers the upstream hop so
    /// `KemReply` chunks return along the same path.
    fn relay_kem_request(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
        out: &mut [u8],
    ) -> Option<Transmit> {
        let req = KemRequest::parse(data).ok()?;
        let dest = Address(*req.destination);
        let in_bb = self.is_backbone(iface);
        let local_only = match self.dests.iter().flatten().find(|d| d.address == dest) {
            Some(d) if in_bb && !d.global => true,
            Some(_) => return None, // Ours: handled in `on_path`.
            None => false,
        };
        let refuse = |s: &mut Self, out: &mut [u8], reason: RefuseReason| {
            s.stats.relay_refused += 1;
            let len = KemReply {
                request_id: req.request_id,
                chunk_idx: reason as u8,
                total_chunks: 0,
                offset: 0,
                data: &[],
            }
            .write(out)
            .ok()?;
            Some(Transmit {
                iface,
                dest: Dest::Unicast(peer),
                len,
            })
        };
        if !self.interface(iface).relay || local_only {
            return refuse(self, out, RefuseReason::NoRoute);
        }
        if req.hops >= MAX_HOPS {
            return refuse(self, out, RefuseReason::HopLimit);
        }
        let own_area = self.own_area.iter().flatten().next().map(|o| o.id.0);
        let (r, area_out) = match req.area {
            Some(a) if Some(*a) != own_area => {
                let a = match self.announces.get(&dest) {
                    Some(e) if !in_bb && !e.broken && self.is_backbone(e.iface) => {
                        e.area().unwrap_or(*a)
                    }
                    _ => *a,
                };
                match self.route_to_area(&a, 0) {
                    Ok(r) => (r, Some(a)),
                    Err(RefuseReason::NoRoute) if in_bb => {
                        return refuse(self, out, RefuseReason::AreaRoute);
                    }
                    Err(reason) => return refuse(self, out, reason),
                }
            }
            _ => {
                if in_bb && req.area.is_none() {
                    self.stats.scope_dropped += 1;
                    return refuse(self, out, RefuseReason::NoRoute);
                }
                let Some(e) = self.announces.get(&dest).filter(|e| !e.broken) else {
                    if in_bb && own_area.is_some() {
                        match self.announces.get(&dest) {
                            Some(e) if e.area() == own_area && !self.is_backbone(e.iface) => {
                                let _ = self.request_path(now, &dest);
                            }
                            None if self.bb_ask.is_none_or(|t| now.since_ms(t) >= BB_ASK_MS) => {
                                self.bb_ask = ZeroOpt::Some(now);
                                let _ = self.request_path(now, &dest);
                            }
                            _ => {}
                        }
                    }
                    if !in_bb {
                        let _ = self.request_path(now, &dest);
                        #[cfg(feature = "dht")]
                        self.boundary_resolve(now, dest, (iface, peer));
                    }
                    return refuse(self, out, RefuseReason::NoRoute);
                };
                if in_bb && (own_area.is_none() || e.area() != own_area) {
                    self.stats.scope_dropped += 1;
                    return refuse(self, out, RefuseReason::NoRoute);
                }
                let other_area =
                    own_area.is_some() && e.area().is_some_and(|a| Some(a) != own_area);
                if self.is_backbone(e.iface) || other_area {
                    let Some(a) = e.area().filter(|_| !in_bb) else {
                        return refuse(self, out, RefuseReason::NoRoute);
                    };
                    match self.route_to_area(&a, 0) {
                        Ok(r) => (r, Some(a)),
                        Err(reason) => return refuse(self, out, reason),
                    }
                } else {
                    let r = e.route();
                    if !in_bb && self.interface(r.iface).area != self.interface(iface).area {
                        self.stats.scope_dropped += 1;
                        return refuse(self, out, RefuseReason::NoRoute);
                    }
                    (r, None)
                }
            }
        };
        let mut r = r;
        if let Some(a) = area_out
            && in_bb
            && (r.iface, r.peer) == (iface, peer)
        {
            self.fail_area_via(&a, (iface, peer));
            if let Ok(r2) = self.route_to_area(&a, 0) {
                r = r2;
            }
        }
        let out_iface = self.interface(r.iface);
        if !out_iface.relay || (r.iface, r.peer) == (iface, peer) {
            let why = if area_out.is_some() && in_bb {
                RefuseReason::AreaRoute
            } else {
                RefuseReason::NoRoute
            };
            return refuse(self, out, why);
        }
        // Clamp `max_chunk` to the tightest hop MTU so every `KemReply` chunk fits all the way
        // back to the requester.
        let mut max_chunk = req.max_chunk;
        for leg in [self.interface(iface).mtu, out_iface.mtu] {
            if leg != NO_MTU {
                max_chunk =
                    max_chunk.min(usize::from(leg).saturating_sub(KEM_REPLY_HEADER_LEN) as u16);
            }
        }
        self.kem_relay
            .record(*req.request_id, dest, iface, peer, area_out, now);
        let len = KemRequest {
            hops: req.hops + 1,
            destination: &dest.0,
            area: area_out.as_ref(),
            request_id: req.request_id,
            chunk_idx: req.chunk_idx,
            max_chunk,
        }
        .write(out)
        .ok()?;
        self.stats.packets_relayed += 1;
        Some(Transmit {
            iface: r.iface,
            dest: Dest::Unicast(r.peer),
            len,
        })
    }

    /// Relays a `KemReply` chunk back to the hop that sent the matching `KemRequest`.
    fn relay_kem_reply(
        &mut self,
        now: Instant,
        in_iface: IfaceId,
        in_peer: PeerId,
        data: &[u8],
        out: &mut [u8],
    ) -> Option<Transmit> {
        let reply = KemReply::parse(data).ok()?;
        let (dest, iface, peer, area) = self.kem_relay.lookup(reply.request_id, now)?;
        #[cfg(not(feature = "dht"))]
        let _ = dest;
        let mtu = self.interface(iface).mtu;
        if mtu != NO_MTU && data.len() > usize::from(mtu) {
            return None;
        }
        if reply.total_chunks == 0 && reply.chunk_idx == RefuseReason::AreaRoute as u8 {
            if let Some(a) = area {
                self.fail_area_via(&a, (in_iface, in_peer));
                if self.route_to_area(&a, 0).is_ok_and(|n| {
                    (n.iface, n.peer) != (in_iface, in_peer) && (n.iface, n.peer) != (iface, peer)
                }) {
                    // Another route to the area is now active: swallow the refusal so the
                    // requester's retry takes the surviving boundary (matching PATH_FLAG_REFUSED).
                    return None;
                }
            }
            #[cfg(feature = "dht")]
            if self.is_backbone(in_iface) {
                self.boundary_forget(&dest);
            }
            if !self.is_backbone(iface) {
                let len = KemReply {
                    request_id: reply.request_id,
                    chunk_idx: RefuseReason::NoRoute as u8,
                    total_chunks: 0,
                    offset: 0,
                    data: &[],
                }
                .write(out)
                .ok()?;
                self.stats.packets_relayed += 1;
                return Some(Transmit {
                    iface,
                    dest: Dest::Unicast(peer),
                    len,
                });
            }
        }
        #[cfg(feature = "dht")]
        if reply.total_chunks == 0 && self.is_backbone(in_iface) {
            self.boundary_forget(&dest);
        }
        out.get_mut(..data.len())?.copy_from_slice(data);
        self.stats.packets_relayed += 1;
        Some(Transmit {
            iface,
            dest: Dest::Unicast(peer),
            len: data.len(),
        })
    }

    /// Relays a fragmented PQ initiation (`HandshakeFrag`) without reassembling it on the relay:
    /// every fragment shares the same pending label entry (`labels.find_to(&up)`).
    fn relay_frag(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
        out: &mut [u8],
    ) -> Option<Transmit> {
        let frag = HandshakeFrag::parse(data).ok()?;
        let dest = Address(*frag.destination);
        let in_bb = self.is_backbone(iface);
        let local_only = match self.dests.iter().flatten().find(|d| d.address == dest) {
            Some(d) if in_bb && !d.global => true,
            Some(_) => return None, // Ours: reassembled in `on_path`.
            None => false,
        };
        let up = Hop::new(iface, peer, frag.reverse_label)?;
        let refuse = |s: &mut Self, out: &mut [u8], reason| {
            s.stats.relay_refused += 1;
            let len = PathRefused {
                label: frag.reverse_label,
                reason,
            }
            .write(out)
            .ok()?;
            Some(Self::unicast(up, len))
        };
        if !self.interface(iface).relay || local_only {
            return refuse(self, out, RefuseReason::NoRoute);
        }
        if frag.hops >= MAX_HOPS {
            return refuse(self, out, RefuseReason::HopLimit);
        }
        let min = crate::wire::rate::decode(frag.min_rate);
        let own_area = self.own_area.iter().flatten().next().map(|o| o.id.0);
        let (r, area_out) = match frag.area {
            Some(a) if Some(*a) != own_area => {
                let a = match self.announces.get(&dest) {
                    Some(e) if !in_bb && !e.broken && self.is_backbone(e.iface) => {
                        e.area().unwrap_or(*a)
                    }
                    _ => *a,
                };
                match self.route_to_area(&a, min) {
                    Ok(r) => (r, Some(a)),
                    Err(RefuseReason::NoRoute) if in_bb => {
                        return refuse(self, out, RefuseReason::AreaRoute);
                    }
                    Err(reason) => return refuse(self, out, reason),
                }
            }
            _ => {
                if in_bb && frag.area.is_none() {
                    self.stats.scope_dropped += 1;
                    return refuse(self, out, RefuseReason::NoRoute);
                }
                let Some(e) = self.announces.get(&dest).filter(|e| !e.broken) else {
                    if in_bb && own_area.is_some() {
                        match self.announces.get(&dest) {
                            Some(e) if e.area() == own_area && !self.is_backbone(e.iface) => {
                                let _ = self.request_path(now, &dest);
                            }
                            None if self.bb_ask.is_none_or(|t| now.since_ms(t) >= BB_ASK_MS) => {
                                self.bb_ask = ZeroOpt::Some(now);
                                let _ = self.request_path(now, &dest);
                            }
                            _ => {}
                        }
                    }
                    if !in_bb {
                        let _ = self.request_path(now, &dest);
                        #[cfg(feature = "dht")]
                        self.boundary_resolve(now, dest, (iface, peer));
                    }
                    return refuse(self, out, RefuseReason::NoRoute);
                };
                if in_bb && (own_area.is_none() || e.area() != own_area) {
                    self.stats.scope_dropped += 1;
                    return refuse(self, out, RefuseReason::NoRoute);
                }
                let other_area =
                    own_area.is_some() && e.area().is_some_and(|a| Some(a) != own_area);
                if self.is_backbone(e.iface) || other_area {
                    let Some(a) = e.area().filter(|_| !in_bb) else {
                        return refuse(self, out, RefuseReason::NoRoute);
                    };
                    match self.route_to_area(&a, min) {
                        Ok(r) => (r, Some(a)),
                        Err(reason) => return refuse(self, out, reason),
                    }
                } else {
                    let meets = |r: &Route| crate::wire::rate::decode(r.rate) >= min;
                    let Some(r) = [Some(e.route()), e.wide].into_iter().flatten().find(meets)
                    else {
                        return refuse(self, out, RefuseReason::MinRate);
                    };
                    if !in_bb && self.interface(r.iface).area != self.interface(iface).area {
                        self.stats.scope_dropped += 1;
                        return refuse(self, out, RefuseReason::NoRoute);
                    }
                    (r, None)
                }
            }
        };
        let known = self.labels.find_to(&up);
        let mut r = r;
        if let Some(a) = area_out
            && in_bb
            && (r.iface, r.peer) == (iface, peer)
        {
            self.fail_area_via(&a, (iface, peer));
            if let Ok(r2) = self.route_to_area(&a, min) {
                r = r2;
            }
        }
        let out_iface = self.interface(r.iface);
        if !out_iface.relay || (r.iface, r.peer) == (iface, peer) {
            if let Some(k) = known
                && self.labels.pair(k).is_none()
            {
                self.labels.remove(k);
            }
            let why = if area_out.is_some() && in_bb {
                RefuseReason::AreaRoute
            } else {
                RefuseReason::NoRoute
            };
            return refuse(self, out, why);
        }
        let budget = out_iface.relay_budget();
        if min > budget {
            return refuse(self, out, RefuseReason::MinRate);
        }
        if min > 0 && self.labels.reserved(r.iface, known).saturating_add(min) > budget {
            return refuse(self, out, RefuseReason::Busy);
        }
        let slot = match known {
            Some(s) => {
                self.labels.touch(s, now);
                // Still no response on a retry, toward another area: the destination may have
                // moved areas since we resolved it, so a boundary looks it up again. Only a
                // first fragment seen before is a retry: the others may arrive ahead of it.
                #[cfg(feature = "dht")]
                if frag.frag_idx == 0
                    && self.labels.saw_first_frag(s)
                    && !in_bb
                    && area_out.is_some()
                    && self.labels.pair(s).is_none()
                {
                    self.boundary_recheck(now, dest, (iface, peer));
                }
                s
            }
            None => match self.new_label(up, now) {
                Some(s) => {
                    if frag.frag_idx == 0 {
                        self.labels.saw_first_frag(s);
                    }
                    s
                }
                None => return refuse(self, out, RefuseReason::Busy),
            },
        };
        if self.labels.pair(slot).is_none() {
            self.labels.bind(slot, r.iface, r.peer);
        }
        let watch = self.cfg.path_lost_ms > 0
            && crate::wire::rate::decode(self.interface(r.iface).rate) >= SLOW_IFACE_BPS
            && crate::wire::rate::decode(self.interface(iface).rate) >= SLOW_IFACE_BPS;
        self.labels.set_dest(slot, dest.0, watch);
        self.labels.set_area(slot, area_out);
        self.announces.pin(&dest);
        self.labels.set_reserve(slot, r.iface, min);
        let lr = self.labels.label(slot)?;
        let len = HandshakeFrag {
            hops: frag.hops + 1,
            min_rate: frag.min_rate,
            path_rate: frag.path_rate.min(self.hop_rate(r.iface)),
            reverse_rate: frag.reverse_rate.min(self.hop_rate(iface)),
            path_mtu: frag.path_mtu.min(self.hop_mtu(r.iface)),
            destination: &dest.0,
            area: area_out.as_ref(),
            reverse_label: &lr,
            frag_idx: frag.frag_idx,
            frag_total: frag.frag_total,
            offset: frag.offset,
            chunk: frag.chunk,
        }
        .write(out)
        .ok()?;
        let mtu = self.interface(r.iface).mtu;
        if mtu != NO_MTU && len > usize::from(mtu) {
            return refuse(self, out, RefuseReason::TooBig);
        }
        self.stats.packets_relayed += 1;
        Some(Transmit {
            iface: r.iface,
            dest: Dest::Unicast(r.peer),
            len,
        })
    }

    /// Initiator: completes a pending `Phase::FetchingKem` once the peer's signed ML-KEM-768 key
    /// arrives and verifies, building the hybrid PQ `HandshakeInit`.
    #[cfg(feature = "pq")]
    fn finish_pq_init(
        &mut self,
        now: Instant,
        slot_idx: usize,
        remote_ek: &kin_crypto::ml_kem::EncapsulationKey,
    ) {
        let Some(s) = self.slots.get(slot_idx).and_then(ZeroOpt::as_ref) else {
            return;
        };
        if s.closed.is_some() {
            return;
        }
        let Phase::FetchingKem {
            rs,
            name_hash,
            area,
            min_rate,
            suite,
            ..
        } = s.phase
        else {
            return;
        };
        let mut params = [0u8; HS_BUF];
        let plen = s.hs_len;
        params[..plen].copy_from_slice(&s.hs_buf[..plen]);
        let dest = s.address;
        let link = s.local_link_id;
        // The first hop as a connect now would pick it: the fetch took a round trip, and the route
        // may have changed meanwhile. A neighbour that then heard the destination through us (a
        // cheaper route we just learnt and passed on) now routes it back to us and would refuse
        // the initiation.
        let (iface, peer) = match self
            .announces
            .get(&dest)
            .filter(|e| !e.broken)
            .and_then(|e| self.route_for(e, min_rate).ok())
        {
            Some((r, a)) if a == area => (r.iface, r.peer),
            _ => (s.iface, s.peer),
        };
        let first = self.interface(iface);
        let first_mtu = first.mtu;
        let first_rate = first.rate;
        let mut e = [0u8; 32];
        self.rng.fill_bytes(&mut e);
        let mut kem_rand = [0u8; 32];
        self.rng.fill_bytes(&mut kem_rand);
        let mut hs = Initiator::new_with_suite(&self.x_secret, &rs, &name_hash.0, e, suite);
        zeroize(&mut e);
        let mut hs_buf = [0u8; HS_BUF];
        let (_, dsa_hash) = self.pq.local_pq_id();
        let local_auth = suite
            .is_pq_auth()
            .then(|| (self.pq.local_kem().0, &dsa_hash));
        let Ok(hs_len) = hs.write_init_pq(
            remote_ek,
            &kem_rand,
            local_auth,
            &params[..plen],
            &mut hs_buf,
            &dest.0,
            link.as_bytes(),
            crate::wire::rate::encode_ceil(min_rate),
        ) else {
            zeroize(&mut kem_rand);
            if let Some(s) = self.slots[slot_idx].as_mut() {
                s.closed = Some(CloseReason::Error);
            }
            return;
        };
        zeroize(&mut kem_rand);
        let hs_len = match area {
            Some(a) if cfg!(feature = "relay") => match insert_init_area(&mut hs_buf, hs_len, &a) {
                Ok(n) => n,
                Err(_) => {
                    if let Some(s) = self.slots[slot_idx].as_mut() {
                        s.closed = Some(CloseReason::Error);
                    }
                    return;
                }
            },
            _ => hs_len,
        };
        hs_buf[INIT_RATE_OFFSET] = first_rate;
        hs_buf[INIT_RATE_OFFSET + 1] = first_rate;
        hs_buf[INIT_MTU_OFFSET..INIT_MTU_OFFSET + 2].copy_from_slice(&first_mtu.to_le_bytes());
        let max_packet = self.cfg.max_packet_size.min(usize::from(first_mtu));
        if let Some(s) = self.slots[slot_idx].as_mut() {
            (s.iface, s.peer, s.peer_max_packet) = (iface, peer, max_packet);
            s.hs_buf = hs_buf;
            s.hs_len = hs_len;
            s.hs_tx = true;
            s.frag_next = 0;
            s.phase = Phase::Initiating {
                hs,
                next_retx: now.add_ms(s.timers.retry_ms),
                tries: 1,
            };
        }
    }

    /// Initiator: rebuilds a pending PQ initiation as classical (suite 0 or 2) after a relay
    /// returns `PathRefused(TooBig)` and the peer did not set `CAP_PQ_REQUIRED` (Q2).
    fn fallback_classical_init(&mut self, now: Instant, slot_idx: usize, use_aes: bool) -> bool {
        let Some(s) = self.slots.get(slot_idx).and_then(ZeroOpt::as_ref) else {
            return false;
        };
        let rs = s.init_rs;
        let name_hash = s.init_name_hash;
        let area = s.init_area;
        let min_rate = s.init_min_rate;
        let dest = s.address;
        let old_link = s.local_link_id;
        let path_arq = s.path_arq;
        let first = self.interface(s.iface);
        // Allocate a fresh reverse label so stale `PathRefused(TooBig)` replies from earlier
        // in-flight fragments of the PQ initiation cannot kill this classical fallback.
        let link = self.new_link_id().unwrap_or(old_link);
        let s = self.slots[slot_idx].as_ref().unwrap();
        let mut params = [0u8; PARAMS_BUF];
        let Some(plen) = self.encode_params(&s.transport, &link, s.iface, path_arq, &mut params)
        else {
            return false;
        };
        let suite = if use_aes {
            Suite::Aes256Gcm
        } else {
            Suite::ChaCha20Poly1305
        };
        let mut e = [0u8; 32];
        self.rng.fill_bytes(&mut e);
        let mut hs = Initiator::new_with_suite(&self.x_secret, &rs, &name_hash.0, e, suite);
        zeroize(&mut e);
        let mut hs_buf = [0u8; HS_BUF];
        let Ok(hs_len) = hs.write_init(
            &params[..plen],
            &mut hs_buf,
            &dest.0,
            link.as_bytes(),
            crate::wire::rate::encode_ceil(min_rate),
        ) else {
            return false;
        };
        let hs_len = match area {
            Some(a) if cfg!(feature = "relay") => {
                let Ok(n) = insert_init_area(&mut hs_buf, hs_len, &a) else {
                    return false;
                };
                n
            }
            _ => hs_len,
        };
        hs_buf[INIT_RATE_OFFSET] = first.rate;
        hs_buf[INIT_RATE_OFFSET + 1] = first.rate;
        hs_buf[INIT_MTU_OFFSET..INIT_MTU_OFFSET + 2].copy_from_slice(&first.mtu.to_le_bytes());
        if let Some(s) = self.slots[slot_idx].as_mut() {
            s.local_link_id = link;
            s.hs_buf = hs_buf;
            s.hs_len = hs_len;
            s.hs_tx = true;
            s.frag_chunk = 0;
            s.frag_next = 0;
            s.phase = Phase::Initiating {
                hs,
                next_retx: now.add_ms(s.timers.retry_ms),
                tries: 1,
            };
            return true;
        }
        false
    }

    /// Initiator: rebuilds a pending suite 5/7 (`pq_auth`) initiation as suite 1/3 (hybrid PQ key
    /// exchange without the ~1.2 KB unfragmented ML-KEM response) and fragments it for small-MTU
    /// hops after a relay returns `PathRefused(TooBig)` while `pq_required` is set.
    #[cfg(feature = "pq")]
    fn fallback_pq_unauth_init(&mut self, now: Instant, slot_idx: usize, use_aes: bool) -> bool {
        let Some(s) = self.slots.get(slot_idx).and_then(ZeroOpt::as_ref) else {
            return false;
        };
        let rs = s.init_rs;
        let name_hash = s.init_name_hash;
        let area = s.init_area;
        let min_rate = s.init_min_rate;
        let dest = s.address;
        let old_link = s.local_link_id;
        let path_arq = s.path_arq;
        let first = self.interface(s.iface);
        let Some(entry) = self.announces.get(&dest).copied() else {
            return false;
        };
        let Some(remote_ek) = self
            .pq
            .cache_get(&entry.public_key, entry.pq_id().as_ref(), now)
        else {
            return false;
        };
        let link = self.new_link_id().unwrap_or(old_link);
        let s = self.slots[slot_idx].as_ref().unwrap();
        let mut params = [0u8; PARAMS_BUF];
        let Some(plen) = self.encode_params(&s.transport, &link, s.iface, path_arq, &mut params)
        else {
            return false;
        };
        let suite = Suite::HybridChaCha20Poly1305.with_aes_gcm(use_aes);
        let mut e = [0u8; 32];
        self.rng.fill_bytes(&mut e);
        let mut kem_rand = [0u8; 32];
        self.rng.fill_bytes(&mut kem_rand);
        let mut hs = Initiator::new_with_suite(&self.x_secret, &rs, &name_hash.0, e, suite);
        zeroize(&mut e);
        let mut hs_buf = [0u8; HS_BUF];
        let Ok(hs_len) = hs.write_init_pq(
            &remote_ek,
            &kem_rand,
            None,
            &params[..plen],
            &mut hs_buf,
            &dest.0,
            link.as_bytes(),
            crate::wire::rate::encode_ceil(min_rate),
        ) else {
            zeroize(&mut kem_rand);
            return false;
        };
        zeroize(&mut kem_rand);
        let hs_len = match area {
            Some(a) if cfg!(feature = "relay") => {
                let Ok(n) = insert_init_area(&mut hs_buf, hs_len, &a) else {
                    return false;
                };
                n
            }
            _ => hs_len,
        };
        hs_buf[INIT_RATE_OFFSET] = first.rate;
        hs_buf[INIT_RATE_OFFSET + 1] = first.rate;
        hs_buf[INIT_MTU_OFFSET..INIT_MTU_OFFSET + 2].copy_from_slice(&first.mtu.to_le_bytes());
        if let Some(s) = self.slots[slot_idx].as_mut() {
            s.local_link_id = link;
            s.hs_buf = hs_buf;
            s.hs_len = hs_len;
            s.hs_tx = true;
            s.frag_chunk = PQ_FALLBACK_FRAG_CHUNK;
            s.frag_next = 0;
            s.phase = Phase::Initiating {
                hs,
                next_retx: now.add_ms(s.timers.retry_ms),
                tries: 1,
            };
            return true;
        }
        false
    }

    fn on_announce(&mut self, now: Instant, iface: IfaceId, peer: PeerId, data: &[u8]) -> bool {
        // Cheap checks first: a signature check costs ~0.2 ms on a PC.
        let Ok(a) = Announce::parse(data) else {
            return false;
        };
        let addr = Address::derive_any(
            &crate::identity::PublicKey(*a.public_key),
            a.pq_id.map(|p| crate::identity::PqId(*p)).as_ref(),
            &NameHash(*a.name_hash),
        );
        if self.dests.iter().flatten().any(|d| d.address == addr) {
            return true; // Our own announce, looped back.
        }
        if a.path.hops >= MAX_HOPS {
            return false; // One more link would exceed the hop limit.
        }
        if a.sequence > MAX_ANNOUNCE_SEQUENCE {
            return false; // Would lock the destination out (M3.5 Q9).
        }
        let is_area = a.name_hash == &AREA_NAME_HASH.0;
        let bb = self.is_backbone(iface);
        if bb && !is_area {
            // Only area announces flood on the backbone.
            self.stats.scope_dropped += 1;
            return false;
        }
        let route = self.in_route(iface, peer, &a.path);
        if is_area {
            if !self.area_announce_fresh(now, bb, &addr, a.sequence, &route) {
                return true;
            }
        } else {
            self.overheard(&addr, a.sequence, iface, peer, a.path.cost);
            if !self.announces.would_change(&addr, a.sequence, &route) {
                self.answer_pending(&addr);
                return true; // Nothing new even if valid.
            }
        }
        // One signature check for both kinds.
        let Ok(v) = verify_announce(data) else {
            return false;
        };
        // Learn the 1-hop neighbour's X25519 key (verified) or, on fast-enough links, trigger an
        // immediate hop-key probe to a pure relay.
        let bps = crate::wire::rate::decode(self.interface(iface).rate);
        let period = liveness::period_ms(bps);
        if route.hops == 1 {
            if let Some(x_pub) = v.public_key.x25519() {
                self.live.set_hop_key(now, iface, peer, period, x_pub);
            }
        } else if bps >= 50_000 && self.live.hop_key(iface, peer).is_none() {
            self.live.request_hop_key(now, iface, peer, period);
        }
        if is_area {
            return self.on_area_announce(now, iface, bb, &v, route);
        }
        // A newer announce that changes the area (a destination turning global once it learnt
        // its area, or moving to another area) is relayed at once, not after the interval.
        let area_changed = cfg!(feature = "relay")
            && self
                .announces
                .get(&addr)
                .is_some_and(|e| e.area() != v.area);
        let obs = self.announces.observe(&v, now, route);
        match obs {
            Observe::New | Observe::Updated => {
                self.push_event(Event::AnnounceHeard {
                    address: v.address,
                    name_hash: v.name_hash,
                    iface,
                    peer,
                });
                let limited = obs == Observe::Updated && !area_changed;
                self.schedule_announce(now, &addr, iface, limited, Tbl::Main);
                if obs == Observe::New && !bb && route.hops == 1 {
                    self.area_to_newcomer(iface, peer);
                }
            }
            Observe::Improved => self.schedule_announce(now, &addr, iface, false, Tbl::Main),
            Observe::ChainRefused => self.stats.chain_refused += 1,
            Observe::Alternative | Observe::Stale | Observe::NoRoom => {}
        }
        // A boundary publishes its area's global destinations.
        #[cfg(feature = "dht")]
        if matches!(obs, Observe::New | Observe::Updated)
            && v.area.is_some()
            && v.area == self.own_area.iter().flatten().next().map(|o| o.id.0)
        {
            self.boundary_publish(now);
        }
        self.answer_pending(&addr);
        true
    }

    /// Whether an `kin.area` announce of `addr` with `seq` arriving over `route` may change
    /// anything (else it isn't verified; a repeat from our area's boundary keeps it fresh).
    fn area_announce_fresh(
        &mut self,
        now: Instant,
        bb: bool,
        addr: &Address,
        seq: u64,
        route: &Route,
    ) -> bool {
        if self.own_area.iter().flatten().any(|o| o.address == *addr) {
            return false; // Ours, looped back.
        }
        // An endpoint has no table to tell repeats: it checks every one (one per boundary per
        // AREA_ANNOUNCE_MS).
        if !cfg!(feature = "relay") {
            return true;
        }
        let fresh = if bb {
            self.bb_areas.would_change(addr, seq, route)
        } else {
            self.local_areas.would_change(addr, seq, route)
        };
        if !fresh
            && !bb
            && let Some(m) = self.my_area.as_mut()
            && self.local_areas.get(addr).and_then(|e| e.area()) == Some(m.id.0)
        {
            m.heard = now; // Our area's boundary, still there.
        }
        fresh
    }

    /// A verified `kin.area` announce: with a valid certificate
    /// for its area, it tells a node in an area which area it is in, and relays flood it on
    /// in its scope: inside the area it was heard in, or on the backbone, where it is the
    /// route to its area.
    fn on_area_announce(
        &mut self,
        now: Instant,
        iface: IfaceId,
        bb: bool,
        v: &crate::announce::VerifiedAnnounce<'_>,
        route: Route,
    ) -> bool {
        // An endpoint build takes the area ID the boundary signed without checking its
        // certificate (two more Ed25519 checks' worth of code on a
        // microcontroller): every relay checks it, so a forged one goes no further than one hop.
        let checked = if cfg!(feature = "relay") {
            check_area_announce(v, self.unix_s(now))
                .ok()
                .map(|(id, info)| (id, info.flags))
        } else {
            v.area.map(|a| (AreaId(a), 0))
        };
        let Some((id, flags)) = checked else {
            self.stats.area_rejected += 1;
            return false;
        };
        if bb && !area_allowed_on_iface(&id.0, self.interface(iface).prefix_depth) {
            self.stats.scope_dropped += 1;
            return false;
        }
        if !bb {
            let pq_hash = AreaInfo::parse(v.app_data).and_then(|i| i.pq_hash);
            self.note_area(now, id, route.cost, pq_hash);
        }
        if cfg!(feature = "relay") {
            let (obs, tbl) = if bb {
                (self.bb_areas.observe(v, now, route), Tbl::Backbone)
            } else {
                (self.local_areas.observe(v, now, route), Tbl::Local)
            };
            match obs {
                Observe::New | Observe::Updated => {
                    let addr = v.address;
                    self.schedule_announce(now, &addr, iface, obs == Observe::Updated, tbl);
                }
                Observe::Improved => self.schedule_announce(now, &v.address, iface, false, tbl),
                Observe::ChainRefused => self.stats.chain_refused += 1,
                Observe::Alternative | Observe::Stale | Observe::NoRoom => {}
            }
            // A boundary newly heard directly (a new backbone link to it, e.g. a direct IP
            // link opened from its contact hint): it hears ours at once too, so both sides
            // route over the link from now on.
            if bb && route.hops == 1 && matches!(obs, Observe::New | Observe::Improved) {
                let pdepth = self.interface(iface).prefix_depth;
                for o in self.own_area.iter_mut().flatten() {
                    if area_allowed_on_iface(&o.id.0, pdepth) {
                        o.unicast = Some((iface, route.peer));
                    }
                }
            }
            #[cfg(feature = "dht")]
            if bb
                && flags & crate::area::AREA_FLAG_DHT != 0
                && matches!(obs, Observe::New | Observe::Updated | Observe::Improved)
            {
                self.boundary_contact(now, &v.public_key, id, iface, route.peer);
            }
        }
        let _ = flags;
        true
    }

    /// The route an announce heard on `(iface, peer)` with metric `m` gives us: one more hop,
    /// plus this interface's cost, capped by its rate.
    fn in_route(&self, iface: IfaceId, peer: PeerId, m: &PathMetric) -> Route {
        let p = self.interface(iface);
        Route {
            iface,
            peer,
            hops: m.hops.saturating_add(1),
            cost: m.cost.saturating_add(p.cost).min(crate::wire::varint::MAX),
            rate: m.rate.min(p.rate),
            arq: m.arq || p.arq,
        }
    }

    fn relay_ifaces(&self) -> usize {
        if cfg!(feature = "relay") && self.cfg.relay {
            self.iface_count.max(1)
        } else {
            0
        }
    }

    /// A random 0..`span` ms (the area announce period's jitter).
    fn area_jitter_ms(&mut self, span: u64) -> u64 {
        let mut b = [0u8; 4];
        self.rng.fill_bytes(&mut b);
        u64::from(u32::from_le_bytes(b)) % span.max(1)
    }

    fn relay_delay(&mut self, now: Instant) -> Instant {
        let mut b = [0u8; 4];
        self.rng.fill_bytes(&mut b);
        let span = RELAY_DELAY_MS * 1000 + 1;
        now.add_us(u64::from(u32::from_le_bytes(b)) % span)
    }

    /// Queues a relayed announce of `addr` (heard on `in_iface`, kept in table `tbl`) for
    /// every relay interface of the same area but a shared incoming
    /// one. `limited`: a newer sequence, subject to the per-destination forwarding interval;
    /// first sight and cheaper routes always go.
    fn schedule_announce(
        &mut self,
        now: Instant,
        addr: &Address,
        in_iface: IfaceId,
        limited: bool,
        tbl: Tbl,
    ) {
        let n = self.relay_ifaces();
        if n == 0 {
            return;
        }
        let ifaces = self.ifaces;
        let zone = self.interface(in_iface).area;
        let r = match tbl {
            Tbl::Main => self.announces.get_mut(addr).and_then(|e| {
                fwd_mask(
                    e,
                    &ifaces[..n.min(MAX_NODE_IFACES)],
                    in_iface,
                    zone,
                    limited,
                )
            }),
            Tbl::Local => self.local_areas.get_mut(addr).and_then(|e| {
                fwd_mask(
                    e,
                    &ifaces[..n.min(MAX_NODE_IFACES)],
                    in_iface,
                    zone,
                    limited,
                )
            }),
            Tbl::Backbone => self.bb_areas.get_mut(addr).and_then(|e| {
                fwd_mask(
                    e,
                    &ifaces[..n.min(MAX_NODE_IFACES)],
                    in_iface,
                    zone,
                    limited,
                )
            }),
        };
        let Some((mask, route)) = r else {
            return;
        };
        let due = self.relay_delay(now);
        if let Some(f) = self
            .fwd
            .iter_mut()
            .flatten()
            .find(|f| f.kind == FwdKind::Announce(*addr, tbl))
        {
            f.mask |= mask;
            return;
        }
        self.queue_forward(Forward {
            kind: FwdKind::Announce(*addr, tbl),
            due,
            mask,
            from: Some((route.iface, route.peer)),
            broadcast: false,
            held: false,
        });
    }

    fn queue_forward(&mut self, f: Forward) {
        // A forward held only by announce budgets (slow interfaces) gives way to a new one:
        // otherwise one slow link fills the queue and stalls forwarding on all the others.
        let slot = match self.fwd.iter().position(ZeroOpt::is_none) {
            Some(k) => Some(k),
            None => {
                self.stats.relay_queue_full += 1;
                self.fwd.iter().position(|s| s.is_some_and(|x| x.held))
            }
        };
        if let Some(k) = slot {
            self.fwd[k] = ZeroOpt::Some(f);
        }
    }

    /// Cancel on overhear: a neighbour on a shared interface already sent this sequence at
    /// no worse a cost than ours, so everyone there has it.
    fn overheard(&mut self, addr: &Address, seq: u64, iface: IfaceId, peer: PeerId, cost: u64) {
        let i = usize::from(iface);
        if i >= MAX_NODE_IFACES || !self.ifaces[i].shared {
            return;
        }
        let Some(e) = self.announces.get(addr) else {
            return;
        };
        if e.sequence != seq || cost > e.cost || (e.iface, e.peer) == (iface, peer) {
            return;
        }
        for slot in self.fwd.iter_mut() {
            if let ZeroOpt::Some(f) = slot
                && f.kind == FwdKind::Announce(*addr, Tbl::Main)
            {
                f.mask &= !(1 << i);
                if f.mask == 0 {
                    slot.clear();
                }
            }
        }
    }

    /// Hands the announce of `addr` to every relay-side requester waiting for it.
    /// Pins the announce entries something depends on: our sessions'
    /// peers, relayed sessions' destinations and pending path requests. Run every
    /// [`EXPIRY_CHECK_MS`]; new users pin their entry at once.
    fn repin(&mut self) {
        self.announces.unpin_all();
        for s in self.slots.iter().flatten() {
            if s.closed.is_some() {
                continue;
            }
            match (s.initiator, s.peer_static) {
                (true, _) => self.announces.pin(&s.address),
                (false, Some(k)) => self.announces.pin_key(&k),
                (false, None) => {}
            }
        }
        for d in self.labels.dests() {
            self.announces.pin(&Address(d));
        }
        for p in self.pending.iter().flatten() {
            self.announces.pin(&p.dest);
        }
    }

    fn answer_pending(&mut self, addr: &Address) {
        if self.announces.get(addr).is_none() {
            return;
        }
        for k in 0..self.pending.len() {
            if let ZeroOpt::Some(p) = self.pending[k]
                && p.dest == *addr
            {
                self.pending[k].clear();
                self.queue_answer(*addr, p.iface, p.peer);
            }
        }
    }

    fn queue_answer(&mut self, addr: Address, iface: IfaceId, peer: PeerId) {
        if self.answers.contains(&ZeroOpt::Some((addr, iface, peer))) {
            return;
        }
        match self.answers.iter_mut().find(|s| s.is_none()) {
            Some(s) => *s = ZeroOpt::Some((addr, iface, peer)),
            None => self.stats.relay_queue_full += 1,
        }
    }

    fn remember_request(&mut self, id: &[u8; REQUEST_ID_LEN]) {
        self.recent[self.recent_next] = *id;
        self.recent_next = (self.recent_next + 1) % RECENT_REQUESTS;
    }

    /// A path request.
    fn on_path_request(&mut self, now: Instant, iface: IfaceId, peer: PeerId, data: &[u8]) -> bool {
        let Ok(req) = PathRequest::parse(data) else {
            return false;
        };
        if self.is_backbone(iface) {
            // Path requests never leave their area.
            self.stats.scope_dropped += 1;
            return false;
        }
        if self.recent.contains(req.request_id) {
            return true; // Seen it (or sent it).
        }
        self.remember_request(req.request_id);
        let dest = Address(*req.destination);
        let interval = PATH_REQUEST_INTERVAL_MS;
        let own_pk = self.identity().public_key();
        if let Some(d) = self
            .dests
            .iter_mut()
            .flatten()
            .find(|d| d.address == dest || Address::derive(&own_pk, &d.name_hash) == dest)
        {
            // Ours: announce again (same sequence) if we announce at all.
            if d.last_seq > 0 && d.requested.is_none_or(|t| now.since_ms(t) >= interval) {
                d.requested = Some(now);
                d.announce_pending = true;
                d.answer_to = Some((iface, peer));
                self.stats.requests_answered += 1;
            }
            return true;
        }
        if self.relay_ifaces() == 0 || req.hops >= MAX_HOPS {
            return true;
        }
        let zone = self.interface(iface).area;
        if let Some(e) = self.announces.get(&dest)
            && !e.broken
            && now.since_ms(e.last_heard) <= PATH_FRESH_MS
            && e.app_data().is_some()
            // Learnt in this area, or a remote destination reached over the backbone.
            && (self.interface(e.iface).area == zone || self.is_backbone(e.iface))
        {
            // If our next hop is on the same shared segment as the requester, it hears that
            // hop directly: let the hop answer rather than pull the route through us.
            if !(e.iface == iface
                && self.shares_segment(iface, peer)
                && self.shares_segment(iface, e.peer))
            {
                self.stats.requests_answered += 1;
                self.queue_answer(dest, iface, peer);
            }
            return true;
        }
        // Pass it on, and send the announce back to `peer` when it comes.
        let recent = self
            .pending
            .iter()
            .flatten()
            .any(|p| p.dest == dest && now.since_ms(p.created) < interval);
        let k = self.pending.iter().position(ZeroOpt::is_none).or_else(|| {
            (0..PENDING_REQUESTS).min_by_key(|&i| self.pending[i].map_or(Instant(0), |p| p.created))
        });
        let Some(k) = k else {
            return true; // No room to pass requests on (endpoint build): drop it.
        };
        self.pending[k] = ZeroOpt::Some(PendingRequest {
            dest,
            iface,
            peer,
            created: now,
        });
        // Not in the area as far as we know: a boundary looks it up in the DHT.
        #[cfg(feature = "dht")]
        self.boundary_resolve(now, dest, (iface, peer));
        if recent {
            return true;
        }
        let n = self.relay_ifaces();
        let mut mask = 0u16;
        for (i, p) in self.ifaces.iter().enumerate().take(n) {
            if p.relay
                && p.area == zone
                && !(i == usize::from(iface) && self.shares_segment(iface, peer))
            {
                mask |= 1 << i;
            }
        }
        if mask != 0 {
            let due = self.relay_delay(now);
            self.queue_forward(Forward {
                kind: FwdKind::Request {
                    dest,
                    id: *req.request_id,
                    hops: req.hops + 1,
                },
                due,
                mask,
                from: Some((iface, peer)),
                broadcast: false,
                held: false,
            });
        }
        true
    }

    /// Answers and due relay work, one packet per call.
    fn poll_relay(&mut self, now: Instant, buf: &mut [u8]) -> Option<Transmit> {
        // Only relays answer from their table or relay announces (an endpoint build never
        // queues either, so it doesn't carry the code that rebuilds announces).
        while cfg!(feature = "relay")
            && let Some(k) = self.answers.iter().position(ZeroOpt::is_some)
        {
            let Some((addr, iface, peer)) = self.answers[k].take() else {
                continue;
            };
            // A path request's answer, or our area's announce for a newcomer.
            let iface_arq = self.interface(iface).arq;
            let len = match self.announces.get(&addr) {
                Some(e) => {
                    let mut m = e.route().metric();
                    m.arq |= iface_arq;
                    e.write_packet(buf, &m)
                }
                None => self.local_areas.get(&addr).and_then(|e| {
                    let mut m = e.route().metric();
                    m.arq |= iface_arq;
                    e.write_packet(buf, &m)
                }),
            };
            if let Some(len) = len {
                return Some(Transmit {
                    iface,
                    dest: Dest::Unicast(peer),
                    len,
                });
            }
        }
        // Fewest hops first: on a slow interface with an announce budget, nearby destinations get
        // through before far ones.
        let mut order = [(0u8, 0usize); FWD_SLOTS];
        let mut n = 0;
        for (k, f) in self.fwd.iter().enumerate() {
            let ZeroOpt::Some(f) = f else { continue };
            if f.due > now && !f.held {
                continue;
            }
            let hops = match f.kind {
                FwdKind::Announce(a, Tbl::Main) => self.announces.get(&a).map_or(0, |e| e.hops),
                FwdKind::Announce(a, Tbl::Local) => self.local_areas.get(&a).map_or(0, |e| e.hops),
                FwdKind::Announce(a, Tbl::Backbone) => self.bb_areas.get(&a).map_or(0, |e| e.hops),
                FwdKind::Request { hops, .. } => hops,
            };
            order[n] = (hops, k);
            n += 1;
        }
        // Processing a forward may drop it or change its refill deadline
        // without producing a transmit. In that case the caller won't
        // invalidate the cached minimum for us.
        if n != 0 {
            self.timeout_cache.clear();
        }
        order[..n].sort_unstable();
        for &(_, k) in &order[..n] {
            let ZeroOpt::Some(f) = self.fwd[k] else {
                continue;
            };
            if f.broadcast {
                self.fwd[k].clear();
                if let FwdKind::Request { dest, id, hops } = f.kind
                    && let Ok(len) = (PathRequest {
                        hops,
                        destination: &dest.0,
                        request_id: &id,
                    })
                    .write(buf)
                {
                    return Some(Transmit {
                        iface: 0,
                        dest: Dest::Broadcast,
                        len,
                    });
                }
                continue;
            }
            let mut wait: Option<Instant> = None;
            // Interfaces still to send on (a packet that can't be written is dropped).
            let mut keep = f.mask;
            let mut bits = f.mask;
            while bits != 0 {
                let i = bits.trailing_zeros() as usize;
                bits &= !(1 << i);
                if i >= MAX_NODE_IFACES {
                    keep &= !(1 << i);
                    continue;
                }
                let iface = i as IfaceId;
                let iface_arq = self.interface(iface).arq;
                let (len, except) = match f.kind {
                    FwdKind::Announce(addr, t) => {
                        let w = match t {
                            _ if !cfg!(feature = "relay") => Err(true),
                            Tbl::Main => {
                                fwd_write(self.announces.get(&addr), iface, iface_arq, buf)
                            }
                            Tbl::Local => {
                                fwd_write(self.local_areas.get(&addr), iface, iface_arq, buf)
                            }
                            Tbl::Backbone => {
                                fwd_write(self.bb_areas.get(&addr), iface, iface_arq, buf)
                            }
                        };
                        match w {
                            Ok(x) => x,
                            // Gone from the table.
                            Err(true) => {
                                keep = 0;
                                break;
                            }
                            Err(false) => {
                                keep &= !(1 << i);
                                continue;
                            }
                        }
                    }
                    FwdKind::Request { dest, id, hops } => {
                        let Ok(len) = (PathRequest {
                            hops,
                            destination: &dest.0,
                            request_id: &id,
                        })
                        .write(buf) else {
                            keep &= !(1 << i);
                            continue;
                        };
                        (len, f.from.and_then(|(fi, p)| (fi == iface).then_some(p)))
                    }
                };
                if let Some(b) = self.ann_budget.get_mut(i)
                    && b.is_on()
                    && let Err(us) = b.take(now, len)
                {
                    let t = now.add_us(us);
                    wait = Some(wait.map_or(t, |w| w.min(t)));
                    continue;
                }
                let mask = keep & !(1 << i);
                self.fwd[k] = ZeroOpt::from_option((mask != 0).then_some(Forward { mask, ..f }));
                match f.kind {
                    FwdKind::Announce(..) => self.stats.announces_relayed += 1,
                    FwdKind::Request { .. } if f.from.is_some() => self.stats.requests_relayed += 1,
                    FwdKind::Request { .. } => {}
                }
                return Some(Transmit {
                    iface,
                    dest: Dest::Iface { except },
                    len,
                });
            }
            // Every interface left is over its announce budget: try again when it refills.
            self.fwd[k] = match wait {
                Some(due) if keep != 0 => ZeroOpt::Some(Forward {
                    mask: keep,
                    due,
                    held: true,
                    ..f
                }),
                _ => ZeroOpt::NONE,
            };
        }
        None
    }

    fn rate_ok(&mut self, now: Instant, key: Limited) -> bool {
        let (burst, refill) = match key {
            Limited::Hop(..) => (
                self.cfg.handshake_hop_burst,
                self.cfg.handshake_hop_refill_ms,
            ),
            Limited::Initiator(_) => (self.cfg.handshake_burst, self.cfg.handshake_refill_ms),
        };
        let cap = u64::from(burst) * 1000;
        let refill = refill.max(1);
        let i = match self
            .limiter
            .iter()
            .position(|b| b.is_some_and(|b| b.key == key))
        {
            Some(i) => i,
            None => {
                let i = self
                    .limiter
                    .iter()
                    .position(ZeroOpt::is_none)
                    .unwrap_or_else(|| {
                        (0..LIMITER_SLOTS)
                            .min_by_key(|&i| self.limiter[i].map_or(Instant(0), |b| b.last))
                            .unwrap_or(0)
                    });
                self.limiter[i] = ZeroOpt::Some(Bucket {
                    key,
                    milli: cap,
                    last: now,
                });
                i
            }
        };
        let Some(b) = self.limiter[i].as_mut() else {
            return false;
        };
        b.milli = (b.milli + now.since_us(b.last) / refill).min(cap);
        b.last = now;
        if b.milli >= 1000 {
            b.milli -= 1000;
            true
        } else {
            false
        }
    }

    fn on_init(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
        from_arq: bool,
    ) -> bool {
        if data.get(1).is_some_and(|b| b & HOP_FLAG_REROUTE != 0) {
            return self.on_reroute(now, iface, peer, data, from_arq);
        }
        let Ok(init) = HandshakeInit::parse(data) else {
            return false;
        };
        // From the backbone, only our global destinations.
        let bb = self.is_backbone(iface);
        let Some((di, name_hash)) = self.dests.iter().enumerate().find_map(|(i, d)| {
            d.as_ref()
                .filter(|d| d.address.0 == *init.destination && (!bb || d.global))
                .map(|d| (i, d.name_hash))
        }) else {
            return false;
        };
        // A retransmitted initiation: answer again with the same response.
        if let Some(s) = self.slots.iter_mut().flatten().find(|s| {
            !s.initiator && !s.confirmed && s.closed.is_none() && s.init_e == *init.ephemeral
        }) {
            s.hs_tx = true;
            return true;
        }
        if !self.rate_ok(now, Limited::Hop(iface, peer)) {
            self.stats.handshakes_rate_limited += 1;
            return true;
        }
        let Some(i) = self.slots.iter().position(ZeroOpt::is_none) else {
            return false;
        };
        // Room for early data (an MCU too: it is on the stack only here).
        let mut pl = [0u8; EARLY_INIT_MAX];
        #[cfg(feature = "pq")]
        let read_res = Responder::read_init_pq(
            &self.x_secret,
            self.pq_enabled().then(|| self.pq.local_kem()),
            &name_hash.0,
            data,
            &mut pl,
            self.aes_gcm_enabled(),
            self.cfg.pq_required,
        );
        #[cfg(not(feature = "pq"))]
        let read_res = Responder::read_init_with_aes(
            &self.x_secret,
            &name_hash.0,
            data,
            &mut pl,
            self.aes_gcm_enabled(),
        );
        let Ok((pending, rs, n)) = read_res else {
            return false;
        };
        #[cfg(feature = "pq")]
        let peer_pq = pending.peer_pq_id();
        let pq_auth = pending.suite().is_pq_auth();
        // The initiator is known now: limit it on its own, so initiators behind one relay
        // don't share a bucket (and the response's two DH operations are spared).
        if !self.rate_ok(
            now,
            Limited::Initiator(u64::from_le_bytes(rs[..8].try_into().unwrap_or_default())),
        ) {
            self.stats.handshakes_rate_limited += 1;
            return true;
        }
        let Ok(tp) = TransportParams::decode(&pl[..n]) else {
            return false;
        };
        let Some(link) = self.new_link_id() else {
            return false;
        };
        let mtu = init.path_mtu.min(self.interface(iface).mtu);
        let Some(mut transport) = self.factory.create(self.transport_cfg(false, mtu)) else {
            return false;
        };
        transport.set_peer_params(params_of(&tp));
        let early = match tp.early {
            Some((sent, d)) => {
                // Suites 5/7: the initiator's ML-KEM key isn't proven before its first data
                // packet, so early data would arrive from an identity not yet authenticated.
                let ok = !pq_auth
                    && self.early_ok(now, sent, init.ephemeral)
                    && transport.deliver_datagram(d);
                if ok {
                    self.stats.early_accepted += 1;
                } else {
                    self.stats.early_refused += 1;
                }
                ok
            }
            None => false,
        };
        let path_arq = self.interface(iface).arq || from_arq || tp.hop_recovery;
        let mut params = [0u8; PARAMS_BUF];
        let Some(plen) =
            self.encode_params_with(&transport, &link, iface, path_arq, None, early, &mut params)
        else {
            return false;
        };
        let mut e = [0u8; 32];
        self.rng.fill_bytes(&mut e);
        let mut hs_buf = [0u8; HS_BUF];
        #[cfg(feature = "pq")]
        let written = {
            let mut kem_rand = [0u8; 32];
            if pq_auth {
                self.rng.fill_bytes(&mut kem_rand);
            }
            let r = pending.write_resp_pq(
                e,
                &kem_rand,
                &params[..plen],
                init.reverse_label,
                link.as_bytes(),
                &mut hs_buf,
            );
            zeroize(&mut kem_rand);
            r
        };
        #[cfg(not(feature = "pq"))]
        let written = pending.write_resp(
            e,
            &params[..plen],
            init.reverse_label,
            link.as_bytes(),
            &mut hs_buf,
        );
        let Ok((keys, hs_len)) = written else {
            return false;
        };
        // Path MTU: what the initiation saw, and our own link; it goes back in the response.
        let path_mtu = init.path_mtu.min(self.interface(iface).mtu);
        let own_rate = self.interface(iface).rate;
        let at = resp_header_len(init.reverse_label.len(), link.as_bytes().len()) - 3;
        // Echo the forward rate (the initiator's cap); ours is the reverse rate.
        hs_buf[at] = init.path_rate.min(own_rate);
        hs_buf[at + 1..at + 3].copy_from_slice(&path_mtu.to_le_bytes());
        let reverse_rate = init.reverse_rate.min(own_rate);
        let peer_max_packet = tp
            .max_packet_size
            .map_or(self.cfg.max_packet_size, |m| {
                m.min(usize::MAX as u64) as usize
            })
            .min(usize::from(path_mtu));
        transport.set_max_rate(pace_cap(reverse_rate));
        transport.set_hop_recovery(hop_recovery_us(path_arq, reverse_rate, peer_max_packet));
        let fast_path =
            crate::wire::rate::decode(reverse_rate.min(init.path_rate)) >= SLOW_IFACE_BPS;
        // The peer's link ID (authenticated) goes in the associated data; the reverse label (the
        // previous hop's, equal to it on a direct path) goes on the wire.
        let Ok(mut session) = Session::new(&keys, link.as_bytes(), tp.link_id) else {
            return false;
        };
        let rk = reroute_key(&keys.path_key);
        if session.set_send_label(init.reverse_label).is_err() {
            return false;
        }
        let address = self.dests[di]
            .as_ref()
            .map_or(Address([0; 16]), |d| d.address);
        let timers = Timers::new(
            &self.cfg,
            reverse_rate.min(init.path_rate),
            init.hops.saturating_add(1),
            hs_len as u64,
        );
        self.sessions_version += 1;
        self.insert_slot(
            i,
            Slot {
                timers,
                phase: Phase::Established(session),
                transport,
                local_link_id: link,
                initiator: false,
                address,
                peer_static: Some(rs),
                #[cfg(feature = "pq")]
                peer_pq,
                iface,
                peer,
                hop_lost: false,
                extra: None,
                next_path: 0,
                primary_recv: now,
                primary_suspect: None,
                peer_max_packet,
                last_recv: now,
                last_send: now,
                hs_buf,
                hs_len,
                hs_tx: true,
                frag_chunk: 0,
                frag_next: 0,
                pq_required: false,
                init_rs: [0; 32],
                init_name_hash: NameHash([0; 8]),
                init_area: None,
                init_min_rate: 0,
                hs_extra: false,
                init_e: *init.ephemeral,
                confirmed: false,
                alias: None,
                up_pending: true,
                ev: if early { EV_DGRAM } else { 0 },
                closed: None,
                probed: None,
                fast_path,
                path_arq,
                reroute_key: rk,
                reroute_ctr: 0,
                repair: None,
                repair_retry: now,
                reroute_due: false,
                reroute_wait: false,
                add_path_due: false,
                add_path_wait: false,
                add_path_tries: 0,
                add_path_at: now,
                cand: None,
                peer_link: None,
                peer_public: [0; PUBLIC_ADDR_MAX],
                peer_public_len: 0,
                hint_ev: false,
                punched: false,
                hint_sends: 0,
                hint_at: now,
                repair_ev: 0,
            },
        );
        self.announces.pin_key(&rs);
        true
    }

    /// Responder: a re-route initiation. The session it names (by its
    /// token) moves to the path it came by; the response goes back the same way.
    fn on_reroute(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
        from_arq: bool,
    ) -> bool {
        let Ok((h, hl)) = InitHeader::parse(data) else {
            return false;
        };
        let Some(body) = data.get(hl..hl + REROUTE_INIT_BODY) else {
            return false;
        };
        // Each check costs an HMAC per session: limit like handshakes.
        if !self.rate_ok(now, Limited::Hop(iface, peer)) {
            self.stats.handshakes_rate_limited += 1;
            return true;
        }
        let token = &body[..8];
        let ctr = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
        let mac = &body[12..28];
        let dest = h.destination;
        let Some(i) = self.slots.iter().position(|s| {
            s.as_ref().is_some_and(|s| {
                !s.initiator
                    && s.closed.is_none()
                    && matches!(s.phase, Phase::Established(_))
                    && s.address.0 == *dest
                    && ctr > s.reroute_ctr
                    && ct_eq(&reroute_token(&s.reroute_key, ctr), token)
            })
        }) else {
            return false;
        };
        let own = self.interface(iface);
        let Some(s) = self.slots[i].as_mut() else {
            return false;
        };
        let is_replace = ct_eq(&reroute_mac(&s.reroute_key, b"init", dest, ctr), mac);
        let is_add =
            !is_replace && ct_eq(&reroute_mac(&s.reroute_key, b"add-init", dest, ctr), mac);
        if !is_replace && !is_add {
            return false;
        }
        if is_add {
            if !self.cfg.multipath || s.extra.is_some() {
                return false;
            }
            let Ok(rev_label) = LinkId::new(h.reverse_label) else {
                return false;
            };
            let Some(tp) = s.transport.add_path() else {
                return false;
            };
            s.reroute_ctr = ctr;
            s.confirmed = true;
            s.last_recv = now;
            let path_mtu = h.path_mtu.min(own.mtu);
            s.peer_max_packet = s.peer_max_packet.min(usize::from(path_mtu));
            s.extra = Some(Extra {
                iface,
                peer,
                tp,
                label: Some(rev_label),
                last_recv: now,
                suspect_since: None,
            });
            let Ok(n) = write_handshake_resp_header(
                &mut s.hs_buf,
                h.reverse_label,
                s.local_link_id.as_bytes(),
                h.path_rate.min(own.rate),
                path_mtu,
            ) else {
                return false;
            };
            let m = reroute_mac(&s.reroute_key, b"add-resp", dest, ctr);
            let Some(b) = s.hs_buf.get_mut(n..n + REROUTE_RESP_BODY) else {
                return false;
            };
            b[..4].copy_from_slice(&ctr.to_le_bytes());
            b[4..].copy_from_slice(&m);
            s.hs_len = n + REROUTE_RESP_BODY;
            s.hs_tx = true;
            s.hs_extra = true;
            self.stats.paths_added += 1;
            return true;
        }
        let Phase::Established(session) = &mut s.phase else {
            return false;
        };
        if session.set_send_label(h.reverse_label).is_err() {
            return false;
        }
        if let Some(x) = s.extra.take() {
            s.transport.remove_path(x.tp);
            s.next_path = 0;
        }
        s.reroute_ctr = ctr;
        s.iface = iface;
        s.peer = peer;
        s.cand = None;
        s.last_recv = now;
        let path_mtu = h.path_mtu.min(own.mtu);
        s.peer_max_packet = s.peer_max_packet.min(usize::from(path_mtu));
        let reverse_rate = h.reverse_rate.min(own.rate);
        s.path_arq = own.arq || from_arq;
        s.transport.set_max_rate(pace_cap(reverse_rate));
        s.transport
            .set_hop_recovery(hop_recovery_us(s.path_arq, reverse_rate, s.peer_max_packet));
        s.fast_path = crate::wire::rate::decode(reverse_rate.min(h.path_rate)) >= SLOW_IFACE_BPS;
        s.transport.path_changed(now);
        if s.repair.take().is_some() {
            s.repair_ev |= REPAIR_EV_DONE;
        }
        // The response: our link ID as the forward label, then the counter and our MAC.
        let Ok(n) = write_handshake_resp_header(
            &mut s.hs_buf,
            h.reverse_label,
            s.local_link_id.as_bytes(),
            h.path_rate.min(own.rate),
            path_mtu,
        ) else {
            return false;
        };
        let m = reroute_mac(&s.reroute_key, b"resp", dest, ctr);
        let Some(b) = s.hs_buf.get_mut(n..n + REROUTE_RESP_BODY) else {
            return false;
        };
        b[..4].copy_from_slice(&ctr.to_le_bytes());
        b[4..].copy_from_slice(&m);
        s.hs_len = n + REROUTE_RESP_BODY;
        s.hs_tx = true;
        s.hs_extra = false;
        self.stats.reroutes_accepted += 1;
        true
    }

    /// Initiator: the answer to our latest re-route. The session now sends on the new path.
    fn on_reroute_resp(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
        from_arq: bool,
    ) -> bool {
        let n = self.cfg.link_id_len;
        let Some(id) = data.get(1..1 + n) else {
            return false;
        };
        let Some(i) = self.slots.iter().position(|s| {
            s.as_ref().is_some_and(|s| {
                s.initiator
                    && s.closed.is_none()
                    && (s.reroute_wait || s.add_path_wait)
                    && matches!(s.phase, Phase::Established(_))
                    && s.local_link_id.as_bytes() == id
            })
        }) else {
            return false;
        };
        let Ok((h, hl)) = RespHeader::parse(data, n) else {
            return false;
        };
        let Some(body) = data.get(hl..hl + REROUTE_RESP_BODY) else {
            return false;
        };
        let own = self.interface(iface);
        let rate_here = own.rate;
        let own_arq = own.arq;
        let Some(s) = self.slots[i].as_mut() else {
            return false;
        };
        let ctr = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        if ctr != s.reroute_ctr {
            return false;
        }
        let is_replace = s.reroute_wait
            && ct_eq(
                &reroute_mac(&s.reroute_key, b"resp", &s.address.0, ctr),
                &body[4..],
            );
        let is_add = !is_replace
            && s.add_path_wait
            && ct_eq(
                &reroute_mac(&s.reroute_key, b"add-resp", &s.address.0, ctr),
                &body[4..],
            );
        if !is_replace && !is_add {
            return false;
        }
        if is_add {
            s.add_path_wait = false;
            if !self.cfg.multipath || s.extra.is_some() {
                return true;
            }
            let Ok(fwd_label) = LinkId::new(h.forward_label) else {
                return false;
            };
            let Some(tp) = s.transport.add_path() else {
                return true;
            };
            s.last_recv = now;
            s.peer_max_packet = s.peer_max_packet.min(usize::from(h.path_mtu));
            s.extra = Some(Extra {
                iface,
                peer,
                tp,
                label: Some(fwd_label),
                last_recv: now,
                suspect_since: None,
            });
            self.stats.paths_added += 1;
            return true;
        }
        let Phase::Established(session) = &mut s.phase else {
            return false;
        };
        if session.set_send_label(h.forward_label).is_err() {
            return false;
        }
        if let Some(x) = s.extra.take() {
            s.transport.remove_path(x.tp);
            s.next_path = 0;
        }
        // Answered: a copy of the same response changes nothing.
        s.reroute_wait = false;
        s.reroute_due = false;
        s.add_path_wait = false;
        s.add_path_due = false;
        s.iface = iface;
        s.peer = peer;
        s.cand = None;
        s.last_recv = now;
        s.peer_max_packet = s.peer_max_packet.min(usize::from(h.path_mtu));
        let rate = h.path_rate.min(rate_here);
        s.path_arq |= own_arq || from_arq;
        s.transport.set_max_rate(pace_cap(rate));
        s.transport
            .set_hop_recovery(hop_recovery_us(s.path_arq, rate, s.peer_max_packet));
        s.fast_path = crate::wire::rate::decode(rate) >= SLOW_IFACE_BPS;
        s.transport.path_changed(now);
        // (The peer's first data on the new path can come before this and end the repair.)
        if s.repair.take().is_some() {
            s.repair_ev |= REPAIR_EV_DONE;
        }
        self.stats.reroutes_done += 1;
        true
    }

    fn find_link(&self, data: &[u8], initiating: bool) -> Option<usize> {
        let id = data.get(1..1 + self.cfg.link_id_len)?;
        for &idx in &self.active_slots[..self.n_active_slots] {
            let i = usize::from(idx);
            if let Some(s) = self.slots[i].as_ref() {
                let phase_ok = if initiating {
                    matches!(s.phase, Phase::Initiating { .. })
                } else {
                    matches!(s.phase, Phase::Established(_))
                };
                if s.closed.is_none() && s.local_link_id.as_bytes() == id && phase_ok {
                    return Some(i);
                }
            }
        }
        None
    }

    fn on_resp(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
        from_arq: bool,
    ) -> bool {
        let Some(i) = self.find_link(data, true) else {
            return self.on_reroute_resp(now, iface, peer, data, from_arq);
        };
        #[cfg(feature = "pq")]
        let pq_on = self.pq_enabled();
        let Some(s) = self.slots[i].as_mut() else {
            return false;
        };
        let Phase::Initiating { hs, .. } = &s.phase else {
            return false;
        };
        let mut pl = [0u8; PARAMS_BUF];
        #[cfg(feature = "pq")]
        let read = hs.read_resp_pq(
            data,
            s.local_link_id.as_bytes(),
            &mut pl,
            pq_on.then(|| self.pq.local_kem().1),
        );
        #[cfg(not(feature = "pq"))]
        let read = hs.read_resp(data, s.local_link_id.as_bytes(), &mut pl);
        let Ok((keys, n)) = read else {
            return false;
        };
        let Ok(tp) = TransportParams::decode(&pl[..n]) else {
            return false;
        };
        let Ok(resp) = HandshakeResp::parse(data, s.local_link_id.as_bytes().len()) else {
            return false;
        };
        let Ok(mut session) = Session::new(&keys, s.local_link_id.as_bytes(), tp.link_id) else {
            return false;
        };
        s.reroute_key = reroute_key(&keys.path_key);
        if session.set_send_label(resp.forward_label).is_err() {
            return false;
        }
        s.transport.set_peer_params(params_of(&tp));
        if tp.early_accepted {
            // Delivered in the initiation: don't send it again.
            s.transport.discard_datagrams();
        }
        if let Some(m) = tp.max_packet_size {
            s.peer_max_packet = s.peer_max_packet.min(m.min(usize::MAX as u64) as usize);
        }
        s.peer_max_packet = s.peer_max_packet.min(usize::from(resp.path_mtu));
        let (iface_rate, iface_arq) = self
            .ifaces
            .get(usize::from(iface))
            .map_or((crate::wire::rate::UNLIMITED, false), |p| (p.rate, p.arq));
        let rate = resp.path_rate.min(iface_rate);
        let path_arq = s.path_arq || iface_arq || from_arq || tp.hop_recovery;
        s.path_arq = path_arq;
        s.transport.set_max_rate(pace_cap(rate));
        s.transport
            .set_hop_recovery(hop_recovery_us(path_arq, rate, s.peer_max_packet));
        s.fast_path = crate::wire::rate::decode(rate) >= SLOW_IFACE_BPS;
        // The initiation went out once, `handshake_retry_ms` before its retry was due: the
        // handshake's round trip is the first RTT sample (Karn: none after a resend).
        if let Phase::Initiating {
            next_retx,
            tries: 1,
            ..
        } = s.phase
        {
            let sent = next_retx.as_us().saturating_sub(s.timers.retry_ms * 1000);
            s.transport
                .set_handshake_rtt(now.as_us().saturating_sub(sent));
        }
        s.phase = Phase::Established(session);
        self.sessions_version += 1;
        s.hs_tx = false;
        s.hs_len = 0;
        s.iface = iface;
        s.peer = peer;
        s.last_recv = now;
        s.up_pending = true;
        if self.public_len > 0 {
            s.hint_sends = HINT_SENDS;
            s.hint_at = now;
        }
        let cfg = self.cfg;
        Self::multipath_upkeep(&cfg, &mut self.announces, &mut self.stats, now, s);
        true
    }

    /// Type 4: path request, refusal, trace, KEM key fetch/reply, or fragmented PQ initiation.
    fn on_path(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
        from_arq: bool,
    ) -> bool {
        let Some(&first) = data.first() else {
            return false;
        };
        let flags = first & 0b111;
        match flags {
            PATH_FLAG_KEM => {
                #[cfg(feature = "pq")]
                {
                    if !self.pq_enabled() {
                        return false;
                    }
                    let Ok(req) = KemRequest::parse(data) else {
                        return false;
                    };
                    let bb = self.is_backbone(iface);
                    let ours = self
                        .dests
                        .iter()
                        .flatten()
                        .any(|d| d.address.0 == *req.destination && (!bb || d.global));
                    if !ours {
                        return false;
                    }
                    let mut max_chunk = req.max_chunk.min(
                        self.cfg
                            .max_packet_size
                            .saturating_sub(KEM_REPLY_HEADER_LEN)
                            .min(crate::wire::packet::KEM_RECORD_LEN)
                            as u16,
                    );
                    let ifc = self.interface(iface);
                    if ifc.mtu != NO_MTU {
                        max_chunk = max_chunk
                            .min(usize::from(ifc.mtu).saturating_sub(KEM_REPLY_HEADER_LEN) as u16);
                    }
                    let pace_ms = if crate::wire::rate::decode(ifc.rate) < SLOW_IFACE_BPS {
                        airtime_ms(ifc.rate, u64::from(max_chunk) + KEM_REPLY_HEADER_LEN as u64)
                            .max(10)
                    } else {
                        0
                    };
                    self.pq.queue_reply(
                        now,
                        iface,
                        peer,
                        *req.request_id,
                        req.chunk_idx,
                        max_chunk,
                        pace_ms,
                    );
                    return true;
                }
                #[cfg(not(feature = "pq"))]
                return false;
            }
            PATH_FLAG_KEM_REPLY => {
                #[cfg(feature = "pq")]
                {
                    let Ok(reply) = KemReply::parse(data) else {
                        return false;
                    };
                    match self.pq.on_reply(now, iface, peer, &reply) {
                        pq::KemReplyOutcome::Pending => {}
                        pq::KemReplyOutcome::Ready(peer_pk) => {
                            // The fetch checked the record against the post-quantum ID it was
                            // started for.
                            if let Some(remote_ek) = self.pq.cache_get(&peer_pk, None, now) {
                                for slot_idx in 0..S {
                                    let waiting = self.slots[slot_idx].as_ref().is_some_and(|s| {
                                        s.closed.is_none()
                                            && matches!(
                                                s.phase,
                                                Phase::FetchingKem { peer_pk: pk, .. } if pk == peer_pk
                                            )
                                    });
                                    if waiting {
                                        self.finish_pq_init(now, slot_idx, &remote_ek);
                                    }
                                }
                            }
                        }
                        pq::KemReplyOutcome::Refused(peer_pk, reason) => {
                            for s in self.slots.iter_mut().flatten() {
                                if s.closed.is_none()
                                    && matches!(
                                        s.phase,
                                        Phase::FetchingKem { peer_pk: pk, .. } if pk == peer_pk
                                    )
                                {
                                    s.closed = Some(CloseReason::PathRefused(reason));
                                    if matches!(
                                        reason,
                                        RefuseReason::NoRoute
                                            | RefuseReason::HopLimit
                                            | RefuseReason::AreaRoute
                                    ) {
                                        Self::path_failed(&mut self.announces, s);
                                    }
                                }
                            }
                        }
                    }
                    return true;
                }
                #[cfg(not(feature = "pq"))]
                return false;
            }
            PATH_FLAG_FRAG => {
                #[cfg(feature = "pq")]
                {
                    let Ok(frag) = HandshakeFrag::parse(data) else {
                        return false;
                    };
                    let bb = self.is_backbone(iface);
                    let ours = self
                        .dests
                        .iter()
                        .flatten()
                        .any(|d| d.address.0 == *frag.destination && (!bb || d.global));
                    if !ours {
                        return false;
                    }
                    let mut full = [0u8; HS_BUF];
                    if let Some(len) = self.pq.on_frag(now, iface, peer, &frag, &mut full) {
                        return self.on_init(now, iface, peer, &full[..len], from_arq);
                    }
                    return true;
                }
                #[cfg(not(feature = "pq"))]
                {
                    let _ = from_arq;
                    return false;
                }
            }
            f if f == PATH_FLAG_TRACE || f == (PATH_FLAG_TRACE | PATH_FLAG_REPLY) => {
                return self.on_trace(iface, peer, data);
            }
            0 => return self.on_path_request(now, iface, peer, data),
            PATH_FLAG_REFUSED => {}
            _ => return false,
        }
        let Ok(r) = PathRefused::parse(data, self.cfg.link_id_len) else {
            return false;
        };
        let Some(i) = self.find_link(data, true) else {
            if let Some(i) = self.find_link(data, false)
                && let Some(s) = self.slots[i].as_mut()
                && s.add_path_wait
                && (s.iface, s.peer) != (iface, peer)
            {
                s.add_path_wait = false;
                if matches!(
                    r.reason,
                    RefuseReason::NoRoute | RefuseReason::HopLimit | RefuseReason::AreaRoute
                ) {
                    self.announces.route_failed(&s.address, iface, peer);
                }
                return true;
            }
            return false;
        };
        if r.reason == RefuseReason::TooBig
            && let Some(s) = self.slots[i].as_ref()
            && (s.iface, s.peer) == (iface, peer)
            && let Phase::Initiating { hs, .. } = &s.phase
            && hs.suite().is_pq()
        {
            if s.pq_required {
                // Suites 5/7 carry a ~1.2 KB unfragmented response that cannot cross a small-MTU
                // hop; fall back to suite 1/3 (still PQ key exchange, 61 B response) and fragment.
                #[cfg(feature = "pq")]
                if hs.suite().is_pq_auth()
                    && self.fallback_pq_unauth_init(now, i, hs.suite().uses_aes_gcm())
                {
                    return true;
                }
                if let Some(s) = self.slots[i].as_mut() {
                    let next_chunk = if s.frag_chunk == 0 || s.frag_chunk > PQ_FALLBACK_FRAG_CHUNK {
                        PQ_FALLBACK_FRAG_CHUNK
                    } else if s.frag_chunk > 80 {
                        (s.frag_chunk / 2).max(64)
                    } else {
                        0
                    };
                    if next_chunk > 0 {
                        s.frag_chunk = next_chunk;
                        s.frag_next = 0;
                        s.hs_tx = true;
                        if let Phase::Initiating {
                            next_retx, tries, ..
                        } = &mut s.phase
                        {
                            *tries = 1;
                            *next_retx = now.add_ms(s.timers.retry_ms);
                        }
                        return true;
                    }
                }
            } else if self.fallback_classical_init(now, i, hs.suite().uses_aes_gcm()) {
                return true;
            }
        }
        if let Some(s) = self.slots[i].as_mut()
            && (s.iface, s.peer) == (iface, peer)
        {
            s.closed = Some(CloseReason::PathRefused(r.reason));
            // No route there (a relay restarted, or lost its route): stop using this hop for
            // the destination, so the next try asks the network.
            if matches!(
                r.reason,
                RefuseReason::NoRoute | RefuseReason::HopLimit | RefuseReason::AreaRoute
            ) {
                Self::path_failed(&mut self.announces, s);
            }
            s.hs_tx = false;
        }
        true
    }

    /// A trace packet for one of our sessions: a probe reaching its far end (answered), or the
    /// answer to one of our probes.
    fn on_trace(&mut self, iface: IfaceId, peer: PeerId, data: &[u8]) -> bool {
        let n = self.cfg.link_id_len;
        let Some(i) = self.find_link(data, false) else {
            return false;
        };
        let Some(s) = self.slots[i].as_ref() else {
            return false;
        };
        let Phase::Established(session) = &s.phase else {
            return false;
        };
        if (s.iface, s.peer) != (iface, peer) {
            return false;
        }
        if data.first().is_some_and(|b| b & PATH_FLAG_REPLY != 0) {
            let Ok(r) = TraceReply::parse(data, n) else {
                return false;
            };
            let id = SessionId {
                index: i as u16,
                generation: self.generations[i],
            };
            let probe = u32::from_le_bytes(r.probe);
            let Some(t) = self
                .traces
                .iter_mut()
                .find(|t| t.session == ZeroOpt::Some(id) && t.probe == probe)
            else {
                return false;
            };
            t.answer = ZeroOpt::Some(TraceHop {
                destination: r.kind == trace_kind::DESTINATION,
                rate_bps: crate::wire::rate::decode(r.rate),
                cost: r.cost,
                queue_ms: r.queue_ms,
            });
            return true;
        }
        let Ok(r) = TraceRequest::parse(data, n) else {
            return false;
        };
        if !self.cfg.answer_traces {
            return true;
        }
        let (rate, cost, _) = self.trace_fields(iface);
        let reply = TraceReply {
            label: session.send_label().as_bytes(),
            probe: r.probe,
            kind: trace_kind::DESTINATION,
            rate,
            cost,
            queue_ms: 0,
        };
        let Some(k) = self.trace_out.iter().position(|t| t.len == 0) else {
            return false;
        };
        let t = &mut self.trace_out[k];
        match reply.write(&mut t.buf) {
            Ok(len) => {
                (t.len, t.iface, t.peer) = (len as u8, iface, peer);
                true
            }
            Err(_) => false,
        }
    }

    /// What a trace answer says about interface `iface`: its rate byte, cost, and how long
    /// relayed packets wait in its queue now.
    fn trace_fields(&self, iface: IfaceId) -> (u8, u8, u8) {
        let p = self.interface(iface);
        let bps = crate::wire::rate::decode(p.rate);
        let queued = self.rqueue.bytes(iface) as u64;
        let queue_ms = if bps == 0 || bps == u64::MAX {
            0
        } else {
            (queued * 8 * 1000 / bps).min(255) as u8
        };
        (p.rate, p.cost.min(255) as u8, queue_ms)
    }

    /// Sends a trace probe on session `id` that the `ttl`-th relay answers (or the far end, if
    /// the path has fewer relays): returns its probe ID for [`Self::trace_reply`]
    /// (`kin trace`).
    pub fn trace(&mut self, id: SessionId, ttl: u8) -> Result<u32, Error> {
        self.invalidate();
        let mut probe = [0u8; TRACE_PROBE_LEN];
        self.rng.fill_bytes(&mut probe);
        let s = self.slot(id).ok_or(Error::UnknownSession)?;
        let session = match &s.phase {
            Phase::Established(session) if s.closed.is_none() => session,
            Phase::Established(_) => return Err(Error::UnknownSession),
            #[cfg(feature = "pq")]
            Phase::FetchingKem { .. } => return Err(Error::NotEstablished),
            Phase::Initiating { .. } => return Err(Error::NotEstablished),
        };
        let (iface, peer) = (s.iface, s.peer);
        let mut label = [0u8; MAX_LINK_ID_LEN];
        let ll = session.send_label().as_bytes().len();
        label[..ll].copy_from_slice(session.send_label().as_bytes());
        let k = self
            .trace_out
            .iter()
            .position(|t| t.len == 0)
            .ok_or(Error::NoSlot)?;
        let t = &mut self.trace_out[k];
        let req = TraceRequest {
            label: &label[..ll],
            ttl: ttl.max(1),
            probe,
        };
        let len = req.write(&mut t.buf).map_err(|_| Error::NoSlot)?;
        (t.len, t.iface, t.peer) = (len as u8, iface, peer);
        let p = u32::from_le_bytes(probe);
        self.traces[self.trace_next] = TraceSlot {
            probe: p,
            session: ZeroOpt::Some(id),
            answer: ZeroOpt::NONE,
        };
        self.trace_next = (self.trace_next + 1) % TRACE_SLOTS;
        Ok(p)
    }

    /// The answer to trace probe `probe` ([`Self::trace`]), once it has come (taken once).
    pub fn trace_reply(&mut self, probe: u32) -> Option<TraceHop> {
        self.invalidate();
        let t = self
            .traces
            .iter_mut()
            .find(|t| t.probe == probe && t.answer.is_some())?;
        t.session.clear();
        t.answer.take()
    }

    /// One more trace answer as a relay this second?
    fn take_trace_budget(&mut self, now: Instant) -> bool {
        if now.since_ms(self.trace_budget.1) >= 1000 {
            self.trace_budget = (TRACE_ANSWERS_PER_S, now);
        }
        let left = &mut self.trace_budget.0;
        if *left == 0 {
            return false;
        }
        *left -= 1;
        true
    }

    /// A trace packet carrying one of our labels (relays only): a probe goes on with the next
    /// hop's label, or is answered here when its TTL runs out; an answer goes back on.
    fn relay_trace(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
        out: &mut [u8],
    ) -> Option<Transmit> {
        let slot = self.labels.find(data.get(1..)?)?;
        if !self.labels.from_ok(slot, iface, peer) {
            return None;
        }
        if data[0] & PATH_FLAG_REPLY != 0 {
            let r = TraceReply::parse(data, LABEL_LEN).ok()?;
            let to = self.labels.touch(slot, now)?;
            let len = TraceReply {
                label: to.label(),
                ..r
            }
            .write(out)
            .ok()?;
            self.stats.packets_relayed += 1;
            return Some(Self::unicast(to, len));
        }
        let r = TraceRequest::parse(data, LABEL_LEN).ok()?;
        if r.ttl > 1 {
            let to = self.labels.touch(slot, now)?;
            let len = TraceRequest {
                label: to.label(),
                ttl: r.ttl - 1,
                probe: r.probe,
            }
            .write(out)
            .ok()?;
            self.stats.packets_relayed += 1;
            return Some(Self::unicast(to, len));
        }
        // Answered here, back along the reverse direction's labels.
        if !self.cfg.answer_traces || !self.take_trace_budget(now) {
            return None;
        }
        let onward = self.labels.to(slot)?;
        let back = self.labels.to(self.labels.pair(slot)?)?;
        let (rate, cost, queue_ms) = self.trace_fields(onward.iface);
        let len = TraceReply {
            label: back.label(),
            probe: r.probe,
            kind: trace_kind::RELAY,
            rate,
            cost,
            queue_ms,
        }
        .write(out)
        .ok()?;
        Some(Self::unicast(back, len))
    }

    /// A data packet; `opened`: already opened by another thread, `(packet number, share
    /// ID)` ([`Self::handle_opened`]).
    fn on_data(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &mut [u8],
        opened: Option<(u64, u64)>,
    ) -> bool {
        self.on_data_inner(now, iface, peer, data, opened, None, false)
            .is_some()
    }

    #[allow(clippy::too_many_arguments)]
    fn on_data_inner(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &mut [u8],
        opened: Option<(u64, u64)>,
        slot_hint: Option<usize>,
        defer_finish: bool,
    ) -> Option<(usize, LinkId)> {
        let n = self.cfg.link_id_len;
        let label = data.get(1..1 + n).and_then(|l| LinkId::new(l).ok())?;
        let hint_ok = slot_hint.filter(|&i| {
            self.slots[i].as_ref().is_some_and(|s| {
                s.closed.is_none()
                    && s.local_link_id == label
                    && matches!(s.phase, Phase::Established(_))
            })
        });
        let (i, trial) = match hint_ok.or_else(|| self.find_link(data, false)) {
            Some(i) => (i, false),
            None if opened.is_some() => return None,
            None => {
                // A label we don't know, from a hop with a responder session still waiting for
                // its first data: maybe a relay took our link ID from a corrupted response
                // header (the response itself authenticates, so the initiator can't tell) and
                // labels everything wrongly. The associated data holds our link ID, not the
                // label, so the session can still tell its own packets. Only the newest such
                // session is tried, once per packet.
                let live = |s: &&Slot<F::Transport, W>| s.closed.is_none() && !s.initiator;
                let known = self.slots.iter().position(|s| {
                    s.as_ref()
                        .filter(live)
                        .is_some_and(|s| s.alias == Some(label))
                });
                let i = known.or_else(|| {
                    self.slots.iter().rposition(|s| {
                        s.as_ref()
                            .filter(live)
                            .is_some_and(|s| !s.confirmed && (s.iface, s.peer) == (iface, peer))
                    })
                })?;
                (i, true)
            }
        };
        let s = self.slots[i].as_mut()?;
        let Phase::Established(session) = &mut s.phase else {
            return None;
        };
        if trial {
            data[1..1 + n].copy_from_slice(s.local_link_id.as_bytes());
        }
        let len = data.len();
        let res = match opened {
            #[cfg(all(feature = "alloc", target_has_atomic = "64"))]
            Some((pn, id)) => session.accept_opened(data, pn, id).map(|r| (pn, r)),
            _ => session.open_in_place(data),
        };
        let Ok((pn, range)) = res else {
            return None;
        };
        if trial {
            s.alias = Some(label);
        }
        self.deliver_opened_data(now, iface, peer, i, len, pn, &data[range], defer_finish)
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_opened_data(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        i: usize,
        len: usize,
        pn: u64,
        frames: &[u8],
        defer_finish: bool,
    ) -> Option<(usize, LinkId)> {
        let s = self.slots[i].as_mut()?;
        let Phase::Established(session) = &mut s.phase else {
            return None;
        };
        s.last_recv = now;
        if let Some(x) = s
            .extra
            .as_mut()
            .filter(|x| (x.iface, x.peer) == (iface, peer))
        {
            x.last_recv = now;
        } else if !s.confirmed || (iface, peer) == (s.iface, s.peer) {
            s.primary_recv = now;
            s.iface = iface;
            s.peer = peer;
            // The peer got through on the path we use (it came back): repaired.
            if s.repair.take().is_some() {
                s.reroute_due = false;
                s.repair_ev |= REPAIR_EV_DONE;
            }
        } else {
            // From another address: a candidate path, validated before moving (Q3).
            match &mut s.cand {
                Some(c) if (c.iface, c.peer) == (iface, peer) => c.recv += len,
                c => {
                    // A probe to an earlier candidate proves nothing about this one.
                    s.transport.watch_ack(None);
                    // From a new address while relayed and punching: the peer came straight
                    // to us, so answer it the same way, with its own link ID. (Otherwise, e.g.
                    // the relay's NAT rebinding, keep the session's label.)
                    let label = s
                        .peer_link
                        .filter(|l| s.punched && l != session.send_label());
                    *c = Some(Candidate {
                        iface,
                        peer,
                        recv: len,
                        sent: 0,
                        probe_pn: None,
                        probe_at: now,
                        tries: 0,
                        seen: now,
                        label,
                    });
                    self.stats.path_candidates += 1;
                }
            }
        }
        if !s.confirmed {
            s.confirmed = true;
            s.hs_tx = false;
            s.hs_len = 0;
            if self.public_len > 0 {
                s.hint_sends = HINT_SENDS;
                s.hint_at = now;
            }
        }
        let _ = if defer_finish {
            s.transport
                .handle_frames_batched(now, pn, FrameIter::new(frames))
        } else {
            s.transport.handle_frames(now, pn, FrameIter::new(frames))
        };
        if !defer_finish && let Some(a) = s.transport.largest_acked() {
            session.on_acked(a);
        }
        // The peer acknowledged the probe sent only to the candidate: it is there. Move.
        if let Some((h, n)) = s.transport.take_path_hint() {
            // `link_len u8 | link ID | public address`.
            let k = usize::from(h[0]);
            if let Some(link) = h.get(1..1 + k).and_then(|l| LinkId::new(l).ok())
                && n > 1 + k
                && n - 1 - k <= PUBLIC_ADDR_MAX
            {
                s.peer_link = Some(link);
                s.peer_public[..n - 1 - k].copy_from_slice(&h[1 + k..n]);
                s.peer_public_len = (n - 1 - k) as u8;
                s.hint_ev = true;
            }
        }
        if s.transport.take_watched_ack()
            && let Some(c) = s.cand.take()
        {
            // The peer still uses the first path too (something came over it after the new
            // address appeared; a peer that moved stops using the old one): use both (not for
            // a punched direct path, which replaces a relayed one to spare the relays).
            if self.cfg.multipath
                && c.label.is_none()
                && s.extra.is_none()
                && s.primary_recv > c.seen
                && let Some(tp) = s.transport.add_path()
            {
                s.extra = Some(Extra {
                    iface: c.iface,
                    peer: c.peer,
                    tp,
                    label: None,
                    last_recv: now,
                    suspect_since: None,
                });
                self.stats.paths_added += 1;
                s.ev = EV_OPENED | EV_READABLE | EV_DGRAM | EV_STREAM;
                Self::check_closed(s);
                return Some((i, s.local_link_id));
            }
            if let Some(l) = c.label {
                let _ = session.set_send_label(l.as_bytes());
            }
            s.iface = c.iface;
            s.peer = c.peer;
            s.transport.path_changed(now);
            self.stats.paths_validated += 1;
            if s.repair.take().is_some() {
                s.reroute_due = false;
            }
            s.repair_ev |= REPAIR_EV_DONE;
        }
        let local_id = s.local_link_id;
        if !defer_finish {
            s.ev = EV_OPENED | EV_READABLE | EV_DGRAM | EV_STREAM;
            Self::check_closed(s);
        }
        Some((i, local_id))
    }

    fn finish_data_slot(&mut self, now: Instant, i: usize) {
        if let Some(s) = self.slots[i].as_mut() {
            s.transport.finish_recv_batch(now);
            if let Phase::Established(session) = &mut s.phase
                && let Some(a) = s.transport.largest_acked()
            {
                session.on_acked(a);
            }
            s.ev = EV_OPENED | EV_READABLE | EV_DGRAM | EV_STREAM;
            Self::check_closed(s);
        }
    }

    /// A session's second path: the initiator takes one when it has
    /// a second direct link to the peer; when the first path dies while the second works, the
    /// second becomes the first; a second path suspect for [`EXTRA_DEAD_MS`] (or
    /// `path_lost_ms`) is dropped.
    fn multipath_upkeep(
        cfg: &NodeConfig,
        announces: &mut AnnounceTable<A>,
        stats: &mut NodeStats,
        now: Instant,
        s: &mut Slot<F::Transport, W>,
    ) {
        if let Some(mut x) = s.extra {
            let extra_stale =
                s.primary_recv.since_ms(x.last_recv) >= cfg.path_lost_ms.max(EXTRA_DEAD_MS);
            if s.transport.path_suspect(x.tp) || extra_stale {
                let since = *x.suspect_since.get_or_insert(now);
                if extra_stale || now.since_ms(since) >= cfg.path_lost_ms.max(EXTRA_DEAD_MS) {
                    s.transport.remove_path(x.tp);
                    if s.initiator {
                        announces.route_failed(&s.address, x.iface, x.peer);
                    }
                    s.extra = None;
                    s.next_path = 0;
                } else {
                    s.extra = Some(x);
                }
                return;
            }
            x.suspect_since = None;
            if !s.transport.path_suspect(0) {
                s.primary_suspect = None;
            } else if now.since_ms(*s.primary_suspect.get_or_insert(now)) >= cfg.path_lost_ms / 4
                && x.last_recv >= s.primary_recv
            {
                // The first path died while the second works: the second becomes the first.
                // (Not at once: the transport already sends everything on the second; a
                // first path only slowed down by queueing is soon acknowledged again. Require
                // `x` to have received at least as recently as the primary so a silent dead
                // second path is never promoted over a live primary.)
                s.primary_suspect = None;
                s.transport.promote_path(x.tp);
                core::mem::swap(&mut s.iface, &mut x.iface);
                core::mem::swap(&mut s.peer, &mut x.peer);
                core::mem::swap(&mut s.primary_recv, &mut x.last_recv);
                if let (Phase::Established(session), Some(xl)) = (&mut s.phase, x.label) {
                    let old = *session.send_label();
                    if session.set_send_label(xl.as_bytes()).is_ok() {
                        x.label = Some(old);
                    }
                }
                x.suspect_since = Some(now);
                stats.paths_promoted += 1;
            }
            s.extra = Some(x);
            return;
        }
        if !cfg.multipath || !s.initiator || !s.fast_path || s.repair.is_some() || s.cand.is_some()
        {
            return;
        }
        let Some(e) = announces.get(&s.address) else {
            return;
        };
        let Some(o) = e.other else {
            return;
        };
        if (o.iface, o.peer) == (s.iface, s.peer)
            || crate::wire::rate::decode(o.rate) < SLOW_IFACE_BPS
        {
            return;
        }
        // Two direct links to the peer: use the second straight away (no relay labels needed).
        if e.hops == 1 && o.hops == 1 && (e.iface, e.peer) == (s.iface, s.peer) {
            if let Some(tp) = s.transport.add_path() {
                s.extra = Some(Extra {
                    iface: o.iface,
                    peer: o.peer,
                    tp,
                    label: None,
                    last_recv: now,
                    suspect_since: None,
                });
                stats.paths_added += 1;
            }
            return;
        }
        // A second route through another relay: send an add-path re-route to install its labels.
        if !s.reroute_wait
            && !s.reroute_due
            && !s.add_path_due
            && s.add_path_tries < 2
            && (!s.add_path_wait || now >= s.add_path_at)
        {
            s.add_path_wait = false;
            s.add_path_due = true;
        }
    }

    /// When the session counts as [`CloseReason::PathLost`] if nothing arrives until then.
    fn path_lost_at(cfg: &NodeConfig, s: &Slot<F::Transport, W>) -> Option<Instant> {
        if cfg.path_lost_ms == 0 || !s.fast_path {
            return None;
        }
        // Above 10 % measured loss, wait twice as long.
        let st = s.transport.stats();
        let lost_ms = if st.packets_lost * 10 > st.packets_sent {
            cfg.path_lost_ms * 2
        } else {
            cfg.path_lost_ms
        };
        // Waiting half as long for an ACK as for anything at all lets the silence probe (sent
        // halfway) end the session on time, and is still far above a fast path's RTT.
        let waiting = s.transport.unacked_since()?;
        // Time alone isn't enough under heavy random loss, where PTO backoff can leave one or
        // two probes in the window: also enough rounds of ack-eliciting packets without an ACK
        // that random loss at the measured rate would explain them less than once in a
        // thousand ([`path_lost_rounds`]). Until then the next send or PTO
        // re-checks. PTO backoff stops at [`crate::stream::PTO_BACKOFF_MAX`], so rounds keep
        // coming: on a clean path a stalled sender's PTOs reach the minimum well within the
        // window.
        // (Without an RTT sample yet, PTOs are ~1 s and time alone decides.)
        if st.min_rtt_us > 0
            && s.transport.unacked_rounds() < path_lost_rounds(st.packets_lost, st.packets_sent)
        {
            return None;
        }
        Some(waiting.add_ms(lost_ms / 2).max(s.last_recv.add_ms(lost_ms)))
    }

    /// When to PING a peer that was active and went quiet for half of
    /// [`NodeConfig::path_lost_ms`], or twice its last gap between active packets if longer
    /// (a periodic sender isn't probed between its messages). Once per quiet spell, and only
    /// within the keepalive period, after which the keepalive does it.
    fn silence_probe_at(cfg: &NodeConfig, s: &Slot<F::Transport, W>) -> Option<Instant> {
        let active = s.transport.last_active_recv()?;
        if cfg.path_lost_ms == 0 || !s.fast_path || s.probed == Some(active) {
            return None;
        }
        let quiet = (cfg.path_lost_ms / 2).max(2 * s.transport.active_gap_ms());
        let t = active
            .add_ms(quiet)
            .max(s.last_recv.add_ms(cfg.path_lost_ms / 2));
        (t < active.add_ms(s.timers.keepalive_ms)).then_some(t)
    }

    /// Our session to a destination ended because the path stopped working: drop the route
    /// it used, so the next [`Self::connect`] takes another one or asks for a path.
    fn path_failed(announces: &mut AnnounceTable<A>, s: &Slot<F::Transport, W>) {
        if s.initiator {
            announces.route_failed(&s.address, s.iface, s.peer);
        }
    }

    fn check_closed(s: &mut Slot<F::Transport, W>) {
        if s.closed.is_none()
            && let State::Closed { error_code, remote } = s.transport.state()
        {
            s.closed = Some(if remote {
                CloseReason::Remote(error_code)
            } else {
                CloseReason::Local(error_code)
            });
        }
    }

    /// Runs expired timers: handshake retransmission, keepalive, idle timeout, and the
    /// transports' loss-recovery timers.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.invalidate();
        let cfg = self.cfg;
        if now >= self.live_refresh {
            self.live_refresh = now.add_ms(LIVE_REFRESH_MS);
            self.refresh_liveness(now);
        }
        while let Some((iface, peer)) = self.live.lost() {
            self.stats.neighbours_lost += 1;
            self.neighbour_lost(now, iface, peer);
        }
        if !self.labels.is_empty() && cfg.path_lost_ms > 0 && now >= self.next_hop_check {
            self.next_hop_check = now.add_ms(HOP_CHECK_MS);
            // A relayed session's next hop went quiet while the initiator kept sending: the
            // route via that hop is presumably dead.
            // (Not the backbone's area table: a boundary whose own route into its area died
            // goes quiet the same way, and failing it could cut its area off. A boundary that
            // dies is the driver's to report, `Node::neighbour_lost`)
            let announces = &mut self.announces;
            self.labels.dead_next_hops(
                now,
                |rate| relay_quiet_ms(&cfg, rate),
                |dest, hop| {
                    announces.route_failed(&Address(dest), hop.iface, hop.peer);
                },
            );
        }
        if self.own_area.iter().flatten().any(|o| now >= o.next) {
            let jitter = self.area_jitter_ms(AREA_ANNOUNCE_MS / 10);
            for o in self.own_area.iter_mut().flatten() {
                if now >= o.next {
                    o.next = now.add_ms(AREA_ANNOUNCE_MS - jitter);
                    o.seq = o
                        .seq
                        .saturating_add(1)
                        .max(cfg.announce_epoch.saturating_add(now.as_ms()))
                        .min(MAX_ANNOUNCE_SEQUENCE);
                    o.pending = true;
                }
            }
        }
        #[cfg(feature = "dht")]
        self.boundary_timeout(now, now >= self.next_expiry);
        if now >= self.next_expiry {
            self.next_expiry = now.add_ms(EXPIRY_CHECK_MS);
            self.announces.expire(now, cfg.route_expiry_ms);
            self.bb_areas.expire(now, cfg.route_expiry_ms);
            self.local_areas.expire(now, cfg.route_expiry_ms);
            self.repin();
            self.labels
                .expire(now, |rate| Timers::new(&cfg, rate, 1, 0).idle_ms);
            for p in self.pending.iter_mut() {
                if p.is_some_and(|p| now.since_ms(p.created) >= PENDING_REQUEST_MS) {
                    p.clear();
                }
            }
        }
        #[cfg(feature = "pq")]
        {
            let slots = &mut self.slots;
            let announces = &mut self.announces;
            self.pq.handle_timeout(now, |peer_pk| {
                for s in slots.iter_mut().flatten() {
                    if s.closed.is_none()
                        && matches!(
                            s.phase,
                            Phase::FetchingKem { peer_pk: pk, .. } if pk == peer_pk
                        )
                    {
                        s.closed = Some(CloseReason::HandshakeTimeout);
                        Self::path_failed(announces, s);
                    }
                }
            });
        }
        let mut ask: Option<Address> = None;
        for ai in 0..self.n_active_slots {
            let i = usize::from(self.active_slots[ai]);
            let Some(s) = self.slots[i].as_mut() else {
                continue;
            };
            if s.closed.is_some() {
                continue;
            }
            match &mut s.phase {
                #[cfg(feature = "pq")]
                Phase::FetchingKem { .. } => {}
                Phase::Initiating {
                    next_retx, tries, ..
                } => {
                    if now >= *next_retx {
                        if *tries >= cfg.handshake_tries {
                            s.closed = Some(CloseReason::HandshakeTimeout);
                            Self::path_failed(&mut self.announces, s);
                        } else {
                            *tries += 1;
                            s.hs_tx = true;
                            s.frag_next = 0;
                            *next_retx = now.add_ms(s.timers.retry_ms << (*tries - 1).min(16));
                        }
                    }
                }
                Phase::Established(_) => {
                    if now.since_ms(s.last_recv) >= s.timers.idle_ms {
                        s.closed = Some(CloseReason::IdleTimeout);
                        Self::path_failed(&mut self.announces, s);
                        continue;
                    }
                    if s.transport.poll_timeout().is_some_and(|t| t <= now) {
                        s.transport.handle_timeout(now);
                    }
                    if s.hint_sends > 0 && now >= s.hint_at && self.public_len > 0 {
                        // `link_len u8 | our link ID | public address`.
                        let mut h = [0u8; crate::wire::frame::MAX_PATH_HINT];
                        let link = s.local_link_id.as_bytes();
                        h[0] = link.len() as u8;
                        h[1..1 + link.len()].copy_from_slice(link);
                        let n = 1 + link.len() + self.public_len;
                        h[1 + link.len()..n].copy_from_slice(&self.public_addr[..self.public_len]);
                        s.transport.send_path_hint(&h[..n]);
                        s.hint_sends -= 1;
                        s.hint_at = now.add_ms(1000);
                    }
                    if s.cand
                        .is_some_and(|c| c.tries >= CANDIDATE_TRIES && now >= c.probe_at)
                    {
                        s.cand = None;
                    }
                    Self::multipath_upkeep(&cfg, &mut self.announces, &mut self.stats, now, s);
                    if let Some(since) = s.repair {
                        if now.since_ms(since) >= cfg.repair_ms {
                            s.closed = Some(CloseReason::PathLost);
                            continue;
                        }
                        if s.initiator && now >= s.repair_retry {
                            // (Another) re-route as soon as a route shows up; ask for one.
                            s.repair_retry = now.add_ms(s.timers.retry_ms);
                            s.reroute_due = true;
                            s.add_path_due = false;
                            s.add_path_wait = false;
                            ask = Some(s.address);
                        }
                    } else if s.hop_lost || Self::path_lost_at(&cfg, s).is_some_and(|t| now >= t) {
                        s.hop_lost = false;
                        Self::path_failed(&mut self.announces, s);
                        if cfg.repair_ms == 0 {
                            s.closed = Some(CloseReason::PathLost);
                            continue;
                        }
                        s.repair = Some(now);
                        s.repair_ev |= REPAIR_EV_START;
                        if s.initiator {
                            s.repair_retry = now.add_ms(s.timers.retry_ms);
                            s.reroute_due = true;
                            ask = Some(s.address);
                        }
                    }
                    if now.since_ms(s.last_send) >= s.timers.keepalive_ms {
                        s.transport.ping();
                    }
                    if let Some(t) = Self::silence_probe_at(&cfg, s)
                        && now >= t
                    {
                        // The peer was sending and went quiet: ask, so a dead path shows up
                        // as unanswered probes (PathLost) even when we only receive.
                        s.probed = s.transport.last_active_recv();
                        s.transport.ping();
                    }
                    Self::check_closed(s);
                }
            }
        }
        if let Some(a) = ask {
            let _ = self.request_path(now, &a);
        }
    }

    /// When [`Self::handle_timeout`] should run next (may be in the past).
    pub fn poll_timeout(&self) -> Option<Instant> {
        let cached = self.timeout_cache.get();
        if let Some(t) = cached
            && !cfg!(debug_assertions)
        {
            return t;
        }
        let next = self.compute_timeout();
        if let Some(t) = cached {
            debug_assert_eq!(t, next, "poll_timeout cache stale");
        }
        self.timeout_cache.set(next);
        next
    }

    fn compute_timeout(&self) -> Option<Instant> {
        let mut next: Option<Instant> = None;
        let mut take = |t: Instant| next = Some(next.map_or(t, |n| n.min(t)));
        if let Some(t) = self.arq.next_timeout() {
            take(t);
        }
        if let Some(t) = self.live.next_timeout() {
            take(t);
        }
        #[cfg(feature = "pq")]
        if let Some(t) = self.pq.next_timeout() {
            take(t);
        }
        // The watched set follows routes and labels (every 10 s while there are any).
        if !self.labels.is_empty() || self.announces.iter().next().is_some() {
            take(self.live_refresh);
        }
        for h in self.own_hold.iter().chain(&self.queue_wake).flatten() {
            take(*h);
        }

        for &idx in &self.active_slots[..self.n_active_slots] {
            let Some(s) = self.slots[usize::from(idx)].as_ref() else {
                continue;
            };
            if s.closed.is_some() {
                continue;
            }
            match &s.phase {
                #[cfg(feature = "pq")]
                Phase::FetchingKem { .. } => {}
                Phase::Initiating { next_retx, .. } => take(*next_retx),
                Phase::Established(_) => {
                    take(s.last_recv.add_ms(s.timers.idle_ms));
                    take(s.last_send.add_ms(s.timers.keepalive_ms));
                    if let Some(c) = s.cand
                        && c.probe_pn.is_some()
                    {
                        take(c.probe_at);
                    }
                    if s.hint_sends > 0 && self.public_len > 0 {
                        take(s.hint_at);
                    }
                    if let Some(t) = s.extra.and_then(|x| x.suspect_since) {
                        take(t.add_ms(self.cfg.path_lost_ms.max(EXTRA_DEAD_MS)));
                    }
                    if let Some(t) = s.primary_suspect.filter(|_| s.extra.is_some()) {
                        take(t.add_ms(self.cfg.path_lost_ms / 4));
                    }
                    if s.add_path_wait && s.add_path_tries < 2 {
                        take(s.add_path_at);
                    }
                    if let Some(since) = s.repair {
                        take(since.add_ms(self.cfg.repair_ms));
                        if s.initiator {
                            take(s.repair_retry);
                        }
                    } else if s.hop_lost {
                        take(Instant(0));
                    } else if let Some(t) = Self::path_lost_at(&self.cfg, s) {
                        take(t);
                    }
                    if let Some(t) = Self::silence_probe_at(&self.cfg, s) {
                        take(t);
                    }
                    if let Some(t) = s.transport.poll_timeout() {
                        let hold = self
                            .own_hold
                            .get(usize::from(s.iface))
                            .and_then(ZeroOpt::as_ref)
                            .copied();
                        take(hold.map_or(t, |h| t.max(h)));
                    }
                }
            }
        }
        for f in self.fwd.iter().flatten() {
            take(f.due);
        }
        for o in self.own_area.iter().flatten() {
            take(o.next);
        }
        #[cfg(feature = "dht")]
        if let Some(t) = self.boundary_poll_timeout() {
            take(t);
        }
        if !self.announces.is_empty()
            || !self.bb_areas.is_empty()
            || !self.local_areas.is_empty()
            || !self.labels.is_empty()
            || self.pending.iter().any(ZeroOpt::is_some)
        {
            take(self.next_expiry);
            if !self.labels.is_empty() && self.cfg.path_lost_ms > 0 {
                take(self.next_hop_check);
            }
        }
        next
    }

    // -----------------------------------------------------------------------------------------
    // Output
    // -----------------------------------------------------------------------------------------

    /// Writes the next packet to send into `buf` (give it at least
    /// [`NodeConfig::max_packet_size`] bytes). Call until `None` after every input.
    pub fn poll_transmit(&mut self, now: Instant, buf: &mut [u8]) -> Option<Transmit> {
        // Control work, unless a call at this same instant found none and nothing has touched
        // the node since (`ctl_idle`). Debug builds scan anyway and check that skipping would
        // have missed nothing, so every test checks the shortcut.
        let skip = self.ctl_idle == Some(now);
        if !skip || cfg!(debug_assertions) {
            if let Some(t) = self.poll_control(now, buf) {
                debug_assert!(
                    !skip,
                    "control work appeared without clearing ctl_idle: {t:?}"
                );
                self.invalidate();
                return Some(t);
            }
            self.ctl_idle = Some(now);
        }
        let mut t = self.next_data(now, buf)?;
        self.finish_transmit(now, &mut t, buf);
        self.timeout_cache.clear();
        Some(t)
    }

    /// Writes up to `out.len()` ready packets into consecutive `stride`-byte slots of `buf`
    /// (each slot needs at least [`NodeConfig::max_packet_size`] bytes). Control queues are
    /// scanned once per call, then session data packets are filled in batches per active
    /// session. Returns the number of packets written into `out`; packet `k`'s bytes occupy
    /// `buf[k * stride .. k * stride + out[k].len]`.
    pub fn poll_transmit_batch(
        &mut self,
        now: Instant,
        buf: &mut [u8],
        stride: usize,
        out: &mut [Transmit],
    ) -> usize {
        if out.is_empty() || stride == 0 {
            return 0;
        }
        let max = out.len().min(buf.len() / stride);
        if max == 0 {
            return 0;
        }
        let mut written = 0;
        let skip = self.ctl_idle == Some(now);
        if !skip || cfg!(debug_assertions) {
            while written < max {
                let slot_buf = &mut buf[written * stride..written * stride + stride];
                if let Some(t) = self.poll_control(now, slot_buf) {
                    debug_assert!(
                        !skip,
                        "control work appeared without clearing ctl_idle: {t:?}"
                    );
                    self.invalidate();
                    out[written] = t;
                    written += 1;
                } else {
                    self.ctl_idle = Some(now);
                    break;
                }
            }
            if written == max {
                return written;
            }
        }
        written += self.next_data_batch(
            now,
            &mut buf[written * stride..max * stride],
            stride,
            &mut out[written..max],
            #[cfg(feature = "alloc")]
            None,
        );
        if written > 0 {
            self.timeout_cache.clear();
        }
        written
    }

    /// Like [`Self::poll_transmit_batch`], leaving eligible session data packets unsealed and
    /// storing their [`SealJob`](crate::session::SealJob)s in `seals` (`seals.len()` must be
    /// at least `out.len()`).
    #[cfg(feature = "alloc")]
    pub fn poll_transmit_unsealed_batch(
        &mut self,
        now: Instant,
        buf: &mut [u8],
        stride: usize,
        out: &mut [Transmit],
        seals: &mut [Option<crate::session::SealJob>],
    ) -> usize {
        let cap = out.len().min(seals.len());
        if cap == 0 || stride == 0 {
            return 0;
        }
        let max = cap.min(buf.len() / stride);
        if max == 0 {
            return 0;
        }
        let mut written = 0;
        let skip = self.ctl_idle == Some(now);
        if !skip || cfg!(debug_assertions) {
            while written < max {
                let slot_buf = &mut buf[written * stride..written * stride + stride];
                if let Some(t) = self.poll_control(now, slot_buf) {
                    debug_assert!(
                        !skip,
                        "control work appeared without clearing ctl_idle: {t:?}"
                    );
                    self.invalidate();
                    out[written] = t;
                    seals[written] = None;
                    written += 1;
                } else {
                    self.ctl_idle = Some(now);
                    break;
                }
            }
            if written == max {
                return written;
            }
        }
        self.defer_seal = true;
        let data_n = self.next_data_batch(
            now,
            &mut buf[written * stride..max * stride],
            stride,
            &mut out[written..max],
            Some(&mut seals[written..max]),
        );
        self.defer_seal = false;
        self.unsealed = None;
        written += data_n;
        if written > 0 {
            self.timeout_cache.clear();
        }
        written
    }

    /// Like [`Self::poll_transmit`], but a session data packet may come back unsealed, with
    /// the [`SealJob`](crate::session::SealJob) that encrypts it: run it on exactly the
    /// packet's `len` bytes before sending them, on any thread.
    /// Packets on interfaces with hop recovery, and path probes, still come back sealed.
    #[cfg(feature = "alloc")]
    pub fn poll_transmit_unsealed(
        &mut self,
        now: Instant,
        buf: &mut [u8],
    ) -> Option<(Transmit, Option<crate::session::SealJob>)> {
        self.defer_seal = true;
        let t = self.poll_transmit(now, buf);
        self.defer_seal = false;
        let job = self.unsealed.take();
        t.map(|t| (t, job))
    }

    /// Hop acknowledgements and resends first (they're late already), then liveness echoes,
    /// then [`Self::next_control`].
    fn poll_control(&mut self, now: Instant, buf: &mut [u8]) -> Option<Transmit> {
        if let Some((iface, peer, len)) = self.arq.poll(now, buf) {
            return Some(Transmit {
                iface,
                dest: Dest::Unicast(peer),
                len,
            });
        }
        if let Some((iface, peer, h)) = self.grease_hop.take() {
            // `[type][reserved sub-kind][1–8 bytes]`, all taken from `h`.
            let mut r = [0u8; 16];
            r[..8].copy_from_slice(&h.to_le_bytes());
            r[8..].copy_from_slice(&grease_mix((h >> 32) as u32 ^ h as u32).to_le_bytes());
            let len = 3 + usize::from(r[1] % 8);
            if let Some(o) = buf.get_mut(..len) {
                o[0] = arq::type_byte();
                o[1] = crate::wire::packet::grease_hop_kind(r[0]);
                o[2..].copy_from_slice(&r[2..len]);
                return Some(Transmit {
                    iface,
                    dest: Dest::Unicast(peer),
                    len,
                });
            }
        }
        if let Some((iface, peer, len)) = self.live.poll_with_key(now, Some(&self.x_pub), buf) {
            // About one probe in eight is followed by a reserved hop packet. Its choice and
            // contents come from the probe's nonce, not from `rng`: greasing leaves every
            // other random choice the node makes as it was.
            if buf.get(1) == Some(&liveness::KIND_PROBE)
                && self.grease_on(iface)
                && let Some(n) = buf.get(2..liveness::PROBE_LEN)
            {
                let h = grease_mix(u32::from_le_bytes([n[0], n[1], n[2], n[3]]));
                if h >> 61 == 0 {
                    self.grease_hop = ZeroOpt::Some((iface, peer, h));
                }
            }
            return Some(Transmit {
                iface,
                dest: Dest::Unicast(peer),
                len,
            });
        }
        if let Some((iface, len)) = self.groups.pop_out(buf) {
            let mut t = Transmit {
                iface,
                dest: Dest::Iface { except: None },
                len,
            };
            self.finish_transmit(now, &mut t, buf);
            return Some(t);
        }
        let mut t = self.next_control(now, buf)?;
        self.finish_transmit(now, &mut t, buf);
        Some(t)
    }

    /// Hop sealing, hop recovery wrapping and link-budget accounting for a packet from
    /// [`Self::next_control`] or [`Self::next_data`].
    fn finish_transmit(&mut self, now: Instant, t: &mut Transmit, buf: &mut [u8]) {
        self.hop_seal(t, buf);
        self.hop_wrap(now, t, buf);
        // Count our own sends on links whose idle capacity relayed sessions may use.
        let ifaces = match t.dest {
            Dest::Broadcast => 0..self.iface_count,
            _ => usize::from(t.iface)..usize::from(t.iface) + 1,
        };
        for l in self
            .link_budget
            .iter_mut()
            .take(ifaces.end)
            .skip(ifaces.start)
        {
            l.force(now, t.len);
        }
    }

    /// The next queued relayed packet whose interface budget has room (the link bucket is
    /// charged by [`Self::poll_transmit`] like for every packet sent).
    fn poll_queue(&mut self, now: Instant, buf: &mut [u8]) -> Option<Transmit> {
        if QUEUE_PACKETS == 0 {
            return None;
        }
        let had_wake = self.queue_wake.iter().any(ZeroOpt::is_some);
        self.queue_wake = [ZeroOpt::NONE; RELAY_IFACES];
        if had_wake {
            self.timeout_cache.clear();
        }
        for k in 0..self.iface_count.min(MAX_NODE_IFACES) {
            let iface = k as IfaceId;
            if !self.rqueue.busy(iface) {
                continue;
            }
            let lend = self.own_idle(now, k);
            let (Some(p), Some(l)) = (self.policers.get_mut(k), self.link_budget.get_mut(k)) else {
                continue;
            };
            let mut wait = u64::MAX;
            let r = self.rqueue.pop(iface, buf, |len| {
                // The cap / guaranteed share, else (share policy) idle link capacity.
                let idle = (l.is_on() && lend).then(|| l.has(now, len));
                match (p.is_on().then(|| p.take(now, len)), idle) {
                    (Some(Ok(())), _) | (_, Some(Ok(()))) => true,
                    (a, b) => {
                        for w in [a, b].into_iter().flatten() {
                            if let Err(us) = w {
                                wait = wait.min(us);
                            }
                        }
                        false
                    }
                }
            });
            match r {
                Ok(Some((to, len))) => {
                    self.stats.packets_relayed += 1;
                    return Some(Self::unicast(to, len));
                }
                Ok(None) => {}
                Err(_) => {
                    if let Some(w) = self.queue_wake.get_mut(k) {
                        *w = ZeroOpt::Some(now.add_us(wait.min(60_000_000)));
                        self.timeout_cache.clear();
                    }
                }
            }
        }
        None
    }

    fn next_reroute(&mut self, now: Instant, buf: &mut [u8]) -> Option<Transmit> {
        for ai in 0..self.n_active_slots {
            let i = usize::from(self.active_slots[ai]);
            let Some(s) = self.slots[i].as_ref() else {
                continue;
            };
            if (!s.reroute_due && !s.add_path_due) || s.closed.is_some() {
                continue;
            }
            let addr = s.address;
            let add_only = !s.reroute_due;
            let (route, area) = if add_only {
                let Some(e) = self.announces.get(&addr).filter(|e| !e.broken) else {
                    if let Some(s) = self.slots[i].as_mut() {
                        s.add_path_due = false;
                    }
                    continue;
                };
                let Some(o) = e.other.filter(|o| {
                    (o.iface, o.peer) != (s.iface, s.peer)
                        && crate::wire::rate::decode(o.rate) >= SLOW_IFACE_BPS
                }) else {
                    if let Some(s) = self.slots[i].as_mut() {
                        s.add_path_due = false;
                    }
                    continue;
                };
                (o, None)
            } else {
                let Some(ra) = self
                    .announces
                    .get(&addr)
                    .filter(|e| !e.broken)
                    .and_then(|e| self.route_for(e, 0).ok())
                else {
                    continue;
                };
                ra
            };
            let first = self.interface(route.iface);
            let new_arq = route.arq || first.arq;
            let s = self.slots[i].as_mut()?;
            s.path_arq = new_arq;
            let ctr = s.reroute_ctr.checked_add(1)?;
            let hl = write_handshake_init_header_area(
                buf,
                0,
                crate::wire::rate::encode_ceil(0),
                [first.rate, first.rate],
                first.mtu,
                &addr.0,
                area.as_ref(),
                s.local_link_id.as_bytes(),
            )
            .ok()?;
            buf[1] |= HOP_FLAG_REROUTE;
            let body = buf.get_mut(hl..hl + REROUTE_INIT_BODY)?;
            body[..8].copy_from_slice(&reroute_token(&s.reroute_key, ctr));
            body[8..12].copy_from_slice(&ctr.to_le_bytes());
            let kind: &[u8] = if add_only { b"add-init" } else { b"init" };
            body[12..].copy_from_slice(&reroute_mac(&s.reroute_key, kind, &addr.0, ctr));
            s.reroute_ctr = ctr;
            if add_only {
                s.add_path_due = false;
                s.add_path_wait = true;
                s.add_path_tries = s.add_path_tries.saturating_add(1);
                s.add_path_at = now.add_ms(s.timers.retry_ms);
            } else {
                s.reroute_due = false;
                s.reroute_wait = true;
                self.stats.reroutes_sent += 1;
            }
            return Some(Transmit {
                iface: route.iface,
                dest: Dest::Unicast(route.peer),
                len: hl + REROUTE_INIT_BODY,
            });
        }
        None
    }

    /// Control packets other than hop recovery and liveness, most urgent first.
    fn next_control(&mut self, now: Instant, buf: &mut [u8]) -> Option<Transmit> {
        // Our area announce, on every allowed interface (
        let own_mask = self
            .own_area
            .iter()
            .flatten()
            .next()
            .and_then(|o| self.own_area_ifaces_mask(&o.id.0));
        for o in self.own_area.iter_mut().flatten() {
            let bcast = o.pending && own_mask.is_none();
            if o.pending
                && let Some(m) = own_mask
            {
                o.scoped = m;
            }
            o.pending = false;
            let (iface, dest) = if bcast {
                (0, Dest::Broadcast)
            } else if cfg!(feature = "relay") && o.scoped != 0 {
                let i = o.scoped.trailing_zeros() as u8;
                o.scoped &= !(1 << i);
                (i, Dest::Iface { except: None })
            } else {
                continue;
            };
            if let Ok(len) = build_announce_area(
                self.identity.as_ref().expect("node initialized"),
                &AREA_NAME_HASH,
                o.seq,
                Some(&o.id.0),
                &o.app[..o.app_len],
                buf,
            ) {
                return Some(Transmit { iface, dest, len });
            }
        }
        // (Endpoint builds have no area of their own; `cfg!` keeps the code out of them.)
        for o in self
            .own_area
            .iter_mut()
            .flatten()
            .filter(|_| cfg!(feature = "relay"))
        {
            let Some((iface, peer)) = o.unicast.take() else {
                continue;
            };
            if let Ok(len) = build_announce_area(
                self.identity.as_ref().expect("node initialized"),
                &AREA_NAME_HASH,
                o.seq,
                Some(&o.id.0),
                &o.app[..o.app_len],
                buf,
            ) {
                return Some(Transmit {
                    iface,
                    dest: Dest::Unicast(peer),
                    len,
                });
            }
        }
        // Announces: broadcast, or one interface at a time off the backbone.
        let scope = self.area_ifaces_mask();
        let area = self.my_area.map(|m| m.id.0);
        let caps = if self.aes_gcm_enabled() {
            ANNOUNCE_CAP_AES_GCM
        } else {
            0
        } | if self.cfg.early_data {
            ANNOUNCE_CAP_EARLY_DATA
        } else {
            0
        } | if self.pq_enabled() {
            ANNOUNCE_CAP_PQ | ANNOUNCE_CAP_PQ_AUTH
        } else {
            0
        } | if self.pq_enabled() && self.cfg.pq_required {
            ANNOUNCE_CAP_PQ_REQUIRED
        } else {
            0
        };
        let own_pq_id = self.own_pq_id();
        let chained = self.chain_on();
        for d in self.dests.iter_mut().flatten() {
            let bcast = d.announce_pending && scope.is_none();
            if d.announce_pending
                && let Some(m) = scope
            {
                d.scoped = m;
            }
            d.announce_pending = false;
            let (iface, dest) = if bcast {
                (0, Dest::Broadcast)
            } else if cfg!(feature = "relay") && d.scoped != 0 {
                let i = d.scoped.trailing_zeros() as u8;
                d.scoped &= !(1 << i);
                (i, Dest::Iface { except: None })
            } else if let Some((i, peer)) = d.answer_to.take() {
                (i, Dest::Unicast(peer))
            } else {
                continue;
            };
            let area = if d.global { area } else { None };
            let identity = self.identity.as_ref().expect("node initialized");
            // The token of the sequence's slot, from this epoch's chain (built when the epoch
            // starts: 2^22 hashes). A sequence that isn't a slot (made before chains were on)
            // goes out without one.
            #[cfg(all(feature = "pq", feature = "alloc"))]
            let token = if chained && d.name_hash != AREA_NAME_HASH {
                crate::chain::slot(d.last_seq)
                    .filter(|_| d.last_seq % crate::chain::CHAIN_SLOT_MS == 0)
                    .and_then(|slot| {
                        let epoch = crate::chain::epoch(slot);
                        if d.chain.as_ref().is_none_or(|c| c.epoch() != epoch) {
                            d.chain = crate::chain::AnnounceChain::new(
                                &identity.chain_key(),
                                &d.address,
                                epoch,
                            )
                            .map(alloc::boxed::Box::new);
                        }
                        d.chain.as_ref()?.token(slot)
                    })
            } else {
                None
            };
            #[cfg(not(all(feature = "pq", feature = "alloc")))]
            let token: Option<[u8; crate::chain::CHAIN_TOKEN_LEN]> = {
                let _ = chained;
                None
            };
            if let Ok(len) = build_announce_chain(
                identity,
                &d.name_hash,
                d.last_seq,
                area.as_ref(),
                // The area's own destination keeps a version-1 address (`AREA_NAME_HASH`).
                caps,
                if d.name_hash == AREA_NAME_HASH {
                    None
                } else {
                    own_pq_id.as_ref()
                },
                token.as_ref(),
                &d.app_data[..d.app_len],
                buf,
            ) {
                if !bcast && self.interface(iface).arq && len >= 3 {
                    buf[len - 3] |= HOP_FLAG_ARQ;
                }
                return Some(Transmit { iface, dest, len });
            }
        }
        // Our trace probes and answers.
        for t in self.trace_out.iter_mut().filter(|t| t.len > 0) {
            let len = usize::from(core::mem::take(&mut t.len));
            if let Some(o) = buf.get_mut(..len) {
                o.copy_from_slice(&t.buf[..len]);
                return Some(Transmit {
                    iface: t.iface,
                    dest: Dest::Unicast(t.peer),
                    len,
                });
            }
        }
        // Relay work and path-request answers.
        if let Some(t) = self.poll_relay(now, buf) {
            return Some(t);
        }
        // Our DHT node's envelopes.
        #[cfg(feature = "dht")]
        if let Some(t) = self.boundary_transmit(now, buf) {
            return Some(t);
        }
        // Re-route initiations and add-path re-routes.
        if let Some(t) = self.next_reroute(now, buf) {
            return Some(t);
        }
        // On-demand PQ KEM key replies and requests.
        #[cfg(feature = "pq")]
        if let Some((iface, peer, len)) = self.pq.poll_reply(now, buf) {
            return Some(Transmit {
                iface,
                dest: Dest::Unicast(peer),
                len,
            });
        }
        #[cfg(feature = "pq")]
        if let Some((iface, peer, len)) = self.pq.poll_fetch(buf) {
            return Some(Transmit {
                iface,
                dest: Dest::Unicast(peer),
                len,
            });
        }
        // Handshake packets.
        for ai in 0..self.n_active_slots {
            let Some(s) = self.slots[usize::from(self.active_slots[ai])].as_mut() else {
                continue;
            };
            if s.hs_tx && s.closed.is_none() {
                let (iface, peer) = if s.hs_extra {
                    s.hs_extra = false;
                    s.extra.map_or((s.iface, s.peer), |x| (x.iface, x.peer))
                } else {
                    (s.iface, s.peer)
                };
                if s.frag_chunk > 0
                    && matches!(s.phase, Phase::Initiating { .. })
                    && let Ok((h, hl)) = InitHeader::parse(&s.hs_buf[..s.hs_len])
                {
                    let body = &s.hs_buf[hl..s.hs_len];
                    let chunk_size = usize::from(s.frag_chunk);
                    let total = body.len().div_ceil(chunk_size).max(1) as u8;
                    let idx = s.frag_next;
                    let off = usize::from(idx) * chunk_size;
                    let end = (off + chunk_size).min(body.len());
                    if idx < total
                        && let Ok(len) = (HandshakeFrag {
                            hops: h.hops,
                            min_rate: h.min_rate,
                            path_rate: h.path_rate,
                            reverse_rate: h.reverse_rate,
                            path_mtu: h.path_mtu,
                            destination: h.destination,
                            area: h.area,
                            reverse_label: h.reverse_label,
                            frag_idx: idx,
                            frag_total: total,
                            offset: off as u16,
                            chunk: &body[off..end],
                        })
                        .write(buf)
                    {
                        s.frag_next += 1;
                        if s.frag_next >= total {
                            s.hs_tx = false;
                            s.frag_next = 0;
                        }
                        s.last_send = now;
                        return Some(Transmit {
                            iface,
                            dest: Dest::Unicast(peer),
                            len,
                        });
                    }
                    s.hs_tx = false;
                    s.frag_next = 0;
                    continue;
                }
                s.hs_tx = false;
                if let Some(out) = buf.get_mut(..s.hs_len) {
                    out.copy_from_slice(&s.hs_buf[..s.hs_len]);
                    s.last_send = now;
                    return Some(Transmit {
                        iface,
                        dest: Dest::Unicast(peer),
                        len: s.hs_len,
                    });
                }
            }
        }
        // Relayed packets that waited for their interface's budget.
        if let Some(t) = self.poll_queue(now, buf) {
            return Some(t);
        }
        None
    }

    /// Session data, round robin over the active slots and each slot's paths.
    fn next_data(&mut self, now: Instant, buf: &mut [u8]) -> Option<Transmit> {
        let had_hold = self.own_hold.iter().any(ZeroOpt::is_some);
        if had_hold {
            self.own_hold = [ZeroOpt::NONE; RELAY_IFACES];
            self.timeout_cache.clear();
        }
        let n_active = self.n_active_slots;
        if n_active == 0 {
            return None;
        }
        let start = self.rr % n_active;
        for k in 0..n_active {
            let pos = (start + k) % n_active;
            let i = usize::from(self.active_slots[pos]);
            if let Some(t) = self.next_data_slot(now, i, buf) {
                self.rr = (pos + 1) % n_active;
                return Some(t);
            }
        }
        None
    }

    /// Emits one data packet from slot `i` (all paths, candidate probes, and shared-link own
    /// budgets).
    fn next_data_slot(&mut self, now: Instant, i: usize, buf: &mut [u8]) -> Option<Transmit> {
        let limit_all = buf.len().min(self.cfg.max_packet_size);
        let s = self.slots[i].as_mut()?;
        if s.closed.is_some() {
            return None;
        }
        let Phase::Established(session) = &mut s.phase else {
            return None;
        };
        // Each of its paths in turn, from the one due next.
        // If the second path has gone quiet while the first keeps delivering, don't send
        // pure ACKs/control into the quiet path (a receive-only endpoint has nothing in
        // flight on it to trip transport-level `suspect`).
        let extra_quiet = s.extra.is_some_and(|x| {
            self.cfg.path_lost_ms > 0
                && s.primary_recv.since_ms(x.last_recv) >= (self.cfg.path_lost_ms / 8).max(100)
        });
        let n_paths = 1 + u8::from(s.extra.is_some() && !extra_quiet);
        for attempt in 0..n_paths {
            let path = (s.next_path + attempt) % n_paths;
            let (p_iface, p_peer, tp, extra_label) = match (path, s.extra) {
                (1, Some(x)) => (x.iface, x.peer, x.tp, x.label),
                _ => (s.iface, s.peer, 0, None),
            };
            let restore = match extra_label {
                Some(l) => {
                    let old = *session.send_label();
                    match session.set_send_label(l.as_bytes()) {
                        Ok(()) => Some(old),
                        Err(_) => continue,
                    }
                }
                None => None,
            };
            let Ok(hl) = session.next_header_len() else {
                if let Some(old) = restore {
                    let _ = session.set_send_label(old.as_bytes());
                }
                s.closed = Some(CloseReason::Error);
                self.timeout_cache.clear();
                break;
            };
            let limit = limit_all.min(s.peer_max_packet);
            if limit < hl + TAG_LEN + 32 {
                if let Some(old) = restore {
                    let _ = session.set_send_label(old.as_bytes());
                }
                continue;
            }
            // A link split with relayed sessions: our part, or idle capacity, or wait.
            let k = usize::from(p_iface);
            let mut own_part = false;
            if let (Some(own), Some(link)) =
                (self.own_budget.get_mut(k), self.link_budget.get_mut(k))
                && own.is_on()
            {
                match (own.room(now), link.room(now)) {
                    (Ok(()), _) => own_part = true,
                    (_, Ok(())) => {}
                    (Err(a), Err(b)) => {
                        if let Some(old) = restore {
                            let _ = session.set_send_label(old.as_bytes());
                        }
                        if let Some(h) = self.own_hold.get_mut(k) {
                            *h = ZeroOpt::Some(now.add_us(a.min(b)));
                            self.timeout_cache.clear();
                        }
                        continue;
                    }
                }
            }
            // A probe to a candidate address (Q3), within the anti-amplification limit.
            let mut limit = limit;
            let mut probe = false;
            if path == 0
                && let Some(c) = s.cand.as_ref()
                && (c.probe_pn.is_none() || now >= c.probe_at)
                && c.tries < CANDIDATE_TRIES
            {
                let room = (AMPLIFICATION * c.recv).saturating_sub(c.sent);
                if room >= hl + TAG_LEN + 32 {
                    probe = true;
                    limit = limit.min(room);
                    s.transport.ping();
                } else if let Some(c) = s.cand.as_mut() {
                    // Amplification budget spent: don't spin waiting for probe_at; let
                    // handle_timeout drop the candidate once the last probe times out.
                    c.tries = CANDIDATE_TRIES;
                }
            }
            let pn = session.next_packet_number();
            let Some(p) = s
                .transport
                .poll_payload_on(now, tp, pn, &mut buf[hl..limit - TAG_LEN])
            else {
                if let Some(old) = restore {
                    let _ = session.set_send_label(old.as_bytes());
                }
                continue;
            };
            // A probe to a punched direct path carries the peer's own link ID.
            let restore = match s.cand.and_then(|c| c.label).filter(|_| probe) {
                Some(l) => {
                    let old = restore.unwrap_or(*session.send_label());
                    session.set_send_label(l.as_bytes()).ok().map(|()| old)
                }
                None => restore,
            };
            #[cfg(feature = "alloc")]
            let hop_arq = self.ifaces.get(usize::from(p_iface)).is_some_and(|f| f.arq);
            #[cfg(feature = "alloc")]
            let sealed = if self.defer_seal && !probe && !hop_arq {
                session.seal_later(buf, p.len).map(|(len, job)| {
                    self.unsealed = Some(job);
                    len
                })
            } else {
                session.seal_in_place(buf, p.len)
            };
            #[cfg(not(feature = "alloc"))]
            let sealed = session.seal_in_place(buf, p.len);
            if let Some(old) = restore {
                let _ = session.set_send_label(old.as_bytes());
            }
            match sealed {
                Ok(len) => {
                    if own_part && let Some(o) = self.own_budget.get_mut(k) {
                        o.force(now, len);
                    }
                    if let Some(t) = self.own_last.get_mut(k) {
                        *t = ZeroOpt::Some(now);
                    }
                    s.last_send = now;
                    Self::check_closed(s);
                    s.next_path = (path + 1) % n_paths;
                    let (mut iface, mut peer) = (p_iface, p_peer);
                    if probe && let Some(c) = s.cand.as_mut() {
                        (iface, peer) = (c.iface, c.peer);
                        c.sent += len;
                        c.probe_pn = Some(pn);
                        s.transport.watch_ack(Some(pn));
                        c.probe_at = now.add_ms(self.cfg.handshake_retry_ms);
                        c.tries += 1;
                    }
                    return Some(Transmit {
                        iface,
                        dest: Dest::Unicast(peer),
                        len,
                    });
                }
                Err(_) => {
                    s.closed = Some(CloseReason::Error);
                    self.timeout_cache.clear();
                }
            }
        }
        // Nothing to send on any path.
        Self::check_closed(s);
        if s.closed.is_some() {
            self.timeout_cache.clear();
        }
        None
    }

    /// Fills up to `out.len()` session data packets into consecutive `stride`-byte slots of `buf`,
    /// staying inside one session's inner loop when on a single non-ARQ path without probes or
    /// own-budget pacing.
    fn next_data_batch(
        &mut self,
        now: Instant,
        buf: &mut [u8],
        stride: usize,
        out: &mut [Transmit],
        #[cfg(feature = "alloc")] mut seals: Option<&mut [Option<crate::session::SealJob>]>,
    ) -> usize {
        let had_hold = self.own_hold.iter().any(ZeroOpt::is_some);
        if had_hold {
            self.own_hold = [ZeroOpt::NONE; RELAY_IFACES];
            self.timeout_cache.clear();
        }
        let n_active = self.n_active_slots;
        if n_active == 0 || out.is_empty() {
            return 0;
        }
        let max = out.len().min(buf.len() / stride);
        let limit_all = stride.min(self.cfg.max_packet_size);
        let mut written = 0;
        let mut idle_slots = 0usize;
        let mut cursor = self.rr % n_active;

        while written < max && idle_slots < n_active {
            let i = usize::from(self.active_slots[cursor]);
            cursor = (cursor + 1) % n_active;
            let Some(s) = self.slots[i].as_mut() else {
                idle_slots += 1;
                continue;
            };
            if s.closed.is_some() {
                idle_slots += 1;
                continue;
            }
            let Phase::Established(session) = &mut s.phase else {
                idle_slots += 1;
                continue;
            };
            let extra_quiet = s.extra.is_some_and(|x| {
                self.cfg.path_lost_ms > 0
                    && s.primary_recv.since_ms(x.last_recv) >= (self.cfg.path_lost_ms / 8).max(100)
            });
            let n_paths = 1 + u8::from(s.extra.is_some() && !extra_quiet);
            let k_iface = usize::from(s.iface);
            let hop_arq = self.ifaces.get(k_iface).is_some_and(|f| f.arq);
            let own_budget_on = self.own_budget.get(k_iface).is_some_and(Policer::is_on);
            let cand_probe_due = s.cand.as_ref().is_some_and(|c| {
                (c.probe_pn.is_none() || now >= c.probe_at) && c.tries < CANDIDATE_TRIES
            });

            if n_paths == 1 && !hop_arq && !own_budget_on && !cand_probe_due {
                let p_iface = s.iface;
                let p_peer = s.peer;
                let limit = limit_all.min(s.peer_max_packet);
                let link_budget_on = self.link_budget.get(k_iface).is_some_and(Policer::is_on);
                let burst_cap = if n_active == 1 {
                    max - written
                } else {
                    (max - written).min(16)
                };
                let mut sent_here = 0usize;
                for _ in 0..burst_cap {
                    let Ok(hl) = session.next_header_len() else {
                        s.closed = Some(CloseReason::Error);
                        self.timeout_cache.clear();
                        break;
                    };
                    if limit < hl + TAG_LEN + 32 {
                        break;
                    }
                    let pn = session.next_packet_number();
                    let pkt_buf = &mut buf[written * stride..written * stride + stride];
                    let Some(p) =
                        s.transport
                            .poll_payload(now, pn, &mut pkt_buf[hl..limit - TAG_LEN])
                    else {
                        break;
                    };
                    #[cfg(feature = "alloc")]
                    let (sealed, job) = if self.defer_seal {
                        match session.seal_later(pkt_buf, p.len) {
                            Ok((len, job)) => (Ok(len), Some(job)),
                            Err(e) => (Err(e), None),
                        }
                    } else {
                        (session.seal_in_place(pkt_buf, p.len), None)
                    };
                    #[cfg(not(feature = "alloc"))]
                    let sealed = session.seal_in_place(pkt_buf, p.len);
                    match sealed {
                        Ok(len) => {
                            if link_budget_on && let Some(l) = self.link_budget.get_mut(k_iface) {
                                l.force(now, len);
                            }
                            out[written] = Transmit {
                                iface: p_iface,
                                dest: Dest::Unicast(p_peer),
                                len,
                            };
                            #[cfg(feature = "alloc")]
                            if let Some(seals) = seals.as_deref_mut() {
                                seals[written] = job;
                            }
                            written += 1;
                            sent_here += 1;
                        }
                        Err(_) => {
                            s.closed = Some(CloseReason::Error);
                            self.timeout_cache.clear();
                            break;
                        }
                    }
                }
                if sent_here > 0 {
                    if let Some(t) = self.own_last.get_mut(k_iface) {
                        *t = ZeroOpt::Some(now);
                    }
                    s.last_send = now;
                    Self::check_closed(s);
                    self.rr = cursor;
                    idle_slots = 0;
                } else {
                    Self::check_closed(s);
                    if s.closed.is_some() {
                        self.timeout_cache.clear();
                    }
                    idle_slots += 1;
                }
            } else {
                let pkt_buf = &mut buf[written * stride..written * stride + stride];
                if let Some(mut t) = self.next_data_slot(now, i, pkt_buf) {
                    self.finish_transmit(now, &mut t, pkt_buf);
                    out[written] = t;
                    #[cfg(feature = "alloc")]
                    if let Some(seals) = seals.as_deref_mut() {
                        seals[written] = self.unsealed.take();
                    }
                    written += 1;
                    self.rr = cursor;
                    idle_slots = 0;
                } else {
                    idle_slots += 1;
                }
            }
        }
        written
    }

    /// The next event, if any. See the module docs for how stream/datagram events work.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.ctl_idle = None;
        if self.queue_len > 0 {
            let e = self.queue[self.queue_head].take();
            self.queue_head = (self.queue_head + 1) % EVENT_QUEUE;
            self.queue_len -= 1;
            return e;
        }
        for ai in 0..self.n_active_slots {
            let i = usize::from(self.active_slots[ai]);
            let id = self.handle(i);
            let Some(s) = self.slots[i].as_mut() else {
                continue;
            };
            if s.up_pending {
                s.up_pending = false;
                if s.closed.is_none() {
                    return Some(Event::SessionUp(id));
                }
            }
            if s.repair_ev & REPAIR_EV_START != 0 {
                s.repair_ev &= !REPAIR_EV_START;
                if s.closed.is_none() {
                    return Some(Event::PathRepairing(id));
                }
            }
            if s.hint_ev {
                s.hint_ev = false;
                if s.closed.is_none() {
                    return Some(Event::PathHint(id));
                }
            }
            if s.repair_ev & REPAIR_EV_DONE != 0 {
                s.repair_ev &= !REPAIR_EV_DONE;
                if s.closed.is_none() {
                    return Some(Event::PathRepaired(id));
                }
            }
            if s.ev & EV_OPENED != 0 {
                match s.transport.accept_stream() {
                    Some(stream) => return Some(Event::StreamOpened(id, stream)),
                    None => s.ev &= !EV_OPENED,
                }
            }
            if s.ev & EV_STREAM != 0 {
                match s.transport.poll_stream_event() {
                    Some(StreamEvent::MessageStarted { stream, len_so_far }) => {
                        return Some(Event::MessageStarted {
                            session: id,
                            stream,
                            len_so_far,
                        });
                    }
                    Some(StreamEvent::Message { stream, len }) => {
                        return Some(Event::Message {
                            session: id,
                            stream,
                            len,
                        });
                    }
                    Some(StreamEvent::MessageDropped { stream, error_code }) => {
                        return Some(Event::MessageDropped {
                            session: id,
                            stream,
                            error_code,
                        });
                    }
                    Some(StreamEvent::Reset { stream, error_code }) => {
                        return Some(Event::StreamReset {
                            session: id,
                            stream,
                            error_code,
                        });
                    }
                    None => s.ev &= !EV_STREAM,
                }
            }
            if s.ev & EV_READABLE != 0 {
                s.ev &= !EV_READABLE;
                if s.transport.has_readable() {
                    return Some(Event::StreamReadable(id));
                }
            }
            if s.ev & EV_DGRAM != 0 {
                s.ev &= !EV_DGRAM;
                if s.transport.has_datagram() {
                    return Some(Event::Datagram(id));
                }
            }
            if let Some(reason) = s.closed {
                #[cfg(feature = "pq")]
                let cancel_pk = match s.phase {
                    Phase::FetchingKem { peer_pk, .. } => Some(peer_pk),
                    _ => None,
                };
                self.remove_slot(i);
                #[cfg(feature = "pq")]
                if let Some(pk) = cancel_pk
                    && !self.slots.iter().flatten().any(|other| {
                        other.closed.is_none()
                            && matches!(other.phase, Phase::FetchingKem { peer_pk, .. } if peer_pk == pk)
                    })
                {
                    self.pq.cancel_peer(&pk);
                }
                self.sessions_version += 1;
                self.generations[i] = self.generations[i].wrapping_add(1);
                return Some(Event::SessionClosed(id, reason));
            }
        }
        None
    }
}

/// Batched receive handle created by [`Node::recv_batch`].
///
/// Amortises neighbour liveness, byte accounting, session lookup, ACK-deadline calculation, and
/// timeout-cache invalidation across packets received in one burst. Calling [`Self::finish`] (or
/// dropping the handle) finalises any deferred session bookkeeping.
pub struct RecvBatch<
    'a,
    F: TransportFactory,
    G: Rng,
    const W: usize,
    const S: usize,
    const D: usize,
    const A: usize,
> {
    node: &'a mut Node<F, G, W, S, D, A>,
    now: Instant,
    last_live: Option<(IfaceId, PeerId)>,
    heard: Option<(IfaceId, usize)>,
    last_slot: Option<(usize, LinkId)>,
    touched: [u16; 8],
    n_touched: usize,
    overflow: bool,
    finished: bool,
}

impl<F: TransportFactory, G: Rng, const W: usize, const S: usize, const D: usize, const A: usize>
    RecvBatch<'_, F, G, W, S, D, A>
{
    fn note_heard(&mut self, iface: IfaceId, peer: PeerId, len: usize) {
        if self.last_live != Some((iface, peer)) {
            self.node.live.heard(self.now, iface, peer);
            self.last_live = Some((iface, peer));
        }
        if !self.node.relays_sessions() {
            match self.heard {
                Some((i, bytes)) if i == iface => self.heard = Some((i, bytes + len)),
                Some((i, bytes)) => {
                    self.node.count_heard(self.now, i, bytes);
                    self.heard = Some((iface, len));
                }
                None => self.heard = Some((iface, len)),
            }
        }
    }

    fn record_touched(&mut self, slot: usize) {
        if self.overflow {
            return;
        }
        let s = slot as u16;
        if self.touched[..self.n_touched].contains(&s) {
            return;
        }
        if self.n_touched < self.touched.len() {
            self.touched[self.n_touched] = s;
            self.n_touched += 1;
        } else {
            self.overflow = true;
        }
    }

    fn flush_touched(&mut self) {
        if self.overflow {
            for ai in 0..self.node.n_active_slots {
                let i = usize::from(self.node.active_slots[ai]);
                self.node.finish_data_slot(self.now, i);
            }
            self.overflow = false;
            self.n_touched = 0;
        } else {
            for k in 0..self.n_touched {
                let i = usize::from(self.touched[k]);
                self.node.finish_data_slot(self.now, i);
            }
            self.n_touched = 0;
        }
    }

    /// Processes one received packet inside this batch (equivalent to [`Node::handle_packet`]).
    pub fn handle_packet(&mut self, iface: IfaceId, peer: PeerId, data: &mut [u8]) {
        self.note_heard(iface, peer, data.len());
        if let Ok(t) = peek_type(data)
            && t.packet_type == PacketType::Data
        {
            let hint = self.last_slot.and_then(|(idx, link)| {
                (data.get(1..1 + self.node.cfg.link_id_len) == Some(link.as_bytes())).then_some(idx)
            });
            match self
                .node
                .on_data_inner(self.now, iface, peer, data, None, hint, true)
            {
                Some((idx, link)) => {
                    self.last_slot = Some((idx, link));
                    self.record_touched(idx);
                }
                None => self.node.stats.packets_dropped += 1,
            }
            return;
        }
        self.flush_touched();
        self.last_slot = None;
        self.node.dispatch(self.now, iface, peer, data, false);
    }

    /// Processes a burst of unopened packets at ascending non-overlapping `(start, len)` spans in
    /// `buf`, all received from `(iface, peer)`. Contiguous runs addressed to the same established
    /// session are authenticated and decrypted in one batched AEAD call before their frames are
    /// delivered into the transport.
    pub fn handle_data_spans(
        &mut self,
        iface: IfaceId,
        peer: PeerId,
        buf: &mut [u8],
        spans: &[(usize, usize)],
    ) {
        if spans.is_empty() {
            return;
        }
        if spans.len() == 1 {
            let (start, len) = spans[0];
            self.handle_packet(iface, peer, &mut buf[start..start + len]);
            return;
        }
        let total_bytes: usize = spans.iter().map(|&(_, len)| len).sum();
        self.note_heard(iface, peer, total_bytes);
        let link_len = self.node.cfg.link_id_len;
        let mut idx = 0;
        while idx < spans.len() {
            let (start0, len0) = spans[idx];
            let first = &buf[start0..start0 + len0];
            let is_data = len0 > link_len
                && peek_type(first).is_ok_and(|t| t.packet_type == PacketType::Data);
            let slot_idx = if is_data {
                let hint = self.last_slot.and_then(|(s_idx, link)| {
                    (&first[1..1 + link_len] == link.as_bytes()).then_some(s_idx)
                });
                hint.filter(|&s_idx| {
                    self.node.slots[s_idx].as_ref().is_some_and(|s| {
                        s.closed.is_none()
                            && matches!(s.phase, Phase::Established(_))
                            && s.local_link_id.as_bytes() == &first[1..1 + link_len]
                    })
                })
                .or_else(|| self.node.find_link(first, false))
            } else {
                None
            };
            let Some(i) = slot_idx else {
                if is_data {
                    match self.node.on_data_inner(
                        self.now,
                        iface,
                        peer,
                        &mut buf[start0..start0 + len0],
                        None,
                        None,
                        true,
                    ) {
                        Some((s_idx, link)) => {
                            self.last_slot = Some((s_idx, link));
                            self.record_touched(s_idx);
                        }
                        None => self.node.stats.packets_dropped += 1,
                    }
                } else {
                    self.flush_touched();
                    self.last_slot = None;
                    self.node.dispatch(
                        self.now,
                        iface,
                        peer,
                        &mut buf[start0..start0 + len0],
                        false,
                    );
                }
                idx += 1;
                continue;
            };
            let Some(link) = self.node.slots[i].as_ref().map(|s| s.local_link_id) else {
                idx += 1;
                continue;
            };
            // Gather a contiguous run of data packets with the same link ID (up to 32).
            let mut end = idx + 1;
            while end < spans.len() && end - idx < 32 {
                let (st, ln) = spans[end];
                if ln <= link_len
                    || ((buf[st] >> 3) & 7) != 0
                    || &buf[st + 1..st + 1 + link_len] != link.as_bytes()
                {
                    break;
                }
                end += 1;
            }
            let run = &spans[idx..end];
            if run.len() == 1 {
                match self.node.on_data_inner(
                    self.now,
                    iface,
                    peer,
                    &mut buf[start0..start0 + len0],
                    None,
                    Some(i),
                    true,
                ) {
                    Some((s_idx, l)) => {
                        self.last_slot = Some((s_idx, l));
                        self.record_touched(s_idx);
                    }
                    None => self.node.stats.packets_dropped += 1,
                }
                idx = end;
                continue;
            }
            let mut results: [Result<(u64, core::ops::Range<usize>), crate::session::Error>; 32] =
                [const { Err(crate::session::Error::Decrypt) }; 32];
            if let Some(s) = self.node.slots[i].as_mut()
                && let Phase::Established(session) = &mut s.phase
            {
                session.open_batch_in_place(buf, run, &mut results[..run.len()]);
            } else {
                for &(st, ln) in run {
                    self.flush_touched();
                    self.last_slot = None;
                    self.node
                        .dispatch(self.now, iface, peer, &mut buf[st..st + ln], false);
                }
                idx = end;
                continue;
            }
            self.last_slot = Some((i, link));
            self.record_touched(i);
            for (&(st, ln), res) in run.iter().zip(&results[..run.len()]) {
                let Ok((pn, range)) = res else {
                    self.node.stats.packets_dropped += 1;
                    continue;
                };
                if self
                    .node
                    .deliver_opened_data(
                        self.now,
                        iface,
                        peer,
                        i,
                        ln,
                        *pn,
                        &buf[st + range.start..st + range.end],
                        true,
                    )
                    .is_none()
                {
                    self.node.stats.packets_dropped += 1;
                }
            }
            idx = end;
        }
    }

    /// Processes one already-opened data packet inside this batch (equivalent to
    /// [`Node::handle_opened`]).
    #[cfg(all(feature = "alloc", target_has_atomic = "64"))]
    pub fn handle_opened(
        &mut self,
        iface: IfaceId,
        peer: PeerId,
        data: &mut [u8],
        pn: u64,
        id: u64,
    ) {
        self.note_heard(iface, peer, data.len());
        let hint = self.last_slot.and_then(|(idx, link)| {
            (data.get(1..1 + self.node.cfg.link_id_len) == Some(link.as_bytes())).then_some(idx)
        });
        match self
            .node
            .on_data_inner(self.now, iface, peer, data, Some((pn, id)), hint, true)
        {
            Some((idx, link)) => {
                self.last_slot = Some((idx, link));
                self.record_touched(idx);
            }
            None => self.node.stats.packets_dropped += 1,
        }
    }

    /// Finalises deferred byte accounting and ACK/session bookkeeping for this batch.
    pub fn finish(mut self) {
        self.finish_inner();
    }

    fn finish_inner(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        if let Some((i, bytes)) = self.heard.take() {
            self.node.count_heard(self.now, i, bytes);
        }
        self.flush_touched();
        self.node.timeout_cache.clear();
    }
}

impl<F: TransportFactory, G: Rng, const W: usize, const S: usize, const D: usize, const A: usize>
    core::fmt::Debug for RecvBatch<'_, F, G, W, S, D, A>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecvBatch")
            .field("now", &self.now)
            .field("n_touched", &self.n_touched)
            .finish_non_exhaustive()
    }
}

impl<F: TransportFactory, G: Rng, const W: usize, const S: usize, const D: usize, const A: usize>
    Drop for RecvBatch<'_, F, G, W, S, D, A>
{
    fn drop(&mut self) {
        self.finish_inner();
    }
}

// ---------------------------------------------------------------------------------------------
// PC configuration
// ---------------------------------------------------------------------------------------------

/// The PC transport: 512 stream slots, 1024 packets in flight, 1024 ranges, `Vec` buffers.
///
/// Slots are cheap (~330 B): stream buffers and range sets are allocated when a stream needs
/// them, sized to what it holds, and freed with the slot (see [`Transport::with_window`]).
/// A stream's receive ranges match the packets in flight: under heavy per-packet jitter
/// (netem `delay 5ms 5ms` at a gigabit) nearly every packet in flight can open its own gap,
/// and with 256 ranges the 257th gap dropped a packet that had arrived.
/// With the default credit split the peer may hold 128 bidirectional streams (forwarded
/// connections) and 128 messages at once, and we the other 256 slots.
#[cfg(feature = "alloc")]
pub type StdTransport = Transport<alloc::vec::Vec<u8>, 512, 1024, 1024>;

/// Boxes a [`StdTransport`] per session.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, Copy)]
pub struct BoxFactory {
    /// Stream window: the most a stream buffers in each direction (a message is at most this
    /// long). Buffers are allocated as streams fill them, up to this.
    pub window: usize,
    /// Session (connection) receive window; 0 means 4 stream windows.
    pub conn_window: u64,
    /// Bytes of stream buffers a session may hold ([`stream::Config::buffer_budget`]);
    /// 0 means twice the session window.
    pub buffer_budget: u64,
    /// Bytes of datagrams queued to send.
    pub datagram_send_queue: usize,
    /// Bytes of received datagrams queued for the application; the rest are dropped. A
    /// tunnel receives bursts of hundreds of datagrams between two reads.
    pub datagram_recv_queue: usize,
}

#[cfg(feature = "alloc")]
impl Default for BoxFactory {
    /// 4 MiB stream windows, a 16 MiB session window, a 32 MiB buffer budget, a 256 KiB
    /// datagram send queue and a 1 MiB receive queue (allocated up front, but its pages are only
    /// touched as datagrams arrive).
    fn default() -> Self {
        BoxFactory {
            window: 4 << 20,
            conn_window: 0,
            buffer_budget: 0,
            datagram_send_queue: 256 << 10,
            datagram_recv_queue: 1 << 20,
        }
    }
}

#[cfg(feature = "alloc")]
impl TransportFactory for BoxFactory {
    type Transport = alloc::boxed::Box<StdTransport>;
    fn create(&mut self, cfg: stream::Config) -> Option<Self::Transport> {
        use alloc::vec;
        let mut cfg = cfg;
        if cfg.conn_window == 0 {
            cfg.conn_window = self.conn_window;
        }
        if cfg.buffer_budget == 0 {
            cfg.buffer_budget = self.buffer_budget;
        }
        Some(alloc::boxed::Box::new(Transport::with_window(
            cfg,
            ZERO_PARAMS,
            self.window,
            vec![0u8; self.datagram_send_queue],
            vec![0u8; self.datagram_recv_queue],
        )))
    }
}

/// The PC node: 2048-packet replay windows, 64 sessions, 8 local destinations, 2048 heard
/// destinations (a path table for networks of ~1000 destinations;
/// ~560 KB), boxed transports.
#[cfg(feature = "alloc")]
pub type StdNode<G> = Node<BoxFactory, G, { crate::session::STD_WINDOW_WORDS }, 64, 8, 2048>;

#[cfg(feature = "alloc")]
impl<G: Rng> StdNode<G> {
    /// A boxed PC node with [`BoxFactory::default`] transports.
    pub fn new_std(identity: Identity, rng: G, cfg: NodeConfig) -> alloc::boxed::Box<Self> {
        alloc::boxed::Box::new(Node::new(identity, rng, BoxFactory::default(), cfg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timers_follow_slow_paths_only() {
        let cfg = NodeConfig::new();
        let fast = Timers::new(&cfg, crate::wire::rate::encode_floor(1_000_000), 3, 200);
        assert_eq!(
            fast,
            Timers {
                retry_ms: cfg.handshake_retry_ms,
                keepalive_ms: cfg.keepalive_ms,
                idle_ms: cfg.idle_timeout_ms,
            }
        );
        let slow = Timers::new(&cfg, crate::wire::rate::encode_floor(40), 2, 200);
        // 400 B at 40 bit/s is 80 s, over 2 hops, twice: 320 s.
        assert!((300_000..=340_000).contains(&slow.retry_ms), "{slow:?}");
        // A 64-byte PING takes 12.8 s: one every ~43 min is 0.2 bit/s with its ACK.
        assert!(slow.keepalive_ms >= 2_400_000, "{slow:?}");
        assert_eq!(slow.idle_ms, 4 * slow.keepalive_ms);
        assert_eq!(airtime_ms(crate::wire::rate::UNLIMITED, 1000), 0);
    }
}

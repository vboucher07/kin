//! The daemon's wire protocol (version 4): framed binary messages over a `SOCK_STREAM` Unix
//! socket, one app connection per socket client.
//!
//! # Framing
//!
//! ```text
//! frame = len u32 LE | type u8 | body          (len = 1 + body length, at most MAX_FRAME)
//! ```
//!
//! All integers are little-endian. `str` is `u16 length | UTF-8`; `addr` is a socket address
//! (`0` none, `4 | ip[4] | port u16`, `6 | ip[16] | port u16`); `rest` is the rest of the
//! frame. `conn` is a connection number chosen by the daemon (unique per client), `sid` a
//! stream ID.
//!
//! # Handshake
//!
//! The client sends `HELLO magic "KIND" | version u16 | window u32 | msg_window u32`; the
//! daemon answers `HELLO_OK version u16 | public_key [32] | local_addr addr | window u32 |
//! msg_window u32` (or closes the socket on a version newer than its own). `version` in the
//! answer is the lower of the two sides' versions, and the session speaks that one: version 1
//! has neither `msg_window` field and none of the message frames, `DATAGRAM_OPTS` or the
//! `set urgency` op below (a version 2 client falls back to reconnecting with version 1 when
//! an old daemon closes the socket on its HELLO; messages are then `Unsupported`). Nothing
//! else may come before the handshake. Each side's `window` is how many bytes per stream it
//! accepts before granting credit, `msg_window` how many bytes of messages (see below).
//!
//! # Requests and responses
//!
//! `REQUEST req u32 | op u8 | args` is answered, in any order, by exactly one
//! `RESPONSE req u32 | status u8 | body`: status 0 and the op's result, or status 1 and
//! `error kind u8 | message str` (see [`kind_to_u8`]). An op the daemon doesn't know gets
//! an `Unsupported` error, so ops can be added without a version bump.
//!
//! | op | args | result |
//! |---|---|---|
//! | 1 add destination | name str | dest u8, `address [16]` |
//! | 2 announce | dest u8, every_ms u64 (0 = once), app_data rest | — |
//! | 3 add peer | addr | — |
//! | 4 announces | — | count u16, announce × count |
//! | 5 connect | `address [16]`, timeout_ms u64, optional min_rate u64 (bit/s) | conn u32, info |
//! | 6 open stream | conn u32 | sid u64 |
//! | 7 close | conn u32 | — |
//! | 8 connection stats | conn u32 | stats |
//! | 9 endpoint stats | — | endpoint stats |
//! | 10 set urgency (v2) | conn u32, sid u64, urgency u8, incremental u8 | — |
//! | 11 remove destination | dest u8 | — |
//! | 12 request path | `address [16]` | — |
//! | 13 status | — | status |
//! | 21 join group | `group [8]` | — |
//! | 22 leave group | `group [8]` | — |
//! | 23 send group | iface u8, `group [8]`, payload rest | — |
//! | 24 group capable | iface u8 | max_payload u32 (0: not group-capable) |
//! | 25 path interface | conn u32 | has u8, iface u8 |
//!
//! `announce = address [16] | name_hash [8] | public_key [32] | from addr | age_us u64`, then
//! from version 3 `has_pq_id u8 | [32 if so]` (the announcer's post-quantum ID: its addresses
//! are version 2), then from version 4 `app_len u8 | app_data [app_len]`;
//! `stats` and `endpoint stats` are `count u8 | u64 × count` (connection stats then
//! `bbr_state u8`), in the field order of `Enc::conn_stats` / `Enc::ep_stats`; a reader
//! ignores values beyond the ones it knows and takes missing ones as 0.
//! `info = initiator u8 | address [16] | has_peer_static u8 | [32 if so] | remote addr`, then
//! from version 3 `has_peer_pq u8 | [32 if so]` (the initiator's post-quantum ID, `pq-auth`).
//! From version 3 `HELLO_OK` ends with `has_pq_id u8 | [32 if so]`: the daemon's own
//! post-quantum ID when its addresses are version 2 (`address-v2`).
//!
//! `status = relay u8 | endpoint stats | count u16 | iface × count | count u16 | route × count
//! | count u16 | relayed × count`, with `iface = name str | kind u8 (1 udp, 2 tcp) | local addr |
//! rate u64 | cost u32 | flags u8 (1 relay, 2 network key) | relay_share u8 | policy u8 (0 cap, 1 share) | mtu u16`,
//! `route = address [16] | name_hash [8] | iface u8 | next_hop addr | hops u8 | cost u64 |
//! rate u64 | age_us u64` and `relayed = label [4] | has_pair u8 | [4 if so] | iface u8 |
//! next_hop addr | bytes u64 | packets u64 | idle_us u64 | reserved u64`.
//!
//! # Streams and flow control
//!
//! Each direction of every stream starts with the receiver's `window` (from the handshake):
//! the sender may send stream bytes up to offset `window`, and the receiver raises that
//! limit with `CREDIT conn | sid | limit u64` (an absolute byte offset) as the application
//! consumes data. A receiver never has to buffer more than one window per stream, so a slow
//! app can't make the daemon (or a slow daemon the app) buffer without bound; data beyond
//! the limit is a protocol error and drops the client.
//!
//! | type | direction | body |
//! |---|---|---|
//! | DATA | both | conn u32, sid u64, bytes rest (at most [`MAX_DATA`]) |
//! | FIN | both | conn u32, sid u64: no more data in this direction |
//! | CREDIT | both | conn u32, sid u64, limit u64 |
//! | STOP_READ | app → daemon | conn u32, sid u64: the app reads no more (discard) |
//! | RELEASE | app → daemon | conn u32, sid u64: the app dropped its last handle |
//! | RESET | daemon → app | conn u32, sid u64, error u8 ([`stream_error_to_u8`]) |
//! | STREAM_OPENED | daemon → app | conn u32, sid u64: the peer opened a stream |
//! | DATAGRAM | both | conn u32, bytes rest |
//! | INCOMING | daemon → app | conn u32, info: a session to one of the app's destinations |
//! | CLOSED | daemon → app | conn u32, reason u8, code u64 |
//! | ANNOUNCE | daemon → app | announce (newly heard destinations and updates) |
//!
//! # Messages (version 2)
//!
//! `Connection::send_message` and friends queue whole messages. Each direction has a byte
//! window like the streams do, but per connection: the sender may have started at most
//! `msg_window` bytes of messages beyond what the receiver has granted, and the receiver
//! raises the limit with `MSG_CREDIT conn u32 | limit u64` (absolute, counting message
//! bytes) as it hands messages on. A message is sent whole, as one or more
//! `MESSAGE conn u32 | flags u8 | …` frames, where `flags` bit 0 marks the first and bit 1
//! the last chunk (at most [`MAX_DATA`] bytes each), and nothing else interleaves with its
//! chunks in that direction. The first frame carries the head: app → daemon
//! `urgency u8 | deadline_us u64 | len u32` (`deadline_us` is the time left at that moment,
//! `u64::MAX` for none; the daemon turns it into its own clock), then, with flag bit 2
//! (version 4), `key u64`: the message replaces earlier ones with that key
//! (`Connection::send_latest_message`); daemon → app
//! `stream u64 | len u32`. A message may start only when `len` fits the remaining credit, and
//! `len` is at most `msg_window` (the app counts a larger one as failed, the daemon drops a
//! client that sends one), so a client can't make the daemon buffer more than one window of
//! messages per connection (plus what its own `Connection` queues, which is capped the same
//! way as in-process: a full queue gives `WouldBlock`/`TimedOut` at the sender).
//! `MSG_DROPPED conn u32 | stream u64 | code u64` (daemon → app) is `Message::Dropped`, in
//! order with the data messages. `DATAGRAM_OPTS conn u32 | urgency u8 | deadline_us u64 |
//! bytes rest` is a datagram with an urgency and a deadline (`u64::MAX` for none).
//!
//! Datagrams and announces are unreliable: the daemon drops them for a client that doesn't
//! read its socket.
//!
//! # Extending
//!
//! New requests are new ops (an unknown one gets `Unsupported`, so they need no version
//! bump); new frame types need a version, as an older daemon drops a client that sends one.
//! A client ignores frame types it doesn't know.
//!
//! `PATH conn u32 | repairing u8 | repairs u32 | remote addr` (daemon → app; older clients
//! ignore it) is the connection's [`crate::endpoint::PathStatus`], sent when
//! it changes.
//!
//! `GROUP iface u8 | group [8] | payload rest` (daemon → app) is a group value
//! ([`crate::endpoint::Endpoint::join_group`]) of a group the client joined with op 21. Like
//! datagrams, the daemon drops them for a client that doesn't read its socket.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use kin_net::identity::{Address, NameHash, PqId, PublicKey};
use kin_net::node::{CloseReason, NodeStats};
use kin_net::stream::{BbrState, Stats, StreamError};
use kin_net::wire::packet::RefuseReason;

use crate::driver::DriverStats;
use crate::endpoint::{
    Announce, AppData, AreaRouteInfo, AreaStatus, ConnectionInfo, ConnectionStats, DhtStatus,
    EndpointStats, NodeStatus, RelayedInfo, RouteInfo,
};
use crate::iface::IfaceInfo;
use kin_net::node::RelayPolicy;

/// "KIND": the first bytes of `HELLO`.
pub const MAGIC: [u8; 4] = *b"KIND";
/// The protocol version this crate speaks.
pub const VERSION: u16 = 4;
/// The oldest protocol version still spoken.
pub const MIN_VERSION: u16 = 1;
/// Largest frame (`len`).
pub const MAX_FRAME: usize = 256 * 1024;
/// Largest `DATA` payload.
pub const MAX_DATA: usize = 64 * 1024;
/// The per-stream window the daemon offers.
pub const WINDOW: u64 = 4 << 20;
/// The per-connection window of message bytes the daemon offers (and the largest message).
pub const MSG_WINDOW: u64 = 16 << 20;
/// `MESSAGE` flag: first chunk of a message.
pub const MSG_FIRST: u8 = 1;
/// `MESSAGE` flag: last chunk of a message.
pub const MSG_LAST: u8 = 2;
/// `MESSAGE` flag (version 4, first chunk only): a "latest only" key follows the head.
pub const MSG_LATEST: u8 = 4;
/// `deadline_us` of "no deadline".
pub const NO_DEADLINE: u64 = u64::MAX;

/// Frame types.
#[allow(missing_docs)]
pub mod t {
    pub const HELLO: u8 = 0x01;
    pub const HELLO_OK: u8 = 0x02;
    pub const REQUEST: u8 = 0x10;
    pub const RESPONSE: u8 = 0x11;
    pub const DATA: u8 = 0x20;
    pub const FIN: u8 = 0x21;
    pub const CREDIT: u8 = 0x22;
    pub const STOP_READ: u8 = 0x23;
    pub const RELEASE: u8 = 0x24;
    pub const RESET: u8 = 0x25;
    pub const DATAGRAM: u8 = 0x28;
    pub const DATAGRAM_OPTS: u8 = 0x29;
    pub const MESSAGE: u8 = 0x40;
    pub const MSG_CREDIT: u8 = 0x41;
    pub const MSG_DROPPED: u8 = 0x42;
    pub const ANNOUNCE: u8 = 0x30;
    pub const INCOMING: u8 = 0x31;
    pub const STREAM_OPENED: u8 = 0x32;
    pub const CLOSED: u8 = 0x33;
    pub const PATH: u8 = 0x34;
    pub const GROUP: u8 = 0x35;
}

/// Request ops.
#[allow(missing_docs)]
pub mod op {
    pub const ADD_DESTINATION: u8 = 1;
    pub const ANNOUNCE: u8 = 2;
    pub const ADD_PEER: u8 = 3;
    pub const ANNOUNCES: u8 = 4;
    pub const CONNECT: u8 = 5;
    pub const OPEN_STREAM: u8 = 6;
    pub const CLOSE: u8 = 7;
    pub const CONN_STATS: u8 = 8;
    pub const EP_STATS: u8 = 9;
    pub const SET_URGENCY: u8 = 10;
    pub const REMOVE_DESTINATION: u8 = 11;
    pub const REQUEST_PATH: u8 = 12;
    pub const STATUS: u8 = 13;
    /// `conn u32 ttl u8` → `probe u32`.
    pub const TRACE: u8 = 14;
    /// `conn u32 probe u32` → `0`, or `1 destination u8 rate_bps u64 cost u8 queue_ms u8`.
    pub const TRACE_REPLY: u8 = 15;
    /// `dest u8 global u8` → empty (M5).
    pub const SET_GLOBAL: u8 = 16;
    /// `address 16` → empty; `Unsupported` without a DHT node (M5).
    pub const DHT_LOOKUP: u8 = 17;
    /// `site 32, publish u8, record (rest)` → empty; publish 0 unpublishes.
    pub const SITE_PUBLISH: u8 = 18;
    /// `site 32` → empty: starts a site lookup.
    pub const SITE_FIND: u8 = 19;
    /// `site 32` → `state u8 (0 none, 1 running, 2 found, 3 not found), record (rest)`.
    pub const SITE_RESULT: u8 = 20;
    /// `group 8` → empty.
    pub const JOIN_GROUP: u8 = 21;
    /// `group 8` → empty.
    pub const LEAVE_GROUP: u8 = 22;
    /// `iface u8, group 8, payload (rest)` → empty.
    pub const SEND_GROUP: u8 = 23;
    /// `iface u8` → `max_payload u32` (0: not group-capable).
    pub const GROUP_CAPABLE: u8 = 24;
    /// `conn u32` → `has u8, iface u8`.
    pub const PATH_IFACE: u8 = 25;
}

/// A malformed frame.
pub(crate) fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "malformed daemon frame")
}

// ---------------------------------------------------------------------------------------------
// Writer / reader
// ---------------------------------------------------------------------------------------------

/// Builds frames into a buffer.
#[derive(Debug, Default)]
pub(crate) struct Enc {
    pub(crate) buf: Vec<u8>,
    start: usize,
}

impl Enc {
    /// Starts a frame of type `ty` (finish it with [`Self::end`]).
    pub(crate) fn begin(&mut self, ty: u8) -> &mut Self {
        self.start = self.buf.len();
        self.buf.extend_from_slice(&[0; 4]);
        self.buf.push(ty);
        self
    }

    /// Fills in the length of the frame begun last.
    pub(crate) fn end(&mut self) {
        let len = (self.buf.len() - self.start - 4) as u32;
        self.buf[self.start..self.start + 4].copy_from_slice(&len.to_le_bytes());
    }

    pub(crate) fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }
    pub(crate) fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub(crate) fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub(crate) fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub(crate) fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(b);
        self
    }
    pub(crate) fn str(&mut self, s: &str) -> &mut Self {
        let s = &s.as_bytes()[..s.len().min(u16::MAX as usize)];
        self.u16(s.len() as u16).bytes(s)
    }
    pub(crate) fn addr(&mut self, a: Option<SocketAddr>) -> &mut Self {
        match a {
            None => self.u8(0),
            Some(SocketAddr::V4(a)) => self.u8(4).bytes(&a.ip().octets()).u16(a.port()),
            Some(SocketAddr::V6(a)) => self.u8(6).bytes(&a.ip().octets()).u16(a.port()),
        }
    }
    /// `announce` as protocol `version` has it.
    pub(crate) fn announce(&mut self, a: &Announce, version: u16) -> &mut Self {
        self.bytes(&a.address.0)
            .bytes(&a.name_hash.0)
            .bytes(&a.public_key.0)
            .addr(a.from)
            .u64(a.age.as_micros() as u64);
        if version >= 3 {
            self.opt32(a.pq_id.as_ref().map(|p| &p.0));
        }
        if version >= 4 {
            self.u8(a.app_data.len() as u8).bytes(&a.app_data);
        }
        self
    }
    /// `info` as protocol `version` has it.
    pub(crate) fn info(&mut self, i: &ConnectionInfo, version: u16) -> &mut Self {
        self.u8(i.initiator.into()).bytes(&i.address.0);
        self.opt32(i.peer_static.as_ref());
        self.addr(i.remote);
        if version >= 3 {
            self.opt32(i.peer_pq.as_ref().map(|p| &p.0));
        }
        self
    }
    /// `has u8 | [32 if so]`.
    pub(crate) fn opt32(&mut self, v: Option<&[u8; 32]>) -> &mut Self {
        match v {
            Some(k) => self.u8(1).bytes(k),
            None => self.u8(0),
        }
    }
    pub(crate) fn close_reason(&mut self, r: CloseReason) -> &mut Self {
        match r {
            CloseReason::HandshakeTimeout => self.u8(0).u64(0),
            CloseReason::IdleTimeout => self.u8(1).u64(0),
            CloseReason::Remote(c) => self.u8(2).u64(c),
            CloseReason::Local(c) => self.u8(3).u64(c),
            CloseReason::Error => self.u8(4).u64(0),
            CloseReason::PathRefused(why) => self.u8(5).u64(why as u64),
            CloseReason::PathLost => self.u8(6).u64(0),
            // A reason added after this protocol version: sent as a plain error.
            _ => self.u8(4).u64(0),
        }
    }
    pub(crate) fn conn_stats(&mut self, s: &ConnectionStats) -> &mut Self {
        let t = &s.transport;
        let v = [
            t.packets_sent,
            t.packets_lost,
            t.packets_dropped,
            t.bytes_retransmitted,
            t.ptos,
            t.datagrams_dropped,
            t.cwnd,
            t.bytes_in_flight,
            t.srtt_us,
            t.min_rtt_us,
            t.pacing_rate,
            t.spurious_losses,
            t.streams_reset,
            t.messages_expired,
            t.datagrams_expired,
            s.datagrams_dropped,
            t.buffer_bytes,
            s.messages_expired,
            s.messages_failed,
            t.messages_superseded,
            s.messages_superseded,
        ];
        self.u8(v.len() as u8);
        for x in v {
            self.u64(x);
        }
        self.u8(bbr_to_u8(t.bbr_state))
    }
    pub(crate) fn status(&mut self, s: &NodeStatus) -> &mut Self {
        self.u8(s.relay.into()).ep_stats(&s.stats);
        let n = s.interfaces.len().min(usize::from(u16::MAX));
        self.u16(n as u16);
        for i in &s.interfaces[..n] {
            let kind = match i.kind {
                "udp" => 1,
                "tcp" => 2,
                "serial" => 3,
                "ble" => 4,
                "stream" => 5,
                "can" => 6,
                "ethernet" => 7,
                "kiss" => 8,
                _ => 0,
            };
            self.str(&i.name)
                .u8(kind)
                .addr(i.local)
                .u64(i.rate)
                .u32(i.cost)
                .u8(u8::from(i.relay) | u8::from(i.keyed) << 1 | u8::from(i.arq) << 2)
                .u8(i.relay_share)
                .u8(match i.relay_policy {
                    RelayPolicy::Cap => 0,
                    RelayPolicy::Share => 1,
                })
                .u16(i.mtu);
        }
        let n = s.routes.len().min(usize::from(u16::MAX));
        self.u16(n as u16);
        for r in &s.routes[..n] {
            self.bytes(&r.address.0)
                .bytes(&r.name_hash.0)
                .u8(r.iface)
                .addr(r.next_hop)
                .u8(r.hops)
                .u64(r.cost)
                .u64(r.rate)
                .u64(r.age.as_micros() as u64);
        }
        let n = s.relayed.len().min(usize::from(u16::MAX));
        self.u16(n as u16);
        for r in &s.relayed[..n] {
            self.bytes(&r.label);
            match r.pair {
                Some(p) => self.u8(1).bytes(&p),
                None => self.u8(0),
            };
            self.u8(r.iface)
                .addr(r.next_hop)
                .u64(r.bytes)
                .u64(r.packets)
                .u64(r.idle.as_micros() as u64)
                .u64(r.reserved);
        }
        self.area_status(&s.area)
    }

    /// The M5 area section at the end of a status reply (an older client stops before it).
    fn area_status(&mut self, a: &AreaStatus) -> &mut Self {
        match a.area {
            Some(id) => self.u8(1).bytes(&id.0),
            None => self.u8(0),
        };
        self.u8(a.boundary.into());
        let n = a.iface_areas.len().min(usize::from(u16::MAX));
        self.u16(n as u16).bytes(&a.iface_areas[..n]);
        let n = a.routes.len().min(usize::from(u16::MAX));
        self.u16(n as u16);
        for r in &a.routes[..n] {
            self.bytes(&r.area.0)
                .bytes(&r.boundary.0)
                .u8(r.iface)
                .u8(r.hops)
                .u64(r.cost)
                .u64(r.rate)
                .addr(r.hint)
                .u64(r.age.as_micros() as u64);
        }
        match &a.dht {
            None => self.u8(0),
            Some(d) => {
                let t = &d.stats;
                self.u8(1)
                    .bytes(&d.id)
                    .u64(d.contacts)
                    .u64(d.records)
                    .u64(d.lookups_running);
                for v in [
                    t.lookups,
                    t.found,
                    t.not_found,
                    t.cache_hits,
                    t.miss_cached,
                    t.limited,
                    t.published,
                    t.unpublished,
                    t.envelopes_in,
                    t.envelopes_out,
                    t.envelopes_unsent,
                    t.bad_mac,
                ] {
                    self.u64(v);
                }
                self
            }
        }
    }
    pub(crate) fn ep_stats(&mut self, s: &EndpointStats) -> &mut Self {
        let v = [
            s.driver.send_errors,
            s.driver.unknown_peer,
            s.driver.packets_sent,
            s.driver.send_calls,
            s.driver.packets_received,
            s.node.packets_dropped,
            s.node.handshakes_rate_limited,
            s.node.events_dropped,
            s.sessions as u64,
            s.node.announces_relayed,
            s.node.requests_relayed,
            s.node.requests_answered,
            s.node.relay_queue_full,
            s.node.packets_relayed,
            s.node.relay_refused,
            s.node.relay_dropped,
            s.node.reroutes_sent,
            s.node.reroutes_accepted,
            s.node.reroutes_done,
            s.node.path_candidates,
            s.node.paths_validated,
            s.node.punches_received,
        ];
        self.u8(v.len() as u8);
        for x in v {
            self.u64(x);
        }
        self
    }
}

/// Reads a frame body.
#[derive(Debug)]
pub(crate) struct Dec<'a> {
    b: &'a [u8],
}

type R<T> = io::Result<T>;

impl<'a> Dec<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Dec { b }
    }
    pub(crate) fn take(&mut self, n: usize) -> R<&'a [u8]> {
        if self.b.len() < n {
            return Err(bad());
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn arr<const N: usize>(&mut self) -> R<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| bad())
    }
    pub(crate) fn u8(&mut self) -> R<u8> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u16(&mut self) -> R<u16> {
        Ok(u16::from_le_bytes(self.arr()?))
    }
    pub(crate) fn u32(&mut self) -> R<u32> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    pub(crate) fn u64(&mut self) -> R<u64> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    pub(crate) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.b)
    }
    pub(crate) fn str(&mut self) -> R<&'a str> {
        let n = self.u16()?;
        std::str::from_utf8(self.take(n.into())?).map_err(|_| bad())
    }
    pub(crate) fn address(&mut self) -> R<Address> {
        Ok(Address(self.arr()?))
    }
    pub(crate) fn addr(&mut self) -> R<Option<SocketAddr>> {
        Ok(match self.u8()? {
            0 => None,
            4 => {
                let ip: [u8; 4] = self.arr()?;
                Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), self.u16()?))
            }
            6 => {
                let ip: [u8; 16] = self.arr()?;
                Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), self.u16()?))
            }
            _ => return Err(bad()),
        })
    }
    /// `announce` as protocol `version` has it.
    pub(crate) fn announce(&mut self, version: u16) -> R<Announce> {
        Ok(Announce {
            address: self.address()?,
            name_hash: NameHash(self.arr()?),
            public_key: PublicKey(self.arr()?),
            from: self.addr()?,
            age: Duration::from_micros(self.u64()?),
            pq_id: if version >= 3 {
                self.opt32()?.map(PqId)
            } else {
                None
            },
            app_data: if version >= 4 {
                let n = self.u8()?;
                AppData::new(self.take(n.into())?)
            } else {
                AppData::default()
            },
        })
    }
    /// `info` as protocol `version` has it.
    pub(crate) fn info(&mut self, version: u16) -> R<ConnectionInfo> {
        let initiator = self.u8()? != 0;
        let address = self.address()?;
        let peer_static = self.opt32()?;
        let remote = self.addr()?;
        let peer_pq = if version >= 3 {
            self.opt32()?.map(PqId)
        } else {
            None
        };
        Ok(ConnectionInfo {
            initiator,
            address,
            peer_static,
            peer_pq,
            remote,
        })
    }
    /// `has u8 | [32 if so]`.
    pub(crate) fn opt32(&mut self) -> R<Option<[u8; 32]>> {
        Ok(match self.u8()? {
            0 => None,
            _ => Some(self.arr()?),
        })
    }
    pub(crate) fn close_reason(&mut self) -> R<CloseReason> {
        let tag = self.u8()?;
        let code = self.u64()?;
        Ok(match tag {
            0 => CloseReason::HandshakeTimeout,
            1 => CloseReason::IdleTimeout,
            2 => CloseReason::Remote(code),
            3 => CloseReason::Local(code),
            5 => CloseReason::PathRefused(RefuseReason::from_u8(code.min(255) as u8)),
            6 => CloseReason::PathLost,
            _ => CloseReason::Error,
        })
    }
    /// `count u8 | u64 × count`: values this side doesn't know are skipped, missing ones
    /// are 0, so counters can be added.
    fn counters<const N: usize>(&mut self) -> R<[u64; N]> {
        let mut v = [0u64; N];
        for i in 0..usize::from(self.u8()?) {
            let x = self.u64()?;
            if let Some(slot) = v.get_mut(i) {
                *slot = x;
            }
        }
        Ok(v)
    }
    pub(crate) fn conn_stats(&mut self) -> R<ConnectionStats> {
        let v: [u64; 21] = self.counters()?;
        let transport = {
            let mut st = Stats::default();
            st.packets_sent = v[0];
            st.packets_lost = v[1];
            st.packets_dropped = v[2];
            st.bytes_retransmitted = v[3];
            st.ptos = v[4];
            st.datagrams_dropped = v[5];
            st.cwnd = v[6];
            st.bytes_in_flight = v[7];
            st.srtt_us = v[8];
            st.min_rtt_us = v[9];
            st.pacing_rate = v[10];
            st.spurious_losses = v[11];
            st.streams_reset = v[12];
            st.messages_expired = v[13];
            st.messages_superseded = v[19];
            st.datagrams_expired = v[14];
            st.buffer_bytes = v[16];
            st.bbr_state = bbr_from_u8(self.u8()?);
            st.paths_suspected = 0;
            st
        };
        Ok(ConnectionStats {
            transport,
            datagrams_dropped: v[15],
            messages_expired: v[17],
            messages_failed: v[18],
            messages_superseded: v[20],
        })
    }
    pub(crate) fn status(&mut self) -> R<NodeStatus> {
        let relay = self.u8()? != 0;
        let stats = self.ep_stats()?;
        let mut interfaces = Vec::new();
        for _ in 0..self.u16()? {
            let name = self.str()?.to_string();
            let kind = match self.u8()? {
                1 => "udp",
                2 => "tcp",
                3 => "serial",
                4 => "ble",
                5 => "stream",
                6 => "can",
                7 => "ethernet",
                8 => "kiss",
                _ => "?",
            };
            let (local, rate, cost) = (self.addr()?, self.u64()?, self.u32()?);
            let flags = self.u8()?;
            interfaces.push(IfaceInfo {
                name,
                kind,
                local,
                rate,
                cost,
                relay: flags & 1 != 0,
                relay_share: self.u8()?,
                relay_policy: match self.u8()? {
                    1 => RelayPolicy::Share,
                    _ => RelayPolicy::Cap,
                },
                mtu: self.u16()?,
                keyed: flags & 2 != 0,
                area: 0,
                arq: flags & 4 != 0,
            });
        }
        let mut routes = Vec::new();
        for _ in 0..self.u16()? {
            routes.push(RouteInfo {
                address: self.address()?,
                name_hash: NameHash(self.arr()?),
                iface: self.u8()?,
                next_hop: self.addr()?,
                hops: self.u8()?,
                cost: self.u64()?,
                rate: self.u64()?,
                age: Duration::from_micros(self.u64()?),
            });
        }
        let mut relayed = Vec::new();
        for _ in 0..self.u16()? {
            let label = self.arr()?;
            let pair = match self.u8()? {
                0 => None,
                _ => Some(self.arr()?),
            };
            relayed.push(RelayedInfo {
                label,
                pair,
                iface: self.u8()?,
                next_hop: self.addr()?,
                bytes: self.u64()?,
                packets: self.u64()?,
                idle: Duration::from_micros(self.u64()?),
                reserved: self.u64()?,
            });
        }
        // An older daemon sends no area section.
        let area = if self.b.is_empty() {
            AreaStatus::default()
        } else {
            self.area_status()?
        };
        for (i, a) in interfaces.iter_mut().zip(&area.iface_areas) {
            i.area = *a;
        }
        Ok(NodeStatus {
            relay,
            interfaces,
            routes,
            relayed,
            stats,
            area,
        })
    }

    fn area_status(&mut self) -> R<AreaStatus> {
        let area = match self.u8()? {
            0 => None,
            _ => Some(kin_net::area::AreaId(self.arr()?)),
        };
        let boundary = self.u8()? != 0;
        let n = usize::from(self.u16()?);
        let iface_areas = self.take(n)?.to_vec();
        let mut routes = Vec::new();
        for _ in 0..self.u16()? {
            routes.push(AreaRouteInfo {
                area: kin_net::area::AreaId(self.arr()?),
                boundary: PublicKey(self.arr()?),
                iface: self.u8()?,
                hops: self.u8()?,
                cost: self.u64()?,
                rate: self.u64()?,
                hint: self.addr()?,
                age: Duration::from_micros(self.u64()?),
            });
        }
        let dht = match self.u8()? {
            0 => None,
            _ => {
                let id = self.arr()?;
                let (contacts, records, lookups_running) = (self.u64()?, self.u64()?, self.u64()?);
                let mut v = [0u64; 12];
                for x in &mut v {
                    *x = self.u64()?;
                }
                Some(DhtStatus {
                    id,
                    contacts,
                    records,
                    lookups_running,
                    stats: kin_net::node::BoundaryStats {
                        lookups: v[0],
                        found: v[1],
                        not_found: v[2],
                        cache_hits: v[3],
                        miss_cached: v[4],
                        limited: v[5],
                        published: v[6],
                        unpublished: v[7],
                        envelopes_in: v[8],
                        envelopes_out: v[9],
                        envelopes_unsent: v[10],
                        bad_mac: v[11],
                        // Not carried (protocol unchanged).
                        ..Default::default()
                    },
                })
            }
        };
        Ok(AreaStatus {
            area,
            boundary,
            iface_areas,
            routes,
            dht,
        })
    }
    pub(crate) fn ep_stats(&mut self) -> R<EndpointStats> {
        let v: [u64; 22] = self.counters()?;
        Ok(EndpointStats {
            driver: DriverStats {
                send_errors: v[0],
                unknown_peer: v[1],
                packets_sent: v[2],
                send_calls: v[3],
                packets_received: v[4],
            },
            node: {
                let mut st = NodeStats::default();
                st.packets_dropped = v[5];
                st.handshakes_rate_limited = v[6];
                st.events_dropped = v[7];
                st.announces_relayed = v[9];
                st.requests_relayed = v[10];
                st.requests_answered = v[11];
                st.relay_queue_full = v[12];
                st.packets_relayed = v[13];
                st.relay_refused = v[14];
                st.relay_dropped = v[15];
                st.reroutes_sent = v[16];
                st.reroutes_accepted = v[17];
                st.reroutes_done = v[18];
                st.path_candidates = v[19];
                st.paths_validated = v[20];
                st.punches_received = v[21];
                st
            },
            sessions: v[8] as usize,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Codes
// ---------------------------------------------------------------------------------------------

const BBR: [BbrState; 7] = [
    BbrState::Startup,
    BbrState::Drain,
    BbrState::ProbeBwDown,
    BbrState::ProbeBwCruise,
    BbrState::ProbeBwRefill,
    BbrState::ProbeBwUp,
    BbrState::ProbeRtt,
];

fn bbr_to_u8(s: Option<BbrState>) -> u8 {
    s.and_then(|s| BBR.iter().position(|x| *x == s))
        .map_or(0, |i| i as u8 + 1)
}

fn bbr_from_u8(v: u8) -> Option<BbrState> {
    BBR.get(usize::from(v).checked_sub(1)?).copied()
}

const KINDS: [io::ErrorKind; 16] = [
    io::ErrorKind::Other,
    io::ErrorKind::NotFound,
    io::ErrorKind::PermissionDenied,
    io::ErrorKind::ConnectionRefused,
    io::ErrorKind::ConnectionReset,
    io::ErrorKind::ConnectionAborted,
    io::ErrorKind::NotConnected,
    io::ErrorKind::AddrInUse,
    io::ErrorKind::BrokenPipe,
    io::ErrorKind::WouldBlock,
    io::ErrorKind::InvalidInput,
    io::ErrorKind::InvalidData,
    io::ErrorKind::TimedOut,
    io::ErrorKind::Unsupported,
    io::ErrorKind::QuotaExceeded,
    io::ErrorKind::OutOfMemory,
];

/// An `io::ErrorKind` as sent in error responses (unlisted kinds become `Other`).
pub fn kind_to_u8(k: io::ErrorKind) -> u8 {
    KINDS.iter().position(|x| *x == k).unwrap_or(0) as u8
}

/// The inverse of [`kind_to_u8`].
pub fn kind_from_u8(v: u8) -> io::ErrorKind {
    KINDS
        .get(usize::from(v))
        .copied()
        .unwrap_or(io::ErrorKind::Other)
}

const STREAM_ERRORS: [StreamError; 8] = [
    StreamError::Closed,
    StreamError::NoSlot,
    StreamError::UnknownStream,
    StreamError::Finished,
    StreamError::Reset,
    StreamError::WrongDirection,
    StreamError::TooLarge,
    StreamError::Incomplete,
];

/// A stream error as sent in `RESET` (unknown codes become `Closed`).
pub fn stream_error_to_u8(e: StreamError) -> u8 {
    STREAM_ERRORS.iter().position(|x| *x == e).unwrap_or(0) as u8
}

/// The inverse of [`stream_error_to_u8`].
pub fn stream_error_from_u8(v: u8) -> StreamError {
    STREAM_ERRORS
        .get(usize::from(v))
        .copied()
        .unwrap_or(StreamError::Closed)
}

/// The stream error an `io::Error` from a [`crate::endpoint::Stream`] stands for.
pub(crate) fn stream_error_of(e: &io::Error) -> StreamError {
    match e.kind() {
        io::ErrorKind::ConnectionReset => StreamError::Reset,
        io::ErrorKind::BrokenPipe => StreamError::Finished,
        io::ErrorKind::NotFound => StreamError::UnknownStream,
        io::ErrorKind::QuotaExceeded => StreamError::NoSlot,
        io::ErrorKind::InvalidInput => StreamError::WrongDirection,
        _ => StreamError::Closed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_records() {
        let a = Announce {
            address: Address([3; 16]),
            name_hash: NameHash([4; 8]),
            public_key: PublicKey([5; 32]),
            from: Some("[::1]:4242".parse().unwrap()),
            age: Duration::from_micros(1234),
            pq_id: Some(PqId([2; 32])),
            app_data: AppData::new(&[1, 2, 3]),
        };
        let i = ConnectionInfo {
            initiator: false,
            address: Address([9; 16]),
            peer_static: Some([7; 32]),
            peer_pq: Some(PqId([6; 32])),
            remote: Some("10.0.0.1:4243".parse().unwrap()),
        };
        let mut e = Enc::default();
        e.announce(&a, VERSION)
            .announce(&a, 3)
            .announce(&a, 2)
            .info(&i, VERSION)
            .info(&i, 2)
            .close_reason(CloseReason::Remote(77))
            .addr(None)
            .str("héllo");
        let mut d = Dec::new(&e.buf);
        assert_eq!(d.announce(VERSION).unwrap(), a);
        // Version 3 has no app data, version 2 no post-quantum ID either.
        let v3 = Announce {
            app_data: AppData::default(),
            ..a
        };
        assert_eq!(d.announce(3).unwrap(), v3);
        assert_eq!(d.announce(2).unwrap(), Announce { pq_id: None, ..v3 });
        assert_eq!(d.info(VERSION).unwrap(), i);
        // Version 2 has no `peer_pq`.
        let v2 = ConnectionInfo { peer_pq: None, ..i };
        assert_eq!(d.info(2).unwrap(), v2);
        assert_eq!(d.close_reason().unwrap(), CloseReason::Remote(77));
        assert_eq!(d.addr().unwrap(), None);
        assert_eq!(d.str().unwrap(), "héllo");
        assert!(d.u8().is_err());
        let mut cs = ConnectionStats::default();
        cs.transport.cwnd = 12345;
        cs.transport.buffer_bytes = 99;
        cs.transport.bbr_state = Some(BbrState::ProbeRtt);
        cs.datagrams_dropped = 7;
        cs.messages_expired = 4;
        cs.messages_failed = 2;
        cs.messages_superseded = 3;
        cs.transport.messages_superseded = 6;
        let mut es = EndpointStats {
            sessions: 3,
            ..EndpointStats::default()
        };
        es.driver.send_calls = 5;
        let mut e = Enc::default();
        e.conn_stats(&cs).ep_stats(&es);
        let mut d = Dec::new(&e.buf);
        assert_eq!(d.conn_stats().unwrap(), cs);
        let got = d.ep_stats().unwrap();
        assert_eq!((got.sessions, got.driver.send_calls), (3, 5));
        for k in KINDS {
            assert_eq!(kind_from_u8(kind_to_u8(k)), k);
        }
        for s in STREAM_ERRORS {
            assert_eq!(stream_error_from_u8(stream_error_to_u8(s)), s);
        }
        for b in BBR {
            assert_eq!(bbr_from_u8(bbr_to_u8(Some(b))), Some(b));
        }
    }
    /// The area section of a status round-trips; a status from an older daemon (no area
    /// section) decodes with an empty one.
    #[test]
    fn roundtrip_area_status() {
        use crate::endpoint::{AreaRouteInfo, AreaStatus, DhtStatus};
        let s = NodeStatus {
            area: AreaStatus {
                area: Some(kin_net::area::AreaId([0xaa; 8])),
                boundary: true,
                iface_areas: vec![1, 255, 0],
                routes: vec![AreaRouteInfo {
                    area: kin_net::area::AreaId([0xbb; 8]),
                    boundary: PublicKey([6; 32]),
                    iface: 1,
                    hops: 2,
                    cost: 30,
                    rate: 1_000_000,
                    hint: Some("203.0.113.5:4243".parse().unwrap()),
                    age: Duration::from_millis(1500),
                }],
                dht: Some(DhtStatus {
                    id: [7; 16],
                    contacts: 3,
                    records: 4,
                    lookups_running: 1,
                    stats: kin_net::node::BoundaryStats {
                        lookups: 9,
                        found: 8,
                        bad_mac: 1,
                        ..Default::default()
                    },
                }),
            },
            ..NodeStatus::default()
        };
        let mut e = Enc::default();
        e.status(&s);
        let back = Dec::new(&e.buf).status().unwrap();
        assert_eq!(back.area, s.area);
        // Without the trailing section (an older daemon).
        let mut e = Enc::default();
        e.status(&NodeStatus::default());
        let n = e.buf.len();
        let old = &e.buf[..n - area_len(&AreaStatus::default())];
        assert_eq!(Dec::new(old).status().unwrap().area, AreaStatus::default());
    }

    fn area_len(a: &crate::endpoint::AreaStatus) -> usize {
        let mut e = Enc::default();
        e.area_status(a);
        e.buf.len()
    }
}

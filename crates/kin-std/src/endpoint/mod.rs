//! Blocking, thread-safe application API over driver threads, in
//! the style of `std::net`.
//!
//! ```no_run
//! use std::io::{Read, Write};
//! use std::time::Duration;
//! use kin_std::endpoint::{Endpoint, EndpointConfig};
//!
//! # fn main() -> std::io::Result<()> {
//! # let seed = [7u8; 32];
//! let ep = Endpoint::bind(EndpointConfig::new(seed))?;     // spawns the driver thread(s)
//! let dest = ep.add_destination("app.files")?;
//! ep.announce_every(&dest, b"", Duration::from_secs(5))?;
//! let conn = ep.accept()?;                                    // or ep.connect(&addr, timeout)
//! let mut s = conn.accept_stream()?;                          // or conn.open_stream()
//! let mut buf = Vec::new();
//! s.read_to_end(&mut buf)?;
//! s.write_all(b"thanks")?;
//! s.finish()?;
//! # Ok(()) }
//! ```
//!
//! # Threads
//!
//! [`Endpoint::bind`] starts a [`Runner`] on its own thread. With
//! [`DriverOptions::threads`] = 1 that thread is the node's driver; with `n ≥ 2` there is a
//! receive thread plus `n − 1` node shards (see [`crate::driver`]). Each shard owns its
//! `Node` and runs the same loop: take commands, [`Driver::run_once`] (which a [`Waker`]
//! interrupts), turn node events into handle state, move stream data between the node and the
//! handles' staging queues. A session lives on one shard: incoming ones on the shard the
//! driver hands them to (the shards in turn, see [`crate::driver`]), outgoing ones round robin. Destinations, announces and static peers
//! are applied to every shard.
//!
//! [`Endpoint::connect_daemon`] gives the same handles backed by a local daemon
//! ([`crate::daemon`]) instead of driver threads in this process; see `remote.rs`.
//!
//! # Handles
//!
//! [`Endpoint`], [`Connection`] and [`Stream`] are cheap handles (`Send + Sync`; `Clone` /
//! [`Stream::try_clone`]). The driver keeps running while any handle exists, or until
//! [`Endpoint::shutdown`]. A session is closed when its last `Connection`/`Stream` handle is
//! dropped (or by [`Connection::close`]); a stream's send side is finished when its last
//! handle is dropped, like a TCP socket.
//!
//! Data never goes through the command channel: each stream has a send and a receive
//! staging queue (a few MiB, under the connection's mutex). A writer copies into the send
//! queue and, if the driver hasn't already scheduled the connection, sends it one `Kick`; the
//! driver copies from there into the node as the window allows and retries after every
//! `run_once` while data is waiting. Received data is pulled into the receive queue when the
//! node reports it, up to the queue's size; a reader that drains it below half kicks the
//! driver to pull more. Datagrams have bounded queues both ways.
//!
//! Control operations (connect, open a stream, stats, ...) are closures run on the shard
//! (`Cmd::Call`), so adding one is a method that calls `self.ep.call(shard, |cx| ...)`; new
//! node events get an arm in `shard::handle_event` that updates `ConnState` and notifies.
//!
//! # Messages and priorities
//!
//! [`Connection::send_message`] queues a whole message (one unidirectional stream) with a
//! [`MessageOpts`] urgency and optional deadline; the driver hands queued messages to the node
//! in order as its message credit allows, and drops one whose deadline passed while still
//! queued here ([`ConnectionStats::messages_expired`]). Received messages are read out of the
//! node as soon as they are complete (while [`Connection::recv_message`]'s queue has room) and
//! come back as [`Message::Data`], or [`Message::Dropped`] when the sender abandoned one.
//! [`Stream::set_urgency`] orders ordinary streams and [`Connection::send_datagram_with`]
//! gives a datagram an urgency and a deadline.
//!
//! # Blocking, non-blocking and polling
//!
//! Every blocking call has a `try_` variant (`WouldBlock` instead of waiting) and a timeout
//! form (`*_timeout`, or [`Stream::set_read_timeout`] and friends, `TimedOut`). For
//! `poll`/`epoll` integration (an async wrapper outside this crate), [`Endpoint::ready_fd`]
//! and [`Connection::ready_fd`] return an fd that becomes readable whenever the handle's
//! state changed: wait for it, call `clear_ready`, then retry the `try_` operations until they
//! return `WouldBlock`.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr};
#[cfg(unix)]
use std::os::fd::RawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant as StdInstant};

use kin_net::identity::{Address, Identity, NameHash, PqId, PublicKey};
use kin_net::node::{
    CloseReason, DestinationId, Error as NodeError, Group, GroupError, IfaceId, NodeConfig,
    NodeStats, SessionId, TraceHop,
};
use kin_net::stream::{DEFAULT_URGENCY, Stats, StreamError};

use crate::driver::{Driver, DriverOptions, DriverStats, Runner, Waker};
use crate::iface::{IfaceConfig, IfaceInfo};
use crate::sys::Signal;
use crate::udp::DEFAULT_PORT;

pub(crate) mod queue;
mod reconnect;
pub use reconnect::{Reconnecting, log_path_changes};
mod remote;
mod shard;

use queue::ByteQueue;
use shard::Ctx;

/// Bytes a stream's send staging queue holds before writers wait.
const SEND_CAP: usize = 4 << 20;
/// Bytes a stream's receive staging queue holds before the driver stops pulling.
const RECV_CAP: usize = 4 << 20;
/// Maximum low-water mark for waking a bulk stream reader (`min(reader_buf, RECV_LOWAT)`).
const RECV_LOWAT: usize = 256 * 1024;
/// Longest time a shard delays waking a bulk stream reader below the low-water mark, so a
/// paused or slow stream still delivers promptly.
const RECV_FLUSH: Duration = Duration::from_millis(3);
/// A stream woken within this window is treated as a bulk stream (coalesced up to `RECV_LOWAT`
/// or `RECV_FLUSH`); after an idle gap, the first bytes wake immediately for low latency.
const RECV_BULK_GAP: Duration = Duration::from_millis(5);
/// Most bytes an application thread copies per hold of a connection's mutex.
const SLICE: usize = 32 * 1024;
/// Datagrams queued for sending before senders wait.
const DGRAM_OUT_CAP: usize = 256;
/// Received datagrams kept before the oldest are dropped: a tunnel at several Gbit/s receives
/// thousands between two reads.
const DGRAM_IN_CAP: usize = 4096;
/// Bytes of messages queued for sending before senders wait.
const MSG_OUT_CAP: usize = 16 << 20;
/// Bytes of received messages queued for the application before the driver stops reading
/// them out of the node (where they then hold the peer's message credit).
const MSG_IN_CAP: usize = 16 << 20;
/// Announces kept for [`Endpoint::next_announce`].
const HEARD_CAP: usize = 256;
/// Largest datagram accepted by `send_datagram` (the node may still refuse smaller ones for
/// a peer with smaller packets; those are counted in [`ConnectionStats::datagrams_dropped`]).
pub const MAX_DATAGRAM: usize = 1400 - 13 - 16 - 3;

// ---------------------------------------------------------------------------------------------
// Configuration and small public types
// ---------------------------------------------------------------------------------------------

/// How to bind an [`Endpoint`].
#[derive(Clone)]
#[non_exhaustive]
pub struct EndpointConfig {
    /// The identity seed (see [`crate::identity_file`]).
    pub seed: [u8; 32],
    /// UDP port (0 picks a free one). Default [`DEFAULT_PORT`]. Unused when `interfaces` is
    /// set.
    pub port: u16,
    /// Broadcasts (announces) are also unicast to these (on the first UDP interface).
    pub peers: Vec<SocketAddr>,
    /// The interfaces to bind ([`crate::iface`]). Empty (the default): one UDP socket on
    /// `0.0.0.0:port`.
    pub interfaces: Vec<IfaceConfig>,
    /// Threads, broadcast, kernel features, buffers.
    pub driver: DriverOptions,
    /// Adjusts the node settings before the nodes are created (e.g. timeouts in tests).
    pub configure_node: Option<fn(&mut NodeConfig)>,
    /// Areas and the DHT (the config file's `area-cert`, `dht`, …).
    pub area: AreaSetup,
    /// Version-2 addresses for this node's destinations ([`NodeConfig::address_v2`], the config
    /// file's `address-v2`): every address changes. Off by default.
    pub address_v2: bool,
    /// Hash-chain tokens in the announces of version-2 destinations
    /// ([`NodeConfig::announce_chain`], the config file's `announce-chain`). Off by default.
    pub announce_chain: bool,
    /// Authenticate with ML-KEM as initiator where the destination accepts it
    /// ([`NodeConfig::pq_auth`], the config file's `pq-auth`). Off by default.
    pub pq_auth: bool,
}

/// A site-record call's node error as an I/O error.
fn site_err(e: kin_net::node::Error) -> io::Error {
    use kin_net::node::Error as E;
    match e {
        E::UnknownDestination => io::Error::new(
            io::ErrorKind::Unsupported,
            "this node runs no DHT node (area-cert or dht on)",
        ),
        E::InvalidKey => io::Error::new(
            io::ErrorKind::InvalidData,
            "the record doesn't verify for that site (signature, site ID or expiry)",
        ),
        E::AppDataTooLarge => io::Error::new(
            io::ErrorKind::InvalidData,
            "the record is over 1 KiB, the most a DHT record holds",
        ),
        E::NoSlot => io::Error::new(
            io::ErrorKind::QuotaExceeded,
            "too many site lookups waiting",
        ),
        e => io::Error::other(format!("{e:?}")),
    }
}

/// A node's area and DHT settings ([`EndpointConfig::area`]; the config file's directives,
/// [`crate::iface`]). A node with a certificate or `dht` runs one node shard: its DHT node and
/// the remote destinations it resolves live in one `Node`.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct AreaSetup {
    /// Boundary certificate (`area-cert`).
    pub cert: Option<kin_net::area::AreaCert>,
    /// Our public address for direct backbone links (`area-hint`).
    pub hint: Option<SocketAddr>,
    /// Most direct backbone links to open from other areas' hints (`direct-links`).
    pub direct_links: usize,
    /// Run a DHT node with no certificate (`dht on`): a one-node area on the backbone.
    pub dht: bool,
    /// Closed DHT key (`dht-key`).
    pub dht_key: Option<[u8; 32]>,
    /// Application names whose destinations are global (`global`; `*`: all).
    pub global: Vec<String>,
    /// Checks site records stored in our DHT node (kin.web N7; `rtr` sets kin-web's). Without
    /// it this node's DHT node refuses every site record.
    pub site_check: Option<kin_net::dht::record::SiteCheck>,
    /// The area's post-quantum certificate, a pq-area record (`area-pq`), for a boundary listed in
    /// it.
    pub pq_area: Option<Vec<u8>>,
    /// What our DHT node asks of the post-quantum records of the destinations it resolves
    /// (`pq-records`); `None`: the node's default.
    pub pq_records: Option<kin_net::node::PqRecords>,
}

impl std::fmt::Debug for AreaSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AreaSetup")
            .field("cert", &self.cert.map(|c| c.area_id()))
            .field("hint", &self.hint)
            .field("direct_links", &self.direct_links)
            .field("dht", &self.dht)
            .field("dht_key", &self.dht_key.map(|_| "<secret>"))
            .field("global", &self.global)
            .field("site_check", &self.site_check.is_some())
            .field("pq_area", &self.pq_area.as_ref().map(Vec::len))
            .field("pq_records", &self.pq_records)
            .finish()
    }
}

impl AreaSetup {
    /// Whether this node runs a DHT node (boundary or `dht on`).
    pub fn runs_dht(&self) -> bool {
        self.cert.is_some() || self.dht
    }

    fn is_global(&self, app_name: &str) -> bool {
        self.global.iter().any(|g| g == "*" || g == app_name)
    }
}

impl std::fmt::Debug for EndpointConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointConfig")
            .field("seed", &"<secret>")
            .field("port", &self.port)
            .field("peers", &self.peers)
            .field("interfaces", &self.interfaces)
            .field("driver", &self.driver)
            .field("area", &self.area)
            .finish_non_exhaustive()
    }
}

impl EndpointConfig {
    /// Default port, no static peers, single-threaded driver.
    pub fn new(seed: [u8; 32]) -> Self {
        EndpointConfig {
            seed,
            port: DEFAULT_PORT,
            peers: Vec::new(),
            interfaces: Vec::new(),
            driver: DriverOptions::default(),
            configure_node: None,
            area: AreaSetup::default(),
            address_v2: true,
            announce_chain: false,
            pq_auth: true,
        }
    }
}

/// A local destination from [`Endpoint::add_destination`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Destination {
    /// The node's handle (the same on every shard).
    pub id: DestinationId,
    /// Its address.
    pub address: Address,
}

/// A destination heard in an announce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Announce {
    /// The announced address.
    pub address: Address,
    /// Its application name hash.
    pub name_hash: NameHash,
    /// The announcing identity.
    pub public_key: PublicKey,
    /// Where the latest announce came from.
    pub from: Option<SocketAddr>,
    /// Time since the latest announce (zero in [`Endpoint::next_announce`]).
    pub age: Duration,
    /// The announcer's post-quantum ID, when its addresses are version 2: its other services'
    /// addresses are `Address::derive_any(public_key, pq_id, name)`.
    pub pq_id: Option<PqId>,
    /// The announce's app data, e.g. a graph node's catalog hash. Empty when there was none,
    /// or through a daemon older than protocol version 4.
    pub app_data: AppData,
}

/// An announce's app data: at most [`kin_net::node::MAX_APP_DATA`] bytes, kept inline so an
/// [`Announce`] stays `Copy`. Reads as a byte slice.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AppData {
    len: u8,
    buf: [u8; kin_net::node::MAX_APP_DATA],
}

impl AppData {
    /// `data`, cut to the largest size app data can have.
    pub fn new(data: &[u8]) -> AppData {
        let mut a = AppData::default();
        let n = data.len().min(a.buf.len());
        a.buf[..n].copy_from_slice(&data[..n]);
        a.len = n as u8;
        a
    }
}

impl Default for AppData {
    fn default() -> Self {
        AppData {
            len: 0,
            buf: [0; kin_net::node::MAX_APP_DATA],
        }
    }
}

impl std::ops::Deref for AppData {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.buf[..usize::from(self.len)]
    }
}

impl fmt::Debug for AppData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

/// The state of a [`Connection`]'s path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct PathStatus {
    /// The path was lost and the session is looking for another (it closes with
    /// [`CloseReason::PathLost`] if none turns up within `NodeConfig::repair_ms`).
    pub repairing: bool,
    /// Times the session moved to another path (a re-route or a new peer address) or got its
    /// old one back.
    pub repairs: u32,
    /// The UDP address the session's packets go to now (the peer, or the next relay).
    pub remote: Option<SocketAddr>,
}

/// Group values a [`GroupReceiver`] keeps; older ones are dropped first.
pub(crate) const GROUPS_CAP: usize = 1024;

/// A group value: a link-local packet for every endpoint on an interface that joined its
/// group (`docs/spec/graph.md` §8.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupValue {
    /// The interface it arrived on.
    pub iface: IfaceId,
    /// Its group.
    pub group: Group,
    /// What it carries.
    pub payload: Vec<u8>,
}

/// Receives the values of one joined group ([`Endpoint::join_group`]); dropping it leaves the
/// group (once no other receiver of it is left).
#[derive(Debug)]
pub struct GroupReceiver {
    ep: Arc<EpShared>,
    group: Group,
    id: u64,
}

impl GroupReceiver {
    /// The group.
    pub fn group(&self) -> Group {
        self.group
    }

    fn pop(&self, st: &mut EpState) -> Option<io::Result<GroupValue>> {
        st.groups
            .get_mut(&self.group)?
            .iter_mut()
            .find(|(id, _)| *id == self.id)?
            .1
            .pop_front()
            .map(Ok)
    }

    /// The next value, waiting up to `timeout` (`None` waits forever); `Ok(None)` on timeout.
    pub fn recv(&self, timeout: Option<Duration>) -> io::Result<Option<GroupValue>> {
        match self.ep.wait(deadline(timeout), false, |st| self.pop(st)) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// [`Self::recv`] without waiting (`WouldBlock` if none).
    pub fn try_recv(&self) -> io::Result<GroupValue> {
        self.ep.wait(None, true, |st| self.pop(st))
    }
}

impl Drop for GroupReceiver {
    fn drop(&mut self) {
        let last = {
            let mut st = lock(&self.ep.state);
            let left = st.groups.get_mut(&self.group).map(|v| {
                v.retain(|(id, _)| *id != self.id);
                v.is_empty()
            });
            if left == Some(true) {
                st.groups.remove(&self.group);
            }
            left == Some(true)
        };
        if last {
            let group = self.group;
            if let Some(r) = &self.ep.remote {
                r.leave_group(&group);
            } else {
                let _ = self.ep.send(
                    0,
                    Cmd::Call(Box::new(move |cx| cx.d.node.leave_group(&group))),
                );
            }
        }
        self.ep.release();
    }
}

/// Who a [`Connection`] is with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConnectionInfo {
    /// We connected (rather than accepted).
    pub initiator: bool,
    /// Initiator: the destination we connected to. Responder: our destination they reached.
    pub address: Address,
    /// Responder only: the initiator's static X25519 key (authenticated by the handshake).
    pub peer_static: Option<[u8; 32]>,
    /// Responder only, when the initiator authenticated with ML-KEM (`pq-auth`): its
    /// post-quantum ID. An allow entry `pk:pq_id` needs it to match; a quantum attacker
    /// could forge `peer_static` alone.
    pub peer_pq: Option<PqId>,
    /// The peer's socket address when the session came up.
    pub remote: Option<SocketAddr>,
}

/// Urgency and deadline of a message ([`Connection::send_message`]) or datagram
/// ([`Connection::send_datagram_with`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageOpts {
    /// 0 (most urgent) to 7; larger values count as 7. Default 3.
    pub urgency: u8,
    /// Give up at this time: a message not fully acknowledged by then is abandoned (the
    /// receiver gets [`Message::Dropped`]), a datagram still queued is dropped. `None`:
    /// reliable message, datagram sent whenever possible.
    pub deadline: Option<StdInstant>,
}

impl Default for MessageOpts {
    fn default() -> Self {
        MessageOpts {
            urgency: DEFAULT_URGENCY,
            deadline: None,
        }
    }
}

impl MessageOpts {
    /// `urgency`, no deadline.
    pub fn urgency(urgency: u8) -> Self {
        MessageOpts {
            urgency,
            deadline: None,
        }
    }

    /// The same, with a deadline `d` from now.
    pub fn deadline_in(self, d: Duration) -> Self {
        MessageOpts {
            deadline: StdInstant::now().checked_add(d),
            ..self
        }
    }
}

/// What [`Connection::recv_message`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Message {
    /// A complete message.
    Data {
        /// Its stream ID (the peer's messages have increasing IDs in the order it sent them).
        stream: u64,
        /// The message.
        data: Vec<u8>,
    },
    /// The peer abandoned a message before it was complete; what had arrived is gone.
    Dropped {
        /// Its stream ID.
        stream: u64,
        /// The peer's code (`kin_net::stream::reset_code::EXPIRED` for a deadline).
        error_code: u64,
    },
}

/// A message or datagram waiting in a send queue.
#[derive(Debug)]
pub(crate) struct OutMsg {
    data: Vec<u8>,
    opts: MessageOpts,
    /// "Latest only" key ([`Connection::send_latest_message`]).
    latest: Option<u64>,
    /// Tag for [`Connection::discard_queued_messages`].
    tag: Option<u64>,
}

/// Transport counters of a connection plus the endpoint's own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConnectionStats {
    /// The session's transport counters.
    pub transport: Stats,
    /// Datagrams dropped locally: received while the receive queue was full, or refused by
    /// the node when sending (too large for the peer).
    pub datagrams_dropped: u64,
    /// Messages dropped here because their deadline passed before the transport took them.
    pub messages_expired: u64,
    /// Messages the transport refused (larger than the peer's stream window).
    pub messages_failed: u64,
    /// Messages replaced here by a newer one with the same key before the transport took
    /// them ([`Connection::send_latest_message`]; the transport counts those it reset).
    pub messages_superseded: u64,
}

/// Endpoint-wide counters, summed over the shards.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct EndpointStats {
    /// Socket counters.
    pub driver: DriverStats,
    /// Dropped-input counters.
    pub node: NodeStats,
    /// Sessions open (including handshakes in progress).
    pub sessions: usize,
}

/// A snapshot of the node for `kin status` ([`Endpoint::status`]).
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct NodeStatus {
    /// Forwards for others (some interface has relaying on).
    pub relay: bool,
    /// The interfaces in interface-ID order.
    pub interfaces: Vec<IfaceInfo>,
    /// The path table: every destination heard, with its cheapest route.
    pub routes: Vec<RouteInfo>,
    /// Sessions relayed through this node, one item per direction.
    pub relayed: Vec<RelayedInfo>,
    /// Counters.
    pub stats: EndpointStats,
    /// Areas and the DHT (M5); all empty on a node with none configured.
    pub area: AreaStatus,
}

/// The area part of [`NodeStatus`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AreaStatus {
    /// The area this node is in: its own (a boundary) or the one its boundary announces.
    pub area: Option<kin_net::area::AreaId>,
    /// This node is a boundary (has a certificate, or runs a DHT node in a one-node area).
    pub boundary: bool,
    /// Per interface, in order: 0 implicit area, 255 backbone, else the local area number.
    pub iface_areas: Vec<u8>,
    /// Routes to areas, from the boundaries' area announces heard on the backbone.
    pub routes: Vec<AreaRouteInfo>,
    /// Our DHT node, if any.
    pub dht: Option<DhtStatus>,
}

/// A backbone route to one area's boundary ([`AreaStatus::routes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AreaRouteInfo {
    /// The area.
    pub area: kin_net::area::AreaId,
    /// The boundary's key.
    pub boundary: kin_net::identity::PublicKey,
    /// Interface towards it.
    pub iface: u8,
    /// Backbone hops.
    pub hops: u8,
    /// Path cost.
    pub cost: u64,
    /// Bottleneck rate in bit/s.
    pub rate: u64,
    /// The boundary's contact hint (direct backbone links).
    pub hint: Option<SocketAddr>,
    /// Time since it was last heard.
    pub age: Duration,
}

/// A DHT node's state ([`AreaStatus::dht`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DhtStatus {
    /// Our DHT node ID.
    pub id: [u8; 16],
    /// Contacts in the routing table.
    pub contacts: u64,
    /// Records stored.
    pub records: u64,
    /// Lookups running.
    pub lookups_running: u64,
    /// The boundary's counters.
    pub stats: kin_net::node::BoundaryStats,
}

/// One path-table entry ([`NodeStatus::routes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RouteInfo {
    /// The destination.
    pub address: Address,
    /// Its application name hash.
    pub name_hash: NameHash,
    /// Interface towards the next hop.
    pub iface: u8,
    /// The next hop (the destination itself when `hops` is 1).
    pub next_hop: Option<SocketAddr>,
    /// Links to the destination.
    pub hops: u8,
    /// Path cost.
    pub cost: u64,
    /// Bottleneck rate in bit/s (`u64::MAX`: unknown/unlimited).
    pub rate: u64,
    /// Time since the route last changed or was refreshed.
    pub age: Duration,
}

/// One direction of a relayed session ([`NodeStatus::relayed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RelayedInfo {
    /// Our label for this direction (packets carrying it arrive here).
    pub label: [u8; 4],
    /// The other direction's label, once the handshake completed.
    pub pair: Option<[u8; 4]>,
    /// Interface the packets leave on.
    pub iface: u8,
    /// Where they go.
    pub next_hop: Option<SocketAddr>,
    /// Data bytes received so far.
    pub bytes: u64,
    /// Data packets received so far.
    pub packets: u64,
    /// Time since the last packet.
    pub idle: Duration,
    /// Minimum rate reserved for the session (bit/s, 0: none).
    pub reserved: u64,
}

// ---------------------------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------------------------

/// A command for a shard.
pub(crate) enum Cmd {
    /// Look at this connection's queues.
    Kick(Arc<ConnShared>),
    /// Run this on the shard (control operations).
    Call(Box<dyn FnOnce(&mut Ctx<'_, '_>) + Send>),
    /// Close every session and stop.
    Shutdown,
}

/// How app threads reach one shard.
#[derive(Debug)]
pub(crate) struct ShardLink {
    tx: Sender<Cmd>,
    waker: Waker,
}

/// Lazily created poll fd plus an "already notified" flag.
#[derive(Debug, Default)]
struct Readiness {
    signal: OnceLock<Signal>,
    pending: AtomicBool,
}

impl Readiness {
    fn notify(&self) {
        if let Some(s) = self.signal.get()
            && !self.pending.swap(true, Ordering::SeqCst)
        {
            s.notify();
        }
    }

    fn handle(&self) -> io::Result<crate::sys::PollHandle> {
        if self.signal.get().is_none() {
            let s = Signal::new()?;
            if self.signal.set(s).is_ok() {
                // Start readable: the state may already be ready.
                self.pending.store(false, Ordering::SeqCst);
                self.notify();
            }
        }
        Ok(self
            .signal
            .get()
            .map_or(crate::sys::INVALID_POLL_HANDLE, Signal::poll_handle))
    }

    fn is_armed(&self) -> bool {
        self.signal.get().is_some()
    }

    fn clear(&self) {
        if let Some(s) = self.signal.get() {
            s.drain();
            self.pending.store(false, Ordering::SeqCst);
        }
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Waits on `cond` until `f` returns `Some`, the deadline passes (`TimedOut`) or, if
/// `nonblocking`, right away (`WouldBlock`). `waiters` counts sleeping threads so notifiers
/// can skip the futex call.
fn wait_on<S, R>(
    m: &Mutex<S>,
    cond: &Condvar,
    waiters: fn(&mut S) -> &mut usize,
    deadline: Option<StdInstant>,
    nonblocking: bool,
    mut f: impl FnMut(&mut S) -> Option<io::Result<R>>,
) -> io::Result<R> {
    let mut st = lock(m);
    loop {
        if let Some(r) = f(&mut st) {
            return r;
        }
        if nonblocking {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let left = match deadline {
            None => None,
            Some(d) => match d.checked_duration_since(StdInstant::now()) {
                Some(l) if !l.is_zero() => Some(l),
                _ => return Err(io::ErrorKind::TimedOut.into()),
            },
        };
        *waiters(&mut st) += 1;
        st = match left {
            None => cond.wait(st).unwrap_or_else(PoisonError::into_inner),
            Some(l) => {
                cond.wait_timeout(st, l)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0
            }
        };
        *waiters(&mut st) -= 1;
    }
}

/// Which of a connection's waiters to wake ([`ConnShared::notify_unlocked`]).
#[derive(Clone, Copy)]
pub(crate) struct Wake {
    other: bool,
    data: bool,
}

impl Wake {
    /// Every waiter there is.
    pub(crate) fn all(st: &ConnState) -> Wake {
        Wake {
            other: st.waiters > 0,
            data: st.data_waiters > 0,
        }
    }

    /// Only stream readers and writers.
    pub(crate) fn data(st: &ConnState) -> Wake {
        Wake {
            other: false,
            data: st.data_waiters > 0,
        }
    }
}

/// How often [`Connection::open_stream`] retries while no stream slot is free, at most.
const OPEN_RETRY: Duration = Duration::from_millis(5);

fn deadline(timeout: Option<Duration>) -> Option<StdInstant> {
    timeout.and_then(|t| StdInstant::now().checked_add(t))
}

pub(crate) struct EpShared {
    shards: OnceLock<Vec<ShardLink>>,
    next_shard: AtomicUsize,
    local_addr: SocketAddr,
    /// The interfaces (empty for a daemon client).
    ifaces: Vec<IfaceInfo>,
    public_key: PublicKey,
    /// The node's post-quantum ID when its addresses are version 2 ([`Endpoint::pq_id`]).
    pq_id: Option<PqId>,
    /// Endpoint, Connection and Stream handles alive.
    handles: AtomicUsize,
    stopped: AtomicBool,
    thread: Mutex<Option<JoinHandle<()>>>,
    state: Mutex<EpState>,
    cond: Condvar,
    ready: Readiness,
    /// Set for [`Endpoint::connect_daemon`]: control operations go to the daemon.
    remote: Option<Arc<remote::Remote>>,
    /// Asks the resolver of `host:port` peers to look them up now (a session lost its path).
    resolve_now: AtomicBool,
    /// Areas and the DHT (an in-process endpoint; a daemon client's is the daemon's).
    pub(crate) area: AreaSetup,
    /// Derived announce-chain key when `announce_chain` is active (zeroized on drop).
    chain_key: Mutex<Option<[u8; 32]>>,
    /// Identity file path whose sibling `.chain.<addr>` files cache announce hash chains.
    chain_cache: Mutex<Option<PathBuf>>,
}

impl Drop for EpShared {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.chain_key.lock()
            && let Some(key) = guard.as_mut()
        {
            kin_crypto::util::zeroize(key);
        }
    }
}

impl std::fmt::Debug for EpShared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EpShared")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct EpState {
    accept: VecDeque<Arc<ConnShared>>,
    /// Joined groups: each receiver's id and its values ([`Endpoint::join_group`]).
    groups: HashMap<Group, Vec<(u64, VecDeque<GroupValue>)>>,
    next_group_rx: u64,
    heard: VecDeque<Announce>,
    heard_gen: u64,
    error: Option<String>,
    waiters: usize,
}

impl EpShared {
    fn gone(&self) -> io::Error {
        match &lock(&self.state).error {
            Some(e) => io::Error::other(format!("endpoint driver failed: {e}")),
            None => io::Error::new(io::ErrorKind::NotConnected, "endpoint shut down"),
        }
    }

    fn shard_count(&self) -> usize {
        self.shards.get().map_or(1, Vec::len)
    }

    fn send(&self, k: usize, cmd: Cmd) -> io::Result<()> {
        if self.stopped.load(Ordering::SeqCst) {
            return Err(self.gone());
        }
        let link = self
            .shards
            .get()
            .and_then(|l| l.get(k))
            .ok_or_else(|| self.gone())?;
        link.tx.send(cmd).map_err(|_| self.gone())?;
        link.waker.wake();
        Ok(())
    }

    /// Runs `f` on shard `k` and returns its result.
    fn call<R: Send + 'static>(
        &self,
        k: usize,
        f: impl FnOnce(&mut Ctx<'_, '_>) -> R + Send + 'static,
    ) -> io::Result<R> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.send(
            k,
            Cmd::Call(Box::new(move |cx| {
                let _ = tx.send(f(cx));
            })),
        )?;
        rx.recv().map_err(|_| self.gone())
    }

    /// Runs `f` on every shard (in parallel) and returns the results in shard order.
    fn call_all<R: Send + 'static>(
        &self,
        f: impl Fn(&mut Ctx<'_, '_>) -> R + Send + Sync + Clone + 'static,
    ) -> io::Result<Vec<R>> {
        let mut rxs = Vec::new();
        for k in 0..self.shard_count() {
            let (tx, rx) = mpsc::sync_channel(1);
            let f = f.clone();
            self.send(
                k,
                Cmd::Call(Box::new(move |cx| {
                    let _ = tx.send(f(cx));
                })),
            )?;
            rxs.push(rx);
        }
        rxs.into_iter()
            .map(|rx| rx.recv().map_err(|_| self.gone()))
            .collect()
    }

    fn notify(&self, st: &EpState) {
        if st.waiters > 0 {
            self.cond.notify_all();
        }
        self.ready.notify();
    }

    fn wait<R>(
        &self,
        deadline: Option<StdInstant>,
        nonblocking: bool,
        mut f: impl FnMut(&mut EpState) -> Option<io::Result<R>>,
    ) -> io::Result<R> {
        wait_on(
            &self.state,
            &self.cond,
            |s| &mut s.waiters,
            deadline,
            nonblocking,
            |st| {
                if let Some(r) = f(st) {
                    return Some(r);
                }
                if self.stopped.load(Ordering::SeqCst) || st.error.is_some() {
                    return Some(Err(match &st.error {
                        Some(e) => io::Error::other(format!("endpoint driver failed: {e}")),
                        None => io::Error::new(io::ErrorKind::NotConnected, "endpoint shut down"),
                    }));
                }
                None
            },
        )
    }

    fn acquire(&self) {
        self.handles.fetch_add(1, Ordering::SeqCst);
    }

    fn release(&self) {
        if self.handles.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.shutdown();
        }
    }

    fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(links) = self.shards.get() {
            for l in links {
                let _ = l.tx.send(Cmd::Shutdown);
                l.waker.wake();
            }
        }
        let th = lock(&self.thread).take();
        if let Some(th) = th
            && th.thread().id() != std::thread::current().id()
        {
            let _ = th.join();
        }
        // Break the Arc cycle ConnShared -> EpShared -> accept queue.
        let mut st = lock(&self.state);
        st.accept.clear();
        self.notify(&st);
    }
}

/// Per-stream state shared by its handles and the driver.
#[derive(Debug, Default)]
pub(crate) struct StreamState {
    send: ByteQueue,
    /// Writers wait until the queue is down to half once it was full.
    send_full: bool,
    fin_requested: bool,
    fin_sent: bool,
    recv: ByteQueue,
    recv_fin: bool,
    /// The driver stopped pulling because `recv` was full.
    recv_full: bool,
    /// Minimum bytes a blocked reader wants before waking in bulk mode (`0` if none blocked).
    recv_want: usize,
    /// When a reader was last woken on this stream (detects continuous bulk vs idle interactive).
    recv_last_wake: Option<StdInstant>,
    /// Deadline to wake a reader holding data below `recv_want`.
    recv_flush_at: Option<StdInstant>,
    /// Nobody will read: the driver discards incoming data.
    recv_discard: bool,
    error: Option<StreamError>,
    /// `Stream` handles; 0 for an accepted stream not yet taken.
    handles: usize,
    /// Flow control towards a daemon (daemon endpoints only).
    credit: remote::Credit,
}

/// Per-connection state shared by its handles and the driver.
#[derive(Debug, Default)]
pub(crate) struct ConnState {
    up: bool,
    path: PathStatus,
    closed: Option<CloseReason>,
    /// The driver will look at this connection without another kick.
    scheduled: bool,
    incoming: VecDeque<u64>,
    streams: HashMap<u64, StreamState>,
    dgram_out: VecDeque<OutMsg>,
    dgram_in: VecDeque<Vec<u8>>,
    datagrams_dropped: u64,
    msg_out: VecDeque<OutMsg>,
    msg_out_bytes: usize,
    /// Complete (`Ok(len)`) or dropped (`Err(code)`) messages still in the node, in event
    /// order, waiting for room in `msg_in`.
    msg_pending: VecDeque<(u64, Result<u64, u64>)>,
    msg_in: VecDeque<Message>,
    msg_in_bytes: usize,
    /// Bytes of the front of `msg_out` already sent to the daemon (daemon endpoints only).
    msg_tx_pos: usize,
    /// Flow control of messages towards a daemon (daemon endpoints only).
    msg_flow: remote::MsgFlow,
    messages_expired: u64,
    messages_failed: u64,
    messages_superseded: u64,
    waiters: usize,
    data_waiters: usize,
}

#[derive(Debug)]
pub(crate) struct ConnShared {
    ep: Arc<EpShared>,
    shard: usize,
    id: SessionId,
    info: OnceLock<ConnectionInfo>,
    /// `Connection` and `Stream` handles alive.
    handles: AtomicUsize,
    state: Mutex<ConnState>,
    /// Waiters for anything but stream data ([`Self::wait`]).
    cond: Condvar,
    /// Waiters for stream data or send room ([`Self::wait_data`]), kept apart so the shard's
    /// per-batch wake-ups for stream data don't also wake threads waiting for new streams,
    /// messages or datagrams on the same connection.
    data_cond: Condvar,
    ready: Readiness,
}

impl ConnShared {
    pub(crate) fn new(ep: &Arc<EpShared>, shard: usize, id: SessionId) -> Arc<Self> {
        Arc::new(ConnShared {
            ep: ep.clone(),
            shard,
            id,
            info: OnceLock::new(),
            handles: AtomicUsize::new(0),
            state: Mutex::new(ConnState::default()),
            cond: Condvar::new(),
            data_cond: Condvar::new(),
            ready: Readiness::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, ConnState> {
        lock(&self.state)
    }

    /// A path event from the node (or the daemon).
    pub(crate) fn set_path(&self, f: impl FnOnce(&mut PathStatus)) {
        let mut st = self.lock();
        f(&mut st.path);
        self.notify(&st);
    }

    /// Whether an external poll handle has been created on this connection.
    fn ready_armed(&self) -> bool {
        self.ready.is_armed()
    }

    /// Wakes waiters (if any) and the poll fd. Call with the state lock held or just after.
    fn notify(&self, st: &ConnState) {
        self.notify_unlocked(Wake::all(st));
    }

    /// Like [`Self::notify`] after the lock was released, waking the waiters `w` names (read
    /// under the lock with [`Wake::all`] or [`Wake::data`]).
    fn notify_unlocked(&self, w: Wake) {
        if w.other {
            self.cond.notify_all();
        }
        if w.data {
            self.data_cond.notify_all();
        }
        self.ready.notify();
    }

    /// Makes sure the driver looks at this connection soon.
    fn kick(self: &Arc<Self>, st: &mut ConnState) {
        if !st.scheduled && st.closed.is_none() {
            st.scheduled = true;
            if self.ep.send(self.shard, Cmd::Kick(self.clone())).is_err() {
                st.scheduled = false;
            }
        }
    }

    fn wait<R>(
        &self,
        deadline: Option<StdInstant>,
        nonblocking: bool,
        f: impl FnMut(&mut ConnState) -> Option<io::Result<R>>,
    ) -> io::Result<R> {
        wait_on(
            &self.state,
            &self.cond,
            |s| &mut s.waiters,
            deadline,
            nonblocking,
            f,
        )
    }

    /// [`Self::wait`] for a stream read or write: woken by stream data changes, and by
    /// everything [`Self::notify`] reports (such as a close).
    fn wait_data<R>(
        &self,
        deadline: Option<StdInstant>,
        nonblocking: bool,
        f: impl FnMut(&mut ConnState) -> Option<io::Result<R>>,
    ) -> io::Result<R> {
        wait_on(
            &self.state,
            &self.data_cond,
            |s| &mut s.data_waiters,
            deadline,
            nonblocking,
            f,
        )
    }

    fn acquire(&self) {
        self.handles.fetch_add(1, Ordering::SeqCst);
        self.ep.acquire();
    }

    fn release(&self) {
        if self.handles.fetch_sub(1, Ordering::SeqCst) == 1 {
            let _ = self.request_close();
        }
        self.ep.release();
    }

    fn request_close(&self) -> io::Result<()> {
        if self.lock().closed.is_some() {
            return Ok(());
        }
        if let Some(r) = &self.ep.remote {
            return r.close(self);
        }
        let id = self.id;
        self.ep.call(self.shard, move |cx| {
            let _ = cx.d.node.close(id);
        })
    }

    pub(crate) fn set_closed(&self, r: CloseReason) {
        let mut st = self.lock();
        st.closed.get_or_insert(r);
        st.dgram_out.clear();
        st.msg_out.clear();
        st.msg_out_bytes = 0;
        st.msg_tx_pos = 0;
        for s in st.streams.values_mut() {
            s.send.clear();
        }
        self.notify(&st);
    }
}

/// The error for operations on a closed connection. Never `TimedOut`, not even for the idle
/// timeout: the `*_timeout` calls use that kind for "nothing yet", and a caller polling with
/// them would never notice the close (a `pipe recv` stayed up forever after its peer died).
fn closed_err(r: CloseReason) -> io::Error {
    match r {
        CloseReason::Remote(c) => io::Error::new(
            io::ErrorKind::ConnectionReset,
            format!("connection closed by the peer (code {c})"),
        ),
        CloseReason::Local(_) => {
            io::Error::new(io::ErrorKind::ConnectionAborted, "connection closed")
        }
        CloseReason::IdleTimeout => io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "connection closed: nothing heard from the peer (idle timeout)",
        ),
        // Only `connect` reports this one (the connection was never handed out).
        CloseReason::HandshakeTimeout => {
            io::Error::new(io::ErrorKind::TimedOut, "handshake timed out")
        }
        CloseReason::Error => io::Error::other("connection failed"),
        CloseReason::PathLost => io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "connection closed: the path to the peer went away",
        ),
        CloseReason::PathRefused(why) => io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("a relay refused the path ({})", refuse_text(why)),
        ),
        r => io::Error::other(format!("connection closed: {r:?}")),
    }
}

fn refuse_text(why: kin_net::wire::packet::RefuseReason) -> &'static str {
    use kin_net::wire::packet::RefuseReason as R;
    match why {
        R::NoRoute => "no route to the destination",
        R::MinRate => "no path fast enough for the requested rate",
        R::Busy => "its relay capacity is in use",
        R::HopLimit => "hop limit reached",
        R::TooBig => "a link on the path has an MTU too small for a handshake",
        R::AreaRoute => "no route to the destination's area",
        _ => "no reason given",
    }
}

/// Messages need protocol version 2 of a daemon.
fn no_daemon(c: &ConnShared) -> io::Result<()> {
    match &c.ep.remote {
        Some(r) if !r.has_messages() => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this daemon's protocol version has no messages",
        )),
        _ => Ok(()),
    }
}

fn stream_err(e: StreamError) -> io::Error {
    let kind = match e {
        StreamError::NoSlot | StreamError::NoBuffer => io::ErrorKind::QuotaExceeded,
        StreamError::UnknownStream => io::ErrorKind::NotFound,
        StreamError::Finished => io::ErrorKind::BrokenPipe,
        StreamError::Closed => io::ErrorKind::ConnectionAborted,
        StreamError::Reset => io::ErrorKind::ConnectionReset,
        StreamError::WrongDirection | StreamError::TooLarge => io::ErrorKind::InvalidInput,
        StreamError::Incomplete => io::ErrorKind::WouldBlock,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, format!("stream: {e:?}"))
}

fn node_err(e: NodeError) -> io::Error {
    match e {
        NodeError::Stream(s) => stream_err(s),
        NodeError::UnknownSession => {
            io::Error::new(io::ErrorKind::NotConnected, "connection closed")
        }
        e => io::Error::other(e.to_string()),
    }
}

// ---------------------------------------------------------------------------------------------
// Endpoint
// ---------------------------------------------------------------------------------------------

/// A bound UDP socket with its driver thread(s): see the module docs.
#[derive(Debug)]
pub struct Endpoint {
    ep: Arc<EpShared>,
}

impl Clone for Endpoint {
    fn clone(&self) -> Self {
        self.ep.acquire();
        Endpoint {
            ep: self.ep.clone(),
        }
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.ep.release();
    }
}

impl Endpoint {
    /// Binds the interfaces (`0.0.0.0:port` by default) and starts the driver thread(s).
    pub fn bind(mut cfg: EndpointConfig) -> io::Result<Endpoint> {
        let public_key = Identity::from_seed(&cfg.seed).public_key();
        if cfg.area.runs_dht() {
            // One node shard (see AreaSetup).
            cfg.driver.threads = cfg.driver.threads.min(2);
        }
        let mut runner = if cfg.interfaces.is_empty() {
            Runner::bind(cfg.seed, cfg.port, cfg.peers, cfg.driver)?
        } else {
            Runner::with_interfaces(cfg.seed, cfg.interfaces, cfg.peers, cfg.driver)?
        };
        {
            let n = runner.node_config_mut();
            n.address_v2 = cfg.address_v2;
            n.announce_chain = cfg.announce_chain;
            n.pq_auth = cfg.pq_auth;
        }
        if let Some(f) = cfg.configure_node {
            let epoch = runner.node_config_mut().announce_epoch;
            let unix = runner.node_config_mut().unix_epoch_ms;
            f(runner.node_config_mut());
            runner.node_config_mut().announce_epoch = epoch;
            runner.node_config_mut().unix_epoch_ms = unix;
        }
        let (pq_id, chain_key) = {
            let n = runner.node_config_mut();
            let id = (n.pq && n.address_v2).then(|| Identity::from_seed(&cfg.seed));
            let pq_id = id.as_ref().map(Identity::pq_id);
            let chain_key = id
                .as_ref()
                .filter(|_| n.announce_chain)
                .map(Identity::chain_key);
            (pq_id, chain_key)
        };
        runner.node_config_mut().dht = cfg.area.dht;
        let direct = (cfg.area.direct_links > 0)
            .then(|| {
                runner
                    .interfaces()
                    .iter()
                    .position(|i| i.kind == "udp" && i.area == kin_net::node::AREA_BACKBONE)
            })
            .flatten()
            .map(|k| (k as kin_net::node::IfaceId, cfg.area.direct_links));
        let shards = runner.shards();
        let ep = Arc::new(EpShared {
            shards: OnceLock::new(),
            next_shard: AtomicUsize::new(0),
            local_addr: runner.local_addr()?,
            ifaces: runner.interfaces().to_vec(),
            public_key,
            pq_id,
            handles: AtomicUsize::new(1),
            stopped: AtomicBool::new(false),
            thread: Mutex::new(None),
            state: Mutex::new(EpState::default()),
            cond: Condvar::new(),
            ready: Readiness::default(),
            remote: None,
            resolve_now: AtomicBool::new(false),
            area: cfg.area.clone(),
            chain_key: Mutex::new(chain_key),
            chain_cache: Mutex::new(None),
        });
        let peer_names = runner.peer_names().to_vec();
        let (setup_tx, setup_rx) = mpsc::channel::<(usize, io::Result<ShardLink>)>();
        let ep2 = ep.clone();
        let th = std::thread::Builder::new()
            .name(format!("{}-ep", cfg.driver.thread_name))
            .spawn(move || {
                let out = runner.run(|d: &mut Driver<'_>| shard::run(d, &ep2, &setup_tx));
                if let Some(Err(e)) = out.into_iter().find(Result::is_err) {
                    let mut st = lock(&ep2.state);
                    st.error.get_or_insert(e.to_string());
                    ep2.notify(&st);
                }
                ep2.stopped.store(true, Ordering::SeqCst);
                let st = lock(&ep2.state);
                ep2.notify(&st);
            })?;
        *lock(&ep.thread) = Some(th);
        let mut links: Vec<Option<ShardLink>> = (0..shards).map(|_| None).collect();
        let mut err = None;
        for _ in 0..shards {
            match setup_rx.recv() {
                Ok((k, Ok(l))) => links[k] = Some(l),
                Ok((_, Err(e))) => err = Some(e),
                Err(_) => {
                    err.get_or_insert_with(|| io::Error::other("driver thread exited"));
                    break;
                }
            }
        }
        let ok: Vec<ShardLink> = links.into_iter().flatten().collect();
        let complete = ok.len() == shards;
        let _ = ep.shards.set(ok);
        let ep = Endpoint { ep };
        if !complete || err.is_some() {
            ep.shutdown();
            return Err(err.unwrap_or_else(|| io::Error::other("driver failed to start")));
        }
        ep.apply_area(&cfg.area)?;
        let weak = Arc::downgrade(&ep.ep);
        std::thread::Builder::new()
            .name(format!("{}-peers", cfg.driver.thread_name))
            .spawn(move || watch_peers(&weak, &peer_names, direct))?;
        Ok(ep)
    }

    /// The bound local address.
    pub fn local_addr(&self) -> SocketAddr {
        self.ep.local_addr
    }

    /// The interfaces in interface-ID order (empty through a daemon).
    pub fn interfaces(&self) -> &[IfaceInfo] {
        &self.ep.ifaces
    }

    /// Caches announce hash-chain checkpoints next to `identity_path` (with owner-only
    /// permissions, like the identity file) so future processes with the same identity do not
    /// rebuild the epoch's hashes on start-up. No-op for a daemon client (the daemon caches its
    /// own).
    pub fn set_chain_cache_path(&self, identity_path: impl AsRef<Path>) {
        if self.ep.remote.is_none() {
            *lock(&self.ep.chain_cache) = Some(identity_path.as_ref().to_path_buf());
        }
    }

    /// This node's public key.
    pub fn public_key(&self) -> PublicKey {
        self.ep.public_key
    }

    /// This node's post-quantum ID when its addresses are version 2 (`address-v2`), else `None`.
    pub fn pq_id(&self) -> Option<PqId> {
        self.ep.pq_id
    }

    /// The address `app_name` has on this node (version 2 with `address-v2`).
    pub fn address_of(&self, app_name: &str) -> Address {
        Address::derive_any(
            &self.ep.public_key,
            self.ep.pq_id.as_ref(),
            &NameHash::of(app_name),
        )
    }

    /// Number of node shards.
    pub fn shards(&self) -> usize {
        self.ep.shard_count()
    }

    /// The DHT key and the boundary certificate, on shard 0 (the only one with `runs_dht`).
    fn apply_area(&self, a: &AreaSetup) -> io::Result<()> {
        let (key, cert, site) = (a.dht_key, a.cert, a.site_check);
        let (pq_area, pq_records) = (a.pq_area.clone(), a.pq_records);
        let mut hint = [0u8; 18];
        let hint_len = a
            .hint
            .map_or(0, |h| crate::driver::encode_addr(h, &mut hint));
        self.ep.call(0, move |cx| {
            cx.d.node.set_dht_key(key);
            cx.d.node.set_site_verifier(site);
            if let Some(m) = pq_records {
                cx.d.node.set_pq_records(m);
            }
            let now = cx.d.now();
            if let Some(c) = cert {
                cx.d.node
                    .set_area_cert(now, &c, 0, &hint[..hint_len])
                    .map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "area-cert: {e:?} (not this node's, expired, or a bad signature)"
                            ),
                        )
                    })?;
            }
            if let Some(r) = pq_area {
                cx.d.node.set_area_pq(now, r).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "area-pq: not this area's post-quantum certificate, it doesn't list this \
                         node, it expired, or a signature is bad",
                    )
                })?;
            }
            Ok(())
        })?
    }

    /// The pq-dest records of this node's global destinations, each with its address:
    /// what a node without a DHT node puts through its area's DHT
    /// gateway. Empty without `address-v2` or an area. Errors: `Unsupported` through a daemon.
    pub fn pq_dest_records(
        &self,
        issued: u64,
        expires: u64,
    ) -> io::Result<Vec<(Address, Vec<u8>)>> {
        if self.ep.remote.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the daemon publishes its own pq-dest records",
            ));
        }
        self.ep
            .call(0, move |cx| cx.d.node.pq_dest_records(issued, expires))
    }

    /// Publishes another node's pq-dest record from our DHT node (the DHT gateway) and keeps
    /// republishing it until [`Self::unpublish_pq_dest`]; returns its address. Errors:
    /// `Unsupported` (no DHT node, or through a daemon), `InvalidData` (it doesn't verify).
    pub fn publish_pq_dest(&self, record: &[u8]) -> io::Result<Address> {
        if self.ep.remote.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "pq-dest records go through the daemon's own endpoint",
            ));
        }
        let rec = record.to_vec();
        self.ep
            .call(0, move |cx| {
                let now = cx.d.now();
                cx.d.node.publish_pq_dest(now, rec)
            })?
            .map_err(site_err)
    }

    /// Stops republishing the pq-dest of `addr`.
    pub fn unpublish_pq_dest(&self, addr: &Address) -> io::Result<()> {
        if self.ep.remote.is_some() {
            return Ok(());
        }
        let a = *addr;
        self.ep.call(0, move |cx| cx.d.node.unpublish_pq_dest(&a))
    }

    /// Makes `dest` global or local: a global destination is
    /// published in the DHT by its area's boundary, so other areas can reach it. Also set by
    /// the config's `global APP` for every destination named APP.
    pub fn set_destination_global(&self, dest: &Destination, global: bool) -> io::Result<()> {
        if let Some(r) = &self.ep.remote {
            return r.set_destination_global(dest, global);
        }
        let id = dest.id;
        for r in self
            .ep
            .call_all(move |cx| cx.d.node.set_destination_global(id, global))?
        {
            r.map_err(node_err)?;
        }
        Ok(())
    }

    /// Looks `to` up in the DHT now (`kin dht lookup`; a node running a DHT node). Found, it
    /// appears in [`Self::status`]'s routes as a remote destination.
    pub fn lookup_destination(&self, to: &Address) -> io::Result<()> {
        if let Some(r) = &self.ep.remote {
            return r.lookup_destination(to);
        }
        let to = *to;
        self.ep
            .call(0, move |cx| {
                let now = cx.d.now();
                cx.d.node.lookup_destination(now, &to)
            })?
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "this node runs no DHT node (area-cert or dht on)",
                )
            })
    }

    /// Publishes site `site_id`'s record in the DHT (kin.web N7) and keeps republishing it until
    /// [`Self::unpublish_site`]; a node running a DHT node. Errors: `Unsupported` (no DHT node),
    /// `InvalidData` (the record doesn't verify for that site, or over 1 KiB).
    pub fn publish_site(&self, site_id: &[u8; 32], record: &[u8]) -> io::Result<()> {
        if let Some(r) = &self.ep.remote {
            return r.publish_site(site_id, Some(record));
        }
        let (site, rec) = (*site_id, record.to_vec());
        self.ep
            .call(0, move |cx| {
                let now = cx.d.now();
                cx.d.node.publish_site(now, &site, &rec)
            })?
            .map_err(site_err)
    }

    /// Stops republishing site `site_id`'s record.
    pub fn unpublish_site(&self, site_id: &[u8; 32]) -> io::Result<()> {
        if let Some(r) = &self.ep.remote {
            return r.publish_site(site_id, None);
        }
        let site = *site_id;
        self.ep.call(0, move |cx| {
            cx.d.node.unpublish_site(&site);
            Ok(())
        })?
    }

    /// Looks site `site_id`'s record up in the DHT (a node running a DHT node): `Some(record)`
    /// (checked by the site verifier), `None` if the DHT has none. Errors: `Unsupported` (no DHT
    /// node), `TimedOut`.
    pub fn find_site(&self, site_id: &[u8; 32], timeout: Duration) -> io::Result<Option<Vec<u8>>> {
        let t0 = StdInstant::now();
        self.start_find_site(site_id)?;
        loop {
            match self.site_result(site_id)? {
                Some(kin_net::node::SiteLookup::Found(r)) => return Ok(Some(r)),
                Some(kin_net::node::SiteLookup::NotFound) => return Ok(None),
                // Running, or a result someone else took: ask again.
                Some(kin_net::node::SiteLookup::Running) => {}
                None => self.start_find_site(site_id)?,
            }
            if t0.elapsed() >= timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "site lookup timed out",
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub(crate) fn start_find_site(&self, site_id: &[u8; 32]) -> io::Result<()> {
        if let Some(r) = &self.ep.remote {
            return r.start_find_site(site_id);
        }
        let site = *site_id;
        self.ep
            .call(0, move |cx| {
                let now = cx.d.now();
                cx.d.node.find_site(now, &site)
            })?
            .map_err(site_err)
    }

    pub(crate) fn site_result(
        &self,
        site_id: &[u8; 32],
    ) -> io::Result<Option<kin_net::node::SiteLookup>> {
        if let Some(r) = &self.ep.remote {
            return r.site_result(site_id);
        }
        let site = *site_id;
        self.ep.call(0, move |cx| cx.d.node.site_result(&site))
    }

    /// Hosts `app_name` on this node (every shard). Adding a name twice returns the same.
    /// A name listed in the config's `global` is made global.
    pub fn add_destination(&self, app_name: &str) -> io::Result<Destination> {
        if let Some(r) = &self.ep.remote {
            return r.add_destination(app_name);
        }
        let name = app_name.to_string();
        let ids = self
            .ep
            .call_all(move |cx| cx.d.node.add_destination(&name))?;
        let mut id = None;
        for r in ids {
            let r = r.map_err(node_err)?;
            if id.is_some_and(|i| i != r) {
                return Err(io::Error::other("shards disagree on destination IDs"));
            }
            id = Some(r);
        }
        let dest = Destination {
            id: id.ok_or_else(|| self.ep.gone())?,
            address: self.address_of(app_name),
        };
        if let Some(chain_key) = *lock(&self.ep.chain_key) {
            let dest_id = dest.id;
            let epoch = self.ep.call(0, move |cx| {
                let now_ms =
                    cx.d.node
                        .config()
                        .announce_epoch
                        .saturating_add(cx.d.now().as_ms());
                let slot = kin_net::chain::slot(now_ms)?;
                let epoch = kin_net::chain::epoch(slot);
                (!cx.d.node.has_announce_chain(dest_id, epoch)).then_some(epoch)
            })?;
            if let Some(epoch) = epoch {
                let cache_path = lock(&self.ep.chain_cache).clone();
                let chain = match cache_path {
                    Some(ref p) => crate::identity_file::load_or_build_chain(
                        p,
                        &chain_key,
                        &dest.address,
                        epoch,
                    )?,
                    None => kin_net::chain::AnnounceChain::new(&chain_key, &dest.address, epoch),
                };
                if let Some(chain) = chain {
                    self.ep.call_all(move |cx| {
                        cx.d.node.set_announce_chain(dest_id, chain.clone());
                    })?;
                }
            }
        }
        if self.ep.area.is_global(app_name) {
            self.set_destination_global(&dest, true)?;
        }
        Ok(dest)
    }

    /// Stops hosting `dest`: no more announces (including [`Self::announce_every`]'s) and
    /// no new incoming sessions for it; sessions already up stay up. Through a daemon this
    /// also frees the name for other applications.
    pub fn remove_destination(&self, dest: &Destination) -> io::Result<()> {
        if let Some(r) = &self.ep.remote {
            return r.remove_destination(dest);
        }
        let id = dest.id;
        for r in self.ep.call_all(move |cx| cx.remove_destination(id))? {
            r.map_err(node_err)?;
        }
        Ok(())
    }

    /// Interfaces, path table, relayed sessions and counters (through a daemon: the
    /// daemon's).
    pub fn status(&self) -> io::Result<NodeStatus> {
        if let Some(r) = &self.ep.remote {
            return r.status();
        }
        let (relay, routes) = self.ep.call(0, |cx| {
            let now = cx.d.now();
            let routes =
                cx.d.node
                    .announces()
                    .map(|e| RouteInfo {
                        address: e.address,
                        name_hash: e.name_hash,
                        iface: e.iface,
                        next_hop: cx.d.peer_addr(e.iface, e.peer),
                        hops: e.hops,
                        cost: e.cost,
                        rate: kin_net::wire::rate::decode(e.rate),
                        age: Duration::from_micros(now.since_us(e.last_heard)),
                    })
                    .collect::<Vec<_>>();
            (cx.d.node.config().relay_sessions, routes)
        })?;
        let boundary = self.ep.area.runs_dht();
        let iface_areas: Vec<u8> = self.ep.ifaces.iter().map(|i| i.area).collect();
        let area = self.ep.call(0, move |cx| {
            let now = cx.d.now();
            let node = &cx.d.node;
            let routes = node
                .area_routes()
                .filter_map(|e| {
                    let info = e.app_data().and_then(kin_net::area::AreaInfo::parse)?;
                    Some(AreaRouteInfo {
                        area: info.cert.area_id(),
                        boundary: e.public_key,
                        iface: e.iface,
                        hops: e.hops,
                        cost: e.cost,
                        rate: kin_net::wire::rate::decode(e.rate),
                        hint: crate::driver::decode_addr(info.hint),
                        age: Duration::from_micros(now.since_us(e.last_heard)),
                    })
                })
                .collect();
            let dht = node.dht().map(|d| DhtStatus {
                id: d.contact().id.0,
                contacts: d.table().len() as u64,
                records: d.store().len() as u64,
                lookups_running: d.lookups_in_progress() as u64,
                stats: node.boundary_stats().unwrap_or_default(),
            });
            AreaStatus {
                area: node.area(),
                boundary,
                iface_areas,
                routes,
                dht,
            }
        })?;
        let relayed = self
            .ep
            .call_all(|cx| {
                let now = cx.d.now();
                cx.d.node
                    .relayed(now)
                    .map(|l| RelayedInfo {
                        label: l.label,
                        pair: l.pair,
                        iface: l.to.iface,
                        next_hop: cx.d.peer_addr(l.to.iface, l.to.peer),
                        bytes: l.bytes,
                        packets: l.packets,
                        idle: Duration::from_millis(l.idle_ms),
                        reserved: l.reserve,
                    })
                    .collect::<Vec<_>>()
            })?
            .into_iter()
            .flatten()
            .collect();
        Ok(NodeStatus {
            relay,
            interfaces: self.ep.ifaces.clone(),
            routes,
            relayed,
            stats: self.stats()?,
            area,
        })
    }

    /// Announces `dest` once, with `app_data` (at most 64 bytes).
    pub fn announce(&self, dest: &Destination, app_data: &[u8]) -> io::Result<()> {
        self.announce_inner(dest, app_data, None)
    }

    /// Announces `dest` now and then every `every` until the endpoint stops (replacing an
    /// earlier interval for the same destination).
    pub fn announce_every(
        &self,
        dest: &Destination,
        app_data: &[u8],
        every: Duration,
    ) -> io::Result<()> {
        self.announce_inner(dest, app_data, Some(every))
    }

    fn announce_inner(
        &self,
        dest: &Destination,
        app_data: &[u8],
        every: Option<Duration>,
    ) -> io::Result<()> {
        if let Some(r) = &self.ep.remote {
            return r.announce(dest, app_data, every);
        }
        let id = dest.id;
        let data = app_data.to_vec();
        for r in self.ep.call_all(move |cx| cx.announce(id, &data, every))? {
            r.map_err(node_err)?;
        }
        Ok(())
    }

    /// Adds a static peer: broadcasts are also unicast to it.
    pub fn add_peer(&self, addr: SocketAddr) -> io::Result<()> {
        if let Some(r) = &self.ep.remote {
            return r.add_peer(addr);
        }
        self.ep.call_all(move |cx| {
            if !cx.d.static_peers.contains(&addr) {
                cx.d.static_peers.push(addr);
            }
        })?;
        Ok(())
    }

    /// The destinations heard so far.
    pub fn announces(&self) -> io::Result<Vec<Announce>> {
        if let Some(r) = &self.ep.remote {
            return r.announces();
        }
        self.ep.call(0, |cx| cx.announces())
    }

    /// Asks the network for a path to `addr` (a path request: the destination, or a relay
    /// that knows it, answers with its announce). Rate-limited to one a second per address;
    /// [`Self::connect`] and [`Self::wait_announce`] call it while they wait.
    pub fn request_path(&self, addr: &Address) {
        if let Some(r) = &self.ep.remote {
            r.request_path(addr);
            return;
        }
        let addr = *addr;
        // Shard 0 speaks for the node (only its broadcasts are sent).
        let _ = self.ep.call(0, move |cx| {
            let now = cx.d.now();
            let _ = cx.d.node.request_path(now, &addr);
        });
    }

    /// Waits up to `timeout` for an announce of `addr` (returns at once if already heard),
    /// sending path requests meanwhile.
    pub fn wait_announce(&self, addr: &Address, timeout: Duration) -> io::Result<Announce> {
        let end = deadline(Some(timeout));
        loop {
            let seen = lock(&self.ep.state).heard_gen;
            if let Some(a) = self.announces()?.into_iter().find(|a| a.address == *addr) {
                return Ok(a);
            }
            self.request_path(addr);
            if end.is_some_and(|e| StdInstant::now() >= e) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "no announce from {addr} within {:.0} s",
                        timeout.as_secs_f64()
                    ),
                ));
            }
            let step = deadline(Some(Duration::from_millis(100)));
            let until = match (end, step) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            match self
                .ep
                .wait(until, false, |st| (st.heard_gen != seen).then_some(Ok(())))
            {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// The next announce heard (newest destinations or higher sequence numbers), waiting up
    /// to `timeout` (`None`: forever). `Ok(None)` on timeout. The queue keeps the latest 256.
    pub fn next_announce(&self, timeout: Option<Duration>) -> io::Result<Option<Announce>> {
        match self
            .ep
            .wait(deadline(timeout), false, |st| st.heard.pop_front().map(Ok))
        {
            Ok(a) => Ok(Some(a)),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Receives group values of `group` from now on, through the returned receiver; the
    /// endpoint leaves the group when its last receiver is dropped. Not through a daemon
    /// (`Unsupported`).
    pub fn join_group(&self, group: Group) -> io::Result<GroupReceiver> {
        let first = !lock(&self.ep.state).groups.contains_key(&group);
        if first {
            if let Some(r) = &self.ep.remote {
                r.join_group(&group)?;
            } else if !self.ep.call(0, move |cx| cx.d.node.join_group(&group))? {
                return Err(io::Error::other("too many groups joined"));
            }
        }
        let mut st = lock(&self.ep.state);
        let id = st.next_group_rx;
        st.next_group_rx += 1;
        st.groups
            .entry(group)
            .or_default()
            .push((id, VecDeque::new()));
        self.ep.acquire();
        Ok(GroupReceiver {
            ep: self.ep.clone(),
            group,
            id,
        })
    }

    /// Sends `payload` once to every neighbour on `iface` as a value of `group`. Only on
    /// interfaces where everyone hears a broadcast ([`Self::group_capable`]); never forwarded.
    pub fn send_group(&self, iface: IfaceId, group: Group, payload: &[u8]) -> io::Result<()> {
        if let Some(r) = &self.ep.remote {
            return r.send_group(iface, &group, payload);
        }
        let payload = payload.to_vec();
        let r = self
            .ep
            .call(0, move |cx| cx.d.node.send_group(iface, &group, &payload))?;
        r.map_err(|e| match e {
            GroupError::Full => io::ErrorKind::WouldBlock.into(),
            GroupError::TooLarge => io::Error::new(io::ErrorKind::InvalidInput, "over the MTU"),
            GroupError::NoInterface | GroupError::NotShared => io::Error::new(
                io::ErrorKind::Unsupported,
                "not an interface where every neighbour hears a broadcast",
            ),
        })
    }

    /// Whether group values can go out on `iface`, and the largest payload it carries
    /// (`None` if it can't, or through a daemon too old to carry them).
    pub fn group_capable(&self, iface: IfaceId) -> io::Result<Option<usize>> {
        if let Some(r) = &self.ep.remote {
            return r.group_capable(iface);
        }
        self.ep.call(0, move |cx| {
            cx.d.node.group_capable(iface).then(|| {
                cx.d.node
                    .group_mtu(iface)
                    .saturating_sub(kin_net::node::GROUP_HEADER)
            })
        })
    }

    /// [`Self::next_announce`] without waiting (`WouldBlock` if none).
    pub fn try_next_announce(&self) -> io::Result<Announce> {
        self.ep.wait(None, true, |st| st.heard.pop_front().map(Ok))
    }

    /// Connects to `addr`: waits for its announce if it hasn't been heard yet, then for the
    /// handshake; both within `timeout`.
    pub fn connect(&self, addr: &Address, timeout: Duration) -> io::Result<Connection> {
        self.connect_min_rate(addr, 0, timeout)
    }

    /// Like [`Self::connect`], over a path of at least `min_rate` bit/s (0: any): the cheapest
    /// route that carries it, and every relay on the way reserves it.
    /// Fails at once if no known route is fast enough, or with the relay's refusal
    /// ("no path fast enough", "relay busy").
    pub fn connect_min_rate(
        &self,
        addr: &Address,
        min_rate: u64,
        timeout: Duration,
    ) -> io::Result<Connection> {
        self.connect_inner(addr, min_rate, None, timeout)
    }

    /// Like [`Self::connect`], with `data` as a datagram for the destination's application
    /// that goes in the first packet when the destination accepts early data
    /// ([`kin_net::node::Node::connect_early`]), else right after
    /// the handshake. A request answered at once gets its reply about one round trip after
    /// this call starts. **Only for data that is safe to receive twice** (idempotent, or with
    /// its own deadline or nonce): a recorded first packet can be replayed. Through the daemon,
    /// the data is sent after the handshake.
    pub fn connect_early(
        &self,
        addr: &Address,
        data: &[u8],
        timeout: Duration,
    ) -> io::Result<Connection> {
        self.connect_inner(addr, 0, Some(data), timeout)
    }

    fn connect_inner(
        &self,
        addr: &Address,
        min_rate: u64,
        early: Option<&[u8]>,
        timeout: Duration,
    ) -> io::Result<Connection> {
        if let Some(r) = &self.ep.remote {
            let c = r.connect(addr, min_rate, timeout)?;
            if let Some(d) = early {
                c.send_datagram(d)?;
            }
            return Ok(c);
        }
        let early = early.map(<[u8]>::to_vec);
        let end = deadline(Some(timeout));
        let k = self.ep.next_shard.fetch_add(1, Ordering::Relaxed) % self.ep.shard_count();
        let addr = *addr;
        loop {
            let seen = lock(&self.ep.state).heard_gen;
            let early = early.clone();
            let r = self
                .ep
                .call(k, move |cx| -> Result<Arc<ConnShared>, NodeError> {
                    let now = cx.d.now();
                    let id = match &early {
                        Some(d) => cx.d.node.connect_early(now, &addr, min_rate, d)?,
                        None => cx.d.node.connect_min_rate(now, &addr, min_rate)?,
                    };
                    Ok(cx.add_conn(id))
                })?;
            match r {
                Ok(c) => {
                    let conn = Connection::new(c);
                    conn.c.wait(end, false, |st| {
                        if let Some(r) = st.closed {
                            Some(Err(closed_err(r)))
                        } else {
                            st.up.then_some(Ok(()))
                        }
                    })?;
                    return Ok(conn);
                }
                Err(NodeError::UnknownDestination) => {
                    self.request_path(&addr);
                    if end.is_some_and(|e| StdInstant::now() >= e) {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("no announce from {addr}"),
                        ));
                    }
                    let step = deadline(Some(Duration::from_millis(50)));
                    let until = end.min(step).or(end).or(step);
                    match self
                        .ep
                        .wait(until, false, |st| (st.heard_gen != seen).then_some(Ok(())))
                    {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
                        Err(e) => return Err(e),
                    }
                }
                Err(e) => return Err(node_err(e)),
            }
        }
    }

    fn accept_inner(
        &self,
        deadline: Option<StdInstant>,
        nonblocking: bool,
    ) -> io::Result<Connection> {
        let c = self
            .ep
            .wait(deadline, nonblocking, |st| st.accept.pop_front().map(Ok))?;
        Ok(Connection::new(c))
    }

    /// Waits for an incoming connection (to any local destination; see
    /// [`Connection::info`]).
    pub fn accept(&self) -> io::Result<Connection> {
        self.accept_inner(None, false)
    }

    /// [`Self::accept`] without waiting (`WouldBlock`).
    pub fn try_accept(&self) -> io::Result<Connection> {
        self.accept_inner(None, true)
    }

    /// [`Self::accept`] for at most `timeout` (`TimedOut`).
    pub fn accept_timeout(&self, timeout: Duration) -> io::Result<Connection> {
        self.accept_inner(deadline(Some(timeout)), false)
    }

    /// An fd that becomes readable when an incoming connection or announce may be waiting;
    /// see the module docs. Created on first use; valid while the endpoint lives.
    #[cfg(unix)]
    pub fn ready_fd(&self) -> io::Result<RawFd> {
        self.ep.ready.handle()
    }

    pub(crate) fn ready_handle(&self) -> io::Result<crate::sys::PollHandle> {
        self.ep.ready.handle()
    }

    /// Resets [`Self::ready_fd`]; then retry the `try_` calls.
    pub fn clear_ready(&self) {
        self.ep.ready.clear();
    }

    /// Counters summed over the shards.
    pub fn stats(&self) -> io::Result<EndpointStats> {
        if let Some(r) = &self.ep.remote {
            return r.ep_stats();
        }
        let all = self
            .ep
            .call_all(|cx| (cx.d.stats, cx.d.node.stats(), cx.sh.sessions()))?;
        let mut s = EndpointStats::default();
        for (d, n, k) in all {
            s.driver.send_errors += d.send_errors;
            s.driver.unknown_peer += d.unknown_peer;
            s.driver.packets_sent += d.packets_sent;
            s.driver.send_calls += d.send_calls;
            s.driver.packets_received += d.packets_received;
            s.node.packets_dropped += n.packets_dropped;
            s.node.handshakes_rate_limited += n.handshakes_rate_limited;
            s.node.events_dropped += n.events_dropped;
            s.node.announces_relayed += n.announces_relayed;
            s.node.requests_relayed += n.requests_relayed;
            s.node.requests_answered += n.requests_answered;
            s.node.relay_queue_full += n.relay_queue_full;
            s.node.packets_relayed += n.packets_relayed;
            s.node.relay_refused += n.relay_refused;
            s.node.relay_dropped += n.relay_dropped;
            s.node.reroutes_sent += n.reroutes_sent;
            s.node.reroutes_accepted += n.reroutes_accepted;
            s.node.reroutes_done += n.reroutes_done;
            s.node.path_candidates += n.path_candidates;
            s.node.paths_validated += n.paths_validated;
            s.node.punches_received += n.punches_received;
            s.sessions += k;
        }
        Ok(s)
    }

    /// Closes every session, stops the driver threads and waits for them. Later calls on
    /// any handle fail with `NotConnected`. Also happens when the last handle is dropped.
    /// For a daemon endpoint: disconnects, and the daemon closes its sessions.
    pub fn shutdown(&self) {
        self.ep.shutdown();
    }
}

// ---------------------------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------------------------

/// A session with another node. See the module docs.
#[derive(Debug)]
pub struct Connection {
    c: Arc<ConnShared>,
}

impl Clone for Connection {
    fn clone(&self) -> Self {
        Connection::new(self.c.clone())
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.c.release();
    }
}

impl Connection {
    fn new(c: Arc<ConnShared>) -> Self {
        c.acquire();
        Connection { c }
    }

    /// The session handle (unique within the endpoint's shard).
    pub fn id(&self) -> SessionId {
        self.c.id
    }

    /// The node shard (thread) the session lives on: `0..`[`Endpoint::shards`].
    pub fn shard(&self) -> usize {
        self.c.shard
    }

    /// Who the session is with (`remote` is where its packets go now, see [`Self::path`]).
    pub fn info(&self) -> Option<ConnectionInfo> {
        let mut i = self.c.info.get().copied()?;
        if let Some(r) = self.c.lock().path.remote {
            i.remote = Some(r);
        }
        Some(i)
    }

    /// Whether the path is being repaired, how often it was, and where packets go now.
    pub fn path(&self) -> PathStatus {
        self.c.lock().path
    }

    /// Why the session ended, once it has.
    pub fn close_reason(&self) -> Option<CloseReason> {
        self.c.lock().closed
    }

    /// Opens a bidirectional stream, waiting for a free stream slot (the peer's stream credit
    /// or our own table) as a write waits for flow control.
    pub fn open_stream(&self) -> io::Result<Stream> {
        self.open_stream_inner(None, false)
    }

    /// [`Self::open_stream`] without waiting (`QuotaExceeded` while no slot is free).
    pub fn try_open_stream(&self) -> io::Result<Stream> {
        self.open_stream_inner(None, true)
    }

    /// [`Self::open_stream`] for at most `timeout` (`TimedOut`).
    pub fn open_stream_timeout(&self, timeout: Duration) -> io::Result<Stream> {
        self.open_stream_inner(deadline(Some(timeout)), false)
    }

    fn open_stream_inner(&self, deadline: Option<StdInstant>, once: bool) -> io::Result<Stream> {
        loop {
            match self.open_stream_once() {
                Err(e) if !once && e.kind() == io::ErrorKind::QuotaExceeded => {}
                r => return r,
            }
            // No slot: wait for the connection to change (a stream ending frees one), at most
            // OPEN_RETRY at a time since freeing a slot doesn't always wake us (L4).
            let wait = match deadline {
                None => OPEN_RETRY,
                Some(d) => match d.checked_duration_since(StdInstant::now()) {
                    Some(l) if !l.is_zero() => l.min(OPEN_RETRY),
                    _ => return Err(io::ErrorKind::TimedOut.into()),
                },
            };
            let st = self.c.lock();
            if let Some(r) = st.closed {
                return Err(closed_err(r));
            }
            let mut st = st;
            st.waiters += 1;
            let (mut st, _) = self
                .c
                .cond
                .wait_timeout(st, wait)
                .unwrap_or_else(PoisonError::into_inner);
            st.waiters -= 1;
        }
    }

    fn open_stream_once(&self) -> io::Result<Stream> {
        if let Some(r) = &self.c.ep.remote {
            let sid = r.open_stream(&self.c)?;
            return Ok(Stream::attach(self.c.clone(), sid));
        }
        let c = self.c.clone();
        let id = self.c.id;
        let sid = self.c.ep.call(self.c.shard, move |cx| {
            let sid = cx.d.node.open_stream(id).map_err(node_err)?;
            c.lock().streams.insert(
                sid,
                StreamState {
                    handles: 1,
                    ..StreamState::default()
                },
            );
            Ok::<_, io::Error>(sid)
        })??;
        Ok(Stream::attach(self.c.clone(), sid))
    }

    fn accept_stream_inner(
        &self,
        deadline: Option<StdInstant>,
        nonblocking: bool,
    ) -> io::Result<Stream> {
        let sid = self.c.wait(deadline, nonblocking, |st| {
            if let Some(sid) = st.incoming.pop_front() {
                if let Some(s) = st.streams.get_mut(&sid) {
                    s.handles += 1;
                }
                return Some(Ok(sid));
            }
            st.closed.map(|r| Err(closed_err(r)))
        })?;
        Ok(Stream::attach(self.c.clone(), sid))
    }

    /// Waits for a stream the peer opened.
    pub fn accept_stream(&self) -> io::Result<Stream> {
        self.accept_stream_inner(None, false)
    }

    /// [`Self::accept_stream`] without waiting (`WouldBlock`).
    pub fn try_accept_stream(&self) -> io::Result<Stream> {
        self.accept_stream_inner(None, true)
    }

    /// [`Self::accept_stream`] for at most `timeout` (`TimedOut`).
    pub fn accept_stream_timeout(&self, timeout: Duration) -> io::Result<Stream> {
        self.accept_stream_inner(deadline(Some(timeout)), false)
    }

    fn send_datagram_inner(
        &self,
        data: &[u8],
        opts: MessageOpts,
        deadline: Option<StdInstant>,
        nonblocking: bool,
    ) -> io::Result<()> {
        if data.len() > MAX_DATAGRAM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("datagram larger than {MAX_DATAGRAM} bytes"),
            ));
        }
        let c = &self.c;
        c.wait(deadline, nonblocking, |st| {
            if let Some(r) = st.closed {
                return Some(Err(closed_err(r)));
            }
            if st.dgram_out.len() >= DGRAM_OUT_CAP {
                return None;
            }
            st.dgram_out.push_back(OutMsg {
                data: data.to_vec(),
                opts,
                latest: None,
                tag: None,
            });
            c.kick(st);
            Some(Ok(()))
        })
    }

    /// Queues every datagram of `datagrams` in order (each at most [`MAX_DATAGRAM`] bytes),
    /// waiting while the send queue is full. Takes the lock once per run that fits and wakes
    /// the driver once, so it costs much less than one [`Self::send_datagram`] per datagram.
    pub fn send_datagrams(&self, datagrams: &[&[u8]]) -> io::Result<()> {
        if datagrams.iter().any(|d| d.len() > MAX_DATAGRAM) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("datagram larger than {MAX_DATAGRAM} bytes"),
            ));
        }
        let c = &self.c;
        let mut next = 0;
        c.wait(None, false, |st| {
            if let Some(r) = st.closed {
                return Some(Err(closed_err(r)));
            }
            let start = next;
            while next < datagrams.len() && st.dgram_out.len() < DGRAM_OUT_CAP {
                st.dgram_out.push_back(OutMsg {
                    data: datagrams[next].to_vec(),
                    opts: MessageOpts::default(),
                    latest: None,
                    tag: None,
                });
                next += 1;
            }
            if next > start {
                c.kick(st);
            }
            (next == datagrams.len()).then_some(Ok(()))
        })
    }

    /// Queues an unreliable datagram (at most [`MAX_DATAGRAM`] bytes), waiting while the
    /// send queue is full.
    pub fn send_datagram(&self, data: &[u8]) -> io::Result<()> {
        self.send_datagram_inner(data, MessageOpts::default(), None, false)
    }

    /// [`Self::send_datagram`] without waiting (`WouldBlock` when the queue is full).
    pub fn try_send_datagram(&self, data: &[u8]) -> io::Result<()> {
        self.send_datagram_inner(data, MessageOpts::default(), None, true)
    }

    /// [`Self::send_datagram`] with an urgency and a deadline: still queued (here or in the
    /// transport) at the deadline, it is dropped unsent (counted in
    /// [`ConnectionStats::datagrams_dropped`] or the transport's `datagrams_expired`).
    pub fn send_datagram_with(&self, data: &[u8], opts: MessageOpts) -> io::Result<()> {
        self.send_datagram_inner(data, opts, None, false)
    }

    /// [`Self::send_datagram_with`] without waiting (`WouldBlock` when the queue is full).
    pub fn try_send_datagram_with(&self, data: &[u8], opts: MessageOpts) -> io::Result<()> {
        self.send_datagram_inner(data, opts, None, true)
    }

    fn send_message_inner(
        &self,
        data: &[u8],
        opts: MessageOpts,
        deadline: Option<StdInstant>,
        nonblocking: bool,
    ) -> io::Result<()> {
        self.queue_message(data, opts, None, None, deadline, nonblocking)
    }

    fn queue_message(
        &self,
        data: &[u8],
        opts: MessageOpts,
        latest: Option<u64>,
        tag: Option<u64>,
        deadline: Option<StdInstant>,
        nonblocking: bool,
    ) -> io::Result<()> {
        no_daemon(&self.c)?;
        let c = &self.c;
        let mut data = Some(data);
        c.wait(deadline, nonblocking, |st| {
            if let Some(r) = st.closed {
                return Some(Err(closed_err(r)));
            }
            let d = data?;
            if let Some(key) = latest {
                // A queued older message with this key is replaced (not one already partly
                // handed to a daemon).
                let skip = usize::from(st.msg_tx_pos > 0);
                let before = st.msg_out.len();
                let mut freed = 0;
                let mut k = 0;
                st.msg_out.retain(|m| {
                    k += 1;
                    let drop = k > skip && m.latest == Some(key);
                    if drop {
                        freed += m.data.len();
                    }
                    !drop
                });
                st.msg_out_bytes -= freed;
                st.messages_superseded += (before - st.msg_out.len()) as u64;
            }
            if !st.msg_out.is_empty() && st.msg_out_bytes + d.len() > MSG_OUT_CAP {
                return None;
            }
            data = None;
            st.msg_out_bytes += d.len();
            st.msg_out.push_back(OutMsg {
                data: d.to_vec(),
                opts,
                latest,
                tag,
            });
            c.kick(st);
            Some(Ok(()))
        })
    }

    /// Queues `data` as one message (a unidirectional stream, delivered whole or not at all)
    /// with `opts`' urgency and deadline, waiting while the queue holds 16 MiB. Messages are
    /// handed to the transport in the order they were queued. A message larger than the
    /// peer's stream window is dropped ([`ConnectionStats::messages_failed`]).
    pub fn send_message(&self, data: &[u8], opts: MessageOpts) -> io::Result<()> {
        self.send_message_inner(data, opts, None, false)
    }

    /// [`Self::send_message`] without waiting (`WouldBlock` when the queue is full).
    pub fn try_send_message(&self, data: &[u8], opts: MessageOpts) -> io::Result<()> {
        self.send_message_inner(data, opts, None, true)
    }

    /// [`Self::send_message`] waiting at most `timeout` for room (`TimedOut`).
    pub fn send_message_timeout(
        &self,
        data: &[u8],
        opts: MessageOpts,
        timeout: Duration,
    ) -> io::Result<()> {
        self.send_message_inner(data, opts, deadline(Some(timeout)), false)
    }

    /// [`Self::try_send_message`] for "latest value only" data: an earlier message with the
    /// same `key` still queued here is replaced, and one the transport has but hasn't fully
    /// delivered is reset with `kin_net::stream::reset_code::SUPERSEDED` (the receiver gets
    /// [`Message::Dropped`] for it). A slow path then carries the newest message, not a queue
    /// of old ones. Never waits (`WouldBlock` when the queue is full of other messages).
    pub fn send_latest_message(&self, data: &[u8], opts: MessageOpts, key: u64) -> io::Result<()> {
        self.queue_message(data, opts, Some(key), Some(key), None, true)
    }

    /// [`Self::try_send_message`] with a tag, so that the message can be taken back with
    /// [`Self::discard_queued_messages`] while it is still queued here.
    pub fn try_send_tagged_message(
        &self,
        data: &[u8],
        opts: MessageOpts,
        tag: u64,
    ) -> io::Result<()> {
        self.queue_message(data, opts, None, Some(tag), None, true)
    }

    /// Drops the messages tagged `tag` that are still queued here (not those already handed to
    /// the transport, nor one partly handed to a daemon); returns how many. The peer never
    /// hears of them.
    pub fn discard_queued_messages(&self, tag: u64) -> usize {
        let mut st = self.c.lock();
        let skip = usize::from(st.msg_tx_pos > 0);
        let before = st.msg_out.len();
        let mut freed = 0;
        let mut k = 0;
        st.msg_out.retain(|m| {
            k += 1;
            let drop = k > skip && m.tag == Some(tag);
            if drop {
                freed += m.data.len();
            }
            !drop
        });
        st.msg_out_bytes -= freed;
        let n = before - st.msg_out.len();
        if n > 0 {
            // Room for senders waiting on a full queue.
            self.c.cond.notify_all();
        }
        n
    }

    /// Messages queued here and not yet handed to the transport.
    pub fn queued_messages(&self) -> usize {
        self.c.lock().msg_out.len()
    }

    fn recv_message_inner(
        &self,
        deadline: Option<StdInstant>,
        nonblocking: bool,
    ) -> io::Result<Message> {
        no_daemon(&self.c)?;
        let c = &self.c;
        c.wait(deadline, nonblocking, |st| {
            if let Some(m) = st.msg_in.pop_front() {
                if let Message::Data { data, .. } = &m {
                    st.msg_in_bytes -= data.len();
                }
                if !st.msg_pending.is_empty() || st.msg_flow.grant_due(st.msg_in_bytes, &st.msg_in)
                {
                    c.kick(st);
                }
                return Some(Ok(m));
            }
            st.closed.map(|r| Err(closed_err(r)))
        })
    }

    /// Waits for the next message from the peer: a complete one, or a notice that the peer
    /// abandoned one. Messages come in the order they completed, which can differ from the
    /// order they were sent (use the stream IDs or an application sequence number).
    pub fn recv_message(&self) -> io::Result<Message> {
        self.recv_message_inner(None, false)
    }

    /// [`Self::recv_message`] without waiting (`WouldBlock`).
    pub fn try_recv_message(&self) -> io::Result<Message> {
        self.recv_message_inner(None, true)
    }

    /// [`Self::recv_message`] for at most `timeout` (`TimedOut`).
    pub fn recv_message_timeout(&self, timeout: Duration) -> io::Result<Message> {
        self.recv_message_inner(deadline(Some(timeout)), false)
    }

    fn recv_datagram_inner(
        &self,
        buf: &mut [u8],
        deadline: Option<StdInstant>,
        nonblocking: bool,
    ) -> io::Result<usize> {
        self.c.wait(deadline, nonblocking, |st| {
            if let Some(d) = st.dgram_in.pop_front() {
                let n = d.len().min(buf.len());
                buf[..n].copy_from_slice(&d[..n]);
                return Some(Ok(n));
            }
            st.closed.map(|r| Err(closed_err(r)))
        })
    }

    /// Waits at most `timeout` for a datagram, then moves every received one (at most `max`)
    /// to the end of `out` without copying. Returns how many (`TimedOut` if none came).
    pub fn recv_datagrams_timeout(
        &self,
        out: &mut Vec<Vec<u8>>,
        max: usize,
        timeout: Duration,
    ) -> io::Result<usize> {
        self.c.wait(deadline(Some(timeout)), false, |st| {
            if !st.dgram_in.is_empty() {
                let n = st.dgram_in.len().min(max.max(1));
                out.extend(st.dgram_in.drain(..n));
                return Some(Ok(n));
            }
            st.closed.map(|r| Err(closed_err(r)))
        })
    }

    /// Waits for a datagram and copies it into `buf` (truncated if longer, like UDP).
    pub fn recv_datagram(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.recv_datagram_inner(buf, None, false)
    }

    /// [`Self::recv_datagram`] without waiting (`WouldBlock`).
    pub fn try_recv_datagram(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.recv_datagram_inner(buf, None, true)
    }

    /// [`Self::recv_datagram`] for at most `timeout` (`TimedOut`).
    pub fn recv_datagram_timeout(&self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.recv_datagram_inner(buf, deadline(Some(timeout)), false)
    }

    /// The interface the session's packets go out on now (`None` once closed, or through a
    /// daemon).
    pub fn path_iface(&self) -> io::Result<Option<IfaceId>> {
        if let Some(r) = &self.c.ep.remote {
            return r.path_iface(&self.c);
        }
        let id = self.c.id;
        self.c.ep.call(self.c.shard, move |cx| {
            cx.d.node.session_info(id).map(|i| i.iface)
        })
    }

    /// Transport counters (fails once the session is gone).
    pub fn stats(&self) -> io::Result<ConnectionStats> {
        if let Some(r) = &self.c.ep.remote {
            return r.conn_stats(&self.c);
        }
        let id = self.c.id;
        let transport = self
            .c
            .ep
            .call(self.c.shard, move |cx| cx.d.node.session_stats(id))?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "connection closed"))?;
        let st = self.c.lock();
        Ok(ConnectionStats {
            transport,
            datagrams_dropped: st.datagrams_dropped,
            messages_expired: st.messages_expired,
            messages_failed: st.messages_failed,
            messages_superseded: st.messages_superseded,
        })
    }

    /// Sends a trace probe that the `ttl`-th relay on the path answers (the far end if there are
    /// fewer), and waits up to `timeout` for the answer (`kin trace`). `None`: no answer (lost, the
    /// node answers no traces, or over its 10/s budget).
    pub fn trace(&self, ttl: u8, timeout: Duration) -> io::Result<Option<TraceHop>> {
        let end = StdInstant::now() + timeout;
        let probe = self.trace_send(ttl)?;
        loop {
            if let Some(h) = self.trace_poll(probe)? {
                return Ok(Some(h));
            }
            if StdInstant::now() >= end {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Sends a trace probe; its ID for [`Self::trace_poll`].
    pub(crate) fn trace_send(&self, ttl: u8) -> io::Result<u32> {
        if let Some(r) = &self.c.ep.remote {
            return r.trace(&self.c, ttl);
        }
        let id = self.c.id;
        self.c
            .ep
            .call(self.c.shard, move |cx| cx.d.node.trace(id, ttl))?
            .map_err(node_err)
    }

    /// The answer to probe `probe`, if it has come.
    pub(crate) fn trace_poll(&self, probe: u32) -> io::Result<Option<TraceHop>> {
        if let Some(r) = &self.c.ep.remote {
            return r.trace_reply(&self.c, probe);
        }
        self.c
            .ep
            .call(self.c.shard, move |cx| cx.d.node.trace_reply(probe))
    }

    /// Closes the session now (CLOSE with code 0): data still queued is not delivered, so
    /// finish streams and wait for the peer's confirmation first if it matters. Every handle
    /// of this connection then fails with `ConnectionAborted`.
    pub fn close(&self) -> io::Result<()> {
        self.c.request_close()
    }

    /// Waits until the session has ended (or `timeout`) and returns why.
    pub fn wait_closed(&self, timeout: Option<Duration>) -> io::Result<CloseReason> {
        self.c
            .wait(deadline(timeout), false, |st| st.closed.map(Ok))
    }

    /// An fd that becomes readable when this connection's state changed (stream data or
    /// room, a new stream, a datagram, close); see the module docs.
    #[cfg(unix)]
    pub fn ready_fd(&self) -> io::Result<RawFd> {
        self.c.ready.handle()
    }

    pub(crate) fn ready_handle(&self) -> io::Result<crate::sys::PollHandle> {
        self.c.ready.handle()
    }

    /// Resets [`Self::ready_fd`]; then retry the `try_` calls.
    pub fn clear_ready(&self) {
        self.c.ready.clear();
    }
}

// ---------------------------------------------------------------------------------------------
// Stream
// ---------------------------------------------------------------------------------------------

/// A bidirectional stream: [`Read`] + [`Write`] (also on `&Stream`). `read` returns 0 after
/// the peer finished; [`Stream::finish`] (or dropping the last handle) finishes ours.
#[derive(Debug)]
pub struct Stream {
    c: Arc<ConnShared>,
    id: u64,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    nonblocking: bool,
}

impl Drop for Stream {
    fn drop(&mut self) {
        {
            let c = &self.c;
            let mut st = c.lock();
            let mut kick = false;
            if let Some(s) = st.streams.get_mut(&self.id) {
                s.handles = s.handles.saturating_sub(1);
                if s.handles == 0 {
                    if !s.fin_requested {
                        s.fin_requested = true;
                        kick = true;
                    }
                    if !s.recv_discard {
                        s.recv_discard = true;
                        s.recv.clear();
                        kick |= s.recv_full;
                    }
                }
            }
            if kick {
                c.kick(&mut st);
            }
        }
        self.c.release();
    }
}

impl Stream {
    fn attach(c: Arc<ConnShared>, id: u64) -> Self {
        c.acquire();
        Stream {
            c,
            id,
            read_timeout: None,
            write_timeout: None,
            nonblocking: false,
        }
    }

    /// The stream ID.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// A second handle to the same stream (e.g. one thread reads, another writes). The stream
    /// is finished when the last handle is dropped.
    pub fn try_clone(&self) -> io::Result<Stream> {
        {
            let mut st = self.c.lock();
            let s = st
                .streams
                .get_mut(&self.id)
                .ok_or_else(|| stream_err(StreamError::UnknownStream))?;
            s.handles += 1;
        }
        let mut s = Stream::attach(self.c.clone(), self.id);
        s.read_timeout = self.read_timeout;
        s.write_timeout = self.write_timeout;
        s.nonblocking = self.nonblocking;
        Ok(s)
    }

    /// Timeout for `read` (`None`: block). Like `TcpStream`, a zero duration is an error.
    pub fn set_read_timeout(&mut self, t: Option<Duration>) -> io::Result<()> {
        if t == Some(Duration::ZERO) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.read_timeout = t;
        Ok(())
    }

    /// Timeout for `write` and `flush`.
    pub fn set_write_timeout(&mut self, t: Option<Duration>) -> io::Result<()> {
        if t == Some(Duration::ZERO) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.write_timeout = t;
        Ok(())
    }

    /// Sets the stream's send urgency (0 most urgent .. 7, default 3) and whether it shares
    /// its level round robin with other incremental streams (`true`, the default for opened
    /// streams) or is sent whole before later streams of the same level start.
    pub fn set_urgency(&self, urgency: u8, incremental: bool) -> io::Result<()> {
        if let Some(r) = &self.c.ep.remote {
            return r.set_urgency(self.c.id.to_raw(), self.id, urgency, incremental);
        }
        let (id, sid) = (self.c.id, self.id);
        self.c.ep.call(self.c.shard, move |cx| {
            cx.d.node
                .set_stream_urgency(id, sid, urgency, incremental)
                .map_err(node_err)
        })?
    }

    /// Non-blocking mode: `read`/`write`/`flush` return `WouldBlock` instead of waiting.
    pub fn set_nonblocking(&mut self, on: bool) {
        self.nonblocking = on;
    }

    /// Ends our direction once everything written so far is sent (FIN). Doesn't wait.
    pub fn finish(&self) -> io::Result<()> {
        let c = &self.c;
        let mut st = c.lock();
        if let Some(r) = st.closed {
            return Err(closed_err(r));
        }
        let s = st
            .streams
            .get_mut(&self.id)
            .ok_or_else(|| stream_err(StreamError::UnknownStream))?;
        if !s.fin_requested {
            s.fin_requested = true;
            c.kick(&mut st);
        }
        Ok(())
    }

    /// `Write`: [`Self::finish`]. `Read`: discard incoming data from now on (reads return 0).
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        if matches!(how, Shutdown::Read | Shutdown::Both) {
            let c = &self.c;
            let mut st = c.lock();
            if let Some(s) = st.streams.get_mut(&self.id) {
                s.recv_discard = true;
                s.recv.clear();
                if s.recv_full {
                    c.kick(&mut st);
                }
            }
        }
        if matches!(how, Shutdown::Write | Shutdown::Both) {
            self.finish()?;
        }
        Ok(())
    }

    /// Bytes received and not yet read.
    pub fn readable(&self) -> usize {
        self.c
            .lock()
            .streams
            .get(&self.id)
            .map_or(0, |s| s.recv.len())
    }

    /// Moves up to [`SLICE`] bytes out of the receive queue. `None`: nothing to report yet.
    fn pop_slice(&self, st: &mut ConnState, buf: &mut [u8]) -> Option<io::Result<usize>> {
        let Some(s) = st.streams.get_mut(&self.id) else {
            return Some(Err(stream_err(StreamError::UnknownStream)));
        };
        if s.recv_discard {
            return Some(Ok(0));
        }
        if !s.recv.is_empty() {
            let k = buf.len().min(SLICE);
            let n = s.recv.pop_into(&mut buf[..k]);
            if s.recv_full && s.recv.len() <= RECV_CAP / 2 {
                s.recv_full = false;
                self.c.kick(st);
            }
            return Some(Ok(n));
        }
        if s.recv_fin {
            return Some(Ok(0));
        }
        if let Some(e) = s.error {
            return Some(Err(stream_err(e)));
        }
        st.closed.map(|r| Err(closed_err(r)))
    }

    /// Reads in slices of at most [`SLICE`] bytes per lock hold, so the driver never waits
    /// long for the connection's mutex.
    fn read_inner(&self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min(RECV_LOWAT);
        let res = self
            .c
            .wait_data(deadline(self.read_timeout), self.nonblocking, |st| {
                if let Some(r) = self.pop_slice(st, buf) {
                    if let Some(s) = st.streams.get_mut(&self.id) {
                        s.recv_want = 0;
                        s.recv_flush_at = None;
                    }
                    return Some(r);
                }
                if let Some(s) = st.streams.get_mut(&self.id) {
                    s.recv_want = if s.recv_want == 0 {
                        want
                    } else {
                        s.recv_want.min(want)
                    };
                }
                None
            });
        if res.is_err()
            && let Some(s) = self.c.lock().streams.get_mut(&self.id)
        {
            s.recv_want = 0;
        }
        let mut n = res?;
        while n > 0 && n < buf.len() {
            let mut st = self.c.lock();
            match self.pop_slice(&mut st, &mut buf[n..]) {
                Some(Ok(k)) if k > 0 => n += k,
                _ => break,
            }
        }
        Ok(n)
    }

    /// Queues up to [`SLICE`] bytes. `None`: no room yet.
    fn push_slice(&self, st: &mut ConnState, buf: &[u8]) -> Option<io::Result<usize>> {
        if let Some(r) = st.closed {
            return Some(Err(closed_err(r)));
        }
        let Some(s) = st.streams.get_mut(&self.id) else {
            return Some(Err(stream_err(StreamError::UnknownStream)));
        };
        if let Some(e) = s.error {
            return Some(Err(stream_err(e)));
        }
        if s.fin_requested {
            return Some(Err(stream_err(StreamError::Finished)));
        }
        if s.send_full && s.send.len() > SEND_CAP / 2 {
            return None;
        }
        let room = SEND_CAP.saturating_sub(s.send.len());
        if room == 0 {
            s.send_full = true;
            return None;
        }
        s.send_full = false;
        let n = room.min(buf.len()).min(SLICE);
        s.send.push(&buf[..n]);
        if s.send.len() >= SEND_CAP {
            s.send_full = true;
        }
        self.c.kick(st);
        Some(Ok(n))
    }

    /// Writes in slices like [`Self::read_inner`]; waits only for the first one.
    fn write_inner(&self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut n = self
            .c
            .wait_data(deadline(self.write_timeout), self.nonblocking, |st| {
                self.push_slice(st, buf)
            })?;
        while n < buf.len() {
            let mut st = self.c.lock();
            match self.push_slice(&mut st, &buf[n..]) {
                Some(Ok(k)) => n += k,
                _ => break,
            }
        }
        Ok(n)
    }

    /// Waits until everything written has been handed to the transport (not acknowledged).
    fn flush_inner(&self) -> io::Result<()> {
        let id = self.id;
        self.c
            .wait_data(deadline(self.write_timeout), self.nonblocking, |st| {
                if let Some(r) = st.closed {
                    return Some(Err(closed_err(r)));
                }
                let s = st.streams.get(&id)?;
                if let Some(e) = s.error {
                    return Some(Err(stream_err(e)));
                }
                s.send.is_empty().then_some(Ok(()))
            })
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_inner(buf)
    }
}

impl Read for &Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_inner(buf)
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_inner(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_inner()
    }
}

impl Write for &Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_inner(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_inner()
    }
}

/// How often `host:port` peers are looked up again, and sooner after
/// a failed lookup.
const RESOLVE_EVERY: Duration = Duration::from_secs(300);
const RESOLVE_RETRY: Duration = Duration::from_secs(15);
/// How often the local address towards each peer is checked.
const ADDRESS_CHECK: Duration = Duration::from_secs(2);

/// The local IP the kernel would send from to each of `peers` (no packet is sent).
fn route_sources(peers: &[SocketAddr]) -> Vec<(SocketAddr, Option<std::net::IpAddr>)> {
    peers
        .iter()
        .map(|&p| {
            let ip = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
                .and_then(|s| {
                    s.connect(p)?;
                    s.local_addr()
                })
                .ok()
                .map(|a| a.ip());
            (p, ip)
        })
        .collect()
}

/// Whether this node's own address changed between two [`route_sources`] checks: some peer
/// in both is now reached from another local IP (or from one at all, or no longer).
fn address_changed(
    before: &[(SocketAddr, Option<std::net::IpAddr>)],
    now: &[(SocketAddr, Option<std::net::IpAddr>)],
) -> bool {
    now.iter()
        .any(|(p, ip)| before.iter().any(|(q, old)| p == q && old != ip))
}

/// The peer thread:
/// - looks up the interfaces' `host:port` peers at start, every [`RESOLVE_EVERY`]
///   ([`RESOLVE_RETRY`] after a failure) and when a session starts repairing its path
///   ([`EpShared::resolve_now`]), and hands the addresses to every shard;
/// - every [`ADDRESS_CHECK`], looks at which local IP reaches each UDP peer; when that
///   changes (the machine moved networks), tells every node
///   ([`kin_net::node::Node::local_address_changed`]): re-announce, repair sessions now.
///
/// Ends with the endpoint.
fn watch_peers(
    ep: &std::sync::Weak<EpShared>,
    names: &[(kin_net::node::IfaceId, String)],
    direct: Option<(kin_net::node::IfaceId, usize)>,
) {
    use std::net::ToSocketAddrs;
    let mut last: Option<Vec<(kin_net::node::IfaceId, SocketAddr)>> = None;
    let mut resolve_at = StdInstant::now();
    let mut sources: Vec<(SocketAddr, Option<std::net::IpAddr>)> = Vec::new();
    loop {
        if !names.is_empty() && StdInstant::now() >= resolve_at {
            let mut found = Vec::new();
            let mut failed = false;
            for (k, n) in names {
                // The sockets are IPv4.
                match n.to_socket_addrs() {
                    Ok(it) => {
                        let before = found.len();
                        found.extend(it.filter(SocketAddr::is_ipv4).map(|a| (*k, a)));
                        failed |= found.len() == before;
                    }
                    Err(_) => failed = true,
                }
            }
            let Some(e) = ep.upgrade() else { return };
            // A failed lookup keeps what the last one found.
            if (!failed || last.is_none()) && last.as_ref() != Some(&found) {
                let all = found.clone();
                let _ = e.call_all(move |cx| cx.d.named_peers.clone_from(&all));
                last = Some(found);
            }
            resolve_at = StdInstant::now() + if failed { RESOLVE_RETRY } else { RESOLVE_EVERY };
        }
        {
            let Some(e) = ep.upgrade() else { return };
            if e.stopped.load(Ordering::SeqCst) {
                return;
            }
            if let Ok(peers) = e.call(0, |cx| cx.d.udp_peers()) {
                let now = route_sources(&peers);
                if address_changed(&sources, &now) {
                    let _ = e.call_all(|cx| {
                        let t = cx.d.clock.now();
                        cx.d.node.local_address_changed(t);
                    });
                    // The new network may also resolve names differently.
                    resolve_at = StdInstant::now();
                }
                sources = now;
            }
            // Direct backbone links to other areas' boundaries that advertise a hint
            // (`direct-links`), as their area announces arrive.
            if let Some((iface, max)) = direct {
                let _ = e.call(0, move |cx| cx.d.open_direct_backbone_links(iface, max));
            }
        }
        let until = StdInstant::now() + ADDRESS_CHECK;
        loop {
            std::thread::sleep(Duration::from_millis(250));
            let Some(e) = ep.upgrade() else { return };
            if e.stopped.load(Ordering::SeqCst) {
                return;
            }
            if e.resolve_now.swap(false, Ordering::SeqCst) {
                resolve_at = StdInstant::now();
                break;
            }
            if StdInstant::now() >= until {
                break;
            }
        }
    }
}

#[cfg(test)]
mod peer_tests {
    use super::*;

    #[test]
    fn address_change_detection() {
        let p: SocketAddr = "10.0.0.1:4243".parse().unwrap();
        let q: SocketAddr = "10.0.0.2:4243".parse().unwrap();
        let a = Some("192.0.2.5".parse().unwrap());
        let b = Some("172.20.10.3".parse().unwrap());
        assert!(!address_changed(&[], &[(p, a)]), "first look");
        assert!(!address_changed(&[(p, a)], &[(p, a), (q, b)]), "a new peer");
        assert!(address_changed(&[(p, a)], &[(p, b)]), "moved");
        assert!(address_changed(&[(p, a)], &[(p, None)]), "lost the network");
        assert!(address_changed(&[(p, None)], &[(p, a)]), "back on one");
        assert_eq!(
            route_sources(&["127.0.0.1:9".parse().unwrap()])[0].1,
            Some("127.0.0.1".parse().unwrap())
        );
    }
}

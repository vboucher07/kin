//! The std event loop around [`StdNode`]s: the node's interfaces (UDP sockets with batched
//! I/O ([`BatchSocket`]) and TCP links, see [`crate::iface`]), the peer tables, the clock and
//! the OS RNG, on one thread or spread over several.
//!
//! ```text
//! let runner = Runner::bind(seed, port, static_peers, DriverOptions::default())?;
//! // or Runner::with_interfaces(seed, iface_configs, static_peers, opts)?
//! runner.run(|d: &mut Driver| {           // once per node thread
//!     loop {
//!         d.run_once(max_wait)?;           // timers, received packets, all transmits
//!         while let Some(e) = d.node.poll_event() { ... }
//!         // application work: stream_write / stream_read / send_datagram ...
//!     }
//! });
//! ```
//!
//! # I/O
//!
//! [`Driver::flush`] collects every packet the node has ready (up to [`TX_BATCH`] at a time)
//! and hands them to [`BatchSocket::send_batch`] in one call: consecutive packets to the same
//! address with the same length become one GSO message, and `sendmmsg` sends many messages
//! per syscall. Receiving uses `recvmmsg` with GRO. The socket is blocking (sends wait for
//! room in the send buffer) and both socket buffers are raised to
//! [`DriverOptions::socket_buffer`] (`SO_*BUFFORCE` when permitted, else capped by
//! `net.core.[rw]mem_max`), so a bulk sender's ACKs queue up in the kernel while it sends.
//! Everything falls back to plain `send_to`/`recv_from` where the kernel lacks a feature.
//!
//! # Interfaces
//!
//! An interface's index in the list is the node's [`kin_net::node::IfaceId`]. Peer IDs are
//! per interface (one [`PeerTable`] per UDP socket; a TCP interface numbers its connections),
//! and the node always sees `(iface, peer)` pairs. `Broadcast` transmits go out on every
//! interface: a UDP interface sends to its broadcast address (if any) and unicasts to its
//! static peers, a TCP interface to every connected peer. [`Driver::static_peers`] (which
//! [`crate::endpoint::Endpoint::add_peer`] extends at run time) belong to the first UDP
//! interface, the *primary* one, whose address is [`Runner::local_addr`].
//!
//! # Threads
//!
//! With one UDP interface, [`DriverOptions::threads`] = 1 runs everything on the caller's
//! thread: the [`Driver`] receives from the socket itself (the fastest path, and what a plain
//! `Runner::bind` gives). Otherwise there is one **receive thread** per UDP interface, TCP
//! threads per TCP interface (see [`crate::iface`]), and `max(1, n − 1)` **node shards**, each
//! a thread with its own [`StdNode`] (same identity) running the application closure:
//!
//! ```text
//!                     ┌─ shard 0: Node, app closure, send_batch ─┐
//!  socket ─ recv ─────┼─ shard 1: Node, app closure, send_batch ─┼──── socket (shared)
//!  (recvmmsg + GRO,   └─ ...                                     ┘
//!   PeerTable, routing by packet type / link ID)
//! ```
//!
//! - Each shard picks only local link IDs whose first byte is its index modulo the shard
//!   count ([`NodeConfig::link_id_shard`]), so the receive thread routes data packets and
//!   handshake responses by that byte alone: a session lives on one shard, its packets
//!   travel through one FIFO channel, and they are never reordered.
//! - Handshake initiations go to shard `peer ID mod shards`. The peer table hands out IDs in
//!   order, so new peers are spread round robin. That shard hands each new session to the
//!   shards in turn (unsealing a hop-sealed initiation first), remembering which got which
//!   ephemeral key, so one neighbour's sessions (one host's, or everyone's behind one relay)
//!   use every shard and a retransmitted initiation meets its stored response
//!   (`Driver::hand_off`).
//! - Announces go to every shard (so each can `connect`); only shard 0 sends broadcasts, so
//!   apps simply announce on every shard.
//! - Received packets are copied into per-shard batches that go over bounded channels and
//!   come back for reuse; a full channel stalls the receive thread, and the kernel buffer
//!   absorbs (or drops) the rest.
//! - Each shard sends its own packets on the shared socket (no send thread: with GSO and
//!   `sendmmsg` sending is a few syscalls per window, and keeping it on the node thread
//!   avoids another copy and hand-off).
//!
//! The crypto and transport work of one session runs on one shard, so one session is
//! bounded by one core; the receive thread takes the syscalls and GRO splitting off it, and
//! more sessions spread over more cores (`kin send --sessions N` splits one file over several).
//!
//! # Waking a driver
//!
//! [`Driver::waker`] returns a [`Waker`] that other threads use to make the driver's current
//! (or next) [`Driver::run_once`] return early, e.g. after queueing work for it (this is how
//! [`crate::endpoint`] hands commands to its driver threads). Single-threaded, the driver
//! waits in `ppoll` on the socket and a [`Signal`] (an `eventfd`); where that isn't
//! available it sends an empty datagram to its own socket. A shard is woken through its
//! channel from the receive thread (an empty batch).
//!
//! `Broadcast` transmits go to the limited broadcast address on the port and, unicast, to
//! every static peer (`--peer` in `rtr`), for networks where broadcast doesn't get through.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{
    self, Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError, TrySendError,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kin_crypto::util::zeroize;
use kin_net::identity::Identity;
use kin_net::node::{
    Dest, IfaceId, IfaceParams, NodeConfig, PeerId, Relayed, SessionId, StdNode,
    Transmit as NodeTransmit,
};
use kin_net::session::{LinkId, OpenShare, SealJob};
use kin_net::time::Instant;

use crate::clock::MonotonicClock;
use crate::iface::ble::BleIface;
use crate::iface::can::CanIface;
use crate::iface::discover::{self, Listener};
use crate::iface::ethernet::EthernetIface;
use crate::iface::kiss::KissIface;
use crate::iface::netkey::{MAC_LEN, NetKey};
use crate::iface::serial::SerialIface;
use crate::iface::stream::StreamIface;
use crate::iface::tcp::TcpIface;
use crate::iface::{
    Broadcast, IfaceConfig, IfaceInfo, IfaceKind, MAX_IFACES, default_cost, detect_rate,
};
use crate::rng::OsRng;
use crate::sys::{self, BatchSocket, Capabilities, RecvBuffers, Signal, Transmit};
use crate::udp::PeerTable;
use kin_net::wire::packet::{BEACON_LEN, Beacon};

/// Peers remembered by the [`PeerTable`].
const PEER_CAPACITY: usize = 1024;
/// Most packets collected from the node before one `send_batch`.
pub const TX_BATCH: usize = 64;

/// A UDP batch of at least this many packets goes to the interface's sender thread
/// ([`TxPipe`]) when more batches immediately follow, so the kernel's send work overlaps the
/// node's next batch. A lone final batch (e.g. one paced send quantum before sleeping) is sent
/// inline to avoid waking another thread for zero overlap, unless earlier batches are still
/// with the thread (preserving order).
const PIPE_MIN: usize = 16;
/// Batches with a sender thread at most (the driver waits for one back beyond this).
const PIPE_DEPTH: usize = 3;
/// A relayed packet can grow by this much (a 4-byte label replaced by an 8-byte link ID), plus
/// the hop-recovery wrapper on `arq=on` interfaces.
const RELAY_GROWTH: usize = 8 + kin_net::node::HOP_HEADER;
/// Longest wait between looks at the LAN discovery listeners.
const DISCOVERY_POLL: Duration = Duration::from_millis(200);
/// Receive slots (kernel messages) per `recv_batch`.
const RX_SLOTS: usize = 32;
/// Receive slot size without GRO.
const RX_SLOT_PLAIN: usize = 2048;
/// Received batches a shard may have queued before the receive thread waits.
const SHARD_QUEUE: usize = 8;
/// Batches a shard handles per [`Driver::run_once`] before flushing again.
const SHARD_BATCHES_PER_RUN: usize = 4;
/// How often the receive thread checks whether the shards are done.
const RECV_POLL: Duration = Duration::from_millis(50);
/// Receive coalescing: while packets keep arriving (each poll found some, less than
/// [`COALESCE_BUSY`] after the last), a UDP receive thread waits until [`COALESCE`] after its
/// last batch before polling again, so it reads more packets per wake-up and wakes its shards
/// less often (what a NIC's interrupt moderation does). Not after a batch of
/// [`COALESCE_MAX_BYTES`] or more (a high rate, GRO or a backlog: read on at once), nor for
/// sparse traffic, so a lone packet still has no delay.
const COALESCE: Duration = Duration::from_micros(100);
/// See [`COALESCE`].
const COALESCE_BUSY: Duration = Duration::from_micros(500);
/// See [`COALESCE`]: about 23 full-size packets, two send quanta at 1 Gbit/s.
const COALESCE_MAX_BYTES: usize = 32 * 1024;
/// See [`COALESCE`]: the average packet size of a batch it applies to.
const COALESCE_MIN_PACKET: usize = 1000;
/// See [`COALESCE`]: the highest arrival rate it applies to, in bytes/s (2.4 Gbit/s).
const COALESCE_MAX_RATE: u128 = 300_000_000;
/// New sessions a shard remembers handing on (`Driver::hand_off`): enough for every
/// retransmission of the recent ones.
const ASSIGNED: usize = 256;
/// Most node shards ([`NodeConfig::link_id_shard`] allows 128).
const MAX_SHARDS: usize = 128;
/// Hole punches sent per peer hint, and how far apart.
const PUNCH_SENDS: u8 = 5;
const PUNCH_INTERVAL: Duration = Duration::from_millis(200);

/// How a [`Runner`] sets up its socket and threads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DriverOptions {
    /// 1: everything on the calling thread. `n ≥ 2`: a receive thread plus `n − 1` node
    /// shards (see the module docs). Clamped to `1..=129`.
    pub threads: usize,
    /// [`Runner::bind`] only: send broadcasts to 255.255.255.255 (static peers get them either
    /// way). Configured interfaces have their own setting.
    pub broadcast: bool,
    /// Which kernel batching features to use.
    pub batch: sys::Config,
    /// Requested `SO_RCVBUF`/`SO_SNDBUF` in bytes (0 leaves the defaults).
    pub socket_buffer: usize,
    /// Prefix of the thread names: shards are `<name>-shard-<k>`, the receive thread
    /// `<name>-recv` (Linux shows the first 15 bytes).
    pub thread_name: &'static str,
}

impl Default for DriverOptions {
    /// Single-threaded, broadcast on, every kernel feature, 4 MiB socket buffers.
    fn default() -> Self {
        DriverOptions {
            threads: 1,
            broadcast: true,
            batch: sys::Config::KERNEL,
            socket_buffer: 4 << 20,
            thread_name: "kin",
        }
    }
}

/// Counters of local send failures (the network drops packets anyway, so these are not fatal).
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct DriverStats {
    /// A transmit failed locally (e.g. `ENOBUFS`, unreachable).
    pub send_errors: u64,
    /// Unicast to a peer ID no longer in the table.
    pub unknown_peer: u64,
    /// Packets passed to the socket.
    pub packets_sent: u64,
    /// `send_batch` calls.
    pub send_calls: u64,
    /// Packets handed to the node.
    pub packets_received: u64,
}

/// A running interface.
#[derive(Debug)]
pub(crate) enum Iface {
    Udp {
        socket: BatchSocket,
        /// Where broadcasts go (port included), if anywhere.
        broadcast: Option<SocketAddr>,
        /// Broadcasts are also unicast to these.
        peers: Vec<SocketAddr>,
        /// Empty datagrams to every peer this often (NAT keepalive).
        keepalive: Option<Duration>,
        /// Network key: every datagram carries its MAC.
        key: Option<NetKey>,
        /// Where beacons go (LAN discovery on), and the beacon.
        beacon: Option<(SocketAddr, [u8; BEACON_LEN])>,
        /// Bound with `SO_REUSEPORT`, so [`Runner::steer_sockets`] can give each shard a
        /// socket of its own on this port.
        steerable: bool,
    },
    Tcp(TcpIface),
    Serial(SerialIface),
    Stream(StreamIface),
    Can(CanIface),
    Ethernet(EthernetIface),
    Kiss(KissIface),
    Ble(BleIface),
}

/// The bound interfaces plus everything needed to start node threads; see the module docs.
#[derive(Debug)]
pub struct Runner {
    ifaces: Vec<Iface>,
    infos: Vec<IfaceInfo>,
    /// Index of the first UDP interface.
    primary: Option<usize>,
    seed: [u8; 32],
    /// Broadcasts are also unicast to these (on the primary UDP interface).
    pub static_peers: Vec<SocketAddr>,
    /// `host:port` peers of UDP interfaces, to resolve into [`Driver::named_peers`].
    peer_names: Vec<(IfaceId, String)>,
    opts: DriverOptions,
    clock: MonotonicClock,
    cfg: NodeConfig,
    /// Set by a receive thread when its socket fails (shards keep a sender to their own
    /// channel for waking, so they can't rely on disconnection).
    recv_dead: AtomicBool,
    /// The last echo reply: what a neighbour saw us as.
    observed: Observed,
    /// Per interface: its LAN discovery listener, if on.
    discovery: Vec<Option<Listener>>,
}

/// Echo replies, from the receive threads to every shard.
#[derive(Debug, Default)]
struct Observed {
    /// Bumped on every new reply.
    seq: AtomicU64,
    /// `(neighbour, our address as it saw it)`.
    val: Mutex<Option<(SocketAddr, SocketAddr)>>,
}

/// Encodes a socket address for the node (`ip | port`, big-endian: 6 or 18 bytes).
pub fn encode_addr(a: SocketAddr, out: &mut [u8; 18]) -> usize {
    let ip_len = match a.ip() {
        std::net::IpAddr::V4(v) => {
            out[..4].copy_from_slice(&v.octets());
            4
        }
        std::net::IpAddr::V6(v) => {
            out[..16].copy_from_slice(&v.octets());
            16
        }
    };
    out[ip_len..ip_len + 2].copy_from_slice(&a.port().to_be_bytes());
    ip_len + 2
}

/// The inverse of [`encode_addr`].
pub fn decode_addr(b: &[u8]) -> Option<SocketAddr> {
    let port = |p: &[u8]| u16::from_be_bytes([p[0], p[1]]);
    match b.len() {
        6 => {
            let ip: [u8; 4] = b[..4].try_into().ok()?;
            Some(SocketAddr::from((ip, port(&b[4..]))))
        }
        18 => {
            let ip: [u8; 16] = b[..16].try_into().ok()?;
            Some(SocketAddr::from((ip, port(&b[16..]))))
        }
        _ => None,
    }
}

/// Handles a control packet that is the driver's (an echo request or reply, Q7); returns
/// whether `p` was one. A request is answered with the sender's address, never larger
/// than the request.
fn driver_control(
    socket: &UdpSocket,
    key: Option<&NetKey>,
    src: SocketAddr,
    p: &[u8],
    observed: &Observed,
) -> bool {
    use kin_net::wire::packet::{
        CONTROL_ECHO_REPLY, CONTROL_ECHO_REQUEST, ECHO_REQUEST_LEN, control_kind, parse_echo_reply,
        write_echo_reply,
    };
    match control_kind(p) {
        Some(CONTROL_ECHO_REQUEST) => {
            if p.len() == ECHO_REQUEST_LEN {
                let mut a = [0u8; 18];
                let n = encode_addr(src, &mut a);
                let mut out = [0u8; ECHO_REQUEST_LEN];
                if let Ok(k) = write_echo_reply(&mut out, &a[..n]) {
                    let _ = send_one(socket, key, &out[..k], src);
                }
            }
            true
        }
        Some(CONTROL_ECHO_REPLY) => {
            if let Some(a) = parse_echo_reply(p).and_then(decode_addr) {
                let mut v = observed.val.lock().unwrap_or_else(|e| e.into_inner());
                if *v != Some((src, a)) {
                    *v = Some((src, a));
                    observed.seq.fetch_add(1, Ordering::SeqCst);
                }
            }
            true
        }
        _ => false,
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        zeroize(&mut self.seed);
    }
}

impl Runner {
    /// Binds `0.0.0.0:port` (0 picks a free port) for the identity with this seed: one UDP
    /// interface, broadcasting if [`DriverOptions::broadcast`]. Announce sequence numbers are
    /// based on Unix time in ms, so they keep increasing across restarts.
    pub fn bind(
        seed: [u8; 32],
        port: u16,
        static_peers: Vec<SocketAddr>,
        opts: DriverOptions,
    ) -> io::Result<Self> {
        let mut c = IfaceConfig::udp_any(port);
        if let IfaceKind::Udp { broadcast, .. } = &mut c.kind
            && !opts.broadcast
        {
            *broadcast = Broadcast::Off;
        }
        Self::with_interfaces(seed, vec![c], static_peers, opts)
    }

    /// Binds every interface in `ifaces` (in order: the index is the node's interface ID).
    /// `static_peers` go to the first UDP interface. Fails if a socket can't be bound, with
    /// the interface's name in the error.
    pub fn with_interfaces(
        seed: [u8; 32],
        ifaces: Vec<IfaceConfig>,
        static_peers: Vec<SocketAddr>,
        opts: DriverOptions,
    ) -> io::Result<Self> {
        if ifaces.is_empty() || ifaces.len() > MAX_IFACES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("1 to {MAX_IFACES} interfaces needed"),
            ));
        }
        let mut up = Vec::with_capacity(ifaces.len());
        let mut infos = Vec::with_capacity(ifaces.len());
        let mut names = Vec::new();
        let mut want_discovery = Vec::new();
        let areas = crate::iface::area_numbers(&ifaces);
        // Shards read their own sockets on a lone unkeyed UDP interface (see `steer_sockets`).
        let lone_udp = ifaces
            .iter()
            .filter(|c| matches!(c.kind, IfaceKind::Udp { .. }))
            .count()
            == 1;
        for (c, area) in ifaces.into_iter().zip(areas) {
            let named =
                |e: io::Error| io::Error::new(e.kind(), format!("interface {}: {e}", c.name));
            let key = c
                .key_file
                .as_deref()
                .map(NetKey::load)
                .transpose()
                .map_err(named)?;
            let (iface, local, kind, ip) = match &c.kind {
                IfaceKind::Udp {
                    bind,
                    broadcast,
                    peers,
                    peer_names,
                    keepalive,
                    discover,
                } => {
                    let k = up.len() as IfaceId;
                    names.extend(peer_names.iter().map(|n| (k, n.clone())));
                    let (udp, steerable) =
                        if sys::REUSEPORT_STEER && lone_udp && opts.threads >= 2 && key.is_none() {
                            bind_steerable(*bind).map_err(named)?
                        } else {
                            (UdpSocket::bind(bind).map_err(named)?, false)
                        };
                    udp.set_broadcast(true).map_err(named)?;
                    let socket = BatchSocket::with_config(udp, opts.batch);
                    if opts.socket_buffer > 0 {
                        // Best effort: a small buffer costs speed, not correctness.
                        let _ = socket.set_recv_buffer_size(opts.socket_buffer);
                        let _ = socket.set_send_buffer_size(opts.socket_buffer);
                    }
                    let local = socket.local_addr().map_err(named)?;
                    let broadcast = match broadcast {
                        Broadcast::Off => None,
                        Broadcast::Limited => Some(Ipv4Addr::BROADCAST),
                        Broadcast::To(ip) => Some(*ip),
                    }
                    .map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, local.port())));
                    let tag = discover::tag(key.as_ref());
                    let beacon = discover.map(|port| {
                        let mut b = [0u8; BEACON_LEN];
                        let _ = Beacon {
                            flags: 0,
                            port: local.port(),
                            tag,
                        }
                        .write(&mut b);
                        want_discovery.push((up.len(), bind.ip(), port, tag));
                        (discover::group(bind.ip(), port), b)
                    });
                    let iface = Iface::Udp {
                        socket,
                        broadcast,
                        peers: peers.clone(),
                        keepalive: *keepalive,
                        key,
                        beacon,
                        steerable,
                    };
                    (iface, Some(local), "udp", bind.ip())
                }
                IfaceKind::Tcp { listen, connect } => {
                    let t = TcpIface::new(*listen, connect.clone(), key, PEER_CAPACITY as u16)
                        .map_err(named)?;
                    let local = t.local_addr();
                    let ip = local.map_or(Ipv4Addr::UNSPECIFIED.into(), |a| a.ip());
                    (Iface::Tcp(t), local, "tcp", ip)
                }
                IfaceKind::Serial {
                    device,
                    baud,
                    node,
                    rs485_rts,
                } => {
                    let s = SerialIface::new(device, *baud, *node, *rs485_rts).map_err(named)?;
                    (
                        Iface::Serial(s),
                        None,
                        "serial",
                        Ipv4Addr::UNSPECIFIED.into(),
                    )
                }
                IfaceKind::Kiss(cfg) => {
                    let s = KissIface::new(cfg.clone()).map_err(named)?;
                    (Iface::Kiss(s), None, "kiss", Ipv4Addr::UNSPECIFIED.into())
                }
                IfaceKind::Ethernet(cfg) => {
                    let s = EthernetIface::new(cfg.clone()).map_err(named)?;
                    (
                        Iface::Ethernet(s),
                        None,
                        "ethernet",
                        Ipv4Addr::UNSPECIFIED.into(),
                    )
                }
                IfaceKind::Can(cfg) => {
                    let s = CanIface::new(cfg.clone()).map_err(named)?;
                    (Iface::Can(s), None, "can", Ipv4Addr::UNSPECIFIED.into())
                }
                IfaceKind::Stream { target, node } => {
                    let s = StreamIface::new(target.clone(), *node).map_err(named)?;
                    (
                        Iface::Stream(s),
                        None,
                        "stream",
                        Ipv4Addr::UNSPECIFIED.into(),
                    )
                }
                IfaceKind::Ble { addr, random, psm } => {
                    let mtu = c.mtu.unwrap_or(crate::iface::ble::DEFAULT_MTU);
                    (
                        Iface::Ble(BleIface::new(*addr, *random, *psm, mtu)),
                        None,
                        "ble",
                        Ipv4Addr::UNSPECIFIED.into(),
                    )
                }
            };
            let rate = c.rate.unwrap_or_else(|| match &c.kind {
                // 10 bits on the line per byte (start and stop bits).
                IfaceKind::Serial { baud, .. } => u64::from(*baud) * 8 / 10,
                // LE 1M PHY with L2CAP credits, in practice.
                IfaceKind::Ble { .. } => 200_000,
                IfaceKind::Stream { .. } => 10_000_000,
                IfaceKind::Can(_) => 250_000,
                IfaceKind::Kiss(_) => 1_200,
                IfaceKind::Ethernet(e) => crate::iface::link_rate(&e.dev),
                _ => detect_rate(ip),
            });
            infos.push(IfaceInfo {
                name: c.name.clone(),
                kind,
                local,
                rate,
                cost: c.cost.unwrap_or_else(|| default_cost(rate)),
                relay: c.relay,
                relay_share: c.relay_share.unwrap_or(IfaceParams::default_share(rate)),
                relay_policy: c.relay_policy,
                // Control packets (every packet, on UDP) grow by the MAC on a keyed interface.
                mtu: match (c.key_file.is_some(), &c.kind) {
                    (true, IfaceKind::Udp { .. }) => {
                        let m = c.mtu.unwrap_or(NodeConfig::new().max_packet_size as u16);
                        m - MAC_LEN as u16
                    }
                    (
                        true,
                        IfaceKind::Tcp { .. }
                        | IfaceKind::Serial { .. }
                        | IfaceKind::Stream { .. }
                        | IfaceKind::Can(_)
                        | IfaceKind::Ethernet(_)
                        | IfaceKind::Kiss(_)
                        | IfaceKind::Ble { .. },
                    ) => c.mtu.map_or(u16::MAX, |m| m - MAC_LEN as u16),
                    (false, IfaceKind::Ethernet(_)) => match &iface {
                        Iface::Ethernet(e) => c.mtu.unwrap_or(e.mtu).min(e.mtu),
                        _ => c.mtu.unwrap_or(1500),
                    },
                    (false, IfaceKind::Kiss(_)) => c.mtu.unwrap_or(crate::iface::kiss::DEFAULT_MTU),
                    (false, IfaceKind::Ble { .. }) => {
                        c.mtu.unwrap_or(crate::iface::ble::DEFAULT_MTU)
                    }
                    (false, _) => c.mtu.unwrap_or(u16::MAX),
                },
                keyed: c.key_file.is_some(),
                area,
                arq: c.arq,
            });
            up.push(iface);
        }
        // Discovery listeners, once every interface's port is known (to skip our own
        // beacons). A listener that can't join the group (no multicast route yet) leaves
        // discovery off on that interface rather than failing the node.
        let own_ports: Vec<u16> = infos
            .iter()
            .filter_map(|i| i.local.map(|a| a.port()))
            .collect();
        let mut discovery: Vec<Option<Listener>> = up.iter().map(|_| None).collect();
        for (i, ip, port, tag) in want_discovery {
            discovery[i] = Listener::open(ip, port, tag, own_ports.clone()).ok();
            if discovery[i].is_none()
                && let Iface::Udp { beacon, .. } = &mut up[i]
            {
                *beacon = None;
            }
        }
        let primary = up.iter().position(|f| matches!(f, Iface::Udp { .. }));
        let clock = MonotonicClock::new();
        let unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let mut cfg = NodeConfig::new();
        // Jumbo frames: a UDP interface with an `mtu=` above the default raises the node's
        // largest packet to it; the other UDP interfaces then keep the default explicitly.
        let default_mtu = cfg.max_packet_size as u16;
        let udp_mtu = up
            .iter()
            .zip(&infos)
            .filter(|(f, _)| matches!(f, Iface::Udp { .. }))
            .map(|(_, i)| i.mtu)
            .filter(|&m| m != u16::MAX)
            .max()
            .unwrap_or(0);
        if udp_mtu > default_mtu {
            cfg.max_packet_size = usize::from(udp_mtu);
            for (f, i) in up.iter().zip(infos.iter_mut()) {
                if matches!(f, Iface::Udp { .. }) && i.mtu == u16::MAX {
                    i.mtu = default_mtu;
                }
            }
        }
        cfg.announce_epoch = unix_ms.saturating_sub(clock.now().as_ms());
        cfg.unix_epoch_ms = cfg.announce_epoch;
        let mut opts = opts;
        opts.threads = opts.threads.clamp(1, MAX_SHARDS + 1);
        Ok(Runner {
            ifaces: up,
            infos,
            primary,
            seed,
            static_peers,
            peer_names: names,
            opts,
            clock,
            cfg,
            observed: Observed::default(),
            recv_dead: AtomicBool::new(false),
            discovery,
        })
    }

    /// The primary (first UDP) interface's bound address; else the first TCP listener's;
    /// else `0.0.0.0:0`.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        primary_addr(&self.ifaces, self.primary)
    }

    /// The interfaces, in interface-ID order.
    pub fn interfaces(&self) -> &[IfaceInfo] {
        &self.infos
    }

    /// The UDP interfaces' `host:port` peers: resolve them into [`Driver::named_peers`].
    pub fn peer_names(&self) -> &[(IfaceId, String)] {
        &self.peer_names
    }

    /// The kernel features the primary UDP socket uses (none without one).
    pub fn capabilities(&self) -> Capabilities {
        match self.primary.map(|i| &self.ifaces[i]) {
            Some(Iface::Udp { socket, .. }) => socket.capabilities(),
            _ => Capabilities::default(),
        }
    }

    /// The options in effect (`threads` clamped).
    pub fn options(&self) -> DriverOptions {
        self.opts
    }

    /// The node settings each shard starts from (`link_id_shard` is set per shard).
    pub fn node_config_mut(&mut self) -> &mut NodeConfig {
        &mut self.cfg
    }

    /// Number of node shards (threads that run the application closure).
    pub fn shards(&self) -> usize {
        self.opts.threads.saturating_sub(1).max(1)
    }

    /// Runs `f` once per node shard, each with its own [`Driver`], and returns the results
    /// in shard order. With one thread, `f` runs on the calling thread. Returns when every
    /// shard's `f` has returned; the receive thread then stops.
    pub fn run<T: Send>(&self, f: impl Fn(&mut Driver<'_>) -> T + Sync) -> Vec<T> {
        // Direct mode: one thread, one unkeyed UDP interface (keyed datagrams are checked on
        // the receive thread).
        if let (
            1,
            [
                Iface::Udp {
                    socket, key: None, ..
                },
            ],
        ) = (self.opts.threads, self.ifaces.as_slice())
        {
            let bufs = self.recv_buffers(socket);
            let io = Io::Direct {
                bufs,
                peers: PeerTable::new(PEER_CAPACITY),
            };
            let stop = AtomicBool::new(false);
            return std::thread::scope(|sc| {
                self.start_discovery(sc, &stop);
                let mut d = Driver::build(self, 0, io);
                let out = vec![f(&mut d)];
                stop.store(true, Ordering::Relaxed);
                out
            });
        }
        let shards = self.shards();
        let stop = AtomicBool::new(false);
        self.recv_dead.store(false, Ordering::Relaxed);
        // Steered: each shard reads its sessions' data packets from its own socket, waiting
        // on it and a signal that its channel's senders set.
        let mut own: Vec<Option<Own>> = match self.steer_sockets(shards) {
            Some((iface, socks)) => socks
                .into_iter()
                .map(|socket| {
                    let signal = Arc::new(Signal::new().ok()?);
                    socket.signal_wait_supported(&signal).then(|| Own {
                        iface: iface as IfaceId,
                        bufs: self.recv_buffers(&socket),
                        socket,
                        signal,
                        coalesce: Coalesce::default(),
                        ids: Vec::new(),
                    })
                })
                .collect(),
            None => Vec::new(),
        };
        if own.len() != shards || own.iter().any(Option::is_none) {
            own = (0..shards).map(|_| None).collect();
        }
        let peer_table = Arc::new(Mutex::new(PeerTable::new(PEER_CAPACITY)));
        let mut to_shard = Vec::with_capacity(shards);
        let mut from_recv = Vec::with_capacity(shards);
        for o in &own {
            let (tx, rx) = mpsc::sync_channel::<Batch>(SHARD_QUEUE);
            to_shard.push(ShardTx {
                tx,
                signal: o.as_ref().map(|o| o.signal.clone()),
            });
            from_recv.push(Some(rx));
        }
        // One buffer pool per UDP receive thread (TCP readers allocate their batches).
        let mut pools: Vec<Option<Sender<Batch>>> = Vec::with_capacity(self.ifaces.len());
        let mut pool_rx: Vec<Option<Receiver<Batch>>> = Vec::with_capacity(self.ifaces.len());
        for f in &self.ifaces {
            if matches!(f, Iface::Udp { .. }) {
                let (tx, rx) = mpsc::channel::<Batch>();
                pools.push(Some(tx));
                pool_rx.push(Some(rx));
            } else {
                pools.push(None);
                pool_rx.push(None);
            }
        }
        let opens: Vec<Arc<OpenTable>> = (0..shards).map(|_| Arc::default()).collect();
        let link_len = self.cfg.link_id_len;
        let name = self.opts.thread_name;
        std::thread::scope(|sc| {
            let stop = &stop;
            self.start_discovery(sc, stop);
            for (i, f) in self.ifaces.iter().enumerate() {
                let iface = i as IfaceId;
                match f {
                    Iface::Udp { socket, key, .. } => {
                        let to_shard = to_shard.clone();
                        let opens = opens.clone();
                        let pool = pool_rx[i].take().expect("one pool per UDP interface");
                        let bufs = self.recv_buffers(socket);
                        let peer_table = &*peer_table;
                        std::thread::Builder::new()
                            .name(format!("{name}-recv{i}"))
                            .spawn_scoped(sc, move || {
                                receive_loop(
                                    (socket, key.as_ref(), bufs),
                                    iface,
                                    stop,
                                    &self.recv_dead,
                                    to_shard,
                                    pool,
                                    peer_table,
                                    &self.observed,
                                    (&opens, link_len),
                                )
                            })
                            .expect("spawn receive thread");
                    }
                    Iface::Tcp(t) => t.start(sc, iface, &to_shard, stop, name),
                    Iface::Serial(t) => t.start(sc, iface, &to_shard, stop, name),
                    Iface::Stream(t) => t.start(sc, iface, &to_shard, stop, name),
                    Iface::Can(t) => t.start(sc, iface, &to_shard, stop, name),
                    Iface::Ethernet(t) => t.start(sc, iface, &to_shard, stop, name),
                    Iface::Kiss(t) => t.start(sc, iface, &to_shard, stop, name),
                    Iface::Ble(t) => t.start(sc, iface, &to_shard, stop, name),
                }
            }
            let f = &f;
            let handles: Vec<_> = from_recv
                .iter_mut()
                .enumerate()
                .zip(own.iter_mut())
                .map(|((k, rx), own)| {
                    let io = Io::Shard {
                        own: own.take(),
                        peer_table: peer_table.clone(),
                        rx: rx.take().expect("one receiver per shard"),
                        pools: pools.clone(),
                        peers: vec![vec![None; PEER_CAPACITY]; self.ifaces.len()],
                        wake: to_shard[k].clone(),
                        all: to_shard.clone(),
                        opens: opens[k].clone(),
                    };
                    std::thread::Builder::new()
                        .name(format!("{name}-shard-{k}"))
                        .spawn_scoped(sc, move || f(&mut Driver::build(self, k, io)))
                        .expect("spawn shard thread")
                })
                .collect();
            drop(to_shard);
            let out = handles
                .into_iter()
                .map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
                .collect();
            stop.store(true, Ordering::Relaxed);
            out // The scope joins the receive and TCP threads.
        })
    }
}

impl Runner {
    /// Receive buffers for `socket`: GRO's own size, else room for the largest packet (and
    /// its MAC on a keyed interface).
    fn recv_buffers(&self, socket: &BatchSocket) -> RecvBuffers {
        if socket.capabilities().gro {
            RecvBuffers::new(RX_SLOTS)
        } else {
            let slot = RX_SLOT_PLAIN.max(self.cfg.max_packet_size + MAC_LEN);
            RecvBuffers::with_slot_size(RX_SLOTS, slot)
        }
    }

    /// A socket per shard on the steerable UDP interface's port, and the kernel program that
    /// sends each data packet to its shard's (see `sys::attach_reuseport_steer`): the shards
    /// then read their sessions' packets themselves, without the receive thread's hand-over.
    /// `None` (the receive thread routes everything) where that isn't possible.
    fn steer_sockets(&self, shards: usize) -> Option<(usize, Vec<BatchSocket>)> {
        let (i, main) = self.ifaces.iter().enumerate().find_map(|(i, f)| match f {
            Iface::Udp {
                socket,
                steerable: true,
                ..
            } => Some((i, socket)),
            _ => None,
        })?;
        let local = main.local_addr().ok()?;
        let mut out = Vec::with_capacity(shards);
        for _ in 0..shards {
            let socket =
                BatchSocket::with_config(sys::udp_bind_reuseport(local).ok()?, self.opts.batch);
            if self.opts.socket_buffer > 0 {
                let _ = socket.set_recv_buffer_size(self.opts.socket_buffer);
            }
            out.push(socket);
        }
        sys::attach_reuseport_steer(main.socket(), u32::try_from(shards).ok()?).ok()?;
        Some((i, out))
    }

    /// One thread per discovery listener, until `stop`.
    fn start_discovery<'s>(&'s self, sc: &'s std::thread::Scope<'s, '_>, stop: &'s AtomicBool) {
        for (i, l) in self.discovery.iter().enumerate() {
            if let Some(l) = l {
                std::thread::Builder::new()
                    .name(format!("{}-disc{i}", self.opts.thread_name))
                    .spawn_scoped(sc, move || l.run(stop))
                    .expect("spawn discovery thread");
            }
        }
    }
}

/// Binds `addr` so shards can share its port ([`Runner::steer_sockets`]): first a plain bind,
/// which fails if anything holds the port (a reuseport bind would quietly split it with another
/// process of this user) and picks the port for port 0, then that port with `SO_REUSEPORT`.
/// Falls back to a plain bind (no steering) if the port was taken in between.
fn bind_steerable(addr: SocketAddr) -> io::Result<(UdpSocket, bool)> {
    let plain = UdpSocket::bind(addr)?;
    let local = plain.local_addr()?;
    drop(plain);
    match sys::udp_bind_reuseport(local) {
        Ok(s) => Ok((s, true)),
        Err(_) => Ok((UdpSocket::bind(addr)?, false)),
    }
}

/// The primary UDP address, else the first TCP listener's, else `0.0.0.0:0`.
fn primary_addr(ifaces: &[Iface], primary: Option<usize>) -> io::Result<SocketAddr> {
    if let Some(Iface::Udp { socket, .. }) = primary.map(|i| &ifaces[i]) {
        return socket.local_addr();
    }
    Ok(ifaces
        .iter()
        .find_map(|f| match f {
            Iface::Tcp(t) => t.local_addr(),
            Iface::Udp { .. }
            | Iface::Serial(_)
            | Iface::Stream(_)
            | Iface::Can(_)
            | Iface::Ethernet(_)
            | Iface::Kiss(_)
            | Iface::Ble(_) => None,
        })
        .unwrap_or(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))))
}

/// Hands a received packet to the shard(s) that handle it (see the module docs): calls
/// `deliver(k)` once per target shard out of `n`.
pub(crate) fn route(p: &[u8], peer: PeerId, n: usize, mut deliver: impl FnMut(usize)) {
    let Some(&first) = p.first() else { return };
    match (first >> 3) & 7 {
        // Announce: every shard.
        3 => (0..n).for_each(deliver),
        // Handshake initiation: by peer ID, which the tables hand out in order, so new peers
        // go round robin. That shard hands each new session on to the shards in turn
        // (`Driver::hand_off`).
        1 => deliver(usize::from(peer) % n),
        // Data, handshake response: by the first byte of our link ID.
        0 | 2 => {
            if let Some(&id) = p.get(1) {
                deliver(usize::from(id) % n);
            }
        }
        // Control: hop-sealed (kind 4) and source-path (kind 5) initiations route like
        // HandshakeInit (by peer), liveness answers go to every shard so all shards learn hop
        // keys, liveness probes go to shard 0, punches route by label.
        6 if first & 0b111 == kin_net::wire::packet::CONTROL_HOP => match p.get(1).copied() {
            Some(kin_net::node::KIND_SEALED_HOP | kin_net::path_seg::KIND_SOURCE_PATH) => {
                deliver(usize::from(peer) % n);
            }
            // Group values: shard 0 holds the joined groups.
            Some(kin_net::node::KIND_GROUP) => deliver(0),
            Some(3) => (0..n).for_each(deliver),
            Some(2) => deliver(0),
            Some(id) => deliver(usize::from(id) % n),
            None => {}
        },
        6 => {
            if let Some(&id) = p.get(1) {
                deliver(usize::from(id) % n);
            }
        }
        // Type 4 packets:
        // - Path request and KEM key request: shard 0 (relays and answers for the node).
        // - KEM key reply: every shard (only the shard with a matching pending fetch or relay
        //   entry accepts it).
        // - Fragmented PQ initiation: by peer ID, same shard as HandshakeInit.
        // - Refusals and trace probes/answers: by the first byte of our link ID.
        4 => match first & 0b111 {
            0 | kin_net::wire::packet::PATH_FLAG_KEM => deliver(0),
            kin_net::wire::packet::PATH_FLAG_KEM_REPLY => (0..n).for_each(deliver),
            kin_net::wire::packet::PATH_FLAG_FRAG => deliver(usize::from(peer) % n),
            f if f == kin_net::wire::packet::PATH_FLAG_REFUSED
                || f == kin_net::wire::packet::PATH_FLAG_TRACE
                || f == (kin_net::wire::packet::PATH_FLAG_TRACE
                    | kin_net::wire::packet::PATH_FLAG_REPLY) =>
            {
                if let Some(&id) = p.get(1) {
                    deliver(usize::from(id) % n);
                }
            }
            _ => {}
        },
        // DHT envelope (M5): shard 0, which runs the node's DHT node (a boundary) and relays
        // envelopes on the backbone.
        5 => deliver(0),
        _ => {}
    }
}

/// The receive keys of one shard's sessions by link ID, for the UDP receive threads to open
/// data packets with as they copy them. The shard replaces the
/// map when its sessions change ([`Driver::publish_opens`]) and bumps `version`.
///
/// `queued` counts the receive threads' batches in the shard's channel that the shard hasn't
/// taken yet. The receive threads open packets only while it is non-zero: then the shard is
/// behind, and moving its decryption to them pays. When the shard keeps up it is not the
/// bottleneck, and opening on the receive thread only adds work that competes with the
/// sender for cores (turning it on unconditionally costs ~6% throughput).
#[derive(Debug, Default)]
struct OpenTable {
    version: AtomicU64,
    map: Mutex<Arc<OpenMap>>,
    queued: AtomicUsize,
}

type OpenMap = HashMap<LinkId, Arc<OpenShare>>;

/// A received packet in a [`Batch`]: `(iface, source, peer, start, len, opened)` with
/// `start` and `len` into its `data`; `opened`: decrypted by the receive thread, `(packet
/// number, share ID)` for [`StdNode::handle_opened`].
type BatchPacket = (
    IfaceId,
    SocketAddr,
    PeerId,
    usize,
    usize,
    Option<(u64, u64)>,
);

/// Received packets copied for one shard.
#[derive(Debug, Default)]
pub(crate) struct Batch {
    /// Packet bytes in `data[..used]`. The buffer keeps its length across uses (a batch goes
    /// back to its receive thread), so packets are written into it, never zero-filled first.
    data: Vec<u8>,
    used: usize,
    pkts: Vec<BatchPacket>,
    /// The UDP interface whose receive thread gets the buffers back (`None`: dropped).
    origin: Option<IfaceId>,
    /// Neighbours whose link closed (a TCP connection, a BLE link): `Node::neighbour_lost`.
    lost: Vec<(IfaceId, PeerId)>,
    /// An initiation another shard handed us (`Driver::hand_off`): ours to handle.
    handed: bool,
}

impl Batch {
    /// A batch telling the shard that `peer` on `iface` is gone.
    pub(crate) fn lost(iface: IfaceId, peer: PeerId) -> Self {
        Batch {
            lost: vec![(iface, peer)],
            ..Batch::default()
        }
    }

    /// An empty batch: only wakes the shard.
    fn is_wake(&self) -> bool {
        self.pkts.is_empty() && self.lost.is_empty()
    }

    /// The next `len` bytes of the buffer, now in use.
    fn take(&mut self, len: usize) -> (usize, &mut [u8]) {
        let start = self.used;
        self.used += len;
        if self.data.len() < self.used {
            self.data.resize(self.used.max(self.data.len() * 2), 0);
        }
        (start, &mut self.data[start..start + len])
    }

    pub(crate) fn push(&mut self, iface: IfaceId, src: SocketAddr, peer: PeerId, p: &[u8]) {
        let (start, dst) = self.take(p.len());
        dst.copy_from_slice(p);
        self.pkts.push((iface, src, peer, start, p.len(), None));
    }

    /// Like [`Self::push`] for a data packet of the session `sh` belongs to: decrypted from the
    /// receive buffer straight into the batch (no copy first), or copied as it is if it doesn't
    /// open (the shard then tries, and drops it).
    fn push_opened(
        &mut self,
        iface: IfaceId,
        src: SocketAddr,
        peer: PeerId,
        p: &[u8],
        sh: &OpenShare,
    ) {
        let (start, dst) = self.take(p.len());
        let opened = sh.open_into(p, dst).ok();
        if opened.is_none() {
            dst.copy_from_slice(p);
        }
        self.pkts.push((iface, src, peer, start, p.len(), opened));
    }

    /// Like [`Self::push_opened`] for a contiguous burst of data packets belonging to `sh`:
    /// opens them in one batched AEAD call directly into `self.data`, falling back to raw copy
    /// on any packet that fails authentication.
    fn push_opened_batch(
        &mut self,
        iface: IfaceId,
        entries: &[(SocketAddr, PeerId, &[u8])],
        sh: &OpenShare,
    ) {
        if entries.len() == 1 {
            let (src, peer, p) = entries[0];
            self.push_opened(iface, src, peer, p, sh);
            return;
        }
        let total: usize = entries.iter().map(|e| e.2.len()).sum();
        let need = self.used + total;
        if self.data.len() < need {
            self.data.resize(need.max(self.data.len() * 2), 0);
        }
        let mut pkts: [&[u8]; 32] = [&[]; 32];
        let mut spans: [(usize, usize); 32] = [(0, 0); 32];
        let mut results: [Result<(u64, u64), kin_net::session::Error>; 32] =
            [const { Err(kin_net::session::Error::Decrypt) }; 32];
        let n = entries.len().min(32);
        for k in 0..n {
            let p = entries[k].2;
            let start = self.used;
            self.used += p.len();
            pkts[k] = p;
            spans[k] = (start, p.len());
        }
        sh.open_into_batch(&pkts[..n], &mut self.data, &spans[..n], &mut results[..n]);
        for k in 0..n {
            let (src, peer, p) = entries[k];
            let (start, len) = spans[k];
            let opened = results[k].ok();
            if opened.is_none() {
                self.data[start..start + len].copy_from_slice(p);
            }
            self.pkts.push((iface, src, peer, start, len, opened));
        }
    }
}

/// A UDP interface's receive thread: reads batches, maps addresses to peer IDs and routes
/// each packet to its shard (see the module docs). Ends when `stop` is set or the socket fails.
#[allow(clippy::too_many_arguments)] // Each is one thread-shared input.
fn receive_loop(
    (socket, key, mut bufs): (&BatchSocket, Option<&NetKey>, RecvBuffers),
    iface: IfaceId,
    stop: &AtomicBool,
    dead: &AtomicBool,
    to_shard: Vec<ShardTx>,
    pool: Receiver<Batch>,
    peer_table: &Mutex<PeerTable>,
    observed: &Observed,
    (opens, link_len): (&[Arc<OpenTable>], usize),
) {
    let n = to_shard.len();
    // Per shard: the version of its table and the map as of then.
    let mut keys: Vec<(u64, Arc<OpenMap>)> = (0..n).map(|_| (0, Arc::default())).collect();
    let mut pending: Vec<Option<Batch>> = (0..n).map(|_| None).collect();
    let fresh = || Batch {
        origin: Some(iface),
        ..Batch::default()
    };
    let mut coalesce = Coalesce::default();
    while !stop.load(Ordering::Relaxed) {
        coalesce.pause(COALESCE);
        if socket.recv_batch(&mut bufs, Some(RECV_POLL)).is_err() {
            dead.store(true, Ordering::SeqCst);
            for tx in &to_shard {
                let _ = tx.try_send(Batch::default()); // Wake it to see `dead`.
            }
            return;
        }
        coalesce.after(&bufs);
        let mut peers = peer_table.lock().unwrap_or_else(|e| e.into_inner());
        for ((v, map), t) in keys.iter_mut().zip(opens) {
            let now = t.version.load(Ordering::Acquire);
            if now != *v {
                *v = now;
                *map = t.map.lock().unwrap_or_else(|e| e.into_inner()).clone();
            }
        }
        // Per shard: still working on an earlier batch, so this thread opens its packets.
        let behind: Vec<bool> = opens
            .iter()
            .map(|t| t.queued.load(Ordering::Relaxed) > 0)
            .collect();
        let mut run_shard: Option<(usize, LinkId, Arc<OpenShare>)> = None;
        let mut run_entries: [(SocketAddr, PeerId, &[u8]); 32] =
            [(SocketAddr::from(([0, 0, 0, 0], 0)), 0, &[]); 32];
        let mut run_len = 0usize;
        let flush_run = |pending: &mut [Option<Batch>],
                         run_shard: &mut Option<(usize, LinkId, Arc<OpenShare>)>,
                         run_entries: &[(SocketAddr, PeerId, &[u8])],
                         run_len: &mut usize| {
            if let Some((k, _, sh)) = run_shard.take()
                && *run_len > 0
            {
                pending[k]
                    .get_or_insert_with(|| pool.try_recv().unwrap_or_else(|_| fresh()))
                    .push_opened_batch(iface, &run_entries[..*run_len], &sh);
                *run_len = 0;
            }
        };
        for (src, p) in bufs.iter() {
            let p = match key {
                _ if p.is_empty() => continue,
                // Keyed: wrong or missing MAC, dropped before anything looks at it.
                Some(k) => match k.open(p) {
                    Some(body) => body,
                    None => continue,
                },
                None => p,
            };
            if driver_control(socket.socket(), key, src, p, observed) {
                continue;
            }
            let peer = peers.id_for(src);
            // A data packet of a session whose key we have: opened here in batches (see `OpenTable`).
            if (p[0] >> 3) & 7 == 0
                && let Some(id) = p.get(1..1 + link_len)
                && let Ok(link) = LinkId::new(id)
            {
                let k = usize::from(id[0]) % n;
                if behind[k] {
                    if let Some((rk, rlink, _)) = &run_shard
                        && *rk == k
                        && *rlink == link
                        && run_len < 32
                    {
                        run_entries[run_len] = (src, peer, p);
                        run_len += 1;
                        continue;
                    }
                    if let Some(sh) = keys[k].1.get(&link) {
                        flush_run(&mut pending, &mut run_shard, &run_entries, &mut run_len);
                        run_shard = Some((k, link, sh.clone()));
                        run_entries[0] = (src, peer, p);
                        run_len = 1;
                        continue;
                    }
                }
            }
            flush_run(&mut pending, &mut run_shard, &run_entries, &mut run_len);
            route(p, peer, n, |k| {
                pending[k]
                    .get_or_insert_with(|| pool.try_recv().unwrap_or_else(|_| fresh()))
                    .push(iface, src, peer, p)
            });
        }
        flush_run(&mut pending, &mut run_shard, &run_entries, &mut run_len);
        for (k, slot) in pending.iter_mut().enumerate() {
            if let Some(b) = slot.take() {
                if b.pkts.is_empty() {
                    *slot = Some(b);
                } else {
                    // A shard that has finished dropped its receiver; its packets are moot.
                    opens[k].queued.fetch_add(1, Ordering::Relaxed);
                    if to_shard[k].send(b).is_err() {
                        opens[k].queued.fetch_sub(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }
}

/// Receive coalescing state (see [`COALESCE`]): when the last batch came in, and whether the
/// one before it was less than [`COALESCE_BUSY`] earlier.
#[derive(Debug, Default)]
struct Coalesce {
    last: Option<std::time::Instant>,
    busy: bool,
}

impl Coalesce {
    /// Before a receive: while packets keep coming, waits until [`COALESCE`] after the last
    /// batch, but no longer than `most`.
    fn pause(&self, most: Duration) {
        if self.busy
            && let Some(t) = self.last
            && let Some(left) = (t + COALESCE).checked_duration_since(std::time::Instant::now())
        {
            std::thread::sleep(left.min(most));
        }
    }

    /// After a receive that got `bufs`.
    fn after(&mut self, bufs: &RecvBuffers) {
        if bufs.is_empty() {
            self.busy = false;
            return;
        }
        let now = std::time::Instant::now();
        let bytes: usize = bufs.iter().map(|(_, p)| p.len()).sum();
        // Bulk data in (full-size packets) only: small ones are mostly ACKs, and holding
        // those back would slow the sender's control loop.
        // And not at rates where a pause could fill the socket's receive buffer.
        self.busy = bytes < COALESCE_MAX_BYTES
            && bytes >= bufs.len() * COALESCE_MIN_PACKET
            && self.last.is_some_and(|t| {
                let gap = now.duration_since(t);
                gap < COALESCE_BUSY
                    && (bytes as u128) * 1_000_000 < COALESCE_MAX_RATE * gap.as_micros()
            });
        self.last = Some(now);
    }
}

/// A shard's own socket on a steered port ([`Runner::steer_sockets`]).
#[derive(Debug)]
struct Own {
    /// The UDP interface whose port it shares.
    iface: IfaceId,
    socket: BatchSocket,
    bufs: RecvBuffers,
    /// Set by every send on the shard's channel ([`ShardTx`]): the shard waits on both.
    signal: Arc<Signal>,
    coalesce: Coalesce,
    /// The peer ID of each packet in `bufs`.
    ids: Vec<PeerId>,
}

/// A shard's input channel. A shard that also reads its own steered socket waits on that
/// socket and `signal`, so every send also sets the signal.
#[derive(Debug, Clone)]
pub(crate) struct ShardTx {
    tx: SyncSender<Batch>,
    signal: Option<Arc<Signal>>,
}

impl ShardTx {
    /// Queues `b`, waiting while the channel is full.
    pub(crate) fn send(&self, b: Batch) -> Result<(), mpsc::SendError<Batch>> {
        self.tx.send(b)?;
        self.notify();
        Ok(())
    }

    /// Queues `b` unless the channel is full.
    pub(crate) fn try_send(&self, b: Batch) -> Result<(), TrySendError<Batch>> {
        self.tx.try_send(b)?;
        self.notify();
        Ok(())
    }

    fn notify(&self) {
        if let Some(s) = &self.signal {
            s.notify();
        }
    }
}

/// Where a [`Driver`] gets its packets.
#[derive(Debug)]
enum Io {
    /// Straight from the socket (single-threaded).
    Direct { bufs: RecvBuffers, peers: PeerTable },
    /// From the receive and TCP threads.
    Shard {
        /// Its own socket, when the port is steered: its sessions' data packets.
        own: Option<Own>,
        /// The UDP receive threads' peer IDs, which packets from `own` use too.
        peer_table: Arc<Mutex<PeerTable>>,
        rx: Receiver<Batch>,
        /// Per interface: where a batch's buffers go back to (UDP receive threads).
        pools: Vec<Option<Sender<Batch>>>,
        /// Per interface: peer ID → address, learnt from received packets.
        peers: Vec<Vec<Option<SocketAddr>>>,
        /// Our own channel's sender, for [`Driver::waker`] (an empty batch wakes us).
        wake: ShardTx,
        /// Every shard's channel (ours too), to hand a new session's initiation to the shard
        /// that takes it (`Driver::hand_off`).
        all: Vec<ShardTx>,
        /// Our sessions' receive keys, for the UDP receive threads.
        opens: Arc<OpenTable>,
    },
}

/// Makes a [`Driver`]'s [`Driver::run_once`] return early; see the module docs. Cloneable
/// and usable from any thread.
#[derive(Debug, Clone)]
pub struct Waker(Arc<WakerShared>);

#[derive(Debug)]
struct WakerShared {
    /// A wake is on its way and `run_once` hasn't returned since: skip the syscall.
    pending: AtomicBool,
    how: WakeHow,
}

#[derive(Debug)]
enum WakeHow {
    /// The driver waits on the socket and this signal (Linux).
    Signal(Signal),
    /// An empty datagram to the driver's own socket (portable fallback).
    Datagram { sock: UdpSocket, to: SocketAddr },
    /// An empty batch on a shard's channel.
    Channel(ShardTx),
    /// Nothing: the woken thread waits on its command channel (the daemon client).
    Noop,
}

impl Waker {
    /// A waker that does nothing, for a thread that blocks on its command channel anyway.
    pub(crate) fn noop() -> Self {
        Waker(Arc::new(WakerShared {
            pending: AtomicBool::new(false),
            how: WakeHow::Noop,
        }))
    }

    /// Wakes the driver: its current `run_once` returns soon, or its next one doesn't wait.
    /// Calls between two `run_once` returns cost one atomic operation after the first.
    pub fn wake(&self) {
        if self.0.pending.swap(true, Ordering::SeqCst) {
            return;
        }
        match &self.0.how {
            WakeHow::Signal(s) => s.notify(),
            WakeHow::Datagram { sock, to } => {
                let _ = sock.send_to(&[], *to);
            }
            // Full: the shard has input queued and will run anyway.
            WakeHow::Channel(tx) => match tx.try_send(Batch::default()) {
                Ok(()) | Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {}
            },
            WakeHow::Noop => {}
        }
    }
}

/// One node and its I/O. Call the node's commands directly on [`Driver::node`].
#[derive(Debug)]
pub struct Driver<'a> {
    /// The node; call its commands directly.
    pub node: Box<StdNode<OsRng>>,
    /// The clock fed to the node.
    pub clock: MonotonicClock,
    /// Broadcasts are also unicast to these (on the primary UDP interface).
    pub static_peers: Vec<SocketAddr>,
    /// What the interfaces' `host:port` peers resolve to now (set by the endpoint).
    pub named_peers: Vec<(IfaceId, SocketAddr)>,
    /// When to send the next NAT keepalives (shard 0).
    next_keepalive: Option<std::time::Instant>,
    /// Peers found by LAN discovery, per interface.
    pub discovered: Vec<(IfaceId, SocketAddr)>,
    /// The listeners' sequence numbers summed when `discovered` was last copied.
    discovered_seq: u64,
    /// Direct backbone links opened from other areas' contact hints
    /// ([`Self::open_direct_backbone_links`]): UDP peers per interface.
    pub direct_peers: Vec<(IfaceId, SocketAddr)>,
    /// When shard 0 sends the next beacons.
    next_beacon: Option<std::time::Instant>,
    discovery: &'a [Option<Listener>],
    /// Send and receive counters.
    pub stats: DriverStats,
    ifaces: &'a [Iface],
    primary: Option<usize>,
    recv_dead: &'a AtomicBool,
    observed: &'a Observed,
    observed_seq: u64,
    /// Hole punches being sent: `(to, packet, sends left, next send)`.
    punches: Vec<(SocketAddr, Vec<u8>, u8, std::time::Instant)>,
    waker: Option<Waker>,
    shard: usize,
    shards: usize,
    io: Io,
    tx_buf: Vec<u8>,
    /// `(iface, to, start, len)` into `tx_buf`.
    tx_meta: Vec<(IfaceId, To, usize, usize)>,
    /// Direct mode: relayed packets in `tx_buf`, `(to, start, len)`.
    relay_out: Vec<(SocketAddr, usize, usize)>,
    /// A hop-sealed initiation, unsealed, on its way to another shard.
    handoff: Vec<u8>,
    /// Initiations we gave a shard (the start of their ephemeral key), newest last, so a
    /// retransmission goes to the same one; and the shard the next new session goes to.
    assigned: std::collections::VecDeque<([u8; 8], u8)>,
    next_shard: usize,
    /// Per interface: its sender thread, started on its first large batch (UDP without a
    /// network key only).
    pipes: Vec<Option<TxPipe>>,
    thread_name: &'static str,
    /// Per `tx_buf` slot (`max_packet_size` bytes each): the encryption the packet there
    /// still needs ([`StdNode::poll_transmit_unsealed`]), done on the sender thread for piped
    /// batches and just before sending otherwise.
    seals: Vec<Option<SealJob>>,
    /// Reusable scratch list of `(offset, len, SealJob)` passed to [`SealJob::seal_spans`] by
    /// [`Self::seal_inline`], avoiding per-flush heap allocation.
    seal_batch: Vec<(usize, usize, SealJob)>,
    /// The node's [`StdNode::sessions_version`] when its keys were last published.
    opens_version: u64,
}

/// One batch for a [`TxPipe`]: the packets in `buf`, `(to, start, len)`.
struct TxJob {
    buf: Vec<u8>,
    txs: Vec<(SocketAddr, usize, usize)>,
    /// Packets to encrypt before sending, `(start, len, job)` in `buf`.
    seals: Vec<(usize, usize, SealJob)>,
}

/// A thread that sends batches on (a duplicate of) one UDP socket, in order. The driver hands
/// over its whole batch buffer and takes a spare one, so nothing is copied.
struct TxPipe {
    to: Option<SyncSender<TxJob>>,
    back: Receiver<TxJob>,
    spare: Vec<TxJob>,
    inflight: usize,
    /// `send_errors`, `send_calls` counted by the thread, folded into [`DriverStats`].
    counts: Arc<[AtomicU64; 2]>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TxPipe {
    fn start(socket: &BatchSocket, name: String) -> io::Result<Self> {
        let sock = socket.try_clone()?;
        let (to, rx) = mpsc::sync_channel::<TxJob>(PIPE_DEPTH);
        let (back_tx, back) = mpsc::channel::<TxJob>();
        let counts: Arc<[AtomicU64; 2]> = Arc::new([AtomicU64::new(0), AtomicU64::new(0)]);
        let c = counts.clone();
        let thread = std::thread::Builder::new().name(name).spawn(move || {
            while let Ok(mut job) = rx.recv() {
                if !job.seals.is_empty() {
                    SealJob::seal_spans(&mut job.buf, &job.seals);
                    job.seals.clear();
                }
                let txs: Vec<Transmit<'_>> = job
                    .txs
                    .iter()
                    .map(|&(a, off, len)| Transmit::new(a, &job.buf[off..off + len]))
                    .collect();
                let mut st = DriverStats::default();
                send_all_udp(&sock, &txs, &mut st);
                drop(txs);
                c[0].fetch_add(st.send_errors, Ordering::Relaxed);
                c[1].fetch_add(st.send_calls, Ordering::Relaxed);
                if back_tx.send(job).is_err() {
                    break;
                }
            }
        })?;
        Ok(TxPipe {
            to: Some(to),
            back,
            spare: Vec::new(),
            inflight: 0,
            counts,
            thread: Some(thread),
        })
    }

    /// Takes back the batches the thread is done with.
    fn reclaim(&mut self) {
        while let Ok(j) = self.back.try_recv() {
            self.inflight -= 1;
            self.spare.push(j);
        }
    }

    /// Whether batches are still with the thread (later packets must follow them).
    fn busy(&mut self) -> bool {
        self.reclaim();
        self.inflight > 0
    }

    /// An empty batch whose buffer has at least `len` bytes, waiting for one back if
    /// [`PIPE_DEPTH`] are out.
    fn spare(&mut self, len: usize) -> TxJob {
        self.reclaim();
        if self.spare.is_empty()
            && self.inflight >= PIPE_DEPTH
            && let Ok(j) = self.back.recv()
        {
            self.inflight -= 1;
            self.spare.push(j);
        }
        let mut j = self.spare.pop().unwrap_or(TxJob {
            buf: Vec::new(),
            txs: Vec::with_capacity(TX_BATCH),
            seals: Vec::with_capacity(TX_BATCH),
        });
        j.txs.clear();
        j.seals.clear();
        if j.buf.len() < len {
            j.buf = vec![0u8; len];
        }
        j
    }

    fn submit(&mut self, job: TxJob, stats: &mut DriverStats) {
        stats.packets_sent += job.txs.len() as u64;
        stats.send_errors += self.counts[0].swap(0, Ordering::Relaxed);
        stats.send_calls += self.counts[1].swap(0, Ordering::Relaxed);
        if let Some(to) = &self.to
            && to.send(job).is_ok()
        {
            self.inflight += 1;
        }
    }
}

impl std::fmt::Debug for TxPipe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxPipe")
            .field("inflight", &self.inflight)
            .finish()
    }
}

impl Drop for TxPipe {
    /// Lets the thread send what it has, then stops it.
    fn drop(&mut self) {
        self.to = None;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Where a collected transmit goes.
#[derive(Debug, Clone, Copy)]
enum To {
    /// A UDP address.
    Addr(SocketAddr),
    /// A TCP peer.
    Peer(PeerId),
    /// Every TCP peer.
    All,
    /// Every TCP peer but one.
    AllExcept(Option<PeerId>),
}

// LAN broadcasts go to the bound port. A unicast peer using another
// port needs a relay reply even when it uses the same network interface.
fn note_udp_peer(
    node: &mut StdNode<OsRng>,
    link: &Iface,
    iface: IfaceId,
    peer: PeerId,
    src: SocketAddr,
) {
    if let Iface::Udp {
        broadcast: Some(to),
        ..
    } = link
    {
        node.set_peer_on_segment(iface, peer, src.port() == to.port());
    }
}

impl<'a> Driver<'a> {
    fn build(r: &'a Runner, shard: usize, io: Io) -> Self {
        let shards = r.shards();
        let mut cfg = r.cfg;
        cfg.link_id_shard = (shards as u8, shard as u8);
        // Shard 0 relays for the node: its broadcasts are the only ones sent and path requests
        // are routed to it.
        cfg.relay = shard == 0 && r.infos.iter().any(|i| i.relay);
        // Every shard forwards relayed sessions: its labels' first byte routes their packets
        // back to it, and initiations are spread over shards by peer.
        cfg.relay_sessions = r.infos.iter().any(|i| i.relay);
        // One neighbour's new sessions go to every shard in turn (`hand_off`), each shard with
        // its own handshake budget per neighbour: split it, so their sum stays the configured
        // one. (A single initiator's budget was per shard already: its sessions from different
        // addresses reached different shards.)
        if shards > 1 && cfg.handshake_hop_burst > 0 {
            cfg.handshake_hop_burst = cfg.handshake_hop_burst.div_ceil(shards as u32);
            cfg.handshake_hop_refill_ms = cfg.handshake_hop_refill_ms.saturating_mul(shards as u64);
        }
        let mut node = StdNode::new_std(Identity::from_seed(&r.seed), OsRng::new(), cfg);
        // Wall-clock time, for early data.
        if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            node.set_unix_time(r.clock.now(), d.as_millis() as u64);
        }
        for (k, (f, info)) in r.ifaces.iter().zip(&r.infos).enumerate() {
            let shared =
                matches!(f, Iface::Udp { broadcast: Some(_), peers, .. } if peers.is_empty());
            let _ = node.set_interface(k as IfaceId, {
                let mut v = IfaceParams::DEFAULT;
                v.cost = u64::from(info.cost);
                v.rate = kin_net::wire::rate::encode_floor(info.rate);
                v.relay = info.relay;
                v.shared = shared;
                v.relay_share = info.relay_share;
                v.relay_policy = info.relay_policy;
                v.mtu = info.mtu;
                v.area = info.area;
                v.arq = info.arq;
                v
            });
            // Media where every neighbour hears one frame, with or without hidden nodes.
            let bus = match f {
                Iface::Can(_) | Iface::Ethernet(_) | Iface::Kiss(_) => true,
                Iface::Serial(s) => s.is_bus(),
                Iface::Stream(s) => s.is_bus(),
                _ => false,
            };
            node.set_group_capable(k as IfaceId, shared || bus);
        }
        Driver {
            node,
            clock: r.clock,
            static_peers: r.static_peers.clone(),
            named_peers: Vec::new(),
            next_keepalive: None,
            discovered: Vec::new(),
            discovered_seq: 0,
            direct_peers: Vec::new(),
            next_beacon: None,
            discovery: &r.discovery,
            stats: DriverStats::default(),
            ifaces: &r.ifaces,
            primary: r.primary,
            recv_dead: &r.recv_dead,
            observed: &r.observed,
            observed_seq: 0,
            punches: Vec::new(),
            waker: None,
            shard,
            shards,
            io,
            tx_buf: vec![0u8; TX_BATCH * (cfg.max_packet_size + RELAY_GROWTH)],
            tx_meta: Vec::with_capacity(TX_BATCH * 2),
            relay_out: Vec::new(),
            handoff: Vec::new(),
            assigned: std::collections::VecDeque::with_capacity(ASSIGNED),
            next_shard: shard,
            pipes: r.ifaces.iter().map(|_| None).collect(),
            thread_name: r.opts.thread_name,
            seals: Vec::new(),
            seal_batch: Vec::new(),
            opens_version: 0,
        }
    }

    /// The node's current time.
    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    /// This driver's shard index (0 when single-threaded).
    pub fn shard(&self) -> usize {
        self.shard
    }

    /// Number of shards.
    pub fn shards(&self) -> usize {
        self.shards
    }

    /// The primary interface's local address (see [`Runner::local_addr`]).
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        primary_addr(self.ifaces, self.primary)
    }

    /// A [`Waker`] for this driver (created on first use; later calls return clones).
    pub fn waker(&mut self) -> io::Result<Waker> {
        if let Some(w) = &self.waker {
            return Ok(w.clone());
        }
        let how = match &self.io {
            Io::Shard { wake, .. } => WakeHow::Channel(wake.clone()),
            Io::Direct { .. } => {
                let Iface::Udp { socket, .. } = &self.ifaces[0] else {
                    unreachable!("direct mode has one UDP interface")
                };
                let sig = Signal::new()?;
                if socket.signal_wait_supported(&sig) {
                    WakeHow::Signal(sig)
                } else {
                    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
                    let to = SocketAddr::from((Ipv4Addr::LOCALHOST, socket.local_addr()?.port()));
                    WakeHow::Datagram { sock, to }
                }
            }
        };
        let w = Waker(Arc::new(WakerShared {
            pending: AtomicBool::new(false),
            how,
        }));
        self.waker = Some(w.clone());
        Ok(w)
    }

    /// The address behind an interface's peer ID (as in events and
    /// [`kin_net::node::SessionInfo`]).
    pub fn peer_addr(&self, iface: IfaceId, peer: PeerId) -> Option<SocketAddr> {
        match &self.io {
            Io::Direct { peers, .. } => (iface == 0).then(|| peers.addr_of(peer)).flatten(),
            Io::Shard { peers, .. } => peers
                .get(usize::from(iface))?
                .get(usize::from(peer))
                .copied()
                .flatten(),
        }
    }

    /// Number of interfaces (their settings are on [`Runner::interfaces`]).
    pub fn iface_count(&self) -> usize {
        self.ifaces.len()
    }

    /// Runs due timers and sends everything the node has queued, [`TX_BATCH`] packets per
    /// `send_batch`.
    pub fn flush(&mut self) -> io::Result<()> {
        let now = self.clock.now();
        if self.node.poll_timeout().is_some_and(|t| t <= now) {
            self.node.handle_timeout(now);
        }
        let slot = self.node.config().max_packet_size;
        let max = (self.tx_buf.len() / slot).min(TX_BATCH);
        let mut batch_txs = [NodeTransmit {
            iface: 0,
            dest: Dest::Broadcast,
            len: 0,
        }; TX_BATCH];
        loop {
            self.tx_meta.clear();
            self.seals.clear();
            self.seals.resize_with(max, || None);
            let n = self.node.poll_transmit_unsealed_batch(
                now,
                &mut self.tx_buf,
                slot,
                &mut batch_txs[..max],
                &mut self.seals[..max],
            );
            for (k, t) in batch_txs[..n].iter().enumerate() {
                if !self.queue_tx(t, k * slot) {
                    self.seals[k] = None;
                }
            }
            let more = n == max;
            self.send_collected(more);
            if !more {
                return Ok(());
            }
        }
    }

    /// Adds the transmit at `tx_buf[used..][..t.len]` to `tx_meta`; false if it goes nowhere.
    fn queue_tx(&mut self, t: &NodeTransmit, used: usize) -> bool {
        let ifaces = self.ifaces;
        match t.dest {
            Dest::Broadcast => {
                if self.shard != 0 {
                    return false; // Shard 0 speaks for all of them.
                }
                for (i, f) in ifaces.iter().enumerate() {
                    let k = i as IfaceId;
                    match f {
                        Iface::Udp {
                            broadcast, peers, ..
                        } => {
                            let primary = self.primary == Some(i);
                            let extra = if primary { &self.static_peers[..] } else { &[] };
                            let named = self
                                .named_peers
                                .iter()
                                .chain(&self.discovered)
                                .chain(&self.direct_peers)
                                .filter(|p| p.0 == k);
                            for &to in broadcast
                                .iter()
                                .chain(peers)
                                .chain(extra)
                                .chain(named.map(|p| &p.1))
                            {
                                self.tx_meta.push((k, To::Addr(to), used, t.len));
                            }
                        }
                        Iface::Tcp(_)
                        | Iface::Serial(_)
                        | Iface::Stream(_)
                        | Iface::Can(_)
                        | Iface::Ethernet(_)
                        | Iface::Kiss(_)
                        | Iface::Ble(_) => self.tx_meta.push((k, To::All, used, t.len)),
                    }
                }
            }
            Dest::Iface { except } => match ifaces.get(usize::from(t.iface)) {
                // A relay passing a packet on: everyone on this interface but `except`.
                Some(Iface::Udp {
                    broadcast, peers, ..
                }) => {
                    let skip = except.and_then(|p| self.peer_addr(t.iface, p));
                    let primary = self.primary == Some(usize::from(t.iface));
                    let extra = if primary { &self.static_peers[..] } else { &[] };
                    let named = self
                        .named_peers
                        .iter()
                        .chain(&self.discovered)
                        .chain(&self.direct_peers)
                        .filter(|p| p.0 == t.iface);
                    for &to in broadcast
                        .iter()
                        .chain(peers)
                        .chain(extra)
                        .chain(named.map(|p| &p.1))
                    {
                        if Some(to) != skip {
                            self.tx_meta.push((t.iface, To::Addr(to), used, t.len));
                        }
                    }
                }
                Some(
                    Iface::Tcp(_)
                    | Iface::Serial(_)
                    | Iface::Stream(_)
                    | Iface::Can(_)
                    | Iface::Ethernet(_)
                    | Iface::Kiss(_)
                    | Iface::Ble(_),
                ) => self
                    .tx_meta
                    .push((t.iface, To::AllExcept(except), used, t.len)),
                None => return false,
            },
            Dest::Unicast(id) => match ifaces.get(usize::from(t.iface)) {
                Some(Iface::Udp { .. }) => match self.peer_addr(t.iface, id) {
                    Some(to) => self.tx_meta.push((t.iface, To::Addr(to), used, t.len)),
                    None => {
                        self.stats.unknown_peer += 1;
                        return false;
                    }
                },
                Some(
                    Iface::Tcp(_)
                    | Iface::Serial(_)
                    | Iface::Stream(_)
                    | Iface::Can(_)
                    | Iface::Ethernet(_)
                    | Iface::Kiss(_)
                    | Iface::Ble(_),
                ) => self.tx_meta.push((t.iface, To::Peer(id), used, t.len)),
                None => {
                    self.stats.unknown_peer += 1;
                    return false;
                }
            },
        }
        true
    }

    /// Encrypts the packets for interface `i` that are still unsealed, in `tx_buf`.
    fn seal_inline(&mut self, i: usize, slot: usize) {
        self.seal_batch.clear();
        for &(f, _, off, len) in &self.tx_meta {
            if usize::from(f) == i
                && let Some(s) = self.seals.get_mut(off / slot).and_then(Option::take)
            {
                self.seal_batch.push((off, len, s));
            }
        }
        if !self.seal_batch.is_empty() {
            SealJob::seal_spans(&mut self.tx_buf, &self.seal_batch);
            self.seal_batch.clear();
        }
    }

    /// Sends `tx_meta` (all of it: a failing transmit is counted and skipped), one
    /// `send_batch` series per UDP interface. `more` is true when another batch follows
    /// immediately, so handing off to [`TxPipe`] overlaps sealing and `send_batch` with it.
    fn send_collected(&mut self, more: bool) {
        if self.tx_meta.is_empty() {
            return;
        }
        let ifaces = self.ifaces;
        // UDP interfaces whose batch goes to their sender thread: sent last, so the final one
        // can take `tx_buf` itself.
        let mut piped: Vec<usize> = Vec::new();
        let slot = self.node.config().max_packet_size;
        for (i, f) in ifaces.iter().enumerate() {
            let mine = |m: &&(IfaceId, To, usize, usize)| usize::from(m.0) == i;
            let to_pipe = matches!(f, Iface::Udp { key: None, .. }) && {
                let n = self
                    .tx_meta
                    .iter()
                    .filter(mine)
                    .filter(|m| matches!(m.1, To::Addr(_)))
                    .count();
                n > 0
                    && ((more && n >= PIPE_MIN) || self.pipes[i].as_mut().is_some_and(TxPipe::busy))
            };
            if to_pipe
                && self.pipes[i].is_none()
                && let Iface::Udp { socket, .. } = f
            {
                let name = format!("{}-tx{i}", self.thread_name);
                self.pipes[i] = TxPipe::start(socket, name).ok();
            }
            if to_pipe && self.pipes[i].is_some() {
                piped.push(i);
                continue;
            }
            self.seal_inline(i, slot);
            match f {
                Iface::Udp { socket, key, .. } => {
                    let txs: Vec<Transmit<'_>> = self
                        .tx_meta
                        .iter()
                        .filter(mine)
                        .filter_map(|&(_, to, off, len)| match to {
                            To::Addr(a) => Some(Transmit::new(a, &self.tx_buf[off..off + len])),
                            To::Peer(_) | To::All | To::AllExcept(_) => None,
                        })
                        .collect();
                    send_udp(socket, key.as_ref(), &txs, &mut self.stats);
                }
                Iface::Tcp(t) => {
                    for &(_, to, off, len) in self.tx_meta.iter().filter(mine) {
                        let p = &self.tx_buf[off..off + len];
                        match to {
                            To::Peer(id) => {
                                if !t.send(id, p) {
                                    self.stats.send_errors += 1;
                                }
                            }
                            To::All => t.send_all(p),
                            To::AllExcept(x) => t.send_all_except(p, x),
                            To::Addr(_) => continue,
                        }
                        self.stats.packets_sent += 1;
                    }
                }
                Iface::Serial(t) => {
                    for &(_, to, off, len) in self.tx_meta.iter().filter(mine) {
                        let p = &self.tx_buf[off..off + len];
                        match to {
                            To::Peer(id) => {
                                if !t.send(id, p) {
                                    self.stats.send_errors += 1;
                                }
                            }
                            To::All => t.send_all(p),
                            To::AllExcept(x) => t.send_all_except(p, x),
                            To::Addr(_) => continue,
                        }
                        self.stats.packets_sent += 1;
                    }
                }
                Iface::Stream(t) => {
                    for &(_, to, off, len) in self.tx_meta.iter().filter(mine) {
                        let p = &self.tx_buf[off..off + len];
                        match to {
                            To::Peer(id) => {
                                if !t.send(id, p) {
                                    self.stats.send_errors += 1;
                                }
                            }
                            To::All => t.send_all(p),
                            To::AllExcept(x) => t.send_all_except(p, x),
                            To::Addr(_) => continue,
                        }
                        self.stats.packets_sent += 1;
                    }
                }
                Iface::Can(t) => {
                    for &(_, to, off, len) in self.tx_meta.iter().filter(mine) {
                        let p = &self.tx_buf[off..off + len];
                        match to {
                            To::Peer(id) => {
                                if !t.send(id, p) {
                                    self.stats.send_errors += 1;
                                }
                            }
                            To::All => t.send_all(p),
                            To::AllExcept(x) => t.send_all_except(p, x),
                            To::Addr(_) => continue,
                        }
                        self.stats.packets_sent += 1;
                    }
                }
                Iface::Kiss(t) => {
                    for &(_, to, off, len) in self.tx_meta.iter().filter(mine) {
                        let p = &self.tx_buf[off..off + len];
                        match to {
                            To::Peer(id) => {
                                if !t.send(id, p) {
                                    self.stats.send_errors += 1;
                                }
                            }
                            To::All => t.send_all(p),
                            To::AllExcept(x) => t.send_all_except(p, x),
                            To::Addr(_) => continue,
                        }
                        self.stats.packets_sent += 1;
                    }
                }
                Iface::Ethernet(t) => {
                    for &(_, to, off, len) in self.tx_meta.iter().filter(mine) {
                        let p = &self.tx_buf[off..off + len];
                        match to {
                            To::Peer(id) => {
                                if !t.send(id, p) {
                                    self.stats.send_errors += 1;
                                }
                            }
                            To::All => t.send_all(p),
                            To::AllExcept(x) => t.send_all_except(p, x),
                            To::Addr(_) => continue,
                        }
                        self.stats.packets_sent += 1;
                    }
                }
                Iface::Ble(t) => {
                    for &(_, to, off, len) in self.tx_meta.iter().filter(mine) {
                        let p = &self.tx_buf[off..off + len];
                        match to {
                            To::Peer(id) => {
                                if !t.send(id, p) {
                                    self.stats.send_errors += 1;
                                }
                            }
                            To::All => t.send_all(p),
                            To::AllExcept(x) => t.send_all_except(p, x),
                            To::Addr(_) => continue,
                        }
                        self.stats.packets_sent += 1;
                    }
                }
            }
        }
        let last = piped.len().saturating_sub(1);
        for (k, &i) in piped.iter().enumerate() {
            let Some(pipe) = self.pipes[i].as_mut() else {
                continue;
            };
            let mut job = pipe.spare(self.tx_buf.len());
            let seal = |seals: &mut Vec<Option<SealJob>>, off: usize| {
                seals.get_mut(off / slot).and_then(Option::take)
            };
            if k == last {
                // Swap buffers: the batch leaves without a copy.
                std::mem::swap(&mut job.buf, &mut self.tx_buf);
                for &(f, to, off, len) in &self.tx_meta {
                    if let (true, To::Addr(a)) = (usize::from(f) == i, to) {
                        job.txs.push((a, off, len));
                        if let Some(s) = seal(&mut self.seals, off) {
                            job.seals.push((off, len, s));
                        }
                    }
                }
            } else {
                let mut at = 0;
                for &(f, to, off, len) in &self.tx_meta {
                    if let (true, To::Addr(a)) = (usize::from(f) == i, to) {
                        job.buf[at..at + len].copy_from_slice(&self.tx_buf[off..off + len]);
                        job.txs.push((a, at, len));
                        if let Some(s) = seal(&mut self.seals, off) {
                            job.seals.push((at, len, s));
                        }
                        at += len;
                    }
                }
            }
            pipe.submit(job, &mut self.stats);
        }
    }

    /// Hands every packet of the last `recv_batch` (direct mode) to the node.
    fn handle_direct(&mut self) -> usize {
        let Io::Direct { bufs, peers } = &mut self.io else {
            return 0;
        };
        let now = self.clock.now();
        let n = bufs.len();
        let relay = self.node.config().relay_sessions;
        let slot = self.node.config().max_packet_size + RELAY_GROWTH;
        let mut used = 0;
        self.relay_out.clear();
        if !relay {
            let mut batch = self.node.recv_batch(now);
            let (data, srcs, metas) = bufs.parts_mut();
            let mut idx = 0;
            while idx < metas.len() {
                let m = metas[idx];
                if m.len == 0 {
                    idx += 1;
                    continue; // A wake-up datagram (see `Waker`), or junk.
                }
                let from = srcs[m.msg];
                if let Iface::Udp { socket, .. } = &self.ifaces[0]
                    && driver_control(
                        socket.socket(),
                        None,
                        from,
                        &data[m.start..m.start + m.len],
                        self.observed,
                    )
                {
                    idx += 1;
                    continue;
                }
                let peer = peers.id_for(from);
                if ((data[m.start] >> 3) & 7) == 0 {
                    let mut spans = [(0usize, 0usize); 32];
                    spans[0] = (m.start, m.len);
                    let mut count = 1usize;
                    let mut end = idx + 1;
                    while end < metas.len() && count < 32 {
                        let m2 = metas[end];
                        if m2.len == 0 || srcs[m2.msg] != from || ((data[m2.start] >> 3) & 7) != 0 {
                            break;
                        }
                        spans[count] = (m2.start, m2.len);
                        count += 1;
                        end += 1;
                    }
                    if count >= 2 {
                        batch.handle_data_spans(0, peer, data, &spans[..count]);
                        idx = end;
                        continue;
                    }
                }
                batch.handle_packet(0, peer, &mut data[m.start..m.start + m.len]);
                idx += 1;
            }
            batch.finish();
            self.stats.packets_received += n as u64;
            return n;
        }
        for i in 0..n {
            let (from, data) = bufs.get_mut(i);
            if data.is_empty() {
                continue; // A wake-up datagram (see `Waker`), or junk.
            }
            if let Iface::Udp { socket, .. } = &self.ifaces[0]
                && driver_control(socket.socket(), None, from, data, self.observed)
            {
                continue;
            }
            let peer = peers.id_for(from);
            if used + slot <= self.tx_buf.len() {
                // Relayed sessions: rewrite the label into `tx_buf`, send it on below.
                match self.node.relay_packet(
                    now,
                    0,
                    peer,
                    data,
                    &mut self.tx_buf[used..used + slot],
                ) {
                    Relayed::No => {}
                    Relayed::Dropped | Relayed::Queued => continue,
                    Relayed::Send(t) => {
                        if let Dest::Unicast(p) = t.dest
                            && let Some(to) = peers.addr_of(p)
                        {
                            self.relay_out.push((to, used, t.len));
                            used += slot;
                        }
                        continue;
                    }
                }
            }
            // Data packets cannot install a route or request one.
            if (data[0] >> 3) & 7 != 0 {
                note_udp_peer(&mut self.node, &self.ifaces[0], 0, peer, from);
            }
            self.node.handle_packet(now, 0, peer, data);
        }
        self.stats.packets_received += n as u64;
        if !self.relay_out.is_empty()
            && let Iface::Udp { socket, .. } = &self.ifaces[0]
        {
            let txs: Vec<Transmit<'_>> = self
                .relay_out
                .iter()
                .map(|&(to, off, len)| Transmit::new(to, &self.tx_buf[off..off + len]))
                .collect();
            send_all_udp(socket, &txs, &mut self.stats);
        }
        n
    }

    /// Hands a batch from the receive thread to the node and returns its buffers.
    fn handle_batch(&mut self, mut b: Batch) {
        let Io::Shard { peers, .. } = &mut self.io else {
            return;
        };
        let now = self.clock.now();
        for &(iface, peer) in &b.lost {
            self.node.neighbour_lost(now, iface, peer);
        }
        for &(iface, src, peer, ..) in &b.pkts {
            if let Some(slot) = peers
                .get_mut(usize::from(iface))
                .and_then(|p| p.get_mut(usize::from(peer)))
                && *slot != Some(src)
            {
                note_udp_peer(
                    &mut self.node,
                    &self.ifaces[usize::from(iface)],
                    iface,
                    peer,
                    src,
                );
                *slot = Some(src);
            }
        }
        let relay = self.node.config().relay_sessions;
        let slot = self.node.config().max_packet_size + RELAY_GROWTH;
        let mut used = 0;
        self.tx_meta.clear();
        let batchable = !relay
            && !b.pkts.is_empty()
            && b.pkts.iter().all(|&(_, _, _, start, len, opened)| {
                opened.is_some() || (len > 0 && ((b.data[start] >> 3) & 7) == 0)
            });
        if batchable {
            let mut batch = self.node.recv_batch(now);
            let mut idx = 0;
            while idx < b.pkts.len() {
                let (iface, _, peer, start, len, opened) = b.pkts[idx];
                if let Some((pn, id)) = opened {
                    batch.handle_opened(iface, peer, &mut b.data[start..start + len], pn, id);
                    idx += 1;
                    continue;
                }
                if len > 0 && ((b.data[start] >> 3) & 7) == 0 {
                    let mut spans = [(0usize, 0usize); 32];
                    spans[0] = (start, len);
                    let mut count = 1usize;
                    let mut end = idx + 1;
                    while end < b.pkts.len() && count < 32 {
                        let (i2, _, p2, st2, ln2, op2) = b.pkts[end];
                        if i2 != iface
                            || p2 != peer
                            || op2.is_some()
                            || ln2 == 0
                            || ((b.data[st2] >> 3) & 7) != 0
                        {
                            break;
                        }
                        spans[count] = (st2, ln2);
                        count += 1;
                        end += 1;
                    }
                    if count >= 2 {
                        batch.handle_data_spans(iface, peer, &mut b.data, &spans[..count]);
                        idx = end;
                        continue;
                    }
                }
                batch.handle_packet(iface, peer, &mut b.data[start..start + len]);
                idx += 1;
            }
            batch.finish();
        } else {
            for &(iface, src, peer, start, len, opened) in &b.pkts {
                let data = &mut b.data[start..start + len];
                if let Some((pn, id)) = opened {
                    self.node.handle_opened(now, iface, peer, data, pn, id);
                    continue;
                }
                if self.shards > 1 && !b.handed && self.hand_off(iface, src, peer, data) {
                    continue;
                }
                if relay {
                    if used + slot > self.tx_buf.len() {
                        self.send_collected(true);
                        self.tx_meta.clear();
                        used = 0;
                    }
                    // Relayed sessions: rewrite the label into `tx_buf`, send it on below.
                    match self.node.relay_packet(
                        now,
                        iface,
                        peer,
                        data,
                        &mut self.tx_buf[used..used + slot],
                    ) {
                        Relayed::No => {}
                        Relayed::Dropped | Relayed::Queued => continue,
                        Relayed::Send(t) => {
                            if self.queue_tx(&t, used) {
                                used += slot;
                            }
                            continue;
                        }
                    }
                }
                self.node.handle_packet(now, iface, peer, data);
            }
        }
        if !self.tx_meta.is_empty() {
            self.send_collected(false);
            self.tx_meta.clear();
        }
        self.stats.packets_received += b.pkts.len() as u64;
        b.pkts.clear();
        b.used = 0;
        let Io::Shard { pools, .. } = &self.io else {
            return;
        };
        if let Some(Some(pool)) = b
            .origin
            .map(|o| pools.get(usize::from(o)).cloned().flatten())
        {
            let _ = pool.send(b);
        }
    }

    /// Spreads new sessions over the shards. Every initiation from one neighbour reaches the
    /// same shard (by peer ID, [`route`]); that shard gives each new one (by its ephemeral key)
    /// the next shard in turn, so one host's sessions, or everyone's behind one relay, land on
    /// different threads, and a retransmission goes where its first copy went, which holds
    /// its stored response. Returns whether `data` was handed to another shard: unsealed if it
    /// was hop-sealed, in a batch of its own that isn't returned to a pool. A full channel
    /// drops it (the initiator retransmits), so two shards never wait on each other.
    fn hand_off(&mut self, iface: IfaceId, src: SocketAddr, peer: PeerId, data: &[u8]) -> bool {
        // Only initiations — plain (type 1), fragmented (type 4, PATH_FLAG_FRAG), or hop-sealed
        // (control, kind 4): data packets pass on the first byte.
        let first = data.first().copied().unwrap_or(0);
        let init = match (first >> 3) & 7 {
            1 => true,
            4 => first & 0b111 == kin_net::wire::packet::PATH_FLAG_FRAG,
            6 => {
                first & 0b111 == kin_net::wire::packet::CONTROL_HOP
                    && data.get(1) == Some(&kin_net::node::KIND_SEALED_HOP)
            }
            _ => false,
        };
        if !init {
            return false;
        }
        if self.handoff.len() < data.len() {
            self.handoff.resize(data.len(), 0);
        }
        // A re-route belongs to a session that may be on any shard, and only the shard holding
        // it can tell (by its token): every other shard gets a copy too, and this one handles
        // it as well. Re-routes are rare (a path broke), so the copies cost little.
        if let Some(len) = self.node.reroute_init(data, &mut self.handoff) {
            if let Io::Shard { all, .. } = &self.io {
                for (k, tx) in all.iter().enumerate() {
                    if k == self.shard {
                        continue;
                    }
                    let mut b = Batch {
                        handed: true,
                        ..Batch::default()
                    };
                    b.push(iface, src, peer, &self.handoff[..len]);
                    let _ = tx.try_send(b);
                }
            }
            return false;
        }
        let Some((e, sealed)) = self.node.own_init(data, &mut self.handoff) else {
            return false;
        };
        let key: [u8; 8] = e[..8].try_into().expect("8 bytes");
        let k = match self.assigned.iter().find(|a| a.0 == key) {
            Some(&(_, k)) => usize::from(k),
            None => {
                let k = self.next_shard % self.shards;
                self.next_shard = self.next_shard.wrapping_add(1);
                if self.assigned.len() == ASSIGNED {
                    self.assigned.pop_front();
                }
                self.assigned.push_back((key, k as u8));
                k
            }
        };
        if k == self.shard {
            return false;
        }
        let p = sealed.map_or(data, |len| &self.handoff[..len]);
        if let Io::Shard { all, .. } = &self.io
            && let Some(tx) = all.get(k)
        {
            let mut b = Batch {
                handed: true,
                ..Batch::default()
            };
            b.push(iface, src, peer, p);
            let _ = tx.try_send(b);
        }
        true
    }

    /// How long to wait for packets: `max_wait`, or less if a node timer is due sooner.
    fn wait_time(&self, max_wait: Duration) -> Duration {
        let now = self.clock.now();
        let w = match self.node.poll_timeout() {
            Some(t) => max_wait.min(Duration::from_micros(t.since_us(now))),
            None => max_wait,
        };
        let now = std::time::Instant::now();
        let w = self
            .punches
            .iter()
            .fold(w, |w, p| w.min(p.3.saturating_duration_since(now)));
        let w = match self.next_keepalive {
            Some(k) => w.min(k.saturating_duration_since(now)),
            None => w,
        };
        // Look at the discovery listeners often: a new peer should be talked to within 1 s.
        if self.discovery.iter().any(Option::is_some) {
            w.min(DISCOVERY_POLL)
        } else {
            w
        }
    }

    /// Hole punching for session `id`, on its peer's PATH_HINT:
    /// sends the node's punch to the peer's public address a few times (200 ms apart) from
    /// the primary UDP interface. Returns whether it started.
    pub fn punch(&mut self, id: SessionId) -> bool {
        let Some(to) = self.node.path_hint(id).and_then(decode_addr) else {
            return false;
        };
        let mut b = [0u8; 64];
        let Some(n) = self.node.punch_packet(id, &mut b) else {
            return false;
        };
        if self.primary.is_none() || self.udp_peers().contains(&to) {
            return false; // Already a neighbour: nothing to punch.
        }
        self.punches.retain(|p| p.0 != to);
        self.punches
            .push((to, b[..n].to_vec(), PUNCH_SENDS, std::time::Instant::now()));
        true
    }

    /// Echo replies (our public address) and due hole punches.
    fn punch_work(&mut self) {
        let seq = self.observed.seq.load(Ordering::SeqCst);
        if seq != self.observed_seq {
            self.observed_seq = seq;
            let v = *self.observed.val.lock().unwrap_or_else(|e| e.into_inner());
            // Only from a neighbour we asked: anyone else could make us advertise anything.
            if let Some((from, me)) = v
                && self.udp_peers().contains(&from)
            {
                let mut a = [0u8; 18];
                let n = encode_addr(me, &mut a);
                self.node.set_public_address(self.clock.now(), &a[..n]);
            }
        }
        if self.punches.is_empty() {
            return;
        }
        let Some(Iface::Udp { socket, key, .. }) = self.primary.map(|i| &self.ifaces[i]) else {
            return;
        };
        let now = std::time::Instant::now();
        for p in &mut self.punches {
            if now >= p.3 {
                self.stats.send_calls += 1;
                self.stats.packets_sent += 1;
                if send_one(socket.socket(), key.as_ref(), &p.1, p.0).is_err() {
                    self.stats.send_errors += 1;
                }
                p.2 -= 1;
                p.3 = now + PUNCH_INTERVAL;
            }
        }
        self.punches.retain(|p| p.2 > 0);
    }

    /// Direct backbone links: for each other area whose boundary
    /// advertises an IP contact hint ([`kin_net::node::Node::area_hints`]) and isn't a peer yet,
    /// adds it as a peer of the UDP backbone interface `iface` (at most `max` such links in all)
    /// and sends our area announce at once, so both boundaries route over the link when it is
    /// cheaper than the routed backbone. A boundary calls it from time to time (config key
    /// `direct-links`). Returns how many links it opened.
    pub fn open_direct_backbone_links(&mut self, iface: IfaceId, max: usize) -> usize {
        if !matches!(self.ifaces.get(usize::from(iface)), Some(Iface::Udp { .. })) {
            return 0;
        }
        let known = self.udp_peers();
        let mut new: Vec<SocketAddr> = Vec::new();
        for (_, _, hint) in self.node.area_hints() {
            if let Some(a) = decode_addr(hint)
                && !known.contains(&a)
                && !new.contains(&a)
                && self.direct_peers.len() + new.len() < max
            {
                new.push(a);
            }
        }
        let n = new.len();
        self.direct_peers
            .extend(new.into_iter().map(|a| (iface, a)));
        if n > 0 {
            self.node.reannounce_area();
        }
        n
    }

    /// Every configured UDP peer: static, per interface, and resolved names.
    pub fn udp_peers(&self) -> Vec<SocketAddr> {
        let mut v = self.static_peers.clone();
        for f in self.ifaces {
            if let Iface::Udp { peers, .. } = f {
                v.extend(peers);
            }
        }
        v.extend(self.named_peers.iter().map(|p| p.1));
        v.extend(self.discovered.iter().map(|p| p.1));
        v.extend(self.direct_peers.iter().map(|p| p.1));
        v.sort();
        v.dedup();
        v
    }

    /// Shard 0: an echo request to every peer of each UDP interface with a keepalive, so
    /// NATs on the way keep their mappings and we learn our public
    /// address from the replies (Q7).
    fn keepalives(&mut self) {
        if self.shard != 0 {
            return;
        }
        let now = std::time::Instant::now();
        if self.next_keepalive.is_some_and(|t| now < t) {
            return;
        }
        let mut period: Option<Duration> = None;
        for (i, f) in self.ifaces.iter().enumerate() {
            let Iface::Udp {
                socket,
                peers,
                keepalive: Some(ka),
                key,
                ..
            } = f
            else {
                continue;
            };
            period = Some(period.map_or(*ka, |p| p.min(*ka)));
            let k = i as IfaceId;
            let extra = if self.primary == Some(i) {
                &self.static_peers[..]
            } else {
                &[]
            };
            let named = self.named_peers.iter().filter(|p| p.0 == k).map(|p| &p.1);
            let mut req = [0u8; kin_net::wire::packet::ECHO_REQUEST_LEN];
            let _ = kin_net::wire::packet::write_echo_request(&mut req);
            for &to in peers.iter().chain(extra).chain(named) {
                self.stats.send_calls += 1;
                self.stats.packets_sent += 1;
                if send_one(socket.socket(), key.as_ref(), &req, to).is_err() {
                    self.stats.send_errors += 1;
                }
            }
        }
        // Without any keepalive interface, look again only rarely (nothing changes them).
        self.next_keepalive = Some(now + period.unwrap_or(Duration::from_secs(3600)));
    }

    /// LAN discovery: copies the listeners' peers into
    /// `discovered` when they change (re-announcing our destinations when a peer is new), and
    /// on shard 0 sends the beacons (every 5 s ± 1 s, and at once after a new peer).
    fn discovery_work(&mut self) {
        if self.discovery.iter().all(Option::is_none) {
            return;
        }
        let seq = self
            .discovery
            .iter()
            .flatten()
            .fold(0u64, |a, l| a.wrapping_add(l.seq()));
        if seq != self.discovered_seq {
            self.discovered_seq = seq;
            let mut now_peers = Vec::new();
            for (i, l) in self.discovery.iter().enumerate() {
                if let Some(l) = l {
                    now_peers.extend(l.peers().into_iter().map(|a| (i as IfaceId, a)));
                }
            }
            let new = now_peers.iter().any(|p| !self.discovered.contains(p));
            self.discovered = now_peers;
            if new {
                self.node.reannounce(self.clock.now());
            }
        }
        if self.shard != 0 {
            return;
        }
        let now = std::time::Instant::now();
        let heard = self
            .discovery
            .iter()
            .flatten()
            .fold(false, |a, l| l.heard_new.swap(false, Ordering::SeqCst) | a);
        if !heard && self.next_beacon.is_some_and(|t| now < t) {
            return;
        }
        for f in self.ifaces {
            if let Iface::Udp {
                socket,
                beacon: Some((to, b)),
                ..
            } = f
            {
                self.stats.send_calls += 1;
                self.stats.packets_sent += 1;
                if socket.socket().send_to(b, *to).is_err() {
                    self.stats.send_errors += 1;
                }
            }
        }
        let mut r = [0u8; 4];
        kin_net::rng::Rng::fill_bytes(&mut OsRng::new(), &mut r);
        let jitter = u64::from(u32::from_le_bytes(r)) % (2 * discover::JITTER.as_millis() as u64);
        self.next_beacon =
            Some(now + discover::EVERY - discover::JITTER + Duration::from_millis(jitter));
    }

    /// One loop iteration: run timers and flush, handle the packets already received, or
    /// else wait up to `max_wait` (less if a node timer is due sooner) for some; then flush
    /// again. Returns whether any packet came.
    pub fn run_once(&mut self, max_wait: Duration) -> io::Result<bool> {
        self.flush()?;
        self.keepalives();
        self.discovery_work();
        self.punch_work();
        let wait = self.wait_time(max_wait);
        let signal = match &self.waker {
            Some(Waker(w)) => match &w.how {
                WakeHow::Signal(s) => Some(s),
                _ => None,
            },
            None => None,
        };
        let got = match &mut self.io {
            Io::Direct { bufs, .. } => {
                let Iface::Udp { socket, .. } = &self.ifaces[0] else {
                    unreachable!("direct mode has one UDP interface")
                };
                let mut n = socket.recv_batch(bufs, Some(Duration::ZERO))?;
                if n == 0 {
                    n = match signal {
                        Some(sig) => socket.recv_batch_or_signal(bufs, wait, sig)?,
                        None => socket.recv_batch(bufs, Some(wait))?,
                    };
                }
                self.handle_direct() > 0 || n > 0
            }
            Io::Shard { .. } => {
                let mut got = false;
                let mut woke = false;
                for _ in 0..SHARD_BATCHES_PER_RUN {
                    let Io::Shard { rx, .. } = &self.io else {
                        unreachable!()
                    };
                    match rx.try_recv() {
                        Ok(b) if b.is_wake() => woke = true,
                        Ok(b) => {
                            self.took(&b);
                            self.handle_batch(b);
                            got = true;
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => return Err(receiver_gone()),
                    }
                }
                if self.has_own() {
                    // Steered: our sessions' packets on our own socket, then (nothing to do)
                    // wait on it and the signal our channel's senders set.
                    got |= self.own_receive(None, wait)?;
                    if !got && !woke && self.own_receive(Some(wait), wait)? {
                        got = true;
                    }
                    let Io::Shard { rx, .. } = &self.io else {
                        unreachable!()
                    };
                    if !got {
                        match rx.try_recv() {
                            Ok(b) if b.is_wake() => {}
                            Ok(b) => {
                                self.took(&b);
                                self.handle_batch(b);
                                got = true;
                            }
                            Err(TryRecvError::Empty) => {}
                            Err(TryRecvError::Disconnected) => return Err(receiver_gone()),
                        }
                    }
                } else if !got && !woke {
                    let Io::Shard { rx, .. } = &self.io else {
                        unreachable!()
                    };
                    match rx.recv_timeout(wait) {
                        Ok(b) if b.is_wake() => {}
                        Ok(b) => {
                            self.took(&b);
                            self.handle_batch(b);
                            got = true;
                        }
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => return Err(receiver_gone()),
                    }
                }
                if self.recv_dead.load(Ordering::SeqCst) {
                    return Err(receiver_gone());
                }
                got
            }
        };
        if let Some(Waker(w)) = &self.waker {
            // Wakes from now on need a new notification; earlier ones are covered by the
            // caller looking at its work queues after this returns.
            w.pending.store(false, Ordering::SeqCst);
        }
        self.flush()?;
        self.publish_opens();
        Ok(got)
    }

    fn has_own(&self) -> bool {
        matches!(&self.io, Io::Shard { own: Some(_), .. })
    }

    /// Reads our steered socket once (`wait`: `None` doesn't block, else up to that long or
    /// until our channel's signal is set) and hands what came to the node. Returns whether
    /// packets came.
    fn own_receive(&mut self, wait: Option<Duration>, most: Duration) -> io::Result<bool> {
        let Io::Shard { own, .. } = &mut self.io else {
            return Ok(false);
        };
        let Some(mut o) = own.take() else {
            return Ok(false);
        };
        let r = match wait {
            None => {
                o.coalesce.pause(most);
                o.socket.recv_batch(&mut o.bufs, Some(Duration::ZERO))
            }
            Some(w) => o.socket.recv_batch_or_signal(&mut o.bufs, w, &o.signal),
        };
        let got = match r {
            Ok(_) => {
                o.coalesce.after(&o.bufs);
                self.handle_own(&mut o) > 0
            }
            Err(_) => false,
        };
        if let Io::Shard { own, .. } = &mut self.io {
            *own = Some(o);
        }
        r.map(|_| got)
    }

    /// Hands the packets of our steered socket's last batch to the node. A packet that isn't
    /// one of our data packets (GRO merged it with ours: several sessions on one address pair,
    /// or the socket group changed) goes where the receive thread would send it ([`route`]).
    fn handle_own(&mut self, o: &mut Own) -> usize {
        let n = o.bufs.len();
        if n == 0 {
            return 0;
        }
        let Io::Shard {
            peer_table, peers, ..
        } = &mut self.io
        else {
            return 0;
        };
        o.ids.clear();
        {
            let mut t = peer_table.lock().unwrap_or_else(|e| e.into_inner());
            for (src, _) in o.bufs.iter() {
                let id = t.id_for(src);
                if let Some(slot) = peers
                    .get_mut(usize::from(o.iface))
                    .and_then(|p| p.get_mut(usize::from(id)))
                    && *slot != Some(src)
                {
                    note_udp_peer(
                        &mut self.node,
                        &self.ifaces[usize::from(o.iface)],
                        o.iface,
                        id,
                        src,
                    );
                    *slot = Some(src);
                }
                o.ids.push(id);
            }
        }
        let ifaces = self.ifaces;
        let Iface::Udp { socket: main, .. } = &ifaces[usize::from(o.iface)] else {
            return 0;
        };
        let now = self.clock.now();
        let (iface, me, shards) = (o.iface, self.shard, self.shards);
        let relay = self.node.config().relay_sessions;
        let slot = self.node.config().max_packet_size + RELAY_GROWTH;
        let mut used = 0;
        let mut others: Vec<Option<Batch>> = Vec::new();
        let observed = self.observed;
        // Not one of our data packets: where the receive thread would have sent it.
        let mut misrouted = |src: SocketAddr, peer: PeerId, data: &[u8]| {
            if driver_control(main.socket(), None, src, data, observed) {
                return;
            }
            if others.is_empty() {
                others = (0..shards).map(|_| None).collect();
            }
            route(data, peer, shards, |k| {
                others[k]
                    .get_or_insert_with(Batch::default)
                    .push(iface, src, peer, data)
            });
        };
        let ours = |data: &[u8]| {
            (data[0] >> 3) & 7 == 0
                && data
                    .get(1)
                    .is_some_and(|&id| usize::from(id) % shards == me)
        };
        self.tx_meta.clear();
        if !relay {
            // No relaying: the node takes them in one batch (`Node::recv_batch`).
            let mut batch = self.node.recv_batch(now);
            for i in 0..n {
                let peer = o.ids[i];
                let (src, data) = o.bufs.get_mut(i);
                if data.is_empty() {
                    continue;
                }
                if ours(data) {
                    batch.handle_packet(iface, peer, data);
                } else {
                    misrouted(src, peer, data);
                }
            }
            batch.finish();
        } else {
            for i in 0..n {
                let peer = o.ids[i];
                let (src, data) = o.bufs.get_mut(i);
                if data.is_empty() {
                    continue;
                }
                if !ours(data) {
                    misrouted(src, peer, data);
                    continue;
                }
                if used + slot > self.tx_buf.len() {
                    self.send_collected(true);
                    self.tx_meta.clear();
                    used = 0;
                }
                match self.node.relay_packet(
                    now,
                    iface,
                    peer,
                    data,
                    &mut self.tx_buf[used..used + slot],
                ) {
                    Relayed::No => self.node.handle_packet(now, iface, peer, data),
                    Relayed::Dropped | Relayed::Queued => {}
                    Relayed::Send(t) => {
                        if self.queue_tx(&t, used) {
                            used += slot;
                        }
                    }
                }
            }
        }
        drop(misrouted);
        if !self.tx_meta.is_empty() {
            self.send_collected(false);
            self.tx_meta.clear();
        }
        self.stats.packets_received += n as u64;
        for (k, b) in others.into_iter().enumerate() {
            let Some(b) = b else { continue };
            if k == me {
                self.handle_batch(b);
            } else if let Io::Shard { all, .. } = &self.io
                && let Some(tx) = all.get(k)
            {
                // Full: dropped, like a hand-off (the sender retransmits); waiting could
                // deadlock two shards handing to each other.
                let _ = tx.try_send(b);
            }
        }
        n
    }

    /// Counts a receive thread's batch as taken from our channel ([`OpenTable::queued`]).
    fn took(&self, b: &Batch) {
        if b.origin.is_some()
            && let Io::Shard { opens, .. } = &self.io
        {
            opens.queued.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Gives the receive threads the keys of this shard's sessions, when they changed.
    fn publish_opens(&mut self) {
        let Io::Shard { opens, .. } = &self.io else {
            return;
        };
        let v = self.node.sessions_version();
        if v == self.opens_version {
            return;
        }
        self.opens_version = v;
        let opens = opens.clone();
        let mut map = OpenMap::new();
        self.node.open_shares(|sh| {
            map.insert(*sh.link_id(), sh);
        });
        *opens.map.lock().unwrap_or_else(|e| e.into_inner()) = Arc::new(map);
        opens.version.fetch_add(1, Ordering::Release);
    }
}

/// Sends one datagram, with its MAC on a keyed interface.
fn send_one(
    socket: &UdpSocket,
    key: Option<&NetKey>,
    p: &[u8],
    to: SocketAddr,
) -> io::Result<usize> {
    match key {
        Some(k) => {
            let mut v = Vec::with_capacity(p.len() + MAC_LEN);
            k.seal_into(p, &mut v);
            socket.send_to(&v, to)
        }
        None => socket.send_to(p, to),
    }
}

/// [`send_all_udp`], each datagram with its MAC on a keyed interface.
fn send_udp(
    socket: &BatchSocket,
    key: Option<&NetKey>,
    txs: &[Transmit<'_>],
    stats: &mut DriverStats,
) {
    let Some(k) = key else {
        return send_all_udp(socket, txs, stats);
    };
    let mut buf = Vec::with_capacity(txs.iter().map(|t| t.data.len() + MAC_LEN).sum());
    let mut spans = Vec::with_capacity(txs.len());
    for t in txs {
        let start = buf.len();
        k.seal_into(t.data, &mut buf);
        spans.push((t.dest, start, buf.len()));
    }
    let sealed: Vec<Transmit<'_>> = spans
        .iter()
        .map(|&(to, a, b)| Transmit::new(to, &buf[a..b]))
        .collect();
    send_all_udp(socket, &sealed, stats);
}

/// Sends every transmit (a failing one is counted and skipped).
fn send_all_udp(socket: &BatchSocket, txs: &[Transmit<'_>], stats: &mut DriverStats) {
    let mut sent = 0;
    while sent < txs.len() {
        stats.send_calls += 1;
        match socket.send_batch(&txs[sent..]) {
            Ok(0) => break,
            Ok(n) => sent += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                stats.send_errors += 1;
                sent += 1;
            }
        }
    }
    stats.packets_sent += txs.len() as u64;
}

fn receiver_gone() -> io::Error {
    io::Error::other("the receive thread stopped (socket error)")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A UDP interface with a jumbo `mtu=` raises the node's largest packet to it; the other
    /// UDP interface keeps the default; without one nothing changes.
    #[test]
    fn jumbo_mtu_raises_the_packet_size() {
        let runner = |text: &str| {
            let c = crate::iface::NetConfig::parse(text).unwrap();
            Runner::with_interfaces([7; 32], c.ifaces, Vec::new(), DriverOptions::default())
                .unwrap()
        };
        let r = runner(
            "iface j udp bind=127.0.0.1:0 broadcast=off mtu=8900\n\
             iface p udp bind=127.0.0.1:0 broadcast=off\n",
        );
        assert_eq!(r.cfg.max_packet_size, 8900);
        let mtus: Vec<u16> = r.interfaces().iter().map(|i| i.mtu).collect();
        assert_eq!(mtus, [8900, 1400]);
        let r = runner("iface p udp bind=127.0.0.1:0 broadcast=off\n");
        assert_eq!(r.cfg.max_packet_size, NodeConfig::new().max_packet_size);
        assert_eq!(r.interfaces()[0].mtu, u16::MAX);
    }

    #[test]
    fn tx_pipe_sends_batches_in_order() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let to = rx.local_addr().unwrap();
        let sock = BatchSocket::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        let mut pipe = TxPipe::start(&sock, "t-tx".into()).unwrap();
        let mut stats = DriverStats::default();
        for b in 0..6u32 {
            let mut job = pipe.spare(TX_BATCH * 64);
            for k in 0..20u32 {
                let off = k as usize * 64;
                let seq = b * 20 + k;
                job.buf[off..off + 4].copy_from_slice(&seq.to_le_bytes());
                job.txs.push((to, off, 40));
            }
            pipe.submit(job, &mut stats);
        }
        drop(pipe); // Sends what is queued, then stops.
        let mut buf = [0u8; 100];
        for want in 0..120u32 {
            let n = rx.recv(&mut buf).unwrap();
            assert_eq!(n, 40);
            assert_eq!(u32::from_le_bytes(buf[..4].try_into().unwrap()), want);
        }
        assert_eq!(stats.packets_sent, 120);
    }

    #[test]
    fn options_default_single_threaded() {
        let r = Runner::bind([7; 32], 0, Vec::new(), DriverOptions::default()).unwrap();
        assert_eq!(r.shards(), 1);
        let out = r.run(|d| (d.shard(), d.shards()));
        assert_eq!(out, vec![(0, 1)]);
    }

    #[test]
    fn sharded_run_returns_per_shard() {
        let opts = DriverOptions {
            threads: 4,
            ..DriverOptions::default()
        };
        let r = Runner::bind([7; 32], 0, Vec::new(), opts).unwrap();
        assert_eq!(r.shards(), 3);
        let out = r.run(|d| {
            d.run_once(Duration::from_millis(1)).unwrap();
            d.shard()
        });
        assert_eq!(out, vec![0, 1, 2]);
    }

    #[test]
    fn route_by_type() {
        let to = |p: &[u8], peer| {
            let mut v = Vec::new();
            route(p, peer, 4, |k| v.push(k));
            v
        };
        assert_eq!(to(&[3 << 3, 0], 1), vec![0, 1, 2, 3]); // announce
        assert_eq!(to(&[4 << 3, 0], 1), vec![0]); // path request
        assert_eq!(to(&[(4 << 3) | 1, 6, 0], 1), vec![2]); // path refused: by label
        assert_eq!(to(&[2 << 3, 7], 1), vec![3]); // response: by label
        assert_eq!(to(&[0, 9], 1), vec![1]); // data: by label
        assert_eq!(to(&[1 << 3], 5), vec![1]); // initiation: by peer
        assert_eq!(to(&[(6 << 3) | 2, 6], 1), vec![2]); // punch: by label
        assert_eq!(to(&[(6 << 3) | 7, 4, 0], 5), vec![1]); // hop-sealed init: by peer
        assert_eq!(to(&[(6 << 3) | 7, 3, 0], 1), vec![0, 1, 2, 3]); // liveness answer: all shards
        assert_eq!(to(&[(6 << 3) | 7, 2, 0], 1), vec![0]); // liveness probe: shard 0
        assert_eq!(to(&[(4 << 3) | 2, 6, 0], 1), vec![2]); // trace probe: by label
        assert_eq!(to(&[(4 << 3) | 6, 7, 0], 1), vec![3]); // trace answer: by label
        assert_eq!(to(&[(4 << 3) | 3, 0], 1), vec![0]); // KEM request: shard 0
        assert_eq!(to(&[(4 << 3) | 7, 9], 1), vec![0, 1, 2, 3]); // KEM reply: all shards
        assert_eq!(to(&[(4 << 3) | 5, 0], 5), vec![1]); // PQ frag: by peer
        assert_eq!(to(&[5 << 3, 1], 1), vec![0]); // DHT envelope: shard 0
        assert!(to(&[7 << 3, 1], 1).is_empty());
    }
}

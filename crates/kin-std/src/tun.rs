//! IPv6 over Kin TUN bridge.
//!
//! Each node registers the [`SERVICE_IP`] (`"kin.ip"`) destination and derives a unique-local
//! IPv6 address (`fd00::/8`) from its first 15 address bytes (`[0xfd, addr[0], ..., addr[14]]`).
//! Raw IPv6 packets read from a Linux TUN device are carried as unreliable Kin datagrams
//! over one lazily opened session per peer IPv6 address, closed automatically after an idle
//! period.

use std::collections::{HashMap, VecDeque};
#[cfg(unix)]
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::Ipv6Addr;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use kin_net::identity::{Address, NameHash, PublicKey};
use kin_net::node::SessionId;

use crate::endpoint::{Connection, Endpoint};
use crate::sys;
#[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
use crate::tun_offload;

/// Kin destination name for IPv6-over-Kin peers.
pub const SERVICE_IP: &str = "kin.ip";

/// Minimum RFC 8200 IPv6 MTU (and default TUN MTU). Leaves 67 bytes of headroom in Kin's
/// 1 350-byte default payload for piggybacked ACKs and control frames.
pub const DEFAULT_MTU: u16 = 1280;

/// Largest IPv6 packet that fits in one default Kin datagram (`1350 - 3` bytes for the
/// `DATAGRAM_LEN` frame header).
pub const MAX_MTU: u16 = 1347;

/// Default idle timeout before closing an unused peer session.
pub const DEFAULT_IDLE: Duration = Duration::from_secs(120);

/// Two sessions to one peer installed within this long of each other were opened at once (each
/// end connected to the other): both ends keep the same one.
const RACE_WINDOW: Duration = Duration::from_secs(2);

/// Maximum packets buffered per peer while its 1-RTT session handshake is in flight.
const CONNECT_QUEUE_MAX: usize = 32;

/// Minimum interval between refreshing the announce table on an IPv6 lookup miss.
const REFRESH_COOLDOWN: Duration = Duration::from_millis(250);

/// Derives the unique-local IPv6 address (`fd00::/8`) for a `"kin.ip"` destination [`Address`]:
/// `fd` followed by the first 15 bytes (120 bits) of the address.
pub fn ipv6_for_address(addr: &Address) -> Ipv6Addr {
    let mut b = [0u8; 16];
    b[0] = 0xfd;
    b[1..16].copy_from_slice(&addr.0[..15]);
    Ipv6Addr::from(b)
}

/// Derives the unique-local IPv6 address for the identity holding `pk` (its `"kin.ip"`
/// destination).
pub fn ipv6_for_key(pk: &PublicKey) -> Ipv6Addr {
    ipv6_for_address(&Address::derive(pk, &NameHash::of(SERVICE_IP)))
}

/// True if `ip` is in the Kin unique-local prefix `fd00::/8`.
pub fn is_kin_ipv6(ip: Ipv6Addr) -> bool {
    ip.octets()[0] == 0xfd
}

/// Parses the source and destination addresses of a raw IPv6 packet. Returns `None` if `pkt`
/// is not IPv6 (version != 6), shorter than the 40-byte fixed header, or shorter than the
/// payload length declared in the header.
pub fn parse_ipv6_addrs(pkt: &[u8]) -> Option<(Ipv6Addr, Ipv6Addr)> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 6 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    if 40 + payload_len > pkt.len() {
        return None;
    }
    let src: [u8; 16] = pkt[8..24].try_into().ok()?;
    let dst: [u8; 16] = pkt[24..40].try_into().ok()?;
    Some((Ipv6Addr::from(src), Ipv6Addr::from(dst)))
}

/// A TUN interface (`IFF_TUN | IFF_NO_PI` on Linux, `utun` on macOS, `/dev/tun` on FreeBSD,
/// Wintun on Windows), carrying one raw IPv6 packet per read/write.
///
/// Opened with [`Self::open_offload`] on Linux, the kernel may hand over and take up to 64 KB
/// TCP packets: [`run_tun_bridge`] splits and joins them in batches, and [`Read`] / [`Write`]
/// still deal in single IPv6 packets.
#[derive(Debug)]
pub struct TunDevice {
    #[cfg(unix)]
    file: File,
    #[cfg(windows)]
    dev: sys::windows::WintunDevice,
    name: String,
    /// `IFF_VNET_HDR` with TCP segmentation offload (Linux).
    offload: bool,
    /// Reused 64 KB buffer for offload reads (Linux only).
    #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
    frame: Vec<u8>,
    /// Reused buffers for joining segments on offload writes (Linux only).
    #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
    coalescer: tun_offload::Coalescer,
    /// Packets split from the last offload read, for [`Read`] (Linux only).
    #[cfg_attr(
        not(all(unix, not(any(target_os = "macos", target_os = "freebsd")))),
        allow(dead_code)
    )]
    pending: VecDeque<Vec<u8>>,
}

impl TunDevice {
    /// Opens (or attaches to) a TUN device named `name` (empty string lets the kernel pick
    /// one). Needs `CAP_NET_ADMIN` / root on Unix or Administrator + `wintun.dll` on Windows.
    pub fn open(name: &str) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let (file, name) = sys::tun_open(name)?;
            Ok(Self {
                file,
                name,
                offload: false,
                pending: VecDeque::new(),
                #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
                frame: Vec::new(),
                #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
                coalescer: tun_offload::Coalescer::default(),
            })
        }
        #[cfg(windows)]
        {
            let (dev, name) = sys::windows::WintunDevice::open(name)?;
            Ok(Self {
                dev,
                name,
                offload: false,
                pending: VecDeque::new(),
                #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
                frame: Vec::new(),
                #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
                coalescer: tun_offload::Coalescer::default(),
            })
        }
    }

    /// Like [`Self::open`], with segmentation offload where the platform allows it (Linux:
    /// `IFF_VNET_HDR`, TCP over IPv6); otherwise the same as [`Self::open`]. See
    /// [`Self::offload`].
    pub fn open_offload(name: &str) -> io::Result<Self> {
        #[cfg(unix)]
        if let Ok((file, name)) = sys::tun_open_offload(name) {
            return Ok(Self {
                file,
                name,
                offload: true,
                pending: VecDeque::new(),
                #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
                frame: Vec::new(),
                #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
                coalescer: tun_offload::Coalescer::default(),
            });
        }
        Self::open(name)
    }

    /// True if the device was opened with segmentation offload.
    pub fn offload(&self) -> bool {
        self.offload
    }

    /// The kernel interface name (e.g. `"kin0"`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Clones the underlying handle so one thread can read while others write.
    pub fn try_clone(&self) -> io::Result<Self> {
        #[cfg(unix)]
        {
            Ok(Self {
                file: self.file.try_clone()?,
                name: self.name.clone(),
                offload: self.offload,
                pending: VecDeque::new(),
                #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
                frame: Vec::new(),
                #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
                coalescer: tun_offload::Coalescer::default(),
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                dev: self.dev.clone(),
                name: self.name.clone(),
                offload: false,
                pending: VecDeque::new(),
                #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
                frame: Vec::new(),
                #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
                coalescer: tun_offload::Coalescer::default(),
            })
        }
    }

    /// Configures the TUN device with MTU `mtu`, brings the link up, and assigns `<ip>/8` so
    /// the kernel routes `fd00::/8` into this TUN.
    pub fn configure(&self, ip: Ipv6Addr, mtu: u16) -> io::Result<()> {
        let mtu_str = mtu.to_string();
        #[cfg(windows)]
        {
            let mtu_arg = format!("mtu={mtu_str}");
            let addr_arg = format!("{ip}/8");
            run_cmd(
                "netsh",
                &[
                    "interface",
                    "ipv6",
                    "set",
                    "subinterface",
                    &self.name,
                    &mtu_arg,
                    "store=active",
                ],
            )?;
            let _ = run_cmd(
                "netsh",
                &[
                    "interface",
                    "ipv6",
                    "add",
                    "address",
                    &self.name,
                    &addr_arg,
                    "store=active",
                ],
            );
            let _ = run_cmd(
                "netsh",
                &[
                    "interface",
                    "ipv6",
                    "add",
                    "route",
                    "fd00::/8",
                    &self.name,
                    "store=active",
                ],
            );
            Ok(())
        }
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        {
            let ip_str = ip.to_string();
            run_cmd(
                "ifconfig",
                &[
                    &self.name,
                    "inet6",
                    &ip_str,
                    "prefixlen",
                    "8",
                    "mtu",
                    &mtu_str,
                    "up",
                ],
            )?;
            if run_cmd(
                "route",
                &["-n", "add", "-inet6", "fd00::/8", "-interface", &self.name],
            )
            .is_err()
            {
                run_cmd(
                    "route",
                    &[
                        "-n",
                        "change",
                        "-inet6",
                        "fd00::/8",
                        "-interface",
                        &self.name,
                    ],
                )?;
            }
            Ok(())
        }
        #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
        {
            run_cmd(
                "ip",
                &["link", "set", "dev", &self.name, "mtu", &mtu_str, "up"],
            )?;
            let cidr = format!("{ip}/8");
            run_cmd("ip", &["-6", "addr", "replace", &cidr, "dev", &self.name])?;
            Ok(())
        }
    }
}

fn run_cmd(prog: &str, args: &[&str]) -> io::Result<()> {
    let out = Command::new(prog).args(args).output()?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr);
        Err(io::Error::other(format!(
            "{prog} {} failed ({}): {}",
            args.join(" "),
            out.status,
            msg.trim()
        )))
    }
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const BSD_TUN_AF_INET6: [u8; 4] = {
    #[cfg(target_os = "macos")]
    {
        sys::macos::UTUN_AF_INET6
    }
    #[cfg(target_os = "freebsd")]
    {
        sys::freebsd::TUN_AF_INET6
    }
};

impl Read for TunDevice {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(windows)]
        {
            self.dev.read(buf)
        }
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        {
            // macOS `utun` and FreeBSD `tun` (with `TUNSIFHEAD`) prepend a 4-byte big-endian
            // address-family header (`AF_INET6`).
            let mut raw = [0u8; 2052];
            let limit = buf.len().saturating_add(4).min(raw.len());
            let n = self.file.read(&mut raw[..limit])?;
            if n == 0 {
                return Ok(0);
            }
            if n < 4 || raw[..4] != BSD_TUN_AF_INET6 {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            let pay = n - 4;
            buf[..pay].copy_from_slice(&raw[4..n]);
            Ok(pay)
        }
        #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
        {
            if !self.offload {
                return self.file.read(buf);
            }
            while self.pending.is_empty() {
                let mut v = PacketBuf::default();
                if !self.read_packets(&mut v)? {
                    return Ok(0);
                }
                self.pending.extend(v.iter().map(<[u8]>::to_vec));
            }
            let p = self.pending.pop_front().unwrap_or_default();
            let n = p.len().min(buf.len());
            buf[..n].copy_from_slice(&p[..n]);
            Ok(n)
        }
    }
}

impl Write for TunDevice {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        #[cfg(windows)]
        {
            self.dev.write(buf)
        }
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        {
            let mut raw = [0u8; 2052];
            if buf.len() + 4 > raw.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "IPv6 packet exceeds TUN write buffer",
                ));
            }
            raw[..4].copy_from_slice(&BSD_TUN_AF_INET6);
            raw[4..4 + buf.len()].copy_from_slice(buf);
            let n = self.file.write(&raw[..4 + buf.len()])?;
            Ok(n.saturating_sub(4))
        }
        #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
        {
            if !self.offload {
                return self.file.write(buf);
            }
            let mut f = Vec::with_capacity(tun_offload::VNET_HDR_LEN + buf.len());
            f.extend_from_slice(&[0u8; tun_offload::VNET_HDR_LEN]);
            f.extend_from_slice(buf);
            let n = self.file.write(&f)?;
            Ok(n.saturating_sub(tun_offload::VNET_HDR_LEN))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.dev.flush()
        }
        #[cfg(unix)]
        {
            self.file.flush()
        }
    }
}

/// Largest frame read from an offload TUN: a 64 KB packet and its `virtio_net_hdr`.
#[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
const OFFLOAD_FRAME: usize = 65_536 + tun_offload::VNET_HDR_LEN;

/// IPv6 packets stored back to back in one reused buffer.
#[derive(Debug, Default)]
pub(crate) struct PacketBuf {
    data: Vec<u8>,
    spans: Vec<(usize, usize)>,
}

impl PacketBuf {
    pub(crate) fn clear(&mut self) {
        self.data.clear();
        self.spans.clear();
    }

    #[cfg(all(test, unix, not(any(target_os = "macos", target_os = "freebsd"))))]
    pub(crate) fn len(&self) -> usize {
        self.spans.len()
    }

    pub(crate) fn push(&mut self, p: &[u8]) {
        let start = self.data.len();
        self.data.extend_from_slice(p);
        self.spans.push((start, self.data.len()));
    }

    /// Appends `parts` as one packet and returns it for editing.
    #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
    pub(crate) fn push_parts(&mut self, parts: &[&[u8]]) -> &mut [u8] {
        let start = self.data.len();
        for p in parts {
            self.data.extend_from_slice(p);
        }
        self.spans.push((start, self.data.len()));
        &mut self.data[start..]
    }

    #[cfg(all(test, unix, not(any(target_os = "macos", target_os = "freebsd"))))]
    pub(crate) fn get(&self, i: usize) -> &[u8] {
        let (a, b) = self.spans[i];
        &self.data[a..b]
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.spans.iter().map(|&(a, b)| &self.data[a..b])
    }
}

/// Most datagrams the bridge takes from a session per wake-up.
const RECV_BATCH: usize = 64;

/// Whole IPv6 packets from the TUN side of the bridge.
trait PacketRead: Send + 'static {
    /// Waits for packets and appends at least one to `out` (empty `out` and `Ok(false)` at
    /// EOF).
    fn read_packets(&mut self, out: &mut PacketBuf) -> io::Result<bool>;
}

/// Whole IPv6 packets to the TUN side of the bridge.
trait PacketWrite: Send + 'static {
    fn write_packets(&mut self, pkts: &[Vec<u8>]);
}

/// A [`Read`] / [`Write`] that carries one IPv6 packet per call.
struct Plain<T>(T);

impl<R: Read + Send + 'static> PacketRead for Plain<R> {
    fn read_packets(&mut self, out: &mut PacketBuf) -> io::Result<bool> {
        let mut buf = [0u8; 2048];
        let n = self.0.read(&mut buf)?;
        if n == 0 {
            return Ok(false);
        }
        out.push(&buf[..n]);
        Ok(true)
    }
}

impl<W: Write + Send + 'static> PacketWrite for Plain<W> {
    fn write_packets(&mut self, pkts: &[Vec<u8>]) {
        for p in pkts {
            let _ = self.0.write_all(p);
        }
    }
}

impl PacketRead for TunDevice {
    fn read_packets(&mut self, out: &mut PacketBuf) -> io::Result<bool> {
        #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
        if self.offload {
            if self.frame.len() < OFFLOAD_FRAME {
                self.frame = vec![0u8; OFFLOAD_FRAME];
            }
            loop {
                let n = self.file.read(&mut self.frame)?;
                if n == 0 {
                    return Ok(false);
                }
                if tun_offload::split(&self.frame[..n], out) > 0 {
                    return Ok(true);
                }
            }
        }
        let mut buf = [0u8; 2048];
        let n = self.read(&mut buf)?;
        if n == 0 {
            return Ok(false);
        }
        out.push(&buf[..n]);
        Ok(true)
    }
}

impl PacketWrite for TunDevice {
    fn write_packets(&mut self, pkts: &[Vec<u8>]) {
        #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
        if self.offload {
            let c = &mut self.coalescer;
            for p in pkts {
                c.push(p);
            }
            for f in c.finish().iter() {
                let _ = self.file.write(f);
            }
            c.clear();
            return;
        }
        for p in pkts {
            let _ = self.write_all(p);
        }
    }
}

/// Configuration for [`run_bridge`].
#[derive(Debug, Clone, Copy)]
pub struct TunConfig {
    /// Maximum IPv6 packet length forwarded in one datagram (clamped to
    /// `DEFAULT_MTU..=MAX_MTU`).
    pub mtu: u16,
    /// Close peer sessions with no traffic for this long.
    pub idle: Duration,
    /// Handshake timeout when opening a peer session on demand.
    pub connect_timeout: Duration,
    /// Interval between periodic `"kin.ip"` announces.
    pub reannounce: Duration,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            mtu: DEFAULT_MTU,
            idle: DEFAULT_IDLE,
            connect_timeout: Duration::from_secs(15),
            reannounce: Duration::from_secs(300),
        }
    }
}

enum PeerEntry {
    Connecting {
        queued: VecDeque<Vec<u8>>,
        started: Instant,
    },
    Active {
        conn: Connection,
        last_active: Instant,
        /// When it became the peer's session (for [`install_active`]'s tie-break).
        since: Instant,
    },
}

struct RouterState {
    ip_to_addr: HashMap<Ipv6Addr, Address>,
    x25519_to_peer: HashMap<[u8; 32], (Address, Ipv6Addr)>,
    peers: HashMap<Ipv6Addr, PeerEntry>,
    last_refresh: Instant,
}

impl RouterState {
    fn new() -> Self {
        Self {
            ip_to_addr: HashMap::new(),
            x25519_to_peer: HashMap::new(),
            peers: HashMap::new(),
            last_refresh: Instant::now() - REFRESH_COOLDOWN,
        }
    }

    fn record_peer(&mut self, pk: &PublicKey, addr: Address) -> Ipv6Addr {
        let ip = ipv6_for_address(&addr);
        self.ip_to_addr.insert(ip, addr);
        if let Some(x) = pk.x25519() {
            self.x25519_to_peer.insert(x, (addr, ip));
        }
        ip
    }

    fn refresh_announces(&mut self, ep: &Endpoint, force: bool) {
        let now = Instant::now();
        if !force && now.duration_since(self.last_refresh) < REFRESH_COOLDOWN {
            return;
        }
        self.last_refresh = now;
        let ip_nh = NameHash::of(SERVICE_IP);
        if let Ok(list) = ep.announces() {
            for a in list {
                if a.name_hash == ip_nh {
                    self.record_peer(&a.public_key, a.address);
                }
            }
        }
    }
}

/// Bridges raw IPv6 packets between `(reader, writer)` (a [`TunDevice`] or in-memory pipe in
/// tests) and `ep`'s `"kin.ip"` destination until `stop` is set or `reader` returns EOF.
/// One packet per read and write; [`run_tun_bridge`] batches with a [`TunDevice`].
pub fn run_bridge<R, W>(
    ep: Endpoint,
    reader: R,
    writer: W,
    cfg: TunConfig,
    stop: Arc<AtomicBool>,
) -> io::Result<()>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    bridge(ep, Plain(reader), Plain(writer), cfg, stop)
}

/// [`run_bridge`] for a [`TunDevice`]: with segmentation offload ([`TunDevice::open_offload`])
/// each read and write moves up to 64 KB, and packets go to and from sessions in batches.
pub fn run_tun_bridge(
    ep: Endpoint,
    tun: TunDevice,
    cfg: TunConfig,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let writer = tun.try_clone()?;
    bridge(ep, tun, writer, cfg, stop)
}

fn bridge<R: PacketRead, W: PacketWrite>(
    ep: Endpoint,
    mut reader: R,
    writer: W,
    cfg: TunConfig,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let mtu = usize::from(cfg.mtu.clamp(DEFAULT_MTU, MAX_MTU));
    let dest = ep.add_destination(SERVICE_IP)?;
    let self_ip = ipv6_for_address(&dest.address);
    let _announcer = ep.announce_every(&dest, b"", cfg.reannounce);

    let ep = Arc::new(ep);
    let state = Arc::new(Mutex::new(RouterState::new()));
    let writer = Arc::new(Mutex::new(writer));

    // Initial table seed from any announces already cached in the endpoint.
    state.lock().unwrap().refresh_announces(&ep, true);

    // Accept loop for inbound `"kin.ip"` sessions.
    let accept_handle = {
        let ep = Arc::clone(&ep);
        let state = Arc::clone(&state);
        let writer = Arc::clone(&writer);
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match ep.accept_timeout(Duration::from_millis(200)) {
                    Ok(conn) => {
                        let Some(info) = conn.info() else {
                            let _ = conn.close();
                            continue;
                        };
                        if info.address != dest.address {
                            // Not for `kin.ip`.
                            let _ = conn.close();
                            continue;
                        }
                        let Some(peer_x) = info.peer_static else {
                            let _ = conn.close();
                            continue;
                        };
                        let peer_ip = {
                            let mut st = state.lock().unwrap();
                            if let Some(&(_, ip)) = st.x25519_to_peer.get(&peer_x) {
                                Some(ip)
                            } else {
                                st.refresh_announces(&ep, true);
                                st.x25519_to_peer.get(&peer_x).map(|&(_, ip)| ip)
                            }
                        };
                        let Some(peer_ip) = peer_ip else {
                            let _ = conn.close();
                            continue;
                        };
                        install_active(&state, &writer, &stop, self_ip, peer_ip, conn, false);
                    }
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
            }
        })
    };

    // Idle reaper loop.
    let reaper_handle = {
        let state = Arc::clone(&state);
        let stop = Arc::clone(&stop);
        let idle = cfg.idle;
        let connect_timeout = cfg.connect_timeout;
        let tick = (idle / 4).clamp(Duration::from_millis(50), Duration::from_secs(1));
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                thread::sleep(tick);
                let mut to_close = Vec::new();
                {
                    let mut st = state.lock().unwrap();
                    let now = Instant::now();
                    let mut stale = Vec::new();
                    for (&ip, entry) in &st.peers {
                        match entry {
                            PeerEntry::Active { last_active, .. }
                                if now.duration_since(*last_active) >= idle =>
                            {
                                stale.push(ip);
                            }
                            PeerEntry::Connecting { started, .. }
                                if now.duration_since(*started) >= connect_timeout =>
                            {
                                stale.push(ip);
                            }
                            _ => {}
                        }
                    }
                    for ip in stale {
                        if let Some(PeerEntry::Active { conn, .. }) = st.peers.remove(&ip) {
                            to_close.push(conn);
                        }
                    }
                }
                for conn in to_close {
                    let _ = conn.close();
                }
            }
        })
    };

    // Outbound TUN reader loop: each read gives one or more packets (a split 64 KB packet with
    // offload); consecutive packets to the same peer go to its session in one batch.
    let mut pkts = PacketBuf::default();
    let read_res = loop {
        if stop.load(Ordering::Relaxed) {
            break Ok(());
        }
        pkts.clear();
        match reader.read_packets(&mut pkts) {
            Ok(false) => break Ok(()),
            Ok(true) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => break Err(e),
        }
        let mut run: Vec<&[u8]> = Vec::new();
        let mut run_dst = None;
        for pkt in pkts.iter() {
            if pkt.len() > mtu {
                continue;
            }
            let Some((src, dst)) = parse_ipv6_addrs(pkt) else {
                continue;
            };
            if src != self_ip || !is_kin_ipv6(dst) || dst == self_ip {
                continue;
            }
            if run_dst != Some(dst) {
                if let Some(d) = run_dst {
                    send_run(&ep, &state, &writer, &stop, &cfg, self_ip, d, &run);
                }
                run.clear();
                run_dst = Some(dst);
            }
            run.push(pkt);
        }
        if let Some(d) = run_dst {
            send_run(&ep, &state, &writer, &stop, &cfg, self_ip, d, &run);
        }
    };

    stop.store(true, Ordering::Relaxed);
    let active: Vec<Connection> = {
        let mut st = state.lock().unwrap();
        st.peers
            .drain()
            .filter_map(|(_, e)| match e {
                PeerEntry::Active { conn, .. } => Some(conn),
                PeerEntry::Connecting { .. } => None,
            })
            .collect()
    };
    for conn in active {
        let _ = conn.close();
    }
    let _ = accept_handle.join();
    let _ = reaper_handle.join();
    read_res
}

/// Sends `pkts` (all to `dst`) on its session, queues them while one is being opened, or
/// starts opening one.
#[allow(clippy::too_many_arguments)]
fn send_run<W: PacketWrite>(
    ep: &Arc<Endpoint>,
    state: &Arc<Mutex<RouterState>>,
    writer: &Arc<Mutex<W>>,
    stop: &Arc<AtomicBool>,
    cfg: &TunConfig,
    self_ip: Ipv6Addr,
    dst: Ipv6Addr,
    pkts: &[&[u8]],
) {
    let mut connect_target: Option<Address> = None;
    let mut active_conn: Option<Connection> = None;
    {
        let mut st = state.lock().unwrap();
        match st.peers.get_mut(&dst) {
            Some(PeerEntry::Active {
                conn, last_active, ..
            }) => {
                *last_active = Instant::now();
                active_conn = Some(conn.clone());
            }
            Some(PeerEntry::Connecting { queued, .. }) => {
                for p in pkts {
                    if queued.len() < CONNECT_QUEUE_MAX {
                        queued.push_back(p.to_vec());
                    }
                }
            }
            None => {
                let addr = match st.ip_to_addr.get(&dst).copied() {
                    Some(a) => Some(a),
                    None => {
                        st.refresh_announces(ep, false);
                        st.ip_to_addr.get(&dst).copied()
                    }
                };
                if let Some(addr) = addr {
                    let queued: VecDeque<Vec<u8>> = pkts
                        .iter()
                        .take(CONNECT_QUEUE_MAX)
                        .map(|p| p.to_vec())
                        .collect();
                    st.peers.insert(
                        dst,
                        PeerEntry::Connecting {
                            queued,
                            started: Instant::now(),
                        },
                    );
                    connect_target = Some(addr);
                }
            }
        }
    }

    if let Some(conn) = active_conn {
        if let Err(e) = conn.send_datagrams(pkts)
            && matches!(
                e.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::NotConnected
            )
        {
            remove_if_same(state, dst, conn.id());
        }
    } else if let Some(addr) = connect_target {
        let ep = Arc::clone(ep);
        let state = Arc::clone(state);
        let writer = Arc::clone(writer);
        let stop = Arc::clone(stop);
        let timeout = cfg.connect_timeout;
        thread::spawn(move || match ep.connect(&addr, timeout) {
            Ok(conn) => {
                install_active(&state, &writer, &stop, self_ip, dst, conn, true);
            }
            Err(_) => {
                let mut st = state.lock().unwrap();
                if matches!(st.peers.get(&dst), Some(PeerEntry::Connecting { .. })) {
                    st.peers.remove(&dst);
                }
            }
        });
    }
}

fn remove_if_same(state: &Mutex<RouterState>, peer_ip: Ipv6Addr, id: SessionId) {
    let mut st = state.lock().unwrap();
    if matches!(
        st.peers.get(&peer_ip),
        Some(PeerEntry::Active { conn, .. }) if conn.id() == id
    ) {
        st.peers.remove(&peer_ip);
    }
}

/// Makes `conn` the session for `peer_ip` (`outbound`: we opened it) and starts its receive
/// loop. When both ends opened a session to each other at once (the existing one is younger than
/// [`RACE_WINDOW`]), both keep the one opened by the lower IPv6 address and close the other, so
/// they agree and none is left running untracked. An older session is replaced: the peer would
/// not open a new one while it still used the old.
fn install_active<W: PacketWrite>(
    state: &Arc<Mutex<RouterState>>,
    writer: &Arc<Mutex<W>>,
    stop: &Arc<AtomicBool>,
    self_ip: Ipv6Addr,
    peer_ip: Ipv6Addr,
    conn: Connection,
    outbound: bool,
) {
    let queued = {
        let mut st = state.lock().unwrap();
        if let Some(PeerEntry::Active { since, .. }) = st.peers.get(&peer_ip) {
            let opener = if outbound { self_ip } else { peer_ip };
            let other_opener = if outbound { peer_ip } else { self_ip };
            if since.elapsed() < RACE_WINDOW && opener > other_opener {
                drop(st);
                let _ = conn.close();
                return;
            }
            if let Some(PeerEntry::Active { conn: old, .. }) = st.peers.remove(&peer_ip) {
                let _ = old.close();
            }
        }
        let prev = st.peers.insert(
            peer_ip,
            PeerEntry::Active {
                conn: conn.clone(),
                last_active: Instant::now(),
                since: Instant::now(),
            },
        );
        match prev {
            Some(PeerEntry::Connecting { queued, .. }) => queued,
            _ => VecDeque::new(),
        }
    };

    let queued: Vec<&[u8]> = queued.iter().map(Vec::as_slice).collect();
    let _ = conn.send_datagrams(&queued);

    let state = Arc::clone(state);
    let writer = Arc::clone(writer);
    let stop = Arc::clone(stop);
    thread::spawn(move || {
        let mut batch: Vec<Vec<u8>> = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            batch.clear();
            match conn.recv_datagrams_timeout(&mut batch, RECV_BATCH, Duration::from_millis(200)) {
                Ok(_) => {
                    // Source spoofing check: each packet must claim the authenticated peer's
                    // IPv6 address and target our own IPv6 address.
                    batch.retain(|pkt| parse_ipv6_addrs(pkt) == Some((peer_ip, self_ip)));
                    if batch.is_empty() {
                        continue;
                    }
                    {
                        let mut st = state.lock().unwrap();
                        if let Some(PeerEntry::Active {
                            conn: cur,
                            last_active,
                            ..
                        }) = st.peers.get_mut(&peer_ip)
                            && cur.id() == conn.id()
                        {
                            *last_active = Instant::now();
                        }
                    }
                    writer.lock().unwrap().write_packets(&batch);
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
        }
        remove_if_same(&state, peer_ip, conn.id());
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::EndpointConfig;
    use kin_net::identity::Identity;
    use std::sync::mpsc;

    fn make_ipv6_pkt(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + payload.len()];
        pkt[0] = 0x60; // version 6
        pkt[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        pkt[6] = 17; // UDP next header
        pkt[7] = 64; // hop limit
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..].copy_from_slice(payload);
        pkt
    }

    struct ChanReader(mpsc::Receiver<Vec<u8>>);
    impl Read for ChanReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.0.recv_timeout(Duration::from_millis(50)) {
                Ok(pkt) => {
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    Ok(n)
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "timeout"))
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => Ok(0),
            }
        }
    }

    struct ChanWriter(mpsc::Sender<Vec<u8>>);
    impl Write for ChanWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let _ = self.0.send(buf.to_vec());
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn ipv6_derivation_and_parsing() {
        let id = Identity::from_seed(&[0x42; 32]);
        let addr = Address::derive(&id.public_key(), &NameHash::of(SERVICE_IP));
        let ip = ipv6_for_address(&addr);
        assert_eq!(ip, ipv6_for_key(&id.public_key()));
        assert!(is_kin_ipv6(ip));
        assert_eq!(ip.octets()[0], 0xfd);
        assert_eq!(&ip.octets()[1..16], &addr.0[..15]);

        let dst = Ipv6Addr::from([0xfd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        let pkt = make_ipv6_pkt(ip, dst, b"hello ipv6");
        assert_eq!(parse_ipv6_addrs(&pkt), Some((ip, dst)));

        // Truncated or non-IPv6 rejected.
        assert_eq!(parse_ipv6_addrs(&pkt[..39]), None);
        assert_eq!(parse_ipv6_addrs(&pkt[..45]), None);
        let mut v4 = pkt.clone();
        v4[0] = 0x45;
        assert_eq!(parse_ipv6_addrs(&v4), None);
        assert!(!is_kin_ipv6(Ipv6Addr::LOCALHOST));
    }

    #[test]
    fn two_nodes_forward_ipv6_datagrams_and_expire_idle() {
        let seed_a = [1u8; 32];
        let seed_b = [2u8; 32];
        let id_a = Identity::from_seed(&seed_a);
        let id_b = Identity::from_seed(&seed_b);
        let ip_a = ipv6_for_address(&Address::derive_v2(
            &id_a.public_key(),
            &id_a.pq_id(),
            &NameHash::of(SERVICE_IP),
        ));
        let ip_b = ipv6_for_address(&Address::derive_v2(
            &id_b.public_key(),
            &id_b.pq_id(),
            &NameHash::of(SERVICE_IP),
        ));

        let mut cfg_a = EndpointConfig::new(seed_a);
        cfg_a.port = 0;
        let mut cfg_b = EndpointConfig::new(seed_b);
        cfg_b.port = 0;

        let ep_a = Endpoint::bind(cfg_a).unwrap();
        let ep_b = Endpoint::bind(cfg_b).unwrap();
        let addr_a = std::net::SocketAddr::from(([127, 0, 0, 1], ep_a.local_addr().port()));
        let addr_b = std::net::SocketAddr::from(([127, 0, 0, 1], ep_b.local_addr().port()));
        ep_a.add_peer(addr_b).unwrap();
        ep_b.add_peer(addr_a).unwrap();

        let (a_in_tx, a_in_rx) = mpsc::channel();
        let (a_out_tx, a_out_rx) = mpsc::channel();
        let (b_in_tx, b_in_rx) = mpsc::channel();
        let (b_out_tx, b_out_rx) = mpsc::channel();

        let stop = Arc::new(AtomicBool::new(false));
        let tcfg = TunConfig {
            mtu: DEFAULT_MTU,
            idle: Duration::from_millis(600),
            connect_timeout: Duration::from_secs(5),
            reannounce: Duration::from_millis(200),
        };

        let ha = {
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                run_bridge(ep_a, ChanReader(a_in_rx), ChanWriter(a_out_tx), tcfg, stop)
            })
        };
        let hb = {
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                run_bridge(ep_b, ChanReader(b_in_rx), ChanWriter(b_out_tx), tcfg, stop)
            })
        };

        // Wait for the periodic announces to cross loopback.
        thread::sleep(Duration::from_millis(350));

        // 1. Outbound A -> B lazily opens a session and delivers the first packet without loss.
        let p1 = make_ipv6_pkt(ip_a, ip_b, b"ping-1");
        a_in_tx.send(p1.clone()).unwrap();
        let got_b = b_out_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(got_b, p1);

        // 2. Reply B -> A reuses the established session immediately.
        let p2 = make_ipv6_pkt(ip_b, ip_a, b"pong-1");
        b_in_tx.send(p2.clone()).unwrap();
        let got_a = a_out_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(got_a, p2);

        // 3. Spoofed source packet injected into A's TUN is ignored by A before sending.
        let spoof_src = Ipv6Addr::from([0xfd; 16]);
        let spoof = make_ipv6_pkt(spoof_src, ip_b, b"spoof");
        a_in_tx.send(spoof).unwrap();
        assert!(b_out_rx.recv_timeout(Duration::from_millis(150)).is_err());

        // 4. Non-fd00::/8 (multicast) chatter is ignored.
        let mcast = make_ipv6_pkt(ip_a, "ff02::2".parse().unwrap(), b"rs");
        a_in_tx.send(mcast).unwrap();
        assert!(b_out_rx.recv_timeout(Duration::from_millis(100)).is_err());

        // 5. After idle timeout (> 600 ms), session closes and next packet reopens cleanly.
        thread::sleep(Duration::from_millis(900));
        let p3 = make_ipv6_pkt(ip_a, ip_b, b"after-idle");
        a_in_tx.send(p3.clone()).unwrap();
        let got_b2 = b_out_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(got_b2, p3);

        stop.store(true, Ordering::Relaxed);
        drop(a_in_tx);
        drop(b_in_tx);
        ha.join().unwrap().unwrap();
        hb.join().unwrap().unwrap();
    }
}

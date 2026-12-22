//! IPv6 over Kin TUN bridge.
//!
//! Each node registers the [`SERVICE_IP`] (`"kin.ip"`) destination and derives a unique-local
//! IPv6 address (`fd00::/8`) from its first 15 address bytes (`[0xfd, addr[0], ..., addr[14]]`).
//! Raw IPv6 packets read from a Linux TUN device are carried as unreliable Kin datagrams
//! over one lazily opened session per peer IPv6 address, closed automatically after an idle
//! period.

use std::collections::{BTreeMap, HashMap, VecDeque};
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

/// Minimum RFC 8200 IPv6 MTU: the smallest TUN MTU.
pub const MIN_MTU: u16 = 1280;

/// Largest IPv6 packet that fits in one default Kin datagram (`1350 - 3` bytes for the
/// `DATAGRAM_LEN` frame header, `- 10` for the tunnel header, `+ 40` for the IPv6 header it
/// replaces), and the default TUN MTU.
pub const MAX_MTU: u16 = 1377;

/// Default TUN MTU.
pub const DEFAULT_MTU: u16 = MAX_MTU;

/// Each tunnel datagram is `[sequence u32 BE][IPv6 header bytes 0..4][next header][hop
/// limit][IPv6 payload]`. The sequence counts the datagrams a session has sent, from 0, so
/// the receiver can put them back in order ([`Reorder`]). The rest of the IPv6 header isn't
/// sent: the source and destination are the two ends' addresses, and the payload length is
/// what's left of the datagram.
const SEQ_LEN: usize = 4;
/// [`SEQ_LEN`] and the 6 bytes kept of the IPv6 header.
const TUN_HDR_LEN: usize = SEQ_LEN + 6;
/// IPv6 header length.
const IPV6_HDR_LEN: usize = 40;

/// Shortest hold for a packet that arrived ahead of a missing one.
const HOLD_MIN: Duration = Duration::from_millis(1);
/// Longest hold: well under TCP's 200 ms minimum retransmission timeout.
const HOLD_MAX: Duration = Duration::from_millis(50);
/// Most packets held for one peer; past it the oldest gap is given up on.
const HELD_MAX: usize = 4096;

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

    pub(crate) fn len(&self) -> usize {
        self.spans.len()
    }

    pub(crate) fn push(&mut self, p: &[u8]) {
        self.push_parts(&[p]);
    }

    /// Appends `parts` as one packet and returns it for editing.
    pub(crate) fn push_parts(&mut self, parts: &[&[u8]]) -> &mut [u8] {
        let start = self.data.len();
        for p in parts {
            self.data.extend_from_slice(p);
        }
        self.spans.push((start, self.data.len()));
        &mut self.data[start..]
    }

    pub(crate) fn get(&self, i: usize) -> &[u8] {
        let (a, b) = self.spans[i];
        &self.data[a..b]
    }

    /// Turns the IPv6 packets `idx` (each at least [`IPV6_HDR_LEN`] long) into tunnel
    /// datagrams with sequence numbers `first..`, in place: the tunnel header goes over the end
    /// of the IPv6 header it replaces.
    fn frame(&mut self, idx: &[usize], first: u32) -> Vec<&[u8]> {
        const AT: usize = IPV6_HDR_LEN - TUN_HDR_LEN;
        for (k, &i) in idx.iter().enumerate() {
            let a = self.spans[i].0;
            let seq = first.wrapping_add(k as u32);
            let h: [u8; 8] = self.data[a..a + 8].try_into().unwrap();
            let t = &mut self.data[a + AT..a + IPV6_HDR_LEN];
            t[..SEQ_LEN].copy_from_slice(&seq.to_be_bytes());
            t[SEQ_LEN..SEQ_LEN + 4].copy_from_slice(&h[..4]);
            t[SEQ_LEN + 4] = h[6];
            t[SEQ_LEN + 5] = h[7];
        }
        idx.iter()
            .map(|&i| {
                let (a, b) = self.spans[i];
                &self.data[a + AT..b]
            })
            .collect()
    }

    #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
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
    fn write_packets(&mut self, pkts: &[&[u8]]);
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
    fn write_packets(&mut self, pkts: &[&[u8]]) {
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
    fn write_packets(&mut self, pkts: &[&[u8]]) {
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
#[non_exhaustive]
pub struct TunConfig {
    /// Maximum IPv6 packet length forwarded in one datagram (clamped to
    /// `MIN_MTU..=MAX_MTU`).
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
        /// Sequence number of the next datagram sent on `conn`.
        next_seq: u32,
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
    let mtu = usize::from(cfg.mtu.clamp(MIN_MTU, MAX_MTU));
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
        let mut run: Vec<usize> = Vec::new();
        let mut run_dst = None;
        for i in 0..pkts.len() {
            let pkt = pkts.get(i);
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
                    send_run(
                        &ep, &state, &writer, &stop, &cfg, self_ip, d, &mut pkts, &run,
                    );
                }
                run.clear();
                run_dst = Some(dst);
            }
            run.push(i);
        }
        if let Some(d) = run_dst {
            send_run(
                &ep, &state, &writer, &stop, &cfg, self_ip, d, &mut pkts, &run,
            );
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

/// Sends the packets `run` of `pkts` (all to `dst`) on its session, queues them while one is
/// being opened, or starts opening one.
#[allow(clippy::too_many_arguments)]
fn send_run<W: PacketWrite>(
    ep: &Arc<Endpoint>,
    state: &Arc<Mutex<RouterState>>,
    writer: &Arc<Mutex<W>>,
    stop: &Arc<AtomicBool>,
    cfg: &TunConfig,
    self_ip: Ipv6Addr,
    dst: Ipv6Addr,
    pkts: &mut PacketBuf,
    run: &[usize],
) {
    let mut connect_target: Option<Address> = None;
    let mut active_conn: Option<(Connection, u32)> = None;
    {
        let mut st = state.lock().unwrap();
        match st.peers.get_mut(&dst) {
            Some(PeerEntry::Active {
                conn,
                last_active,
                next_seq,
                ..
            }) => {
                *last_active = Instant::now();
                active_conn = Some((conn.clone(), *next_seq));
                *next_seq = next_seq.wrapping_add(run.len() as u32);
            }
            Some(PeerEntry::Connecting { queued, .. }) => {
                for &i in run {
                    if queued.len() < CONNECT_QUEUE_MAX {
                        queued.push_back(pkts.get(i).to_vec());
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
                    let queued: VecDeque<Vec<u8>> = run
                        .iter()
                        .take(CONNECT_QUEUE_MAX)
                        .map(|&i| pkts.get(i).to_vec())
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

    if let Some((conn, first_seq)) = active_conn {
        if let Err(e) = conn.send_datagrams(&pkts.frame(run, first_seq))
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
        let queued = match st.peers.remove(&peer_ip) {
            Some(PeerEntry::Connecting { queued, .. }) => queued,
            _ => VecDeque::new(),
        };
        st.peers.insert(
            peer_ip,
            PeerEntry::Active {
                conn: conn.clone(),
                last_active: Instant::now(),
                since: Instant::now(),
                next_seq: queued.len() as u32,
            },
        );
        queued
    };

    let mut framed = PacketBuf::default();
    for p in &queued {
        framed.push(p);
    }
    let idx: Vec<usize> = (0..framed.len()).collect();
    let _ = conn.send_datagrams(&framed.frame(&idx, 0));

    let state = Arc::clone(state);
    let writer = Arc::clone(writer);
    let stop = Arc::clone(stop);
    thread::spawn(move || {
        let mut batch: Vec<Vec<u8>> = Vec::new();
        let mut ready: Vec<Vec<u8>> = Vec::new();
        let mut reorder = Reorder::new(Instant::now());
        while !stop.load(Ordering::Relaxed) {
            batch.clear();
            let wait = reorder.deadline().map_or(Duration::from_millis(200), |d| {
                d.saturating_duration_since(Instant::now())
                    .max(Duration::from_micros(100))
            });
            match conn.recv_datagrams_timeout(&mut batch, RECV_BATCH, wait) {
                Ok(_) => {
                    let now = Instant::now();
                    let mut any = false;
                    for d in batch.drain(..) {
                        // The source and destination aren't sent: they are the authenticated
                        // peer's address and ours, so a peer can't claim another's.
                        let Some((seq, d)) = expand(d, peer_ip, self_ip) else {
                            continue;
                        };
                        any = true;
                        reorder.push(now, seq, d, &mut ready);
                    }
                    reorder.expire(now, &mut ready);
                    if any {
                        let mut st = state.lock().unwrap();
                        if let Some(PeerEntry::Active {
                            conn: cur,
                            last_active,
                            ..
                        }) = st.peers.get_mut(&peer_ip)
                            && cur.id() == conn.id()
                        {
                            *last_active = now;
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    reorder.expire(Instant::now(), &mut ready);
                }
                Err(_) => break,
            }
            if !ready.is_empty() {
                let pkts: Vec<&[u8]> = ready.iter().map(|d| &d[SEQ_LEN..]).collect();
                writer.lock().unwrap().write_packets(&pkts);
                ready.clear();
            }
        }
        remove_if_same(&state, peer_ip, conn.id());
    });
}

/// A tunnel datagram ([`TUN_HDR_LEN`]) as `[sequence][IPv6 packet]` from `src` to `dst`,
/// reusing its buffer; `None` if it's too short or not IPv6.
fn expand(mut d: Vec<u8>, src: Ipv6Addr, dst: Ipv6Addr) -> Option<(u32, Vec<u8>)> {
    let t: [u8; TUN_HDR_LEN] = *d.first_chunk()?;
    if t[SEQ_LEN] >> 4 != 6 {
        return None;
    }
    let payload = d.len() - TUN_HDR_LEN;
    let mut h = [0u8; SEQ_LEN + IPV6_HDR_LEN];
    h[..SEQ_LEN].copy_from_slice(&t[..SEQ_LEN]);
    h[SEQ_LEN..SEQ_LEN + 4].copy_from_slice(&t[SEQ_LEN..SEQ_LEN + 4]);
    h[SEQ_LEN + 4..SEQ_LEN + 6].copy_from_slice(&u16::try_from(payload).ok()?.to_be_bytes());
    h[SEQ_LEN + 6] = t[SEQ_LEN + 4];
    h[SEQ_LEN + 7] = t[SEQ_LEN + 5];
    h[SEQ_LEN + 8..SEQ_LEN + 24].copy_from_slice(&src.octets());
    h[SEQ_LEN + 24..].copy_from_slice(&dst.octets());
    d.splice(..TUN_HDR_LEN, h);
    Some((u32::from_be_bytes(t[..SEQ_LEN].try_into().unwrap()), d))
}

/// Puts one session's tunnel datagrams back in sequence order. Under per-packet jitter TCP
/// inside the tunnel reads reordering as loss and shrinks its window; the hold costs a little
/// latency instead.
///
/// A datagram ahead of a missing one is held until the missing one arrives or the oldest held
/// datagram has waited [`Self::hold`]; then the gap is given up on (the packet was lost, or is
/// too late) and the held ones are delivered. A datagram older than the next expected one (it
/// arrived after its gap was given up on) is delivered at once.
///
/// The hold follows the reordering seen: 1.25 × the longest wait a gap needed over about the
/// last second, plus [`HOLD_MIN`], at most [`HOLD_MAX`]. A late datagram counts as having
/// needed the hold plus the time since its gap was given up on. On a path that doesn't reorder
/// a loss delays what follows by about [`HOLD_MIN`].
struct Reorder {
    /// Sequence number expected next, extended past 32 bits.
    next: u64,
    held: BTreeMap<u64, Vec<u8>>,
    /// Arrival of the datagram that has waited longest in `held`.
    gap_since: Option<Instant>,
    /// When the last gap was given up on.
    last_skip: Option<Instant>,
    /// Longest wait a gap needed, kept for about a second.
    est: Duration,
    window_max: Duration,
    window_start: Instant,
}

impl Reorder {
    fn new(now: Instant) -> Self {
        Reorder {
            next: 0,
            held: BTreeMap::new(),
            gap_since: None,
            last_skip: None,
            est: Duration::from_millis(4),
            window_max: Duration::ZERO,
            window_start: now,
        }
    }

    fn hold(&self) -> Duration {
        (self.est * 5 / 4 + HOLD_MIN).min(HOLD_MAX)
    }

    /// When the current gap is given up on, if datagrams are held.
    fn deadline(&self) -> Option<Instant> {
        self.gap_since.map(|t| t + self.hold())
    }

    fn sample(&mut self, wait: Duration) {
        self.window_max = self.window_max.max(wait);
        self.est = self.est.max(wait);
    }

    /// Ages the estimate: each second it falls to 3/4, or to that second's longest wait.
    fn tick(&mut self, now: Instant) {
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.est = self.window_max.max(self.est * 3 / 4);
            self.window_max = Duration::ZERO;
            self.window_start = now;
        }
    }

    /// Takes datagram `seq` (`d` starts with it) and appends to `out` what can be delivered.
    fn push(&mut self, now: Instant, seq: u32, d: Vec<u8>, out: &mut Vec<Vec<u8>>) {
        self.tick(now);
        let delta = seq.wrapping_sub(self.next as u32) as i32;
        if delta < 0 {
            if let Some(t) = self.last_skip {
                let wait = self.hold() + now.duration_since(t);
                self.sample(wait.min(HOLD_MAX));
            }
            out.push(d);
            return;
        }
        let ext = self.next + delta as u64;
        if ext != self.next {
            if self.held.len() >= HELD_MAX {
                self.skip(now, out);
            }
            if self.held.is_empty() {
                self.gap_since = Some(now);
            }
            self.held.entry(ext).or_insert(d);
            return;
        }
        out.push(d);
        self.next += 1;
        if let Some(t) = self.gap_since {
            self.sample(now.duration_since(t));
        }
        self.release(now, out);
    }

    /// Gives up on the current gap if it has been waited on for [`Self::hold`].
    fn expire(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) {
        self.tick(now);
        while self.deadline().is_some_and(|d| d <= now) {
            self.skip(now, out);
        }
    }

    fn skip(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) {
        if let Some((&first, _)) = self.held.first_key_value() {
            self.next = first;
            self.last_skip = Some(now);
            self.release(now, out);
        }
    }

    /// Delivers the held datagrams that now follow on, and restarts the wait for the next gap.
    fn release(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) {
        while let Some(entry) = self.held.first_entry() {
            if *entry.key() != self.next {
                break;
            }
            out.push(entry.remove());
            self.next += 1;
        }
        // The datagrams still held arrived after the gap they wait behind opened; counting
        // their wait from now keeps a burst of gaps from all expiring at once.
        self.gap_since = (!self.held.is_empty()).then_some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dg(seq: u32) -> Vec<u8> {
        seq.to_be_bytes().to_vec()
    }

    fn seqs(out: &mut Vec<Vec<u8>>) -> Vec<u32> {
        let v = out
            .iter()
            .map(|d| u32::from_be_bytes(d[..4].try_into().unwrap()))
            .collect();
        out.clear();
        v
    }

    #[test]
    fn reorder_puts_datagrams_back_in_order() {
        let t0 = Instant::now();
        let mut r = Reorder::new(t0);
        let mut out = Vec::new();
        r.push(t0, 0, dg(0), &mut out);
        r.push(t0, 2, dg(2), &mut out);
        r.push(t0, 3, dg(3), &mut out);
        assert_eq!(seqs(&mut out), [0]);
        assert!(r.deadline().is_some());
        r.push(t0 + Duration::from_millis(2), 1, dg(1), &mut out);
        assert_eq!(seqs(&mut out), [1, 2, 3]);
        assert_eq!(r.deadline(), None);
    }

    #[test]
    fn reorder_gives_up_on_a_lost_datagram_after_the_hold() {
        let t0 = Instant::now();
        let mut r = Reorder::new(t0);
        let mut out = Vec::new();
        r.push(t0, 1, dg(1), &mut out);
        r.push(t0, 2, dg(2), &mut out);
        let hold = r.hold();
        r.expire(t0 + hold - Duration::from_micros(1), &mut out);
        assert!(out.is_empty());
        r.expire(t0 + hold, &mut out);
        assert_eq!(seqs(&mut out), [1, 2]);
        // 0 arrives after all: delivered at once, and the hold grows to cover it.
        r.push(t0 + hold + Duration::from_millis(5), 0, dg(0), &mut out);
        assert_eq!(seqs(&mut out), [0]);
        assert!(r.hold() > hold);
        r.push(t0 + hold, 3, dg(3), &mut out);
        assert_eq!(seqs(&mut out), [3]);
    }

    #[test]
    fn reorder_hold_follows_the_reordering() {
        let t0 = Instant::now();
        let mut r = Reorder::new(t0);
        let mut out = Vec::new();
        let mut t = t0;
        // 20 ms of reordering: the hold grows past it.
        for k in 0..10u32 {
            r.push(t, 2 * k + 1, dg(2 * k + 1), &mut out);
            t += Duration::from_millis(20);
            r.push(t, 2 * k, dg(2 * k), &mut out);
        }
        assert!(r.hold() >= Duration::from_millis(25), "{:?}", r.hold());
        // 10 s in order: it falls to 3/4 each second, to under 4 ms.
        let mut seq = 20;
        for _ in 0..1000 {
            t += Duration::from_millis(10);
            r.push(t, seq, dg(seq), &mut out);
            seq += 1;
        }
        assert!(r.hold() < Duration::from_millis(4), "{:?}", r.hold());
        assert_eq!(seqs(&mut out), (0..seq).collect::<Vec<_>>());
    }

    #[test]
    fn reorder_wraps_and_caps_what_it_holds() {
        let t0 = Instant::now();
        let mut r = Reorder::new(t0);
        r.next = u64::from(u32::MAX) - 1;
        let mut out = Vec::new();
        r.push(t0, u32::MAX, dg(u32::MAX), &mut out);
        r.push(t0, 0, dg(0), &mut out);
        r.push(t0, u32::MAX - 1, dg(u32::MAX - 1), &mut out);
        assert_eq!(seqs(&mut out), [u32::MAX - 1, u32::MAX, 0]);
        // Past HELD_MAX the oldest gap is given up on.
        let base = 2;
        for k in 0..=HELD_MAX as u32 {
            r.push(t0, base + k, dg(base + k), &mut out);
        }
        assert_eq!(seqs(&mut out).len(), HELD_MAX);
    }

    #[test]
    fn packet_buf_frames_and_expand_restores() {
        let (a, z) = (
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
        );
        let mut p0 = make_ipv6_pkt(a, z, b"abc");
        p0[1] = 0x2a; // traffic class and flow label survive
        p0[3] = 0x77;
        let p2 = make_ipv6_pkt(a, z, b"");
        let mut b = PacketBuf::default();
        b.push(&p0);
        b.push_parts(&[&p2[..20], &p2[20..]]);
        b.push(&p2);
        assert_eq!(b.get(1), &p2[..]);
        let f: Vec<Vec<u8>> = b
            .frame(&[0, 2], 7)
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect();
        assert_eq!(f[0].len(), TUN_HDR_LEN + 3);
        assert_eq!(f[0][..SEQ_LEN], [0, 0, 0, 7]);
        assert_eq!(f[1][..SEQ_LEN], [0, 0, 0, 8]);
        let (seq, d) = expand(f[0].clone(), a, z).unwrap();
        assert_eq!((seq, &d[SEQ_LEN..]), (7, &p0[..]));
        let (seq, d) = expand(f[1].clone(), a, z).unwrap();
        assert_eq!((seq, &d[SEQ_LEN..]), (8, &p2[..]));
        // Too short, or not IPv6.
        assert!(expand(f[1][..TUN_HDR_LEN - 1].to_vec(), a, z).is_none());
        let mut v4 = f[0].clone();
        v4[SEQ_LEN] = 0x45;
        assert!(expand(v4, a, z).is_none());
    }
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

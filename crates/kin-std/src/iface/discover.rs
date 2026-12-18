//! LAN discovery (docs/milestone-4.5.md §4): nodes on one LAN segment find each other with
//! no peer list.
//!
//! Every UDP interface with `discover=on` sends a beacon ([`kin_net::wire::packet::Beacon`])
//! **from its own socket** to the discovery group (`239.255.42.43`, or `ff12::4243` for an
//! IPv6 interface) on [`PORT`]: one at start, then every 5 s ± 1 s, plus one extra when a new
//! peer is heard so joins take one round. The beacon says "I'm here at this port" and carries
//! the interface's network tag ([`tag`]). A separate socket per interface, joined to the
//! group, hears the others' beacons; a sender whose tag matches becomes a peer of the
//! interface (its source address with the beacon's port) for as long as its beacons keep
//! coming, and is dropped after [`EXPIRE`] of silence. Session traffic stays on the
//! interface's own socket and port.
//!
//! Beacons are not authenticated (a tag is a fixed value anyone on the LAN can replay); a
//! forged one only makes the node send its announces to that address, on its own LAN. At
//! most [`MAX_PEERS`] discovered peers are kept per interface.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use kin_net::wire::packet::{BEACON_PAIRABLE, Beacon};

use super::netkey::NetKey;

/// IPv4 discovery group (administratively scoped; beacons go out with TTL 1).
pub const GROUP_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 42, 43);
/// IPv6 discovery group (link-local scope, transient).
pub const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff12, 0, 0, 0, 0, 0, 0, 0x4243);
/// Discovery port.
pub const PORT: u16 = 4244;
/// Beacon period (± [`JITTER`]).
pub const EVERY: Duration = Duration::from_secs(5);
/// Beacon jitter.
pub const JITTER: Duration = Duration::from_secs(1);
/// A peer whose beacons stop is dropped after this long.
pub const EXPIRE: Duration = Duration::from_secs(30);
/// Most discovered peers kept per interface.
pub const MAX_PEERS: usize = 32;

/// How long a listener blocks before looking at its stop flag and expiring peers.
const POLL: Duration = Duration::from_millis(250);

/// The network tag of an interface: the first 8 bytes of its network-key MAC of
/// `"kin discovery v0"` ([`NetKey::mac`]), or zeros without a key. The key never leaves the
/// node; nodes with different keys (or none) ignore each other's beacons.
pub fn tag(key: Option<&NetKey>) -> [u8; 8] {
    let mut t = [0u8; 8];
    if let Some(k) = key {
        t.copy_from_slice(&k.mac(b"kin discovery v0")[..8]);
    }
    t
}

/// Where an interface bound to `bind` sends its beacons.
pub fn group(bind: IpAddr, port: u16) -> SocketAddr {
    match bind {
        IpAddr::V4(_) => SocketAddr::from((GROUP_V4, port)),
        IpAddr::V6(_) => SocketAddr::from((GROUP_V6, port)),
    }
}

/// Hears the beacons for one interface (its thread runs [`Listener::run`]) and keeps the
/// peers found.
#[derive(Debug)]
pub(crate) struct Listener {
    sock: UdpSocket,
    tag: [u8; 8],
    /// Every interface's own port, to skip our own beacons.
    own_ports: Vec<u16>,
    peers: Mutex<Vec<(SocketAddr, Instant)>>,
    /// Bumped whenever the peer set changes.
    seq: AtomicU64,
    /// A new peer was heard: shard 0 sends an extra beacon.
    pub(crate) heard_new: AtomicBool,
}

impl Listener {
    /// Joins the group for an interface bound to `bind` on `port`.
    pub(crate) fn open(
        bind: IpAddr,
        port: u16,
        tag: [u8; 8],
        own_ports: Vec<u16>,
    ) -> io::Result<Self> {
        let sock = match bind {
            IpAddr::V4(ip) => {
                let s =
                    crate::sys::udp_bind_shared(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))?;
                s.join_multicast_v4(&GROUP_V4, &ip)?;
                s
            }
            IpAddr::V6(_) => {
                let s =
                    crate::sys::udp_bind_shared(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)))?;
                s.join_multicast_v6(&GROUP_V6, 0)?;
                s
            }
        };
        sock.set_read_timeout(Some(POLL))?;
        Ok(Listener {
            sock,
            tag,
            own_ports,
            peers: Mutex::new(Vec::new()),
            seq: AtomicU64::new(0),
            heard_new: AtomicBool::new(false),
        })
    }

    /// Receives beacons until `stop` is set.
    pub(crate) fn run(&self, stop: &AtomicBool) {
        let mut buf = [0u8; 64];
        while !stop.load(Ordering::Relaxed) {
            match self.sock.recv_from(&mut buf) {
                Ok((n, src)) => self.heard(src, &buf[..n], Instant::now()),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => std::thread::sleep(POLL),
            }
            self.expire(Instant::now());
        }
    }

    /// A datagram from `src` on the discovery port.
    fn heard(&self, src: SocketAddr, p: &[u8], now: Instant) {
        let Some(b) = Beacon::parse(p) else { return };
        // A pairable device's beacon is for `kin pair`, from its pairing socket.
        if b.tag != self.tag || b.flags & BEACON_PAIRABLE != 0 {
            return;
        }
        let addr = SocketAddr::new(src.ip(), b.port);
        if self.own_ports.contains(&b.port) && is_local(src.ip()) {
            return; // Our own beacon (multicast loops back).
        }
        let mut v = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = v.iter_mut().find(|e| e.0 == addr) {
            e.1 = now;
        } else if v.len() < MAX_PEERS {
            v.push((addr, now));
            self.seq.fetch_add(1, Ordering::SeqCst);
            self.heard_new.store(true, Ordering::SeqCst);
        }
    }

    fn expire(&self, now: Instant) {
        let mut v = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let before = v.len();
        v.retain(|e| now.saturating_duration_since(e.1) < EXPIRE);
        if v.len() != before {
            self.seq.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Changes whenever the peer set does.
    pub(crate) fn seq(&self) -> u64 {
        self.seq.load(Ordering::SeqCst)
    }

    /// The peers heard lately.
    pub(crate) fn peers(&self) -> Vec<SocketAddr> {
        let v = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        v.iter().map(|e| e.0).collect()
    }
}

/// Whether `ip` is one of this host's addresses.
fn is_local(ip: IpAddr) -> bool {
    ip.is_loopback() || UdpSocket::bind(SocketAddr::new(ip, 0)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use kin_net::wire::packet::BEACON_LEN;

    fn listener(tag: [u8; 8]) -> Listener {
        Listener {
            sock: UdpSocket::bind("127.0.0.1:0").unwrap(),
            tag,
            own_ports: vec![4243],
            peers: Mutex::new(Vec::new()),
            seq: AtomicU64::new(0),
            heard_new: AtomicBool::new(false),
        }
    }

    fn beacon(port: u16, tag: [u8; 8]) -> [u8; BEACON_LEN] {
        let mut b = [0u8; BEACON_LEN];
        Beacon {
            flags: 0,
            port,
            tag,
        }
        .write(&mut b)
        .unwrap();
        b
    }

    #[test]
    fn tags_follow_the_key() {
        assert_eq!(tag(None), [0; 8]);
        let a = tag(Some(&NetKey::new([1; 32])));
        assert_ne!(a, [0; 8]);
        assert_eq!(a, tag(Some(&NetKey::new([1; 32]))));
        assert_ne!(a, tag(Some(&NetKey::new([2; 32]))));
    }

    #[test]
    fn peers_are_added_refreshed_and_expire() {
        let t = tag(Some(&NetKey::new([1; 32])));
        let l = listener(t);
        let t0 = Instant::now();
        let src: SocketAddr = "192.0.2.7:5555".parse().unwrap();
        // Wrong tag, junk, then a good beacon: the peer is its address with the beacon's port.
        l.heard(src, &beacon(4243, [9; 8]), t0);
        l.heard(src, b"junk", t0);
        let mut pairable = beacon(4243, t);
        pairable[2] = BEACON_PAIRABLE;
        l.heard(src, &pairable, t0);
        assert!(l.peers().is_empty());
        l.heard(src, &beacon(4300, t), t0);
        assert_eq!(l.peers(), vec!["192.0.2.7:4300".parse().unwrap()]);
        assert!(l.heard_new.swap(false, Ordering::SeqCst));
        let s = l.seq();
        // Heard again: refreshed, no change.
        l.heard(src, &beacon(4300, t), t0 + Duration::from_secs(20));
        assert_eq!(l.seq(), s);
        assert!(!l.heard_new.load(Ordering::SeqCst));
        l.expire(t0 + Duration::from_secs(40));
        assert_eq!(l.peers().len(), 1, "refreshed at 20 s");
        l.expire(t0 + Duration::from_secs(51));
        assert!(l.peers().is_empty());
        assert_ne!(l.seq(), s);
        // Our own beacon (own port, local address) is skipped.
        l.heard("127.0.0.1:4243".parse().unwrap(), &beacon(4243, t), t0);
        assert!(l.peers().is_empty());
        // At most MAX_PEERS.
        for i in 0..MAX_PEERS + 5 {
            let a = SocketAddr::from(([192, 0, 2, i as u8], 1000));
            l.heard(a, &beacon(1000, t), t0);
        }
        assert_eq!(l.peers().len(), MAX_PEERS);
    }
}

//! Raw Ethernet interface (Linux `AF_PACKET`): Kin packets carried directly in Ethernet
//! frames with their own EtherType, one packet per frame, with no IP configuration. Every
//! machine on the segment that runs Kin is a peer, known by its MAC address; packets for
//! everyone go to the broadcast address.
//!
//! Needs `CAP_NET_RAW` (root, or `setcap cap_net_raw+ep` on the binary, or
//! `AmbientCapabilities=CAP_NET_RAW` in the service unit).
//!
//! One reader thread (inside [`crate::driver::Runner::run`]'s scope) receives frames and
//! routes them to the shards; sends go out directly from the calling thread without
//! blocking (a full transmit queue drops the packet, as on UDP).

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::thread::Scope;
use std::time::Duration;

use kin_net::node::PeerId;

use crate::driver::{Batch, ShardTx, route};

/// Default EtherType: IEEE 802 "local experimental" 1.
pub const DEFAULT_ETHERTYPE: u16 = 0x88B5;
const BROADCAST: [u8; 6] = [0xFF; 6];
/// MAC addresses remembered as peers.
const MAX_PEERS: usize = 1024;
const POLL: Duration = Duration::from_millis(100);

/// What an Ethernet interface is configured with.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EthernetConfig {
    /// Network interface, e.g. `eth0`.
    pub dev: String,
    /// EtherType of Kin's frames.
    pub ethertype: u16,
}

impl EthernetConfig {
    /// Network interface `dev` with Kin's EtherType ([`DEFAULT_ETHERTYPE`]).
    pub fn new(dev: impl Into<String>) -> Self {
        EthernetConfig {
            dev: dev.into(),
            ethertype: DEFAULT_ETHERTYPE,
        }
    }
}

/// MAC address ↔ peer ID, IDs handed out in order and kept.
#[derive(Debug, Default)]
struct Peers {
    ids: HashMap<[u8; 6], PeerId>,
    macs: Vec<[u8; 6]>,
}

impl Peers {
    fn id(&mut self, mac: [u8; 6]) -> Option<PeerId> {
        if let Some(&id) = self.ids.get(&mac) {
            return Some(id);
        }
        if self.macs.len() >= MAX_PEERS {
            return None;
        }
        let id = self.macs.len() as PeerId;
        self.macs.push(mac);
        self.ids.insert(mac, id);
        Some(id)
    }
}

/// A raw Ethernet interface (see the module docs).
#[derive(Debug)]
pub(crate) struct EthernetIface {
    cfg: EthernetConfig,
    sock: File,
    ifindex: i32,
    mac: [u8; 6],
    /// The device's MTU: the largest packet.
    pub(crate) mtu: u16,
    peers: Mutex<Peers>,
    /// Frames that couldn't be sent (full queue, link down).
    pub(crate) send_errors: AtomicU64,
}

impl EthernetIface {
    /// Opens the socket now, so a missing device or capability fails at startup.
    pub(crate) fn new(cfg: EthernetConfig) -> io::Result<Self> {
        let (sock, ifindex, mac, mtu) = crate::sys::packet_open(&cfg.dev, cfg.ethertype, POLL)
            .map_err(|e| {
                let hint = if e.kind() == io::ErrorKind::PermissionDenied {
                    " (raw Ethernet needs CAP_NET_RAW)"
                } else {
                    ""
                };
                io::Error::new(e.kind(), format!("ethernet {}: {e}{hint}", cfg.dev))
            })?;
        Ok(EthernetIface {
            cfg,
            sock,
            ifindex,
            mac,
            mtu,
            peers: Mutex::new(Peers::default()),
            send_errors: AtomicU64::new(0),
        })
    }

    /// Placeholder source address for received packets (frames have none in IP terms).
    pub(crate) fn src() -> SocketAddr {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    }

    fn peers(&self) -> std::sync::MutexGuard<'_, Peers> {
        self.peers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn send_to(&self, dst: [u8; 6], data: &[u8]) -> bool {
        let ok = crate::sys::packet_send(&self.sock, self.ifindex, self.cfg.ethertype, dst, data)
            .is_ok();
        if !ok {
            self.send_errors.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    /// Sends `data` to the peer with ID `peer`.
    pub(crate) fn send(&self, peer: PeerId, data: &[u8]) -> bool {
        let mac = self.peers().macs.get(usize::from(peer)).copied();
        mac.is_some_and(|m| self.send_to(m, data))
    }

    pub(crate) fn send_all(&self, data: &[u8]) {
        self.send_to(BROADCAST, data);
    }

    /// One broadcast frame reaches every peer, `except` too.
    pub(crate) fn send_all_except(&self, data: &[u8], _except: Option<PeerId>) {
        self.send_to(BROADCAST, data);
    }

    /// Starts the reader thread.
    pub(crate) fn start<'scope, 'env: 'scope>(
        &'env self,
        sc: &'scope Scope<'scope, 'env>,
        iface: u8,
        to_shard: &[ShardTx],
        stop: &'env AtomicBool,
        thread_name: &str,
    ) {
        let to_shard = to_shard.to_vec();
        std::thread::Builder::new()
            .name(format!("{thread_name}-eth{iface}"))
            .spawn_scoped(sc, move || self.read_loop(iface, &to_shard, stop))
            .expect("spawn Ethernet reader thread");
    }

    fn read_loop(&self, iface: u8, to_shard: &[ShardTx], stop: &AtomicBool) {
        let n = to_shard.len();
        let mut buf = vec![0u8; usize::from(self.mtu).max(1500)];
        while !stop.load(Ordering::Relaxed) {
            let (k, from) = match crate::sys::packet_recv(&self.sock, &mut buf) {
                Ok(x) => x,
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
                Err(e) => {
                    eprintln!("ethernet {}: read failed: {e}", self.cfg.dev);
                    return;
                }
            };
            // Multicast/broadcast sources aren't real senders; our own frames aren't peers.
            if k == 0 || from[0] & 1 == 1 || from == self.mac {
                continue;
            }
            let Some(peer) = self.peers().id(from) else {
                continue;
            };
            let p = &buf[..k];
            let mut batch: Vec<Option<Batch>> = (0..n).map(|_| None).collect();
            route(p, peer, n, |s| {
                batch[s]
                    .get_or_insert_with(Batch::default)
                    .push(iface, Self::src(), peer, p)
            });
            for (s, b) in batch.into_iter().enumerate() {
                if let Some(b) = b
                    && to_shard[s].send(b).is_err()
                {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_ids_are_stable() {
        let mut p = Peers::default();
        let a = [2, 0, 0, 0, 0, 1];
        let b = [2, 0, 0, 0, 0, 2];
        assert_eq!(p.id(a), Some(0));
        assert_eq!(p.id(b), Some(1));
        assert_eq!(p.id(a), Some(0));
        for i in 2..MAX_PEERS {
            let m = [2, 0, 0, 1, (i >> 8) as u8, i as u8];
            assert!(p.id(m).is_some());
        }
        assert_eq!(p.id([4; 6]), None);
        assert_eq!(p.id(b), Some(1));
    }
}

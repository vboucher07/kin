//! Bluetooth LE interface: an L2CAP connection-oriented channel (LE credit-based flow control)
//! to one board, e.g. a Heltec V3 running the retirust node firmware (its `ble.rs`). Each SDU
//! is one retirust packet, so no framing, and the channel's credits are its flow control. One
//! peer, ID 0, like a serial link.
//!
//! The PC is the central: it connects to the board's address on the board's PSM (a
//! `SOCK_SEQPACKET` socket, [`crate::sys::l2cap_connect`]) and reconnects whenever the link
//! drops, so a board that reboots (after an update) comes back by itself. No pairing: retirust
//! encrypts and authenticates sessions itself. Linux only (BlueZ in the kernel; `bluetoothd`
//! need not run, the adapter must be powered).
//!
//! Threads (inside [`crate::driver::Runner::run`]'s scope): a reader that connects, reads SDUs
//! and routes them to the shards, and a writer that drains a bounded queue into the current
//! connection (packets queued while there is none are dropped, like on a link that's down).

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::Scope;
use std::time::Duration;

use kin_net::node::PeerId;

use crate::driver::{Batch, route};

/// The one peer on the link.
pub(crate) const PEER: PeerId = 0;
/// The firmware's PSM (first of the LE dynamic range).
pub const DEFAULT_PSM: u16 = 0x0081;
/// The firmware's channel MTU: the largest packet either side sends.
pub const DEFAULT_MTU: u16 = 500;
const WRITE_QUEUE: usize = 64;
const POLL: Duration = Duration::from_millis(100);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Between failed connection attempts.
const RETRY: Duration = Duration::from_secs(2);

/// A Bluetooth LE interface (see the module docs).
#[derive(Debug)]
pub(crate) struct BleIface {
    addr: [u8; 6],
    random: bool,
    psm: u16,
    mtu: u16,
    link: Mutex<Option<Arc<File>>>,
    tx: SyncSender<Vec<u8>>,
    rx: Mutex<Option<Receiver<Vec<u8>>>>,
}

/// "aa:bb:cc:dd:ee:ff" as printed (most significant byte first).
pub fn parse_addr(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = s.split(':');
    for b in &mut out {
        let p = parts.next()?;
        if p.len() != 2 {
            return None;
        }
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

fn show(a: &[u8; 6]) -> String {
    a.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

impl BleIface {
    pub(crate) fn new(addr: [u8; 6], random: bool, psm: u16, mtu: u16) -> Self {
        let (tx, rx) = mpsc::sync_channel(WRITE_QUEUE);
        BleIface {
            addr,
            random,
            psm,
            mtu,
            link: Mutex::new(None),
            tx,
            rx: Mutex::new(Some(rx)),
        }
    }

    /// Placeholder source address for received packets (the link has none).
    pub(crate) fn src() -> SocketAddr {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    }

    pub(crate) fn send(&self, peer: PeerId, data: &[u8]) -> bool {
        peer == PEER && self.queue(data)
    }

    pub(crate) fn send_all(&self, data: &[u8]) {
        self.queue(data);
    }

    pub(crate) fn send_all_except(&self, data: &[u8], except: Option<PeerId>) {
        if except != Some(PEER) {
            self.queue(data);
        }
    }

    fn queue(&self, data: &[u8]) -> bool {
        self.connected() && self.tx.try_send(data.to_vec()).is_ok()
    }

    fn connected(&self) -> bool {
        self.link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    fn set_link(&self, f: Option<Arc<File>>) {
        *self.link.lock().unwrap_or_else(PoisonError::into_inner) = f;
    }

    /// Starts the reader (and connector) and writer threads.
    pub(crate) fn start<'scope, 'env: 'scope>(
        &'env self,
        sc: &'scope Scope<'scope, 'env>,
        iface: u8,
        to_shard: &[SyncSender<Batch>],
        stop: &'env AtomicBool,
        thread_name: &str,
    ) {
        let to_shard = to_shard.to_vec();
        std::thread::Builder::new()
            .name(format!("{thread_name}-ble{iface}r"))
            .spawn_scoped(sc, move || self.read_loop(iface, &to_shard, stop))
            .expect("spawn ble reader thread");
        let rx = self
            .rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(rx) = rx else { return };
        std::thread::Builder::new()
            .name(format!("{thread_name}-ble{iface}w"))
            .spawn_scoped(sc, move || self.write_loop(&rx, stop))
            .expect("spawn ble writer thread");
    }

    fn read_loop(&self, iface: u8, to_shard: &[SyncSender<Batch>], stop: &AtomicBool) {
        let n = to_shard.len();
        let mut buf = vec![0u8; usize::from(self.mtu)];
        let mut last_error = String::new();
        while !stop.load(Ordering::Relaxed) {
            let link = match crate::sys::l2cap_connect(
                self.addr,
                self.random,
                self.psm,
                self.mtu,
                CONNECT_TIMEOUT,
                POLL,
            ) {
                Ok(f) => Arc::new(f),
                Err(e) => {
                    // Once per distinct error: a board that's off retries quietly.
                    let text = e.to_string();
                    if text != last_error {
                        eprintln!(
                            "ble {}: connect failed: {text} (retrying)",
                            show(&self.addr)
                        );
                        last_error = text;
                    }
                    sleep_unless(stop, RETRY);
                    continue;
                }
            };
            eprintln!("ble {}: connected (psm {:#x})", show(&self.addr), self.psm);
            last_error.clear();
            self.set_link(Some(Arc::clone(&link)));
            while !stop.load(Ordering::Relaxed) {
                match (&*link).read(&mut buf) {
                    Ok(0) => break,
                    Ok(k) => {
                        let p = &buf[..k];
                        let mut pending: Vec<Option<Batch>> = (0..n).map(|_| None).collect();
                        route(p, PEER, n, |s| {
                            pending[s].get_or_insert_with(Batch::default).push(
                                iface,
                                Self::src(),
                                PEER,
                                p,
                            )
                        });
                        for (s, slot) in pending.iter_mut().enumerate() {
                            if let Some(b) = slot.take()
                                && to_shard[s].send(b).is_err()
                            {
                                return;
                            }
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) => {}
                    Err(e) => {
                        eprintln!("ble {}: link lost: {e}", show(&self.addr));
                        break;
                    }
                }
            }
            self.set_link(None);
            // The board is gone (for now): every shard's node stops routing through it.
            for tx in to_shard {
                let _ = tx.send(Batch::lost(iface, PEER));
            }
            sleep_unless(stop, Duration::from_millis(500));
        }
    }

    fn write_loop(&self, rx: &Receiver<Vec<u8>>, stop: &AtomicBool) {
        loop {
            match rx.recv_timeout(POLL) {
                Ok(p) => {
                    let link = self
                        .link
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone();
                    // A write blocks while the board has given no credits: that is the
                    // link's flow control. Errors end the connection on the reader's side.
                    if let Some(l) = link
                        && let Err(e) = (&*l).write(&p)
                        && e.kind() != io::ErrorKind::Interrupted
                    {
                        self.set_link(None);
                    }
                }
                Err(RecvTimeoutError::Timeout) if !stop.load(Ordering::Relaxed) => {}
                Err(_) => return,
            }
        }
    }
}

fn sleep_unless(stop: &AtomicBool, d: Duration) {
    let mut left = d;
    while !left.is_zero() && !stop.load(Ordering::Relaxed) {
        let step = left.min(POLL);
        std::thread::sleep(step);
        left -= step;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(
            parse_addr("02:11:22:33:44:55"),
            Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
        );
        assert_eq!(
            parse_addr("02:11:22:33:44:55".to_lowercase().as_str()),
            Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
        );
        for bad in [
            "",
            "02:11:22:33:44",
            "02:11:22:33:44:55:00",
            "2:11:22:33:44:55",
            "zz:11:22:33:44:55",
        ] {
            assert_eq!(parse_addr(bad), None, "{bad}");
        }
        assert_eq!(
            show(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
            "02:11:22:33:44:55"
        );
    }
}

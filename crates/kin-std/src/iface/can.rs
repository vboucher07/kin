//! CAN interface (Linux SocketCAN): Kin packets over a CAN bus, classic CAN or CAN FD, framed
//! as [`kin_net::wire::can`] describes. Every node on the bus has an address (`node=`, 1–254);
//! a peer's ID is its address. Packets for one peer go to its address, packets for everyone
//! to [`can::BROADCAST`].
//!
//! Threads (inside [`crate::driver::Runner::run`]'s scope): a reader that puts packets back
//! together and routes them to the shards, and a writer that drains a bounded queue (a full
//! queue drops the packet). Reads time out every 100 ms so the reader notices the run ending.
//! A full transmit queue in the kernel (`ENOBUFS`, common on real CAN controllers, whose
//! queues are short) makes the writer wait and retry.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Mutex, PoisonError};
use std::thread::Scope;
use std::time::Duration;

use kin_net::node::PeerId;
use kin_net::wire::can::{self, Event, Reassembler, Segmenter};

use crate::driver::{Batch, ShardTx, route};
use crate::sys::CAN_EFF_FLAG;

/// Packets queued for the writer before new ones are dropped.
const WRITE_QUEUE: usize = 256;
/// Largest packet put back together (and sent).
const MAX_PACKET: usize = 4096;
/// Senders whose packets can be in flight at once.
const SENDERS: usize = 32;
const POLL: Duration = Duration::from_millis(100);
/// `canfd_frame` flag: this is a CAN FD frame.
const CANFD_FDF: u8 = 0x04;
/// `canfd_frame` flag: switch to the data bit rate.
const CANFD_BRS: u8 = 0x01;
const CLASSIC_FRAME: usize = 16;
const FD_FRAME: usize = 72;

/// A queued packet and the bus address it goes to.
type Queued = (u8, Vec<u8>);

/// What a CAN interface is configured with.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CanConfig {
    /// SocketCAN interface, e.g. `can0`.
    pub dev: String,
    /// This node's bus address (1–254).
    pub node: u8,
    /// Send CAN FD frames (receiving both kinds either way).
    pub fd: bool,
    /// Data bytes per frame: 8 on classic CAN; a CAN FD length up to 64.
    pub frame_len: usize,
    /// Identifier prefix (13 bits).
    pub prefix: u16,
}

impl CanConfig {
    /// Classic CAN (8-byte frames) on `dev` as bus address `node`, with the default identifier
    /// prefix.
    pub fn new(dev: impl Into<String>, node: u8) -> Self {
        CanConfig {
            dev: dev.into(),
            node,
            fd: false,
            frame_len: 8,
            prefix: kin_net::wire::can::DEFAULT_PREFIX,
        }
    }
}

/// A CAN interface (see the module docs).
#[derive(Debug)]
pub(crate) struct CanIface {
    cfg: CanConfig,
    sock: File,
    tx: SyncSender<Queued>,
    rx: Mutex<Option<Receiver<Queued>>>,
    /// Frame sequences dropped on receive (gaps, bad CRC, too long).
    pub(crate) bad_packets: AtomicU64,
}

impl CanIface {
    /// Opens the socket now, so a missing device fails at startup.
    pub(crate) fn new(cfg: CanConfig) -> io::Result<Self> {
        let sock = crate::sys::can_open(&cfg.dev, true, cfg.prefix, cfg.node, can::BROADCAST, POLL)
            .map_err(|e| io::Error::new(e.kind(), format!("CAN {}: {e}", cfg.dev)))?;
        let (tx, rx) = mpsc::sync_channel(WRITE_QUEUE);
        Ok(CanIface {
            cfg,
            sock,
            tx,
            rx: Mutex::new(Some(rx)),
            bad_packets: AtomicU64::new(0),
        })
    }

    /// Placeholder source address for received packets (the bus has none).
    pub(crate) fn src() -> SocketAddr {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    }

    /// Queues `data` for the node at address `peer`.
    pub(crate) fn send(&self, peer: PeerId, data: &[u8]) -> bool {
        match u8::try_from(peer) {
            Ok(a) if a != can::BROADCAST && a != 0 && a != self.cfg.node => self.queue(a, data),
            _ => false,
        }
    }

    pub(crate) fn send_all(&self, data: &[u8]) {
        self.queue(can::BROADCAST, data);
    }

    /// A bus reaches everyone at once: `except` gets it too.
    pub(crate) fn send_all_except(&self, data: &[u8], _except: Option<PeerId>) {
        self.queue(can::BROADCAST, data);
    }

    fn queue(&self, dst: u8, data: &[u8]) -> bool {
        data.len() <= MAX_PACKET && self.tx.try_send((dst, data.to_vec())).is_ok()
    }

    /// Starts the reader and writer threads.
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
            .name(format!("{thread_name}-can{iface}r"))
            .spawn_scoped(sc, move || self.read_loop(iface, &to_shard, stop))
            .expect("spawn CAN reader thread");
        let rx = self
            .rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(rx) = rx else { return };
        std::thread::Builder::new()
            .name(format!("{thread_name}-can{iface}w"))
            .spawn_scoped(sc, move || self.write_loop(&rx, stop))
            .expect("spawn CAN writer thread");
    }

    fn read_loop(&self, iface: u8, to_shard: &[ShardTx], stop: &AtomicBool) {
        let n = to_shard.len();
        let mut r = Box::new(Reassembler::<{ MAX_PACKET + 2 }, SENDERS>::new());
        let mut frame = [0u8; FD_FRAME];
        while !stop.load(Ordering::Relaxed) {
            let k = match (&self.sock).read(&mut frame) {
                Ok(k) => k,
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
                    eprintln!("CAN {}: read failed: {e}", self.cfg.dev);
                    return;
                }
            };
            if k != CLASSIC_FRAME && k != FD_FRAME {
                continue;
            }
            let id = u32::from_ne_bytes([frame[0], frame[1], frame[2], frame[3]]);
            if id & CAN_EFF_FLAG == 0 {
                continue;
            }
            let Some((_, src)) = can::parse_id(id & 0x1FFF_FFFF, self.cfg.prefix) else {
                continue;
            };
            if src == self.cfg.node || src == can::BROADCAST || src == 0 {
                continue;
            }
            let len = usize::from(frame[4]).min(k - 8);
            match r.push(src, &frame[8..8 + len]) {
                Some(Event::Packet(p)) => {
                    let mut batch: Vec<Option<Batch>> = (0..n).map(|_| None).collect();
                    route(p, PeerId::from(src), n, |s| {
                        batch[s].get_or_insert_with(Batch::default).push(
                            iface,
                            Self::src(),
                            PeerId::from(src),
                            p,
                        )
                    });
                    for (s, b) in batch.into_iter().enumerate() {
                        if let Some(b) = b
                            && to_shard[s].send(b).is_err()
                        {
                            return;
                        }
                    }
                }
                Some(Event::Dropped(_)) => {
                    self.bad_packets.fetch_add(1, Ordering::Relaxed);
                }
                None => {}
            }
        }
    }

    fn write_loop(&self, rx: &Receiver<Queued>, stop: &AtomicBool) {
        let mut tid: u8 = 0;
        let mut data = [0u8; can::FD_LEN];
        let mut frame = [0u8; FD_FRAME];
        loop {
            let (dst, p) = match rx.recv_timeout(POLL) {
                Ok(x) => x,
                Err(RecvTimeoutError::Timeout) if !stop.load(Ordering::Relaxed) => continue,
                Err(_) => return,
            };
            tid = tid.wrapping_add(1) & 3;
            let Some(mut seg) = Segmenter::new(&p, tid, self.cfg.frame_len, self.cfg.fd) else {
                continue;
            };
            let id = CAN_EFF_FLAG | can::can_id(self.cfg.prefix, dst, self.cfg.node);
            while let Some(len) = seg.next_frame(&mut data) {
                frame.fill(0);
                frame[..4].copy_from_slice(&id.to_ne_bytes());
                frame[4] = len as u8;
                let size = if self.cfg.fd {
                    frame[5] = CANFD_FDF | CANFD_BRS;
                    FD_FRAME
                } else {
                    CLASSIC_FRAME
                };
                frame[8..8 + len].copy_from_slice(&data[..len]);
                if !self.write_frame(&frame[..size], stop) {
                    // The rest of this packet would be dropped by the receiver anyway.
                    break;
                }
            }
        }
    }

    /// Writes one frame, waiting while the kernel's transmit queue is full. False if it was
    /// given up on.
    fn write_frame(&self, f: &[u8], stop: &AtomicBool) -> bool {
        // ENOBUFS: the controller's queue is full; it drains at the bus rate.
        const ENOBUFS: i32 = 105;
        let mut waited = Duration::ZERO;
        loop {
            match (&self.sock).write(f) {
                Ok(_) => return true,
                Err(e) if e.raw_os_error() == Some(ENOBUFS) && waited < Duration::from_secs(1) => {
                    if stop.load(Ordering::Relaxed) {
                        return false;
                    }
                    std::thread::sleep(Duration::from_micros(500));
                    waited += Duration::from_micros(500);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    eprintln!("CAN {}: write failed: {e}", self.cfg.dev);
                    return false;
                }
            }
        }
    }
}

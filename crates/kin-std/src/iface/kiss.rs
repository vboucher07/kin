//! KISS interface: Kin over a packet radio TNC or software modem (Direwolf, hardware TNCs,
//! radios with a built-in TNC), one packet per KISS data frame ([`kin_net::wire::kiss`]).
//! The TNC is reached over a serial port or TCP (Direwolf listens on port 8001).
//!
//! The TNC handles channel access (carrier sense, persistence). Without `node=` the link has
//! one peer; with it, every Kin station on the channel is a peer, with the same addressing as
//! a multi-drop serial line (`super::serial::Bus`).
//!
//! Threads (inside [`crate::driver::Runner::run`]'s scope): a supervisor that (re)opens the
//! connection, retrying after 1 s and doubling up to 30 s, and per connection a reader and a
//! writer; the writer drains a bounded queue (a full queue drops the packet).

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Mutex, PoisonError};
use std::thread::Scope;
use std::time::{Duration, Instant};

use kin_net::node::PeerId;
use kin_net::wire::kiss::{self, Decoder, Event};

use crate::driver::{Batch, ShardTx, route};
use crate::iface::serial::{BUS_BROADCAST, Bus, PEER, open_port};

/// Packets queued for the writer before new ones are dropped (a slow radio link).
const WRITE_QUEUE: usize = 64;
/// Largest packet accepted.
const MAX_PACKET: usize = 4096;
const POLL: Duration = Duration::from_millis(100);
/// Default MTU: what most TNCs accept in one frame.
pub const DEFAULT_MTU: u16 = 500;

/// Where the TNC is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KissTarget {
    /// A serial port at a baud rate.
    Serial {
        /// Path to the serial device connected to the TNC.
        device: PathBuf,
        /// Line speed in baud.
        baud: u32,
    },
    /// A TCP `host:port` (Direwolf's KISS port, a network TNC).
    Tcp(String),
}

impl std::fmt::Display for KissTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KissTarget::Serial { device, .. } => write!(f, "{}", device.display()),
            KissTarget::Tcp(a) => write!(f, "{a}"),
        }
    }
}

/// What a KISS interface is configured with.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KissConfig {
    /// Serial device or TCP address used to reach the TNC.
    pub target: KissTarget,
    /// TNC port (0–15) for multi-port TNCs.
    pub port: u8,
    /// This station's address on a shared channel; `None`: one peer.
    pub node: Option<u8>,
}

impl KissConfig {
    /// A TNC reached through `target`, on port 0, with one peer.
    pub fn new(target: KissTarget) -> Self {
        KissConfig {
            target,
            port: 0,
            node: None,
        }
    }
}

/// A KISS interface (see the module docs).
#[derive(Debug)]
pub(crate) struct KissIface {
    cfg: KissConfig,
    bus: Option<Bus>,
    tx: SyncSender<Vec<u8>>,
    rx: Mutex<Option<Receiver<Vec<u8>>>>,
    /// Frames dropped on receive (too long, bad escapes).
    pub(crate) bad_frames: AtomicU64,
}

/// One open connection to the TNC.
struct Conn {
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    /// Ends the connection so blocked reads return.
    end: Box<dyn FnMut() + Send>,
}

impl KissIface {
    /// Checks the target: a serial port must open, a TCP address must resolve.
    pub(crate) fn new(cfg: KissConfig) -> io::Result<Self> {
        match &cfg.target {
            KissTarget::Serial { device, baud } => drop(open_port(device, *baud)?),
            KissTarget::Tcp(a) => {
                a.to_socket_addrs()?.next().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, format!("{a}: no address"))
                })?;
            }
        }
        let (tx, rx) = mpsc::sync_channel(WRITE_QUEUE);
        Ok(KissIface {
            bus: cfg.node.map(|n| Bus::new(n, Duration::ZERO)),
            cfg,
            tx,
            rx: Mutex::new(Some(rx)),
            bad_frames: AtomicU64::new(0),
        })
    }

    /// Placeholder source address for received packets (the link has none).
    pub(crate) fn src() -> SocketAddr {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    }

    pub(crate) fn send(&self, peer: PeerId, data: &[u8]) -> bool {
        match &self.bus {
            None => peer == PEER && self.queue(data.to_vec()),
            Some(b) => match u8::try_from(peer) {
                Ok(a) if a != 0 && a != BUS_BROADCAST && a != b.node => self.queue(b.wrap(a, data)),
                _ => false,
            },
        }
    }

    pub(crate) fn send_all(&self, data: &[u8]) {
        match &self.bus {
            None => self.queue(data.to_vec()),
            Some(b) => self.queue(b.wrap(BUS_BROADCAST, data)),
        };
    }

    /// A radio channel reaches everyone, `except` too.
    pub(crate) fn send_all_except(&self, data: &[u8], except: Option<PeerId>) {
        if self.bus.is_some() || except != Some(PEER) {
            self.send_all(data);
        }
    }

    fn queue(&self, frame: Vec<u8>) -> bool {
        frame.len() <= MAX_PACKET + 2 && self.tx.try_send(frame).is_ok()
    }

    fn open(&self) -> io::Result<Conn> {
        match &self.cfg.target {
            KissTarget::Serial { device, baud } => {
                let port = std::sync::Arc::new(open_port(device, *baud)?);
                let (r, w) = (port.clone(), port);
                Ok(Conn {
                    reader: Box::new(ArcIo(r)),
                    writer: Box::new(ArcIo(w)),
                    end: Box::new(|| {}),
                })
            }
            KissTarget::Tcp(a) => {
                let addr = a.to_socket_addrs()?.next().ok_or(io::ErrorKind::NotFound)?;
                let s = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
                s.set_nodelay(true)?;
                s.set_read_timeout(Some(POLL))?;
                let (r, w, e) = (s.try_clone()?, s.try_clone()?, s);
                Ok(Conn {
                    reader: Box::new(r),
                    writer: Box::new(w),
                    end: Box::new(move || {
                        let _ = e.shutdown(Shutdown::Both);
                    }),
                })
            }
        }
    }

    /// Starts the supervisor thread.
    pub(crate) fn start<'scope, 'env: 'scope>(
        &'env self,
        sc: &'scope Scope<'scope, 'env>,
        iface: u8,
        to_shard: &[ShardTx],
        stop: &'env AtomicBool,
        thread_name: &str,
    ) {
        let rx = self
            .rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(rx) = rx else { return };
        let to_shard = to_shard.to_vec();
        let name = format!("{thread_name}-kiss{iface}");
        std::thread::Builder::new()
            .name(name.clone())
            .spawn_scoped(sc, move || {
                self.supervise(iface, &to_shard, &rx, stop, &name)
            })
            .expect("spawn KISS thread");
    }

    fn supervise(
        &self,
        iface: u8,
        to_shard: &[ShardTx],
        rx: &Receiver<Vec<u8>>,
        stop: &AtomicBool,
        name: &str,
    ) {
        let label = format!("kiss {}", self.cfg.target);
        let mut backoff = Duration::from_secs(1);
        while !stop.load(Ordering::Relaxed) {
            let started = Instant::now();
            match self.open() {
                Ok(c) => self.run(c, iface, to_shard, rx, stop, name, &label),
                Err(e) => eprintln!("{label}: {e}"),
            }
            if started.elapsed() > Duration::from_secs(10) {
                backoff = Duration::from_secs(1);
            }
            let until = Instant::now() + backoff;
            while !stop.load(Ordering::Relaxed) && Instant::now() < until {
                std::thread::sleep(POLL);
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run(
        &self,
        c: Conn,
        iface: u8,
        to_shard: &[ShardTx],
        rx: &Receiver<Vec<u8>>,
        stop: &AtomicBool,
        name: &str,
        label: &str,
    ) {
        let Conn {
            mut reader,
            mut writer,
            mut end,
        } = c;
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            let done = &done;
            let r = std::thread::Builder::new()
                .name(format!("{name}r"))
                .spawn_scoped(s, move || {
                    if let Err(e) = self.read_loop(&mut *reader, iface, to_shard, done)
                        && !done.load(Ordering::Relaxed)
                    {
                        eprintln!("{label}: read failed: {e}");
                    }
                    done.store(true, Ordering::Relaxed);
                });
            if r.is_ok() {
                // The writer runs here: the queue's receiver stays on this thread.
                if let Err(e) = self.write_loop(&mut *writer, rx, done, stop)
                    && !done.load(Ordering::Relaxed)
                {
                    eprintln!("{label}: write failed: {e}");
                }
            }
            done.store(true, Ordering::Relaxed);
            end();
        });
    }

    fn read_loop(
        &self,
        r: &mut dyn Read,
        iface: u8,
        to_shard: &[ShardTx],
        done: &AtomicBool,
    ) -> io::Result<()> {
        let n = to_shard.len();
        let mut d = Box::new(Decoder::<{ MAX_PACKET + 3 }>::new());
        let mut chunk = [0u8; 1024];
        while !done.load(Ordering::Relaxed) {
            let k = match r.read(&mut chunk) {
                Ok(0) if matches!(self.cfg.target, KissTarget::Tcp(_)) => {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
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
                Err(e) => return Err(e),
            };
            for &b in &chunk[..k] {
                let (p, peer) = match d.push(b) {
                    Some(Event::Data { port, data }) if port == self.cfg.port => match &self.bus {
                        None => (data, PEER),
                        Some(bus) => match bus.unwrap(data) {
                            Some((src, p)) => (p, PeerId::from(src)),
                            None => continue,
                        },
                    },
                    Some(Event::Bad) => {
                        self.bad_frames.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    _ => continue,
                };
                if p.is_empty() {
                    continue;
                }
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
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    fn write_loop(
        &self,
        w: &mut dyn Write,
        rx: &Receiver<Vec<u8>>,
        done: &AtomicBool,
        stop: &AtomicBool,
    ) -> io::Result<()> {
        let mut out = vec![0u8; kiss::encoded_len(MAX_PACKET + 2)];
        while !done.load(Ordering::Relaxed) && !stop.load(Ordering::Relaxed) {
            let p = match rx.recv_timeout(POLL) {
                Ok(p) => p,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            };
            if let Some(n) = kiss::encode(self.cfg.port, &p, &mut out) {
                w.write_all(&out[..n])?;
                w.flush()?;
            }
        }
        Ok(())
    }
}

/// Reads and writes through a shared serial port.
struct ArcIo(std::sync::Arc<crate::iface::serial::Port>);

impl Read for ArcIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buf)
    }
}

impl Write for ArcIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.0).write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

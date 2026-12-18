//! TCP interface: one peer per connection, packets framed as `len u16 LE ‖ packet`.
//!
//! Threads (all inside [`crate::driver::Runner::run`]'s scope, stopping within
//! [`POLL`] of the run ending):
//! - **one reader per interface** that accepts connections and reads every connection's
//!   non-blocking socket as it becomes readable ([`crate::sys::poll`]; a short sleep and a scan
//!   where that isn't supported), cuts frames and routes them to the shards like the UDP
//!   receive thread does;
//! - one connector thread per `connect` target, which hands each connection to the reader and
//!   reconnects with a backoff from 1 s up to 30 s once it closes;
//! - per connection, a writer that drains a bounded queue. A full queue drops the packet, as a
//!   full UDP send buffer would: the sessions' congestion control sees the loss, and a slow TCP
//!   link never blocks a node thread.
//!
//! At most [`MAX_CONNS`] connections per interface, so at most that many writers (milestone
//! 3.5 §4, stress finding B6): when full, a new one replaces the oldest that sent only junk
//! (no valid frame: a packet with a known type, or with a network key a valid MAC), else the
//! oldest that sent nothing yet, else the valid one idle longest. A connection that sends bytes but no valid frame within [`FIRST_FRAME`] is
//! closed; one that sends nothing stays (a client may only listen for announces).
//!
//! TCP isn't the hot path (it's for links where UDP doesn't get through), so packets are
//! copied once into the writer queue.
//!
//! With a network key ([`super::netkey`]) control packets are sealed on the way into the
//! writer queue and checked on the reader thread. A control packet with a missing or wrong
//! MAC closes the connection (TCP doesn't corrupt packets, so only a stranger or a wrong key
//! sends one), and data packets are dropped until the connection has delivered a valid MAC.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::Scope;
use std::time::{Duration, Instant};

use kin_net::node::PeerId;
use kin_net::wire::packet::peek_type;

use super::netkey::{NetKey, needs_mac};
use crate::driver::{Batch, route};

/// How often blocked threads check whether the run is over.
const POLL: Duration = Duration::from_millis(50);
/// Packets queued for one connection's writer before new ones are dropped.
const WRITE_QUEUE: usize = 1024;
/// Connect attempt timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// A connection whose sent data stays unacknowledged this long is dead (`TCP_USER_TIMEOUT`):
/// e.g. its local address went away when the node moved networks. It then closes and the
/// interface reconnects while the sessions over it are still repairing (`repair_ms`, 10 s).
/// Without it Linux retransmits for ~15 minutes.
const DEAD_AFTER: Duration = Duration::from_secs(5);
/// Keepalives on a silent connection: after this long, every [`KEEPALIVE_EVERY`], and
/// [`KEEPALIVE_COUNT`] unanswered ones close it.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(5);
const KEEPALIVE_EVERY: Duration = Duration::from_secs(2);
const KEEPALIVE_COUNT: u32 = 3;
/// Reconnect backoff bounds.
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// A connection that lasted this long resets the backoff.
const STABLE: Duration = Duration::from_secs(10);
/// Connections per interface (accepted and opened).
pub(crate) const MAX_CONNS: usize = 64;
/// A connection that sends bytes must send a valid frame within this long.
pub(crate) const FIRST_FRAME: Duration = Duration::from_secs(10);
/// The shortest frame counted as valid (a type byte and a 4-byte label at least, with more
/// behind them); only a hint against junk, the node checks the rest.
const MIN_VALID_FRAME: usize = 8;

/// A TCP interface (see the module docs).
#[derive(Debug)]
pub(crate) struct TcpIface {
    listener: Option<TcpListener>,
    connect: Vec<String>,
    key: Option<NetKey>,
    conns: Mutex<Conns>,
}

#[derive(Debug)]
struct Conns {
    by_peer: HashMap<PeerId, SyncSender<Vec<u8>>>,
    /// Next peer ID to try; IDs stay below `cap` (the shards' peer tables).
    cursor: u16,
    cap: u16,
}

/// One connection, owned by the reader thread.
struct Conn {
    s: TcpStream,
    src: SocketAddr,
    peer: PeerId,
    /// It sent a valid frame (or we opened it).
    valid: bool,
    /// It sent some bytes.
    heard: bool,
    buf: Vec<u8>,
    /// Keyed: whether this connection has delivered a valid MAC yet.
    trusted: bool,
    opened: Instant,
    last_rx: Instant,
    /// Tells the writer (and the connector that opened it) that the connection is gone.
    closed: Arc<AtomicBool>,
}

/// A connection a connector thread opened, and the flag it waits on.
type Opened = (TcpStream, Arc<AtomicBool>);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl TcpIface {
    /// Binds the listener (if any) now, so a bad address fails at startup. Peer IDs are
    /// handed out below `peer_cap`.
    pub(crate) fn new(
        listen: Option<SocketAddr>,
        connect: Vec<String>,
        key: Option<NetKey>,
        peer_cap: u16,
    ) -> io::Result<Self> {
        let listener = listen.map(TcpListener::bind).transpose()?;
        if let Some(l) = &listener {
            l.set_nonblocking(true)?;
        }
        Ok(TcpIface {
            listener,
            connect,
            key,
            conns: Mutex::new(Conns {
                by_peer: HashMap::new(),
                cursor: 0,
                cap: peer_cap.max(1),
            }),
        })
    }

    /// The listener's address.
    pub(crate) fn local_addr(&self) -> Option<SocketAddr> {
        self.listener.as_ref().and_then(|l| l.local_addr().ok())
    }

    /// `data` as it goes on the wire (sealed if the interface has a key).
    fn frame(&self, data: &[u8]) -> Vec<u8> {
        match &self.key {
            Some(k) => k.seal(data),
            None => data.to_vec(),
        }
    }

    /// Queues `data` for `peer`. False if the peer is gone or its queue is full.
    pub(crate) fn send(&self, peer: PeerId, data: &[u8]) -> bool {
        let c = lock(&self.conns);
        c.by_peer
            .get(&peer)
            .is_some_and(|tx| tx.try_send(self.frame(data)).is_ok())
    }

    /// Queues `data` for every connected peer (a broadcast).
    pub(crate) fn send_all(&self, data: &[u8]) {
        let p = self.frame(data);
        let c = lock(&self.conns);
        for tx in c.by_peer.values() {
            match tx.try_send(p.clone()) {
                Ok(()) | Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {}
            }
        }
    }

    /// Queues `data` for every connected peer but `except` (a relay passing a packet on).
    pub(crate) fn send_all_except(&self, data: &[u8], except: Option<PeerId>) {
        let p = self.frame(data);
        let c = lock(&self.conns);
        for (peer, tx) in &c.by_peer {
            if Some(*peer) != except {
                let _ = tx.try_send(p.clone());
            }
        }
    }

    fn register(&self, tx: SyncSender<Vec<u8>>) -> Option<PeerId> {
        let mut c = lock(&self.conns);
        for _ in 0..c.cap {
            let id = c.cursor;
            c.cursor = (c.cursor + 1) % c.cap;
            if let std::collections::hash_map::Entry::Vacant(e) = c.by_peer.entry(id) {
                e.insert(tx);
                return Some(id);
            }
        }
        None
    }

    fn unregister(&self, peer: PeerId) {
        lock(&self.conns).by_peer.remove(&peer);
    }

    /// Starts the reader and connector threads in `sc`. Received packets go to `to_shard`
    /// as interface `iface`.
    pub(crate) fn start<'scope, 'env: 'scope>(
        &'env self,
        sc: &'scope Scope<'scope, 'env>,
        iface: u8,
        to_shard: &[SyncSender<Batch>],
        stop: &'env AtomicBool,
        thread_name: &str,
    ) {
        let (opened_tx, opened_rx) = mpsc::channel::<Opened>();
        let to_shard = to_shard.to_vec();
        std::thread::Builder::new()
            .name(format!("{thread_name}-tcp{iface}"))
            .spawn_scoped(sc, move || {
                self.read_loop(sc, iface, &to_shard, &opened_rx, stop);
            })
            .expect("spawn TCP reader thread");
        for target in &self.connect {
            let opened_tx = opened_tx.clone();
            std::thread::Builder::new()
                .name(format!("{thread_name}-tcp{iface}c"))
                .spawn_scoped(sc, move || {
                    let mut backoff = BACKOFF_MIN;
                    while !stop.load(Ordering::Relaxed) {
                        if let Some(s) = connect(target) {
                            let t = Instant::now();
                            let closed = Arc::new(AtomicBool::new(false));
                            if opened_tx.send((s, closed.clone())).is_err() {
                                return; // The reader is gone: the run is over.
                            }
                            while !closed.load(Ordering::Relaxed) && !stop.load(Ordering::Relaxed) {
                                std::thread::sleep(POLL);
                            }
                            if t.elapsed() >= STABLE {
                                backoff = BACKOFF_MIN;
                            }
                        }
                        sleep_unless(stop, backoff);
                        backoff = (backoff * 2).min(BACKOFF_MAX);
                    }
                })
                .expect("spawn TCP connector thread");
        }
    }

    /// The reader thread: accepts, reads every connection, enforces the limits.
    fn read_loop<'scope, 'env: 'scope>(
        &'env self,
        sc: &'scope Scope<'scope, 'env>,
        iface: u8,
        to_shard: &[SyncSender<Batch>],
        opened: &Receiver<Opened>,
        stop: &'env AtomicBool,
    ) {
        let n = to_shard.len();
        let mut conns: Vec<Conn> = Vec::new();
        let mut ready: Vec<bool> = Vec::new();
        let mut chunk = vec![0u8; 64 << 10];
        let mut pending: Vec<Option<Batch>> = (0..n).map(|_| None).collect();
        while !stop.load(Ordering::Relaxed) {
            while let Ok((s, closed)) = opened.try_recv() {
                if let Some(c) = self.adopt(sc, &mut conns, s, Some(closed), iface, stop) {
                    conns.push(c);
                }
            }
            let listen_ready = wait(self.listener.as_ref(), &conns, &mut ready);
            if listen_ready && let Some(l) = &self.listener {
                while let Ok((s, _)) = l.accept() {
                    if let Some(c) = self.adopt(sc, &mut conns, s, None, iface, stop) {
                        conns.push(c);
                        ready.push(true);
                    }
                }
            }
            let now = Instant::now();
            let mut i = 0;
            while i < conns.len() {
                let keep = if ready.get(i).copied().unwrap_or(true) {
                    self.read_conn(&mut conns[i], &mut chunk, iface, n, &mut pending)
                } else {
                    true
                };
                let c = &conns[i];
                let late = c.heard && !c.valid && now >= c.opened + FIRST_FRAME;
                if keep && !late {
                    i += 1;
                } else {
                    // A neighbour gone: every shard's node stops routing through it.
                    let peer = conns[i].peer;
                    for tx in to_shard {
                        let _ = tx.send(Batch::lost(iface, peer));
                    }
                    self.close(conns.swap_remove(i));
                    if i < ready.len() {
                        ready.swap_remove(i);
                    }
                }
            }
            for (k, slot) in pending.iter_mut().enumerate() {
                if let Some(b) = slot.take()
                    && to_shard[k].send(b).is_err()
                {
                    return; // The shards are done.
                }
            }
        }
        for c in conns {
            self.close(c);
        }
    }

    /// Takes a new connection (`closed` given: one we opened): makes room under
    /// [`MAX_CONNS`], registers it and starts its writer.
    fn adopt<'scope, 'env: 'scope>(
        &'env self,
        sc: &'scope Scope<'scope, 'env>,
        conns: &mut Vec<Conn>,
        s: TcpStream,
        closed: Option<Arc<AtomicBool>>,
        iface: u8,
        stop: &'env AtomicBool,
    ) -> Option<Conn> {
        let src = s.peer_addr().ok()?;
        s.set_nonblocking(true).ok()?;
        let _ = s.set_nodelay(true);
        let _ = crate::sys::tcp_liveness(
            &s,
            DEAD_AFTER,
            KEEPALIVE_IDLE,
            KEEPALIVE_EVERY,
            KEEPALIVE_COUNT,
        );
        let now = Instant::now();
        if conns.len() >= MAX_CONNS {
            // The oldest that sent only junk, else the oldest that sent nothing yet, else the
            // valid one idle longest.
            let oldest = |f: &dyn Fn(&Conn) -> bool| {
                conns
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| f(c))
                    .min_by_key(|(_, c)| c.opened)
                    .map(|(i, _)| i)
            };
            let victim = oldest(&|c| c.heard && !c.valid)
                .or_else(|| oldest(&|c| !c.valid))
                .or_else(|| {
                    conns
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, c)| c.last_rx)
                        .map(|(i, _)| i)
                })?;
            self.close(conns.swap_remove(victim));
        }
        let valid = closed.is_some();
        let closed = closed.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        let Some(peer) = self.start_writer(sc, &s, &closed, iface, stop) else {
            closed.store(true, Ordering::Relaxed);
            let _ = s.shutdown(Shutdown::Both);
            return None;
        };
        Some(Conn {
            s,
            src,
            peer,
            valid,
            heard: false,
            buf: Vec::new(),
            trusted: self.key.is_none(),
            opened: now,
            last_rx: now,
            closed,
        })
    }

    /// Registers a connection as a peer and starts its writer. `None` if the peer table is
    /// full.
    fn start_writer<'scope, 'env: 'scope>(
        &'env self,
        sc: &'scope Scope<'scope, 'env>,
        s: &TcpStream,
        closed: &Arc<AtomicBool>,
        iface: u8,
        stop: &'env AtomicBool,
    ) -> Option<PeerId> {
        let w = s.try_clone().ok()?;
        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(WRITE_QUEUE);
        let peer = self.register(tx)?;
        let closed = closed.clone();
        let started = std::thread::Builder::new()
            .name(format!("tcp{iface}w-{peer}"))
            .spawn_scoped(sc, move || {
                let mut out = Vec::with_capacity(64 << 10);
                let gone = || closed.load(Ordering::Relaxed) || stop.load(Ordering::Relaxed);
                loop {
                    match rx.recv_timeout(POLL) {
                        Ok(p) => {
                            out.clear();
                            let mut ok = push_frame(&mut out, &p);
                            while ok
                                && out.len() < 64 << 10
                                && let Ok(p) = rx.try_recv()
                            {
                                ok = push_frame(&mut out, &p);
                            }
                            if !ok || write_all(&w, &out, &gone).is_err() {
                                break;
                            }
                        }
                        Err(RecvTimeoutError::Timeout) if !gone() => {}
                        Err(_) => break,
                    }
                }
                let _ = w.shutdown(Shutdown::Both); // Ends the reader's side too.
            });
        if started.is_err() {
            self.unregister(peer);
            return None;
        }
        Some(peer)
    }

    /// Reads what `c` has and routes complete frames. False when the connection is done.
    fn read_conn(
        &self,
        c: &mut Conn,
        chunk: &mut [u8],
        iface: u8,
        n: usize,
        pending: &mut [Option<Batch>],
    ) -> bool {
        // A few reads per round, so one busy connection doesn't starve the others.
        for _ in 0..4 {
            match (&c.s).read(chunk) {
                Ok(0) => return false,
                Ok(k) => {
                    c.buf.extend_from_slice(&chunk[..k]);
                    c.last_rx = Instant::now();
                    c.heard = true;
                    if k < chunk.len() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => return false,
            }
        }
        let mut off = 0;
        let mut keep = true;
        while c.buf.len() - off >= 2 {
            let len = usize::from(u16::from_le_bytes([c.buf[off], c.buf[off + 1]]));
            if c.buf.len() - off - 2 < len {
                break;
            }
            let start = off + 2;
            off += 2 + len;
            let mut p = &c.buf[start..start + len];
            if let Some(k) = &self.key {
                if p.first().is_some_and(|&f| needs_mac(f)) {
                    let Some(body) = k.open(p) else {
                        eprintln!(
                            "tcp interface {iface}: {} sent a packet without a valid network \
                             key MAC; closing the connection",
                            c.src
                        );
                        keep = false;
                        break;
                    };
                    p = body;
                    c.trusted = true;
                } else if !c.trusted {
                    continue;
                }
            }
            if !c.valid {
                if !(c.trusted && p.len() >= MIN_VALID_FRAME && peek_type(p).is_ok()) {
                    continue; // Junk before the first valid frame.
                }
                c.valid = true;
            }
            let peer = c.peer;
            let src = c.src;
            route(p, peer, n, |k| {
                pending[k]
                    .get_or_insert_with(Batch::default)
                    .push(iface, src, peer, p)
            });
        }
        c.buf.drain(..off);
        keep
    }

    /// Closes `c`: its peer goes away, its writer and (if we opened it) its connector learn.
    fn close(&self, c: Conn) {
        self.unregister(c.peer); // Drops the queue's sender: the writer stops.
        c.closed.store(true, Ordering::Relaxed);
        let _ = c.s.shutdown(Shutdown::Both);
    }
}

/// Waits up to [`POLL`] for the listener or a connection to be readable; fills `ready` (one
/// flag per connection) and returns whether the listener is. Without `poll` (not Linux),
/// sleeps a little and reports everything ready: the sockets are non-blocking.
fn wait(listener: Option<&TcpListener>, conns: &[Conn], ready: &mut Vec<bool>) -> bool {
    ready.clear();
    #[cfg(any(unix, windows))]
    {
        use crate::sys::{PollFd, poll};
        #[cfg(unix)]
        let raw_stream = |s: &TcpStream| std::os::fd::AsRawFd::as_raw_fd(s);
        #[cfg(windows)]
        let raw_stream = |s: &TcpStream| std::os::windows::io::AsRawSocket::as_raw_socket(s);
        #[cfg(unix)]
        let raw_listener = |l: &TcpListener| std::os::fd::AsRawFd::as_raw_fd(l);
        #[cfg(windows)]
        let raw_listener = |l: &TcpListener| std::os::windows::io::AsRawSocket::as_raw_socket(l);

        let mut fds: Vec<PollFd> = Vec::with_capacity(conns.len() + 1);
        fds.extend(
            conns
                .iter()
                .map(|c| PollFd::new(raw_stream(&c.s), true, false)),
        );
        if let Some(l) = listener {
            fds.push(PollFd::new(raw_listener(l), true, false));
        }
        if poll(&mut fds, POLL).is_ok() {
            ready.extend(fds.iter().take(conns.len()).map(|f| f.ready));
            return listener.is_some() && fds.last().is_some_and(|f| f.ready);
        }
    }
    std::thread::sleep(Duration::from_millis(5));
    ready.resize(conns.len(), true);
    listener.is_some()
}

/// Appends `p` framed. False if it's too long for a frame.
fn push_frame(out: &mut Vec<u8>, p: &[u8]) -> bool {
    let Ok(len) = u16::try_from(p.len()) else {
        return false;
    };
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(p);
    true
}

/// Writes all of `data` to a non-blocking socket, waiting for room, until `gone()`.
fn write_all(mut w: &TcpStream, mut data: &[u8], gone: &impl Fn() -> bool) -> io::Result<()> {
    while !data.is_empty() {
        match w.write(data) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(k) => data = &data[k..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if gone() {
                    return Err(e);
                }
                wait_writable(w);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Waits up to [`POLL`] for room in `w`'s send buffer.
fn wait_writable(w: &TcpStream) {
    #[cfg(any(unix, windows))]
    {
        use crate::sys::{PollFd, poll};
        #[cfg(unix)]
        let h = std::os::fd::AsRawFd::as_raw_fd(w);
        #[cfg(windows)]
        let h = std::os::windows::io::AsRawSocket::as_raw_socket(w);
        let mut fds = [PollFd::new(h, false, true)];
        if poll(&mut fds, POLL).is_ok() {
            return;
        }
    }
    let _ = w;
    std::thread::sleep(Duration::from_millis(1));
}

/// Resolves `target` and connects to the first address that answers.
fn connect(target: &str) -> Option<TcpStream> {
    target
        .to_socket_addrs()
        .ok()?
        .find_map(|a| TcpStream::connect_timeout(&a, CONNECT_TIMEOUT).ok())
}

fn sleep_unless(stop: &AtomicBool, d: Duration) {
    let end = Instant::now() + d;
    while !stop.load(Ordering::Relaxed) {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        std::thread::sleep(left.min(POLL));
    }
}

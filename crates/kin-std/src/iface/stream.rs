//! Stream interface: Kin's serial framing ([`kin_net::wire::serial`], COBS with a CRC) over
//! any byte stream, so Kin runs over anything that carries bytes:
//!
//! - `-- COMMAND ARGS...`: a spawned command's stdin and stdout (`ssh host kin link PATH`,
//!   `socat`, a radio's vendor tool). One peer; restarted when it exits.
//! - `connect=PATH`: a Unix socket. One peer; reconnected when it closes.
//! - `listen=PATH`: a Unix socket others connect to (`kin link PATH`); each connection is a
//!   peer.
//!
//! Each connection has a reader thread (deframing and routing to the shards, as on a serial
//! port), a writer thread draining a bounded queue (a full queue drops the packet), and a
//! supervisor that, when the connection ends or the node stops, kills the command or shuts the
//! socket down so both threads finish. A restart waits 1 s, doubling to 30 s while it keeps
//! failing.

use std::collections::HashMap;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::Scope;
use std::time::{Duration, Instant};

use kin_net::node::PeerId;

use crate::driver::ShardTx;
use crate::iface::serial::{BUS_BROADCAST, Bus, read_frames, write_frames};

/// Packets queued per connection before new ones are dropped.
const WRITE_QUEUE: usize = 256;
/// How often supervisors look at their connection and the stop flag.
const TICK: Duration = Duration::from_millis(100);
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(30);
/// A connection that lasted this long resets the retry delay.
const STABLE: Duration = Duration::from_secs(10);
/// Most simultaneous connections on a listening interface.
#[cfg(unix)]
const MAX_CONNS: usize = 256;

/// What a stream interface connects to (see the module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamTarget {
    /// A command and its arguments.
    Exec(Vec<String>),
    /// Connect to a Unix socket.
    Connect(PathBuf),
    /// Listen on a Unix socket.
    Listen(PathBuf),
}

impl std::fmt::Display for StreamTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StreamTarget::Exec(c) => write!(f, "`{}`", c.join(" ")),
            StreamTarget::Connect(p) => write!(f, "{}", p.display()),
            StreamTarget::Listen(p) => write!(f, "listen {}", p.display()),
        }
    }
}

/// A stream interface (see the module docs).
#[derive(Debug)]
pub(crate) struct StreamIface {
    target: StreamTarget,
    /// Write queues of the live connections, by peer.
    conns: Mutex<HashMap<PeerId, SyncSender<Vec<u8>>>>,
    #[cfg(unix)]
    listener: Option<UnixListener>,
    /// Frames dropped on receive (bad CRC/COBS, too long).
    pub(crate) bad_frames: AtomicU64,
    /// Multi-drop addressing on a shared medium behind the stream (`node=`).
    bus: Option<Bus>,
}

/// Both ends of one connection, and how to end it.
struct Conn {
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    /// Ends the connection so blocked reads and writes return.
    end: Box<dyn FnMut() + Send>,
    /// The far end is gone on its own (a command that exited).
    gone: Box<dyn FnMut() -> bool + Send>,
}

impl StreamIface {
    /// A multi-drop line, where every node hears every frame.
    pub(crate) fn is_bus(&self) -> bool {
        self.bus.is_some()
    }

    /// Checks the target now, so a bad command or socket path fails at startup: a listening
    /// socket is bound (replacing a stale socket file), a command must be found.
    pub(crate) fn new(target: StreamTarget, node: Option<u8>) -> io::Result<Self> {
        #[cfg(unix)]
        let mut listener = None;
        match &target {
            StreamTarget::Exec(c) => {
                if c.is_empty() {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "no command"));
                }
            }
            #[cfg(unix)]
            StreamTarget::Listen(p) => {
                if std::fs::symlink_metadata(p).is_ok_and(|m| {
                    use std::os::unix::fs::FileTypeExt;
                    m.file_type().is_socket()
                }) && UnixStream::connect(p).is_err()
                {
                    std::fs::remove_file(p)?;
                }
                let l = UnixListener::bind(p)?;
                l.set_nonblocking(true)?;
                listener = Some(l);
            }
            #[cfg(not(unix))]
            StreamTarget::Listen(_) | StreamTarget::Connect(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Unix sockets aren't supported on this system",
                ));
            }
            #[cfg(unix)]
            StreamTarget::Connect(_) => {}
        }
        Ok(StreamIface {
            target,
            conns: Mutex::new(HashMap::new()),
            #[cfg(unix)]
            listener,
            bad_frames: AtomicU64::new(0),
            // A stream has no character time; the bus gap's 2 ms floor applies.
            bus: node.map(|n| Bus::new(n, Duration::ZERO)),
        })
    }

    fn conns(&self) -> std::sync::MutexGuard<'_, HashMap<PeerId, SyncSender<Vec<u8>>>> {
        self.conns.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues `data` for `peer`; false if no such connection or its queue is full.
    pub(crate) fn send(&self, peer: PeerId, data: &[u8]) -> bool {
        if let Some(b) = &self.bus {
            return match u8::try_from(peer) {
                Ok(a) if a != 0 && a != BUS_BROADCAST && a != b.node => {
                    let f = b.wrap(a, data);
                    self.conns()
                        .values()
                        .any(|tx| tx.try_send(f.clone()).is_ok())
                }
                _ => false,
            };
        }
        self.conns()
            .get(&peer)
            .is_some_and(|tx| tx.try_send(data.to_vec()).is_ok())
    }

    pub(crate) fn send_all(&self, data: &[u8]) {
        self.send_all_except(data, None);
    }

    pub(crate) fn send_all_except(&self, data: &[u8], except: Option<PeerId>) {
        if let Some(b) = &self.bus {
            // Everyone on the shared medium hears it, `except` too.
            let f = b.wrap(BUS_BROADCAST, data);
            for tx in self.conns().values() {
                let _ = tx.try_send(f.clone());
            }
            return;
        }
        for (p, tx) in self.conns().iter() {
            if Some(*p) != except {
                let _ = tx.try_send(data.to_vec());
            }
        }
    }

    /// Starts the interface's threads.
    pub(crate) fn start<'scope, 'env: 'scope>(
        &'env self,
        sc: &'scope Scope<'scope, 'env>,
        iface: u8,
        to_shard: &[ShardTx],
        stop: &'env AtomicBool,
        thread_name: &str,
    ) {
        let to_shard = to_shard.to_vec();
        let name = format!("{thread_name}-str{iface}");
        std::thread::Builder::new()
            .name(name.clone())
            .spawn_scoped(sc, move || match &self.target {
                StreamTarget::Listen(_) => self.accept_loop(sc, iface, &to_shard, stop, &name),
                _ => self.dial_loop(iface, &to_shard, stop, &name),
            })
            .expect("spawn stream interface thread");
    }

    /// One connection at a time (a command or a Unix socket), opened again when it ends.
    fn dial_loop(&self, iface: u8, to_shard: &[ShardTx], stop: &AtomicBool, name: &str) {
        let mut wait = RETRY_MIN;
        while !stop.load(Ordering::Relaxed) {
            let began = Instant::now();
            match self.open() {
                Ok(c) => {
                    self.run(c, 0, iface, to_shard, stop, name);
                    if !stop.load(Ordering::Relaxed) {
                        eprintln!("stream {}: connection ended", self.target);
                    }
                }
                Err(e) => eprintln!("stream {}: {e}", self.target),
            }
            wait = if began.elapsed() >= STABLE {
                RETRY_MIN
            } else {
                (wait * 2).min(RETRY_MAX)
            };
            let until = Instant::now() + wait;
            while Instant::now() < until && !stop.load(Ordering::Relaxed) {
                std::thread::sleep(TICK);
            }
        }
    }

    fn open(&self) -> io::Result<Conn> {
        match &self.target {
            StreamTarget::Exec(cmd) => {
                let mut child = Command::new(&cmd[0])
                    .args(&cmd[1..])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .map_err(|e| io::Error::new(e.kind(), format!("can't run {}: {e}", cmd[0])))?;
                let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
                    let _ = child.kill();
                    return Err(io::Error::other("no pipes to the command"));
                };
                let child = Arc::new(Mutex::new(child));
                let (c1, c2) = (child.clone(), child);
                Ok(Conn {
                    reader: Box::new(stdout),
                    writer: Box::new(stdin),
                    end: Box::new(move || end_child(&c1)),
                    gone: Box::new(move || {
                        c2.lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .try_wait()
                            .is_ok_and(|s| s.is_some())
                    }),
                })
            }
            #[cfg(unix)]
            StreamTarget::Connect(p) => unix_conn(UnixStream::connect(p)?),
            _ => Err(io::Error::from(io::ErrorKind::Unsupported)),
        }
    }

    /// Accepts connections on the listening socket; each runs on its own as a new peer.
    #[cfg(unix)]
    fn accept_loop<'scope, 'env: 'scope>(
        &'env self,
        sc: &'scope Scope<'scope, 'env>,
        iface: u8,
        to_shard: &[ShardTx],
        stop: &'env AtomicBool,
        name: &str,
    ) {
        let Some(l) = &self.listener else { return };
        let mut next: PeerId = 0;
        while !stop.load(Ordering::Relaxed) {
            match l.accept() {
                Ok((s, _)) => {
                    let peer = {
                        let conns = self.conns();
                        if conns.len() >= MAX_CONNS {
                            eprintln!("stream {}: {MAX_CONNS} connections, refusing", self.target);
                            continue;
                        }
                        while conns.contains_key(&next) {
                            next = next.wrapping_add(1);
                        }
                        let p = next;
                        next = next.wrapping_add(1);
                        p
                    };
                    let c = match s.set_nonblocking(false).and_then(|()| unix_conn(s)) {
                        Ok(c) => c,
                        Err(e) => {
                            eprintln!("stream {}: {e}", self.target);
                            continue;
                        }
                    };
                    // Reserve the peer before the thread starts.
                    let (tx, rx) = mpsc::sync_channel(WRITE_QUEUE);
                    self.conns().insert(peer, tx);
                    let to_shard = to_shard.to_vec();
                    let tname = format!("{name}-{peer}");
                    let spawned = std::thread::Builder::new()
                        .name(tname.clone())
                        .spawn_scoped(sc, move || {
                            self.run_with(c, peer, rx, iface, &to_shard, stop, &tname)
                        });
                    if spawned.is_err() {
                        self.conns().remove(&peer);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(TICK),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    eprintln!("stream {}: accept failed: {e}", self.target);
                    std::thread::sleep(RETRY_MIN);
                }
            }
        }
    }

    #[cfg(not(unix))]
    fn accept_loop<'scope, 'env: 'scope>(
        &'env self,
        _: &'scope Scope<'scope, 'env>,
        _: u8,
        _: &[ShardTx],
        _: &'env AtomicBool,
        _: &str,
    ) {
    }

    fn run(
        &self,
        c: Conn,
        peer: PeerId,
        iface: u8,
        to_shard: &[ShardTx],
        stop: &AtomicBool,
        name: &str,
    ) {
        let (tx, rx) = mpsc::sync_channel(WRITE_QUEUE);
        self.conns().insert(peer, tx);
        self.run_with(c, peer, rx, iface, to_shard, stop, name);
    }

    /// Runs one connection until it ends or the node stops, then forgets the peer.
    #[allow(clippy::too_many_arguments)]
    fn run_with(
        &self,
        c: Conn,
        peer: PeerId,
        rx: mpsc::Receiver<Vec<u8>>,
        iface: u8,
        to_shard: &[ShardTx],
        stop: &AtomicBool,
        name: &str,
    ) {
        let Conn {
            reader,
            writer,
            mut end,
            mut gone,
        } = c;
        let done = AtomicBool::new(false);
        let label = format!("stream {}", self.target);
        std::thread::scope(|s| {
            let (done, label) = (&done, &label);
            let w = std::thread::Builder::new()
                .name(format!("{name}w"))
                .spawn_scoped(s, move || {
                    if let Err(e) = write_frames(writer, label, &rx, done, self.bus.as_ref())
                        && !done.load(Ordering::Relaxed)
                    {
                        eprintln!("{label}: write failed: {e}");
                    }
                    done.store(true, Ordering::Relaxed);
                });
            let r = std::thread::Builder::new()
                .name(format!("{name}r"))
                .spawn_scoped(s, move || {
                    if let Err(e) = read_frames(
                        reader,
                        label,
                        iface,
                        peer,
                        to_shard,
                        done,
                        &self.bad_frames,
                        true,
                        self.bus.as_ref(),
                    ) && !done.load(Ordering::Relaxed)
                    {
                        eprintln!("{label}: read failed: {e}");
                    }
                    done.store(true, Ordering::Relaxed);
                });
            if w.is_err() || r.is_err() {
                done.store(true, Ordering::Relaxed);
            }
            while !done.load(Ordering::Relaxed) && !stop.load(Ordering::Relaxed) && !gone() {
                std::thread::sleep(TICK);
            }
            done.store(true, Ordering::Relaxed);
            self.conns().remove(&peer);
            end();
        });
    }
}

#[cfg(unix)]
fn unix_conn(s: UnixStream) -> io::Result<Conn> {
    let w = s.try_clone()?;
    let e = s.try_clone()?;
    Ok(Conn {
        reader: Box::new(s),
        writer: Box::new(w),
        end: Box::new(move || {
            let _ = e.shutdown(std::net::Shutdown::Both);
        }),
        gone: Box::new(|| false),
    })
}

/// Kills the command (closing its pipes) and reaps it.
fn end_child(c: &Mutex<Child>) {
    let mut c = c.lock().unwrap_or_else(PoisonError::into_inner);
    let _ = c.kill();
    let _ = c.wait();
}

/// `kin link PATH`: joins this process's stdin and stdout to a listening stream interface's
/// socket, so a remote command (`ssh host kin link PATH`) can be the far end of an
/// [`StreamTarget::Exec`] interface. Returns when either side closes.
#[cfg(unix)]
pub fn link_stdio(path: &std::path::Path) -> io::Result<()> {
    let s = UnixStream::connect(path)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    let mut to_sock = s.try_clone()?;
    let ender = s.try_clone()?;
    let mut from_sock = s;
    let up = std::thread::spawn(move || {
        let r = io::copy(&mut io::stdin().lock(), &mut to_sock);
        let _ = ender.shutdown(std::net::Shutdown::Both);
        r
    });
    let mut out = io::stdout().lock();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = match from_sock.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        out.write_all(&buf[..n])?;
        out.flush()?;
    }
    // The socket closed: stdin's copy may still be blocked; the process exits anyway.
    drop(up);
    Ok(())
}

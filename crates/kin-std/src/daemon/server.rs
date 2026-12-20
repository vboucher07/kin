//! The daemon's event loop: see the [module docs](super).

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener as LocalListener, UnixStream as LocalStream};
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(windows)]
use crate::sys::windows::{LocalListener, LocalStream};

use kin_net::identity::Address;
use kin_net::node::Group;

use super::DaemonConfig;
use super::proto::{
    self, Dec, Enc, MAGIC, MAX_DATA, MAX_FRAME, MIN_VERSION, MSG_FIRST, MSG_LAST, MSG_LATEST,
    MSG_WINDOW, NO_DEADLINE, VERSION, WINDOW, op, t,
};
use crate::endpoint::queue::ByteQueue;
use crate::endpoint::{
    Connection, Destination, Endpoint, GroupReceiver, Message, MessageOpts, PathStatus, Stream,
};
use crate::sys::{PollFd, Signal, poll};

/// Stop pulling stream data for a client whose output buffer holds this much.
const OUT_HIGH: usize = 1 << 20;
/// Drop datagrams and announces for a client whose output buffer holds this much.
const OUT_DROP: usize = 4 << 20;
/// Stop reading a client's requests while its output buffer holds this much.
const OUT_MAX: usize = 8 << 20;
/// Bytes read from one client per loop iteration.
const READ_SLICE: usize = 512 * 1024;
/// Connects in progress per client.
const MAX_CONNECTING: usize = 64;
/// Shortest periodic announce interval.
const MIN_ANNOUNCE_EVERY: Duration = Duration::from_millis(100);
/// Longest connect timeout a client may ask for.
const MAX_CONNECT_TIMEOUT: Duration = Duration::from_secs(300);

/// A running daemon. Dropping it stops it (like [`Daemon::stop`]).
#[derive(Debug)]
pub struct Daemon {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    wake: Arc<Signal>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl Daemon {
    /// Creates the socket (see [`DaemonConfig`]) and serves `ep` on a new thread. Fails with
    /// `AddrInUse` if another daemon answers on the path; a stale socket file is replaced.
    pub fn start(ep: Endpoint, cfg: DaemonConfig) -> io::Result<Daemon> {
        let listener = bind(&cfg)?;
        let stop = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(Signal::new()?);
        let (results_tx, results_rx) = mpsc::channel();
        let mut s = Server {
            ep,
            listener,
            wake: wake.clone(),
            stop: stop.clone(),
            clients: HashMap::new(),
            next_client: 1,
            owners: HashMap::new(),
            announcers: Vec::new(),
            results_tx,
            results_rx,
            scratch: vec![0u8; 2048],
        };
        let path = cfg.socket.clone();
        let p2 = path.clone();
        let thread = std::thread::Builder::new()
            .name("kin-daemon".into())
            .spawn(move || {
                let r = s.run();
                drop(s);
                let _ = std::fs::remove_file(&p2);
                r
            })?;
        Ok(Daemon {
            path,
            stop,
            wake,
            thread: Some(thread),
        })
    }

    /// The socket path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Waits until the daemon stops (it only does on [`Self::stop`] or an error).
    pub fn wait(mut self) -> io::Result<()> {
        self.join()
    }

    /// Disconnects every client, removes the socket and stops.
    pub fn stop(mut self) -> io::Result<()> {
        self.stop.store(true, Ordering::SeqCst);
        self.wake.notify();
        self.join()
    }

    fn join(&mut self) -> io::Result<()> {
        match self.thread.take() {
            Some(th) => th
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("daemon thread panicked"))),
            None => Ok(()),
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.wake.notify();
        let _ = self.join();
    }
}

/// Creates the socket's directory (0700) if needed, replaces a stale socket, binds and sets
/// the mode.
fn bind(cfg: &DaemonConfig) -> io::Result<LocalListener> {
    let path = &cfg.socket;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty())
        && !dir.exists()
    {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(cfg.dir_mode);
        builder.create(dir)?;
    }
    if let Ok(m) = std::fs::symlink_metadata(path) {
        #[cfg(unix)]
        let is_sock = m.file_type().is_socket();
        #[cfg(windows)]
        let is_sock = {
            let _ = m;
            crate::sys::windows::is_unix_socket_file(path)
        };
        if !is_sock {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
        if LocalStream::connect(path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("a daemon is already listening on {}", path.display()),
            ));
        }
        std::fs::remove_file(path)?;
    }
    let l = LocalListener::bind(path)?;
    #[cfg(unix)]
    {
        if let Some(gid) = cfg.group {
            std::os::unix::fs::chown(path, None, Some(gid)).map_err(|e| {
                io::Error::new(e.kind(), format!("chgrp {gid} {}: {e}", path.display()))
            })?;
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(cfg.mode))?;
    }
    #[cfg(windows)]
    if cfg.mode & 0o077 == 0 {
        crate::sys::windows::restrict_file_to_owner(path)?;
    }
    l.set_nonblocking(true)?;
    Ok(l)
}

// ---------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------

type ConnectResult = (u64, u32, io::Result<Connection>);

struct Server {
    ep: Endpoint,
    listener: LocalListener,
    wake: Arc<Signal>,
    stop: Arc<AtomicBool>,
    clients: HashMap<u64, Client>,
    next_client: u64,
    /// Destinations by address: owning client and handle.
    owners: HashMap<Address, (u64, Destination)>,
    announcers: Vec<Announcer>,
    results_tx: Sender<ConnectResult>,
    results_rx: Receiver<ConnectResult>,
    scratch: Vec<u8>,
}

struct Announcer {
    client: u64,
    dest: Destination,
    data: Vec<u8>,
    every: Duration,
    next: Instant,
}

/// One socket client.
struct Client {
    sock: LocalStream,
    inbuf: Vec<u8>,
    out: Enc,
    out_pos: usize,
    hello: bool,
    /// The protocol version of the session.
    version: u16,
    /// The client's receive window per stream.
    window: u64,
    /// The client's window of message bytes per connection (0: no messages).
    msg_window: u64,
    conns: HashMap<u32, DConn>,
    next_conn: u32,
    connecting: usize,
    /// Groups joined (op 21), each with the endpoint's receiver.
    groups: HashMap<Group, GroupReceiver>,
    dead: bool,
}

struct DConn {
    conn: Connection,
    /// The path status last sent to the client.
    path: PathStatus,
    streams: HashMap<u64, DStream>,
    msgs: DMsgs,
}

/// Message relay state of a connection (see the protocol's "Messages").
struct DMsgs {
    // Client -> network.
    /// The message being received from the client: head, bytes so far.
    asm: Option<(MessageOpts, Option<u64>, usize, Vec<u8>)>,
    /// Complete messages the connection's queue didn't take yet.
    pending: VecDeque<(Vec<u8>, MessageOpts, Option<u64>)>,
    /// Message bytes the client has started.
    started: u64,
    /// Message bytes handed to the connection (or discarded).
    accepted: u64,
    /// The limit we last granted the client.
    granted: u64,
    // Network -> client.
    /// A message taken from the connection, being sent.
    held: Option<Held>,
    /// The client's window of message bytes.
    client_window: u64,
    /// Message bytes started towards the client.
    sent: u64,
    /// The client's limit.
    limit: u64,
}

/// A message on its way to the client.
struct Held {
    stream: u64,
    data: Vec<u8>,
    /// Bytes sent.
    pos: usize,
    /// Its credit is taken (the first chunk is out or going out).
    begun: bool,
}

impl DMsgs {
    fn new(client_window: u64) -> Self {
        DMsgs {
            asm: None,
            pending: VecDeque::new(),
            started: 0,
            accepted: 0,
            granted: MSG_WINDOW,
            held: None,
            client_window,
            sent: 0,
            limit: client_window,
        }
    }
}

fn new_conn(conn: Connection, c_msg_window: u64) -> DConn {
    DConn {
        path: conn.path(),
        conn,
        streams: HashMap::new(),
        msgs: DMsgs::new(c_msg_window),
    }
}

/// A stream relayed for a client.
struct DStream {
    s: Stream,
    // Client -> network.
    /// Client data the stream didn't take yet (at most our window).
    to_net: ByteQueue,
    /// Bytes received from the client.
    received: u64,
    /// Bytes handed to the stream (or discarded after an error).
    written: u64,
    /// The limit we last granted the client.
    granted: u64,
    fin_from_client: bool,
    finished: bool,
    released: bool,
    // Network -> client.
    sent: u64,
    /// The client's limit.
    limit: u64,
    /// FIN or RESET sent to the client.
    ended: bool,
    stopped: bool,
}

impl DStream {
    fn new(s: Stream, window: u64) -> Self {
        let mut s = s;
        s.set_nonblocking(true);
        DStream {
            s,
            to_net: ByteQueue::default(),
            received: 0,
            written: 0,
            granted: WINDOW,
            fin_from_client: false,
            finished: false,
            released: false,
            sent: 0,
            limit: window,
            ended: false,
            stopped: false,
        }
    }
}

impl Client {
    fn out_len(&self) -> usize {
        self.out.buf.len() - self.out_pos
    }

    fn respond_ok(&mut self, req: u32, body: impl FnOnce(&mut Enc)) {
        self.out.begin(t::RESPONSE).u32(req).u8(0);
        body(&mut self.out);
        self.out.end();
    }

    fn respond_err(&mut self, req: u32, e: &io::Error) {
        self.out
            .begin(t::RESPONSE)
            .u32(req)
            .u8(1)
            .u8(proto::kind_to_u8(e.kind()))
            .str(&e.to_string());
        self.out.end();
    }

    fn respond(&mut self, req: u32, r: io::Result<()>) {
        match r {
            Ok(()) => self.respond_ok(req, |_| {}),
            Err(e) => self.respond_err(req, &e),
        }
    }

    /// Writes as much output as the socket takes (for a client being dropped, a last
    /// best-effort attempt).
    fn flush(&mut self) {
        while self.out_pos < self.out.buf.len() {
            match self.sock.write(&self.out.buf[self.out_pos..]) {
                Ok(n) if n > 0 => self.out_pos += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                _ => {
                    self.dead = true;
                    break;
                }
            }
        }
        if self.out_pos == self.out.buf.len() {
            self.out.buf.clear();
            self.out_pos = 0;
        } else if self.out_pos > self.out.buf.len() / 2 && self.out_pos > 64 * 1024 {
            self.out.buf.drain(..self.out_pos);
            self.out_pos = 0;
        }
    }
}

/// Groups one client may join through the daemon.
const GROUPS_PER_CLIENT: usize = 64;

fn group(d: &mut Dec<'_>) -> io::Result<Group> {
    d.take(8)?.try_into().map_err(|_| proto::bad())
}

fn not_connected() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "no such connection")
}

// ---------------------------------------------------------------------------------------------
// Loop
// ---------------------------------------------------------------------------------------------

impl Server {
    fn run(&mut self) -> io::Result<()> {
        let ep_fd = self.ep.ready_handle()?;
        #[cfg(unix)]
        let listener_h = self.listener.as_raw_fd();
        #[cfg(windows)]
        let listener_h = self.listener.as_raw_socket();
        let wake_h = self.wake.poll_handle();
        let mut fds = Vec::new();
        while !self.stop.load(Ordering::SeqCst) {
            fds.clear();
            fds.push(PollFd::new(listener_h, true, false));
            fds.push(PollFd::new(wake_h, true, false));
            fds.push(PollFd::new(ep_fd, true, false));
            for c in self.clients.values() {
                #[cfg(unix)]
                let ch = c.sock.as_raw_fd();
                #[cfg(windows)]
                let ch = c.sock.as_raw_socket();
                fds.push(PollFd::new(ch, c.out_len() < OUT_MAX, c.out_len() > 0));
                for dc in c.conns.values() {
                    if let Ok(fd) = dc.conn.ready_handle() {
                        fds.push(PollFd::new(fd, true, false));
                    }
                }
            }
            let now = Instant::now();
            let wait = self
                .announcers
                .iter()
                .map(|a| a.next.saturating_duration_since(now))
                .fold(Duration::from_secs(1), Duration::min);
            poll(&mut fds, wait)?;
            self.wake.drain();

            self.accept_clients();
            let ids: Vec<u64> = self.clients.keys().copied().collect();
            for &id in &ids {
                if let Some(mut c) = self.clients.remove(&id) {
                    self.read_client(id, &mut c);
                    self.clients.insert(id, c);
                }
            }
            self.connect_results();
            self.endpoint_events();
            for &id in &ids {
                if let Some(mut c) = self.clients.remove(&id) {
                    self.pump(&mut c);
                    c.flush();
                    if c.dead {
                        self.drop_client(id, c);
                    } else {
                        self.clients.insert(id, c);
                    }
                }
            }
            self.announce_due();
        }
        let ids: Vec<u64> = self.clients.keys().copied().collect();
        for id in ids {
            if let Some(c) = self.clients.remove(&id) {
                self.drop_client(id, c);
            }
        }
        Ok(())
    }

    fn accept_clients(&mut self) {
        loop {
            match self.listener.accept() {
                Ok((sock, _)) => {
                    if sock.set_nonblocking(true).is_err() {
                        continue;
                    }
                    let id = self.next_client;
                    self.next_client += 1;
                    self.clients.insert(
                        id,
                        Client {
                            sock,
                            inbuf: Vec::new(),
                            out: Enc::default(),
                            out_pos: 0,
                            hello: false,
                            version: 0,
                            window: 0,
                            msg_window: 0,
                            conns: HashMap::new(),
                            next_conn: 1,
                            connecting: 0,
                            groups: HashMap::new(),
                            dead: false,
                        },
                    );
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // WouldBlock, or out of fds etc.: try again next round.
                Err(_) => break,
            }
        }
    }

    /// Releases everything the client owned.
    fn drop_client(&mut self, id: u64, c: Client) {
        for dc in c.conns.values() {
            let _ = dc.conn.close();
        }
        drop(c);
        self.release_destinations(|owner| owner == id);
        self.announcers.retain(|a| a.client != id);
    }

    fn release_destinations_at(&mut self, a: Address) {
        if let Some((_, dest)) = self.owners.remove(&a) {
            let _ = self.ep.remove_destination(&dest);
        }
    }

    /// Removes the destinations `which` owners hold from the node (no more announces or
    /// incoming sessions for them) and frees their names.
    fn release_destinations(&mut self, which: impl Fn(u64) -> bool) {
        let gone: Vec<Address> = self
            .owners
            .iter()
            .filter(|(_, (owner, _))| which(*owner))
            .map(|(a, _)| *a)
            .collect();
        for a in gone {
            self.release_destinations_at(a);
        }
    }

    // --- Client input -------------------------------------------------------------------------

    fn read_client(&mut self, id: u64, c: &mut Client) {
        if c.dead || c.out_len() >= OUT_MAX {
            return;
        }
        let mut got = 0;
        let mut chunk = [0u8; 64 * 1024];
        while got < READ_SLICE {
            match c.sock.read(&mut chunk) {
                Ok(0) => {
                    c.dead = true;
                    break;
                }
                Ok(n) => {
                    c.inbuf.extend_from_slice(&chunk[..n]);
                    got += n;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    c.dead = true;
                    break;
                }
            }
        }
        let mut inbuf = std::mem::take(&mut c.inbuf);
        let mut pos = 0;
        while !c.dead && inbuf.len() - pos >= 4 {
            let len =
                u32::from_le_bytes([inbuf[pos], inbuf[pos + 1], inbuf[pos + 2], inbuf[pos + 3]])
                    as usize;
            if len == 0 || len > MAX_FRAME {
                c.dead = true;
                break;
            }
            if inbuf.len() - pos < 4 + len {
                break;
            }
            let frame = &inbuf[pos + 4..pos + 4 + len];
            pos += 4 + len;
            if self.frame(id, c, frame[0], &frame[1..]).is_err() {
                c.dead = true;
            }
        }
        inbuf.drain(..pos);
        c.inbuf = inbuf;
    }

    /// Handles one frame; an error is a protocol violation (the client is dropped).
    fn frame(&mut self, id: u64, c: &mut Client, ty: u8, body: &[u8]) -> io::Result<()> {
        let mut d = Dec::new(body);
        if !c.hello {
            if ty != t::HELLO || d.take(4)? != MAGIC {
                return Err(proto::bad());
            }
            let offered = d.u16()?;
            if offered < MIN_VERSION {
                return Err(proto::bad());
            }
            // A newer client is answered with ours and may then retry or give up.
            c.version = offered.min(VERSION);
            c.window = u64::from(d.u32()?.max(1));
            if c.version >= 2 {
                c.msg_window = u64::from(d.u32()?);
            }
            c.hello = true;
            c.out
                .begin(t::HELLO_OK)
                .u16(c.version)
                .bytes(&self.ep.public_key().0)
                .addr(Some(self.ep.local_addr()))
                .u32(WINDOW as u32);
            if c.version >= 2 {
                c.out.u32(MSG_WINDOW as u32);
            }
            if c.version >= 3 {
                c.out.opt32(self.ep.pq_id().as_ref().map(|p| &p.0));
            }
            c.out.end();
            return Ok(());
        }
        match ty {
            t::REQUEST => {
                let req = d.u32()?;
                let opcode = d.u8()?;
                self.request(id, c, req, opcode, &mut d)?;
            }
            t::DATA => {
                let conn = d.u32()?;
                let sid = d.u64()?;
                let data = d.rest();
                if data.len() > MAX_DATA {
                    return Err(proto::bad());
                }
                let Some(ds) = c
                    .conns
                    .get_mut(&conn)
                    .and_then(|dc| dc.streams.get_mut(&sid))
                else {
                    return Ok(());
                };
                ds.received += data.len() as u64;
                if ds.received > ds.granted || ds.fin_from_client {
                    return Err(proto::bad());
                }
                let mut data = data;
                if ds.to_net.is_empty() && !ds.finished {
                    match (&ds.s).write(data) {
                        Ok(n) => {
                            ds.written += n as u64;
                            data = &data[n..];
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => {
                            stream_failed(&mut c.out, conn, sid, ds, &e);
                        }
                    }
                }
                if ds.finished {
                    ds.written += data.len() as u64;
                } else {
                    ds.to_net.push(data);
                }
            }
            t::FIN | t::CREDIT | t::STOP_READ | t::RELEASE => {
                let conn = d.u32()?;
                let sid = d.u64()?;
                let limit = if ty == t::CREDIT { d.u64()? } else { 0 };
                let Some(ds) = c
                    .conns
                    .get_mut(&conn)
                    .and_then(|dc| dc.streams.get_mut(&sid))
                else {
                    return Ok(());
                };
                match ty {
                    t::FIN => ds.fin_from_client = true,
                    t::CREDIT => ds.limit = ds.limit.max(limit),
                    t::STOP_READ => {
                        ds.stopped = true;
                        let _ = ds.s.shutdown(std::net::Shutdown::Read);
                    }
                    _ => {
                        ds.released = true;
                        ds.stopped = true;
                    }
                }
            }
            t::DATAGRAM => {
                let conn = d.u32()?;
                if let Some(dc) = c.conns.get(&conn) {
                    // Unreliable: dropped if the queue is full or it is too large.
                    let _ = dc.conn.try_send_datagram(d.rest());
                }
            }
            t::DATAGRAM_OPTS if c.version >= 2 => {
                let conn = d.u32()?;
                let urgency = d.u8()?;
                let deadline = deadline_in(d.u64()?);
                if let Some(dc) = c.conns.get(&conn) {
                    let opts = MessageOpts { urgency, deadline };
                    let _ = dc.conn.try_send_datagram_with(d.rest(), opts);
                }
            }
            t::MESSAGE if c.version >= 2 => {
                let conn = d.u32()?;
                let flags = d.u8()?;
                let Some(dc) = c.conns.get_mut(&conn) else {
                    // Closed meanwhile; the client learns from CLOSED.
                    return Ok(());
                };
                let m = &mut dc.msgs;
                if flags & MSG_FIRST != 0 {
                    let urgency = d.u8()?;
                    let deadline = deadline_in(d.u64()?);
                    let len = d.u32()? as usize;
                    let latest = if flags & MSG_LATEST != 0 && c.version >= 4 {
                        Some(d.u64()?)
                    } else {
                        None
                    };
                    // One window of messages at most, and the message must fit the credit.
                    if m.asm.is_some()
                        || len as u64 > MSG_WINDOW
                        || m.started + len as u64 > m.granted
                    {
                        return Err(proto::bad());
                    }
                    m.started += len as u64;
                    let cap = len.min(MAX_DATA);
                    m.asm = Some((
                        MessageOpts { urgency, deadline },
                        latest,
                        len,
                        Vec::with_capacity(cap),
                    ));
                }
                let Some((_, _, len, data)) = &mut m.asm else {
                    return Err(proto::bad());
                };
                data.extend_from_slice(d.rest());
                if data.len() > *len || (flags & MSG_LAST != 0 && data.len() != *len) {
                    return Err(proto::bad());
                }
                if flags & MSG_LAST != 0 {
                    let (opts, latest, _, data) = m.asm.take().ok_or_else(proto::bad)?;
                    m.pending.push_back((data, opts, latest));
                }
            }
            t::MSG_CREDIT if c.version >= 2 => {
                let conn = d.u32()?;
                let limit = d.u64()?;
                if let Some(dc) = c.conns.get_mut(&conn) {
                    dc.msgs.limit = dc.msgs.limit.max(limit);
                }
            }
            _ => return Err(proto::bad()),
        }
        Ok(())
    }

    fn request(
        &mut self,
        id: u64,
        c: &mut Client,
        req: u32,
        opcode: u8,
        d: &mut Dec<'_>,
    ) -> io::Result<()> {
        match opcode {
            op::ADD_DESTINATION => {
                let name = d.str()?;
                let address = self.ep.address_of(name);
                let r = match self.owners.get(&address) {
                    Some((owner, dest)) if *owner == id => Ok(*dest),
                    Some(_) => Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("another application holds {name:?}"),
                    )),
                    None => self.ep.add_destination(name).inspect(|dest| {
                        self.owners.insert(address, (id, *dest));
                    }),
                };
                match r {
                    Ok(dest) => c.respond_ok(req, |e| {
                        e.u8(dest.id.0).bytes(&dest.address.0);
                    }),
                    Err(e) => c.respond_err(req, &e),
                }
            }
            op::ANNOUNCE => {
                let dest_id = d.u8()?;
                let every_ms = d.u64()?;
                let data = d.rest();
                let dest = self
                    .owners
                    .values()
                    .find(|(owner, dest)| *owner == id && dest.id.0 == dest_id)
                    .map(|(_, dest)| *dest);
                let r = match dest {
                    None => Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "not one of this application's destinations",
                    )),
                    Some(dest) => self.ep.announce(&dest, data).inspect(|()| {
                        self.announcers
                            .retain(|a| !(a.client == id && a.dest == dest));
                        if every_ms > 0 {
                            let every = Duration::from_millis(every_ms).max(MIN_ANNOUNCE_EVERY);
                            self.announcers.push(Announcer {
                                client: id,
                                dest,
                                data: data.to_vec(),
                                every,
                                next: Instant::now() + every,
                            });
                        }
                    }),
                };
                c.respond(req, r);
            }
            op::REMOVE_DESTINATION => {
                let dest_id = d.u8()?;
                let addr = self
                    .owners
                    .iter()
                    .find(|(_, (owner, dest))| *owner == id && dest.id.0 == dest_id)
                    .map(|(a, _)| *a);
                let r = match addr {
                    None => Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "not one of this application's destinations",
                    )),
                    Some(a) => {
                        self.announcers
                            .retain(|x| !(x.client == id && x.dest.address == a));
                        self.release_destinations_at(a);
                        Ok(())
                    }
                };
                c.respond(req, r);
            }
            op::SET_GLOBAL => {
                let (dest_id, global) = (d.u8()?, d.u8()? != 0);
                let dest = self
                    .owners
                    .values()
                    .find(|(owner, dest)| *owner == id && dest.id.0 == dest_id)
                    .map(|(_, dest)| *dest);
                let r = match dest {
                    None => Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "not one of this application's destinations",
                    )),
                    Some(dest) => self.ep.set_destination_global(&dest, global),
                };
                c.respond(req, r);
            }
            op::DHT_LOOKUP => {
                let addr = d.address()?;
                c.respond(req, self.ep.lookup_destination(&addr));
            }
            op::SITE_PUBLISH => {
                let site: [u8; 32] = d.take(32)?.try_into().map_err(|_| proto::bad())?;
                let r = if d.u8()? != 0 {
                    self.ep.publish_site(&site, d.rest())
                } else {
                    self.ep.unpublish_site(&site)
                };
                c.respond(req, r);
            }
            op::SITE_FIND => {
                let site: [u8; 32] = d.take(32)?.try_into().map_err(|_| proto::bad())?;
                c.respond(req, self.ep.start_find_site(&site));
            }
            op::SITE_RESULT => {
                use kin_net::node::SiteLookup;
                let site: [u8; 32] = d.take(32)?.try_into().map_err(|_| proto::bad())?;
                match self.ep.site_result(&site) {
                    Ok(r) => c.respond_ok(req, |e| {
                        match r {
                            None => e.u8(0),
                            Some(SiteLookup::Running) => e.u8(1),
                            Some(SiteLookup::Found(rec)) => e.u8(2).bytes(&rec),
                            Some(SiteLookup::NotFound) => e.u8(3),
                        };
                    }),
                    Err(e) => c.respond_err(req, &e),
                }
            }
            op::JOIN_GROUP => {
                let g = group(d)?;
                let r = if c.groups.contains_key(&g) {
                    Ok(())
                } else if c.groups.len() >= GROUPS_PER_CLIENT {
                    Err(io::Error::other("too many groups joined"))
                } else {
                    self.ep.join_group(g).map(|rx| {
                        c.groups.insert(g, rx);
                    })
                };
                c.respond(req, r);
            }
            op::LEAVE_GROUP => {
                let g = group(d)?;
                c.groups.remove(&g);
                c.respond(req, Ok(()));
            }
            op::SEND_GROUP => {
                let iface = d.u8()?;
                let g = group(d)?;
                c.respond(req, self.ep.send_group(iface, g, d.rest()));
            }
            op::GROUP_CAPABLE => {
                let iface = d.u8()?;
                match self.ep.group_capable(iface) {
                    Ok(m) => c.respond_ok(req, |e| {
                        e.u32(m.map_or(0, |m| u32::try_from(m).unwrap_or(u32::MAX)));
                    }),
                    Err(e) => c.respond_err(req, &e),
                }
            }
            op::PATH_IFACE => {
                let conn = d.u32()?;
                match c.conns.get(&conn).map(|dc| dc.conn.path_iface()) {
                    Some(Ok(i)) => c.respond_ok(req, |e| {
                        e.u8(u8::from(i.is_some())).u8(i.unwrap_or(0));
                    }),
                    Some(Err(e)) => c.respond_err(req, &e),
                    None => c.respond_err(req, &not_connected()),
                }
            }
            op::REQUEST_PATH => {
                let addr = d.address()?;
                self.ep.request_path(&addr);
                c.respond(req, Ok(()));
            }
            op::STATUS => match self.ep.status() {
                Ok(s) => c.respond_ok(req, |e| {
                    e.status(&s);
                }),
                Err(e) => c.respond_err(req, &e),
            },
            op::ADD_PEER => {
                let r = match d.addr()? {
                    Some(a) => self.ep.add_peer(a),
                    None => Err(io::ErrorKind::InvalidInput.into()),
                };
                c.respond(req, r);
            }
            op::ANNOUNCES => match self.ep.announces() {
                Ok(list) => {
                    let v = c.version;
                    c.respond_ok(req, |e| {
                        let n = list.len().min(usize::from(u16::MAX));
                        e.u16(n as u16);
                        for a in &list[..n] {
                            e.announce(a, v);
                        }
                    })
                }
                Err(e) => c.respond_err(req, &e),
            },
            op::CONNECT => {
                let addr = d.address()?;
                let timeout = Duration::from_millis(d.u64()?).min(MAX_CONNECT_TIMEOUT);
                // Optional: minimum path rate in bit/s.
                let min_rate = d.rest().try_into().map_or(0, u64::from_le_bytes);
                if c.connecting >= MAX_CONNECTING {
                    c.respond_err(
                        req,
                        &io::Error::new(io::ErrorKind::QuotaExceeded, "too many connects"),
                    );
                    return Ok(());
                }
                c.connecting += 1;
                let ep = self.ep.clone();
                let tx = self.results_tx.clone();
                let wake = self.wake.clone();
                let spawned = std::thread::Builder::new()
                    .name("kin-daemon-connect".into())
                    .spawn(move || {
                        let r = ep.connect_min_rate(&addr, min_rate, timeout);
                        drop(ep);
                        let _ = tx.send((id, req, r));
                        wake.notify();
                    });
                if let Err(e) = spawned {
                    c.connecting -= 1;
                    c.respond_err(req, &e);
                }
            }
            op::OPEN_STREAM => {
                let conn = d.u32()?;
                let window = c.window;
                let r = match c.conns.get_mut(&conn) {
                    None => Err(not_connected()),
                    Some(dc) => dc.conn.open_stream().map(|s| {
                        let sid = s.id();
                        dc.streams.insert(sid, DStream::new(s, window));
                        sid
                    }),
                };
                match r {
                    Ok(sid) => c.respond_ok(req, |e| {
                        e.u64(sid);
                    }),
                    Err(e) => c.respond_err(req, &e),
                }
            }
            op::CLOSE => {
                let conn = d.u32()?;
                let r = match c.conns.get(&conn) {
                    // Gone already: its CLOSED event is on the way.
                    None => Ok(()),
                    Some(dc) => dc.conn.close(),
                };
                c.respond(req, r);
            }
            op::CONN_STATS => {
                let conn = d.u32()?;
                match c.conns.get(&conn).map(|dc| dc.conn.stats()) {
                    Some(Ok(s)) => c.respond_ok(req, |e| {
                        e.conn_stats(&s);
                    }),
                    Some(Err(e)) => c.respond_err(req, &e),
                    None => c.respond_err(req, &not_connected()),
                }
            }
            op::TRACE => {
                let conn = d.u32()?;
                let ttl = d.u8()?;
                match c.conns.get(&conn).map(|dc| dc.conn.trace_send(ttl)) {
                    Some(Ok(p)) => c.respond_ok(req, |e| {
                        e.u32(p);
                    }),
                    Some(Err(e)) => c.respond_err(req, &e),
                    None => c.respond_err(req, &not_connected()),
                }
            }
            op::TRACE_REPLY => {
                let conn = d.u32()?;
                let probe = d.u32()?;
                match c.conns.get(&conn).map(|dc| dc.conn.trace_poll(probe)) {
                    Some(Ok(None)) => c.respond_ok(req, |e| {
                        e.u8(0);
                    }),
                    Some(Ok(Some(h))) => c.respond_ok(req, |e| {
                        e.u8(1)
                            .u8(u8::from(h.destination))
                            .u64(h.rate_bps)
                            .u8(h.cost)
                            .u8(h.queue_ms);
                    }),
                    Some(Err(e)) => c.respond_err(req, &e),
                    None => c.respond_err(req, &not_connected()),
                }
            }
            op::SET_URGENCY => {
                let conn = d.u32()?;
                let sid = d.u64()?;
                let urgency = d.u8()?;
                let incremental = d.u8()? != 0;
                let r = match c.conns.get(&conn).and_then(|dc| dc.streams.get(&sid)) {
                    None => Err(io::Error::new(io::ErrorKind::NotFound, "no such stream")),
                    Some(ds) => ds.s.set_urgency(urgency, incremental),
                };
                c.respond(req, r);
            }
            op::EP_STATS => match self.ep.stats() {
                Ok(s) => c.respond_ok(req, |e| {
                    e.ep_stats(&s);
                }),
                Err(e) => c.respond_err(req, &e),
            },
            _ => c.respond_err(
                req,
                &io::Error::new(io::ErrorKind::Unsupported, format!("unknown op {opcode}")),
            ),
        }
        Ok(())
    }

    fn connect_results(&mut self) {
        while let Ok((id, req, r)) = self.results_rx.try_recv() {
            let Some(c) = self.clients.get_mut(&id) else {
                if let Ok(conn) = r {
                    let _ = conn.close();
                }
                continue;
            };
            c.connecting = c.connecting.saturating_sub(1);
            match r {
                Ok(conn) => {
                    let n = c.next_conn;
                    c.next_conn = c.next_conn.wrapping_add(1).max(1);
                    let info = conn.info().unwrap_or(crate::endpoint::ConnectionInfo {
                        initiator: true,
                        address: Address([0; 16]),
                        peer_static: None,
                        peer_pq: None,
                        remote: None,
                    });
                    let v = c.version;
                    c.respond_ok(req, |e| {
                        e.u32(n).info(&info, v);
                    });
                    c.conns.insert(n, new_conn(conn, c.msg_window));
                }
                Err(e) => c.respond_err(req, &e),
            }
        }
    }

    // --- Endpoint events ----------------------------------------------------------------------

    fn endpoint_events(&mut self) {
        self.ep.clear_ready();
        while let Ok(conn) = self.ep.try_accept() {
            let owner = conn
                .info()
                .and_then(|i| self.owners.get(&i.address))
                .map(|(o, _)| *o);
            let Some(c) = owner.and_then(|o| self.clients.get_mut(&o)) else {
                let _ = conn.close();
                continue;
            };
            let n = c.next_conn;
            c.next_conn = c.next_conn.wrapping_add(1).max(1);
            if let Some(info) = conn.info() {
                c.out.begin(t::INCOMING).u32(n).info(&info, c.version);
                c.out.end();
            }
            c.conns.insert(n, new_conn(conn, c.msg_window));
        }
        for c in self.clients.values_mut() {
            for (g, rx) in &c.groups {
                while let Ok(v) = rx.try_recv() {
                    if c.out_len() < OUT_DROP {
                        c.out.begin(t::GROUP).u8(v.iface).bytes(g).bytes(&v.payload);
                        c.out.end();
                    }
                }
            }
        }
        while let Ok(a) = self.ep.try_next_announce() {
            for c in self.clients.values_mut() {
                if c.hello && c.out_len() < OUT_DROP {
                    c.out.begin(t::ANNOUNCE).announce(&a, c.version);
                    c.out.end();
                }
            }
        }
    }

    fn announce_due(&mut self) {
        let now = Instant::now();
        for a in &mut self.announcers {
            if a.next <= now {
                let _ = self.ep.announce(&a.dest, &a.data);
                a.next = now + a.every;
            }
        }
    }

    // --- Moving data ------------------------------------------------------------------------

    /// Services every connection of the client: new streams, datagrams, stream data both
    /// ways, credit, and closes.
    fn pump(&mut self, c: &mut Client) {
        if !c.hello {
            return;
        }
        let out = &mut c.out;
        let out_pos = c.out_pos;
        let window = c.window;
        let mut closed = Vec::new();
        for (&n, dc) in &mut c.conns {
            dc.conn.clear_ready();
            while let Ok(s) = dc.conn.try_accept_stream() {
                let sid = s.id();
                dc.streams.insert(sid, DStream::new(s, window));
                out.begin(t::STREAM_OPENED).u32(n).u64(sid);
                out.end();
            }
            pump_messages(out, out_pos, n, dc);
            while let Ok(k) = dc.conn.try_recv_datagram(&mut self.scratch) {
                if out.buf.len() - out_pos < OUT_DROP {
                    out.begin(t::DATAGRAM).u32(n).bytes(&self.scratch[..k]);
                    out.end();
                }
            }
            let mut done = Vec::new();
            for (&sid, ds) in &mut dc.streams {
                pump_stream(out, out_pos, n, sid, ds);
                if ds.released && ds.to_net.is_empty() {
                    done.push(sid);
                }
            }
            for sid in done {
                dc.streams.remove(&sid);
            }
            let path = dc.conn.path();
            if path != dc.path {
                dc.path = path;
                out.begin(t::PATH)
                    .u32(n)
                    .u8(path.repairing.into())
                    .u32(path.repairs)
                    .addr(path.remote);
                out.end();
            }
            if let Some(r) = dc.conn.close_reason() {
                out.begin(t::CLOSED).u32(n).close_reason(r);
                out.end();
                closed.push(n);
            }
        }
        for n in closed {
            c.conns.remove(&n);
        }
    }
}

/// A relative deadline from the wire on our clock.
fn deadline_in(us: u64) -> Option<Instant> {
    if us == NO_DEADLINE {
        None
    } else {
        Instant::now().checked_add(Duration::from_micros(us))
    }
}

/// Moves a connection's messages both ways within the credit.
fn pump_messages(out: &mut Enc, out_pos: usize, conn: u32, dc: &mut DConn) {
    let m = &mut dc.msgs;
    // Client -> network: hand complete messages to the connection, in order.
    while let Some((data, opts, latest)) = m.pending.front() {
        let r = match latest {
            Some(key) => dc.conn.send_latest_message(data, *opts, *key),
            None => dc.conn.try_send_message(data, *opts),
        };
        match r {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            // Sent, or the connection is gone: either way the bytes are off our hands.
            _ => {}
        }
        m.accepted += data.len() as u64;
        m.pending.pop_front();
    }
    let limit = m.accepted + MSG_WINDOW;
    let idle = m.pending.is_empty() && m.asm.is_none();
    if limit >= m.granted + MSG_WINDOW / 2 || (idle && limit > m.granted) {
        m.granted = limit;
        out.begin(t::MSG_CREDIT).u32(conn).u64(limit);
        out.end();
    }
    // Network -> client.
    while out.buf.len() - out_pos < OUT_HIGH {
        if m.held.is_none() {
            match dc.conn.try_recv_message() {
                Ok(Message::Dropped { stream, error_code }) => {
                    out.begin(t::MSG_DROPPED)
                        .u32(conn)
                        .u64(stream)
                        .u64(error_code);
                    out.end();
                }
                Ok(Message::Data { stream, data }) if data.len() as u64 > m.client_window => {
                    // Larger than the client takes: it never sees this one.
                    let code = kin_net::stream::reset_code::REFUSED;
                    out.begin(t::MSG_DROPPED).u32(conn).u64(stream).u64(code);
                    out.end();
                    let _ = data;
                }
                Ok(Message::Data { stream, data }) => {
                    m.held = Some(Held {
                        stream,
                        data,
                        pos: 0,
                        begun: false,
                    });
                }
                Err(_) => break,
            }
            continue;
        }
        let Some(h) = &mut m.held else {
            break;
        };
        let len = h.data.len();
        if !h.begun {
            if m.sent + len as u64 > m.limit {
                break;
            }
            m.sent += len as u64;
            h.begun = true;
        }
        let n = (len - h.pos).min(MAX_DATA);
        let mut flags = 0;
        if h.pos == 0 {
            flags |= MSG_FIRST;
        }
        if h.pos + n == len {
            flags |= MSG_LAST;
        }
        out.begin(t::MESSAGE).u32(conn).u8(flags);
        if flags & MSG_FIRST != 0 {
            out.u64(h.stream).u32(len as u32);
        }
        out.bytes(&h.data[h.pos..h.pos + n]);
        out.end();
        h.pos += n;
        if flags & MSG_LAST != 0 {
            m.held = None;
        }
    }
}

/// The stream failed: tell the client once, and discard what it still sends.
fn stream_failed(out: &mut Enc, conn: u32, sid: u64, ds: &mut DStream, e: &io::Error) {
    ds.finished = true;
    ds.written += ds.to_net.len() as u64;
    ds.to_net.clear();
    if !ds.ended {
        ds.ended = true;
        out.begin(t::RESET)
            .u32(conn)
            .u64(sid)
            .u8(proto::stream_error_to_u8(proto::stream_error_of(e)));
        out.end();
    }
}

/// Moves one stream's data both ways and grants the client credit. `out_pos` is how much
/// of `out` is already written to the socket.
fn pump_stream(out: &mut Enc, out_pos: usize, conn: u32, sid: u64, ds: &mut DStream) {
    // Client -> network.
    while !ds.to_net.is_empty() && !ds.finished {
        match (&ds.s).write(ds.to_net.front()) {
            Ok(n) => {
                ds.to_net.consume(n);
                ds.written += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => stream_failed(out, conn, sid, ds, &e),
        }
    }
    if ds.to_net.is_empty() && ds.fin_from_client && !ds.finished {
        ds.finished = true;
        if let Err(e) = ds.s.finish() {
            stream_failed(out, conn, sid, ds, &e);
        }
    }
    let limit = ds.written + WINDOW;
    if !ds.fin_from_client && limit >= ds.granted + WINDOW / 4 {
        ds.granted = limit;
        out.begin(t::CREDIT).u32(conn).u64(sid).u64(limit);
        out.end();
    }
    // Network -> client.
    while !ds.ended && !ds.stopped && ds.sent < ds.limit && out.buf.len() - out_pos < OUT_HIGH {
        let want = (ds.limit - ds.sent).min(MAX_DATA as u64) as usize;
        let start = out.buf.len();
        out.begin(t::DATA).u32(conn).u64(sid);
        let at = out.buf.len();
        out.buf.resize(at + want, 0);
        match (&ds.s).read(&mut out.buf[at..]) {
            Ok(0) => {
                // Drop the DATA frame begun above; send FIN instead.
                out.buf.truncate(start);
                ds.ended = true;
                out.begin(t::FIN).u32(conn).u64(sid);
                out.end();
            }
            Ok(k) => {
                out.buf.truncate(at + k);
                out.end();
                ds.sent += k as u64;
            }
            Err(e) => {
                out.buf.truncate(start);
                if e.kind() != io::ErrorKind::WouldBlock {
                    ds.ended = true;
                    out.begin(t::RESET)
                        .u32(conn)
                        .u64(sid)
                        .u8(proto::stream_error_to_u8(proto::stream_error_of(&e)));
                    out.end();
                }
                break;
            }
        }
    }
}

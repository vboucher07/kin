//! The daemon backend of [`Endpoint`]: [`Endpoint::connect_daemon`] (see [`crate::daemon`]).
//!
//! The handles are the same types as in-process ones and keep the same per-connection state
//! ([`ConnState`], [`StreamState`] with their staging queues), so `Stream` reads and writes and
//! the datagram queues run the same code. Only who services that state differs: instead of
//! a node shard, two threads talk to the daemon socket.
//!
//! * The **writer** thread takes the shard's place on the command channel: a `Kick` makes it
//!   move queued stream data (within the daemon's credit), FINs, credit updates and datagrams
//!   into frames and write them.
//! * The **reader** thread applies the daemon's frames to the state (stream data into the
//!   receive queues, events, responses) and wakes the handles.
//!
//! Control operations (connect, open a stream, stats, ...) are requests answered by the
//! daemon; the [`Endpoint`]/[`Connection`] methods call [`Remote::call`] instead of running a
//! closure on a shard when the endpoint has a [`Remote`].

#[cfg(windows)]
use crate::sys::windows::LocalStream;
use std::collections::{HashMap, VecDeque};
use std::io::{self, BufReader, Read, Write};
use std::net::Shutdown;
#[cfg(unix)]
use std::os::unix::net::UnixStream as LocalStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use kin_net::identity::{Address, PqId, PublicKey};
use kin_net::node::{CloseReason, DestinationId, SessionId};

use super::{
    Announce, Cmd, ConnShared, Connection, ConnectionStats, DGRAM_IN_CAP, Destination, Endpoint,
    EndpointStats, EpShared, EpState, HEARD_CAP, MSG_IN_CAP, Message, MessageOpts, NodeStatus,
    PathStatus, RECV_CAP, Readiness, ShardLink, StreamState, lock,
};
use crate::daemon::proto::{
    self, Dec, Enc, MAGIC, MAX_DATA, MAX_FRAME, MIN_VERSION, MSG_FIRST, MSG_LAST, MSG_LATEST,
    NO_DEADLINE, VERSION, op, t,
};
use crate::driver::Waker;

/// Bytes of frames the writer builds per hold of a connection's mutex.
const BATCH: usize = 256 * 1024;

/// Per-stream flow-control state of a daemon stream (unused in-process).
#[derive(Debug, Default)]
pub(crate) struct Credit {
    init: bool,
    /// Bytes received from the daemon.
    recv_total: u64,
    /// The receive limit we last granted.
    recv_limit: u64,
    /// Bytes sent to the daemon.
    send_total: u64,
    /// The daemon's latest send limit.
    send_limit: u64,
    stop_sent: bool,
}

impl Credit {
    fn init(&mut self, send_window: u64) {
        if !self.init {
            self.init = true;
            self.recv_limit = RECV_CAP as u64;
            self.send_limit = send_window;
        }
    }
}

/// A message being received from the daemon.
#[derive(Debug)]
struct RxPart {
    stream: u64,
    len: usize,
    data: Vec<u8>,
}

/// Flow control of messages of a daemon connection (unused in-process); see the protocol's
/// "Messages".
#[derive(Debug, Default)]
pub(crate) struct MsgFlow {
    init: bool,
    /// Message bytes started towards the daemon, and its limit.
    tx_total: u64,
    tx_limit: u64,
    /// Message bytes started by the daemon, and the limit we granted.
    rx_total: u64,
    rx_granted: u64,
    rx_part: Option<RxPart>,
}

impl MsgFlow {
    fn init(&mut self, tx_window: u64) {
        if !self.init {
            self.init = true;
            self.tx_limit = tx_window;
            self.rx_granted = MSG_IN_CAP as u64;
        }
    }

    /// The limit to grant the daemon now, if one is due: half a window freed, or everything
    /// consumed (so a message as large as the window can always start).
    fn credit_limit(&self, queued: usize, idle: bool) -> Option<u64> {
        let part = self.rx_part.as_ref().map_or(0, |p| p.len as u64);
        let limit = (self.rx_total.saturating_sub(queued as u64 + part)) + MSG_IN_CAP as u64;
        let due = limit >= self.rx_granted + MSG_IN_CAP as u64 / 2
            || (idle && self.rx_part.is_none() && limit > self.rx_granted);
        due.then_some(limit)
    }

    /// Whether [`Self::credit_limit`] has something (checked by the app after taking a
    /// message, to wake the writer).
    pub(crate) fn grant_due(&self, queued: usize, msg_in: &VecDeque<Message>) -> bool {
        self.credit_limit(queued, msg_in.is_empty()).is_some()
    }
}

/// What a pending request's response turns into.
enum Expect {
    Raw,
    /// `conn u32 | info`: the reader registers the connection before handing it over, so
    /// events that follow the response find it.
    Conn,
    /// `sid u64`: likewise for a stream opened on this connection.
    Stream(Arc<ConnShared>),
}

pub(crate) enum Reply {
    Raw(Vec<u8>),
    Conn(Arc<ConnShared>),
    Stream(u64),
}

#[derive(Default)]
struct Pending {
    dead: bool,
    map: HashMap<u32, (Expect, SyncSender<io::Result<Reply>>)>,
}

/// The connection to a daemon, shared by the endpoint and its two threads.
pub(crate) struct Remote {
    sock: Mutex<LocalStream>,
    pending: Mutex<Pending>,
    next_req: AtomicU32,
    conns: Mutex<HashMap<u32, Arc<ConnShared>>>,
    /// The daemon's receive window per stream.
    send_window: u64,
    /// The protocol version of the session.
    version: u16,
    /// The daemon's window of message bytes per connection.
    msg_window: u64,
}

impl std::fmt::Debug for Remote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Remote").finish_non_exhaustive()
    }
}

fn lost() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "daemon connection lost")
}

/// Reads one frame into `buf` and returns its type (`UnexpectedEof` at a clean end).
fn read_frame(r: &mut impl Read, buf: &mut Vec<u8>) -> io::Result<u8> {
    let mut h = [0u8; 4];
    r.read_exact(&mut h)?;
    let len = u32::from_le_bytes(h) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(proto::bad());
    }
    buf.resize(len, 0);
    r.read_exact(buf)?;
    Ok(buf[0])
}

impl Remote {
    fn write(&self, frames: &[u8]) -> io::Result<()> {
        if frames.is_empty() {
            return Ok(());
        }
        lock(&self.sock).write_all(frames)
    }

    /// Sends request `op` (arguments written by `args`) and waits for its response.
    fn call(&self, opcode: u8, expect: Expect, args: impl FnOnce(&mut Enc)) -> io::Result<Reply> {
        let req = self.next_req.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut p = lock(&self.pending);
            if p.dead {
                return Err(lost());
            }
            p.map.insert(req, (expect, tx));
        }
        let mut e = Enc::default();
        e.begin(t::REQUEST).u32(req).u8(opcode);
        args(&mut e);
        e.end();
        if let Err(err) = self.write(&e.buf) {
            lock(&self.pending).map.remove(&req);
            return Err(err);
        }
        rx.recv().map_err(|_| lost())?
    }

    fn call_raw(&self, opcode: u8, args: impl FnOnce(&mut Enc)) -> io::Result<Vec<u8>> {
        match self.call(opcode, Expect::Raw, args)? {
            Reply::Raw(b) => Ok(b),
            _ => Err(proto::bad()),
        }
    }

    /// Whether the daemon carries messages (protocol version 2).
    pub(crate) fn has_messages(&self) -> bool {
        self.version >= 2
    }

    // --- Operations used by the Endpoint/Connection methods ---------------------------------

    pub(crate) fn add_destination(&self, name: &str) -> io::Result<Destination> {
        let b = self.call_raw(op::ADD_DESTINATION, |e| {
            e.str(name);
        })?;
        let mut d = Dec::new(&b);
        Ok(Destination {
            id: DestinationId(d.u8()?),
            address: d.address()?,
        })
    }

    pub(crate) fn announce(
        &self,
        dest: &Destination,
        data: &[u8],
        every: Option<Duration>,
    ) -> io::Result<()> {
        let ms = every.map_or(0, |d| (d.as_millis() as u64).max(1));
        self.call_raw(op::ANNOUNCE, |e| {
            e.u8(dest.id.0).u64(ms).bytes(data);
        })
        .map(drop)
    }

    pub(crate) fn add_peer(&self, addr: std::net::SocketAddr) -> io::Result<()> {
        self.call_raw(op::ADD_PEER, |e| {
            e.addr(Some(addr));
        })
        .map(drop)
    }

    pub(crate) fn announces(&self) -> io::Result<Vec<Announce>> {
        let b = self.call_raw(op::ANNOUNCES, |_| {})?;
        let mut d = Dec::new(&b);
        (0..d.u16()?).map(|_| d.announce(self.version)).collect()
    }

    pub(crate) fn connect(
        &self,
        addr: &Address,
        min_rate: u64,
        timeout: Duration,
    ) -> io::Result<Connection> {
        let ms = timeout.as_millis().min(u128::from(u64::MAX)) as u64;
        match self.call(op::CONNECT, Expect::Conn, |e| {
            e.bytes(&addr.0).u64(ms);
            if min_rate > 0 {
                e.u64(min_rate);
            }
        })? {
            Reply::Conn(c) => Ok(Connection::new(c)),
            _ => Err(proto::bad()),
        }
    }

    pub(crate) fn set_destination_global(
        &self,
        dest: &Destination,
        global: bool,
    ) -> io::Result<()> {
        self.call_raw(op::SET_GLOBAL, |e| {
            e.u8(dest.id.0).u8(global.into());
        })
        .map(drop)
    }

    pub(crate) fn lookup_destination(&self, to: &kin_net::identity::Address) -> io::Result<()> {
        self.call_raw(op::DHT_LOOKUP, |e| {
            e.bytes(&to.0);
        })
        .map(drop)
    }

    pub(crate) fn publish_site(&self, site: &[u8; 32], record: Option<&[u8]>) -> io::Result<()> {
        self.call_raw(op::SITE_PUBLISH, |e| {
            e.bytes(site).u8(record.is_some().into());
            if let Some(r) = record {
                e.bytes(r);
            }
        })
        .map(drop)
    }

    pub(crate) fn start_find_site(&self, site: &[u8; 32]) -> io::Result<()> {
        self.call_raw(op::SITE_FIND, |e| {
            e.bytes(site);
        })
        .map(drop)
    }

    pub(crate) fn site_result(
        &self,
        site: &[u8; 32],
    ) -> io::Result<Option<kin_net::node::SiteLookup>> {
        use kin_net::node::SiteLookup;
        let b = self.call_raw(op::SITE_RESULT, |e| {
            e.bytes(site);
        })?;
        let (state, rec) = b.split_first().ok_or_else(proto::bad)?;
        Ok(match state {
            0 => None,
            1 => Some(SiteLookup::Running),
            2 => Some(SiteLookup::Found(rec.to_vec())),
            3 => Some(SiteLookup::NotFound),
            _ => return Err(proto::bad()),
        })
    }

    pub(crate) fn remove_destination(&self, dest: &Destination) -> io::Result<()> {
        self.call_raw(op::REMOVE_DESTINATION, |e| {
            e.u8(dest.id.0);
        })
        .map(drop)
    }

    /// Fire and forget: a path request is a hint (an older daemon answers `Unsupported`, and
    /// its own `connect` asks anyway). The response is matched and dropped by the reader.
    pub(crate) fn request_path(&self, addr: &Address) {
        let req = self.next_req.fetch_add(1, Ordering::Relaxed);
        let mut e = Enc::default();
        e.begin(t::REQUEST)
            .u32(req)
            .u8(op::REQUEST_PATH)
            .bytes(&addr.0);
        e.end();
        let _ = self.write(&e.buf);
    }

    pub(crate) fn join_group(&self, group: &[u8; 8]) -> io::Result<()> {
        self.call_raw(op::JOIN_GROUP, |e| {
            e.bytes(group);
        })
        .map(drop)
    }

    /// Fire and forget, like [`Self::request_path`]: called from `GroupReceiver::drop`.
    pub(crate) fn leave_group(&self, group: &[u8; 8]) {
        let req = self.next_req.fetch_add(1, Ordering::Relaxed);
        let mut e = Enc::default();
        e.begin(t::REQUEST)
            .u32(req)
            .u8(op::LEAVE_GROUP)
            .bytes(group);
        e.end();
        let _ = self.write(&e.buf);
    }

    pub(crate) fn send_group(&self, iface: u8, group: &[u8; 8], payload: &[u8]) -> io::Result<()> {
        self.call_raw(op::SEND_GROUP, |e| {
            e.u8(iface).bytes(group).bytes(payload);
        })
        .map(drop)
    }

    pub(crate) fn group_capable(&self, iface: u8) -> io::Result<Option<usize>> {
        let b = match self.call_raw(op::GROUP_CAPABLE, |e| {
            e.u8(iface);
        }) {
            // An older daemon: no groups.
            Err(e) if e.kind() == io::ErrorKind::Unsupported => return Ok(None),
            r => r?,
        };
        let m = Dec::new(&b).u32()?;
        Ok((m > 0).then_some(m as usize))
    }

    pub(crate) fn path_iface(&self, c: &ConnShared) -> io::Result<Option<u8>> {
        let b = match self.call_raw(op::PATH_IFACE, |e| {
            e.u32(c.id.to_raw());
        }) {
            Err(e) if e.kind() == io::ErrorKind::Unsupported => return Ok(None),
            r => r?,
        };
        let mut d = Dec::new(&b);
        let (has, iface) = (d.u8()?, d.u8()?);
        Ok((has != 0).then_some(iface))
    }

    pub(crate) fn status(&self) -> io::Result<NodeStatus> {
        let b = self.call_raw(op::STATUS, |_| {})?;
        Dec::new(&b).status()
    }

    pub(crate) fn ep_stats(&self) -> io::Result<EndpointStats> {
        let b = self.call_raw(op::EP_STATS, |_| {})?;
        Dec::new(&b).ep_stats()
    }

    pub(crate) fn open_stream(&self, c: &Arc<ConnShared>) -> io::Result<u64> {
        let conn = c.id.to_raw();
        match self.call(op::OPEN_STREAM, Expect::Stream(c.clone()), |e| {
            e.u32(conn);
        })? {
            Reply::Stream(sid) => Ok(sid),
            _ => Err(proto::bad()),
        }
    }

    pub(crate) fn trace(&self, c: &ConnShared, ttl: u8) -> io::Result<u32> {
        let b = self.call_raw(op::TRACE, |e| {
            e.u32(c.id.to_raw()).u8(ttl);
        })?;
        Dec::new(&b).u32()
    }

    pub(crate) fn trace_reply(
        &self,
        c: &ConnShared,
        probe: u32,
    ) -> io::Result<Option<kin_net::node::TraceHop>> {
        let b = self.call_raw(op::TRACE_REPLY, |e| {
            e.u32(c.id.to_raw()).u32(probe);
        })?;
        let mut d = Dec::new(&b);
        if d.u8()? == 0 {
            return Ok(None);
        }
        Ok(Some(kin_net::node::TraceHop {
            destination: d.u8()? != 0,
            rate_bps: d.u64()?,
            cost: d.u8()?,
            queue_ms: d.u8()?,
        }))
    }

    pub(crate) fn conn_stats(&self, c: &ConnShared) -> io::Result<ConnectionStats> {
        let b = self.call_raw(op::CONN_STATS, |e| {
            e.u32(c.id.to_raw());
        })?;
        let mut s = Dec::new(&b).conn_stats()?;
        let st = c.lock();
        s.datagrams_dropped += st.datagrams_dropped;
        s.messages_expired += st.messages_expired;
        s.messages_failed += st.messages_failed;
        s.messages_superseded += st.messages_superseded;
        Ok(s)
    }

    pub(crate) fn set_urgency(
        &self,
        conn: u32,
        sid: u64,
        urgency: u8,
        incremental: bool,
    ) -> io::Result<()> {
        self.call_raw(op::SET_URGENCY, |e| {
            e.u32(conn).u64(sid).u8(urgency).u8(incremental.into());
        })
        .map(drop)
    }

    pub(crate) fn close(&self, c: &ConnShared) -> io::Result<()> {
        self.call_raw(op::CLOSE, |e| {
            e.u32(c.id.to_raw());
        })
        .map(drop)
    }
}

/// What the daemon's `HELLO_OK` says.
struct Hello {
    public_key: PublicKey,
    pq_id: Option<PqId>,
    local_addr: std::net::SocketAddr,
    send_window: u64,
    msg_window: u64,
}

/// Connects and exchanges `HELLO`s offering `version`; returns the socket, the version the
/// daemon chose, and its answer.
fn handshake(path: &Path, version: u16) -> io::Result<(LocalStream, u16, Hello)> {
    let mut sock = LocalStream::connect(path)?;
    // Before writing: an old daemon hangs up on a version it doesn't know, and macOS refuses
    // socket options (EINVAL) once the other end has closed.
    sock.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut e = Enc::default();
    e.begin(t::HELLO)
        .bytes(&MAGIC)
        .u16(version)
        .u32(RECV_CAP as u32);
    if version >= 2 {
        e.u32(MSG_IN_CAP as u32);
    }
    e.end();
    sock.write_all(&e.buf)?;
    let mut buf = Vec::new();
    let ty = read_frame(&mut sock, &mut buf).map_err(|err| {
        if matches!(
            err.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
        ) {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "the daemon refused the connection (protocol version?)",
            )
        } else {
            err
        }
    })?;
    if ty != t::HELLO_OK {
        return Err(proto::bad());
    }
    let mut d = Dec::new(&buf[1..]);
    let got = d.u16()?;
    if got < MIN_VERSION || got > version {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("daemon speaks protocol {got}, we speak {MIN_VERSION} to {version}"),
        ));
    }
    let public_key = PublicKey(d.take(32)?.try_into().map_err(|_| proto::bad())?);
    let local_addr = d
        .addr()?
        .unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 0)));
    let send_window = u64::from(d.u32()?).max(1);
    let msg_window = if got >= 2 { u64::from(d.u32()?) } else { 0 };
    let pq_id = if got >= 3 { d.opt32()?.map(PqId) } else { None };
    Ok((
        sock,
        got,
        Hello {
            public_key,
            pq_id,
            local_addr,
            send_window,
            msg_window,
        },
    ))
}

impl Endpoint {
    /// Connects to a local daemon (`kin daemon`, see [`crate::daemon`]) listening on the Unix
    /// socket `path`. The endpoint, its connections and streams work like in-process ones;
    /// the daemon owns the node, identity and UDP port, so [`Self::public_key`] and
    /// [`Self::local_addr`] are the daemon's, and [`Self::shards`] is 1. Destinations added
    /// through this endpoint belong to it until it shuts down.
    pub fn connect_daemon(path: impl AsRef<Path>) -> io::Result<Endpoint> {
        let path = path.as_ref();
        // An old daemon closes the socket on a version it doesn't know: try again as version 1.
        let (sock, version, hello) = match handshake(path, VERSION) {
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused && VERSION > MIN_VERSION => {
                handshake(path, MIN_VERSION)?
            }
            r => r?,
        };
        let Hello {
            public_key,
            pq_id,
            local_addr,
            send_window,
            msg_window,
        } = hello;
        sock.set_read_timeout(None)?;

        let remote = Arc::new(Remote {
            sock: Mutex::new(sock.try_clone()?),
            pending: Mutex::new(Pending::default()),
            next_req: AtomicU32::new(1),
            conns: Mutex::new(HashMap::new()),
            send_window,
            version,
            msg_window,
        });
        let (tx, rx) = mpsc::channel();
        let ep = Arc::new(EpShared {
            shards: OnceLock::new(),
            next_shard: AtomicUsize::new(0),
            local_addr,
            ifaces: Vec::new(),
            public_key,
            pq_id,
            handles: AtomicUsize::new(1),
            stopped: AtomicBool::new(false),
            thread: Mutex::new(None),
            state: Mutex::new(EpState::default()),
            cond: Condvar::new(),
            ready: Readiness::default(),
            remote: Some(remote.clone()),
            resolve_now: AtomicBool::new(false),
            area: super::AreaSetup::default(),
            chain_key: Mutex::new(None),
            chain_cache: Mutex::new(None),
        });
        let _ = ep.shards.set(vec![ShardLink {
            tx,
            waker: Waker::noop(),
        }]);
        let r2 = remote.clone();
        let writer = std::thread::Builder::new()
            .name("kin-daemon-tx".into())
            .spawn(move || writer(&r2, &rx))?;
        *lock(&ep.thread) = Some(writer);
        let ep2 = ep.clone();
        std::thread::Builder::new()
            .name("kin-daemon-rx".into())
            .spawn(move || reader(&ep2, sock))?;
        Ok(Endpoint { ep })
    }
}

// ---------------------------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------------------------

fn writer(r: &Remote, rx: &Receiver<Cmd>) {
    let mut enc = Enc::default();
    while let Ok(cmd) = rx.recv() {
        match cmd {
            Cmd::Kick(c) => service(r, &c, &mut enc),
            // Control operations go through `Remote::call`; dropping the closure fails the
            // caller's wait.
            Cmd::Call(_) => {}
            Cmd::Shutdown => break,
        }
    }
    let _ = lock(&r.sock).shutdown(Shutdown::Both);
}

/// Moves the connection's queued output into frames and writes them, until nothing more
/// can go (no data, or no credit).
fn service(r: &Remote, c: &Arc<ConnShared>, enc: &mut Enc) {
    let conn = c.id.to_raw();
    loop {
        enc.buf.clear();
        let mut more = false;
        {
            let mut guard = c.lock();
            let st = &mut *guard;
            st.scheduled = false;
            if st.closed.is_some() {
                return;
            }
            let mut changed = false;
            let mut done = Vec::new();
            for (&sid, s) in &mut st.streams {
                let cr = &mut s.credit;
                cr.init(r.send_window);
                // Send side.
                while !s.send.is_empty() && s.error.is_none() && cr.send_total < cr.send_limit {
                    if enc.buf.len() >= BATCH {
                        more = true;
                        break;
                    }
                    let f = s.send.front();
                    let n = f
                        .len()
                        .min(MAX_DATA)
                        .min((cr.send_limit - cr.send_total) as usize);
                    enc.begin(t::DATA).u32(conn).u64(sid).bytes(&f[..n]);
                    enc.end();
                    s.send.consume(n);
                    cr.send_total += n as u64;
                    changed = true;
                }
                if s.send.is_empty() && s.fin_requested && !s.fin_sent && s.error.is_none() {
                    enc.begin(t::FIN).u32(conn).u64(sid);
                    enc.end();
                    s.fin_sent = true;
                    changed = true;
                }
                // Receive side: credit as the app consumes, or stop.
                if s.recv_discard {
                    if !cr.stop_sent && !s.recv_fin && s.error.is_none() {
                        enc.begin(t::STOP_READ).u32(conn).u64(sid);
                        enc.end();
                        cr.stop_sent = true;
                    }
                } else if !s.recv_fin && s.error.is_none() {
                    let limit = cr.recv_total - s.recv.len() as u64 + RECV_CAP as u64;
                    if limit >= cr.recv_limit + RECV_CAP as u64 / 2 {
                        enc.begin(t::CREDIT).u32(conn).u64(sid).u64(limit);
                        enc.end();
                        cr.recv_limit = limit;
                    }
                }
                if s.handles == 0 && s.recv_discard && (s.fin_sent || s.error.is_some()) {
                    enc.begin(t::RELEASE).u32(conn).u64(sid);
                    enc.end();
                    done.push(sid);
                }
            }
            for sid in done {
                st.streams.remove(&sid);
            }
            if r.has_messages() {
                let (blocked, did) = send_messages(r, conn, st, enc);
                more |= !blocked && !st.msg_out.is_empty();
                changed |= did;
                let queued = st.msg_in_bytes;
                let idle = st.msg_in.is_empty();
                if let Some(limit) = st.msg_flow.credit_limit(queued, idle) {
                    st.msg_flow.rx_granted = limit;
                    enc.begin(t::MSG_CREDIT).u32(conn).u64(limit);
                    enc.end();
                }
            }
            while enc.buf.len() < BATCH
                && let Some(dg) = st.dgram_out.pop_front()
            {
                // Late ones are dropped here; the daemon gets the time that is left.
                let left = match dg.opts.deadline {
                    None => None,
                    Some(d) => match d.checked_duration_since(Instant::now()) {
                        Some(l) if !l.is_zero() => Some(l),
                        _ => {
                            st.datagrams_dropped += 1;
                            continue;
                        }
                    },
                };
                if r.version >= 2 && dg.opts != MessageOpts::default() {
                    enc.begin(t::DATAGRAM_OPTS)
                        .u32(conn)
                        .u8(dg.opts.urgency)
                        .u64(left.map_or(NO_DEADLINE, micros));
                } else {
                    enc.begin(t::DATAGRAM).u32(conn);
                }
                enc.bytes(&dg.data);
                enc.end();
                changed = true;
            }
            more |= !st.dgram_out.is_empty();
            if changed {
                let w = super::Wake::all(st);
                drop(guard);
                c.notify_unlocked(w);
            }
        }
        if r.write(&enc.buf).is_err() || !more {
            return;
        }
    }
}

fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros())
        .unwrap_or(u64::MAX - 1)
        .min(NO_DEADLINE - 1)
}

/// Frames queued messages within the daemon's credit and `BATCH`. Returns whether the front
/// message waits for credit, and whether anything changed (a message left the queue).
fn send_messages(r: &Remote, conn: u32, st: &mut super::ConnState, enc: &mut Enc) -> (bool, bool) {
    let mut changed = false;
    while enc.buf.len() < BATCH {
        let Some(m) = st.msg_out.front() else {
            break;
        };
        let len = m.data.len();
        let mut flags = 0;
        if st.msg_tx_pos == 0 {
            flags |= MSG_FIRST;
            let left = match m.opts.deadline {
                None => None,
                Some(d) => match d.checked_duration_since(Instant::now()) {
                    Some(l) if !l.is_zero() => Some(l),
                    _ => {
                        st.messages_expired += 1;
                        st.msg_out_bytes -= len;
                        st.msg_out.pop_front();
                        changed = true;
                        continue;
                    }
                },
            };
            if len as u64 > r.msg_window {
                st.messages_failed += 1;
                st.msg_out_bytes -= len;
                st.msg_out.pop_front();
                changed = true;
                continue;
            }
            let fl = &mut st.msg_flow;
            if fl.tx_total + len as u64 > fl.tx_limit {
                return (true, changed);
            }
            fl.tx_total += len as u64;
            let n = len.min(MAX_DATA);
            if n == len {
                flags |= MSG_LAST;
            }
            let latest = m.latest.filter(|_| r.version >= 4);
            if latest.is_some() {
                flags |= MSG_LATEST;
            }
            enc.begin(t::MESSAGE).u32(conn).u8(flags);
            enc.u8(m.opts.urgency)
                .u64(left.map_or(NO_DEADLINE, micros))
                .u32(len as u32);
            if let Some(key) = latest {
                enc.u64(key);
            }
            enc.bytes(&m.data[..n]);
            enc.end();
            st.msg_tx_pos = n;
        } else {
            let pos = st.msg_tx_pos;
            let n = (len - pos).min(MAX_DATA);
            if pos + n == len {
                flags |= MSG_LAST;
            }
            enc.begin(t::MESSAGE).u32(conn).u8(flags);
            enc.bytes(&m.data[pos..pos + n]);
            enc.end();
            st.msg_tx_pos = pos + n;
        }
        if flags & MSG_LAST != 0 {
            st.msg_tx_pos = 0;
            st.msg_out_bytes -= len;
            st.msg_out.pop_front();
            changed = true;
        }
    }
    (false, changed)
}

// ---------------------------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------------------------

fn reader(ep: &Arc<EpShared>, sock: LocalStream) {
    let Some(r) = ep.remote.clone() else {
        return;
    };
    let mut rd = BufReader::with_capacity(256 * 1024, sock);
    let mut buf = Vec::with_capacity(MAX_FRAME);
    let end = loop {
        match read_frame(&mut rd, &mut buf) {
            Ok(ty) => {
                if let Err(e) = handle(ep, &r, ty, &buf[1..]) {
                    break e;
                }
            }
            Err(e) => break e,
        }
    };
    // The daemon is gone (or we shut down): fail everything that waits on it.
    {
        let mut p = lock(&r.pending);
        p.dead = true;
        p.map.clear();
    }
    let conns: Vec<_> = lock(&r.conns).drain().map(|(_, c)| c).collect();
    for c in conns {
        c.set_closed(CloseReason::Error);
    }
    let shutting_down = ep.stopped.swap(true, Ordering::SeqCst);
    let mut st = lock(&ep.state);
    if !shutting_down {
        st.error
            .get_or_insert(format!("daemon connection lost ({e})", e = end));
    }
    st.accept.clear();
    ep.notify(&st);
}

fn conn(r: &Remote, id: u32) -> Option<Arc<ConnShared>> {
    lock(&r.conns).get(&id).cloned()
}

/// Registers a connection the daemon told us about.
fn add_conn(ep: &Arc<EpShared>, r: &Remote, d: &mut Dec<'_>) -> io::Result<Arc<ConnShared>> {
    let id = d.u32()?;
    let info = d.info(r.version)?;
    let c = ConnShared::new(ep, 0, SessionId::from_raw(id));
    let _ = c.info.set(info);
    {
        let mut st = c.lock();
        st.up = true;
        st.msg_flow.init(r.msg_window);
    }
    lock(&r.conns).insert(id, c.clone());
    Ok(c)
}

fn handle(ep: &Arc<EpShared>, r: &Remote, ty: u8, body: &[u8]) -> io::Result<()> {
    let mut d = Dec::new(body);
    match ty {
        t::RESPONSE => {
            let req = d.u32()?;
            let status = d.u8()?;
            let Some((expect, tx)) = lock(&r.pending).map.remove(&req) else {
                return Ok(());
            };
            let reply = if status != 0 {
                let kind = proto::kind_from_u8(d.u8()?);
                Err(io::Error::new(kind, d.str()?.to_string()))
            } else {
                match expect {
                    Expect::Raw => Ok(Reply::Raw(d.rest().to_vec())),
                    Expect::Conn => add_conn(ep, r, &mut d).map(Reply::Conn),
                    Expect::Stream(c) => {
                        let sid = d.u64()?;
                        c.lock().streams.insert(
                            sid,
                            StreamState {
                                handles: 1,
                                ..StreamState::default()
                            },
                        );
                        Ok(Reply::Stream(sid))
                    }
                }
            };
            let _ = tx.send(reply);
        }
        t::DATA => {
            let id = d.u32()?;
            let sid = d.u64()?;
            let data = d.rest();
            if let Some(c) = conn(r, id) {
                let mut st = c.lock();
                if let Some(s) = st.streams.get_mut(&sid) {
                    s.credit.init(r.send_window);
                    s.credit.recv_total += data.len() as u64;
                    if !s.recv_discard {
                        s.recv.push(data);
                        // Less than half the window left: have the next read that leaves the
                        // queue at most half full kick the writer, which then grants more.
                        if s.credit.recv_limit.saturating_sub(s.credit.recv_total)
                            < RECV_CAP as u64 / 2
                        {
                            s.recv_full = true;
                        }
                        c.notify(&st);
                    }
                }
            }
        }
        t::FIN | t::RESET => {
            let id = d.u32()?;
            let sid = d.u64()?;
            let err = if ty == t::RESET {
                Some(proto::stream_error_from_u8(d.u8()?))
            } else {
                None
            };
            if let Some(c) = conn(r, id) {
                let mut st = c.lock();
                if let Some(s) = st.streams.get_mut(&sid) {
                    match err {
                        None => s.recv_fin = true,
                        Some(e) => {
                            s.error.get_or_insert(e);
                            s.send.clear();
                        }
                    }
                    c.notify(&st);
                    // A released stream may now be done.
                    c.kick(&mut st);
                }
            }
        }
        t::CREDIT => {
            let id = d.u32()?;
            let sid = d.u64()?;
            let limit = d.u64()?;
            if let Some(c) = conn(r, id) {
                let mut st = c.lock();
                if let Some(s) = st.streams.get_mut(&sid) {
                    s.credit.init(r.send_window);
                    if limit > s.credit.send_limit {
                        s.credit.send_limit = limit;
                        if !s.send.is_empty() || (s.fin_requested && !s.fin_sent) {
                            c.kick(&mut st);
                        }
                    }
                }
            }
        }
        t::STREAM_OPENED => {
            let id = d.u32()?;
            let sid = d.u64()?;
            if let Some(c) = conn(r, id) {
                let mut st = c.lock();
                st.streams.entry(sid).or_default();
                st.incoming.push_back(sid);
                c.notify(&st);
            }
        }
        t::DATAGRAM => {
            let id = d.u32()?;
            if let Some(c) = conn(r, id) {
                let mut st = c.lock();
                if st.dgram_in.len() >= DGRAM_IN_CAP {
                    st.dgram_in.pop_front();
                    st.datagrams_dropped += 1;
                }
                st.dgram_in.push_back(d.rest().to_vec());
                c.notify(&st);
            }
        }
        t::MESSAGE => {
            let id = d.u32()?;
            let flags = d.u8()?;
            let Some(c) = conn(r, id) else {
                return Ok(());
            };
            let mut st = c.lock();
            if flags & MSG_FIRST != 0 {
                let stream = d.u64()?;
                let len = d.u32()? as usize;
                if st.msg_flow.rx_part.is_some() || len > MSG_IN_CAP {
                    return Err(proto::bad());
                }
                st.msg_flow.rx_total += len as u64;
                st.msg_flow.rx_part = Some(RxPart {
                    stream,
                    len,
                    data: Vec::with_capacity(len.min(MAX_DATA)),
                });
            }
            let Some(p) = &mut st.msg_flow.rx_part else {
                return Err(proto::bad());
            };
            p.data.extend_from_slice(d.rest());
            if p.data.len() > p.len || (flags & MSG_LAST != 0 && p.data.len() != p.len) {
                return Err(proto::bad());
            }
            if flags & MSG_LAST != 0 {
                let p = st.msg_flow.rx_part.take().ok_or_else(proto::bad)?;
                st.msg_in_bytes += p.len;
                st.msg_in.push_back(Message::Data {
                    stream: p.stream,
                    data: p.data,
                });
                c.notify(&st);
            }
        }
        t::MSG_DROPPED => {
            let id = d.u32()?;
            let stream = d.u64()?;
            let error_code = d.u64()?;
            if let Some(c) = conn(r, id) {
                let mut st = c.lock();
                st.msg_in.push_back(Message::Dropped { stream, error_code });
                c.notify(&st);
            }
        }
        t::MSG_CREDIT => {
            let id = d.u32()?;
            let limit = d.u64()?;
            if let Some(c) = conn(r, id) {
                let mut st = c.lock();
                if limit > st.msg_flow.tx_limit {
                    st.msg_flow.tx_limit = limit;
                    if !st.msg_out.is_empty() {
                        c.kick(&mut st);
                    }
                }
            }
        }
        t::INCOMING => {
            let c = add_conn(ep, r, &mut d)?;
            let mut st = lock(&ep.state);
            st.accept.push_back(c);
            ep.notify(&st);
        }
        t::PATH => {
            let id = d.u32()?;
            let repairing = d.u8()? != 0;
            let repairs = d.u32()?;
            let remote = d.addr()?;
            if let Some(c) = lock(&r.conns).get(&id).cloned() {
                c.set_path(|p| {
                    *p = PathStatus {
                        repairing,
                        repairs,
                        remote,
                    }
                });
            }
        }
        t::CLOSED => {
            let id = d.u32()?;
            let reason = d.close_reason()?;
            let c = lock(&r.conns).remove(&id);
            if let Some(c) = c {
                c.set_closed(reason);
            }
        }
        t::ANNOUNCE => {
            let a = d.announce(r.version)?;
            let mut st = lock(&ep.state);
            st.heard_gen += 1;
            if st.heard.len() >= HEARD_CAP {
                st.heard.pop_front();
            }
            st.heard.push_back(a);
            ep.notify(&st);
        }
        t::GROUP => {
            let iface = d.u8()?;
            let group: [u8; 8] = d.take(8)?.try_into().map_err(|_| proto::bad())?;
            let payload = d.rest();
            let mut st = lock(&ep.state);
            if let Some(rx) = st.groups.get_mut(&group) {
                for (_, q) in rx.iter_mut() {
                    if q.len() >= super::GROUPS_CAP {
                        q.pop_front();
                    }
                    q.push_back(super::GroupValue {
                        iface,
                        group,
                        payload: payload.to_vec(),
                    });
                }
                ep.notify(&st);
            }
        }
        // Newer daemons may send events this client doesn't know.
        _ => {}
    }
    Ok(())
}

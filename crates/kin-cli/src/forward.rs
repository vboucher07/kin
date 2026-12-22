//! `kin serve-forward`, `kin forward` and the pieces `kin socks` shares with them (the
//! `kin.forward` service; wire format in `kin_apps::forward`).
//!
//! # Server (`serve-forward`)
//!
//! Announces the destination `kin.forward`. Every stream a peer opens starts with a request
//! using either a v2 capability for a named target or a v1 allow-file request. The server
//! answers one status byte and then:
//!
//! * TCP: connects to `host:port` and copies both ways on two threads, half-close preserved
//!   (stream FIN to TCP `shutdown(Write)` and back).
//! * UDP: the request stream is the flow's control stream and its stream ID is the flow ID.
//!   Datagrams of the session carry `flow id | payload` ([`encode_datagram`]); the server keeps
//!   one connected UDP socket per flow and tears the flow down after [`UDP_IDLE`] without
//!   traffic or when the stream closes.
//!
//! The allow file lists the initiators' Ed25519 public keys (`kin id show`); the handshake
//! authenticates their X25519 form, which is what is compared. Without either policy every
//! request is denied.
//!
//! # Client (`forward`, `socks`)
//!
//! A [`Link`] keeps one session per remote node, shared by all forwarded connections, and
//! reconnects when it dies. Opening a stream when the peer's stream slots are used up
//! (`QuotaExceeded`) is retried with backoff for [`OPEN_RETRY`].

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use kin_apps::config::{AliasTable, AllowList, edit_alias};
use kin_apps::forward::{Kind, Request, Status, decode_datagram, encode_datagram};
use kin_net::identity::{Address, PublicKey};
use kin_std::endpoint::{Connection, Endpoint, MAX_DATAGRAM, Stream};
use kin_std::identity_file;

use crate::{Opts, Result};

/// The application name of the forwarding destination.
pub const SERVICE: &str = "kin.forward";
/// Announce interval: clients that start later find us with path requests.
const REANNOUNCE: Duration = Duration::from_secs(300);
/// How long a client waits for a node's announce.
const DISCOVER: Duration = Duration::from_secs(10);
const HANDSHAKE: Duration = Duration::from_secs(20);
/// How long opening a stream is retried while the peer has no free slot.
pub const OPEN_RETRY: Duration = Duration::from_secs(30);
/// How long a client waits for the status byte (covers the server's TCP connect).
const STATUS_WAIT: Duration = Duration::from_secs(30);
const REQUEST_WAIT: Duration = Duration::from_secs(10);
const TCP_CONNECT: Duration = Duration::from_secs(10);
/// A UDP flow with no traffic either way for this long is closed.
pub const UDP_IDLE: Duration = Duration::from_secs(60);
const COPY_BUF: usize = 128 * 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn log(msg: impl AsRef<str>) {
    eprintln!("{}", msg.as_ref());
}

// ---------------------------------------------------------------------------------------------
// Config files
// ---------------------------------------------------------------------------------------------

/// `~/.config/kin` (next to the identity file).
pub fn config_dir() -> Option<PathBuf> {
    identity_file::default_path()?
        .parent()
        .map(Path::to_path_buf)
}

fn join_errors(path: &Path, errs: Vec<kin_apps::config::LineError>) -> String {
    let lines: Vec<String> = errs
        .iter()
        .map(|e| format!("{}: {e}", path.display()))
        .collect();
    lines.join("\n")
}

/// Reads the alias file: `explicit` must exist, the default may be missing (empty table).
pub fn load_aliases(explicit: Option<&str>) -> Result<AliasTable> {
    let (path, must) = match explicit {
        Some(p) => (PathBuf::from(p), true),
        None => match config_dir() {
            Some(d) => (d.join("aliases"), false),
            None => return Ok(AliasTable::default()),
        },
    };
    match std::fs::read_to_string(&path) {
        Ok(t) => AliasTable::parse(&t).map_err(|e| join_errors(&path, e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound && !must => Ok(AliasTable::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Reads the allow file. `None` if it doesn't exist (deny everything).
pub fn load_allow(path: &Path) -> Result<Option<AllowList>> {
    match std::fs::read_to_string(path) {
        Ok(t) => AllowList::parse(&t)
            .map(Some)
            .map_err(|e| join_errors(path, e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Splits the arguments after the subcommand into `(flag, value)` pairs for the flags in
/// `valued`, and rejects anything else.
pub(crate) fn flag_pairs<'a>(args: &[&'a str], valued: &[&str]) -> Result<Vec<(&'a str, &'a str)>> {
    let mut out = Vec::new();
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        if !valued.contains(&a) {
            return Err(format!("unexpected argument {a:?}"));
        }
        let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
        out.push((a, v));
    }
    Ok(out)
}

pub(crate) fn last_flag<'a>(pairs: &[(&'a str, &'a str)], flag: &str) -> Option<&'a str> {
    pairs.iter().rev().find(|p| p.0 == flag).map(|p| p.1)
}

// ---------------------------------------------------------------------------------------------
// Copying
// ---------------------------------------------------------------------------------------------

fn tcp_to_stream(mut tcp: TcpStream, s: Stream) {
    let mut buf = vec![0u8; COPY_BUF];
    loop {
        match tcp.read(&mut buf) {
            Ok(0) => {
                let _ = s.finish();
                return;
            }
            Ok(n) => {
                if (&s).write_all(&buf[..n]).is_err() {
                    let _ = tcp.shutdown(Shutdown::Both);
                    let _ = s.shutdown(Shutdown::Read);
                    return;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                let _ = s.finish();
                return;
            }
        }
    }
}

fn stream_to_tcp(mut s: Stream, tcp: &TcpStream) {
    let mut buf = vec![0u8; COPY_BUF];
    loop {
        match s.read(&mut buf) {
            Ok(0) => {
                let _ = tcp.shutdown(Shutdown::Write);
                return;
            }
            Ok(n) => {
                if (&*tcp).write_all(&buf[..n]).is_err() {
                    let _ = tcp.shutdown(Shutdown::Both);
                    let _ = s.shutdown(Shutdown::Read);
                    return;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                let _ = tcp.shutdown(Shutdown::Both);
                return;
            }
        }
    }
}

/// Copies both ways between a TCP connection and a stream until both directions are done.
/// A FIN on one side becomes `shutdown(Write)` on the other.
pub fn pump(tcp: TcpStream, stream: Stream) {
    let _ = tcp.set_nodelay(true);
    let (Ok(tcp_r), Ok(s_w)) = (tcp.try_clone(), stream.try_clone()) else {
        return;
    };
    let up = thread::spawn(move || tcp_to_stream(tcp_r, s_w));
    stream_to_tcp(stream, &tcp);
    let _ = up.join();
}

// ---------------------------------------------------------------------------------------------
// Client side: links
// ---------------------------------------------------------------------------------------------

type FlowRx = Box<dyn Fn(&[u8]) + Send + Sync>;
type Flows = Arc<Mutex<HashMap<u64, FlowRx>>>;

/// One reusable session to a remote node's `kin.forward`.
pub struct Link {
    token: Option<Arc<[u8]>>,
    ep: Endpoint,
    addr: Address,
    conn: Mutex<Option<Connection>>,
    flows: Flows,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Link({})", self.addr)
    }
}

impl Link {
    pub fn new(ep: Endpoint, addr: Address) -> Link {
        Link {
            token: None,
            ep,
            addr,
            conn: Mutex::new(None),
            flows: Arc::default(),
        }
    }

    /// The live session, (re)connecting if there is none. Concurrent callers share one attempt.
    pub fn conn(&self) -> io::Result<Connection> {
        let mut g = lock(&self.conn);
        if let Some(c) = g.as_ref().filter(|c| c.close_reason().is_none()) {
            return Ok(c.clone());
        }
        *g = None;
        self.ep.wait_announce(&self.addr, DISCOVER)?;
        let c = self.ep.connect(&self.addr, HANDSHAKE)?;
        log(format!("connected to {}", self.addr));
        lock(&self.flows).clear();
        let (dg, flows) = (c.clone(), self.flows.clone());
        thread::spawn(move || {
            let mut b = [0u8; 2048];
            while let Ok(n) = dg.recv_datagram(&mut b) {
                if let Some((id, p)) = decode_datagram(&b[..n])
                    && let Some(rx) = lock(&flows).get(&id)
                {
                    rx(p);
                }
            }
        });
        *g = Some(c.clone());
        Ok(c)
    }

    /// Closes `c` if it is still the current session (the peer stopped answering).
    pub fn reset(&self, c: &Connection) {
        let mut g = lock(&self.conn);
        if g.as_ref().is_some_and(|cur| cur.id() == c.id()) {
            *g = None;
        }
        let _ = c.close();
    }

    /// Opens a stream, waiting and retrying while the peer has no free slot.
    pub fn open_stream(&self) -> io::Result<(Stream, Connection)> {
        let end = Instant::now() + OPEN_RETRY;
        let mut backoff = Duration::from_millis(10);
        let mut warned = false;
        loop {
            let c = self.conn()?;
            match c.open_stream() {
                Ok(s) => return Ok((s, c)),
                Err(e) if e.kind() == io::ErrorKind::QuotaExceeded => {
                    if Instant::now() >= end {
                        return Err(e);
                    }
                    if !warned {
                        log(format!("no free stream slot on {}; waiting", self.addr));
                        warned = true;
                    }
                    thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_millis(500));
                }
                Err(e) => {
                    // A session that died between `conn()` and here: reconnect once.
                    if c.close_reason().is_some() && Instant::now() < end {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
    }

    fn register(&self, id: u64, rx: FlowRx) {
        lock(&self.flows).insert(id, rx);
    }

    fn unregister(&self, id: u64) {
        lock(&self.flows).remove(&id);
    }
}

/// One [`Link`] per remote node.
#[derive(Debug)]
pub struct Links {
    token: Option<Arc<[u8]>>,
    ep: Endpoint,
    map: Mutex<HashMap<Address, Arc<Link>>>,
}

impl Links {
    pub fn new(ep: Endpoint) -> Links {
        Links {
            token: None,
            ep,
            map: Mutex::default(),
        }
    }

    pub fn get(&self, addr: Address) -> Arc<Link> {
        lock(&self.map)
            .entry(addr)
            .or_insert_with(|| {
                let mut link = Link::new(self.ep.clone(), addr);
                link.token = self.token.clone();
                Arc::new(link)
            })
            .clone()
    }
}

/// Why [`open_remote`] failed.
#[derive(Debug)]
pub enum OpenError {
    /// No session or stream (no announce, handshake failed, slots exhausted).
    Link(io::Error),
    /// The server refused.
    Status(Status),
    /// I/O error or timeout during the exchange.
    Io(io::Error),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Link(e) => write!(f, "cannot reach node: {e}"),
            OpenError::Status(s) => write!(f, "server answered {s:?}"),
            OpenError::Io(e) => write!(f, "{e}"),
        }
    }
}

/// Opens a stream to the node, sends the request and waits for the status byte.
pub fn open_remote(
    link: &Link,
    kind: Kind,
    host: &str,
    port: u16,
) -> std::result::Result<(Stream, Connection), OpenError> {
    let req = if let Some(token) = &link.token {
        let mut buf = b"KINP\x02".to_vec();
        buf.push(match kind {
            Kind::Tcp => 0,
            Kind::Udp => 1,
        });
        buf.push(host.len() as u8);
        buf.extend_from_slice(host.as_bytes());
        buf.extend_from_slice(&(token.len() as u16).to_le_bytes());
        buf.extend_from_slice(token);
        buf
    } else {
        Request {
            kind,
            host: host.to_string(),
            port,
        }
        .encode()
        .map_err(|e| {
            OpenError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{e:?}"),
            ))
        })?
    };
    let (mut s, c) = link.open_stream().map_err(OpenError::Link)?;
    s.write_all(&req).map_err(OpenError::Io)?;
    let _ = s.set_read_timeout(Some(STATUS_WAIT));
    let mut st = [0u8; 1];
    if let Err(e) = s.read_exact(&mut st) {
        if e.kind() == io::ErrorKind::TimedOut {
            // The peer is not answering at all: don't reuse this session.
            link.reset(&c);
        }
        return Err(OpenError::Io(e));
    }
    let _ = s.set_read_timeout(None);
    match Status::from_u8(st[0]) {
        Some(Status::Ok) => Ok((s, c)),
        Some(other) => Err(OpenError::Status(other)),
        None => Err(OpenError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad status byte",
        ))),
    }
}

// ---------------------------------------------------------------------------------------------
// Client side: forward specs
// ---------------------------------------------------------------------------------------------

/// A parsed `[bind:]lport:<addr|alias>:host:port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub bind: String,
    pub lport: u16,
    pub node: Address,
    pub host: String,
    pub port: u16,
}

/// Parses a node name: 32 hex digits or an alias, with an optional `.kin` suffix.
pub fn resolve_node(name: &str, aliases: &AliasTable) -> Result<Address> {
    let n = name.strip_suffix(".kin").unwrap_or(name);
    if let Some(a) = Address::from_hex(n) {
        return Ok(a);
    }
    aliases.get(n).map(Address).ok_or_else(|| {
        format!("unknown node {name:?} (32 hex digits, or an alias from the alias file)")
    })
}

impl Spec {
    pub fn parse(s: &str, aliases: &AliasTable) -> Result<Spec> {
        let parts: Vec<&str> = s.split(':').collect();
        let (bind, rest) = match parts.len() {
            4 => ("127.0.0.1", &parts[..]),
            5 => (parts[0], &parts[1..]),
            _ => {
                return Err(format!(
                    "bad forward spec {s:?}: [bind:]lport:node:host:port"
                ));
            }
        };
        let lport = rest[0]
            .parse()
            .map_err(|_| format!("bad local port in {s:?}"))?;
        let port: u16 = rest[3]
            .parse()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("bad remote port in {s:?}"))?;
        if rest[2].is_empty() || rest[2].len() > 255 {
            return Err(format!("bad remote host in {s:?}"));
        }
        Ok(Spec {
            bind: bind.to_string(),
            lport,
            node: resolve_node(rest[1], aliases)?,
            host: rest[2].to_string(),
            port,
        })
    }
}

/// Accepts TCP connections on `listener` and forwards each over `link`. Never returns.
pub fn tcp_accept_loop(listener: TcpListener, link: Arc<Link>, host: String, port: u16) {
    for tcp in listener.incoming() {
        let Ok(tcp) = tcp else { continue };
        let (link, host) = (link.clone(), host.clone());
        thread::spawn(move || match open_remote(&link, Kind::Tcp, &host, port) {
            Ok((s, _c)) => pump(tcp, s),
            Err(e) => log(format!("forward to {host}:{port}: {e}")),
        });
    }
}

struct ClientFlow {
    id: u64,
    last: Instant,
    conn: Connection,
    stream: Stream,
    dead: Arc<AtomicBool>,
}

impl ClientFlow {
    fn end(self, link: &Link) {
        link.unregister(self.id);
        let _ = self.stream.finish();
    }
}

/// Forwards datagrams arriving on `sock` to `host:port` over `link`: one remote flow per local
/// source address, closed after `idle` without traffic. Never returns.
pub fn udp_forward_loop(
    sock: UdpSocket,
    link: Arc<Link>,
    host: String,
    port: u16,
    idle: Duration,
) -> io::Result<()> {
    let mut flows: HashMap<SocketAddr, ClientFlow> = HashMap::new();
    let mut buf = vec![0u8; 65536];
    let mut last_sweep = Instant::now();
    sock.set_read_timeout(Some(Duration::from_millis(500)))?;
    loop {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if flows
                    .get(&src)
                    .is_some_and(|f| f.dead.load(Ordering::Relaxed))
                    && let Some(f) = flows.remove(&src)
                {
                    f.end(&link);
                }
                if let std::collections::hash_map::Entry::Vacant(slot) = flows.entry(src) {
                    match open_remote(&link, Kind::Udp, &host, port) {
                        Ok((stream, conn)) => {
                            let id = stream.id();
                            let dead = Arc::new(AtomicBool::new(false));
                            let (out, d2) = (sock.try_clone()?, dead.clone());
                            link.register(
                                id,
                                Box::new(move |p| {
                                    let _ = out.send_to(p, src);
                                }),
                            );
                            if let Ok(mut w) = stream.try_clone() {
                                thread::spawn(move || {
                                    let mut b = [0u8; 64];
                                    while matches!(w.read(&mut b), Ok(n) if n > 0) {}
                                    d2.store(true, Ordering::Relaxed);
                                });
                            }
                            slot.insert(ClientFlow {
                                id,
                                last: Instant::now(),
                                conn,
                                stream,
                                dead,
                            });
                        }
                        Err(e) => {
                            log(format!("udp flow from {src} to {host}:{port}: {e}"));
                            continue;
                        }
                    }
                }
                let Some(f) = flows.get_mut(&src) else {
                    continue;
                };
                f.last = Instant::now();
                match encode_datagram(f.id, &buf[..n]) {
                    Some(d) if d.len() <= MAX_DATAGRAM => match f.conn.try_send_datagram(&d) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => {
                            if let Some(f) = flows.remove(&src) {
                                f.end(&link);
                            }
                        }
                    },
                    _ => log(format!("udp datagram of {n} bytes too large, dropped")),
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
        if last_sweep.elapsed() >= Duration::from_millis(500) {
            last_sweep = Instant::now();
            let gone: Vec<SocketAddr> = flows
                .iter()
                .filter(|(_, f)| f.dead.load(Ordering::Relaxed) || f.last.elapsed() > idle)
                .map(|(a, _)| *a)
                .collect();
            for a in gone {
                if let Some(f) = flows.remove(&a) {
                    f.end(&link);
                }
            }
        }
    }
}

/// `kin forward [--aliases PATH] (-L spec | -U spec)...`
pub fn forward(o: &Opts, args: &[&str]) -> Result<()> {
    let pairs = flag_pairs(args, &["-L", "-U", "--aliases", "--token"])?;
    let token = last_flag(&pairs, "--token")
        .map(crate::token::token)
        .transpose()?;
    let aliases = load_aliases(last_flag(&pairs, "--aliases"))?;
    let parse = |v: &str| -> Result<Spec> {
        let Some(bytes) = &token else {
            return Spec::parse(v, &aliases);
        };
        use kin_net::wire::capability::{Link, MAX_LINKS, decode};
        let mut slots = [Link::EMPTY; MAX_LINKS];
        let link = decode(bytes, &mut slots)
            .map_err(|_| "invalid grant")?
            .last()
            .ok_or("empty grant")?;
        let name = link
            .resource
            .strip_prefix(b"forward:")
            .ok_or("expected a forward grant")?;
        let (bind, local) = v.rsplit_once(':').unwrap_or(("127.0.0.1", v));
        Ok(Spec {
            bind: bind.to_string(),
            lport: local.parse().map_err(|_| "expected [bind:]local_port")?,
            node: Address(*link.audience),
            host: String::from_utf8(name.to_vec()).map_err(|_| "invalid name")?,
            port: 0,
        })
    };
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for (f, v) in &pairs {
        match *f {
            "-L" => tcp.push(parse(v)?),
            "-U" => udp.push(parse(v)?),
            _ => {}
        }
    }
    if tcp.is_empty() && udp.is_empty() {
        return Err("forward needs at least one -L or -U".into());
    }
    let mut links = Links::new(crate::client(o)?);
    links.token = token.map(Arc::from);
    let bind_err = |s: &Spec, e: io::Error| format!("bind {}:{}: {e}", s.bind, s.lport);
    for s in tcp {
        let l = TcpListener::bind((s.bind.as_str(), s.lport)).map_err(|e| bind_err(&s, e))?;
        println!(
            "forwarding tcp {} -> {} {}{}",
            l.local_addr()
                .map_or_else(|_| "?".into(), |a| a.to_string()),
            s.node,
            s.host,
            if s.port == 0 {
                String::new()
            } else {
                format!(":{}", s.port)
            }
        );
        let link = links.get(s.node);
        thread::spawn(move || tcp_accept_loop(l, link, s.host, s.port));
    }
    for s in udp {
        let sock = UdpSocket::bind((s.bind.as_str(), s.lport)).map_err(|e| bind_err(&s, e))?;
        println!(
            "forwarding udp {} -> {} {}{}",
            sock.local_addr()
                .map_or_else(|_| "?".into(), |a| a.to_string()),
            s.node,
            s.host,
            if s.port == 0 {
                String::new()
            } else {
                format!(":{}", s.port)
            }
        );
        let link = links.get(s.node);
        thread::spawn(move || {
            if let Err(e) = udp_forward_loop(sock, link, s.host, s.port, UDP_IDLE) {
                log(format!("udp forward stopped: {e}"));
            }
        });
    }
    loop {
        thread::park();
    }
}

// ---------------------------------------------------------------------------------------------
// Server side
// ---------------------------------------------------------------------------------------------

/// What the server enforces.
#[derive(Debug)]
pub struct ServeCfg {
    protected: Option<Protected>,
    /// Keyed by the initiators' X25519 keys (see the module docs).
    pub allow: AllowList,
    /// Where the allow file is (or would be), for hints.
    pub allow_path: String,
    pub udp_idle: Duration,
}

struct UdpFlow {
    sock: UdpSocket,
    last: Mutex<Instant>,
    dead: AtomicBool,
}

type ServerFlows = Arc<Mutex<HashMap<u64, Arc<UdpFlow>>>>;

pub(crate) fn x25519_allow(list: &AllowList) -> AllowList {
    list.map_keys(|k| PublicKey(*k).x25519())
}

impl ServeCfg {
    /// `allow` is the parsed allow file (Ed25519 keys); `None` denies everything.
    pub fn new(allow: Option<&AllowList>, allow_path: String) -> ServeCfg {
        ServeCfg {
            protected: None,
            allow: allow.map(x25519_allow).unwrap_or_default(),
            allow_path,
            udp_idle: UDP_IDLE,
        }
    }
}

fn status_only(s: &Stream, st: Status) {
    let _ = (&*s).write_all(&[st as u8]);
    let _ = s.finish();
}

fn serve_connection(c: Connection, cfg: Arc<ServeCfg>) {
    let info = c.info();
    let key = info.and_then(|i| i.peer_static.map(|k| (k, i.peer_pq.map(|q| q.0))));
    let from = info
        .and_then(|i| i.remote)
        .map_or_else(|| "?".into(), |a| a.to_string());
    log(format!("session {} up from {from}", c.id()));
    let flows: ServerFlows = Arc::default();
    let (dg, fl) = (c.clone(), flows.clone());
    thread::spawn(move || {
        let mut b = [0u8; 2048];
        while let Ok(n) = dg.recv_datagram(&mut b) {
            if let Some((id, p)) = decode_datagram(&b[..n]) {
                let f = lock(&fl).get(&id).cloned();
                if let Some(f) = f {
                    *lock(&f.last) = Instant::now();
                    let _ = f.sock.send(p);
                }
            }
        }
    });
    while let Ok(s) = c.accept_stream() {
        let (c, cfg, flows) = (c.clone(), cfg.clone(), flows.clone());
        thread::spawn(move || handle_stream(s, c, key, &cfg, flows));
    }
    log(format!("session {} closed", c.id()));
}

fn read_request(s: &mut Stream) -> Option<(Request, Vec<u8>)> {
    let _ = s.set_read_timeout(Some(REQUEST_WAIT));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match Request::decode(&buf) {
            Ok(Some((r, used))) => return Some((r, buf[used..].to_vec())),
            Ok(None) => {}
            Err(e) => {
                status_only(s, e.status());
                return None;
            }
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

pub(crate) fn connect_tcp(host: &str, port: u16) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address");
    for a in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&a, TCP_CONNECT) {
            Ok(t) => return Ok(t),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn connect_udp(host: &str, port: u16) -> io::Result<UdpSocket> {
    // Prefer IPv4: `localhost` often resolves to `::1` first, where services bound to
    // 127.0.0.1 don't listen.
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    let a = addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or(addrs.first())
        .copied()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address"))?;
    let sock = UdpSocket::bind(if a.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        "[::]:0".parse().expect("valid address")
    })?;
    sock.connect(a)?;
    Ok(sock)
}

#[derive(Debug)]
struct Protected {
    issuer: [u8; 32],
    rules: HashMap<String, (String, u16, u8)>,
    store: Arc<crate::token::Store>,
}

impl Protected {
    fn parse(pairs: &[(&str, &str)]) -> Result<Self> {
        if last_flag(pairs, "--allow-file").is_some() {
            return Err("cannot mix tokens and --allow-file".into());
        }
        let issuer = crate::token::key(last_flag(pairs, "--issuer").ok_or("missing --issuer")?)?;
        let dir = last_flag(pairs, "--revocations").ok_or("missing --revocations")?;
        let mut rules = HashMap::new();
        for &(_, v) in pairs.iter().filter(|p| p.0 == "--grant") {
            let (name, target) = v
                .split_once('=')
                .ok_or("expected --grant name=protocol@host:port")?;
            let (proto, target) = target.split_once('@').ok_or("missing protocol")?;
            let actions = match proto {
                "tcp" => 16,
                "udp" => 32,
                "tcp,udp" => 48,
                _ => return Err("expected tcp, udp or tcp,udp".into()),
            };
            let (host, p) = target.rsplit_once(':').ok_or("missing port")?;
            let port = p
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or("invalid port")?;
            if !kin_net::graph::catalog::valid_name(name)
                || name.contains('/')
                || host.is_empty()
                || rules
                    .insert(name.to_owned(), (host.to_owned(), port, actions))
                    .is_some()
            {
                return Err("invalid or duplicate rule".into());
            }
        }
        if rules.is_empty() {
            return Err("missing --grant".into());
        }
        Ok(Self {
            issuer,
            rules,
            store: Arc::new(crate::token::Store::new(Path::new(dir))),
        })
    }

    fn request(
        &self,
        s: &mut impl Read,
        audience: Address,
        peer: &[u8; 32],
    ) -> Option<(Request, Lease)> {
        let mut header = [0; 7];
        s.read_exact(&mut header).ok()?;
        if &header[..5] != b"KINP\x02" {
            return None;
        }
        let (kind, action) = match header[5] {
            0 => (Kind::Tcp, 16),
            1 => (Kind::Udp, 32),
            _ => return None,
        };
        let mut name = vec![0; header[6] as usize];
        s.read_exact(&mut name).ok()?;
        let name = std::str::from_utf8(&name).ok()?;
        let (host, port, actions) = self.rules.get(name)?;
        let resource = format!("forward:{name}");
        let policy = kin_net::capability::Policy {
            issuer: &self.issuer,
            audience: &audience.0,
            resource: resource.as_bytes(),
            actions: *actions,
        };
        let mut len = [0; 2];
        s.read_exact(&mut len).ok()?;
        let mut buf = [0; kin_net::wire::capability::MAX_LEN];
        let token = buf.get_mut(..usize::from(u16::from_le_bytes(len)))?;
        s.read_exact(token).ok()?;
        let mut serials = Vec::new();
        let expires = policy
            .authorize(
                token,
                peer,
                policy.resource,
                action,
                crate::token::now(),
                |issuer, serial| {
                    serials.push((*issuer, *serial));
                    self.store.current(issuer, serial)
                },
            )
            .ok()?;
        Some((
            Request {
                kind,
                host: host.clone(),
                port: *port,
            },
            Lease {
                expires,
                serials,
                store: self.store.clone(),
            },
        ))
    }
}

struct Lease {
    expires: u64,
    serials: Vec<([u8; 32], [u8; 16])>,
    store: Arc<crate::token::Store>,
}

impl Lease {
    fn active(&self) -> bool {
        (self.expires == 0 || crate::token::now().is_some_and(|t| t < self.expires))
            && self.serials.iter().all(|(i, s)| self.store.current(i, s))
    }

    // Dropping the sender stops the monitor when the pump exits normally.
    fn watch(self, tcp: &TcpStream, s: &Stream) -> io::Result<std::sync::mpsc::Sender<()>> {
        let tcp = tcp.try_clone()?;
        let stream = s.try_clone()?;
        let (tx, rx) = std::sync::mpsc::channel();
        thread::Builder::new().spawn(move || {
            while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                rx.recv_timeout(Duration::from_millis(250))
            {
                if !self.active() {
                    let _ = tcp.shutdown(Shutdown::Both);
                    let _ = stream.shutdown(Shutdown::Both);
                    break;
                }
            }
        })?;
        Ok(tx)
    }
}

fn handle_stream(
    mut s: Stream,
    c: Connection,
    key: Option<([u8; 32], Option<[u8; 32]>)>,
    cfg: &ServeCfg,
    flows: ServerFlows,
) {
    let (req, leftover, lease) = if let Some(policy) = &cfg.protected {
        let _ = s.set_read_timeout(Some(REQUEST_WAIT));
        let Some((req, lease)) =
            key.and_then(|(peer, _)| policy.request(&mut s, c.info()?.address, &peer))
        else {
            status_only(&s, Status::Denied);
            return;
        };
        (req, Vec::new(), Some(lease))
    } else {
        let Some((req, leftover)) = read_request(&mut s) else {
            return;
        };
        (req, leftover, None)
    };
    let _ = s.set_read_timeout(None);
    let what = format!("{}:{}", req.host, req.port);
    if lease.is_none()
        && !key.is_some_and(|(k, q)| cfg.allow.allows(&k, q.as_ref(), &req.host, req.port))
    {
        let who = key.map_or_else(|| "?".into(), |(k, _)| kin_apps::to_hex(&k));
        if cfg.allow.is_empty() {
            log(format!(
                "denied {what}: allow list is empty (create {} with lines `<initiator public key from `kin id show`> [host:port ...]`)",
                cfg.allow_path
            ));
        } else {
            log(format!(
                "denied {what} for initiator with x25519 key {who}: not in {} (list the Ed25519 public key from the initiator's `kin id show`)",
                cfg.allow_path
            ));
        }
        status_only(&s, Status::Denied);
        return;
    }
    match req.kind {
        Kind::Tcp => {
            let tcp = match connect_tcp(&req.host, req.port) {
                Ok(t) => t,
                Err(e) => {
                    log(format!("connect {what}: {e}"));
                    status_only(&s, Status::Unreachable);
                    return;
                }
            };
            if lease.as_ref().is_some_and(|l| !l.active()) {
                status_only(&s, Status::Denied);
                return;
            }
            let Ok(_monitor) = lease.map(|l| l.watch(&tcp, &s)).transpose() else {
                return;
            };
            if (&s).write_all(&[Status::Ok as u8]).is_err() || (&tcp).write_all(&leftover).is_err()
            {
                return;
            }
            pump(tcp, s);
        }
        Kind::Udp => {
            let sock = match connect_udp(&req.host, req.port) {
                Ok(t) => t,
                Err(e) => {
                    log(format!("udp {what}: {e}"));
                    status_only(&s, Status::Unreachable);
                    return;
                }
            };
            if lease.as_ref().is_some_and(|l| !l.active()) {
                status_only(&s, Status::Denied);
                return;
            }
            let id = s.id();
            let flow = Arc::new(UdpFlow {
                sock,
                last: Mutex::new(Instant::now()),
                dead: AtomicBool::new(false),
            });
            lock(&flows).insert(id, flow.clone());
            if (&s).write_all(&[Status::Ok as u8]).is_err() {
                lock(&flows).remove(&id);
                return;
            }
            serve_udp_flow(s, c, id, flow, flows, cfg.udp_idle, lease);
        }
    }
}

/// Runs one UDP flow: target replies go back as datagrams; the stream is the flow's lifetime.
fn serve_udp_flow(
    mut s: Stream,
    c: Connection,
    id: u64,
    flow: Arc<UdpFlow>,
    flows: ServerFlows,
    idle: Duration,
    lease: Option<Lease>,
) {
    let f2 = flow.clone();
    let rx = thread::spawn(move || {
        let _ = f2.sock.set_read_timeout(Some(Duration::from_millis(250)));
        let mut buf = vec![0u8; 65536];
        while !f2.dead.load(Ordering::Relaxed) {
            match f2.sock.recv(&mut buf) {
                Ok(n) => {
                    *lock(&f2.last) = Instant::now();
                    match encode_datagram(id, &buf[..n]) {
                        Some(d) if d.len() <= MAX_DATAGRAM => {
                            let _ = c.try_send_datagram(&d);
                        }
                        _ => log(format!("udp reply of {n} bytes too large, dropped")),
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {}
                Err(_) => {
                    if lock(&f2.last).elapsed() > idle {
                        f2.dead.store(true, Ordering::Relaxed);
                    }
                }
            }
        }
    });
    // The control stream: ends when the client closes it or the flow idles out.
    let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
    let mut b = [0u8; 64];
    while !flow.dead.load(Ordering::Relaxed) && lease.as_ref().is_none_or(Lease::active) {
        match s.read(&mut b) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                if lock(&flow.last).elapsed() > idle {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    flow.dead.store(true, Ordering::Relaxed);
    lock(&flows).remove(&id);
    let _ = s.finish();
    let _ = rx.join();
}

/// Accepts connections on `ep` and serves them. Never returns unless the endpoint dies.
pub fn serve_loop(ep: &Endpoint, cfg: Arc<ServeCfg>) -> io::Result<()> {
    loop {
        let c = ep.accept()?;
        let cfg = cfg.clone();
        thread::spawn(move || serve_connection(c, cfg));
    }
}

/// `kin serve-forward [--allow-file PATH]`
pub fn serve(o: &Opts, args: &[&str]) -> Result<()> {
    let pairs = flag_pairs(
        args,
        &["--allow-file", "--issuer", "--grant", "--revocations"],
    )?;
    let cfg = if pairs.iter().any(|p| p.0 != "--allow-file") {
        let mut cfg = ServeCfg::new(None, String::new());
        cfg.protected = Some(Protected::parse(&pairs)?);
        cfg
    } else {
        let path = match last_flag(&pairs, "--allow-file") {
            Some(p) => PathBuf::from(p),
            None => config_dir()
                .ok_or("no config dir: set HOME or --allow-file")?
                .join("forward_allow"),
        };
        let allow = load_allow(&path)?;
        match &allow {
            None => log(format!(
                "no allow file at {}: every request will be denied. Add lines `<initiator public key (kin id show)> [host:port ...]` (default: localhost:*)",
                path.display()
            )),
            Some(a) if a.is_empty() => log(format!(
                "{} lists no keys: every request will be denied",
                path.display()
            )),
            Some(a) => println!("{} initiator key(s) allowed ({})", a.len(), path.display()),
        }
        ServeCfg::new(allow.as_ref(), path.display().to_string())
    };
    let cfg = Arc::new(cfg);
    let cores = thread::available_parallelism().map_or(1, |n| n.get());
    let ep = crate::endpoint(
        o,
        o.threads.unwrap_or(1 + cores.saturating_sub(1).clamp(1, 4)),
    )?;
    let dest = crate::add_destination(o, &ep, SERVICE).map_err(crate::io_err)?;
    ep.announce_every(&dest, b"", REANNOUNCE)
        .map_err(crate::io_err)?;
    println!(
        "serving {SERVICE} {} on {}",
        dest.address,
        crate::bound_on(&ep)
    );
    crate::print_identity(o, &ep);
    crate::print_interfaces(ep.interfaces());
    serve_loop(&ep, cfg).map_err(crate::io_err)
}

// ---------------------------------------------------------------------------------------------
// alias add/list
// ---------------------------------------------------------------------------------------------

fn alias_path<'a>(args: &[&'a str]) -> Result<(PathBuf, Vec<&'a str>)> {
    let mut rest = args.to_vec();
    if let Some(i) = rest.iter().position(|a| *a == "--aliases") {
        let p = rest
            .get(i + 1)
            .ok_or("--aliases needs a value")?
            .to_string();
        rest.drain(i..=i + 1);
        return Ok((PathBuf::from(p), rest));
    }
    let p = config_dir()
        .ok_or("no config dir: set HOME or --aliases")?
        .join("aliases");
    Ok((p, rest))
}

fn write_aliases(path: &Path, text: &str) -> Result<()> {
    if let Some(d) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// `kin alias list | add <name> <address> | set <name> <address> | rm <name>`: `add` refuses
/// an existing name, `set` adds or replaces, `rm` removes. Other lines and comments are kept.
pub fn alias(args: &[&str]) -> Result<()> {
    let (path, rest) = alias_path(args)?;
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    match rest.as_slice() {
        ["list"] => {
            let t = AliasTable::parse(&text).map_err(|e| join_errors(&path, e))?;
            for (n, a) in t.entries() {
                println!("{n}.kin  {}", Address(a));
            }
            for (n, id) in t.site_entries() {
                println!("{n}  site {}", kin_apps::web::base32_encode(&id));
            }
            Ok(())
        }
        ["add", name, addr] | ["set", name, addr] => {
            let adding = rest[0] == "add";
            let (new, existed) = edit_alias(&text, name, Some(addr));
            if adding && existed {
                return Err(format!(
                    "{name}.kin already exists in {}; use `kin alias set {name} <address>` to change it",
                    path.display()
                ));
            }
            AliasTable::parse(&new).map_err(|e| join_errors(&path, e))?;
            write_aliases(&path, &new)?;
            println!(
                "{} {name}.kin → {addr}",
                if existed { "changed" } else { "added" }
            );
            Ok(())
        }
        ["rm", name] => {
            let (new, existed) = edit_alias(&text, name, None);
            if !existed {
                return Err(format!("no alias {name} in {}", path.display()));
            }
            write_aliases(&path, &new)?;
            println!("removed {name}.kin");
            Ok(())
        }
        _ => Err(
            "usage: alias list | alias add|set <name> <address> | alias rm <name> [--aliases PATH]"
                .into(),
        ),
    }
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;
    use kin_std::driver::DriverOptions;
    use kin_std::endpoint::EndpointConfig;

    pub fn bind(seed: u8, peers: Vec<SocketAddr>) -> Endpoint {
        let mut cfg = EndpointConfig::new([seed; 32]);
        cfg.port = 0;
        cfg.peers = peers;
        cfg.driver = {
            let mut c = DriverOptions::default();
            c.threads = 1;
            c.broadcast = false;
            c
        };
        Endpoint::bind(cfg).unwrap()
    }

    pub(super) fn lo(ep: &Endpoint) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, ep.local_addr().port()))
    }

    /// A running `serve-forward` (allowing `allow_text` with the client's key substituted for
    /// `{client}`) and a [`Links`] on the client side. Returns the server's address too.
    pub fn pair(allow_text: &str, udp_idle: Duration) -> (Arc<Links>, Address) {
        let client = bind(1, Vec::new());
        let server = bind(2, vec![lo(&client)]);
        let dest = server.add_destination(SERVICE).unwrap();
        server
            .announce_every(&dest, b"", Duration::from_millis(100))
            .unwrap();
        let text = allow_text.replace("{client}", &kin_apps::to_hex(&client.public_key().0));
        let list = AllowList::parse(&text).unwrap();
        let mut cfg = ServeCfg::new(Some(&list), "test".into());
        cfg.udp_idle = udp_idle;
        let cfg = Arc::new(cfg);
        thread::spawn(move || {
            let _ = serve_loop(&server, cfg);
        });
        (Arc::new(Links::new(client)), dest.address)
    }

    pub fn pattern(tag: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u64).wrapping_mul(31) as u8 ^ tag)
            .collect()
    }

    /// TCP server: for each connection reads until EOF, then answers with the data reversed
    /// and closes. Returns its port.
    pub fn reverse_server() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || {
            for c in l.incoming() {
                let mut c = c.unwrap();
                thread::spawn(move || {
                    let mut d = Vec::new();
                    c.read_to_end(&mut d).unwrap();
                    d.reverse();
                    c.write_all(&d).unwrap();
                });
            }
        });
        port
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn protected_forward() {
        use kin_net::{
            capability::{Grant, issue, revocations},
            identity::Identity,
        };
        let client = bind(1, Vec::new());
        let server = bind(2, vec![lo(&client)]);
        let dest = server.add_destination(SERVICE).unwrap();
        let addr = dest.address;
        let root = Identity::from_seed(&[7; 32]);
        let dir = std::env::temp_dir().join(format!(
            "kin-grants-{}-{}",
            std::process::id(),
            server.local_addr().port()
        ));
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let rule = format!("camera=tcp,udp@{}", tcp.local_addr().unwrap());
        let mut cfg = ServeCfg::new(None, String::new());
        cfg.protected = Some(
            Protected::parse(&[
                ("--issuer", &crate::hex(&root.public_key().0)),
                ("--grant", &rule),
                ("--revocations", dir.to_str().unwrap()),
            ])
            .unwrap(),
        );
        server
            .announce_every(&dest, b"", Duration::from_millis(100))
            .unwrap();
        thread::spawn(move || {
            let _ = serve_loop(&server, Arc::new(cfg));
        });
        let mut buf = [0; 1024];
        let grant = Grant {
            holder: &client.public_key().0,
            resource: b"forward:camera",
            actions: 48,
            expires: 0,
            depth: 0,
            serial: &[1; 16],
        };
        let n = issue(&root, &addr.0, grant, None, &mut buf).unwrap();
        let mut link = Link::new(client, addr);
        let denied = |link: &Link, name: &str| {
            assert!(matches!(
                open_remote(link, Kind::Tcp, name, 80),
                Err(OpenError::Status(Status::Denied))
            ))
        };
        denied(&link, "localhost");
        link.token = Some(Arc::from(&buf[..n]));
        denied(&link, "camera");
        let install = |generation, serials: &[[u8; 16]]| {
            crate::token::install(
                &dir,
                revocations::sign(&root, generation, serials, &mut [0; 256]).unwrap(),
            )
        };
        install(1, &[]).unwrap();
        denied(&link, "other");
        let (_udp, _) = open_remote(&link, Kind::Udp, "camera", 0).unwrap();
        let (mut s, _) = open_remote(&link, Kind::Tcp, "camera", 0).unwrap();
        let (mut target, _) = tcp.accept().unwrap();
        target.set_read_timeout(Some(T)).unwrap();
        s.set_read_timeout(Some(T)).unwrap();
        s.write_all(b"ok").unwrap();
        let mut data = [0; 2];
        target.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"ok");
        target.write_all(b"hi").unwrap();
        s.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"hi");
        install(2, &[[1; 16]]).unwrap();
        assert!(install(1, &[]).is_err());
        assert!(install(3, &[]).is_err());
        assert_eq!(target.read(&mut data).unwrap(), 0);
        denied(&link, "camera");
        std::fs::remove_dir_all(dir).unwrap();
    }
    use super::testutil::*;
    use super::*;

    const T: Duration = Duration::from_secs(20);

    fn tcp_forward(links: &Links, node: Address, host: &str, port: u16) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let lport = l.local_addr().unwrap().port();
        let (link, host) = (links.get(node), host.to_string());
        thread::spawn(move || tcp_accept_loop(l, link, host, port));
        lport
    }

    #[test]
    fn tcp_byte_exact_with_half_close() {
        let (links, node) = pair("{client} localhost:*", UDP_IDLE);
        let echo = reverse_server();
        let lport = tcp_forward(&links, node, "localhost", echo);
        let data = pattern(7, 3 << 20);
        let mut c = TcpStream::connect(("127.0.0.1", lport)).unwrap();
        c.set_read_timeout(Some(T)).unwrap();
        let mut w = c.try_clone().unwrap();
        let d2 = data.clone();
        let wt = thread::spawn(move || {
            w.write_all(&d2).unwrap();
            // The reply only starts after this half-close has crossed the tunnel.
            w.shutdown(Shutdown::Write).unwrap();
        });
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        wt.join().unwrap();
        let mut want = data;
        want.reverse();
        assert!(got == want, "reply corrupted ({} bytes)", got.len());
    }

    #[test]
    fn denied_by_allow_file() {
        let echo = reverse_server();
        // Other key only, no key at all, and right key but wrong port.
        for text in [
            format!("{} localhost:*", "ab".repeat(32)),
            String::new(),
            "{client} localhost:1".to_string(),
        ] {
            let (links, node) = pair(&text, UDP_IDLE);
            let link = links.get(node);
            match open_remote(&link, Kind::Tcp, "localhost", echo) {
                Err(OpenError::Status(Status::Denied)) => {}
                other => panic!("expected denial for {text:?}, got {other:?}"),
            }
        }
        // Default pattern localhost:* allows localhost but not other hosts.
        let (links, node) = pair("{client}", UDP_IDLE);
        let link = links.get(node);
        assert!(open_remote(&link, Kind::Tcp, "localhost", echo).is_ok());
        match open_remote(&link, Kind::Tcp, "127.0.0.1", echo) {
            Err(OpenError::Status(Status::Denied)) => {}
            other => panic!("expected denial, got {other:?}"),
        }
    }

    #[test]
    fn unreachable_target() {
        let (links, node) = pair("{client} *:*", UDP_IDLE);
        let dead = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = dead.local_addr().unwrap().port();
        drop(dead);
        let link = links.get(node);
        match open_remote(&link, Kind::Tcp, "127.0.0.1", port) {
            Err(OpenError::Status(Status::Unreachable)) => {}
            other => panic!("expected unreachable, got {other:?}"),
        }
    }

    #[test]
    fn udp_flows_and_idle_timeout() {
        let (links, node) = pair("{client} localhost:*", Duration::from_millis(800));
        // UDP echo server that prefixes the reply with the sender's port.
        let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
        let eport = echo.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        thread::spawn(move || {
            let mut b = [0u8; 2048];
            while let Ok((n, from)) = echo.recv_from(&mut b) {
                lock(&seen2).push(from.port());
                let mut r = b"re:".to_vec();
                r.extend_from_slice(&b[..n]);
                let _ = echo.send_to(&r, from);
            }
        });
        let fwd = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fport = fwd.local_addr().unwrap().port();
        let link = links.get(node);
        thread::spawn(move || {
            let _ = udp_forward_loop(
                fwd,
                link,
                "localhost".into(),
                eport,
                Duration::from_secs(30),
            );
        });
        let mk = || {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.set_read_timeout(Some(T)).unwrap();
            s.connect(("127.0.0.1", fport)).unwrap();
            s
        };
        let (a, b) = (mk(), mk());
        let mut buf = [0u8; 100];
        for i in 0..3 {
            for (s, name) in [(&a, "a"), (&b, "b")] {
                let msg = format!("{name}{i}");
                s.send(msg.as_bytes()).unwrap();
                let n = s.recv(&mut buf).unwrap();
                assert_eq!(&buf[..n], format!("re:{msg}").as_bytes());
            }
        }
        let ports = lock(&seen).clone();
        let mut uniq = ports.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(ports.len(), 6);
        assert_eq!(uniq.len(), 2, "one server-side socket per flow");
        // After the server's idle timeout the flow is gone; a new datagram makes a new flow.
        thread::sleep(Duration::from_millis(2500));
        a.send(b"again").unwrap();
        let n = a.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"re:again");
        let last = *lock(&seen).last().unwrap();
        assert!(!uniq.contains(&last), "idle flow should have been replaced");
    }

    #[test]
    fn many_concurrent_connections() {
        let (links, node) = pair("{client} localhost:*", UDP_IDLE);
        let echo = reverse_server();
        let lport = tcp_forward(&links, node, "localhost", echo);
        let n = 24;
        let hs: Vec<_> = (0..n)
            .map(|i| {
                thread::spawn(move || {
                    let data = pattern(i as u8, 50_000 + i * 997);
                    let mut c = TcpStream::connect(("127.0.0.1", lport)).unwrap();
                    c.set_read_timeout(Some(T)).unwrap();
                    c.write_all(&data).unwrap();
                    c.shutdown(Shutdown::Write).unwrap();
                    let mut got = Vec::new();
                    c.read_to_end(&mut got).unwrap();
                    got.reverse();
                    assert!(got == data, "connection {i} corrupted");
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
    }

    #[test]
    fn spec_parsing() {
        let a = AliasTable::parse("srv 00112233445566778899aabbccddeeff\n").unwrap();
        let s = Spec::parse("8080:srv:localhost:80", &a).unwrap();
        assert_eq!(s.bind, "127.0.0.1");
        assert_eq!((s.lport, s.port, s.host.as_str()), (8080, 80, "localhost"));
        let s = Spec::parse(
            "0.0.0.0:2222:00112233445566778899aabbccddeeff.kin:10.0.0.5:22",
            &a,
        )
        .unwrap();
        assert_eq!(s.bind, "0.0.0.0");
        assert_eq!(s.node.0[0], 0x00);
        assert!(Spec::parse("8080:nobody:localhost:80", &a).is_err());
        assert!(Spec::parse("8080:srv:localhost", &a).is_err());
        assert!(Spec::parse("x:srv:localhost:80", &a).is_err());
        assert!(Spec::parse("1:srv:localhost:0", &a).is_err());
    }
}

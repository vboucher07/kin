//! Network plumbing: the endpoint (through the daemon or in-process), sessions per node, the
//! `kintv.files` client, `kin.forward` streams and the loopback proxy that lets mpv reach a
//! forwarded HTTP server.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use kin_apps::config::AliasTable;
use kin_apps::files::{Entry, Op, Request, Status};
use kin_apps::forward;
use kin_net::identity::{Address, NameHash};
use kin_std::daemon::default_socket_path;
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Connection, Endpoint, EndpointConfig, Reconnecting, Stream};
use kin_std::identity_file;
use kin_std::udp::DEFAULT_PORT;

use crate::Result;
use crate::reader::{Cancel, Patient, RangeSource};

const DISCOVER: Duration = Duration::from_secs(10);
const HANDSHAKE: Duration = Duration::from_secs(20);
const REPLY_WAIT: Duration = Duration::from_secs(30);
/// Read timeout of media bodies: how often a blocked read checks for cancellation.
const TICK: Duration = Duration::from_millis(200);
/// A media body that sends nothing for this long has failed.
const STALL: Duration = Duration::from_secs(30);

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Network options from the command line.
#[derive(Debug, Clone, Default)]
pub struct NetOpts {
    pub identity: Option<PathBuf>,
    /// `None`: the default port, or an ephemeral one if it is taken.
    pub port: Option<u16>,
    pub peers: Vec<SocketAddr>,
    pub socket: Option<PathBuf>,
    pub no_daemon: bool,
    pub aliases: Option<PathBuf>,
}

/// `~/.config/kin`.
pub fn config_dir() -> Option<PathBuf> {
    identity_file::default_path()?.parent().map(PathBuf::from)
}

/// The daemon's endpoint if one answers (explicit `--socket` must), else one bound here.
/// Returns the endpoint and a line describing it.
pub fn open_endpoint(o: &NetOpts) -> Result<(Endpoint, String)> {
    if !o.no_daemon {
        let path = o
            .socket
            .clone()
            .or_else(|| default_socket_path().filter(|p| p.exists()));
        if let Some(p) = path {
            match Endpoint::connect_daemon(&p) {
                Ok(ep) => {
                    for peer in &o.peers {
                        ep.add_peer(*peer).map_err(|e| format!("daemon: {e}"))?;
                    }
                    let what = format!(
                        "through the daemon {} (UDP port {})",
                        p.display(),
                        ep.local_addr().port()
                    );
                    return Ok((ep, what));
                }
                Err(e) if o.socket.is_some() => {
                    return Err(format!("daemon {}: {e}", p.display()));
                }
                Err(_) => {} // stale socket
            }
        }
    }
    let path = o
        .identity
        .clone()
        .or_else(identity_file::default_path)
        .ok_or("no identity path: set --identity or HOME")?;
    let seed =
        identity_file::load_or_create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bind = |port: u16| {
        let mut cfg = EndpointConfig::new(seed);
        cfg.port = port;
        cfg.peers = o.peers.clone();
        cfg.driver = {
            let mut c = DriverOptions::default();
            c.threads = 2;
            c
        };
        Endpoint::bind(cfg)
    };
    let ep = match (o.port, bind(o.port.unwrap_or(DEFAULT_PORT))) {
        (_, Ok(ep)) => ep,
        (None, Err(e)) if e.kind() == io::ErrorKind::AddrInUse => {
            bind(0).map_err(|e| format!("bind UDP: {e}"))?
        }
        (_, Err(e)) => return Err(format!("bind UDP port: {e}")),
    };
    let what = format!("in-process on UDP port {}", ep.local_addr().port());
    Ok((ep, what))
}

/// Reads the alias file (missing default file: empty table).
pub fn load_aliases(explicit: Option<&PathBuf>) -> Result<AliasTable> {
    let (path, must) = match explicit {
        Some(p) => (p.clone(), true),
        None => match config_dir() {
            Some(d) => (d.join("aliases"), false),
            None => return Ok(AliasTable::default()),
        },
    };
    match std::fs::read_to_string(&path) {
        Ok(t) => AliasTable::parse(&t).map_err(|errs| {
            errs.iter()
                .map(|e| format!("{}: {e}", path.display()))
                .collect::<Vec<_>>()
                .join("\n")
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound && !must => Ok(AliasTable::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// A node name: 32 hex digits or an alias, optionally with `.kin`.
pub fn resolve_node(name: &str, aliases: &AliasTable) -> Result<Address> {
    let n = name.trim();
    let n = n.strip_suffix(".kin").unwrap_or(n);
    if let Some(a) = Address::from_hex(n) {
        return Ok(a);
    }
    if n.is_empty() {
        return Err(
            "no node: type an alias (`kin alias list`) or a 32-hex-digit address, \
                    or pick one from the ▾ list"
                .into(),
        );
    }
    aliases.get(n).map(Address).ok_or_else(|| {
        format!("unknown node {name:?} (32 hex digits, or an alias from the alias file)")
    })
}

/// The endpoint plus one reusable session per remote destination.
#[derive(Debug)]
pub struct Net {
    pub ep: Endpoint,
    pub what: String,
    pub aliases: AliasTable,
    conns: Mutex<HashMap<Address, Arc<Reconnecting>>>,
}

impl Net {
    pub fn new(o: &NetOpts) -> Result<Arc<Net>> {
        let aliases = load_aliases(o.aliases.as_ref())?;
        let (ep, what) = open_endpoint(o)?;
        // Announce ourselves once to the static peers so that stateful firewalls on our side
        // let their packets in (as `rtr` clients do).
        if !o.peers.is_empty()
            && let Ok(d) = ep.add_destination("kintv")
        {
            let _ = ep.announce(&d, b"");
        }
        Ok(Arc::new(Net {
            ep,
            what,
            aliases,
            conns: Mutex::default(),
        }))
    }

    /// Nodes to offer for `service`: `(label, value)` for each alias (marked when its
    /// `service` announce was heard), then heard `service` addresses no alias names.
    pub fn node_choices(&self, service: &str) -> Vec<(String, String)> {
        let want = NameHash::of(service);
        let heard: Vec<Address> = self
            .ep
            .announces()
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.name_hash == want)
            .map(|a| a.address)
            .collect();
        let mut out = Vec::new();
        for (name, a) in self.aliases.entries() {
            let mark = if heard.contains(&Address(a)) {
                "  ● heard"
            } else {
                ""
            };
            out.push((format!("{name}{mark}"), name));
        }
        for a in heard {
            if !self.aliases.entries().iter().any(|e| Address(e.1) == a) {
                out.push((format!("{a}  ● heard"), a.to_string()));
            }
        }
        out
    }

    pub fn resolve(&self, name: &str) -> Result<Address> {
        resolve_node(name, &self.aliases)
    }

    /// The live session to `addr`, connecting (after its announce) if there is none. A
    /// session that died with its path (a relay went away) is replaced: the new one waits up
    /// to [`HANDSHAKE`] for another path, so a reader reopening at its offset carries on.
    pub fn conn(&self, addr: &Address) -> io::Result<Connection> {
        let rc = lock(&self.conns).get(addr).cloned();
        // Open, or ended by a lost path: the same `Reconnecting` (another thread may be
        // reconnecting it right now). Closed on purpose: a fresh one below.
        if let Some(rc) = rc
            && rc.close_reason().is_none_or(|r| r.may_reconnect())
        {
            return rc.get();
        }
        self.ep.wait_announce(addr, DISCOVER).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "{e}. Is the service running? Its address depends on the user it runs as \
                     (`kin id show` as that user lists them); without broadcast, start it with \
                     --peer pointing here"
                ),
            )
        })?;
        let rc = Arc::new(self.ep.reconnecting(addr, 0, HANDSHAKE));
        kin_std::endpoint::log_path_changes(&rc, "kintv");
        let c = rc.get()?;
        lock(&self.conns).insert(*addr, rc);
        Ok(c)
    }

    /// Opens a stream to `addr`, reconnecting once if the cached session died.
    pub fn open_stream(&self, addr: &Address) -> io::Result<Stream> {
        let c = self.conn(addr)?;
        match c.open_stream() {
            Ok(s) => Ok(s),
            Err(_) if c.close_reason().is_some() => self.conn(addr)?.open_stream(),
            Err(e) => Err(e),
        }
    }
}

fn other(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

// ---------------------------------------------------------------------------------------------
// Byte connections (for HTTP and the proxy)
// ---------------------------------------------------------------------------------------------

/// A two-way byte connection that can be split for copying both ways.
pub trait Conn: Read + Write + Send {
    fn try_clone_conn(&self) -> io::Result<Box<dyn Conn>>;
    /// Ends our sending direction.
    fn shutdown_write(&self);
}

impl Conn for TcpStream {
    fn try_clone_conn(&self) -> io::Result<Box<dyn Conn>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

impl Conn for Stream {
    fn try_clone_conn(&self) -> io::Result<Box<dyn Conn>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn shutdown_write(&self) {
        let _ = self.finish();
    }
}

/// Opens connections to one HTTP server.
pub trait Connector: Send + Sync {
    fn connect(&self) -> io::Result<Box<dyn Conn>>;
    /// The `Host` header value.
    fn host(&self) -> String;
}

/// Plain TCP (a server reachable without Kin, and tests).
#[derive(Debug, Clone)]
pub struct TcpConnector {
    pub host: String,
    pub port: u16,
}

impl Connector for TcpConnector {
    fn connect(&self) -> io::Result<Box<dyn Conn>> {
        let mut last = other("no address");
        for a in (self.host.as_str(), self.port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&a, Duration::from_secs(10)) {
                Ok(t) => {
                    let _ = t.set_nodelay(true);
                    return Ok(Box::new(t));
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }
    fn host(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// `host:port` as seen from a node's `kin.forward` (`kin serve-forward`).
#[derive(Debug, Clone)]
pub struct ForwardConnector {
    pub net: Arc<Net>,
    pub node: Address,
    pub host: String,
    pub port: u16,
}

impl Connector for ForwardConnector {
    fn connect(&self) -> io::Result<Box<dyn Conn>> {
        let req = forward::Request {
            kind: forward::Kind::Tcp,
            host: self.host.clone(),
            port: self.port,
        }
        .encode()
        .map_err(|e| other(format!("forward request: {e:?}")))?;
        let mut s = self.net.open_stream(&self.node)?;
        s.write_all(&req)?;
        s.set_read_timeout(Some(REPLY_WAIT))?;
        let mut st = [0u8; 1];
        s.read_exact(&mut st)?;
        s.set_read_timeout(None)?;
        match forward::Status::from_u8(st[0]) {
            Some(forward::Status::Ok) => Ok(Box::new(s)),
            Some(st) => Err(other(format!(
                "kin.forward on {} answered {st:?} for {}:{}",
                self.node, self.host, self.port
            ))),
            None => Err(other("kin.forward: bad status byte")),
        }
    }
    fn host(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

fn copy(mut from: Box<dyn Conn>, mut to: Box<dyn Conn>) {
    let mut buf = vec![0u8; 128 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    to.shutdown_write();
}

/// Copies both ways until both directions ended.
pub fn pump(a: Box<dyn Conn>, b: Box<dyn Conn>) -> io::Result<()> {
    let (a2, b2) = (a.try_clone_conn()?, b.try_clone_conn()?);
    let t = thread::spawn(move || copy(a2, b2));
    copy(b, a);
    let _ = t.join();
    Ok(())
}

/// A TCP listener on 127.0.0.1 whose connections are forwarded through `connector`
/// (so mpv's own HTTP client, with range requests for seeking, reaches the remote server).
#[derive(Debug)]
pub struct Proxy {
    pub port: u16,
}

impl Proxy {
    pub fn start(connector: Arc<dyn Connector>) -> io::Result<Proxy> {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = l.local_addr()?.port();
        thread::spawn(move || {
            for tcp in l.incoming() {
                let Ok(tcp) = tcp else { continue };
                let c = connector.clone();
                thread::spawn(move || match c.connect() {
                    Ok(remote) => {
                        let _ = tcp.set_nodelay(true);
                        let _ = pump(Box::new(tcp), remote);
                    }
                    Err(e) => eprintln!("kintv: proxy: {e}"),
                });
            }
        });
        Ok(Proxy { port })
    }
}

// ---------------------------------------------------------------------------------------------
// kintv.files client
// ---------------------------------------------------------------------------------------------

fn files_err(st: Status, path: &str) -> io::Error {
    let kind = match st {
        Status::NotFound => io::ErrorKind::NotFound,
        Status::Denied => io::ErrorKind::PermissionDenied,
        _ => io::ErrorKind::Other,
    };
    let hint = if st == Status::Denied {
        " (is our key in the server's files_allow?)"
    } else {
        ""
    };
    io::Error::new(kind, format!("kintv.files: {st:?} for {path:?}{hint}"))
}

/// Client of one node's `kintv.files`.
#[derive(Debug, Clone)]
pub struct FilesClient {
    pub net: Arc<Net>,
    pub node: Address,
}

impl FilesClient {
    /// Sends a request; returns the stream positioned after an `Ok` status byte.
    fn ask(&self, req: &Request) -> io::Result<Stream> {
        let bytes = req.encode().map_err(|e| other(format!("{e:?}")))?;
        let mut s = self.net.open_stream(&self.node)?;
        s.write_all(&bytes)?;
        s.set_read_timeout(Some(REPLY_WAIT))?;
        let mut st = [0u8; 1];
        s.read_exact(&mut st)?;
        match Status::from_u8(st[0]) {
            Some(Status::Ok) => Ok(s),
            Some(st) => Err(files_err(st, &req.path)),
            None => Err(other("kintv.files: bad status byte")),
        }
    }

    pub fn list(&self, path: &str) -> io::Result<Vec<Entry>> {
        let mut s = self.ask(&Request::new(Op::List, path))?;
        let mut body = Vec::new();
        s.read_to_end(&mut body)?;
        Entry::decode_all(&body).map_err(|_| other("kintv.files: bad listing"))
    }

    /// One file as a [`RangeSource`].
    pub fn source(&self, path: &str) -> FileSource {
        FileSource {
            client: self.clone(),
            path: path.to_string(),
        }
    }
}

/// A remote file read through `kintv.files`.
#[derive(Debug)]
pub struct FileSource {
    client: FilesClient,
    path: String,
}

impl RangeSource for FileSource {
    type Body = Patient<Stream>;

    fn open(&self, offset: u64, cancel: &Cancel) -> io::Result<(u64, Patient<Stream>)> {
        let req = Request::new(
            Op::Read {
                offset,
                length: u64::MAX,
            },
            &self.path,
        );
        // Our direction stays open while we read: dropping the stream (on a seek) finishes
        // it, which tells the server to stop.
        let mut s = self.client.ask(&req)?;
        let mut size = [0u8; 8];
        s.read_exact(&mut size)?;
        s.set_read_timeout(Some(TICK))?;
        Ok((
            u64::from_be_bytes(size),
            Patient {
                inner: s,
                cancel: cancel.clone(),
                stall: STALL,
                tick: TICK,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_names() {
        let a = "00112233445566778899aabbccddeeff";
        let t = AliasTable::parse(&format!("media {a}\n")).unwrap();
        assert_eq!(resolve_node(a, &t).unwrap().to_string(), a);
        assert_eq!(resolve_node("media", &t).unwrap().to_string(), a);
        assert_eq!(resolve_node(" media.kin ", &t).unwrap().to_string(), a);
        assert!(resolve_node("nope", &t).is_err());
    }

    #[test]
    fn proxy_pumps_both_ways() {
        // An echo server behind a TCP connector, reached through the proxy.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || {
            for c in l.incoming() {
                let mut c = c.unwrap();
                thread::spawn(move || {
                    let mut d = Vec::new();
                    c.read_to_end(&mut d).unwrap();
                    c.write_all(&d).unwrap();
                });
            }
        });
        let p = Proxy::start(Arc::new(TcpConnector {
            host: "127.0.0.1".into(),
            port,
        }))
        .unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
        let data: Vec<u8> = (0..300_000).map(|i| i as u8).collect();
        let d2 = data.clone();
        let mut w = c.try_clone().unwrap();
        let t = thread::spawn(move || {
            w.write_all(&d2).unwrap();
            w.shutdown(Shutdown::Write).unwrap();
        });
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        t.join().unwrap();
        assert_eq!(got, data);
    }
}

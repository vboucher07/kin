//! Graph nodes and their catalogs over sessions (`docs/spec/graph.md` §4, §6).
//!
//! - [`GraphNode`] hosts a node's `kin.graph` destination: it announces the catalog's hash as
//!   the destination's app data and answers sessions on their control stream (`CATALOG_GET`,
//!   and `CATALOG_CHANGED` when [`GraphNode::set_catalog`] replaces the catalog).
//! - [`GraphClient`] is one session to a graph node: it fetches the catalog and hears when it
//!   changes.
//! - [`CatalogCache`] keeps catalogs by hash, in memory and optionally on disk, so a peer
//!   fetches a catalog only when the announced hash is new to it.
//!
//! The formats are `kin_net::graph`'s; this module only moves them over Kin sessions.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kin_net::graph::catalog::{self, Catalog};
use kin_net::graph::control::{self, Control};
use kin_net::identity::Address;

use crate::endpoint::{Connection, Destination, Endpoint, Stream};

/// How often a graph node announces itself.
pub const ANNOUNCE_EVERY: Duration = Duration::from_secs(300);
/// How long a node waits for a new session's control stream.
const CONTROL_WAIT: Duration = Duration::from_secs(30);
/// How often a served control stream checks for a changed catalog while idle.
const POLL: Duration = Duration::from_millis(200);

fn bad(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

fn check(bytes: &[u8]) -> io::Result<[u8; 16]> {
    Catalog::parse(bytes).map(|c| c.hash()).map_err(bad)
}

/// A control-message reader over a stream: bytes received so far, parsed as they complete.
struct ControlReader {
    buf: Vec<u8>,
}

impl ControlReader {
    fn new() -> Self {
        ControlReader { buf: Vec::new() }
    }

    /// The next complete message: `Ok(None)` when the read timed out first.
    fn next(&mut self, s: &mut Stream) -> io::Result<Option<OwnedControl>> {
        loop {
            if let Some((msg, used)) = control::parse(&self.buf).map_err(bad)? {
                let owned = OwnedControl::from(msg);
                self.buf.drain(..used);
                return Ok(Some(owned));
            }
            let mut chunk = [0u8; 4096];
            match s.read(&mut chunk) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// A control message, owned.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OwnedControl {
    CatalogGet,
    Catalog(Vec<u8>),
    CatalogChanged([u8; 16]),
    Other,
}

impl From<Control<'_>> for OwnedControl {
    fn from(c: Control<'_>) -> Self {
        match c {
            Control::CatalogGet => OwnedControl::CatalogGet,
            Control::Catalog(c) => OwnedControl::Catalog(c.bytes().to_vec()),
            Control::CatalogChanged(h) => OwnedControl::CatalogChanged(h),
            Control::Other { .. } => OwnedControl::Other,
        }
    }
}

fn send(
    s: &mut Stream,
    f: impl FnOnce(&mut [u8]) -> Result<usize, kin_net::graph::codec::Error>,
    cap: usize,
) -> io::Result<()> {
    let mut buf = vec![0u8; cap];
    let n = f(&mut buf).map_err(bad)?;
    s.write_all(&buf[..n])
}

#[derive(Debug)]
struct Shared {
    catalog: Mutex<Vec<u8>>,
    /// Bumped on every new catalog, so served sessions notice.
    generation: AtomicU64,
}

/// A node's `kin.graph` destination and catalog.
#[derive(Debug, Clone)]
pub struct GraphNode {
    ep: Endpoint,
    dest: Destination,
    shared: Arc<Shared>,
}

impl GraphNode {
    /// Hosts `kin.graph` on `ep` with `catalog`, announced every [`ANNOUNCE_EVERY`].
    pub fn new(ep: &Endpoint, catalog: Vec<u8>) -> io::Result<GraphNode> {
        let hash = check(&catalog)?;
        let dest = ep.add_destination(catalog::SERVICE_NAME)?;
        ep.announce_every(&dest, &catalog::app_data(&hash), ANNOUNCE_EVERY)?;
        Ok(GraphNode {
            ep: ep.clone(),
            dest,
            shared: Arc::new(Shared {
                catalog: Mutex::new(catalog),
                generation: AtomicU64::new(0),
            }),
        })
    }

    /// The `kin.graph` destination's address.
    pub fn address(&self) -> Address {
        self.dest.address
    }

    /// The `kin.graph` destination.
    pub fn destination(&self) -> &Destination {
        &self.dest
    }

    /// The current catalog's bytes.
    pub fn catalog(&self) -> Vec<u8> {
        crate::endpoint::lock(&self.shared.catalog).clone()
    }

    /// Replaces the catalog: announces its hash at once and tells every served session.
    pub fn set_catalog(&self, catalog: Vec<u8>) -> io::Result<()> {
        let hash = check(&catalog)?;
        *crate::endpoint::lock(&self.shared.catalog) = catalog;
        self.shared.generation.fetch_add(1, Ordering::SeqCst);
        self.ep
            .announce_every(&self.dest, &catalog::app_data(&hash), ANNOUNCE_EVERY)
    }

    /// Whether `conn` is a session to this node's `kin.graph` destination.
    pub fn is_for(&self, conn: &Connection) -> bool {
        conn.info()
            .is_some_and(|i| !i.initiator && i.address == self.dest.address)
    }

    /// Serves `conn` (a session to [`Self::address`]) on a thread of its own, until the peer
    /// closes its control stream or the session ends.
    pub fn serve(&self, conn: Connection) {
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            let _ = serve_control(&conn, &shared);
        });
    }

    /// Accepts sessions on the endpoint and serves those to `kin.graph`, until the endpoint
    /// shuts down. For a process whose only destination is the graph node's; one with others
    /// accepts itself and passes graph sessions to [`Self::serve`].
    pub fn run(&self) -> io::Result<()> {
        loop {
            let conn = self.ep.accept()?;
            if self.is_for(&conn) {
                self.serve(conn);
            }
        }
    }
}

fn serve_control(conn: &Connection, shared: &Shared) -> io::Result<()> {
    let mut s = conn.accept_stream_timeout(CONTROL_WAIT)?;
    s.set_read_timeout(Some(POLL))?;
    let mut r = ControlReader::new();
    let mut seen = shared.generation.load(Ordering::SeqCst);
    loop {
        let now = shared.generation.load(Ordering::SeqCst);
        if now != seen {
            seen = now;
            let hash = check(&crate::endpoint::lock(&shared.catalog))?;
            send(&mut s, |b| control::catalog_changed(b, &hash), 64)?;
        }
        // Messages of later steps (SUBSCRIBE…) aren't served yet: ignored, like unknown ones.
        if let Some(OwnedControl::CatalogGet) = r.next(&mut s)? {
            let cat = crate::endpoint::lock(&shared.catalog).clone();
            let c = Catalog::parse(&cat).map_err(bad)?;
            send(&mut s, |b| control::catalog(b, &c), cat.len() + 24)?;
        }
    }
}

/// One session to a graph node.
#[derive(Debug)]
pub struct GraphClient {
    conn: Connection,
    control: Stream,
    reader_buf: Vec<u8>,
    /// Changes heard while waiting for something else.
    changes: Vec<[u8; 16]>,
}

impl GraphClient {
    /// Opens a session to the graph node at `addr` and its control stream.
    pub fn connect(ep: &Endpoint, addr: &Address, timeout: Duration) -> io::Result<GraphClient> {
        let conn = ep.connect(addr, timeout)?;
        let control = conn.open_stream_timeout(timeout)?;
        Ok(GraphClient {
            conn,
            control,
            reader_buf: Vec::new(),
            changes: Vec::new(),
        })
    }

    /// The session.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    fn next(&mut self, deadline: Instant) -> io::Result<Option<OwnedControl>> {
        let mut r = ControlReader {
            buf: std::mem::take(&mut self.reader_buf),
        };
        let out = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break Ok(None);
            }
            self.control.set_read_timeout(Some(left.min(POLL)))?;
            match r.next(&mut self.control) {
                Ok(Some(m)) => break Ok(Some(m)),
                Ok(None) => continue,
                Err(e) => break Err(e),
            }
        };
        self.reader_buf = r.buf;
        out
    }

    /// Fetches the node's catalog (checked).
    pub fn catalog(&mut self, timeout: Duration) -> io::Result<Vec<u8>> {
        send(&mut self.control, control::catalog_get, 16)?;
        let deadline = Instant::now() + timeout;
        loop {
            match self.next(deadline)? {
                Some(OwnedControl::Catalog(c)) => return Ok(c),
                Some(OwnedControl::CatalogChanged(h)) => self.changes.push(h),
                Some(_) => {}
                None => return Err(io::ErrorKind::TimedOut.into()),
            }
        }
    }

    /// Waits up to `timeout` for the node to say its catalog changed; returns the new hash.
    pub fn next_change(&mut self, timeout: Duration) -> io::Result<Option<[u8; 16]>> {
        if !self.changes.is_empty() {
            return Ok(Some(self.changes.remove(0)));
        }
        let deadline = Instant::now() + timeout;
        loop {
            match self.next(deadline)? {
                Some(OwnedControl::CatalogChanged(h)) => return Ok(Some(h)),
                Some(_) => {}
                None => return Ok(None),
            }
        }
    }
}

/// The catalog hash the latest announce of the graph node at `addr` carries, if one was heard.
pub fn announced_hash(ep: &Endpoint, addr: &Address) -> io::Result<Option<[u8; 16]>> {
    Ok(ep
        .announces()?
        .iter()
        .find(|a| a.address == *addr)
        .and_then(|a| catalog::hash_from_app_data(&a.app_data)))
}

/// Catalogs by hash: in memory, and in a folder (`<dir>/<hash hex>`) when one is given.
#[derive(Debug, Default)]
pub struct CatalogCache {
    dir: Option<PathBuf>,
    mem: Mutex<HashMap<[u8; 16], Vec<u8>>>,
}

impl CatalogCache {
    pub fn new(dir: Option<PathBuf>) -> CatalogCache {
        CatalogCache {
            dir,
            mem: Mutex::default(),
        }
    }

    fn path(&self, hash: &[u8; 16]) -> Option<PathBuf> {
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        self.dir.as_ref().map(|d| d.join(hex))
    }

    /// The catalog with `hash`, if kept. One read from disk is checked against its hash.
    pub fn get(&self, hash: &[u8; 16]) -> Option<Vec<u8>> {
        if let Some(c) = crate::endpoint::lock(&self.mem).get(hash) {
            return Some(c.clone());
        }
        let bytes = std::fs::read(self.path(hash)?).ok()?;
        if check(&bytes).ok()? != *hash {
            return None;
        }
        crate::endpoint::lock(&self.mem).insert(*hash, bytes.clone());
        Some(bytes)
    }

    /// Keeps a catalog (checked); returns its hash.
    pub fn insert(&self, bytes: Vec<u8>) -> io::Result<[u8; 16]> {
        let hash = check(&bytes)?;
        if let Some(p) = self.path(&hash) {
            if let Some(d) = p.parent() {
                std::fs::create_dir_all(d)?;
            }
            let tmp = p.with_extension("tmp");
            std::fs::write(&tmp, &bytes)?;
            std::fs::rename(tmp, &p)?;
        }
        crate::endpoint::lock(&self.mem).insert(hash, bytes);
        Ok(hash)
    }

    /// The catalog of the graph node at `addr`: from the cache when its announce carries a
    /// hash already kept, else fetched over a session and kept.
    pub fn catalog(&self, ep: &Endpoint, addr: &Address, timeout: Duration) -> io::Result<Vec<u8>> {
        if let Some(h) = announced_hash(ep, addr)?
            && let Some(c) = self.get(&h)
        {
            return Ok(c);
        }
        let c = GraphClient::connect(ep, addr, timeout)?.catalog(timeout)?;
        self.insert(c.clone())?;
        Ok(c)
    }
}

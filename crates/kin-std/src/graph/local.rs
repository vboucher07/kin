//! The local path (`docs/spec/graph.md` §9): values between a graph node and a subscriber on
//! the same machine, over a `SOCK_SEQPACKET` Unix socket instead of the session. Values up to
//! [`INLINE`] bytes travel in the socket's messages; larger ones in shared memory buffers from
//! a pool per topic, which the subscriber maps read-only and reads in place. Linux only;
//! elsewhere every session uses the network path.
//!
//! # The socket
//!
//! The node listens at `<dir>/<address hex>.sock`, `<dir>` being `$XDG_RUNTIME_DIR/kin-graph`
//! or `<temp>/kin-graph-<uid>`, made with mode 0700. A client asks over its session
//! (`LOCAL_GET`); the node answers with the path and a one-time ticket (`LOCAL`). The client
//! connects and sends `TICKET ticket[32]`; the node checks that the peer is the same user and
//! the ticket one it issued, binds the socket to that session, and answers `OK`. From then on
//! the session's subscriptions (to topics the node publishes itself) get their values here.
//! There is no encryption, as for loopback: only the same user can reach the socket.
//!
//! # Messages
//!
//! ```text
//! node → client  INLINE  1 | topic varint | seq varint | stamp i64 LE | value (rest)
//!                BUF     2 | topic varint | seq varint | stamp i64 LE | buf u32 LE | len u32 LE
//!                            (the buffer's descriptor attached the first time it is sent)
//!                OK      5
//! client → node  TICKET  3 | ticket [32]
//!                RELEASE 4 | topic varint | buf u32 LE
//! ```
//!
//! A `BUF` value holds the buffer until the client releases it; the node writes a buffer only
//! once every client it sent it to has.

use std::collections::HashMap;
use std::io;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use kin_net::graph::codec;

use crate::sys::shm::{self, Buf, Seq};

/// Values up to this size go in the socket's messages; larger ones in shared memory.
pub const INLINE: usize = 16 * 1024;
/// Shared memory buffers a topic keeps at most.
pub(super) const POOL_MAX: usize = 32;
/// The smallest shared memory buffer.
const MIN_BUF: usize = 64 * 1024;

pub(super) const F_INLINE: u8 = 1;
pub(super) const F_BUF: u8 = 2;
pub(super) const F_TICKET: u8 = 3;
pub(super) const F_RELEASE: u8 = 4;
pub(super) const F_OK: u8 = 5;

/// The largest message on the socket.
pub(super) const MAX_MSG: usize = INLINE + 64;

/// Whether this system has the local path, and it isn't turned off (`KIN_GRAPH_LOCAL=0`).
pub(super) fn enabled() -> bool {
    shm::AVAILABLE && std::env::var_os("KIN_GRAPH_LOCAL").is_none_or(|v| v != "0")
}

/// Where a node with address `addr` listens.
pub(super) fn socket_path(addr: &[u8; 16]) -> io::Result<PathBuf> {
    let dir = match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(d) if !d.is_empty() => PathBuf::from(d).join("kin-graph"),
        _ => std::env::temp_dir().join(format!("kin-graph-{}", shm::uid())),
    };
    private_dir(&dir)?;
    let hex: String = addr.iter().map(|b| format!("{b:02x}")).collect();
    Ok(dir.join(format!("{hex}.sock")))
}

/// Makes `dir` (mode 0700) if needed, and refuses one another user owns or others can enter.
#[cfg(unix)]
fn private_dir(dir: &std::path::Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let m = std::fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.uid() != shm::uid() || m.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the local path's directory isn't private to this user",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn private_dir(_: &std::path::Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// A socket path as `LOCAL` carries it.
#[cfg(unix)]
fn bytes_path(b: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt as _;
    PathBuf::from(std::ffi::OsStr::from_bytes(b))
}

#[cfg(not(unix))]
fn bytes_path(b: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(b).into_owned())
}

/// One value's head on the socket.
pub(super) fn head(out: &mut Vec<u8>, kind: u8, topic_id: u64, seq: u64, stamp: i64) {
    out.clear();
    out.push(kind);
    let mut w = [0u8; 20];
    let mut c = codec::Writer::new(&mut w);
    let _ = c.varint(topic_id);
    let _ = c.varint(seq);
    let n = c.len();
    out.extend_from_slice(&w[..n]);
    out.extend_from_slice(&stamp.to_le_bytes());
}

/// A pool buffer of one topic.
#[derive(Debug)]
pub(super) struct PoolBuf {
    pub(super) buf: Option<Buf>,
    /// Clients holding it (sent, not yet released).
    pub(super) refs: u32,
}

/// A topic's shared memory buffers.
#[derive(Debug, Default)]
pub(super) struct Pool {
    pub(super) bufs: Vec<PoolBuf>,
}

impl Pool {
    /// A free buffer of at least `len` bytes, taken out (its slot is kept); `None` if the pool
    /// is full of held ones. `replaced(id)` is called when slot `id` gets a new buffer: clients
    /// that mapped the old one need the new one's descriptor.
    pub(super) fn take(&mut self, len: usize, replaced: impl FnOnce(u32)) -> Option<(u32, Buf)> {
        let free = self
            .bufs
            .iter()
            .enumerate()
            .filter(|(_, b)| b.refs == 0 && b.buf.as_ref().is_some_and(|x| x.len() >= len))
            .min_by_key(|(_, b)| b.buf.as_ref().map_or(0, Buf::len))
            .map(|(i, _)| i);
        if let Some(i) = free {
            return Some((i as u32, self.bufs[i].buf.take()?));
        }
        // A free slot whose buffer is too small is replaced; else a new slot.
        let cap = len.next_power_of_two().max(MIN_BUF);
        let slot = self
            .bufs
            .iter()
            .position(|b| b.refs == 0 && b.buf.is_some())
            .or_else(|| (self.bufs.len() < POOL_MAX).then_some(self.bufs.len()))?;
        let buf = Buf::create(cap).ok()?;
        if slot == self.bufs.len() {
            self.bufs.push(PoolBuf { buf: None, refs: 0 });
        } else {
            self.bufs[slot].buf = None;
            replaced(slot as u32);
        }
        Some((slot as u32, buf))
    }

    /// Puts a taken buffer back.
    pub(super) fn put(&mut self, id: u32, buf: Buf) {
        if let Some(b) = self.bufs.get_mut(id as usize) {
            b.buf = Some(buf);
        }
    }

    pub(super) fn get(&self, id: u32) -> Option<&Buf> {
        self.bufs.get(id as usize).and_then(|b| b.buf.as_ref())
    }

    pub(super) fn release(&mut self, id: u32) {
        if let Some(b) = self.bufs.get_mut(id as usize) {
            b.refs = b.refs.saturating_sub(1);
        }
    }
}

/// A node's end of one client's socket.
#[derive(Debug)]
pub(super) struct Client {
    pub(super) sock: Seq,
    /// Buffers whose descriptor this client has: `(topic, buf)`.
    pub(super) has: Mutex<std::collections::HashSet<(u64, u32)>>,
    /// Values this client holds, per buffer: released one by one, or all when it goes.
    pub(super) held: Mutex<HashMap<(u64, u32), u32>>,
}

/// A client's end: the socket and the buffers it has mapped.
#[derive(Debug)]
pub(super) struct Local {
    pub(super) sock: Arc<Seq>,
    maps: HashMap<(u64, u32), Arc<Buf>>,
    msg: Vec<u8>,
}

/// What [`Local::recv`] got.
pub(super) struct Got {
    pub(super) topic_id: u64,
    pub(super) seq: u64,
    pub(super) stamp: i64,
    pub(super) data: Data,
}

impl Local {
    /// Connects to the node's socket at `path` and presents `ticket`.
    pub(super) fn connect(path: &[u8], ticket: &[u8; 32]) -> io::Result<Local> {
        let sock = Seq::connect(&bytes_path(path))?;
        if sock.peer_uid()? != shm::uid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the local socket belongs to another user",
            ));
        }
        let mut m = vec![F_TICKET];
        m.extend_from_slice(ticket);
        sock.send(&m, None, true)?;
        let mut a = [0u8; 8];
        let (n, _) = sock.recv(&mut a, true)?;
        if n != 1 || a[0] != F_OK {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "local path refused",
            ));
        }
        Ok(Local {
            sock: Arc::new(sock),
            maps: HashMap::new(),
            msg: vec![0; MAX_MSG],
        })
    }

    /// The next value, without waiting (`WouldBlock` if none; `UnexpectedEof` once the node
    /// closed the socket).
    pub(super) fn recv(&mut self) -> io::Result<Got> {
        let (n, fd) = self.sock.recv(&mut self.msg, false)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "bad local message");
        let m = &self.msg[..n];
        let mut r = codec::Reader::new(&m[1..]);
        let topic_id = r.varint().map_err(|_| bad())?;
        let seq = r.varint().map_err(|_| bad())?;
        let stamp = i64::from_le_bytes(
            r.take(8)
                .map_err(|_| bad())?
                .try_into()
                .map_err(|_| bad())?,
        );
        let rest = r.remaining();
        let data = match m[0] {
            F_INLINE => Data::from(rest.to_vec()),
            F_BUF => {
                if rest.len() != 8 {
                    return Err(bad());
                }
                let id = u32::from_le_bytes(rest[..4].try_into().map_err(|_| bad())?);
                let len = u32::from_le_bytes(rest[4..].try_into().map_err(|_| bad())?) as usize;
                if let Some(fd) = fd {
                    self.maps
                        .insert((topic_id, id), Arc::new(Buf::map_readonly(fd)?));
                }
                let buf = self.maps.get(&(topic_id, id)).ok_or_else(bad)?.clone();
                if len > buf.len() {
                    return Err(bad());
                }
                Data(Inner::Shared(Arc::new(View {
                    buf,
                    len,
                    sock: self.sock.clone(),
                    topic_id,
                    id,
                })))
            }
            _ => return Err(bad()),
        };
        Ok(Got {
            topic_id,
            seq,
            stamp,
            data,
        })
    }
}

/// A value's bytes: owned, or (local path, §9) a read-only view of the publisher's shared
/// memory, released back to it when the last clone is dropped.
#[derive(Clone)]
pub struct Data(Inner);

#[derive(Clone)]
enum Inner {
    Owned(Vec<u8>),
    Shared(Arc<View>),
}

struct View {
    buf: Arc<Buf>,
    len: usize,
    sock: Arc<Seq>,
    topic_id: u64,
    id: u32,
}

impl Drop for View {
    fn drop(&mut self) {
        let mut m = vec![F_RELEASE];
        let mut w = [0u8; 10];
        let mut c = codec::Writer::new(&mut w);
        let _ = c.varint(self.topic_id);
        let n = c.len();
        m.extend_from_slice(&w[..n]);
        m.extend_from_slice(&self.id.to_le_bytes());
        let _ = self.sock.send(&m, None, true);
    }
}

impl Data {
    /// Whether the bytes are a view of shared memory.
    pub fn is_shared(&self) -> bool {
        matches!(self.0, Inner::Shared(_))
    }

    /// The bytes as a `Vec` (a copy for a shared view).
    pub fn into_vec(self) -> Vec<u8> {
        match self.0 {
            Inner::Owned(v) => v,
            Inner::Shared(v) => v.buf.as_slice()[..v.len].to_vec(),
        }
    }
}

impl Deref for Data {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match &self.0 {
            Inner::Owned(v) => v,
            Inner::Shared(v) => &v.buf.as_slice()[..v.len],
        }
    }
}

impl AsRef<[u8]> for Data {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl From<Vec<u8>> for Data {
    fn from(v: Vec<u8>) -> Data {
        Data(Inner::Owned(v))
    }
}

impl std::fmt::Debug for Data {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_shared() {
            write!(f, "Data(shared, {} bytes)", self.len())
        } else {
            f.debug_tuple("Data").field(&&**self).finish()
        }
    }
}

impl PartialEq for Data {
    fn eq(&self, o: &Data) -> bool {
        **self == **o
    }
}
impl Eq for Data {}

impl PartialEq<[u8]> for Data {
    fn eq(&self, o: &[u8]) -> bool {
        **self == *o
    }
}
impl PartialEq<&[u8]> for Data {
    fn eq(&self, o: &&[u8]) -> bool {
        **self == **o
    }
}
impl PartialEq<Vec<u8>> for Data {
    fn eq(&self, o: &Vec<u8>) -> bool {
        **self == **o
    }
}
impl<const N: usize> PartialEq<[u8; N]> for Data {
    fn eq(&self, o: &[u8; N]) -> bool {
        **self == o[..]
    }
}

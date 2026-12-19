//! `kin send` and the receiving side of `kin listen`: a file over one or several sessions.
//!
//! Every file stream starts with `RTRF`, a version byte, the file's size (u64 LE), its name's
//! length (u16 LE) and the name (1–255 bytes of UTF-8, no `/`).
//!
//! - **Version 1** (one session): the file's bytes follow, in order.
//! - **Version 2** (`--sessions N`, N ≥ 2): then a transfer ID (16 random bytes) and the chunk
//!   size's log2 (u8), then records until the stream's end: a chunk index (u64 LE) and that
//!   chunk's bytes (the chunk size, the last chunk shorter). Every session opens one such
//!   stream and takes chunks from one queue on the sender, so a session that a busier listener
//!   thread holds back simply sends fewer. The listener writes each chunk at its offset into one
//!   `.part` file, takes each chunk once, and publishes the file when the last one is written.
//!   Streams of one transfer must come from the same initiator (its static key) with the same
//!   name, size and chunk size.
//!
//! In both, the listener's FIN answers a stream once everything that stream carried is written
//! (for the stream that completes the file, once it is published), so the sender is done when
//! every stream's FIN is in.
//!
//! One session runs on one core at each end; several sessions
//! land on different node threads (the listener routes each new session by its initiation's
//! key), which is what takes one transfer past one core.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(windows)]
use std::os::windows::fs::FileExt;

#[allow(unused_mut)]
fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        file.read_exact_at(buf, offset)
    }
    #[cfg(windows)]
    {
        while !buf.is_empty() {
            match file.seek_read(buf, offset) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "failed to fill whole buffer",
                    ));
                }
                Ok(n) => {
                    buf = &mut buf[n..];
                    offset += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

#[allow(unused_mut)]
fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        file.write_all_at(buf, offset)
    }
    #[cfg(windows)]
    {
        while !buf.is_empty() {
            match file.seek_write(buf, offset) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    buf = &buf[n..];
                    offset += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant as StdInstant};

use kin_net::rng::Rng;
use kin_std::endpoint::{Connection, ConnectionStats, Stream};
use kin_std::rng::OsRng;

use crate::{Opts, Result, client_threads, connect, mb_s, parse_addr};

const MAGIC: &[u8; 4] = b"KINF";
const V1: u8 = 1;
const V2: u8 = 2;
/// Magic, version, size, name length.
const HEADER_FIXED: usize = 4 + 1 + 8 + 2;
/// Version 2's transfer ID and chunk size.
const V2_EXTRA: usize = 16 + 1;
/// Version 2 chunks: 4 MiB, so the sessions end within a few milliseconds of each other.
const CHUNK_LOG2: u8 = 22;
/// The chunk sizes a listener takes.
const CHUNK_LOG2_RANGE: std::ops::RangeInclusive<u8> = 16..=30;
/// Most chunks in one transfer (the listener's bitmap: 8 MiB at most).
const MAX_CHUNKS: u64 = 1 << 26;
/// Files below this go over one session: a second handshake costs more than it saves.
const MULTI_MIN: u64 = 64 << 20;
/// Most sessions for one transfer.
pub(crate) const MAX_SESSIONS: usize = 8;
/// An unfinished transfer with no stream left is dropped (and its `.part` removed) when a new
/// one starts this long after its last stream ended.
const STALE: Duration = Duration::from_secs(60);

pub(crate) fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 255 && n != "." && n != ".." && !n.contains(['/', '\0'])
}

// ---------------------------------------------------------------------------------------------
// Sender
// ---------------------------------------------------------------------------------------------

/// Sessions for a file of `size` bytes: `--sessions`, else 1 under [`MULTI_MIN`], else one per
/// four cores (each session keeps about three threads busy here: the reader, the node thread
/// and its sender thread), 1 to 3 (on one 8-core host running both ends, 2 and 3 were the
/// fastest).
fn sessions_for(o: &Opts, size: u64) -> usize {
    match o.sessions {
        Some(n) => n.clamp(1, MAX_SESSIONS),
        None if size < MULTI_MIN => 1,
        None => {
            let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
            (cores / 4).clamp(1, 3)
        }
    }
}

pub(crate) fn send(o: &Opts, addr: &str, path: &Path) -> Result<()> {
    let addr = parse_addr(addr)?;
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let size = file.metadata().map_err(|e| e.to_string())?.len();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| (1..=255).contains(&n.len()) && valid_name(n))
        .ok_or("file name must be 1-255 bytes of UTF-8")?;
    let mut n = sessions_for(o, size);
    // A node thread per session, and the receive thread (no more than `--threads` if given).
    // One session runs on one thread (direct mode: the node reads the socket itself), so the
    // ACKs that come back don't each cross from a receive thread to the node's.
    let threads = if n == 1 { 1 } else { 1 + n };
    let ep = client_threads(o, o.threads.unwrap_or(threads).clamp(1, 1 + MAX_SESSIONS))?;
    // Through a daemon (one node thread) or `--threads`, more sessions than node threads gain
    // nothing.
    n = n.min(ep.shards());
    let (first, hs) = connect(&ep, &addr)?;
    eprintln!("connected in {:.1} ms", hs.as_secs_f64() * 1e3);
    let mut conns = vec![first];
    for _ in 1..n {
        conns.push(connect(&ep, &addr)?.0);
    }
    if n > 1 {
        eprintln!("{n} sessions");
    }

    let mut header = Vec::with_capacity(HEADER_FIXED + name.len() + V2_EXTRA);
    header.extend_from_slice(MAGIC);
    header.push(if n == 1 { V1 } else { V2 });
    header.extend_from_slice(&size.to_le_bytes());
    header.extend_from_slice(&(name.len() as u16).to_le_bytes());
    header.extend_from_slice(name.as_bytes());
    if n > 1 {
        let mut id = [0u8; 16];
        OsRng::new().fill_bytes(&mut id);
        header.extend_from_slice(&id);
        header.push(CHUNK_LOG2);
    }
    let sent = AtomicU64::new(0);
    let next = AtomicU64::new(0);
    let start = StdInstant::now();
    let (done_tx, done) = std::sync::mpsc::channel::<Result<()>>();
    let mut results = Vec::with_capacity(n);
    let mut took = Duration::ZERO;
    std::thread::scope(|sc| {
        for c in &conns {
            let (file, header, sent, next, done_tx) =
                (&file, &header, &sent, &next, done_tx.clone());
            sc.spawn(move || {
                let r = if n == 1 {
                    send_v1(c, file, size, header, sent)
                } else {
                    send_v2(c, file, size, header, sent, next)
                };
                let _ = done_tx.send(r.map_err(|e| format!("{}: {e}", path.display())));
            });
        }
        drop(done_tx);
        while results.len() < n {
            match done.recv_timeout(Duration::from_millis(500)) {
                Ok(r) => results.push(r),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    let s = sent.load(Ordering::Relaxed);
                    eprint!(
                        "\r{:>7.1} / {:.1} MB  {:>6.1} MB/s ",
                        s as f64 / 1e6,
                        size as f64 / 1e6,
                        mb_s(s, start.elapsed())
                    );
                }
                Err(_) => {
                    results.push(Err("sender thread panicked".into()));
                    break;
                }
            }
        }
        took = start.elapsed();
    });
    let stats: Vec<_> = conns.iter().filter_map(|c| c.stats().ok()).collect();
    for c in &conns {
        let _ = c.close();
    }
    eprintln!();
    results.into_iter().collect::<Result<()>>()?;
    println!(
        "sent {name}: {size} bytes in {:.2} s = {:.1} MB/s",
        took.as_secs_f64(),
        mb_s(size, took)
    );
    if !stats.is_empty() {
        let t = |f: fn(&ConnectionStats) -> u64| -> u64 { stats.iter().map(f).sum() };
        let srtt = stats.iter().map(|s| s.transport.srtt_us).max().unwrap_or(0);
        println!(
            "  packets {} lost {} (spurious {}) retransmitted {} B, probe timeouts {}, srtt {:.2} ms, cwnd {} B",
            t(|s| s.transport.packets_sent),
            t(|s| s.transport.packets_lost),
            t(|s| s.transport.spurious_losses),
            t(|s| s.transport.bytes_retransmitted),
            t(|s| s.transport.ptos),
            srtt as f64 / 1000.0,
            t(|s| s.transport.cwnd)
        );
    }
    Ok(())
}

/// Ends a stream and waits for the listener's FIN: all it carried is written.
fn finish(mut s: Stream) -> io::Result<()> {
    s.finish()?;
    let mut rest = Vec::new();
    s.read_to_end(&mut rest)?;
    Ok(())
}

/// A 4 KiB page-aligned heap buffer for large file `read()` / `pread()` calls.
///
/// glibc places large `Vec<u8>` allocations 16 bytes past a page boundary, which triggers a slower
/// unaligned kernel-to-user copy path on some CPUs.
pub(crate) struct PageBuf {
    backing: Vec<u8>,
    off: usize,
    len: usize,
}

impl PageBuf {
    pub(crate) fn new(len: usize) -> Self {
        let backing = vec![0u8; len + 4096];
        let off = backing.as_ptr().align_offset(4096);
        Self { backing, off, len }
    }
}

impl std::ops::Deref for PageBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.backing[self.off..self.off + self.len]
    }
}

impl std::ops::DerefMut for PageBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.backing[self.off..self.off + self.len]
    }
}

fn send_v1(c: &Connection, file: &File, size: u64, header: &[u8], sent: &AtomicU64) -> Result<()> {
    let stream_err = |e: io::Error| format!("stream: {e}");
    let mut s = c.open_stream().map_err(stream_err)?;
    s.write_all(header).map_err(stream_err)?;
    let mut buf = PageBuf::new(1 << 20);
    let mut off = 0u64;
    while off < size {
        let want = ((size - off) as usize).min(buf.len());
        read_exact_at(file, &mut buf[..want], off).map_err(|e| format!("read: {e}"))?;
        s.write_all(&buf[..want]).map_err(stream_err)?;
        off += want as u64;
        sent.fetch_add(want as u64, Ordering::Relaxed);
    }
    finish(s).map_err(stream_err)
}

/// One session of a version 2 transfer: takes chunks from `next` until none are left.
fn send_v2(
    c: &Connection,
    file: &File,
    size: u64,
    header: &[u8],
    sent: &AtomicU64,
    next: &AtomicU64,
) -> Result<()> {
    let stream_err = |e: io::Error| format!("stream: {e}");
    let chunk = 1u64 << CHUNK_LOG2;
    let chunks = size.div_ceil(chunk);
    let mut s = c.open_stream().map_err(stream_err)?;
    s.write_all(header).map_err(stream_err)?;
    let mut buf = PageBuf::new(1 << 20);
    loop {
        let i = next.fetch_add(1, Ordering::Relaxed);
        if i >= chunks {
            break;
        }
        s.write_all(&i.to_le_bytes()).map_err(stream_err)?;
        let end = ((i + 1) * chunk).min(size);
        let mut off = i * chunk;
        while off < end {
            let want = ((end - off) as usize).min(buf.len());
            read_exact_at(file, &mut buf[..want], off).map_err(|e| format!("read: {e}"))?;
            s.write_all(&buf[..want]).map_err(stream_err)?;
            off += want as u64;
            sent.fetch_add(want as u64, Ordering::Relaxed);
        }
    }
    finish(s).map_err(stream_err)
}

// ---------------------------------------------------------------------------------------------
// Listener
// ---------------------------------------------------------------------------------------------

/// Receives one file stream from `peer` (the initiator's static key); on success our (empty)
/// FIN confirms that everything it carried was written.
pub(crate) fn receive_file(mut s: Stream, dir: &Path, peer: [u8; 32]) -> Result<()> {
    let stream_err = |e: io::Error| format!("stream: {e}");
    let mut buf = vec![0u8; 256 * 1024];
    let mut header = [0u8; HEADER_FIXED];
    s.read_exact(&mut header).map_err(stream_err)?;
    if header[..4] != *MAGIC || !matches!(header[4], V1 | V2) {
        return Err("not a kin file stream".into());
    }
    let size = u64::from_le_bytes(header[5..13].try_into().unwrap_or_default());
    let mut name = vec![0u8; usize::from(u16::from_le_bytes([header[13], header[14]]))];
    s.read_exact(&mut name).map_err(stream_err)?;
    let name = String::from_utf8(name)
        .ok()
        .filter(|n| valid_name(n))
        .ok_or("invalid file name")?;
    if header[4] == V1 {
        let mut f = Incoming::new(dir, &name, size)?;
        loop {
            let n = s.read(&mut buf).map_err(stream_err)?;
            if n == 0 {
                f.finish(dir)?;
                return s.finish().map_err(stream_err);
            }
            f.data(&buf[..n])?;
        }
    }
    let mut extra = [0u8; V2_EXTRA];
    s.read_exact(&mut extra).map_err(stream_err)?;
    let id: [u8; 16] = extra[..16].try_into().unwrap_or_default();
    let t = Transfer::join(dir, peer, id, &name, size, extra[16])?;
    let mut part = Part::new(t);
    loop {
        let n = s.read(&mut buf).map_err(stream_err)?;
        if n == 0 {
            part.end()?;
            return s.finish().map_err(stream_err);
        }
        part.data(&buf[..n])?;
    }
}

/// A version 1 transfer: the file in order, written straight to disk (the reader already pulls
/// large chunks, so a second user-space buffer would only add a copy).
struct Incoming {
    size: u64,
    got: u64,
    out: Option<File>,
    name: String,
    part: PathBuf,
    start: StdInstant,
}

impl Incoming {
    fn new(dir: &Path, name: &str, size: u64) -> Result<Self> {
        let part = dir.join(format!("{name}.part"));
        let f = File::create(&part).map_err(|e| format!("{}: {e}", part.display()))?;
        println!("receiving {name} ({size} bytes)");
        Ok(Incoming {
            size,
            got: 0,
            out: Some(f),
            name: name.into(),
            part,
            start: StdInstant::now(),
        })
    }

    fn data(&mut self, b: &[u8]) -> Result<()> {
        if self.got + b.len() as u64 > self.size {
            return Err("more data than announced".into());
        }
        if let Some(out) = self.out.as_mut() {
            out.write_all(b).map_err(|e| format!("write: {e}"))?;
        }
        self.got += b.len() as u64;
        Ok(())
    }

    /// The sender finished: checks the size and publishes the file.
    fn finish(&mut self, dir: &Path) -> Result<()> {
        if self.got != self.size {
            return Err(format!("short file: {} of {} bytes", self.got, self.size));
        }
        self.out.take();
        publish(&self.part, &dir.join(&self.name), self.size, self.start)
    }
}

impl Drop for Incoming {
    /// An unfinished transfer leaves no `.part` file behind.
    fn drop(&mut self) {
        if self.out.take().is_some() {
            let _ = std::fs::remove_file(&self.part);
        }
    }
}

fn publish(part: &Path, dest: &Path, size: u64, start: StdInstant) -> Result<()> {
    std::fs::rename(part, dest).map_err(|e| format!("rename: {e}"))?;
    let t = start.elapsed();
    println!(
        "received {} ({size} bytes) in {:.2} s = {:.1} MB/s",
        dest.display(),
        t.as_secs_f64(),
        mb_s(size, t)
    );
    Ok(())
}

/// Version 2 transfers in progress, by (initiator's static key, transfer ID).
type Key = ([u8; 32], [u8; 16]);
fn transfers() -> &'static Mutex<HashMap<Key, Arc<Transfer>>> {
    static T: OnceLock<Mutex<HashMap<Key, Arc<Transfer>>>> = OnceLock::new();
    T.get_or_init(Default::default)
}

/// A version 2 transfer: one `.part` file that its streams write chunks into.
struct Transfer {
    key: Key,
    name: String,
    size: u64,
    chunk_log2: u8,
    file: File,
    part: PathBuf,
    dest: PathBuf,
    start: StdInstant,
    state: Mutex<State>,
}

struct State {
    /// Chunks a stream has started (each is taken once).
    taken: Vec<u64>,
    /// Chunks not yet written in full.
    left: u64,
    /// Streams still reading.
    streams: usize,
    /// When the last stream ended (for [`STALE`]).
    idle_since: Option<StdInstant>,
    /// Published, or failed: nothing more is accepted.
    over: bool,
    published: bool,
}

impl Transfer {
    /// The transfer `id` from `peer`, started by this stream if it is the first.
    fn join(
        dir: &Path,
        peer: [u8; 32],
        id: [u8; 16],
        name: &str,
        size: u64,
        chunk_log2: u8,
    ) -> Result<Arc<Transfer>> {
        let key = (peer, id);
        let mut all = transfers().lock().map_err(|_| "poisoned")?;
        all.retain(|_, t| {
            let s = t.state.lock().expect("transfer state");
            !(s.streams == 0 && s.idle_since.is_some_and(|i| i.elapsed() > STALE))
        });
        if let Some(t) = all.get(&key) {
            if t.name != name || t.size != size || t.chunk_log2 != chunk_log2 {
                return Err("a stream of the transfer disagrees on name, size or chunk".into());
            }
            let mut s = t.state.lock().map_err(|_| "poisoned")?;
            if s.over {
                return Err("transfer already over".into());
            }
            s.streams += 1;
            drop(s);
            return Ok(t.clone());
        }
        if !CHUNK_LOG2_RANGE.contains(&chunk_log2) {
            return Err(format!("chunk size 2^{chunk_log2} out of range"));
        }
        let chunks = size.div_ceil(1 << chunk_log2);
        if chunks == 0 || chunks > MAX_CHUNKS {
            return Err(format!("{size} bytes in 2^{chunk_log2} chunks: refused"));
        }
        let part = dir.join(format!("{name}.part"));
        let file = File::create(&part).map_err(|e| format!("{}: {e}", part.display()))?;
        file.set_len(size)
            .map_err(|e| format!("{}: {e}", part.display()))?;
        println!("receiving {name} ({size} bytes, several sessions)");
        let t = Arc::new(Transfer {
            key,
            name: name.into(),
            size,
            chunk_log2,
            file,
            part,
            dest: dir.join(name),
            start: StdInstant::now(),
            state: Mutex::new(State {
                taken: vec![0; chunks.div_ceil(64) as usize],
                left: chunks,
                streams: 1,
                idle_since: None,
                over: false,
                published: false,
            }),
        });
        all.insert(key, t.clone());
        Ok(t)
    }

    /// Bytes in chunk `i`.
    fn chunk_len(&self, i: u64) -> u64 {
        let c = 1u64 << self.chunk_log2;
        c.min(self.size - i * c)
    }

    /// A stream starts chunk `i`: its length, unless it is out of range or already taken.
    fn take(&self, i: u64) -> Result<u64> {
        let mut s = self.state.lock().map_err(|_| "poisoned")?;
        if s.over {
            return Err("transfer already over".into());
        }
        let (w, b) = ((i / 64) as usize, 1u64 << (i % 64));
        match s.taken.get_mut(w) {
            Some(word) if i < self.size.div_ceil(1 << self.chunk_log2) && *word & b == 0 => {
                *word |= b;
                Ok(self.chunk_len(i))
            }
            _ => Err(format!("chunk {i}: out of range or sent twice")),
        }
    }

    /// Chunk written in full; the last one publishes the file.
    fn written(&self) -> Result<()> {
        let mut s = self.state.lock().map_err(|_| "poisoned")?;
        s.left -= 1;
        if s.left > 0 {
            return Ok(());
        }
        s.over = true;
        let r = publish(&self.part, &self.dest, self.size, self.start);
        s.published = r.is_ok();
        drop(s);
        self.forget();
        r
    }

    /// A stream ended (`ok`: cleanly, after whole chunks). A failed stream fails the transfer.
    fn stream_ended(&self, ok: bool) {
        let Ok(mut s) = self.state.lock() else { return };
        s.streams -= 1;
        if s.streams == 0 {
            s.idle_since = Some(StdInstant::now());
        }
        let failed = !ok && !s.over;
        if failed {
            s.over = true;
        }
        drop(s);
        if failed {
            self.forget();
        }
    }

    fn forget(&self) {
        if let Ok(mut all) = transfers().lock() {
            all.remove(&self.key);
        }
    }
}

impl Drop for Transfer {
    /// An unfinished transfer leaves no `.part` file behind.
    fn drop(&mut self) {
        if !self.state.get_mut().is_ok_and(|s| s.published) {
            let _ = std::fs::remove_file(&self.part);
        }
    }
}

/// One stream of a version 2 transfer: parses records and writes their chunks in place.
struct Part {
    t: Arc<Transfer>,
    /// The next record's chunk index, as far as it arrived.
    index: [u8; 8],
    index_got: usize,
    /// In a chunk: where its next byte goes and how many are left.
    at: u64,
    left: u64,
    ended: bool,
}

impl Part {
    fn new(t: Arc<Transfer>) -> Self {
        Part {
            t,
            index: [0; 8],
            index_got: 0,
            at: 0,
            left: 0,
            ended: false,
        }
    }

    fn data(&mut self, mut b: &[u8]) -> Result<()> {
        while !b.is_empty() {
            if self.left == 0 {
                let take = (8 - self.index_got).min(b.len());
                self.index[self.index_got..self.index_got + take].copy_from_slice(&b[..take]);
                self.index_got += take;
                b = &b[take..];
                if self.index_got < 8 {
                    return Ok(());
                }
                self.index_got = 0;
                let i = u64::from_le_bytes(self.index);
                self.left = self.t.take(i)?;
                self.at = i << self.t.chunk_log2;
                continue;
            }
            let take = (self.left as usize).min(b.len());
            write_all_at(&self.t.file, &b[..take], self.at).map_err(|e| format!("write: {e}"))?;
            self.at += take as u64;
            self.left -= take as u64;
            b = &b[take..];
            if self.left == 0 {
                self.t.written()?;
            }
        }
        Ok(())
    }

    /// The stream ended: only between records.
    fn end(&mut self) -> Result<()> {
        if self.left != 0 || self.index_got != 0 {
            return Err("stream ended inside a chunk".into());
        }
        self.ended = true;
        self.t.stream_ended(true);
        Ok(())
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        if !self.ended {
            self.t.stream_ended(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kin-transfer-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn record(i: u64, data: &[u8]) -> Vec<u8> {
        let mut v = i.to_le_bytes().to_vec();
        v.extend_from_slice(data);
        v
    }

    /// Two streams, chunks out of order and split across reads anywhere, make the file.
    #[test]
    fn chunks_from_two_streams_make_the_file() {
        let d = dir("ok");
        let file: Vec<u8> = (0..(5 << 16) + 123).map(|i| (i * 7 % 251) as u8).collect();
        let c = 1usize << 16;
        let chunk = |i: usize| &file[i * c..((i + 1) * c).min(file.len())];
        let (peer, id) = ([1; 32], [2; 16]);
        let a = Transfer::join(&d, peer, id, "f.bin", file.len() as u64, 16).unwrap();
        let b = Transfer::join(&d, peer, id, "f.bin", file.len() as u64, 16).unwrap();
        let (mut pa, mut pb) = (Part::new(a), Part::new(b));
        let sa: Vec<u8> = [
            record(3, chunk(3)),
            record(0, chunk(0)),
            record(5, chunk(5)),
        ]
        .concat();
        let sb: Vec<u8> = [
            record(1, chunk(1)),
            record(4, chunk(4)),
            record(2, chunk(2)),
        ]
        .concat();
        for (x, y) in sa.chunks(1000).zip(sb.chunks(777)) {
            pa.data(x).unwrap();
            pb.data(y).unwrap();
        }
        for y in sb.chunks(777).skip(sa.chunks(1000).count()) {
            pb.data(y).unwrap();
        }
        pa.end().unwrap();
        pb.end().unwrap();
        assert_eq!(std::fs::read(d.join("f.bin")).unwrap(), file);
        assert!(!d.join("f.bin.part").exists());
        drop((pa, pb));
        assert!(transfers().lock().unwrap().get(&(peer, id)).is_none());
    }

    /// A chunk sent twice, out of range, a mismatched header or a stream cut inside a chunk
    /// fails the transfer and leaves no `.part` file.
    #[test]
    fn bad_streams_fail_the_transfer() {
        let d = dir("bad");
        let (peer, id) = ([3; 32], [4; 16]);
        let a = Transfer::join(&d, peer, id, "g.bin", 3 << 16, 16).unwrap();
        assert!(Transfer::join(&d, peer, id, "g.bin", 4 << 16, 16).is_err());
        assert!(Transfer::join(&d, [9; 32], id, "g.bin", 3 << 16, 40).is_err());
        let mut p = Part::new(a);
        p.data(&record(0, &[0; 1 << 16])).unwrap();
        assert!(p.data(&record(0, &[0; 4])).is_err());
        assert!(p.data(&record(3, &[])).is_err());
        assert!(d.join("g.bin.part").exists());
        let b = Transfer::join(&d, peer, id, "g.bin", 3 << 16, 16).unwrap();
        let mut q = Part::new(b);
        q.data(&record(1, &[0; 100])).unwrap();
        assert!(q.end().is_err());
        drop((p, q));
        assert!(!d.join("g.bin.part").exists());
        assert!(Transfer::join(&d, peer, id, "g.bin", 3 << 16, 16).is_ok());
    }

    #[test]
    fn page_buf_is_page_aligned() {
        for len in [2, 4096, 65_536, 1 << 20] {
            let mut b = PageBuf::new(len);
            assert_eq!(b.len(), len);
            assert_eq!((b.as_ptr() as usize) % 4096, 0);
            b[0] = 0xaa;
            b[len - 1] = 0x55;
            assert_eq!((b[0], b[len - 1]), (0xaa, 0x55));
        }
    }
}

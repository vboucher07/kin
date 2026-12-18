//! What mpv's stream callbacks (`mpv::Mpv::add_protocol`) read from, without any FFI:
//!
//! * [`SeekReader`]: a seekable file of known size over a [`RangeSource`] ("give me the bytes
//!   from offset X on"), used for `kintv.files`. A seek drops the current body and the next read
//!   opens a new one at the new offset; short forward seeks just read ahead.
//! * [`LiveQueue`] / [`LiveReader`]: complete messages pushed in order by the live receiver,
//!   read as one byte stream that blocks for data. Not seekable.
//!
//! Every reader can be cancelled from another thread ([`CbStream::canceller`]): mpv does that
//! when the user stops or switches files while a read blocks.

use std::collections::VecDeque;
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// A byte source for mpv.
pub trait CbStream: Send {
    /// Reads up to `buf.len()` bytes; 0 at the end. Blocks for data.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    /// Moves to absolute position `pos`; only called when [`Self::seekable`].
    fn seek(&mut self, _pos: u64) -> io::Result<u64> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Total size if known.
    fn size(&self) -> Option<u64> {
        None
    }
    fn seekable(&self) -> bool {
        false
    }
    /// A function that makes a blocked or future `read` fail promptly.
    fn canceller(&self) -> Box<dyn Fn() + Send + Sync>;
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "cancelled")
}

/// Shared cancel flag.
pub type Cancel = Arc<AtomicBool>;

/// Opens reads of a remote file at any offset.
pub trait RangeSource: Send {
    type Body: Read + Send;
    /// The file's total size and its bytes from `offset` to the end. The body's reads should
    /// wake up regularly (timeouts) and fail with `Interrupted` once `cancel` is set.
    fn open(&self, offset: u64, cancel: &Cancel) -> io::Result<(u64, Self::Body)>;
}

/// Forward seeks up to this far keep the current body and skip ahead by reading.
pub const SKIP_AHEAD: u64 = 512 * 1024;

/// A seekable reader over a [`RangeSource`].
#[derive(Debug)]
pub struct SeekReader<S: RangeSource> {
    src: S,
    size: u64,
    pos: u64,
    body: Option<S::Body>,
    cancel: Cancel,
    /// Bodies opened so far (for tests and stats).
    pub opens: u64,
}

impl<S: RangeSource> SeekReader<S> {
    /// Opens the source at offset 0 (so errors and the size are known up front).
    pub fn new(src: S) -> io::Result<Self> {
        let cancel = Cancel::default();
        let (size, body) = src.open(0, &cancel)?;
        Ok(SeekReader {
            src,
            size,
            pos: 0,
            body: Some(body),
            cancel,
            opens: 1,
        })
    }

    fn reopen(&mut self) -> io::Result<()> {
        let (size, body) = self.src.open(self.pos, &self.cancel)?;
        self.size = size;
        self.body = Some(body);
        self.opens += 1;
        Ok(())
    }
}

impl<S: RangeSource> CbStream for SeekReader<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        if self.pos >= self.size || buf.is_empty() {
            return Ok(0);
        }
        // One retry with a fresh body if the old one ends or breaks before the file does.
        for attempt in 0..2 {
            if self.body.is_none() {
                self.reopen()?;
            }
            let body = self.body.as_mut().expect("opened above");
            let want = buf
                .len()
                .min(usize::try_from(self.size - self.pos).unwrap_or(usize::MAX));
            match body.read(&mut buf[..want]) {
                Ok(n) if n > 0 => {
                    self.pos += n as u64;
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(e),
                Err(e) if attempt == 1 => return Err(e),
                _ => self.body = None,
            }
        }
        Ok(0)
    }

    fn seek(&mut self, pos: u64) -> io::Result<u64> {
        if pos > self.size {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if pos > self.pos && pos - self.pos <= SKIP_AHEAD && self.body.is_some() {
            let mut skip = vec![0u8; 64 * 1024];
            while self.pos < pos {
                let n = (pos - self.pos).min(skip.len() as u64) as usize;
                if self.read(&mut skip[..n])? == 0 {
                    break;
                }
            }
            if self.pos == pos {
                return Ok(pos);
            }
        }
        if pos != self.pos {
            self.body = None;
            self.pos = pos;
        }
        Ok(pos)
    }

    fn size(&self) -> Option<u64> {
        Some(self.size)
    }

    fn seekable(&self) -> bool {
        true
    }

    fn canceller(&self) -> Box<dyn Fn() + Send + Sync> {
        let c = self.cancel.clone();
        Box::new(move || c.store(true, Ordering::Relaxed))
    }
}

/// Wraps a body whose reads time out regularly (`TimedOut`/`WouldBlock`) so that it retries
/// until data comes, `cancel` is set (`Interrupted`), or `stall` passes without data.
#[derive(Debug)]
pub struct Patient<R> {
    pub inner: R,
    pub cancel: Cancel,
    pub stall: Duration,
    pub tick: Duration,
}

impl<R: Read> Read for Patient<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut waited = Duration::ZERO;
        loop {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(cancelled());
            }
            match self.inner.read(buf) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    waited += self.tick;
                    if waited >= self.stall {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "no data"));
                    }
                }
                r => return r,
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Live
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
struct LiveState {
    msgs: VecDeque<Vec<u8>>,
    bytes: usize,
    /// No more messages will come (the session ended).
    closed: bool,
    /// The reader gave up (mpv cancelled or closed it).
    cancelled: bool,
    /// Messages dropped because the reader fell behind.
    overflow: u64,
}

/// Messages from the live receiver, waiting for mpv.
#[derive(Debug, Default)]
pub struct LiveQueue {
    st: Mutex<LiveState>,
    cv: Condvar,
    cap: usize,
}

impl LiveQueue {
    /// A queue holding at most `cap` bytes; beyond that the oldest messages are dropped.
    pub fn new(cap: usize) -> Arc<LiveQueue> {
        Arc::new(LiveQueue {
            cap,
            ..LiveQueue::default()
        })
    }

    /// Appends a message. Returns false once the reader is gone (stop receiving).
    pub fn push(&self, data: Vec<u8>) -> bool {
        let mut st = lock(&self.st);
        if st.cancelled {
            return false;
        }
        st.bytes += data.len();
        st.msgs.push_back(data);
        while st.bytes > self.cap && st.msgs.len() > 1 {
            let old = st.msgs.pop_front().expect("len > 1");
            st.bytes -= old.len();
            st.overflow += 1;
        }
        self.cv.notify_all();
        true
    }

    /// No more messages: the reader returns 0 once it has read what is queued.
    pub fn close(&self) {
        lock(&self.st).closed = true;
        self.cv.notify_all();
    }

    /// Makes the reader fail now and later pushes return false.
    pub fn cancel(&self) {
        lock(&self.st).cancelled = true;
        self.cv.notify_all();
    }

    /// Messages dropped because the reader fell behind.
    pub fn overflow(&self) -> u64 {
        lock(&self.st).overflow
    }

    /// A reader of this queue.
    pub fn reader(self: &Arc<Self>) -> LiveReader {
        LiveReader {
            q: self.clone(),
            cur: Vec::new(),
            off: 0,
        }
    }
}

/// Reads a [`LiveQueue`] as one byte stream.
#[derive(Debug)]
pub struct LiveReader {
    q: Arc<LiveQueue>,
    cur: Vec<u8>,
    off: usize,
}

impl CbStream for LiveReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.off == self.cur.len() {
            let mut st = lock(&self.q.st);
            loop {
                if st.cancelled {
                    return Err(cancelled());
                }
                if let Some(m) = st.msgs.pop_front() {
                    st.bytes -= m.len();
                    self.cur = m;
                    self.off = 0;
                    break;
                }
                if st.closed {
                    return Ok(0);
                }
                st = self.q.cv.wait(st).unwrap_or_else(PoisonError::into_inner);
            }
        }
        let n = buf.len().min(self.cur.len() - self.off);
        buf[..n].copy_from_slice(&self.cur[self.off..self.off + n]);
        self.off += n;
        Ok(n)
    }

    fn canceller(&self) -> Box<dyn Fn() + Send + Sync> {
        let q = self.q.clone();
        Box::new(move || q.cancel())
    }
}

impl Drop for LiveReader {
    fn drop(&mut self) {
        self.q.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::thread;

    fn data(len: usize) -> Arc<Vec<u8>> {
        Arc::new((0..len).map(|i| (i * 7 % 251) as u8).collect())
    }

    /// A fake remote file: bodies hand out `chunk` bytes per read, optionally end early after
    /// `cut` bytes (a broken stream) and count how many were opened.
    #[derive(Clone)]
    struct Fake {
        data: Arc<Vec<u8>>,
        chunk: usize,
        cut: Option<usize>,
        opens: Arc<AtomicU64>,
        fail: bool,
    }

    struct FakeBody {
        data: Arc<Vec<u8>>,
        pos: usize,
        end: usize,
        chunk: usize,
        cancel: Cancel,
    }

    impl Read for FakeBody {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(cancelled());
            }
            let n = buf.len().min(self.chunk).min(self.end - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    impl RangeSource for Fake {
        type Body = FakeBody;
        fn open(&self, offset: u64, cancel: &Cancel) -> io::Result<(u64, FakeBody)> {
            if self.fail {
                return Err(io::ErrorKind::NotFound.into());
            }
            self.opens.fetch_add(1, Ordering::Relaxed);
            let pos = offset as usize;
            let end = self
                .cut
                .map_or(self.data.len(), |c| (pos + c).min(self.data.len()));
            Ok((
                self.data.len() as u64,
                FakeBody {
                    data: self.data.clone(),
                    pos,
                    end,
                    chunk: self.chunk,
                    cancel: cancel.clone(),
                },
            ))
        }
    }

    fn fake(len: usize, chunk: usize, cut: Option<usize>) -> Fake {
        Fake {
            data: data(len),
            chunk,
            cut,
            opens: Arc::default(),
            fail: false,
        }
    }

    fn read_all(r: &mut impl CbStream) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 10_000];
        loop {
            let n = r.read(&mut buf).unwrap();
            if n == 0 {
                return out;
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    #[test]
    fn sequential_read_uses_one_body() {
        let f = fake(1_000_000, 4096, None);
        let mut r = SeekReader::new(f.clone()).unwrap();
        assert_eq!(r.size(), Some(1_000_000));
        assert!(r.seekable());
        assert_eq!(read_all(&mut r), *f.data);
        assert_eq!(f.opens.load(Ordering::Relaxed), 1);
        assert_eq!(r.read(&mut [0u8; 10]).unwrap(), 0);
    }

    #[test]
    fn seeks_reopen_or_skip_ahead() {
        let f = fake(4_000_000, 65536, None);
        let mut r = SeekReader::new(f.clone()).unwrap();
        let mut b = [0u8; 1000];
        // Far seek forward: new body at the offset.
        assert_eq!(r.seek(3_000_000).unwrap(), 3_000_000);
        r.read(&mut b).unwrap();
        assert_eq!(b[..], f.data[3_000_000..3_001_000]);
        assert_eq!(f.opens.load(Ordering::Relaxed), 2);
        // Short forward seek: same body.
        r.seek(3_100_000).unwrap();
        let n = r.read(&mut b).unwrap();
        assert_eq!(b[..n], f.data[3_100_000..3_100_000 + n]);
        assert_eq!(f.opens.load(Ordering::Relaxed), 2);
        // Backward seek: new body.
        r.seek(10).unwrap();
        let n = r.read(&mut b).unwrap();
        assert_eq!(b[..n], f.data[10..10 + n]);
        assert_eq!(f.opens.load(Ordering::Relaxed), 3);
        assert_eq!(r.pos, 10 + n as u64);
        // Seeking to the end gives EOF; past the end is an error.
        r.seek(4_000_000).unwrap();
        assert_eq!(r.read(&mut b).unwrap(), 0);
        assert!(r.seek(4_000_001).is_err());
    }

    #[test]
    fn broken_bodies_are_reopened() {
        // Every body ends after 100_000 bytes: the reader reopens where it stopped.
        let f = fake(1_000_000, 30_000, Some(100_000));
        let mut r = SeekReader::new(f.clone()).unwrap();
        assert_eq!(read_all(&mut r), *f.data);
        assert_eq!(f.opens.load(Ordering::Relaxed), 10);
    }

    #[test]
    fn open_errors_and_cancel() {
        let mut f = fake(10, 10, None);
        f.fail = true;
        assert!(SeekReader::new(f).is_err());
        let f = fake(1000, 10, None);
        let mut r = SeekReader::new(f).unwrap();
        let cancel = r.canceller();
        cancel();
        assert_eq!(
            r.read(&mut [0u8; 4]).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    fn patient_retries_timeouts_until_cancel() {
        struct Slow(u32);
        impl Read for Slow {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0 > 0 {
                    self.0 -= 1;
                    return Err(io::ErrorKind::TimedOut.into());
                }
                buf[0] = 9;
                Ok(1)
            }
        }
        let mut p = Patient {
            inner: Slow(3),
            cancel: Cancel::default(),
            stall: Duration::from_secs(10),
            tick: Duration::from_secs(1),
        };
        let mut b = [0u8; 4];
        assert_eq!(p.read(&mut b).unwrap(), 1);
        p.inner.0 = 20;
        assert_eq!(p.read(&mut b).unwrap_err().kind(), io::ErrorKind::TimedOut);
        p.inner.0 = 1;
        p.cancel.store(true, Ordering::Relaxed);
        assert_eq!(
            p.read(&mut b).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    fn live_reader_blocks_for_messages_in_order() {
        let q = LiveQueue::new(1 << 20);
        let mut r = q.reader();
        assert!(!r.seekable());
        assert_eq!(r.size(), None);
        let q2 = q.clone();
        let t = thread::spawn(move || {
            for i in 0..50u8 {
                thread::sleep(Duration::from_millis(1));
                assert!(q2.push(vec![i; 1 + i as usize]));
            }
            q2.close();
        });
        let got = read_all(&mut r);
        t.join().unwrap();
        let want: Vec<u8> = (0..50u8)
            .flat_map(|i| std::iter::repeat_n(i, 1 + i as usize))
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn live_overflow_drops_oldest_and_cancel_wakes() {
        let q = LiveQueue::new(100);
        for i in 0..10u8 {
            q.push(vec![i; 30]);
        }
        assert_eq!(q.overflow(), 7);
        assert_eq!(lock(&q.st).bytes, 90);
        let mut r = q.reader();
        let mut b = [0u8; 30];
        assert_eq!(r.read(&mut b).unwrap(), 30);
        assert_eq!(b[0], 7);
        // A blocked read is woken by the canceller; pushes then fail.
        let mut r2 = LiveQueue::new(100).reader();
        let cancel = r2.canceller();
        let t = thread::spawn(move || r2.read(&mut [0u8; 8]).unwrap_err().kind());
        thread::sleep(Duration::from_millis(50));
        cancel();
        assert_eq!(t.join().unwrap(), io::ErrorKind::Interrupted);
        drop(r);
        assert!(!q.push(vec![1]));
    }
}

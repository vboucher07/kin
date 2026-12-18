//! A chunked byte FIFO that stages stream data between an application thread and a driver
//! thread. Chunks are fixed-size boxes reused through a small pool, so a steady transfer
//! allocates nothing and never touches fresh pages.

use std::collections::VecDeque;

/// Bytes per chunk (below glibc's mmap threshold, so even unpooled chunks are cheap).
const CHUNK: usize = 64 * 1024;
/// Spare chunks kept for reuse.
const POOL: usize = 16;

#[derive(Debug)]
struct Chunk {
    buf: Box<[u8]>,
    start: usize,
    end: usize,
}

/// See the module docs.
#[derive(Debug, Default)]
pub(crate) struct ByteQueue {
    chunks: VecDeque<Chunk>,
    pool: Vec<Box<[u8]>>,
    len: usize,
}

impl ByteQueue {
    /// Bytes queued.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn new_chunk(&mut self) -> Chunk {
        let buf = self
            .pool
            .pop()
            .unwrap_or_else(|| vec![0u8; CHUNK].into_boxed_slice());
        Chunk {
            buf,
            start: 0,
            end: 0,
        }
    }

    fn recycle(&mut self, c: Chunk) {
        if self.pool.len() < POOL {
            self.pool.push(c.buf);
        }
    }

    /// Appends all of `data`.
    pub(crate) fn push(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let n = self.fill_with(data.len(), |spare| {
                spare.copy_from_slice(&data[..spare.len()]);
                spare.len()
            });
            data = &data[n..];
        }
    }

    /// Lets `f` write up to `max` bytes into free space at the tail (one contiguous region,
    /// possibly shorter than `max`) and appends the `n` bytes it reports. Returns `n`.
    pub(crate) fn fill_with(&mut self, max: usize, f: impl FnOnce(&mut [u8]) -> usize) -> usize {
        if max == 0 {
            return 0;
        }
        if self.chunks.back().is_none_or(|c| c.end == c.buf.len()) {
            let c = self.new_chunk();
            self.chunks.push_back(c);
        }
        let Some(c) = self.chunks.back_mut() else {
            return 0;
        };
        let room = (c.buf.len() - c.end).min(max);
        let n = f(&mut c.buf[c.end..c.end + room]).min(room);
        c.end += n;
        self.len += n;
        if c.end == c.start
            && let Some(c) = self.chunks.pop_back()
        {
            self.recycle(c);
        }
        n
    }

    /// The first contiguous run of queued bytes (empty if the queue is).
    pub(crate) fn front(&self) -> &[u8] {
        self.chunks
            .front()
            .map_or(&[][..], |c| &c.buf[c.start..c.end])
    }

    /// Drops the first `n` bytes (at most `len`).
    pub(crate) fn consume(&mut self, mut n: usize) {
        n = n.min(self.len);
        self.len -= n;
        while n > 0 {
            let Some(c) = self.chunks.front_mut() else {
                break;
            };
            let take = (c.end - c.start).min(n);
            c.start += take;
            n -= take;
            if c.start == c.end
                && let Some(c) = self.chunks.pop_front()
            {
                self.recycle(c);
            }
        }
    }

    /// Moves up to `out.len()` bytes out of the queue; returns how many.
    pub(crate) fn pop_into(&mut self, out: &mut [u8]) -> usize {
        let mut n = 0;
        while n < out.len() {
            let f = self.front();
            if f.is_empty() {
                break;
            }
            let k = f.len().min(out.len() - n);
            out[n..n + k].copy_from_slice(&f[..k]);
            self.consume(k);
            n += k;
        }
        n
    }

    /// Empties the queue (keeping chunks for reuse).
    pub(crate) fn clear(&mut self) {
        while let Some(c) = self.chunks.pop_front() {
            self.recycle(c);
        }
        self.len = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fifo_across_chunks() {
        let mut q = ByteQueue::default();
        let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7) as u8).collect();
        q.push(&data[..100]);
        q.push(&data[100..]);
        assert_eq!(q.len(), data.len());
        let mut out = vec![0u8; data.len()];
        let mut got = 0;
        // Mixed consumers: front/consume and pop_into.
        let f = q.front().len().min(1000);
        out[..f].copy_from_slice(&q.front()[..f]);
        q.consume(f);
        got += f;
        while got < data.len() {
            let n = q.pop_into(&mut out[got..(got + 70_000).min(data.len())]);
            assert!(n > 0);
            got += n;
        }
        assert!(q.is_empty());
        assert_eq!(out, data);
    }

    #[test]
    fn fill_with_partial() {
        let mut q = ByteQueue::default();
        assert_eq!(q.fill_with(10, |b| b.len()), 10);
        assert_eq!(q.fill_with(10, |_| 0), 0);
        assert_eq!(q.len(), 10);
        q.clear();
        assert!(q.is_empty());
        assert_eq!(q.front(), &[] as &[u8]);
    }
}

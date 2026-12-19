//! Caller-provided byte storage and the ring-buffer helpers built on it.

use super::ranges::RangeStore;

/// Byte storage the caller hands to a [`Transport`](super::Transport).
///
/// - **Fixed** storage (`[u8; N]`, `&mut [u8]`, `Box<[u8]>`): its length is set by the caller
///   and never changes. Every stream slot owns its buffers for the transport's lifetime. For
///   MCUs: no allocation, nothing to go wrong at run time.
/// - **Resizable** storage (`Vec<u8>`, feature `alloc`): the transport sizes each stream's
///   buffers to what it needs when it needs it, within a per-session byte budget, and frees
///   them with the slot. Slots are then cheap, so a PC transport can have hundreds.
///
/// The per-stream range sets follow the storage: fixed arrays of `R` ranges for fixed
/// storage, [`VecRanges`](super::VecRanges) for `Vec`.
pub trait Storage: AsRef<[u8]> + AsMut<[u8]> {
    /// Range-set store of up to `R` ranges used next to this storage.
    type Ranges<const R: usize>: RangeStore;
    /// The transport may resize this storage ([`Storage::resize_ring`]).
    const RESIZABLE: bool = false;
    /// Replaces the contents with a ring of `cap` bytes that keeps the bytes at absolute
    /// offsets `from..to` (at most the old and the new capacity) at their ring positions.
    /// Only called when [`Storage::RESIZABLE`].
    fn resize_ring(&mut self, from: u64, to: u64, cap: usize) {
        let _ = (from, to, cap);
    }
}

impl<const N: usize> Storage for [u8; N] {
    type Ranges<const R: usize> = [(u64, u64); R];
}

impl Storage for &mut [u8] {
    type Ranges<const R: usize> = [(u64, u64); R];
}

#[cfg(feature = "alloc")]
impl Storage for alloc::boxed::Box<[u8]> {
    type Ranges<const R: usize> = [(u64, u64); R];
}

#[cfg(feature = "alloc")]
impl Storage for alloc::vec::Vec<u8> {
    type Ranges<const R: usize> = super::ranges::VecRanges<R>;
    const RESIZABLE: bool = true;
    fn resize_ring(&mut self, from: u64, to: u64, cap: usize) {
        if cap == 0 {
            *self = alloc::vec::Vec::new();
            return;
        }
        // `vec![0; n]` comes from calloc: pages a stream never touches cost no RAM.
        let mut v = alloc::vec![0u8; cap];
        let live = (to.saturating_sub(from) as usize).min(cap);
        let (a, b) = ring_slices(self, from, live);
        ring_write(&mut v, from, a);
        ring_write(&mut v, from + a.len() as u64, b);
        *self = v;
    }
}

/// Copies `data` into ring `buf` at absolute stream offset `off` (position `off % len`).
pub(crate) fn ring_write(buf: &mut [u8], off: u64, data: &[u8]) {
    let cap = buf.len();
    if cap == 0 || data.len() > cap {
        return;
    }
    let i = (off % cap as u64) as usize;
    let first = data.len().min(cap - i);
    let (a, b) = data.split_at(first);
    buf[i..i + first].copy_from_slice(a);
    buf[..b.len()].copy_from_slice(b);
}

/// The ring bytes at absolute offset `off`, `len` long, as (up to) two slices.
pub(crate) fn ring_slices(buf: &[u8], off: u64, len: usize) -> (&[u8], &[u8]) {
    let cap = buf.len();
    if cap == 0 || len > cap {
        return (&[], &[]);
    }
    let i = (off % cap as u64) as usize;
    let first = len.min(cap - i);
    (&buf[i..i + first], &buf[..len - first])
}

/// Copies ring bytes at `off` into `out` (all of it).
pub(crate) fn ring_read(buf: &[u8], off: u64, out: &mut [u8]) {
    let (a, b) = ring_slices(buf, off, out.len());
    if a.len() + b.len() == out.len() {
        out[..a.len()].copy_from_slice(a);
        out[a.len()..].copy_from_slice(b);
    }
}

/// A FIFO of whole messages (datagrams) in a byte ring: each entry is a 2-byte little-endian
/// length followed by the data. Bounded by the storage size; never allocates.
#[derive(Debug)]
pub(crate) struct MsgQueue<B> {
    buf: B,
    head: u64,
    tail: u64,
}

impl<B: Storage> MsgQueue<B> {
    pub(crate) fn new(buf: B) -> Self {
        MsgQueue {
            buf,
            head: 0,
            tail: 0,
        }
    }

    fn cap(&self) -> u64 {
        self.buf.as_ref().len() as u64
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    /// Largest message the queue could ever hold.
    pub(crate) fn max_msg(&self) -> usize {
        (self.cap().saturating_sub(2) as usize).min(u16::MAX as usize)
    }

    /// Appends `data`; `false` if it doesn't fit right now.
    pub(crate) fn push(&mut self, data: &[u8]) -> bool {
        let need = data.len() as u64 + 2;
        if data.len() > self.max_msg() || self.tail - self.head + need > self.cap() {
            return false;
        }
        let len = (data.len() as u16).to_le_bytes();
        ring_write(self.buf.as_mut(), self.tail, &len);
        ring_write(self.buf.as_mut(), self.tail + 2, data);
        self.tail += need;
        true
    }

    /// Length of the oldest message.
    pub(crate) fn front_len(&self) -> Option<usize> {
        if self.is_empty() {
            return None;
        }
        let mut len = [0u8; 2];
        ring_read(self.buf.as_ref(), self.head, &mut len);
        Some(u16::from_le_bytes(len) as usize)
    }

    /// The oldest message as (up to) two slices.
    pub(crate) fn front(&self) -> Option<(&[u8], &[u8])> {
        let len = self.front_len()?;
        Some(ring_slices(self.buf.as_ref(), self.head + 2, len))
    }

    pub(crate) fn pop(&mut self) {
        if let Some(len) = self.front_len() {
            self.head += len as u64 + 2;
        }
    }
}

/// Per-entry header of a [`DgramQueue`]: length (u16 LE), flags (u8: urgency in bits 0–2,
/// [`DG_DEAD`] = already sent or dropped), deadline (u64 LE µs, `u64::MAX` = none).
const DG_HDR: u64 = 11;
/// Flag bit: the entry is a tombstone (sent or expired), skipped and reclaimed at the head.
const DG_DEAD: u8 = 0x80;

/// One queued outgoing datagram, as found by [`DgramQueue::best`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct DgramEntry {
    /// Absolute ring offset of the entry's header.
    pub(crate) at: u64,
    /// Data length.
    pub(crate) len: usize,
    /// Urgency 0–7.
    pub(crate) urgency: u8,
}

/// The outgoing datagram queue: like [`MsgQueue`], but each entry also carries an urgency and
/// an optional deadline, and entries can leave out of order. A sent or expired entry becomes
/// a tombstone in place; tombstones are reclaimed once they reach the head, so the ring stays a
/// plain FIFO of bytes. Finding the most urgent entry is O(1) when no live entry has a deadline
/// and the oldest one is among the most urgent (bulk traffic: a tunnel can keep hundreds
/// queued); otherwise a linear scan.
#[derive(Debug)]
pub(crate) struct DgramQueue<B> {
    buf: B,
    head: u64,
    tail: u64,
    /// Live entries per urgency.
    live: [u32; 8],
    /// Live entries with a deadline.
    deadlined: u32,
}

impl<B: Storage> DgramQueue<B> {
    pub(crate) fn new(buf: B) -> Self {
        DgramQueue {
            buf,
            head: 0,
            tail: 0,
            live: [0; 8],
            deadlined: 0,
        }
    }

    /// Drops every queued datagram.
    pub(crate) fn clear(&mut self) {
        self.head = self.tail;
        self.live = [0; 8];
        self.deadlined = 0;
    }

    fn cap(&self) -> u64 {
        self.buf.as_ref().len() as u64
    }

    /// No live entry is queued (tombstones never stay at the head).
    pub(crate) fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    /// Largest datagram the queue could ever hold.
    pub(crate) fn max_msg(&self) -> usize {
        (self.cap().saturating_sub(DG_HDR) as usize).min(u16::MAX as usize)
    }

    fn header(&self, at: u64) -> (usize, u8, u64) {
        let mut h = [0u8; DG_HDR as usize];
        ring_read(self.buf.as_ref(), at, &mut h);
        let len = u16::from_le_bytes([h[0], h[1]]) as usize;
        let mut d = [0u8; 8];
        d.copy_from_slice(&h[3..]);
        (len, h[2], u64::from_le_bytes(d))
    }

    /// Appends a datagram; `false` if it doesn't fit right now. `deadline` is in µs.
    pub(crate) fn push(&mut self, data: &[u8], urgency: u8, deadline: Option<u64>) -> bool {
        let need = data.len() as u64 + DG_HDR;
        if data.len() > self.max_msg() || self.tail - self.head + need > self.cap() {
            return false;
        }
        let mut h = [0u8; DG_HDR as usize];
        h[..2].copy_from_slice(&(data.len() as u16).to_le_bytes());
        h[2] = urgency & 7;
        h[3..].copy_from_slice(&deadline.unwrap_or(u64::MAX).to_le_bytes());
        ring_write(self.buf.as_mut(), self.tail, &h);
        ring_write(self.buf.as_mut(), self.tail + DG_HDR, data);
        self.tail += need;
        self.live[usize::from(urgency & 7)] += 1;
        if deadline.is_some_and(|d| d != u64::MAX) {
            self.deadlined += 1;
        }
        true
    }

    /// The most urgent live entry (the oldest among equals). Entries whose deadline is at or
    /// before `now_us` are dropped on the way; the second value counts them.
    pub(crate) fn best(&mut self, now_us: u64) -> (Option<DgramEntry>, u64) {
        // Fast path: nothing can expire, and the head (always live) is the oldest entry of the
        // most urgent class present.
        if self.deadlined == 0 && self.head < self.tail {
            let (len, flags, _) = self.header(self.head);
            let urgency = flags & 7;
            if self.live[..usize::from(urgency)].iter().all(|&n| n == 0) {
                return (
                    Some(DgramEntry {
                        at: self.head,
                        len,
                        urgency,
                    }),
                    0,
                );
            }
        }
        let (mut best, mut expired): (Option<DgramEntry>, u64) = (None, 0);
        let mut at = self.head;
        while at < self.tail {
            let (len, flags, deadline) = self.header(at);
            if flags & DG_DEAD == 0 {
                if deadline <= now_us {
                    self.kill(at);
                    expired += 1;
                } else if best.is_none_or(|b| flags & 7 < b.urgency) {
                    best = Some(DgramEntry {
                        at,
                        len,
                        urgency: flags & 7,
                    });
                }
            }
            at += DG_HDR + len as u64;
        }
        self.trim();
        (best, expired)
    }

    /// An entry's data as (up to) two slices.
    pub(crate) fn data(&self, e: &DgramEntry) -> (&[u8], &[u8]) {
        ring_slices(self.buf.as_ref(), e.at + DG_HDR, e.len)
    }

    /// Marks the entry at `at` sent (or dropped) and reclaims tombstones at the head.
    pub(crate) fn remove(&mut self, at: u64) {
        self.kill(at);
        self.trim();
    }

    fn kill(&mut self, at: u64) {
        let (_, flags, deadline) = self.header(at);
        if flags & DG_DEAD != 0 {
            return;
        }
        self.live[usize::from(flags & 7)] -= 1;
        if deadline != u64::MAX {
            self.deadlined -= 1;
        }
        ring_write(self.buf.as_mut(), at + 2, &[flags | DG_DEAD]);
    }

    fn trim(&mut self) {
        while self.head < self.tail {
            let (len, flags, _) = self.header(self.head);
            if flags & DG_DEAD == 0 {
                break;
            }
            self.head += DG_HDR + len as u64;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// The most urgent live entry by a full scan, for comparison with `best`'s fast path.
    fn scan(q: &DgramQueue<Vec<u8>>) -> Option<(u64, u8)> {
        let mut at = q.head;
        let mut best: Option<(u64, u8)> = None;
        while at < q.tail {
            let (len, flags, _) = q.header(at);
            if flags & DG_DEAD == 0 && best.is_none_or(|(_, u)| flags & 7 < u) {
                best = Some((at, flags & 7));
            }
            at += DG_HDR + len as u64;
        }
        best
    }

    #[test]
    fn dgram_best_fast_path_matches_scan() {
        let mut q = DgramQueue::new(alloc::vec![0u8; 4096]);
        let mut x: u32 = 12345;
        let mut rnd = |n: u32| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x % n
        };
        for _ in 0..20_000 {
            match rnd(4) {
                0 | 1 => {
                    let urgency = if rnd(4) == 0 { rnd(8) as u8 } else { 3 };
                    let deadline = (rnd(10) == 0).then(|| 1_000_000 + u64::from(rnd(100)));
                    let len = rnd(200) as usize;
                    let _ = q.push(&alloc::vec![7u8; len][..], urgency, deadline);
                }
                _ => {
                    let want = scan(&q);
                    let (got, expired) = q.best(0);
                    assert_eq!(expired, 0);
                    assert_eq!(got.map(|e| (e.at, e.urgency)), want);
                    if let Some(e) = got {
                        q.remove(e.at);
                    }
                }
            }
            let live: u32 = q.live.iter().sum();
            let mut n = 0;
            let mut at = q.head;
            while at < q.tail {
                let (len, flags, _) = q.header(at);
                n += u32::from(flags & DG_DEAD == 0);
                at += DG_HDR + len as u64;
            }
            assert_eq!(live, n);
        }
        q.clear();
        assert_eq!((q.live, q.deadlined), ([0; 8], 0));
    }
}

//! `kin pipe` message header, playout ordering, receive statistics and clock offset estimation.
//!
//! # Header (18 bytes, little-endian)
//! ```text
//! 0..4   sequence         u32   per-sender message counter (wraps)
//! 4..10  timestamp_us     u48   sender clock in microseconds (wraps after ~8.9 years)
//! 10..12 flags            u16   bit 0 = keyframe; other bits reserved (zero)
//! 12..14 deadline_ms      u16   deadline of non-keyframes, ms after their timestamp (0 = none)
//! 14..16 key_deadline_ms  u16   deadline of keyframes, ms after their timestamp (0 = none)
//! 16..18 since_key        u16   frames since the latest keyframe (0 = this one is a keyframe;
//!                               0xFFFF = none yet, or 65535 or more)
//! ```
//!
//! # How the receiver knows a missing frame's deadline
//! The receiver delivers frames strictly in sequence order. When frame `n` is missing but a later
//! frame `m` has arrived, it holds `m` (and everything after it) until `n` arrives or `n`'s
//! deadline passes, then skips `n` ([`Playout`]). `n`'s deadline is reconstructed from the
//! frames around it, all in the sender's clock:
//! - its timestamp is interpolated between the last frame delivered or skipped before it
//!   (`p`) and `m`: `ts_p + (ts_m - ts_p) * (n - p) / (m - p)` (frames are cut at a steady
//!   rate; without a `p`, `ts_m` is used);
//! - its deadline offset comes from `m`'s header: `key_deadline_ms` when `m`'s `since_key`
//!   says `n` is the latest keyframe, otherwise `deadline_ms` (assuming at most one keyframe
//!   per gap), and the larger of the two when `since_key` is saturated;
//! - the result is converted to the local clock with the probe-based clock offset (local =
//!   sender − offset); before the first probe answer it is taken relative to `m`'s arrival
//!   (as if `m` had no transit delay, so the wait errs on the long side by one one-way delay).
//!
//! The sender stops sending a frame at that same deadline, so waiting longer would not help.
//!
//! # Clock offset
//! NTP-style from ping samples `(t1, t2, t3, t4)`: t1 = local send, t2 = peer receive, t3 = peer
//! send, t4 = local receive. `offset = ((t2 - t1) + (t3 - t4)) / 2` is "peer clock minus local
//! clock"; `rtt = (t4 - t1) - (t3 - t2)`. The sample with the minimum RTT in a sliding window wins.

use std::collections::{BTreeMap, VecDeque};

/// Header length in bytes.
pub const HEADER_LEN: usize = 18;
/// Flag bit: the message starts with (or contains) a keyframe.
pub const FLAG_KEYFRAME: u16 = 1;
/// `since_key` value meaning "no keyframe yet, or too long ago to count".
pub const SINCE_KEY_UNKNOWN: u16 = u16::MAX;
const TS_MASK: u64 = (1 << 48) - 1;

/// Decoded message header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Message sequence number.
    pub seq: u32,
    /// Sender timestamp in microseconds (48 bits used).
    pub timestamp_us: u64,
    /// Bit flags describing the message.
    pub flags: u16,
    /// Deadline of non-keyframes in ms after their timestamp (0 = none).
    pub deadline_ms: u16,
    /// Deadline of keyframes in ms after their timestamp (0 = none).
    pub key_deadline_ms: u16,
    /// Frames since the latest keyframe (0 = this one; [`SINCE_KEY_UNKNOWN`]).
    pub since_key: u16,
}

impl Header {
    /// Checks whether the message carries a keyframe.
    pub fn keyframe(&self) -> bool {
        self.flags & FLAG_KEYFRAME != 0
    }

    /// This frame's own deadline offset in ms (0 = none).
    pub fn own_deadline_ms(&self) -> u16 {
        if self.keyframe() {
            self.key_deadline_ms
        } else {
            self.deadline_ms
        }
    }

    /// Encode; the timestamp is truncated to 48 bits.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut o = [0u8; HEADER_LEN];
        o[0..4].copy_from_slice(&self.seq.to_le_bytes());
        o[4..10].copy_from_slice(&(self.timestamp_us & TS_MASK).to_le_bytes()[..6]);
        o[10..12].copy_from_slice(&self.flags.to_le_bytes());
        o[12..14].copy_from_slice(&self.deadline_ms.to_le_bytes());
        o[14..16].copy_from_slice(&self.key_deadline_ms.to_le_bytes());
        o[16..18].copy_from_slice(&self.since_key.to_le_bytes());
        o
    }

    /// Decode from the start of `buf`; `None` if shorter than [`HEADER_LEN`].
    pub fn decode(buf: &[u8]) -> Option<Header> {
        if buf.len() < HEADER_LEN {
            return None;
        }
        let mut ts = [0u8; 8];
        ts[..6].copy_from_slice(&buf[4..10]);
        let u16_at = |i: usize| u16::from_le_bytes([buf[i], buf[i + 1]]);
        Some(Header {
            seq: u32::from_le_bytes(buf[0..4].try_into().ok()?),
            timestamp_us: u64::from_le_bytes(ts),
            flags: u16_at(10),
            deadline_ms: u16_at(12),
            key_deadline_ms: u16_at(14),
            since_key: u16_at(16),
        })
    }
}

/// What [`Playout::push`] did with a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pushed {
    /// Queued for delivery (possibly right away).
    Queued,
    /// Its sequence number was already delivered or skipped.
    Late,
    /// Same sequence number as one already waiting.
    Duplicate,
    /// No valid header.
    Invalid,
}

/// What [`Playout::pop`] returns.
#[derive(Debug, PartialEq, Eq)]
pub enum Popped {
    /// The next frame in order (header + payload, as received).
    Frame(Header, Vec<u8>),
    /// Sequence number `seq` was given up on (its deadline passed).
    Skipped(u32),
}

#[derive(Debug)]
struct Held {
    header: Header,
    data: Vec<u8>,
    /// Local arrival time, µs.
    arrived_us: u64,
}

/// Strict in-order playout that waits for a missing frame until its deadline (module docs).
///
/// Sans-I/O: the caller passes the local time and the current clock offset ("sender clock
/// minus local clock", µs, `None` while unknown) into every call.
#[derive(Debug, Default)]
pub struct Playout {
    /// Extended (non-wrapping) sequence number of the next frame to deliver.
    next: u64,
    /// Sender timestamp of the frame before `next` (delivered or skipped), if any.
    prev_ts: Option<u64>,
    held: BTreeMap<u64, Held>,
}

impl Playout {
    /// Creates an empty playout buffer.
    pub fn new() -> Playout {
        Playout::default()
    }

    /// Frames waiting (received, not yet delivered).
    pub fn held(&self) -> usize {
        self.held.len()
    }

    fn extend(&self, seq: u32) -> Option<u64> {
        let ahead = seq.wrapping_sub(self.next as u32);
        (ahead < 1 << 31).then(|| self.next + u64::from(ahead))
    }

    /// Adds a received message (header + payload) that arrived at local time `now_us`.
    pub fn push(&mut self, data: Vec<u8>, now_us: u64) -> Pushed {
        let Some(header) = Header::decode(&data) else {
            return Pushed::Invalid;
        };
        let Some(ext) = self.extend(header.seq) else {
            return Pushed::Late;
        };
        if self.held.contains_key(&ext) {
            return Pushed::Duplicate;
        }
        self.held.insert(
            ext,
            Held {
                header,
                data,
                arrived_us: now_us,
            },
        );
        Pushed::Queued
    }

    /// Local time (µs) at which the missing frame `next` is given up, if one is being waited
    /// for (a later frame is held). `None` when nothing is waiting or the frame has no deadline.
    pub fn give_up_at(&self, offset_us: Option<i64>) -> Option<u64> {
        let (&m, held) = self.held.first_key_value()?;
        if m == self.next {
            return None;
        }
        let h = &held.header;
        let n = self.next;
        let ts_m = h.timestamp_us as i64;
        let ts_n = match self.prev_ts {
            Some(p) => {
                let p = p as i64;
                // p is frame n - 1: n is one of the m - n + 1 steps from p to m.
                p + (ts_m - p) / (m - n + 1) as i64
            }
            None => ts_m,
        };
        let is_key = if h.since_key == SINCE_KEY_UNKNOWN {
            None
        } else {
            let last_key = m.checked_sub(u64::from(h.since_key));
            match last_key {
                Some(k) if n == k => Some(true),
                // n before it: assume at most one keyframe per gap.
                Some(_) => Some(false),
                None => None,
            }
        };
        let dl_ms = match is_key {
            Some(true) => h.key_deadline_ms,
            Some(false) => h.deadline_ms,
            None if h.deadline_ms == 0 || h.key_deadline_ms == 0 => 0,
            None => h.deadline_ms.max(h.key_deadline_ms),
        };
        if dl_ms == 0 {
            return None;
        }
        let deadline_peer = ts_n + i64::from(dl_ms) * 1000;
        let local = match offset_us {
            Some(off) => deadline_peer - off,
            None => held.arrived_us as i64 + (deadline_peer - ts_m),
        };
        Some(local.max(0) as u64)
    }

    /// The next frame in order, or a skipped sequence number once the missing frame's deadline
    /// has passed at `now_us`; `None` while waiting (or empty). Call until `None`.
    pub fn pop(&mut self, now_us: u64, offset_us: Option<i64>) -> Option<Popped> {
        let (&m, _) = self.held.first_key_value()?;
        if m == self.next {
            let h = self.held.remove(&m)?;
            self.next += 1;
            self.prev_ts = Some(h.header.timestamp_us);
            return Some(Popped::Frame(h.header, h.data));
        }
        let at = self.give_up_at(offset_us)?;
        if now_us < at {
            return None;
        }
        Some(self.skip())
    }

    /// Gives up on the missing frame `next` now (e.g. when the session ends).
    fn skip(&mut self) -> Popped {
        let n = self.next;
        if let Some(p) = self.prev_ts {
            let m = self
                .held
                .first_key_value()
                .map(|(&k, h)| (k, h.header.timestamp_us));
            if let Some((m, ts_m)) = m {
                let p = p as i64;
                self.prev_ts = Some((p + (ts_m as i64 - p) / (m - n + 1) as i64) as u64);
            }
        }
        self.next += 1;
        Popped::Skipped(n as u32)
    }

    /// Everything still held, in order, with skips for the gaps (at the end of a session).
    pub fn drain(&mut self) -> Option<Popped> {
        let (&m, _) = self.held.first_key_value()?;
        if m == self.next {
            return self.pop(0, None);
        }
        Some(self.skip())
    }
}

const SUB: u32 = 5;
const SUBN: u64 = 1 << SUB;
const MAX_BITS: u32 = 40;
const BUCKETS: usize = (SUBN as usize) * (MAX_BITS - SUB + 2) as usize;

/// Fixed-memory log-linear histogram (about 3% relative error) of microsecond values.
#[derive(Debug, Clone)]
pub struct Histogram {
    counts: Vec<u32>,
    total: u64,
}

impl Default for Histogram {
    fn default() -> Self {
        Histogram {
            counts: vec![0; BUCKETS],
            total: 0,
        }
    }
}

impl Histogram {
    fn index(v: u64) -> usize {
        let v = v.min((1u64 << MAX_BITS) - 1);
        if v < SUBN {
            return v as usize;
        }
        let b = 63 - v.leading_zeros();
        let sub = (v >> (b - SUB)) & (SUBN - 1);
        (SUBN as usize) + ((b - SUB) as usize) * (SUBN as usize) + sub as usize
    }

    fn value(idx: usize) -> u64 {
        if idx < SUBN as usize {
            return idx as u64;
        }
        let k = (idx - SUBN as usize) / SUBN as usize;
        let sub = ((idx - SUBN as usize) % SUBN as usize) as u64;
        (SUBN + sub) << k
    }

    /// Adds a sample to the histogram.
    pub fn record(&mut self, v: u64) {
        let i = Self::index(v);
        self.counts[i] = self.counts[i].saturating_add(1);
        self.total += 1;
    }

    /// Number of recorded samples.
    pub fn count(&self) -> u64 {
        self.total
    }

    /// Value at quantile `q` in `[0,1]` (bucket lower bound); `None` when empty.
    pub fn quantile(&self, q: f64) -> Option<u64> {
        if self.total == 0 {
            return None;
        }
        let rank = ((q.clamp(0.0, 1.0) * self.total as f64).ceil() as u64).max(1);
        let mut seen = 0u64;
        for (i, &c) in self.counts.iter().enumerate() {
            seen += c as u64;
            if seen >= rank {
                return Some(Self::value(i));
            }
        }
        None
    }
}

/// Receive-side statistics.
#[derive(Debug, Clone, Default)]
pub struct Stats {
    received: u64,
    dropped: u64,
    bytes: u64,
    next_seq: Option<u32>,
    first_us: Option<u64>,
    last_us: u64,
    delay: Histogram,
}

impl Stats {
    /// Starts a receiver with zero counters.
    pub fn new() -> Stats {
        Stats::default()
    }

    /// Record a received message. `delay_us` is the one-way delay estimate (negative values,
    /// from clock error, are clamped to 0). Sequence gaps count as dropped; late or duplicate
    /// sequence numbers do not change the drop count. `now_us` is the local time.
    pub fn on_receive(&mut self, seq: u32, delay_us: i64, bytes: usize, now_us: u64) {
        if let Some(exp) = self.next_seq {
            let gap = seq.wrapping_sub(exp);
            // A "gap" in the upper half of the u32 space is a reordered/late message.
            if gap != 0 && gap < 1 << 31 {
                self.dropped += gap as u64;
            }
            if gap < 1 << 31 {
                self.next_seq = Some(seq.wrapping_add(1));
            }
        } else {
            self.next_seq = Some(seq.wrapping_add(1));
        }
        self.received += 1;
        self.bytes += bytes as u64;
        self.first_us.get_or_insert(now_us);
        self.last_us = now_us;
        self.delay.record(delay_us.max(0) as u64);
    }

    /// Count messages dropped for other reasons (deadline expiry, stream reset).
    pub fn add_dropped(&mut self, n: u64) {
        self.dropped += n;
    }

    /// Number of messages received.
    pub fn received(&self) -> u64 {
        self.received
    }
    /// Number of messages counted as lost.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
    /// Number of payload bytes received.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// One-way delay quantile in microseconds, `q` in `[0,1]`.
    pub fn delay_quantile_us(&self, q: f64) -> Option<u64> {
        self.delay.quantile(q)
    }

    /// Average throughput in bits per second between the first and last received message.
    pub fn throughput_bps(&self) -> f64 {
        match self.first_us {
            Some(f) if self.last_us > f => self.bytes as f64 * 8e6 / (self.last_us - f) as f64,
            _ => 0.0,
        }
    }

    /// One-line summary, e.g. `rx 100 drop 2 (2.0%) | delay p50 12.0ms p95 20.1ms p99 31.0ms | 3.20 Mbit/s`.
    pub fn summary(&self) -> String {
        let total = self.received + self.dropped;
        let pct = if total == 0 {
            0.0
        } else {
            self.dropped as f64 * 100.0 / total as f64
        };
        let q = |p: f64| match self.delay.quantile(p) {
            Some(v) => format!("{:.1}ms", v as f64 / 1000.0),
            None => "-".to_string(),
        };
        format!(
            "rx {} drop {} ({:.1}%) | delay p50 {} p95 {} p99 {} | {:.2} Mbit/s",
            self.received,
            self.dropped,
            pct,
            q(0.50),
            q(0.95),
            q(0.99),
            self.throughput_bps() / 1e6
        )
    }
}

/// Clock offset estimator keeping the minimum-RTT sample of a sliding window.
#[derive(Debug, Clone)]
pub struct ClockOffset {
    window: usize,
    samples: VecDeque<(i64, i64)>, // (rtt, offset)
}

impl ClockOffset {
    /// Creates a clock estimator with the given sample window.
    pub fn new(window: usize) -> ClockOffset {
        ClockOffset {
            window: window.max(1),
            samples: VecDeque::new(),
        }
    }

    /// Add a ping sample (all microseconds). Returns false (and ignores it) when the timestamps
    /// are inconsistent (negative RTT).
    pub fn add(&mut self, t1: i64, t2: i64, t3: i64, t4: i64) -> bool {
        let rtt = (t4 - t1) - (t3 - t2);
        if rtt < 0 {
            return false;
        }
        let offset = ((t2 - t1) + (t3 - t4)).div_euclid(2);
        if self.samples.len() == self.window {
            self.samples.pop_front();
        }
        self.samples.push_back((rtt, offset));
        true
    }

    fn best(&self) -> Option<(i64, i64)> {
        self.samples.iter().copied().min_by_key(|s| s.0)
    }

    /// Estimated "peer clock minus local clock" in microseconds.
    pub fn offset_us(&self) -> Option<i64> {
        self.best().map(|s| s.1)
    }

    /// Shortest round trip in the window, in microseconds.
    pub fn min_rtt_us(&self) -> Option<i64> {
        self.best().map(|s| s.0)
    }

    /// One-way delay of a message stamped `peer_send_us` by the peer and received at local time
    /// `local_recv_us`. Without an estimate the offset is taken as 0.
    pub fn one_way_delay_us(&self, peer_send_us: u64, local_recv_us: u64) -> i64 {
        local_recv_us as i64 - (peer_send_us as i64 - self.offset_us().unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h = Header {
            seq: 0xdead_beef,
            timestamp_us: 0x0123_4567_89ab,
            flags: FLAG_KEYFRAME,
            deadline_ms: 200,
            key_deadline_ms: 600,
            since_key: 0,
        };
        let e = h.encode();
        assert_eq!(e[0..4], [0xef, 0xbe, 0xad, 0xde]);
        assert_eq!(e[4..10], [0xab, 0x89, 0x67, 0x45, 0x23, 0x01]);
        assert_eq!(e[10..], [1, 0, 200, 0, 0x58, 2, 0, 0]);
        let d = Header::decode(&e).unwrap();
        assert_eq!(d, h);
        assert!(d.keyframe());
        assert_eq!(d.own_deadline_ms(), 600);
    }

    #[test]
    fn header_truncation_and_short() {
        let h = Header {
            seq: 1,
            timestamp_us: (1 << 48) + 5,
            ..frame(0, 0, false, 0)
        };
        let d = Header::decode(&h.encode()).unwrap();
        assert_eq!(d.timestamp_us, 5);
        assert!(!d.keyframe());
        assert_eq!(d.own_deadline_ms(), 200);
        assert!(Header::decode(&[0; HEADER_LEN - 1]).is_none());
        // Extra trailing payload is fine.
        assert!(Header::decode(&[0; 40]).is_some());
    }

    /// Frame `seq` stamped `seq * 10 ms`, deadlines 200/600 ms.
    fn frame(seq: u32, _: u8, key: bool, since_key: u16) -> Header {
        Header {
            seq,
            timestamp_us: u64::from(seq) * 10_000,
            flags: if key { FLAG_KEYFRAME } else { 0 },
            deadline_ms: 200,
            key_deadline_ms: 600,
            since_key,
        }
    }

    fn msg(h: Header) -> Vec<u8> {
        let mut m = h.encode().to_vec();
        m.extend_from_slice(&h.seq.to_le_bytes());
        m
    }

    fn seqs(p: &mut Playout, now: u64, off: Option<i64>) -> Vec<i64> {
        let mut v = Vec::new();
        while let Some(x) = p.pop(now, off) {
            v.push(match x {
                Popped::Frame(h, d) => {
                    assert_eq!(d[HEADER_LEN..], h.seq.to_le_bytes());
                    i64::from(h.seq)
                }
                Popped::Skipped(s) => -i64::from(s),
            });
        }
        v
    }

    #[test]
    fn playout_waits_for_gap_until_its_deadline() {
        // Sender clock = local + 1 s.
        let off = Some(1_000_000);
        let mut p = Playout::new();
        assert_eq!(p.push(msg(frame(0, 0, true, 0)), 0), Pushed::Queued);
        assert_eq!(p.push(msg(frame(1, 0, false, 1)), 0), Pushed::Queued);
        assert_eq!(seqs(&mut p, 0, off), [0, 1]);
        // 2 is missing, 3 and 4 arrive: held.
        p.push(msg(frame(3, 0, false, 3)), 0);
        p.push(msg(frame(4, 0, false, 4)), 0);
        assert_eq!(p.held(), 2);
        // Frame 2: timestamp 20 ms (interpolated 10..30), deadline 220 ms sender = -780 ms local.
        let at = p.give_up_at(off).unwrap();
        assert_eq!(at, 0); // clamped: already past
        let off = Some(-1_000_000); // sender = local - 1 s: deadline at local 1.22 s
        assert_eq!(p.give_up_at(off), Some(1_220_000));
        assert_eq!(seqs(&mut p, 1_219_999, off), Vec::<i64>::new());
        // It arrives in time: delivered in order.
        assert_eq!(
            p.push(msg(frame(2, 0, false, 2)), 1_219_999),
            Pushed::Queued
        );
        assert_eq!(seqs(&mut p, 1_219_999, off), [2, 3, 4]);
        // 5 missing, 6 held; 5 is given up at its deadline and arrives late.
        p.push(msg(frame(6, 0, false, 6)), 0);
        assert_eq!(seqs(&mut p, 1_249_999, off), Vec::<i64>::new());
        assert_eq!(seqs(&mut p, 1_250_000, off), [-5, 6]);
        assert_eq!(p.push(msg(frame(5, 0, false, 5)), 0), Pushed::Late);
        assert_eq!(p.push(msg(frame(6, 0, false, 6)), 0), Pushed::Late);
        p.push(msg(frame(8, 0, false, 8)), 0);
        assert_eq!(p.push(msg(frame(8, 0, false, 8)), 0), Pushed::Duplicate);
        assert_eq!(p.push(b"short".to_vec(), 0), Pushed::Invalid);
        assert_eq!(p.drain(), Some(Popped::Skipped(7)));
        assert!(matches!(p.drain(), Some(Popped::Frame(h, _)) if h.seq == 8));
        assert_eq!(p.drain(), None);
    }

    #[test]
    fn playout_keyframe_deadline_and_unknown_offset() {
        let mut p = Playout::new();
        p.push(msg(frame(0, 0, false, SINCE_KEY_UNKNOWN)), 0);
        assert_eq!(seqs(&mut p, 0, None), [0]);
        // 1 missing; 2 says the latest keyframe was 1 frame ago, i.e. 1: wait 600 ms.
        // No clock offset: relative to 2's arrival at local 5 s (2 stamped 20 ms, 1 ~10 ms).
        p.push(msg(frame(2, 0, false, 1)), 5_000_000);
        assert_eq!(p.give_up_at(None), Some(5_000_000 - 10_000 + 600_000));
        // 2 is itself the keyframe: 1 is an ordinary frame.
        let mut q = Playout::new();
        q.push(msg(frame(0, 0, false, SINCE_KEY_UNKNOWN)), 0);
        seqs(&mut q, 0, None);
        q.push(msg(frame(2, 0, true, 0)), 5_000_000);
        assert_eq!(q.give_up_at(None), Some(5_000_000 - 10_000 + 200_000));
        // Unknown (since_key saturated): the longer deadline.
        let mut r = Playout::new();
        r.push(msg(frame(3, 0, false, SINCE_KEY_UNKNOWN)), 0);
        // Gap at the start (0..2 missing, no previous timestamp): ts of 3 is used.
        assert_eq!(r.give_up_at(Some(0)), Some(30_000 + 600_000));
        // No deadlines at all: wait forever.
        let mut z = Playout::new();
        z.push(
            msg(Header {
                deadline_ms: 0,
                key_deadline_ms: 0,
                ..frame(1, 0, false, 1)
            }),
            0,
        );
        assert_eq!(z.give_up_at(Some(0)), None);
        assert_eq!(z.pop(u64::MAX, Some(0)), None);
    }

    #[test]
    fn playout_sequence_wrap() {
        let mut p = Playout::new();
        p.next = u64::from(u32::MAX);
        p.push(msg(frame(u32::MAX, 0, false, 5)), 0);
        p.push(msg(frame(0, 0, false, 6)), 0);
        assert_eq!(seqs(&mut p, 0, None), [i64::from(u32::MAX), 0]);
    }

    #[test]
    fn histogram_small_exact_and_relative_error() {
        let mut h = Histogram::default();
        assert_eq!(h.quantile(0.5), None);
        for v in 0..10 {
            h.record(v);
        }
        assert_eq!(h.quantile(0.5), Some(4));
        assert_eq!(h.quantile(1.0), Some(9));
        assert_eq!(h.quantile(0.0), Some(0));
        for v in [100u64, 1_000, 12_345, 1_000_000, 123_456_789] {
            let mut h = Histogram::default();
            h.record(v);
            let q = h.quantile(0.5).unwrap();
            assert!(q <= v && (v - q) as f64 <= v as f64 * 0.04, "{v} -> {q}");
        }
        // Huge values clamp instead of panicking.
        let mut h = Histogram::default();
        h.record(u64::MAX);
        assert!(h.quantile(0.5).unwrap() > 1 << 38);
    }

    #[test]
    fn stats_percentiles_and_drops() {
        let mut s = Stats::new();
        assert!(s.summary().contains("rx 0 drop 0 (0.0%)"));
        assert_eq!(s.throughput_bps(), 0.0);
        for i in 0..100u32 {
            // Skip seq 50 and 51.
            let seq = if i >= 50 { i + 2 } else { i };
            s.on_receive(
                seq,
                (i as i64 + 1) * 10,
                1000,
                1_000_000 + i as u64 * 10_000,
            );
        }
        assert_eq!(s.received(), 100);
        assert_eq!(s.dropped(), 2);
        let p50 = s.delay_quantile_us(0.5).unwrap();
        assert!((480..=520).contains(&p50), "{p50}");
        let p99 = s.delay_quantile_us(0.99).unwrap();
        assert!((940..=1000).contains(&p99), "{p99}");
        // 100 kB over 0.99 s.
        assert!((s.throughput_bps() - 808_081.0).abs() < 10.0);
        s.add_dropped(3);
        assert_eq!(s.dropped(), 5);
        let sum = s.summary();
        assert!(sum.starts_with("rx 100 drop 5 (4.8%)"), "{sum}");
        assert!(sum.contains("Mbit/s") && !sum.contains('\n'));
    }

    #[test]
    fn stats_reorder_wrap_and_negative_delay() {
        let mut s = Stats::new();
        s.on_receive(u32::MAX - 1, -500, 10, 0);
        s.on_receive(u32::MAX, 5, 10, 1);
        s.on_receive(0, 5, 10, 2); // wrap, no drop
        assert_eq!(s.dropped(), 0);
        s.on_receive(3, 5, 10, 3); // gap of 2 (1, 2)
        assert_eq!(s.dropped(), 2);
        s.on_receive(1, 5, 10, 4); // late: ignored for drops
        s.on_receive(4, 5, 10, 5); // continues from 3
        assert_eq!(s.dropped(), 2);
        assert_eq!(s.received(), 6);
        assert_eq!(s.delay_quantile_us(0.0), Some(0));
    }

    #[test]
    fn clock_offset_basic() {
        // Peer clock is 1_000_000 us ahead; one-way latency 5 ms each way.
        let mut c = ClockOffset::new(8);
        assert_eq!(c.offset_us(), None);
        assert!(c.add(0, 1_005_000, 1_005_100, 10_100));
        assert_eq!(c.offset_us(), Some(1_000_000));
        assert_eq!(c.min_rtt_us(), Some(10_000));
        // delay of a message sent by peer at peer time 1_100_000, received locally at 105_000
        assert_eq!(c.one_way_delay_us(1_100_000, 105_000), 5_000);
    }

    #[test]
    fn clock_offset_min_rtt_wins_and_window_slides() {
        let mut c = ClockOffset::new(2);
        // Asymmetric, high RTT sample: wrong offset.
        c.add(0, 40_000, 40_000, 50_000); // rtt 50ms, offset 15ms
        c.add(100_000, 105_000, 105_000, 110_000); // rtt 10ms, offset 0
        assert_eq!(c.offset_us(), Some(0));
        assert_eq!(c.min_rtt_us(), Some(10_000));
        // Two more high-RTT samples push the good one out.
        c.add(0, 40_000, 40_000, 50_000);
        c.add(0, 40_000, 40_000, 60_000);
        assert_eq!(c.min_rtt_us(), Some(50_000));
        assert_eq!(c.offset_us(), Some(15_000));
    }

    #[test]
    fn clock_offset_rejects_bad_sample() {
        let mut c = ClockOffset::new(4);
        assert!(!c.add(100, 0, 1000, 200)); // server holds longer than total elapsed
        assert_eq!(c.offset_us(), None);
        assert_eq!(c.one_way_delay_us(10, 30), 20);
        // Negative offsets floor correctly.
        assert!(c.add(0, -5_001, -5_001, 0));
        assert_eq!(c.offset_us(), Some(-5_001));
    }
}

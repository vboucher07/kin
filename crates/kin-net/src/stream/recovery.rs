//! RFC 9002 building blocks: the RTT estimator, NewReno, the sent-packet table, and per-packet
//! delivery-rate sampling (draft-cheng-iccrg-delivery-rate-estimation) for BBR.

use crate::time::Instant;

/// Stream bytes carried by one sent packet, in "send coordinates": stream offsets, where the
/// FIN occupies one virtual byte at the final size. Losing or acking a packet acts on these.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Chunk {
    pub(crate) stream: u64,
    pub(crate) start: u64,
    pub(crate) end: u64,
}

/// Stream frames recorded per packet. A packet with more is cut short.
pub(crate) const MAX_CHUNKS: usize = 4;

/// One sent packet.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Sent {
    pub(crate) pn: u64,
    pub(crate) time: Instant,
    /// Payload bytes.
    pub(crate) size: u32,
    /// Ack-eliciting; such packets count as in flight (RFC 9002 §2).
    pub(crate) in_flight: bool,
    /// Carried MAX_DATA / MAX_STREAM_DATA: re-send them if lost.
    pub(crate) fc: bool,
    /// Still awaiting an ACK or a loss verdict (false = tombstone).
    pub(crate) live: bool,
    /// Declared lost while the largest acknowledged was `pn + ghost_gap` (0: not lost). Such a
    /// tombstone (a *ghost*) stays in the ring for a while so an ACK that covers it after all
    /// is recognised as a spurious loss, for every lost packet (RACK-style per-packet
    /// reordering).
    pub(crate) ghost_gap: u32,
    /// Largest acknowledged in the ACK frame this packet carried, if any.
    pub(crate) ack_largest: Option<u64>,
    /// With an ACK frame: how many late packets the receiver had recorded when writing it
    /// (it reported them all), wrapping.
    pub(crate) ack_late_seq: u32,
    pub(crate) chunks: [Chunk; MAX_CHUNKS],
    pub(crate) n_chunks: u8,
    /// Delivery-rate state when sent: [`Delivery::delivered`] then.
    pub(crate) delivered: u64,
    /// [`Delivery::delivered_time`] when sent.
    pub(crate) delivered_time: Instant,
    /// [`Delivery::first_sent_time`] when sent.
    pub(crate) first_sent_time: Instant,
    /// [`Delivery::lost`] when sent.
    pub(crate) lost: u64,
    /// Bytes in flight right after sending this packet (including it).
    pub(crate) tx_in_flight: u64,
    /// Sent while the sender was application-limited.
    pub(crate) app_limited: bool,
    /// The path it went out on: its ACK or loss counts there.
    pub(crate) path: u8,
}

impl Sent {
    pub(crate) const fn new(pn: u64, time: Instant) -> Self {
        Sent {
            pn,
            time,
            size: 0,
            in_flight: false,
            fc: false,
            live: true,
            ghost_gap: 0,
            ack_largest: None,
            ack_late_seq: 0,
            chunks: [Chunk {
                stream: 0,
                start: 0,
                end: 0,
            }; MAX_CHUNKS],
            n_chunks: 0,
            delivered: 0,
            delivered_time: time,
            first_sent_time: time,
            lost: 0,
            tx_in_flight: 0,
            app_limited: false,
            path: 0,
        }
    }

    pub(crate) fn chunks(&self) -> &[Chunk] {
        &self.chunks[..self.n_chunks as usize]
    }
}

/// Sent packets in packet-number order, in a fixed ring of `P` entries. Acked or lost entries
/// become tombstones and are reclaimed once they reach the head.
#[derive(Debug)]
pub(crate) struct SentRing<const P: usize> {
    e: [Sent; P],
    head: usize,
    len: usize,
}

impl<const P: usize> SentRing<P> {
    pub(crate) const fn new() -> Self {
        SentRing {
            e: [Sent::new(0, Instant(0)); P],
            head: 0,
            len: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn is_full(&self) -> bool {
        self.len == P
    }

    fn idx(&self, i: usize) -> usize {
        (self.head + i) % P
    }

    pub(crate) fn get(&self, i: usize) -> Sent {
        self.e[self.idx(i)]
    }

    /// Moves entry `i` to path `path`.
    pub(crate) fn set_path(&mut self, i: usize, path: u8) {
        let k = self.idx(i);
        self.e[k].path = path;
    }

    pub(crate) fn kill(&mut self, i: usize) {
        let k = self.idx(i);
        self.e[k].live = false;
    }

    /// Like [`Self::kill`] for a packet declared lost when `largest_acked` was the largest
    /// acknowledged: it stays as a ghost (see [`Sent::ghost_gap`]).
    pub(crate) fn kill_lost(&mut self, i: usize, largest_acked: u64) {
        let k = self.idx(i);
        let e = &mut self.e[k];
        e.live = false;
        e.ghost_gap = largest_acked
            .saturating_sub(e.pn)
            .clamp(1, u64::from(u32::MAX)) as u32;
    }

    /// Forgets that entry `i` was a ghost (it was acknowledged after all).
    pub(crate) fn unghost(&mut self, i: usize) {
        let k = self.idx(i);
        self.e[k].ghost_gap = 0;
    }

    /// Appends; `false` if full. Packet numbers must increase.
    pub(crate) fn push(&mut self, s: Sent) -> bool {
        if self.is_full() {
            return false;
        }
        let k = self.idx(self.len);
        self.e[k] = s;
        self.len += 1;
        true
    }

    /// Index of the first entry with `pn >= x`.
    pub(crate) fn lower_bound(&self, x: u64) -> usize {
        let (mut lo, mut hi) = (0, self.len);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if self.get(mid).pn < x {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// Removes every tombstone and every record of a packet that isn't in flight (pure ACKs),
    /// keeping the order. Those records only serve to prune the received-packet ranges once
    /// the peer acknowledges our ACK; a peer that sends nothing ack-eliciting never does, so
    /// without this they would fill the ring and block sending. Dropping them only delays
    /// that pruning (range sets are bounded anyway). O(P), called only when the ring is full.
    pub(crate) fn purge_not_in_flight(&mut self) {
        let mut kept = 0;
        for i in 0..self.len {
            let s = self.get(i);
            if s.live && s.in_flight {
                let k = self.idx(kept);
                self.e[k] = s;
                kept += 1;
            }
        }
        self.len = kept;
    }

    /// Drops tombstones at the head; ghosts only once sent before `ghost_cutoff`, or while the
    /// ring is ¾ full, so they never crowd out packets to send ([`Self::purge_not_in_flight`]
    /// drops them all too).
    pub(crate) fn compact(&mut self, ghost_cutoff: Instant) {
        while self.len > 0 {
            let e = &self.e[self.head];
            let keep_ghost = e.ghost_gap != 0 && e.time >= ghost_cutoff && self.len * 4 < P * 3;
            if e.live || keep_ghost {
                break;
            }
            self.head = (self.head + 1) % P;
            self.len -= 1;
        }
    }
}

/// RTT estimator, RFC 9002 §5. All values in microseconds.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Rtt {
    pub(crate) latest: u64,
    pub(crate) smoothed: u64,
    pub(crate) var: u64,
    pub(crate) min: u64,
    has_sample: bool,
}

impl Rtt {
    pub(crate) const fn new(initial_us: u64) -> Self {
        Rtt {
            latest: 0,
            smoothed: initial_us,
            var: initial_us / 2,
            min: 0,
            has_sample: false,
        }
    }

    /// Whether any sample was taken yet (else `smoothed` is the configured initial RTT).
    pub(crate) fn has_sample(&self) -> bool {
        self.has_sample
    }

    pub(crate) fn update(&mut self, latest: u64, ack_delay: u64, max_ack_delay: u64) {
        self.latest = latest;
        if !self.has_sample {
            self.has_sample = true;
            self.min = latest;
            self.smoothed = latest;
            self.var = latest / 2;
            return;
        }
        self.min = self.min.min(latest);
        let ack_delay = ack_delay.min(max_ack_delay);
        let adjusted = if latest >= self.min + ack_delay {
            latest - ack_delay
        } else {
            latest
        };
        self.var = (3 * self.var + self.smoothed.abs_diff(adjusted)) / 4;
        self.smoothed = (7 * self.smoothed + adjusted) / 8;
    }
}

/// Time in flight of every acknowledged packet, not only the largest one per ACK as [`Rtt`]
/// samples it: mean and mean deviation, µs, smoothed by 1/32 per packet.
///
/// Under per-packet jitter the largest acknowledged packet is usually one that came through
/// fast, so [`Rtt`] reads low (SRTT 4.5 ms on a path whose round trips span 0–20 ms). BBR sizes
/// its window for jitter from this instead: by Little's law, bytes in flight = rate × the
/// mean time a packet spends in flight.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Flight {
    /// Mean and mean deviation × 16 (fixed point, so 1/32 steps don't round to 0).
    mean16: u64,
    var16: u64,
    has_sample: bool,
}

impl Flight {
    pub(crate) fn sample(&mut self, us: u64) {
        let s = us.saturating_mul(16);
        if !self.has_sample {
            (self.mean16, self.var16, self.has_sample) = (s, 0, true);
            return;
        }
        let d = self.mean16.abs_diff(s);
        self.var16 = self.var16 - self.var16 / 32 + d / 32;
        self.mean16 = self.mean16 - self.mean16 / 32 + s / 32;
    }

    /// `(mean, mean deviation)`, µs, if any packet was acknowledged yet.
    pub(crate) fn get(&self) -> Option<(u64, u64)> {
        self.has_sample
            .then_some((self.mean16 / 16, self.var16 / 16))
    }
}

/// NewReno congestion control in bytes, RFC 9002 §7 (no persistent-congestion collapse, no ECN).
///
/// "In recovery" is tracked by packet number rather than send time: with a coarse platform
/// clock (an MCU may only have ms), many packets share a timestamp with the loss event.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NewReno {
    pub(crate) cwnd: u64,
    pub(crate) ssthresh: u64,
    mps: u64,
    /// Packets numbered up to this were sent before the current recovery period began.
    recovery_pn: Option<u64>,
    ca_acc: u64,
    /// (lost packet that started the current recovery period, cwnd and ssthresh before it),
    /// to undo the reduction if that loss turns out spurious.
    undo: Option<(u64, u64, u64)>,
}

impl NewReno {
    pub(crate) const fn new(mps: u64) -> Self {
        NewReno {
            cwnd: 10 * mps,
            ssthresh: u64::MAX,
            mps,
            recovery_pn: None,
            ca_acc: 0,
            undo: None,
        }
    }

    fn min_window(&self) -> u64 {
        2 * self.mps
    }

    fn in_recovery(&self, pn: u64) -> bool {
        self.recovery_pn.is_some_and(|r| pn <= r)
    }

    pub(crate) fn on_ack(&mut self, pn: u64, bytes: u64) {
        if self.in_recovery(pn) {
            return;
        }
        if self.cwnd < self.ssthresh {
            self.cwnd += bytes;
        } else {
            self.ca_acc += bytes;
            if self.ca_acc >= self.cwnd {
                self.ca_acc -= self.cwnd;
                self.cwnd += self.mps;
            }
        }
    }

    /// A loss of packet `lost_pn`; `largest_sent` marks where the recovery period starts.
    pub(crate) fn on_loss(&mut self, lost_pn: u64, largest_sent: u64) {
        if self.in_recovery(lost_pn) {
            return;
        }
        self.recovery_pn = Some(largest_sent);
        self.undo = Some((lost_pn, self.cwnd, self.ssthresh));
        self.ssthresh = (self.cwnd / 2).max(self.min_window());
        self.cwnd = self.ssthresh;
        self.ca_acc = 0;
    }

    /// Packet `pn`, declared lost, was acknowledged after all. If it started the current
    /// recovery period, the window reduction was a mistake: undo it.
    pub(crate) fn on_spurious_loss(&mut self, pn: u64) {
        if let Some((p, cwnd, ssthresh)) = self.undo
            && p == pn
        {
            self.cwnd = self.cwnd.max(cwnd);
            self.ssthresh = ssthresh;
            self.undo = None;
        }
    }

    /// Pacing rate in bytes/s: cwnd per smoothed RTT, ×2 in slow start and ×1.25 after it (as
    /// Linux does), so pacing smooths bursts without being what limits throughput.
    pub(crate) fn pacing_rate(&self, srtt_us: u64) -> u64 {
        let gain = if self.cwnd < self.ssthresh { 200 } else { 125 };
        mul_div(self.cwnd, gain * 10_000, srtt_us.max(1))
    }
}

/// `a * b / c` without intermediate overflow, saturating.
pub(crate) fn mul_div(a: u64, b: u64, c: u64) -> u64 {
    let r = u128::from(a) * u128::from(b) / u128::from(c.max(1));
    u64::try_from(r).unwrap_or(u64::MAX)
}

/// A delivery-rate sample built from one ACK frame (or one round of loss detection).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RateSample {
    /// Bytes/s, or 0 if this ACK gave no valid sample.
    pub(crate) delivery_rate: u64,
    /// Bytes delivered over the sample interval (approximates the inflight that produced it).
    pub(crate) delivered: u64,
    /// [`Delivery::delivered`] when the sample's packet was sent; `None` if nothing was acked.
    pub(crate) prior_delivered: Option<u64>,
    /// The sample's packet was sent while application-limited.
    pub(crate) is_app_limited: bool,
    /// Bytes in flight when the sample's packet was sent.
    pub(crate) tx_in_flight: u64,
    /// Bytes lost between sending the sample's packet and now.
    pub(crate) lost: u64,
    /// Bytes newly acknowledged / newly declared lost by this event.
    pub(crate) newly_acked: u64,
    pub(crate) newly_lost: u64,
    /// Total bytes delivered so far ([`Delivery::delivered`]).
    pub(crate) total_delivered: u64,
}

/// Connection-level delivery-rate state (draft-cheng-iccrg-delivery-rate-estimation).
///
/// Timestamps are the core's microsecond [`Instant`]s. A sample is only kept if its interval
/// is at least the minimum RTT, so ACK batching can't inflate it much. On a platform whose
/// clock only ticks in ms the intervals carry ±1 tick of quantization (~5% at a 20 ms RTT).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Delivery {
    /// Bytes acknowledged so far.
    pub(crate) delivered: u64,
    /// When `delivered` last changed.
    pub(crate) delivered_time: Instant,
    /// Send time of the most recently acknowledged packet.
    pub(crate) first_sent_time: Instant,
    /// Bytes declared lost so far.
    pub(crate) lost: u64,
    /// Nonzero while application-limited: the `delivered` value at which that ends.
    pub(crate) app_limited: u64,
    // The sample being built from the current ACK.
    rs: RateSample,
    /// Send and ACK intervals of the current sample, µs.
    rs_send_elapsed: u64,
    rs_ack_elapsed: u64,
}

impl Delivery {
    pub(crate) const fn new() -> Self {
        Delivery {
            delivered: 0,
            delivered_time: Instant(0),
            first_sent_time: Instant(0),
            lost: 0,
            app_limited: 0,
            rs: RateSample {
                delivery_rate: 0,
                delivered: 0,
                prior_delivered: None,
                is_app_limited: false,
                tx_in_flight: 0,
                lost: 0,
                newly_acked: 0,
                newly_lost: 0,
                total_delivered: 0,
            },
            rs_send_elapsed: 0,
            rs_ack_elapsed: 0,
        }
    }

    /// Stamps an ack-eliciting packet about to be sent; `in_flight` excludes it.
    pub(crate) fn on_sent(&mut self, p: &mut Sent, now: Instant, in_flight: u64) {
        if in_flight == 0 {
            self.first_sent_time = now;
            self.delivered_time = now;
        }
        p.delivered = self.delivered;
        p.delivered_time = self.delivered_time;
        p.first_sent_time = self.first_sent_time;
        p.lost = self.lost;
        p.app_limited = self.app_limited != 0;
        p.tx_in_flight = in_flight + u64::from(p.size);
    }

    /// The sender ran out of data with room in the window: samples taken until what is in
    /// flight now has been delivered understate the path's bandwidth.
    pub(crate) fn on_app_limited(&mut self, in_flight: u64) {
        self.app_limited = (self.delivered + in_flight).max(1);
    }

    pub(crate) fn on_acked(&mut self, p: &Sent, now: Instant) {
        self.delivered += u64::from(p.size);
        self.delivered_time = now;
        self.rs.newly_acked += u64::from(p.size);
        if self.rs.prior_delivered.is_none_or(|d| p.delivered >= d) {
            self.rs.prior_delivered = Some(p.delivered);
            self.rs.is_app_limited = p.app_limited;
            self.rs.tx_in_flight = p.tx_in_flight;
            self.rs.lost = p.lost;
            self.rs_send_elapsed = p.time.since_us(p.first_sent_time);
            self.rs_ack_elapsed = now.since_us(p.delivered_time);
            self.first_sent_time = p.time;
        }
    }

    pub(crate) fn on_lost(&mut self, p: &Sent) {
        self.lost += u64::from(p.size);
        self.rs.newly_lost += u64::from(p.size);
    }

    /// Finishes the sample of the current ACK (or loss-detection pass) and starts a new one.
    pub(crate) fn take_sample(&mut self, min_rtt_us: u64) -> RateSample {
        let mut rs = self.rs;
        self.rs = RateSample::default();
        if self.app_limited != 0 && self.delivered > self.app_limited {
            self.app_limited = 0;
        }
        rs.total_delivered = self.delivered;
        rs.lost = self.lost - rs.lost.min(self.lost);
        if let Some(prior) = rs.prior_delivered {
            rs.delivered = self.delivered - prior;
            let us = self.rs_send_elapsed.max(self.rs_ack_elapsed);
            if us >= 1 && us >= min_rtt_us {
                rs.delivery_rate = mul_div(rs.delivered, 1_000_000, us);
            }
        } else {
            rs.lost = 0;
        }
        rs
    }
}

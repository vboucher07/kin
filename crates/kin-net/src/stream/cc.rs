//! Congestion-controller selection and the pacer.
//!
//! # Pacing
//!
//! The pacer gives each ack-eliciting packet a send time. It keeps one value, `t_ns`: the
//! moment the packets paced so far have "drained" at the pacing rate. A packet may go out when
//! `t_ns <= now`, and sending `n` bytes moves `t_ns` forward by `n / rate`. After an idle spell
//! `t_ns` is first pulled up to `now - burst`, so an idle sender may emit at most `burst` worth
//! of packets back to back, never more, and over any longer span never exceeds the rate.
//!
//! `burst` is `max(2 packets, rate × Config::pacing_burst_us)`. It exists because the driver
//! can't wake up exactly on time: a Linux timer sleep overshoots by ~50–60 µs, while at
//! 1 Gbit/s a 1350-byte packet lasts 11 µs. With a 125 µs burst a late wake-up sends the
//! packets it missed in one batch (≈ 11 packets at 1 Gbit/s, also one GSO batch), instead of
//! losing the time. The old millisecond pacer released up to 1 ms (≈ 85 packets) at once.
//!
//! On fast links a packet may also go out up to one **send quantum** early: 250 µs at the
//! pacing rate, within [1, 10] packets, minus the packet itself (`Pacer::ahead_ns`). Packet by packet,
//! a paced sender at 1 Gbit/s and its receiver each woke ~500 000 times per GB (one or two
//! packets a wake), which cost 10 CPU-seconds per GB on the bench against 3.5 unpaced. In
//! quanta, packets leave in groups: one GSO send, and one GRO receive where the path keeps
//! them together. The long-run rate is unchanged; below ~43 Mbit/s the quantum is one packet.
//!
//! `t_ns` counts nanoseconds since the clock's epoch so the per-packet interval is exact
//! (a `u64` of ns lasts 584 years of uptime).

use super::bbr::{AckInfo, Bbr};
use super::recovery::{NewReno, RateSample, Sent};
use crate::time::Instant;

/// Which congestion controller a [`super::Transport`] uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CongestionControl {
    /// RFC 9002 NewReno: loss-based, halves on loss. Simple and predictable on slow links
    /// (LoRa, serial), where loss is rarely random and RTTs are long.
    NewReno,
    /// BBR (v3-style): model-based, paces at the measured bottleneck bandwidth and keeps
    /// queues short; tolerates random loss up to about 2%.
    Bbr,
}

#[derive(Debug, Clone, Copy)]
// One per session, stored inline: the core is no_std without alloc, so it can't be boxed.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Controller {
    NewReno(NewReno),
    Bbr(Bbr),
}

impl Controller {
    pub(crate) const fn new(kind: CongestionControl, mps: u64) -> Self {
        match kind {
            CongestionControl::NewReno => Controller::NewReno(NewReno::new(mps)),
            CongestionControl::Bbr => Controller::Bbr(Bbr::new(mps)),
        }
    }

    pub(crate) fn cwnd(&self) -> u64 {
        match self {
            Controller::NewReno(c) => c.cwnd,
            Controller::Bbr(c) => c.cwnd,
        }
    }

    /// Bytes per second.
    pub(crate) fn pacing_rate(&self, srtt_us: u64) -> u64 {
        match self {
            Controller::NewReno(c) => c.pacing_rate(srtt_us),
            Controller::Bbr(c) if c.pacing_rate == 0 => c.initial_pacing_rate(srtt_us),
            Controller::Bbr(c) => c.pacing_rate,
        }
    }

    /// One in-flight packet was acknowledged.
    pub(crate) fn on_packet_acked(&mut self, p: &Sent) {
        if let Controller::NewReno(c) = self {
            c.on_ack(p.pn, u64::from(p.size));
        }
    }

    /// One in-flight packet was declared lost; `lost_since` = bytes lost since it was sent,
    /// itself included.
    pub(crate) fn on_packet_lost(&mut self, now: Instant, p: &Sent, lost_since: u64) {
        if let Controller::Bbr(c) = self {
            c.on_packet_lost(
                now,
                u64::from(p.size),
                p.tx_in_flight,
                lost_since,
                p.app_limited,
            );
        }
    }

    /// The end of one loss-detection pass that found losses; `largest_lost` is the newest.
    pub(crate) fn on_congestion_event(&mut self, largest_lost: u64, largest_sent: u64) {
        if let Controller::NewReno(c) = self {
            c.on_loss(largest_lost, largest_sent);
        }
    }

    /// The end of one ACK frame's processing.
    pub(crate) fn on_ack_event(&mut self, rs: &RateSample, info: &AckInfo) {
        if let Controller::Bbr(c) = self {
            c.on_ack(rs, info);
        }
    }

    /// Packet `pn`, declared lost, was acknowledged after all.
    pub(crate) fn on_spurious_loss(&mut self, pn: u64, size: u64) {
        match self {
            Controller::NewReno(c) => c.on_spurious_loss(pn),
            Controller::Bbr(c) => c.on_spurious_loss(size),
        }
    }
}

/// Most packets in one send quantum ([`Pacer::ahead_ns`]).
const QUANTUM_MAX: u64 = 10;
/// A send quantum's length at the pacing rate. Linux sizes TCP's offload bursts at 1 ms; ours
/// is shorter because a group lost together (one GSO packet dropped whole, as netem does, or a
/// burst of Wi-Fi loss) looks like a loss spike to BBR. At 1 Gbit/s 250 µs is already the
/// 10-packet cap; at 100 Mbit/s it is 2 packets.
const QUANTUM_US: u64 = 250;

/// Per-packet pacer (see the module docs).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Pacer {
    /// When the packets paced so far have drained at the pacing rate, ns since the epoch.
    t_ns: u64,
}

impl Pacer {
    pub(crate) const fn new() -> Self {
        Pacer { t_ns: 0 }
    }

    /// The burst allowance in ns at `rate` bytes/s (see the module docs).
    fn burst_ns(rate: u64, mps: u64, burst_us: u64) -> u64 {
        let bytes = (2 * mps).max(rate.saturating_mul(burst_us) / 1_000_000);
        Self::ns_for(bytes, rate)
    }

    /// Time to send `bytes` at `rate` bytes/s, in ns (`rate` > 0).
    fn ns_for(bytes: u64, rate: u64) -> u64 {
        (u128::from(bytes) * 1_000_000_000 / u128::from(rate)).min(u128::from(u64::MAX)) as u64
    }

    /// How early a packet may go out, in ns: a send quantum of `QUANTUM_US` at the pacing
    /// rate, within [1, `QUANTUM_MAX`] packets, minus the packet itself. Packets then leave in
    /// groups (one GSO send, and one GRO receive where the path keeps them together) instead of
    /// one wake-up per packet. Links under ~43 Mbit/s (where the quantum is one packet) are
    /// paced packet by packet as before.
    fn ahead_ns(rate: u64, mps: u64) -> u64 {
        let quantum = (rate.saturating_mul(QUANTUM_US) / 1_000_000).clamp(mps, QUANTUM_MAX * mps);
        Self::ns_for(quantum - mps, rate)
    }

    /// May a packet go out at `now`? A rate of 0 means unpaced.
    pub(crate) fn can_send(&self, now: Instant, rate: u64, mps: u64) -> bool {
        rate == 0
            || self.t_ns
                <= now
                    .as_us()
                    .saturating_mul(1000)
                    .saturating_add(Self::ahead_ns(rate, mps))
    }

    /// An ack-eliciting packet of `bytes` went out at `now`.
    pub(crate) fn on_sent(&mut self, now: Instant, bytes: u64, rate: u64, mps: u64, burst_us: u64) {
        if rate == 0 {
            return;
        }
        let now_ns = now.as_us().saturating_mul(1000);
        let floor = now_ns.saturating_sub(Self::burst_ns(rate, mps, burst_us));
        self.t_ns = self
            .t_ns
            .max(floor)
            .saturating_add(Self::ns_for(bytes, rate));
    }

    /// When to wake for the next send, assuming the rate holds (may be in the past): when the
    /// next packet is due, so the wake finds a whole quantum ready ([`Self::can_send`] lets the
    /// rest of it out early). Waking as soon as the first early packet were allowed would
    /// send one packet a wake again.
    pub(crate) fn next_time(&self, rate: u64) -> Option<Instant> {
        (rate != 0).then(|| Instant::from_us(self.t_ns.div_ceil(1000)))
    }
}

#[cfg(test)]
mod tests {
    use super::Pacer;
    use crate::time::Instant;

    const MPS: u64 = 1350;
    const GBIT: u64 = 125_000_000; // bytes/s

    /// Sends greedily at every µs from `from` to `to`; returns the packets sent.
    fn drive(p: &mut Pacer, from: u64, to: u64, rate: u64) -> u64 {
        let mut n = 0;
        for us in from..to {
            let now = Instant::from_us(us);
            while p.can_send(now, rate, MPS) {
                p.on_sent(now, MPS, rate, MPS, 125);
                n += 1;
            }
        }
        n
    }

    #[test]
    fn idle_start_allows_one_burst_then_paces() {
        let mut p = Pacer::new();
        let now = Instant::from_ms(10);
        let mut burst = 0;
        while p.can_send(now, GBIT, MPS) {
            p.on_sent(now, MPS, GBIT, MPS, 125);
            burst += 1;
        }
        // 125 µs at 1 Gbit/s = 15 625 B ≈ 11.6 packets, +1 for the packet that starts at
        // t_ns = now, +9 sent early (a 10-packet quantum).
        assert_eq!(burst, 21);
        // The next wake is when the 21 packets have drained from the 125 µs burst floor:
        // 21 × 10.8 µs − 125 µs ≈ 102 µs later.
        let t = p.next_time(GBIT).unwrap();
        assert!((100..=103).contains(&t.since_us(now)), "{t:?}");
    }

    #[test]
    fn fast_links_send_in_groups_slow_links_one_by_one() {
        // A sender that wakes exactly when `next_time` says: count packets per wake.
        fn groups(rate: u64) -> (u64, u64) {
            let mut p = Pacer::new();
            let mut now = Instant::from_ms(10);
            let (mut wakes, mut sent) = (0, 0);
            while sent < 2000 {
                wakes += 1;
                while p.can_send(now, rate, MPS) {
                    p.on_sent(now, MPS, rate, MPS, 125);
                    sent += 1;
                }
                now = p.next_time(rate).unwrap().max(now.add_us(1));
            }
            (wakes, sent)
        }
        let (w, n) = groups(GBIT);
        assert!(n / w >= 9, "1 Gbit/s: {n} packets in {w} wakes");
        // 1 Mbit/s: 1 ms is 125 B, under one packet, so one packet a wake as before.
        let (w, n) = groups(125_000);
        assert!(w >= n - 3, "1 Mbit/s: {n} packets in {w} wakes");
    }

    #[test]
    fn long_run_rate_is_exact() {
        let mut p = Pacer::new();
        // 100 ms at 1 Gbit/s = 12.5 MB ≈ 9259 packets, plus the initial burst.
        let n = drive(&mut p, 0, 100_000, GBIT);
        let expect = 100_000 * GBIT / 1_000_000 / MPS;
        assert!((expect..=expect + 13).contains(&n), "{n} vs {expect}");
    }

    #[test]
    fn late_wakeup_catches_up_within_the_burst() {
        let mut p = Pacer::new();
        drive(&mut p, 0, 1000, GBIT);
        // Wake 60 µs late: the ~5.5 missed packets go out at once, but no more than the burst.
        let now = Instant::from_us(1060);
        let mut n = 0;
        while p.can_send(now, GBIT, MPS) {
            p.on_sent(now, MPS, GBIT, MPS, 125);
            n += 1;
        }
        assert!((5..=7).contains(&n), "{n}");
    }

    #[test]
    fn slow_rate_burst_is_two_packets_and_zero_rate_is_unpaced() {
        let mut p = Pacer::new();
        let now = Instant::from_ms(10_000);
        let rate = 10_000; // 80 kbit/s: 125 µs is ~1 byte, so the 2-packet floor applies
        let mut n = 0;
        while p.can_send(now, rate, MPS) {
            p.on_sent(now, MPS, rate, MPS, 125);
            n += 1;
        }
        assert_eq!(n, 3);
        assert!(Pacer::new().can_send(now, 0, MPS));
        assert_eq!(p.next_time(0), None);
    }
}

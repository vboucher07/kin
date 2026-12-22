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
//! pacing rate within [1, 10] packets below 320 Mbit/s (or on jittery/reordering paths), and up
//! to 1 ms within [1, 46] packets on calm high-rate paths (fitting in one 64 KiB UDP GSO
//! datagram), minus the packet itself (`Pacer::ahead_ns`). Packet by packet, a paced sender at
//! 1 Gbit/s and its receiver each woke ~500 000 times per GB (one or two packets a wake), which
//! cost 10 CPU-seconds per GB on the bench against 3.5 unpaced. In quanta, packets leave in
//! groups: one GSO send, and one GRO receive where the path keeps them together. The long-run
//! rate is unchanged; below ~43 Mbit/s the quantum is one packet.
//!
//! On calm high-rate paths (the 1 ms quanta), early packets only go out in the poll that
//! sent a due one (`Pacer::burst_at`). Otherwise
//! every wake-up for some other reason (an ACK arriving, a timer) would send the little
//! credit built up since the last send, so groups shrank to ~14 packets at 1 Gbit/s instead of
//! a whole quantum, and the receiver saw as many datagrams, wake-ups and ACKs.
//!
//! `t_ns` counts nanoseconds since the clock's epoch so the per-packet interval is exact
//! (a `u64` of ns lasts 584 years of uptime).

use super::bbr::{AckInfo, Bbr};
use super::recovery::{NewReno, RateSample, Sent};
use crate::time::Instant;

/// Which congestion controller a [`super::Transport`] uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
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

/// Most packets in one send quantum below [`QUANTUM_HIGH_RATE`] ([`Pacer::ahead_ns`]).
const QUANTUM_MAX: u64 = 10;
/// A send quantum's length at the pacing rate below [`QUANTUM_HIGH_RATE`]. Ours is shorter than
/// Linux TCP's 1 ms offload burst because a group lost together (one GSO packet dropped whole, as
/// netem does, or a burst of Wi-Fi loss) looks like a loss spike to BBR. At 100 Mbit/s it is 2
/// packets.
const QUANTUM_US: u64 = 250;
/// Pacing rate (bytes/s) above which calm paths grow send quanta toward Linux TCP's 1 ms offload
/// bursts: 40 MB/s (320 Mbit/s), well above 100 Mbit/s WAN/Wi-Fi links even in BBR Startup (2.77×).
const QUANTUM_HIGH_RATE: u64 = 40_000_000;
/// Send quantum length on calm high-rate paths (`rate >= QUANTUM_HIGH_RATE`), matching Linux TCP
/// and BBR's `send_quantum` (1 ms). Also used as the per-packet flight-time jitter ceiling below
/// which a high-rate path counts as calm.
pub(crate) const QUANTUM_HIGH_US: u64 = 1_000;
/// Most packets in one high-rate send quantum: 46 packets (~63 KiB on the wire, one 64 KiB UDP
/// GSO datagram and within BBR's 48-packet `send_quantum`).
const QUANTUM_HIGH_MAX: u64 = 46;

/// Per-packet pacer (see the module docs).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Pacer {
    /// When the packets paced so far have drained at the pacing rate, ns since the epoch.
    t_ns: u64,
    /// `now` (ns) of the poll in which a due packet last went out: the rest of its send quantum
    /// may go out early, but only in that same poll. A later wake-up (an ACK, say) before the
    /// next packet is due sends nothing paced, so each wake-up sends a whole quantum rather
    /// than the credit built up since the last one.
    burst_at: u64,
}

impl Pacer {
    pub(crate) const fn new() -> Self {
        Pacer {
            t_ns: 0,
            burst_at: u64::MAX,
        }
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

    /// How early a packet may go out, in ns: a send quantum at the pacing rate, minus the packet
    /// itself. Below [`QUANTUM_HIGH_RATE`] (320 Mbit/s) — or whenever `large` is false (high
    /// jitter or reordering) — it is `QUANTUM_US` (250 µs) within [1, `QUANTUM_MAX`] packets;
    /// on calm high-rate paths it is `QUANTUM_HIGH_US` (1 ms) within [1, `QUANTUM_HIGH_MAX`]
    /// packets so 1 Gbit/s+ links fill one 64 KiB GSO datagram per wake.
    /// Links under ~43 Mbit/s (where the quantum is one packet) are paced packet by packet.
    fn ahead_ns(rate: u64, mps: u64, large: bool) -> u64 {
        let (us, max) = if large && rate >= QUANTUM_HIGH_RATE {
            (QUANTUM_HIGH_US, QUANTUM_HIGH_MAX)
        } else {
            (QUANTUM_US, QUANTUM_MAX)
        };
        let quantum = (rate.saturating_mul(us) / 1_000_000).clamp(mps, max * mps);
        Self::ns_for(quantum - mps, rate)
    }

    /// May a packet go out at `now`? A rate of 0 means unpaced. `large` allows 1 ms quanta above
    /// [`QUANTUM_HIGH_RATE`] (set only when the path is calm: no reordering, low flight jitter).
    pub(crate) fn can_send(&self, now: Instant, rate: u64, mps: u64, large: bool) -> bool {
        let now_ns = now.as_us().saturating_mul(1000);
        // Whole quanta only on calm high-rate paths, where wake-ups cost most; below that a
        // wake-up may still send what built up (a 100 Mbit/s multipath route that dies then
        // recovers faster when packets aren't held for the next due one).
        let whole = large && rate >= QUANTUM_HIGH_RATE;
        rate == 0
            || self.t_ns <= now_ns
            || ((!whole || self.burst_at == now_ns)
                && self.t_ns <= now_ns.saturating_add(Self::ahead_ns(rate, mps, large)))
    }

    /// An ack-eliciting packet of `bytes` went out at `now`.
    pub(crate) fn on_sent(&mut self, now: Instant, bytes: u64, rate: u64, mps: u64, burst_us: u64) {
        if rate == 0 {
            return;
        }
        let now_ns = now.as_us().saturating_mul(1000);
        if self.t_ns <= now_ns {
            self.burst_at = now_ns;
        }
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
    fn drive(p: &mut Pacer, from: u64, to: u64, rate: u64, large: bool) -> u64 {
        let mut n = 0;
        for us in from..to {
            let now = Instant::from_us(us);
            while p.can_send(now, rate, MPS, large) {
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
        while p.can_send(now, GBIT, MPS, true) {
            p.on_sent(now, MPS, GBIT, MPS, 125);
            burst += 1;
        }
        // 125 µs at 1 Gbit/s = 15 625 B ≈ 11.6 packets, +1 for the packet that starts at
        // t_ns = now, +45 sent early (a 46-packet high-rate quantum).
        assert_eq!(burst, 57);
        // The next wake is when the 57 packets have drained from the 125 µs burst floor:
        // 57 × 10.8 µs − 125 µs ≈ 491 µs later.
        let t = p.next_time(GBIT).unwrap();
        assert!((489..=493).contains(&t.since_us(now)), "{t:?}");

        // Without `large` (jittery/reordering path), 1 Gbit/s stays on the 10-packet quantum.
        let mut p = Pacer::new();
        let mut burst = 0;
        while p.can_send(now, GBIT, MPS, false) {
            p.on_sent(now, MPS, GBIT, MPS, 125);
            burst += 1;
        }
        assert_eq!(burst, 21);
        let t = p.next_time(GBIT).unwrap();
        assert!((100..=103).contains(&t.since_us(now)), "{t:?}");
    }

    #[test]
    fn fast_links_send_in_groups_slow_links_one_by_one() {
        // A sender that wakes exactly when `next_time` says: count packets per wake.
        fn groups(rate: u64, large: bool) -> (u64, u64) {
            let mut p = Pacer::new();
            let mut now = Instant::from_ms(10);
            let (mut wakes, mut sent) = (0, 0);
            while sent < 2000 {
                wakes += 1;
                while p.can_send(now, rate, MPS, large) {
                    p.on_sent(now, MPS, rate, MPS, 125);
                    sent += 1;
                }
                now = p.next_time(rate).unwrap().max(now.add_us(1));
            }
            (wakes, sent)
        }
        // Calm 1 Gbit/s uses the high-rate quantum (~46 packets per wake).
        let (w, n) = groups(GBIT, true);
        assert!(n / w >= 40, "calm 1 Gbit/s: {n} packets in {w} wakes");
        // Jittery 1 Gbit/s stays on the 10-packet quantum (~10 packets per wake).
        let (w, n) = groups(GBIT, false);
        assert!(
            (9..=12).contains(&(n / w)),
            "jittery 1 Gbit/s: {n} packets in {w} wakes"
        );
        // 100 Mbit/s stays on the 250 µs quantum (~2 packets per wake, no large bursts on WAN/Wi-Fi).
        let (w, n) = groups(12_500_000, true);
        assert!(
            (2..=4).contains(&(n / w)),
            "100 Mbit/s: {n} packets in {w} wakes"
        );
        // 1 Mbit/s: 1 ms is 125 B, under one packet, so one packet a wake as before.
        let (w, n) = groups(125_000, true);
        assert!(w >= n - 3, "1 Mbit/s: {n} packets in {w} wakes");
    }

    #[test]
    fn long_run_rate_is_exact() {
        let mut p = Pacer::new();
        // 100 ms at 1 Gbit/s = 12.5 MB ≈ 9259 packets, plus the initial burst + quantum.
        let n = drive(&mut p, 0, 100_000, GBIT, true);
        let expect = 100_000 * GBIT / 1_000_000 / MPS;
        assert!((expect..=expect + 50).contains(&n), "{n} vs {expect}");
    }

    #[test]
    fn late_wakeup_catches_up_within_the_burst() {
        let mut p = Pacer::new();
        drive(&mut p, 0, 1000, GBIT, true);
        // Wake 60 µs after the next packet was due: the ~5.5 packets due by then go out, then
        // the rest of one 46-packet quantum early, and no more.
        let now = Instant::from_us(p.next_time(GBIT).unwrap().as_us() + 60);
        let mut n = 0;
        while p.can_send(now, GBIT, MPS, true) {
            p.on_sent(now, MPS, GBIT, MPS, 125);
            n += 1;
        }
        assert!((50..=53).contains(&n), "{n}");
    }

    /// A wake-up before the next packet is due (an ACK, say) sends nothing paced: early packets
    /// only go out in the poll that sent a due one, so each wake sends a whole quantum.
    #[test]
    fn early_wakeup_sends_nothing() {
        let mut p = Pacer::new();
        drive(&mut p, 0, 1000, GBIT, true);
        let due = p.next_time(GBIT).unwrap().as_us();
        for us in [due - 300, due - 100, due - 1] {
            assert!(!p.can_send(Instant::from_us(us), GBIT, MPS, true), "{us}");
        }
        assert!(p.can_send(Instant::from_us(due), GBIT, MPS, true));
    }

    #[test]
    fn slow_rate_burst_is_two_packets_and_zero_rate_is_unpaced() {
        let mut p = Pacer::new();
        let now = Instant::from_ms(10_000);
        let rate = 10_000; // 80 kbit/s: 125 µs is ~1 byte, so the 2-packet floor applies
        let mut n = 0;
        while p.can_send(now, rate, MPS, true) {
            p.on_sent(now, MPS, rate, MPS, 125);
            n += 1;
        }
        assert_eq!(n, 3);
        assert!(Pacer::new().can_send(now, 0, MPS, true));
        assert_eq!(p.next_time(0), None);
    }
}

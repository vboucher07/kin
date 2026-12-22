//! BBR congestion control, in the style of BBRv3 (draft-ietf-ccwg-bbr).
//!
//! The model: the path's bottleneck bandwidth (`max_bw`, a windowed max of delivery-rate
//! samples over the last two ProbeBW cycles) and its round-trip propagation delay (`min_rtt`, a
//! 10 s windowed min, refreshed by ProbeRTT every 5 s). Packets are paced at
//! `pacing_gain × bw` and inflight is capped at `cwnd_gain × BDP` plus a quantization budget.
//!
//! Loss does not halve the window. It bounds inflight instead:
//! - `inflight_hi`: set when a bandwidth probe (ProbeBW REFILL/UP) sees a loss rate above 2%
//!   (and at least 3 lost packets, so one random loss at a small inflight doesn't count),
//!   to the inflight at which that happened (floored at 0.7 × the target inflight); raised
//!   again, exponentially, by later probes. Startup ends early on a round with ≥ 6 losses and a
//!   loss rate above 2%.
//! - `bw_lo` / `inflight_lo`: short-term bounds, cut by 0.7× (but never below the latest
//!   round's delivery) on each round outside a probe whose loss rate is above 2% (with at
//!   least 3 losses; the draft reacts to any loss) and reset when probing begins.
//!
//! Random (non-congestive) loss below 2% therefore barely affects the sending rate.
//!
//! Gains are fixed-point percentages. Rates are bytes/s; times are the core's µs `Instant`s;
//! RTTs are µs and the long windows (min_rtt, ProbeRTT, probe wait) are counted in ms.
//!
//! Differences from the draft, for simplicity: the ACK-aggregation (`extra_acked`) estimator
//! keeps its max in two 5-round buckets and isn't reset on leaving Startup, no
//! packet-conservation step on entering recovery, no idle-restart handling, and ProbeBW UP
//! ends after one min_rtt with inflight ≥ 1.25 × BDP (BBRv1's rule) or once bandwidth stops
//! growing, rather than tracking the draft's ack phases.

use super::recovery::{RateSample, mul_div};

/// Integer square root (floor), Newton's method.
fn isqrt(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}
use crate::time::Instant;

/// The most RTT jitter the window plans for ([`Bbr::bdp`]), µs.
/// How often a spurious loss may send BBR back to Startup ([`Bbr::on_spurious_loss`]).
const MAX_STARTUP_UNDOS: u8 = 2;
const MAX_JITTER_US: u64 = 50_000;
const STARTUP_PACING_GAIN: u64 = 277; // 4 ln 2
const STARTUP_CWND_GAIN: u64 = 200;
const DRAIN_PACING_GAIN: u64 = 35;
const DEFAULT_CWND_GAIN: u64 = 200;
const UP_PACING_GAIN: u64 = 125;
const UP_CWND_GAIN: u64 = 225;
const DOWN_PACING_GAIN: u64 = 90;
const PROBE_RTT_CWND_GAIN: u64 = 50;
/// Loss rate (%) that marks inflight as too high.
const LOSS_THRESH: u64 = 2;
/// Losses in a Startup round that, with a loss rate above `LOSS_THRESH`, end Startup.
const STARTUP_FULL_LOSS_COUNT: u32 = 6;
/// Rounds per bucket of the ACK-aggregation max filter (two buckets: a 5–10 round window).
const AGG_BUCKET_ROUNDS: u8 = 5;
/// A spurious loss undoes the `inflight_hi` cut of a loss at most this many rounds old (the
/// reordering window is at most an RTT and 25 ms).
const UNDO_ROUNDS: u8 = 3;
/// Most background (random) loss the congestion threshold tolerates, basis points: above
/// it, loss counts from `LOSS_THRESH` again whatever its cause ([`Bbr::loss_thresh_bp`]).
const MAX_BASE_LOSS_BP: u64 = 1000;
/// Background-loss samples need this many packets in the round to count.
const BASE_LOSS_MIN_PKTS: u64 = 50;
/// Fewest lost packets (since a packet was sent) that can mark inflight as too high.
const MIN_LOSS_PKTS: u64 = 3;
/// Multiplicative decrease of the lower bounds (%).
const BETA: u64 = 70;
/// Room left below `inflight_hi` while cruising (%).
const HEADROOM: u64 = 15;
/// Pacing a little below the estimated bandwidth drains queues that the estimate's noise
/// would otherwise build (%).
const PACING_MARGIN: u64 = 1;
const MIN_RTT_WINDOW_MS: u64 = 10_000;
const PROBE_RTT_INTERVAL_MS: u64 = 5_000;
const PROBE_RTT_DURATION_MS: u64 = 200;
/// Packets in the initial window.
const INITIAL_CWND_PKTS: u64 = 10;
const NONE: u64 = u64::MAX;
/// A round's smallest RTT above this many times the RTT the window plans for
/// ([`Bbr::planned_rtt_us`]), plus `PATH_LONGER_MARGIN_US`, can't be a queue of our own.
const PATH_LONGER_FACTOR: u64 = 4;
const PATH_LONGER_MARGIN_US: u64 = 2_000;
/// Rounds in a row that must show it before the path counts as longer.
const PATH_LONGER_ROUNDS: u8 = 2;

/// BBR's state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BbrState {
    /// Exponential search for the bottleneck bandwidth.
    Startup,
    /// Drains the queue Startup built.
    Drain,
    /// ProbeBW: pacing below the estimate to drain any queue.
    ProbeBwDown,
    /// ProbeBW: pacing at the estimate.
    ProbeBwCruise,
    /// ProbeBW: refilling the pipe before probing (lower bounds cleared).
    ProbeBwRefill,
    /// ProbeBW: pacing above the estimate to look for more bandwidth.
    ProbeBwUp,
    /// Cutting inflight to measure the propagation delay.
    ProbeRtt,
}

/// What [`Bbr::on_ack`] needs besides the rate sample.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AckInfo {
    pub(crate) now: Instant,
    /// RTT sample from this ACK, µs.
    pub(crate) rtt_us: Option<u64>,
    /// Smoothed RTT, µs (only used before the model has a bandwidth estimate).
    pub(crate) srtt_us: u64,
    /// Mean time in flight of every acknowledged packet and its mean deviation, µs
    /// ([`super::recovery::Flight`]; SRTT and RTTVAR until the first): how much the path
    /// jitters.
    pub(crate) flight_us: u64,
    pub(crate) flight_var_us: u64,
    /// Bytes in flight before / after this ACK.
    pub(crate) prior_in_flight: u64,
    pub(crate) in_flight: u64,
}

/// BBR state for one connection.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Bbr {
    mps: u64,
    pub(crate) state: BbrState,
    pacing_gain: u64,
    cwnd_gain: u64,
    pub(crate) cwnd: u64,
    pub(crate) pacing_rate: u64,
    // Bandwidth model.
    max_bw: u64,
    bw_slots: [u64; 2],
    cycle_count: u64,
    bw_lo: u64,
    bw_latest: u64,
    inflight_latest: u64,
    inflight_hi: u64,
    /// `inflight_hi` before the last loss lowered it, to restore if that loss was spurious.
    undo_inflight_hi: Option<u64>,
    /// Rounds since `undo_inflight_hi` was set; it expires after [`UNDO_ROUNDS`].
    undo_rounds: u8,
    /// Loss ended Startup within the last [`UNDO_ROUNDS`]: if that loss turns out spurious,
    /// Startup resumes (at most [`MAX_STARTUP_UNDOS`] times per connection).
    undo_startup: bool,
    startup_undos: u8,
    /// ACK aggregation (the draft's `extra_acked`): bytes acknowledged beyond what `max_bw`
    /// explains since the epoch started, and the windowed max of that excess in two buckets
    /// of [`AGG_BUCKET_ROUNDS`] rounds. Jitter and reordering bunch ACKs the same way
    /// aggregation does, and without this the window (sized from min_rtt) starves the
    /// bandwidth samples it is sized from.
    agg_start: Instant,
    agg_acked: u64,
    agg_max: [u64; 2],
    agg_bucket: usize,
    agg_rounds: u8,
    inflight_lo: u64,
    // RTT model.
    min_rtt_us: u64,
    /// Latest mean time in flight and its deviation ([`AckInfo::flight_us`]), µs.
    flight_us: u64,
    flight_var_us: u64,
    min_rtt_stamp: Instant,
    probe_rtt_min_us: u64,
    probe_rtt_min_stamp: Instant,
    probe_rtt_expired: bool,
    // Round counting.
    next_round_delivered: u64,
    round_start: bool,
    // Full-pipe detection.
    full_bw: u64,
    full_bw_count: u32,
    full_bw_now: bool,
    full_bw_reached: bool,
    // Per-round loss accounting.
    loss_in_round: bool,
    round_lost: u64,
    round_acked: u64,
    round_loss_events: u32,
    /// Smallest RTT sample this round, µs (`NONE` before one).
    round_min_rtt_us: u64,
    /// Rounds in a row whose smallest RTT says the path got longer ([`Bbr::check_path_longer`]).
    longer_rounds: u8,
    /// Background loss rate of the path, basis points: an average of the loss rate of rounds
    /// that neither probed for bandwidth nor built a queue ([`Self::update_base_loss`]).
    /// `None` until the first sample.
    base_loss_bp: Option<u64>,
    /// Bytes lost / sent in such rounds since the last sample (a sample needs
    /// `BASE_LOSS_MIN_PKTS` packets, so small rounds add up).
    base_acc_lost: u64,
    base_acc_total: u64,
    // ProbeBW.
    cycle_stamp: Instant,
    bw_probe_wait_ms: u64,
    rounds_since_probe: u64,
    probe_up_rounds: u32,
    probe_up_acks: u64,
    probe_up_cnt: u64,
    /// A loss ended ProbeBW UP: the next ACK starts a new round.
    restart_round_pending: bool,
    // ProbeRTT.
    probe_rtt_done: Option<Instant>,
    probe_rtt_round_done: bool,
    prior_cwnd: u64,
    rng: u64,
}

impl Bbr {
    pub(crate) const fn new(mps: u64) -> Self {
        Bbr {
            mps,
            state: BbrState::Startup,
            pacing_gain: STARTUP_PACING_GAIN,
            cwnd_gain: STARTUP_CWND_GAIN,
            cwnd: INITIAL_CWND_PKTS * mps,
            pacing_rate: 0,
            max_bw: 0,
            bw_slots: [0; 2],
            cycle_count: 0,
            bw_lo: NONE,
            bw_latest: 0,
            inflight_latest: 0,
            inflight_hi: NONE,
            undo_inflight_hi: None,
            undo_rounds: 0,
            undo_startup: false,
            startup_undos: 0,
            agg_start: Instant(0),
            agg_acked: 0,
            agg_max: [0; 2],
            agg_bucket: 0,
            agg_rounds: 0,
            inflight_lo: NONE,
            min_rtt_us: NONE,
            flight_us: 0,
            flight_var_us: 0,
            min_rtt_stamp: Instant(0),
            probe_rtt_min_us: NONE,
            probe_rtt_min_stamp: Instant(0),
            probe_rtt_expired: false,
            next_round_delivered: 0,
            round_start: false,
            full_bw: 0,
            full_bw_count: 0,
            full_bw_now: false,
            full_bw_reached: false,
            loss_in_round: false,
            round_lost: 0,
            round_acked: 0,
            round_loss_events: 0,
            round_min_rtt_us: NONE,
            longer_rounds: 0,
            base_loss_bp: None,
            base_acc_lost: 0,
            base_acc_total: 0,
            cycle_stamp: Instant(0),
            bw_probe_wait_ms: 0,
            rounds_since_probe: 0,
            probe_up_rounds: 0,
            probe_up_acks: 0,
            probe_up_cnt: NONE,
            restart_round_pending: false,
            probe_rtt_done: None,
            probe_rtt_round_done: false,
            prior_cwnd: 0,
            rng: 0x9e37_79b9_7f4a_7c15 ^ mps,
        }
    }

    fn min_cwnd(&self) -> u64 {
        4 * self.mps
    }

    /// Bandwidth used for pacing: the model's max, bounded by the short-term lower bound.
    fn bw(&self) -> u64 {
        self.max_bw.min(self.bw_lo)
    }

    fn bdp(&self, bw: u64, gain: u64) -> u64 {
        if self.min_rtt_us == NONE {
            return INITIAL_CWND_PKTS * self.mps;
        }
        // Plan for at least 1 ms of RTT, so on sub-ms LAN paths the window still covers ACK
        // batching and the driver's ~50 µs timer slack. On a jittery path (Wi-Fi, cellular,
        // per-packet reordering) most packets take far longer than min_rtt, and a window of
        // bw × min_rtt starves the bandwidth samples it is sized from: plan for the jitter too:
        // up to the mean time in flight, as far as 2 × its
        // deviation says the delay is jitter. A standing queue raises the mean but not the
        // deviation, so BBR still drains it; a clean path has a deviation near 0. The mean is
        // over every packet, not SRTT: under reordering SRTT samples the fast packets.
        mul_div(bw, self.planned_rtt_us() * gain, 100 * 1_000_000)
    }

    /// The RTT the window is sized for ([`Self::bdp`]): min_rtt, at least 1 ms, plus jitter.
    fn planned_rtt_us(&self) -> u64 {
        let min = self.min_rtt_us.max(1000);
        let jitter = (2 * self.flight_var_us)
            .min(self.flight_us.saturating_sub(min))
            .min(MAX_JITTER_US);
        min + jitter
    }

    /// At a round's end: has the path got longer (a new route, through a relay, a link whose
    /// delay went up)? min_rtt only expires after 10 s, and until then the window stays sized
    /// for the old, shorter RTT: Startup then sees the delivery rate stop growing at that small
    /// window, ends at a fraction of the bandwidth, and ProbeBW's +25% per cycle takes tens of
    /// seconds to recover. Our own queue can't explain it: the window holds at most
    /// `STARTUP_CWND_GAIN` (or `UP_CWND_GAIN`) × the BDP at the planned RTT, so it delays a
    /// packet by about that many planned RTTs at most. A round's smallest RTT above
    /// `PATH_LONGER_FACTOR` × the planned RTT plus `PATH_LONGER_MARGIN_US`, for
    /// `PATH_LONGER_ROUNDS` rounds in a row, takes that RTT as min_rtt and looks for the
    /// bandwidth again in Startup. (Other flows filling a queue can do it too; BBR takes their
    /// queue into min_rtt after 10 s anyway.)
    fn check_path_longer(&mut self, now: Instant) {
        if self.state == BbrState::ProbeRtt
            || self.min_rtt_us == NONE
            || self.round_min_rtt_us == NONE
            || self.round_min_rtt_us
                <= PATH_LONGER_FACTOR * self.planned_rtt_us() + PATH_LONGER_MARGIN_US
        {
            self.longer_rounds = 0;
            return;
        }
        self.longer_rounds += 1;
        if self.longer_rounds < PATH_LONGER_ROUNDS {
            return;
        }
        self.longer_rounds = 0;
        self.min_rtt_us = self.round_min_rtt_us;
        self.min_rtt_stamp = now;
        self.probe_rtt_min_us = self.round_min_rtt_us;
        self.probe_rtt_min_stamp = now;
        // The old path's limits don't apply to this one.
        self.inflight_hi = NONE;
        self.reset_lower_bounds();
        self.full_bw_reached = false;
        self.reset_full_bw();
        self.set_state(BbrState::Startup);
    }

    /// Bytes per pacing burst: 1 ms at the pacing rate, within [2, 48] packets.
    fn send_quantum(&self) -> u64 {
        (self.pacing_rate / 1000).clamp(2 * self.mps, 48 * self.mps)
    }

    /// `gain × BDP` plus a budget for send bursts and delayed ACKs.
    fn inflight(&self, bw: u64, gain: u64) -> u64 {
        let mut x = self.bdp(bw, gain) + 3 * self.send_quantum();
        if self.state == BbrState::ProbeBwUp {
            x += 2 * self.mps;
        }
        x.max(self.min_cwnd())
    }

    fn inflight_with_headroom(&self) -> u64 {
        if self.inflight_hi == NONE {
            return NONE;
        }
        let headroom = (self.inflight_hi * HEADROOM / 100).max(self.mps);
        self.inflight_hi
            .saturating_sub(headroom)
            .max(self.min_cwnd())
    }

    fn target_inflight(&self) -> u64 {
        self.bdp(self.max_bw, 100).min(self.cwnd)
    }

    fn probing(&self) -> bool {
        matches!(
            self.state,
            BbrState::Startup | BbrState::ProbeBwRefill | BbrState::ProbeBwUp
        )
    }

    fn in_probe_bw(&self) -> bool {
        matches!(
            self.state,
            BbrState::ProbeBwDown
                | BbrState::ProbeBwCruise
                | BbrState::ProbeBwRefill
                | BbrState::ProbeBwUp
        )
    }

    fn set_state(&mut self, s: BbrState) {
        self.state = s;
        (self.pacing_gain, self.cwnd_gain) = match s {
            BbrState::Startup => (STARTUP_PACING_GAIN, STARTUP_CWND_GAIN),
            BbrState::Drain => (DRAIN_PACING_GAIN, STARTUP_CWND_GAIN),
            BbrState::ProbeBwDown => (DOWN_PACING_GAIN, DEFAULT_CWND_GAIN),
            BbrState::ProbeBwCruise | BbrState::ProbeBwRefill => (100, DEFAULT_CWND_GAIN),
            BbrState::ProbeBwUp => (UP_PACING_GAIN, UP_CWND_GAIN),
            BbrState::ProbeRtt => (100, PROBE_RTT_CWND_GAIN),
        };
    }

    fn random(&mut self, n: u64) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng % n
    }

    // -------------------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------------------

    /// One lost packet: `tx_in_flight` / `lost_since` / `app_limited` come from its record
    /// (inflight when it was sent, bytes lost since then including it).
    pub(crate) fn on_packet_lost(
        &mut self,
        now: Instant,
        size: u64,
        tx_in_flight: u64,
        lost_since: u64,
        app_limited: bool,
    ) {
        self.round_loss_events += 1;
        if !matches!(self.state, BbrState::ProbeBwRefill | BbrState::ProbeBwUp) {
            return;
        }
        // A single random loss at a small inflight is above 2%; require a few packets.
        let thresh = self.loss_thresh_bp();
        if !self.too_lossy(lost_since, tx_in_flight) {
            return;
        }
        // Inflight too high. Estimate where the loss rate crossed the threshold.
        if !app_limited {
            let prev = tx_in_flight.saturating_sub(size);
            let lost_prev = lost_since.saturating_sub(size);
            let prefix = (thresh * prev).saturating_sub(10_000 * lost_prev) / (10_000 - thresh);
            let at_loss = prev + prefix;
            // Floored at 0.7 × the model's BDP (the draft uses min(BDP, cwnd), which ratchets
            // down under random loss as cwnd follows inflight_hi).
            self.undo_inflight_hi.get_or_insert(self.inflight_hi);
            self.undo_rounds = 0;
            self.inflight_hi = at_loss.max(self.bdp(self.max_bw, BETA));
        }
        if self.state == BbrState::ProbeBwUp {
            self.start_down(now);
        }
    }

    /// A packet declared lost was acknowledged after all: undo what recent losses did to
    /// `inflight_hi` and the lower bounds (NewReno undoes its window
    /// reduction the same way).
    pub(crate) fn on_spurious_loss(&mut self, size: u64) {
        // It wasn't lost: take it out of the round's loss count too, or Startup's loss check
        // at the end of the round still sees it (the ACK usually comes within the round).
        self.round_lost = self.round_lost.saturating_sub(size);
        self.round_loss_events = self.round_loss_events.saturating_sub(1);
        // Reordering, not congestion, ended Startup: the bandwidth was never found, so keep
        // looking. Without this a jittery path leaves Startup in
        // its first rounds and then grows only 25 % per ProbeBW cycle.
        if core::mem::take(&mut self.undo_startup) && self.state != BbrState::ProbeRtt {
            self.startup_undos += 1;
            self.full_bw_reached = false;
            self.reset_full_bw();
            self.set_state(BbrState::Startup);
        }
        if let Some(hi) = self.undo_inflight_hi.take() {
            self.inflight_hi = if hi == NONE {
                NONE
            } else {
                self.inflight_hi.max(hi)
            };
        }
        self.reset_lower_bounds();
    }

    /// One ACK frame (or loss-detection pass): update the model, the state machine, and the
    /// control parameters.
    pub(crate) fn on_ack(&mut self, rs: &RateSample, a: &AckInfo) {
        self.flight_us = a.flight_us;
        self.flight_var_us = a.flight_var_us;
        self.update_round(rs);
        self.update_min_rtt(a);
        self.update_max_bw(rs);
        self.update_ack_aggregation(rs, a);
        if let Some(r) = a.rtt_us {
            self.round_min_rtt_us = self.round_min_rtt_us.min(r);
        }
        self.round_acked += rs.newly_acked;
        self.round_lost += rs.newly_lost;
        if rs.newly_lost > 0 {
            self.loss_in_round = true;
        }
        if self.round_start {
            self.check_path_longer(a.now);
            self.update_base_loss();
            self.check_full_bw(rs);
            self.check_startup_high_loss();
            self.adapt_lower_bounds();
        }
        self.check_drain(rs, a);
        self.update_probe_bw(rs, a);
        self.check_probe_rtt(rs, a);
        if self.round_start {
            // The next round's congestion signals start from this sample.
            self.bw_latest = rs.delivery_rate;
            self.inflight_latest = rs.delivered;
            self.loss_in_round = false;
            self.round_lost = 0;
            self.round_acked = 0;
            self.round_loss_events = 0;
            self.round_min_rtt_us = NONE;
        }
        self.set_pacing_rate(a);
        self.set_cwnd(rs);
    }

    fn update_round(&mut self, rs: &RateSample) {
        self.round_start = false;
        if let Some(prior) = rs.prior_delivered
            && prior >= self.next_round_delivered
        {
            self.next_round_delivered = rs.total_delivered;
            self.rounds_since_probe += 1;
            self.round_start = true;
            self.undo_rounds = self.undo_rounds.saturating_add(1);
            if self.undo_rounds >= UNDO_ROUNDS {
                self.undo_inflight_hi = None;
                self.undo_startup = false;
            }
            self.agg_rounds += 1;
            if self.agg_rounds >= AGG_BUCKET_ROUNDS {
                self.agg_rounds = 0;
                self.agg_bucket ^= 1;
                self.agg_max[self.agg_bucket] = 0;
            }
        }
    }

    fn start_round(&mut self, rs: &RateSample) {
        self.next_round_delivered = rs.total_delivered;
    }

    fn update_ack_aggregation(&mut self, rs: &RateSample, a: &AckInfo) {
        if rs.newly_acked == 0 || self.max_bw == 0 {
            return;
        }
        let mut expected = mul_div(self.max_bw, a.now.since_us(self.agg_start), 1_000_000);
        if self.agg_acked <= expected {
            // ACKs caught up with the model: a new epoch.
            self.agg_start = a.now;
            self.agg_acked = 0;
            expected = 0;
        }
        self.agg_acked += rs.newly_acked;
        let extra = (self.agg_acked - expected.min(self.agg_acked)).min(self.cwnd);
        let b = &mut self.agg_max[self.agg_bucket];
        *b = (*b).max(extra);
    }

    /// The ACK aggregation the window must cover.
    fn extra_acked(&self) -> u64 {
        self.agg_max[0].max(self.agg_max[1])
    }

    fn update_min_rtt(&mut self, a: &AckInfo) {
        self.probe_rtt_expired = a.now.since_ms(self.probe_rtt_min_stamp) > PROBE_RTT_INTERVAL_MS
            && self.probe_rtt_min_us != NONE;
        if let Some(r) = a.rtt_us
            && (r < self.probe_rtt_min_us || self.probe_rtt_expired)
        {
            self.probe_rtt_min_us = r;
            self.probe_rtt_min_stamp = a.now;
        }
        let expired = a.now.since_ms(self.min_rtt_stamp) > MIN_RTT_WINDOW_MS;
        if self.probe_rtt_min_us < self.min_rtt_us || (expired && self.probe_rtt_min_us != NONE) {
            self.min_rtt_us = self.probe_rtt_min_us;
            self.min_rtt_stamp = self.probe_rtt_min_stamp;
        }
    }

    fn update_max_bw(&mut self, rs: &RateSample) {
        let r = rs.delivery_rate;
        if r == 0 {
            return;
        }
        self.bw_latest = self.bw_latest.max(r);
        self.inflight_latest = self.inflight_latest.max(rs.delivered);
        if r >= self.max_bw || !rs.is_app_limited {
            let k = (self.cycle_count % 2) as usize;
            self.bw_slots[k] = self.bw_slots[k].max(r);
            self.max_bw = self.bw_slots[0].max(self.bw_slots[1]);
        }
    }

    /// Ages the max-bandwidth filter by one ProbeBW cycle.
    fn advance_max_bw_filter(&mut self) {
        self.cycle_count += 1;
        self.bw_slots[(self.cycle_count % 2) as usize] = 0;
        self.max_bw = self.bw_slots[0].max(self.bw_slots[1]);
    }

    fn reset_full_bw(&mut self) {
        self.full_bw = 0;
        self.full_bw_count = 0;
        self.full_bw_now = false;
    }

    /// Bandwidth has stopped growing by 25% per round for 3 rounds.
    fn check_full_bw(&mut self, rs: &RateSample) {
        if self.full_bw_now || rs.is_app_limited || self.max_bw == 0 {
            return;
        }
        if self.max_bw >= self.full_bw * 125 / 100 {
            self.full_bw = self.max_bw;
            self.full_bw_count = 0;
            return;
        }
        self.full_bw_count += 1;
        if self.full_bw_count >= 3 {
            self.full_bw_now = true;
            self.full_bw_reached = true;
        }
    }

    fn check_startup_high_loss(&mut self) {
        if self.state != BbrState::Startup || self.round_loss_events < STARTUP_FULL_LOSS_COUNT {
            return;
        }
        let total = self.round_acked + self.round_lost;
        // Random loss doesn't mean the pipe is full: a round only ends Startup with a queue
        // behind its loss, or with more loss than any background rate we accept. Otherwise a
        // path losing 5% at random leaves Startup in its first rounds, at a fraction of the
        // link rate, and ProbeBW's +25% every 2–3 s takes many seconds to get there.
        // The no-queue case needs a round big enough to tell 12% from 10% at random: in the
        // first rounds (10–30 packets) a 10%-loss path crossed it by chance about 1 run in 7,
        // then crawled up at ProbeBW's +25% per cycle (1 MB/s instead of 6).
        if self.too_lossy(self.round_lost, total)
            && (self.round_queued()
                || (total >= BASE_LOSS_MIN_PKTS * self.mps
                    && self.above(self.round_lost, total, MAX_BASE_LOSS_BP + LOSS_THRESH * 100)))
        {
            self.full_bw_reached = true;
            self.undo_inflight_hi.get_or_insert(self.inflight_hi);
            self.undo_rounds = 0;
            self.undo_startup = self.startup_undos < MAX_STARTUP_UNDOS;
            self.inflight_hi = self.bdp(self.max_bw, 100).max(self.inflight_latest);
        }
    }

    /// The round's loss rate is above the threshold: congestion, not random loss.
    fn round_too_lossy(&self) -> bool {
        self.too_lossy(self.round_lost, self.round_acked + self.round_lost)
    }

    /// `lost` of `total` bytes is clearly above the loss threshold: at least `MIN_LOSS_PKTS`
    /// packets, and more lost packets than the threshold predicts plus two standard
    /// deviations (binomial, ≈ √expected). Without the margin, a 15-packet round on a path
    /// that loses 10% at random often loses 3 and reads as congestion; each such cut makes
    /// the rounds smaller and the count noisier still.
    fn too_lossy(&self, lost: u64, total: u64) -> bool {
        self.above(lost, total, self.loss_thresh_bp())
    }

    /// `lost` of `total` bytes is clearly above `thresh_bp` (see [`Self::too_lossy`]).
    fn above(&self, lost: u64, total: u64, thresh_bp: u64) -> bool {
        let (k, n) = (lost / self.mps, (total / self.mps).max(1));
        // In hundredths of a packet: expected losses and two standard deviations.
        let e100 = n * thresh_bp / 100;
        k >= MIN_LOSS_PKTS && k * 100 > e100 + 2 * isqrt(e100 * 100)
    }

    /// This round's smallest RTT shows a queue: more than a quarter, plus 1 ms, above the
    /// path's min RTT. No RTT sample yet counts as a queue (the cautious answer).
    fn round_queued(&self) -> bool {
        self.min_rtt_us == NONE
            || self.round_min_rtt_us == NONE
            || self.round_min_rtt_us > self.min_rtt_us + self.min_rtt_us / 4 + 1000
    }

    /// Loss rate (basis points) above which loss means congestion: `LOSS_THRESH` above the
    /// path's background loss. BBRv3 uses a flat 2%, so on a path that loses 5% at random
    /// (radio, a bad Wi-Fi hop) every round looks congested and the rate is cut for good;
    /// congestive loss shows up on top of the background, when a probe overshoots.
    fn loss_thresh_bp(&self) -> u64 {
        self.base_loss_bp.unwrap_or(0) + LOSS_THRESH * 100
    }

    /// At a round's end: if the round neither probed above the model (Startup counts: with no
    /// queue its loss is not ours) nor saw a queue ([`Self::round_queued`]), its losses were not
    /// caused by our own sending, so they update the background loss rate (an average over
    /// ~8 rounds, capped at `MAX_BASE_LOSS_BP`). Rounds with a queue are left out, so a
    /// bottleneck kept full by other flows still reads as congestion.
    fn update_base_loss(&mut self) {
        if matches!(
            self.state,
            BbrState::ProbeBwRefill | BbrState::ProbeBwUp | BbrState::ProbeRtt
        ) || self.round_queued()
        {
            return;
        }
        self.base_acc_lost += self.round_lost;
        self.base_acc_total += self.round_acked + self.round_lost;
        if self.base_acc_total < BASE_LOSS_MIN_PKTS * self.mps {
            return;
        }
        let sample = (self.base_acc_lost * 10_000 / self.base_acc_total).min(MAX_BASE_LOSS_BP);
        (self.base_acc_lost, self.base_acc_total) = (0, 0);
        self.base_loss_bp = Some(match self.base_loss_bp {
            None => sample,
            Some(b) => (7 * b + sample) / 8,
        });
    }

    fn adapt_lower_bounds(&mut self) {
        if self.probing() || !self.loss_in_round || !self.round_too_lossy() {
            return;
        }
        if self.bw_lo == NONE {
            self.bw_lo = self.max_bw;
        }
        if self.inflight_lo == NONE {
            self.inflight_lo = self.cwnd;
        }
        self.bw_lo = self.bw_latest.max(self.bw_lo * BETA / 100);
        self.inflight_lo = self.inflight_latest.max(self.inflight_lo * BETA / 100);
    }

    fn reset_lower_bounds(&mut self) {
        self.bw_lo = NONE;
        self.inflight_lo = NONE;
    }

    fn check_drain(&mut self, rs: &RateSample, a: &AckInfo) {
        if self.state == BbrState::Startup && self.full_bw_reached {
            self.set_state(BbrState::Drain);
        }
        if self.state == BbrState::Drain && a.in_flight <= self.inflight(self.max_bw, 100) {
            self.start_down_with(a.now, rs);
        }
    }

    // --- ProbeBW ---------------------------------------------------------------------------

    fn start_down(&mut self, now: Instant) {
        self.bw_latest = 0;
        self.inflight_latest = 0;
        self.loss_in_round = false;
        self.probe_up_cnt = NONE;
        self.rounds_since_probe = self.random(2);
        self.bw_probe_wait_ms = 2000 + self.random(1000);
        self.cycle_stamp = now;
        self.set_state(BbrState::ProbeBwDown);
        self.restart_round_pending = true;
    }

    fn start_down_with(&mut self, now: Instant, rs: &RateSample) {
        self.start_down(now);
        self.start_round(rs);
        self.restart_round_pending = false;
    }

    fn start_refill(&mut self, rs: &RateSample) {
        self.reset_lower_bounds();
        self.probe_up_rounds = 0;
        self.probe_up_acks = 0;
        self.start_round(rs);
        self.set_state(BbrState::ProbeBwRefill);
    }

    fn start_up(&mut self, now: Instant, rs: &RateSample) {
        self.start_round(rs);
        self.reset_full_bw();
        self.full_bw = rs.delivery_rate;
        self.cycle_stamp = now;
        self.advance_max_bw_filter();
        self.set_state(BbrState::ProbeBwUp);
        self.raise_inflight_hi_slope();
    }

    fn raise_inflight_hi_slope(&mut self) {
        let growth = self.mps << self.probe_up_rounds.min(30);
        self.probe_up_rounds = (self.probe_up_rounds + 1).min(30);
        self.probe_up_cnt = (self.cwnd / growth).max(1) * self.mps;
    }

    fn time_to_probe(&mut self, a: &AckInfo, rs: &RateSample) -> bool {
        let reno_rounds = (self.target_inflight() / self.mps).min(63);
        if a.now.since_ms(self.cycle_stamp) > self.bw_probe_wait_ms
            || self.rounds_since_probe >= reno_rounds
        {
            self.start_refill(rs);
            return true;
        }
        false
    }

    fn update_probe_bw(&mut self, rs: &RateSample, a: &AckInfo) {
        if self.restart_round_pending && rs.prior_delivered.is_some() {
            self.start_round(rs);
            self.restart_round_pending = false;
        }
        if !self.full_bw_reached {
            return;
        }
        // Raise inflight_hi from samples that went past it without too much loss.
        if self.inflight_hi != NONE
            && rs.prior_delivered.is_some()
            && rs.lost * 100 <= rs.tx_in_flight * LOSS_THRESH
        {
            if rs.tx_in_flight > self.inflight_hi {
                self.inflight_hi = rs.tx_in_flight;
            }
            if self.state == BbrState::ProbeBwUp {
                self.probe_inflight_hi_upward(rs, a);
            }
        }
        match self.state {
            BbrState::ProbeBwDown => {
                if self.time_to_probe(a, rs) {
                    return;
                }
                if a.in_flight <= self.inflight_with_headroom()
                    && a.in_flight <= self.inflight(self.max_bw, 100)
                {
                    self.set_state(BbrState::ProbeBwCruise);
                }
            }
            BbrState::ProbeBwCruise => {
                self.time_to_probe(a, rs);
            }
            BbrState::ProbeBwRefill => {
                if self.round_start {
                    self.start_up(a.now, rs);
                }
            }
            BbrState::ProbeBwUp => {
                if self.round_start {
                    self.check_full_bw(rs);
                }
                let long_enough = a.now.since_us(self.cycle_stamp) > self.min_rtt_us;
                if self.full_bw_now
                    || (long_enough
                        && a.prior_in_flight >= self.inflight(self.max_bw, UP_PACING_GAIN))
                {
                    self.start_down_with(a.now, rs);
                }
            }
            _ => {}
        }
    }

    fn probe_inflight_hi_upward(&mut self, rs: &RateSample, a: &AckInfo) {
        let cwnd_limited = a.prior_in_flight + self.mps >= self.cwnd;
        if !cwnd_limited || self.cwnd < self.inflight_hi {
            return;
        }
        self.probe_up_acks += rs.newly_acked;
        if self.probe_up_acks >= self.probe_up_cnt {
            let delta = self.probe_up_acks / self.probe_up_cnt;
            self.probe_up_acks -= delta * self.probe_up_cnt;
            self.inflight_hi += delta * self.mps;
        }
        if self.round_start {
            self.raise_inflight_hi_slope();
        }
    }

    // --- ProbeRTT --------------------------------------------------------------------------

    fn probe_rtt_cwnd(&self) -> u64 {
        self.bdp(self.bw(), PROBE_RTT_CWND_GAIN)
            .max(self.min_cwnd())
    }

    fn check_probe_rtt(&mut self, rs: &RateSample, a: &AckInfo) {
        if self.state != BbrState::ProbeRtt && self.probe_rtt_expired {
            self.prior_cwnd = self.cwnd;
            self.set_state(BbrState::ProbeRtt);
            self.probe_rtt_done = None;
        }
        if self.state != BbrState::ProbeRtt {
            return;
        }
        match self.probe_rtt_done {
            None => {
                if a.in_flight <= self.probe_rtt_cwnd() {
                    self.probe_rtt_done = Some(a.now.add_ms(PROBE_RTT_DURATION_MS));
                    self.probe_rtt_round_done = false;
                    self.start_round(rs);
                }
            }
            Some(done) => {
                if self.round_start {
                    self.probe_rtt_round_done = true;
                }
                if self.probe_rtt_round_done && a.now >= done {
                    self.probe_rtt_min_stamp = a.now;
                    self.probe_rtt_expired = false;
                    self.cwnd = self.cwnd.max(self.prior_cwnd);
                    self.reset_lower_bounds();
                    if self.full_bw_reached {
                        self.start_down_with(a.now, rs);
                        self.set_state(BbrState::ProbeBwCruise);
                    } else {
                        self.set_state(BbrState::Startup);
                    }
                }
            }
        }
    }

    // --- Control parameters ----------------------------------------------------------------

    fn set_pacing_rate(&mut self, a: &AckInfo) {
        let bw = self.bw();
        let rate = if bw == 0 {
            // No bandwidth sample yet: the initial window per smoothed RTT.
            mul_div(self.cwnd, self.pacing_gain * 10_000, a.srtt_us.max(1))
        } else {
            mul_div(bw, self.pacing_gain * (100 - PACING_MARGIN), 100 * 100)
        };
        // Before the first ACK the rate is the initial one (see `initial_pacing_rate`), and
        // Startup only raises it from there: the first samples are app-limited and can be
        // tiny (one small datagram acknowledged after the peer's ACK delay, ~1 KB/s), and
        // pacing at them would hold a following burst back by hundreds of ms.
        if self.pacing_rate == 0 {
            self.pacing_rate = self.initial_pacing_rate(a.srtt_us);
        }
        if self.full_bw_reached || rate > self.pacing_rate {
            self.pacing_rate = rate;
        }
    }

    fn set_cwnd(&mut self, rs: &RateSample) {
        let max_inflight = self.inflight(self.max_bw, self.cwnd_gain) + self.extra_acked();
        if self.full_bw_reached {
            self.cwnd = (self.cwnd + rs.newly_acked).min(max_inflight);
        } else if self.cwnd < max_inflight || rs.total_delivered < INITIAL_CWND_PKTS * self.mps {
            self.cwnd += rs.newly_acked;
        }
        self.cwnd = self.cwnd.max(self.min_cwnd());
        if self.state == BbrState::ProbeRtt {
            self.cwnd = self.cwnd.min(self.probe_rtt_cwnd());
        }
        let mut cap = NONE;
        if self.in_probe_bw() && self.state != BbrState::ProbeBwCruise {
            cap = self.inflight_hi;
        } else if matches!(self.state, BbrState::ProbeRtt | BbrState::ProbeBwCruise) {
            cap = self.inflight_with_headroom();
        }
        cap = cap.min(self.inflight_lo).max(self.min_cwnd());
        self.cwnd = self.cwnd.min(cap);
    }

    /// Pacing rate before the first ACK: the initial window per the initial RTT, × the
    /// Startup gain.
    pub(crate) fn initial_pacing_rate(&self, srtt_us: u64) -> u64 {
        mul_div(self.cwnd, STARTUP_PACING_GAIN * 10_000, srtt_us.max(1))
    }
}

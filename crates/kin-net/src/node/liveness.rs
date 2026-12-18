//! Neighbour liveness on links with no signal of their own (docs/milestone-5.5.md §6): plain
//! UDP, LoRa, serial. TCP and BLE drivers report a closed link themselves
//! ([`super::Node::neighbour_lost`]); elsewhere a dead neighbour used to be noticed only when
//! sessions through it timed out.
//!
//! The node watches the neighbours it routes through. One that stays quiet for a probe
//! period gets a probe ([`CONTROL_HOP`](crate::wire::packet::CONTROL_HOP) kind 2:
//! `type | 2 | nonce u32`), which every node of this version answers (kind 3, the same
//! nonce). Anything heard from the neighbour counts as alive. [`MISSES`] probes in a row
//! unanswered report it lost, but only if it ever answered one: a node too old to know
//! probes is never declared dead by this.
//!
//! The probe period scales with the link: at least [`MIN_PERIOD_MS`], and 125 × the airtime
//! of a probe and its answer (0.8 % of the link while quiet). 100 Mbit/s: a dead neighbour is
//! reported ~4 s after it went quiet. 40 bit/s: a probe every ~27 min, ~0.3 bit/s.

use super::{IfaceId, PeerId};
use crate::time::Instant;
use crate::zero_opt::ZeroOpt;

/// Neighbours watched at once.
pub const LIVE_NEIGHBOURS: usize = if cfg!(feature = "alloc") { 64 } else { 8 };
/// Shortest probe period.
pub const MIN_PERIOD_MS: u64 = 1_000;
/// Unanswered probes in a row that report a neighbour lost.
pub const MISSES: u8 = 3;
/// A probe and its answer on the wire, with link headers, for the period.
const PAIR_BYTES: u64 = 64;
/// Length of a probe or an answer.
pub const PROBE_LEN: usize = 6;
/// Length of a first-contact probe or answer carrying the sender's 32-byte X25519 hop key
/// (docs/milestone-5.5.md §2.6).
pub const PROBE_KEY_LEN: usize = PROBE_LEN + 32;
const KIND_PROBE: u8 = 2;
const KIND_ANSWER: u8 = 3;
/// Answers waiting to be sent: `(iface, peer, nonce, include_key)`.
const ANSWERS: usize = if cfg!(feature = "alloc") { 16 } else { 4 };

/// The probe period on a link of `bps` bit/s (`u64::MAX`: unknown or unlimited).
pub fn period_ms(bps: u64) -> u64 {
    let pair = match bps {
        u64::MAX | 0 => 0,
        bps => PAIR_BYTES * 8000 / bps,
    };
    MIN_PERIOD_MS.max(125 * pair)
}

#[derive(Debug, Clone, Copy)]
struct Nb {
    iface: IfaceId,
    peer: PeerId,
    period_ms: u64,
    heard: Instant,
    /// The last probe sent (its time and nonce) since the neighbour was last heard.
    probe: Option<(Instant, u32)>,
    misses: u8,
    /// The nonce of the last probe sent (0: none yet) (kept when the neighbour is heard: its answer is
    /// heard first, [`Liveness::heard`], then read, [`Liveness::on_packet`]).
    nonce: u32,
    /// It answered or sent a probe once: it knows them.
    answers: bool,
    /// Still a next hop we use (refreshed by [`Liveness::watch`]).
    used: bool,
    /// Liveness probing enabled for this entry (false when created solely by [`Liveness::set_hop_key`]).
    watched: bool,
    /// The neighbour's X25519 public key for hop-sealed initiations (docs/milestone-5.5.md §2.6).
    x_pub: Option<[u8; 32]>,
    /// True if `x_pub` came from a verified Ed25519 1-hop announce (never overwritten by probes).
    key_verified: bool,
    /// Whether we already sent a key-carrying probe once (so periodic probes stay 6 bytes even
    /// against older peers that return 6-byte answers).
    key_asked: bool,
    /// One-shot hop-key probe queued without enabling liveness timeout/declaration.
    key_pending: bool,
}

impl Nb {
    /// When the next probe is due. A neighbour not known to answer probes is probed once right
    /// away: one that is heard all the time (routing traffic) would otherwise never be, and
    /// could then never be reported lost.
    fn due(&self) -> Instant {
        match self.probe {
            None if self.nonce == 0 && !self.answers => self.heard,
            None => self.heard.add_ms(self.period_ms),
            Some((t, _)) => t.add_ms(self.period_ms),
        }
    }
}

/// The liveness state of a node.
#[derive(Debug, Clone)]
pub struct Liveness {
    nbs: [ZeroOpt<Nb>; LIVE_NEIGHBOURS],
    /// The last neighbour heard (packets come in runs from one neighbour).
    last: usize,
    answers: [ZeroOpt<(IfaceId, PeerId, u32, bool)>; ANSWERS],
    nonce: u32,
}

impl Default for Liveness {
    fn default() -> Self {
        Self::new()
    }
}

impl Liveness {
    /// All-zero placeholder for `.bss` storage; [`Self::init`] sets the initial nonce.
    pub const ZERO: Liveness = Liveness {
        nbs: [ZeroOpt::NONE; LIVE_NEIGHBOURS],
        last: 0,
        answers: [ZeroOpt::NONE; ANSWERS],
        nonce: 0,
    };

    pub const fn new() -> Liveness {
        Liveness {
            nbs: [ZeroOpt::NONE; LIVE_NEIGHBOURS],
            last: 0,
            answers: [ZeroOpt::NONE; ANSWERS],
            nonce: 0x9e37_79b9,
        }
    }

    /// Initializes the nonce after placing [`Self::ZERO`] in `.bss`.
    pub fn init(&mut self) {
        self.nonce = 0x9e37_79b9;
    }

    /// Something arrived from `(iface, peer)`.
    #[inline]
    pub fn heard(&mut self, now: Instant, iface: IfaceId, peer: PeerId) {
        if let Some(ZeroOpt::Some(n)) = self.nbs.get_mut(self.last)
            && (n.iface, n.peer) == (iface, peer)
        {
            n.heard = now;
            n.probe = None;
            n.misses = 0;
            return;
        }
        if let Some(k) = self
            .nbs
            .iter()
            .position(|n| n.is_some_and(|n| (n.iface, n.peer) == (iface, peer)))
        {
            self.last = k;
            if let Some(n) = self.nbs[k].as_mut() {
                n.heard = now;
                n.probe = None;
                n.misses = 0;
            }
        }
    }

    /// Starts a refresh of the watched set: neighbours not passed to [`Self::watch`] before
    /// [`Self::end_refresh`] are dropped.
    pub fn begin_refresh(&mut self) {
        for n in self.nbs.iter_mut().flatten() {
            n.used = false;
        }
    }

    /// Keep watching `(iface, peer)` (a next hop we use), probing every `period_ms`.
    pub fn watch(&mut self, now: Instant, iface: IfaceId, peer: PeerId, period_ms: u64) {
        if let Some(n) = self
            .nbs
            .iter_mut()
            .flatten()
            .find(|n| (n.iface, n.peer) == (iface, peer))
        {
            n.used = true;
            n.watched = true;
            n.period_ms = period_ms;
            return;
        }
        if let Some(slot) = self.nbs.iter_mut().find(|n| n.is_none()) {
            *slot = ZeroOpt::Some(Nb {
                iface,
                peer,
                period_ms,
                heard: now,
                probe: None,
                misses: 0,
                nonce: 0,
                answers: false,
                used: true,
                watched: true,
                x_pub: None,
                key_verified: false,
                key_asked: false,
                key_pending: false,
            });
        }
    }

    /// Queues a one-shot hop-key exchange probe to `(iface, peer)` (a pure relay that hasn't
    /// announced its own key) without enabling liveness timeout or `neighbour_lost`.
    pub fn request_hop_key(&mut self, now: Instant, iface: IfaceId, peer: PeerId, period_ms: u64) {
        if let Some(n) = self.find(iface, peer) {
            if n.x_pub.is_none() && !n.key_asked {
                n.key_pending = true;
            }
            return;
        }
        if let Some(slot) = self.nbs.iter_mut().find(|n| n.is_none()) {
            *slot = ZeroOpt::Some(Nb {
                iface,
                peer,
                period_ms,
                heard: now,
                probe: None,
                misses: 0,
                nonce: 0,
                answers: false,
                used: false,
                watched: false,
                x_pub: None,
                key_verified: false,
                key_asked: false,
                key_pending: true,
            });
        }
    }

    /// Records a neighbour's verified X25519 public key (from a verified 1-hop announce) without
    /// starting liveness probing. Never overwritten by unauthenticated liveness packets.
    pub fn set_hop_key(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        period_ms: u64,
        x_pub: [u8; 32],
    ) {
        if kin_crypto::util::ct_eq(&x_pub, &[0u8; 32]) {
            return;
        }
        if let Some(n) = self.find(iface, peer) {
            n.x_pub = Some(x_pub);
            n.key_verified = true;
            return;
        }
        if let Some(slot) = self.nbs.iter_mut().find(|n| n.is_none()) {
            *slot = ZeroOpt::Some(Nb {
                iface,
                peer,
                period_ms,
                heard: now,
                probe: None,
                misses: 0,
                nonce: 0,
                answers: false,
                used: false,
                watched: false,
                x_pub: Some(x_pub),
                key_verified: true,
                key_asked: false,
                key_pending: false,
            });
        }
    }

    /// Returns the neighbour's known X25519 public key for hop-sealed initiations.
    pub fn hop_key(&self, iface: IfaceId, peer: PeerId) -> Option<[u8; 32]> {
        self.nbs
            .iter()
            .flatten()
            .find(|n| (n.iface, n.peer) == (iface, peer))
            .and_then(|n| n.x_pub)
    }

    /// Ends a refresh (see [`Self::begin_refresh`]).
    pub fn end_refresh(&mut self) {
        for n in &mut self.nbs {
            if n.is_some_and(|n| !n.used && n.watched) {
                n.clear();
            }
        }
    }

    /// Forgets a neighbour (reported lost).
    pub fn forget(&mut self, iface: IfaceId, peer: PeerId) {
        for n in &mut self.nbs {
            if n.is_some_and(|n| (n.iface, n.peer) == (iface, peer)) {
                n.clear();
            }
        }
    }

    fn find(&mut self, iface: IfaceId, peer: PeerId) -> Option<&mut Nb> {
        self.nbs
            .iter_mut()
            .flatten()
            .find(|n| (n.iface, n.peer) == (iface, peer))
    }

    /// A probe or an answer arrived. False if it was neither.
    pub fn on_packet(&mut self, iface: IfaceId, peer: PeerId, data: &[u8]) -> bool {
        let Some(nonce) = data.get(2..PROBE_LEN) else {
            return false;
        };
        let nonce = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
        let key: Option<[u8; 32]> = data
            .get(PROBE_LEN..PROBE_KEY_LEN)
            .and_then(|k| <[u8; 32]>::try_from(k).ok())
            .filter(|k| !kin_crypto::util::ct_eq(k, &[0u8; 32]));
        match super::arq::hop_kind(data) {
            Some(KIND_PROBE) => {
                if let Some(a) = self.answers.iter_mut().find(|a| a.is_none()) {
                    *a = ZeroOpt::Some((iface, peer, nonce, key.is_some()));
                }
                // It knows probes too. (Both ends usually watch each other; the one that
                // probes first keeps the other from ever probing, as hearing it counts.)
                // Never overwrite an already-known or verified hop key from an unsolicited probe.
                if let Some(n) = self.find(iface, peer) {
                    n.answers = true;
                    if n.x_pub.is_none()
                        && !n.key_verified
                        && let Some(k) = key
                    {
                        n.x_pub = Some(k);
                    }
                }
                true
            }
            Some(KIND_ANSWER) => {
                if let Some(n) = self.find(iface, peer)
                    && n.nonce == nonce
                {
                    n.answers = true;
                    if n.x_pub.is_none()
                        && !n.key_verified
                        && let Some(k) = key
                    {
                        n.x_pub = Some(k);
                    }
                }
                true
            }
            _ => false,
        }
    }

    fn write(buf: &mut [u8], kind: u8, nonce: u32, key: Option<&[u8; 32]>) -> Option<usize> {
        let len = if key.is_some() {
            PROBE_KEY_LEN
        } else {
            PROBE_LEN
        };
        let o = buf.get_mut(..len)?;
        o[0] = super::arq::type_byte();
        o[1] = kind;
        o[2..PROBE_LEN].copy_from_slice(&nonce.to_le_bytes());
        if let Some(k) = key {
            o[PROBE_LEN..PROBE_KEY_LEN].copy_from_slice(k);
        }
        Some(len)
    }

    /// The next answer or probe to send at `now`, written into `buf` (without hop-key exchange).
    #[cfg(test)]
    pub fn poll(&mut self, now: Instant, buf: &mut [u8]) -> Option<(IfaceId, PeerId, usize)> {
        self.poll_with_key(now, None, buf)
    }

    /// The next answer or probe to send at `now`, written into `buf`, optionally exchanging
    /// `my_x_pub` once per neighbour for hop-sealed initiations (docs/milestone-5.5.md §2.6).
    pub fn poll_with_key(
        &mut self,
        now: Instant,
        my_x_pub: Option<&[u8; 32]>,
        buf: &mut [u8],
    ) -> Option<(IfaceId, PeerId, usize)> {
        if let Some(k) = self.answers.iter().position(ZeroOpt::is_some) {
            let (i, p, nonce, want_key) = self.answers[k].take()?;
            let key = my_x_pub.filter(|_| want_key && buf.len() >= PROBE_KEY_LEN);
            return Some((i, p, Self::write(buf, KIND_ANSWER, nonce, key)?));
        }
        for n in self.nbs.iter_mut().flatten() {
            if n.key_pending
                && n.x_pub.is_none()
                && !n.key_asked
                && n.period_ms < 60_000
                && buf.len() >= PROBE_KEY_LEN
                && let Some(key) = my_x_pub
            {
                n.key_pending = false;
                n.key_asked = true;
                self.nonce = self
                    .nonce
                    .wrapping_mul(1_664_525)
                    .wrapping_add(1_013_904_223)
                    | 1;
                n.nonce = self.nonce;
                let (i, p) = (n.iface, n.peer);
                return Some((i, p, Self::write(buf, KIND_PROBE, self.nonce, Some(key))?));
            }
            if !n.watched || now < n.due() || n.misses >= MISSES {
                continue;
            }
            if n.probe.is_some() {
                n.misses += 1;
                if n.misses >= MISSES {
                    continue;
                }
            }
            // Never 0: [`Nb::nonce`] 0 means "never probed".
            self.nonce = self
                .nonce
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223)
                | 1;
            n.probe = Some((now, self.nonce));
            n.nonce = self.nonce;
            let (i, p) = (n.iface, n.peer);
            // Only attach the 32-byte hop key once on non-ultra-slow links (period < 60 s).
            let key = if n.x_pub.is_none()
                && !n.key_asked
                && n.period_ms < 60_000
                && buf.len() >= PROBE_KEY_LEN
            {
                n.key_asked = true;
                my_x_pub
            } else {
                None
            };
            return Some((i, p, Self::write(buf, KIND_PROBE, self.nonce, key)?));
        }
        None
    }

    /// A neighbour that knows probes and missed [`MISSES`] of them, once (it is forgotten).
    pub fn lost(&mut self) -> Option<(IfaceId, PeerId)> {
        let k = self
            .nbs
            .iter()
            .position(|n| n.is_some_and(|n| n.answers && n.misses >= MISSES))?;
        let n = self.nbs[k].take()?;
        Some((n.iface, n.peer))
    }

    /// When [`Self::poll`] next has something to do.
    /// (Answers to send go out with the next [`Self::poll`], right after the probe arrived.)
    pub fn next_timeout(&self) -> Option<Instant> {
        // A loss to report ([`Self::lost`]): due at once.
        if let Some(n) = self
            .nbs
            .iter()
            .flatten()
            .find(|n| n.answers && n.misses >= MISSES)
        {
            return Some(n.heard);
        }
        self.nbs
            .iter()
            .flatten()
            .filter(|n| n.watched && n.misses < MISSES)
            .map(Nb::due)
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(ms: u64) -> Instant {
        Instant::from_ms(ms)
    }

    #[test]
    fn period_scales_with_the_link() {
        assert_eq!(period_ms(u64::MAX), MIN_PERIOD_MS);
        assert_eq!(period_ms(100_000_000), MIN_PERIOD_MS);
        // 64 B at 40 bit/s is 12.8 s; × 125 = 1600 s.
        assert_eq!(period_ms(40), 1_600_000);
    }

    #[test]
    fn a_quiet_neighbour_is_probed_and_reported_after_three_misses() {
        let (mut a, mut b) = (Liveness::new(), Liveness::new());
        a.watch(t(0), 1, 7, 1000);
        let mut buf = [0u8; 16];
        // First probe right away: b answers, so a knows b answers probes.
        let (i, p, n) = a.poll(t(0), &mut buf).unwrap();
        assert_eq!((i, p, n), (1, 7, PROBE_LEN));
        assert!(b.on_packet(1, 9, &buf[..n]));
        let (_, _, n) = b.poll(t(1001), &mut buf).unwrap();
        // As in the node: heard first, then read.
        a.heard(t(1002), 1, 7);
        assert!(a.on_packet(1, 7, &buf[..n]));
        // Then b dies: probes at +1, +2, +3 s; reported at the third miss.
        let mut sent = 0;
        let mut now = 1002;
        while a.lost().is_none() {
            now += 100;
            assert!(now < 10_000, "never reported");
            if a.poll(t(now), &mut buf).is_some() {
                sent += 1;
            }
        }
        assert_eq!(sent, MISSES);
        assert!((4000..=5100).contains(&now), "{now}");
        assert_eq!(a.next_timeout(), None);
    }

    #[test]
    fn a_neighbour_that_never_answered_is_not_reported() {
        let mut a = Liveness::new();
        a.watch(t(0), 1, 7, 1000);
        let mut buf = [0u8; 16];
        for ms in (0..20_000).step_by(100) {
            let _ = a.poll(t(ms), &mut buf);
            assert_eq!(a.lost(), None);
        }
    }

    #[test]
    fn traffic_counts_as_alive_and_refresh_drops_unused() {
        let mut a = Liveness::new();
        a.watch(t(0), 1, 7, 1000);
        a.watch(t(0), 2, 8, 1000);
        let mut buf = [0u8; 16];
        // Both get their first probe at once.
        assert!(a.poll(t(0), &mut buf).is_some());
        assert!(a.poll(t(0), &mut buf).is_some());
        assert_eq!(a.poll(t(0), &mut buf), None);
        a.heard(t(900), 1, 7);
        let (i, p, _) = a.poll(t(1000), &mut buf).unwrap();
        assert_eq!((i, p), (2, 8));
        assert_eq!(a.poll(t(1000), &mut buf), None);
        a.begin_refresh();
        a.watch(t(1000), 1, 7, 1000);
        a.end_refresh();
        assert_eq!(a.nbs.iter().flatten().count(), 1);
    }

    #[test]
    fn first_probe_exchanges_hop_keys_then_stays_six_bytes() {
        let (mut a, mut b) = (Liveness::new(), Liveness::new());
        let ka = [0x11u8; 32];
        let kb = [0x22u8; 32];
        a.watch(t(0), 0, 1, 1000);
        b.watch(t(0), 0, 2, 1000);
        let mut buf = [0u8; 64];
        // First probe carries A's key (38 B); B learns A's key immediately and answers with B's key (38 B).
        let (_, _, n) = a.poll_with_key(t(0), Some(&ka), &mut buf).unwrap();
        assert_eq!(n, PROBE_KEY_LEN);
        assert!(b.on_packet(0, 2, &buf[..n]));
        assert_eq!(b.hop_key(0, 2), Some(ka));
        let (_, _, n) = b.poll_with_key(t(10), Some(&kb), &mut buf).unwrap();
        assert_eq!(n, PROBE_KEY_LEN);
        a.heard(t(20), 0, 1);
        assert!(a.on_packet(0, 1, &buf[..n]));
        assert_eq!(a.hop_key(0, 1), Some(kb));
        // Subsequent periodic probe and answer are both the original 6 bytes.
        let (_, _, n) = a.poll_with_key(t(1020), Some(&ka), &mut buf).unwrap();
        assert_eq!(n, PROBE_LEN);
        assert!(b.on_packet(0, 2, &buf[..n]));
        let (_, _, n) = b.poll_with_key(t(1030), Some(&kb), &mut buf).unwrap();
        assert_eq!(n, PROBE_LEN);
    }
}

//! Hop recovery on `arq=on` interfaces.
//!
//! Every unicast frame sent on such an interface goes in a link-local wrapper with a per-neighbour
//! sequence number ([`CONTROL_HOP`] kind 0). The neighbour acknowledges them (kind 1: the largest
//! sequence number received and a mask of the 32 before it), every second frame, at once on a
//! gap, or after [`ACK_DELAY_US`]. The sender keeps a copy of each frame until it is
//! acknowledged and resends it **once**: when [`FAST_RESEND`] later frame is acknowledged, or
//! after the hop's RTO. End-to-end recovery stays: this only makes a lossy hop look much less
//! lossy, and paths with an `arq=on` hop tell the endpoints so their loss detection waits for
//! the hop resend before retransmitting end to end.
//!
//! Bounded and never blocking: when the copies are full, the oldest is forgotten (that frame
//! is then recovered end to end only).

use crate::node::{IfaceId, PeerId};
use crate::time::Instant;
use crate::wire::packet::{CONTROL_HOP, PacketType, TypeByte};
use crate::zero_opt::ZeroOpt;

/// Bytes the wrapper adds in front of a frame.
pub const HOP_HEADER: usize = 4;
/// Length of an acknowledgement.
pub const HOP_ACK_LEN: usize = 8;
const KIND_FRAME: u8 = 0;
const KIND_ACK: u8 = 1;

/// Frames kept for resending: 64 on a PC (`alloc`), 4 on an MCU.
pub const ARQ_FRAMES: usize = if cfg!(feature = "alloc") { 64 } else { 4 };
/// Neighbours tracked at once (least recently used forgotten).
pub const ARQ_PEERS: usize = if cfg!(feature = "alloc") { 16 } else { 4 };
/// Largest wrapped frame an MCU keeps a copy of (a LoRa frame); bigger ones go unprotected.
#[cfg(not(feature = "alloc"))]
const FRAME_MAX: usize = 256;

/// An acknowledgement waits at most this long for a second frame.
pub const ACK_DELAY_US: u64 = 5_000;
/// A frame is resent once this many later frames have been acknowledged.
pub const FAST_RESEND: u16 = 1;
/// The hop RTT before any sample (a slow radio's frame takes this long).
const INITIAL_RTT_US: u64 = 200_000;
/// A frame resent once and not acknowledged this long after (in RTOs) is forgotten.
const GIVE_UP_RTOS: u64 = 2;

pub(crate) fn type_byte() -> u8 {
    TypeByte {
        packet_type: PacketType::Control,
        flags: CONTROL_HOP,
    }
    .to_byte()
}

/// The kind of a hop control packet (`0` frame, `1` ack), if `data` is one.
pub fn hop_kind(data: &[u8]) -> Option<u8> {
    (data.first() == Some(&type_byte())).then(|| data.get(1).copied())?
}

#[cfg(feature = "alloc")]
type Data = alloc::vec::Vec<u8>;
#[cfg(feature = "alloc")]
fn data_from(b: &[u8]) -> Option<Data> {
    Some(b.to_vec())
}
#[cfg(feature = "alloc")]
fn data_bytes(d: &Data) -> &[u8] {
    d
}

#[cfg(not(feature = "alloc"))]
#[derive(Debug, Clone)]
struct Data {
    len: u16,
    b: [u8; FRAME_MAX],
}
#[cfg(not(feature = "alloc"))]
fn data_from(src: &[u8]) -> Option<Data> {
    let mut b = [0; FRAME_MAX];
    b.get_mut(..src.len())?.copy_from_slice(src);
    Some(Data {
        len: src.len() as u16,
        b,
    })
}
#[cfg(not(feature = "alloc"))]
fn data_bytes(d: &Data) -> &[u8] {
    &d.b[..usize::from(d.len)]
}

#[derive(Debug, Clone)]
struct Frame {
    iface: IfaceId,
    peer: PeerId,
    seq: u16,
    sent: Instant,
    resent: bool,
    /// Resend at the next poll (a later frame was acknowledged).
    due: bool,
    /// The wrapped frame, as sent.
    data: Data,
}

#[derive(Debug, Clone, Copy)]
struct Peer {
    iface: IfaceId,
    peer: PeerId,
    used: Instant,
    // Sending side.
    next_seq: u16,
    srtt_us: u64,
    var_us: u64,
    has_rtt: bool,
    /// The last acknowledgement that acknowledged a frame. The RTO runs from here or the
    /// frame's send time, whichever is later: a frame waiting in the link's queue behind
    /// others that are being acknowledged isn't late (a lost one is caught by
    /// [`FAST_RESEND`]); the RTO is for when acknowledgements stop.
    progress: Instant,
    /// The interface's rate in bit/s (`u64::MAX`: unknown): a frame can't be acknowledged
    /// before the link has sent it and the unacknowledged frames before it.
    bps: u64,
    /// RTOs in a row without progress: each doubles the RTO.
    backoff: u8,
    // Receiving side.
    rx: SeqWindow,
    /// Frames received since the last acknowledgement.
    unacked: u8,
    ack_at: Option<Instant>,
}

impl Peer {
    fn new(iface: IfaceId, peer: PeerId, now: Instant) -> Peer {
        Peer {
            iface,
            peer,
            used: now,
            next_seq: 0,
            srtt_us: INITIAL_RTT_US,
            var_us: INITIAL_RTT_US / 2,
            has_rtt: false,
            progress: now,
            bps: u64::MAX,
            backoff: 0,
            rx: SeqWindow::new(),
            unacked: 0,
            ack_at: None,
        }
    }

    fn rto_us(&self) -> u64 {
        (self.srtt_us + 4 * self.var_us + ACK_DELAY_US) << self.backoff.min(4)
    }

    /// Time for the link to send `bytes`.
    fn tx_us(&self, bytes: u64) -> u64 {
        match self.bps {
            u64::MAX | 0 => 0,
            bps => bytes.saturating_mul(8_000_000) / bps,
        }
    }

    fn rtt_sample(&mut self, us: u64) {
        if self.has_rtt {
            let d = self.srtt_us.abs_diff(us);
            self.var_us = (3 * self.var_us + d) / 4;
            self.srtt_us = (7 * self.srtt_us + us) / 8;
        } else {
            self.has_rtt = true;
            self.srtt_us = us;
            self.var_us = us / 2;
        }
    }
}

/// The receiving side's window over the 16-bit, wrapping sequence numbers: the largest
/// received and which of the 32 before it were. Its own type, with no other fields, so the Lean
/// proofs (docs/proofs/lean/) can translate exactly this code.
#[derive(Debug, Clone, Copy)]
struct SeqWindow {
    any: bool,
    largest: u16,
    /// Bit i: `largest - 1 - i` received.
    mask: u32,
}

impl SeqWindow {
    const fn new() -> SeqWindow {
        SeqWindow {
            any: false,
            largest: 0,
            mask: 0,
        }
    }

    /// Records `seq`; false if it was received already.
    fn receive(&mut self, seq: u16) -> bool {
        if !self.any {
            self.any = true;
            self.largest = seq;
            self.mask = 0;
            return true;
        }
        let ahead = seq.wrapping_sub(self.largest);
        if ahead == 0 {
            return false;
        }
        if ahead < 0x8000 {
            // Newer: shift the window.
            let shift = u32::from(ahead);
            self.mask = if shift > 32 {
                0
            } else {
                // The old largest becomes bit (shift - 1).
                let m = if shift == 32 { 0 } else { self.mask << shift };
                m | 1 << (shift - 1)
            };
            self.largest = seq;
            return true;
        }
        let behind = self.largest.wrapping_sub(seq);
        if behind > 32 {
            // Older than the window: let it through (end to end drops a duplicate).
            return true;
        }
        let bit = 1u32 << (behind - 1);
        if self.mask & bit != 0 {
            return false;
        }
        self.mask |= bit;
        true
    }

    /// Received already?
    fn seen(&self, seq: u16) -> bool {
        if !self.any {
            return false;
        }
        let behind = self.largest.wrapping_sub(seq);
        behind == 0 || (behind <= 32 && self.mask & (1 << (behind - 1)) != 0)
    }

    /// Acknowledged by (`largest`, `mask`)?
    fn acked(seq: u16, largest: u16, mask: u32) -> bool {
        let behind = largest.wrapping_sub(seq);
        behind == 0 || (behind <= 32 && mask & (1 << (behind - 1)) != 0)
    }
}

/// Counters, for stats.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArqStats {
    /// Frames wrapped and sent.
    pub frames: u64,
    /// Frames resent.
    pub resent: u64,
    /// Frames given up on (resent once and still not acknowledged, or pushed out).
    pub given_up: u64,
    /// Duplicate frames received and dropped.
    pub duplicates: u64,
    /// Acknowledgements sent.
    pub acks: u64,
}

impl ArqStats {
    /// Counters before any traffic has been processed.
    pub const ZERO: Self = ArqStats {
        frames: 0,
        resent: 0,
        given_up: 0,
        duplicates: 0,
        acks: 0,
    };
}

/// The hop-recovery state of a node: its neighbours on `arq=on` interfaces and the frames it
/// may still resend.
#[derive(Debug, Clone)]
pub struct Arq {
    peers: [ZeroOpt<Peer>; ARQ_PEERS],
    frames: [ZeroOpt<Frame>; ARQ_FRAMES],
    pub stats: ArqStats,
}

impl Default for Arq {
    fn default() -> Self {
        Self::new()
    }
}

impl Arq {
    pub const fn new() -> Arq {
        Arq {
            peers: [ZeroOpt::NONE; ARQ_PEERS],
            frames: [const { ZeroOpt::NONE }; ARQ_FRAMES],
            stats: ArqStats::ZERO,
        }
    }

    fn peer(&mut self, iface: IfaceId, peer: PeerId, now: Instant) -> &mut Peer {
        let k = match self
            .peers
            .iter()
            .position(|p| p.is_some_and(|p| (p.iface, p.peer) == (iface, peer)))
        {
            Some(k) => k,
            None => {
                let k = self
                    .peers
                    .iter()
                    .position(ZeroOpt::is_none)
                    .unwrap_or_else(|| {
                        (0..ARQ_PEERS)
                            .min_by_key(|&k| self.peers[k].as_ref().map_or(0, |p| p.used.as_us()))
                            .unwrap_or(0)
                    });
                if let ZeroOpt::Some(old) = self.peers[k] {
                    self.forget(old.iface, old.peer);
                }
                self.peers[k] = ZeroOpt::Some(Peer::new(iface, peer, now));
                k
            }
        };
        let p = self.peers[k].as_mut().expect("just set");
        p.used = now;
        p
    }

    /// Forgets a neighbour (its link went down): its frames aren't resent.
    pub fn forget(&mut self, iface: IfaceId, peer: PeerId) {
        for f in &mut self.frames {
            if f.as_ref()
                .is_some_and(|f| (f.iface, f.peer) == (iface, peer))
            {
                f.clear();
            }
        }
        for p in &mut self.peers {
            if p.is_some_and(|p| (p.iface, p.peer) == (iface, peer)) {
                p.clear();
            }
        }
    }

    /// Wraps the `len`-byte frame at the start of `buf` in place for `(iface, peer)` (an
    /// interface of `bps` bit/s, `u64::MAX` if unknown) and keeps a copy to resend. Returns the
    /// wrapped length, or `None` (frame unchanged) if `buf` has no room for [`HOP_HEADER`] more
    /// bytes.
    pub fn wrap(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        bps: u64,
        buf: &mut [u8],
        len: usize,
    ) -> Option<usize> {
        let total = len + HOP_HEADER;
        if buf.len() < total {
            return None;
        }
        let p = self.peer(iface, peer, now);
        p.bps = bps;
        let seq = p.next_seq;
        p.next_seq = seq.wrapping_add(1);
        buf.copy_within(..len, HOP_HEADER);
        buf[0] = type_byte();
        buf[1] = KIND_FRAME;
        buf[2..4].copy_from_slice(&seq.to_le_bytes());
        self.stats.frames += 1;
        if let Some(data) = data_from(&buf[..total]) {
            let k = match self.frames.iter().position(ZeroOpt::is_none) {
                Some(k) => k,
                None => {
                    // Full: forget the oldest.
                    self.stats.given_up += 1;
                    (0..ARQ_FRAMES)
                        .min_by_key(|&k| self.frames[k].as_ref().map_or(0, |f| f.sent.as_us()))
                        .unwrap_or(0)
                }
            };
            self.frames[k] = ZeroOpt::Some(Frame {
                iface,
                peer,
                seq,
                sent: now,
                resent: false,
                due: false,
                data,
            });
        }
        Some(total)
    }

    /// Looks at a wrapped frame without recording it: `None` if malformed, `Some(None)` for a
    /// duplicate, else `Some(Some(offset of the packet inside))`. A relay checks first, then
    /// records it with [`Self::on_frame`] only once it has forwarded it.
    pub fn check_frame(&self, iface: IfaceId, peer: PeerId, data: &[u8]) -> Option<Option<usize>> {
        if hop_kind(data) != Some(KIND_FRAME) || data.len() <= HOP_HEADER {
            return None;
        }
        let seq = u16::from_le_bytes([data[2], data[3]]);
        let dup = self
            .peers
            .iter()
            .flatten()
            .find(|p| (p.iface, p.peer) == (iface, peer))
            .is_some_and(|p| p.rx.seen(seq));
        Some((!dup).then_some(HOP_HEADER))
    }

    /// A wrapped frame arrived: returns the offset of the packet inside, or `None` to drop it
    /// (malformed, or a duplicate: a resend whose first copy did arrive).
    pub fn on_frame(
        &mut self,
        now: Instant,
        iface: IfaceId,
        peer: PeerId,
        data: &[u8],
    ) -> Option<usize> {
        if hop_kind(data) != Some(KIND_FRAME) || data.len() <= HOP_HEADER {
            return None;
        }
        let seq = u16::from_le_bytes([data[2], data[3]]);
        let p = self.peer(iface, peer, now);
        let was = p.rx.largest;
        let fresh = p.rx.receive(seq);
        // A gap (or a duplicate: our ack was lost) is acknowledged at once; else every
        // second frame, or after the delay.
        let gap = p.rx.any && seq.wrapping_sub(was) > 1 && seq.wrapping_sub(was) < 0x8000;
        p.unacked = p.unacked.saturating_add(1);
        if !fresh || gap || p.unacked >= 2 {
            p.ack_at = Some(now);
        } else if p.ack_at.is_none() {
            p.ack_at = Some(now.add_us(ACK_DELAY_US));
        }
        if !fresh {
            self.stats.duplicates += 1;
            return None;
        }
        Some(HOP_HEADER)
    }

    /// An acknowledgement arrived. False if malformed.
    pub fn on_ack(&mut self, now: Instant, iface: IfaceId, peer: PeerId, data: &[u8]) -> bool {
        if hop_kind(data) != Some(KIND_ACK) || data.len() < HOP_ACK_LEN {
            return false;
        }
        let largest = u16::from_le_bytes([data[2], data[3]]);
        let mask = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        let mut sample = None;
        let mut progress = false;
        for slot in &mut self.frames {
            let Some(f) = slot.as_mut() else { continue };
            if (f.iface, f.peer) != (iface, peer) {
                continue;
            }
            if SeqWindow::acked(f.seq, largest, mask) {
                if !f.resent && f.seq == largest {
                    sample = Some(now.since_us(f.sent));
                }
                progress = true;
                slot.clear();
            } else if !f.resent {
                let behind = largest.wrapping_sub(f.seq);
                if (FAST_RESEND..0x8000).contains(&behind) {
                    f.due = true;
                }
            }
        }
        let p = self.peer(iface, peer, now);
        if let Some(us) = sample {
            p.rtt_sample(us);
        }
        if progress {
            p.progress = now;
            p.backoff = 0;
        }
        true
    }

    /// The next acknowledgement or resend due at `now`, written into `buf`: its interface,
    /// neighbour and length.
    pub fn poll(&mut self, now: Instant, buf: &mut [u8]) -> Option<(IfaceId, PeerId, usize)> {
        for p in self.peers.iter_mut().flatten() {
            if p.ack_at.is_some_and(|t| t <= now) {
                let out = buf.get_mut(..HOP_ACK_LEN)?;
                out[0] = type_byte();
                out[1] = KIND_ACK;
                out[2..4].copy_from_slice(&p.rx.largest.to_le_bytes());
                out[4..8].copy_from_slice(&p.rx.mask.to_le_bytes());
                p.ack_at = None;
                p.unacked = 0;
                self.stats.acks += 1;
                return Some((p.iface, p.peer, HOP_ACK_LEN));
            }
        }
        for k in 0..ARQ_FRAMES {
            let Some(f) = self.frames[k].as_ref() else {
                continue;
            };
            let (rto, base) = self.timer(f);
            if f.resent {
                if now.since_us(base) >= GIVE_UP_RTOS * rto {
                    self.frames[k].clear();
                    self.stats.given_up += 1;
                }
                continue;
            }
            let timed_out = now.since_us(base) >= rto;
            if !(f.due || timed_out) {
                continue;
            }
            if !f.due {
                let key = (f.iface, f.peer);
                if let Some(p) = self
                    .peers
                    .iter_mut()
                    .flatten()
                    .find(|p| (p.iface, p.peer) == key)
                {
                    p.backoff = p.backoff.saturating_add(1);
                }
            }
            let Some(f) = self.frames[k].as_ref() else {
                continue;
            };
            let d = data_bytes(&f.data);
            let out = buf.get_mut(..d.len())?;
            out.copy_from_slice(d);
            let (iface, peer, len) = (f.iface, f.peer, d.len());
            let f = self.frames[k].as_mut()?;
            f.resent = true;
            f.due = false;
            f.sent = now;
            self.stats.resent += 1;
            return Some((iface, peer, len));
        }
        None
    }

    /// A frame's RTO and the time it runs from. The RTO includes the time the link needs for
    /// the unacknowledged frames to that neighbour sent up to this one (they may all be queued
    /// in the driver or the radio when it was handed over).
    fn timer(&self, f: &Frame) -> (u64, Instant) {
        let key = (f.iface, f.peer);
        match self
            .peers
            .iter()
            .flatten()
            .find(|p| (p.iface, p.peer) == key)
        {
            Some(p) => {
                let ahead: u64 = self
                    .frames
                    .iter()
                    .flatten()
                    .filter(|g| (g.iface, g.peer) == key && g.sent <= f.sent)
                    .map(|g| data_bytes(&g.data).len() as u64)
                    .sum();
                (p.rto_us() + p.tx_us(ahead), f.sent.max(p.progress))
            }
            None => (INITIAL_RTT_US * 3, f.sent),
        }
    }

    /// When [`Self::poll`] next has something to do.
    pub fn next_timeout(&self) -> Option<Instant> {
        let mut next: Option<Instant> = None;
        let mut take = |t: Instant| next = Some(next.map_or(t, |n: Instant| n.min(t)));
        for p in self.peers.iter().flatten() {
            if let Some(t) = p.ack_at {
                take(t);
            }
        }
        for f in self.frames.iter().flatten() {
            let (rto, base) = self.timer(f);
            if f.due {
                take(f.sent);
            } else if f.resent {
                take(base.add_us(GIVE_UP_RTOS * rto));
            } else {
                take(base.add_us(rto));
            }
        }
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(ms: u64) -> Instant {
        Instant::from_ms(ms)
    }

    /// Wraps `n` 4-byte packets from `a` to neighbour 7 on interface 1; returns the frames.
    fn send(a: &mut Arq, now: Instant, n: u8) -> [[u8; 8]; 8] {
        let mut out = [[0u8; 8]; 8];
        for (i, o) in out.iter_mut().enumerate().take(usize::from(n)) {
            // A data packet's type byte (0), then a marker.
            o[1] = i as u8;
            assert_eq!(a.wrap(now, 1, 7, u64::MAX, o, 4), Some(8));
        }
        out
    }

    #[test]
    fn frames_are_acked_every_second_and_forgotten() {
        let (mut a, mut b) = (Arq::new(), Arq::new());
        let f = send(&mut a, t(0), 2);
        assert_eq!(b.on_frame(t(10), 1, 9, &f[0]), Some(HOP_HEADER));
        let mut buf = [0u8; 64];
        assert_eq!(b.poll(t(10), &mut buf), None, "waits for a second frame");
        assert_eq!(b.next_timeout(), Some(t(10).add_us(ACK_DELAY_US)));
        assert_eq!(b.on_frame(t(11), 1, 9, &f[1]), Some(HOP_HEADER));
        let (i, p, n) = b.poll(t(11), &mut buf).unwrap();
        assert_eq!((i, p, n), (1, 9, HOP_ACK_LEN));
        assert!(a.on_ack(t(22), 1, 7, &buf[..n]));
        assert!(a.frames.iter().all(ZeroOpt::is_none));
        assert_eq!(a.peers[0].as_ref().unwrap().srtt_us, 22_000);
        assert_eq!(a.poll(t(1000), &mut buf), None);
    }

    #[test]
    fn a_lost_frame_is_resent_once_after_fast_resend() {
        let (mut a, mut b) = (Arq::new(), Arq::new());
        let f = send(&mut a, t(0), 3);
        let mut buf = [0u8; 64];
        let mut ack = [0u8; 8];
        for k in [0, 2] {
            b.on_frame(t(10), 1, 9, &f[k]);
            if let Some((_, _, n)) = b.poll(t(10), &mut buf) {
                ack.copy_from_slice(&buf[..n]);
            }
        }
        a.on_ack(t(20), 1, 7, &ack);
        let (_, p, n) = a.poll(t(20), &mut buf).unwrap();
        assert_eq!((p, &buf[..n]), (7, &f[1][..]));
        assert_eq!(a.stats.resent, 1);
        // Not twice.
        assert_eq!(a.poll(t(20), &mut buf), None);
        // The resend arrives; a second copy is a duplicate.
        assert_eq!(b.on_frame(t(30), 1, 9, &f[1]), Some(HOP_HEADER));
        assert_eq!(b.on_frame(t(31), 1, 9, &f[1]), None);
        assert_eq!(b.stats.duplicates, 1);
        // Given up two RTOs later if never acknowledged.
        let give_up = a.next_timeout().unwrap();
        assert!(give_up > t(20));
        assert_eq!(a.poll(give_up, &mut buf), None);
        assert!(a.frames.iter().all(ZeroOpt::is_none));
        assert_eq!(a.stats.given_up, 1);
    }

    #[test]
    fn an_unacked_frame_is_resent_after_the_rto() {
        let mut a = Arq::new();
        let f = send(&mut a, t(0), 1);
        let mut buf = [0u8; 64];
        let at = a.next_timeout().unwrap();
        assert_eq!(
            at.as_us(),
            INITIAL_RTT_US + 4 * INITIAL_RTT_US / 2 + ACK_DELAY_US
        );
        assert_eq!(a.poll(Instant::from_us(at.as_us() - 1), &mut buf), None);
        let (_, _, n) = a.poll(at, &mut buf).unwrap();
        assert_eq!(&buf[..n], &f[0][..]);
    }

    #[test]
    fn sequence_window_wraps_and_drops_duplicates() {
        let mut p = SeqWindow::new();
        assert!(p.receive(65534));
        assert!(p.receive(1)); // 65535 and 0 missing
        assert_eq!(p.largest, 1);
        assert_eq!(p.mask, 0b100);
        assert!(p.receive(65535));
        assert!(!p.receive(65535));
        assert!(SeqWindow::acked(65535, 1, p.mask));
        assert!(!SeqWindow::acked(0, 1, p.mask));
        assert!(p.receive(0));
        assert!(!p.receive(1));
        // Far ahead resets the window.
        assert!(p.receive(1000));
        assert_eq!(p.mask, 0);
    }

    #[test]
    fn full_copies_forget_the_oldest() {
        let mut a = Arq::new();
        for k in 0..ARQ_FRAMES as u64 + 1 {
            let mut buf = [0u8; 8];
            a.wrap(t(k), 1, 7, u64::MAX, &mut buf, 4).unwrap();
        }
        assert_eq!(a.stats.given_up, 1);
        assert!(a.frames.iter().flatten().all(|f| f.seq != 0));
    }
}

//! CAN framing: packets over a CAN bus, classic CAN (8-byte frames) or CAN FD (up to 64).
//!
//! Every frame uses a 29-bit extended identifier `prefix(13) ‖ dst(8) ‖ src(8)`:
//! - `prefix` marks Kin's frames on a bus shared with other traffic (default [`DEFAULT_PREFIX`]).
//!   CAN arbitration gives lower identifiers priority, so the prefix also sets Kin's priority.
//! - `dst` is the receiving node's bus address, or [`BROADCAST`].
//! - `src` is the sender's own address (1–254, unique on the bus). Two senders can't use the
//!   same identifier at once, and frames from one sender arrive in order, so `src` is all a
//!   receiver needs to put a packet back together.
//!
//! A packet is sent as `packet ‖ crc16 LE` ([`super::serial::crc16`]) cut into frames. Each
//! frame starts with a header byte `tid(2) ‖ start(1) ‖ end(1) ‖ seq(4)`: a 2-bit transfer
//! number, the first and last frame flags, and the frame's number modulo 16. The first frame
//! then carries the packet length (u16 LE). A missing frame shows as a sequence gap, a wrong
//! length or a bad CRC; the packet is dropped (sessions recover lost packets). CAN's own
//! frame CRC already drops corrupted frames; the packet CRC catches lost runs of frames.
//!
//! On CAN FD, frames carry up to 63 bytes of data, and the last one is padded with zeros to a
//! length the bus allows (12, 16, 20, 24, 32, 48 or 64). The format is otherwise the same, so a
//! node can receive both.

use super::serial::crc16;

/// Default identifier prefix (13 bits).
pub const DEFAULT_PREFIX: u16 = 0x0B1;
/// The destination address of a frame for every node on the bus.
pub const BROADCAST: u8 = 0xFF;
/// Data bytes in a classic CAN frame.
pub const CLASSIC_LEN: usize = 8;
/// Data bytes in the largest CAN FD frame.
pub const FD_LEN: usize = 64;
/// Largest packet a frame sequence can carry.
pub const MAX_PACKET: usize = u16::MAX as usize - 2;

const START: u8 = 0x20;
const END: u8 = 0x10;

/// The 29-bit identifier for a frame from `src` to `dst`.
pub const fn can_id(prefix: u16, dst: u8, src: u8) -> u32 {
    ((prefix as u32 & 0x1FFF) << 16) | ((dst as u32) << 8) | src as u32
}

/// `(dst, src)` of a 29-bit identifier with `prefix`, or `None` for someone else's frame.
pub const fn parse_id(id: u32, prefix: u16) -> Option<(u8, u8)> {
    if (id >> 16) & 0x1FFF != prefix as u32 & 0x1FFF {
        return None;
    }
    Some(((id >> 8) as u8, id as u8))
}

/// The smallest CAN FD data length that holds `n` bytes.
pub const fn fd_len(n: usize) -> usize {
    match n {
        0..=8 => n,
        9..=12 => 12,
        13..=16 => 16,
        17..=20 => 20,
        21..=24 => 24,
        25..=32 => 32,
        33..=48 => 48,
        _ => 64,
    }
}

/// Number of frames a packet of `len` bytes takes with frames of `frame_len` data bytes.
pub const fn frame_count(len: usize, frame_len: usize) -> usize {
    // First frame: header and length; every frame: header.
    let body = len + 2 + 2;
    body.div_ceil(frame_len - 1)
}

/// Cuts one packet into frames ([`Segmenter::next_frame`]).
#[derive(Debug, Clone)]
pub struct Segmenter<'a> {
    packet: &'a [u8],
    crc: [u8; 2],
    /// Bytes of `len ‖ packet ‖ crc` sent so far.
    pos: usize,
    seq: u8,
    tid: u8,
    frame_len: usize,
    fd: bool,
}

impl<'a> Segmenter<'a> {
    /// Frames for `packet` with transfer number `tid` (0–3, varied per packet by the sender),
    /// `frame_len` data bytes per frame ([`CLASSIC_LEN`], or up to [`FD_LEN`] with `fd`).
    /// `None` if the packet is too long or the frame length invalid.
    pub fn new(packet: &'a [u8], tid: u8, frame_len: usize, fd: bool) -> Option<Self> {
        let ok = if fd {
            (CLASSIC_LEN..=FD_LEN).contains(&frame_len) && fd_len(frame_len) == frame_len
        } else {
            frame_len == CLASSIC_LEN
        };
        (ok && packet.len() <= MAX_PACKET).then(|| Segmenter {
            packet,
            crc: crc16(packet).to_le_bytes(),
            pos: 0,
            seq: 0,
            tid: tid & 3,
            frame_len,
            fd,
        })
    }

    fn total(&self) -> usize {
        2 + self.packet.len() + 2
    }

    fn byte(&self, i: usize) -> u8 {
        let n = self.packet.len();
        match i {
            0 => n as u8,
            1 => (n >> 8) as u8,
            _ if i - 2 < n => self.packet[i - 2],
            _ => self.crc[i - 2 - n],
        }
    }

    /// Writes the next frame's data into `out` and returns its length, or `None` when every
    /// frame was written.
    pub fn next_frame(&mut self, out: &mut [u8; FD_LEN]) -> Option<usize> {
        let total = self.total();
        if self.pos >= total {
            return None;
        }
        let take = (self.frame_len - 1).min(total - self.pos);
        let mut h = (self.tid << 6) | (self.seq & 0x0F);
        if self.pos == 0 {
            h |= START;
        }
        if self.pos + take == total {
            h |= END;
        }
        out[0] = h;
        for k in 0..take {
            out[1 + k] = self.byte(self.pos + k);
        }
        self.pos += take;
        self.seq = self.seq.wrapping_add(1);
        let mut len = 1 + take;
        if self.fd {
            let padded = fd_len(len);
            out[len..padded].fill(0);
            len = padded;
        }
        Some(len)
    }
}

/// Why a frame sequence was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Dropped {
    /// A frame came out of order or from a different transfer.
    Gap,
    /// The announced length is larger than the buffer.
    TooLong,
    /// The packet CRC didn't match.
    Crc,
}

/// What [`Reassembler::push`] produced.
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// A complete packet from the frame's sender.
    Packet(&'a [u8]),
    /// A partial packet was dropped.
    Dropped(Dropped),
}

#[derive(Debug, Clone)]
struct Slot<const N: usize> {
    src: u8,
    used: bool,
    active: bool,
    tid: u8,
    next: u8,
    /// Packet length plus the CRC.
    want: usize,
    got: usize,
    /// When this slot was last used ([`Reassembler::push`] count).
    age: u32,
    buf: [u8; N],
}

/// Puts packets back together, for up to `S` senders at once with packets of up to `N - 2`
/// bytes. Fixed size: the same code runs on an MCU.
#[derive(Debug, Clone)]
pub struct Reassembler<const N: usize, const S: usize> {
    slots: [Slot<N>; S],
    clock: u32,
}

impl<const N: usize, const S: usize> Default for Reassembler<N, S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, const S: usize> Reassembler<N, S> {
    /// Creates a reassembler with no packets in progress.
    pub const fn new() -> Self {
        Reassembler {
            slots: [const {
                Slot {
                    src: 0,
                    used: false,
                    active: false,
                    tid: 0,
                    next: 0,
                    want: 0,
                    got: 0,
                    age: 0,
                    buf: [0; N],
                }
            }; S],
            clock: 0,
        }
    }

    /// Takes one frame's data from `src`.
    pub fn push(&mut self, src: u8, data: &[u8]) -> Option<Event<'_>> {
        let (&h, rest) = data.split_first()?;
        self.clock = self.clock.wrapping_add(1);
        let clock = self.clock;
        let (tid, seq) = (h >> 6, h & 0x0F);
        let start = h & START != 0;
        let i = match self.slots.iter().position(|s| s.used && s.src == src) {
            Some(i) => i,
            None if !start => return None,
            None => {
                // A free slot, or the one unused longest.
                let i = (0..S)
                    .min_by_key(|&i| {
                        let s = &self.slots[i];
                        (s.used, clock.wrapping_sub(s.age) ^ u32::MAX)
                    })
                    .unwrap_or(0);
                let s = self.slots.get_mut(i)?;
                s.used = true;
                s.src = src;
                s.active = false;
                i
            }
        };
        let s = &mut self.slots[i];
        s.age = clock;
        let mut dropped = None;
        let body = if start {
            if s.active {
                dropped = Some(Dropped::Gap);
            }
            if rest.len() < 2 || seq != 0 {
                s.active = false;
                return Some(Event::Dropped(Dropped::Gap));
            }
            let want = usize::from(u16::from_le_bytes([rest[0], rest[1]])) + 2;
            if want > N {
                s.active = false;
                return Some(Event::Dropped(Dropped::TooLong));
            }
            (s.active, s.tid, s.next, s.want, s.got) = (true, tid, 1, want, 0);
            &rest[2..]
        } else {
            if !s.active {
                return None;
            }
            if tid != s.tid || seq != s.next {
                s.active = false;
                return Some(Event::Dropped(Dropped::Gap));
            }
            s.next = (s.next + 1) & 0x0F;
            rest
        };
        // Frame padding (CAN FD) beyond the packet is ignored.
        let take = body.len().min(s.want - s.got);
        s.buf[s.got..s.got + take].copy_from_slice(&body[..take]);
        s.got += take;
        let end = h & END != 0;
        if s.got < s.want {
            if end {
                s.active = false;
                return Some(Event::Dropped(Dropped::Gap));
            }
            return dropped.map(Event::Dropped);
        }
        s.active = false;
        if !end {
            return Some(Event::Dropped(Dropped::Gap));
        }
        let n = s.want - 2;
        let crc = u16::from_le_bytes([s.buf[n], s.buf[n + 1]]);
        if crc16(&s.buf[..n]) != crc {
            return Some(Event::Dropped(Dropped::Crc));
        }
        Some(Event::Packet(&s.buf[..n]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    fn frames(p: &[u8], tid: u8, len: usize, fd: bool) -> Vec<Vec<u8>> {
        let mut s = Segmenter::new(p, tid, len, fd).unwrap();
        let mut out = [0u8; FD_LEN];
        let mut v = Vec::new();
        while let Some(n) = s.next_frame(&mut out) {
            v.push(out[..n].to_vec());
        }
        v
    }

    #[test]
    fn ids() {
        let id = can_id(DEFAULT_PREFIX, 7, 3);
        assert!(id < 1 << 29);
        assert_eq!(parse_id(id, DEFAULT_PREFIX), Some((7, 3)));
        assert_eq!(parse_id(id, DEFAULT_PREFIX + 1), None);
    }

    #[test]
    fn round_trip_classic_and_fd() {
        for (len, fd) in [(8, false), (64, true), (32, true), (12, true)] {
            for n in [0usize, 1, 3, 5, 6, 7, 61, 62, 63, 200, 1400, 4000] {
                let p: Vec<u8> = (0..n).map(|i| (i * 13 + n) as u8).collect();
                let fs = frames(&p, 2, len, fd);
                assert_eq!(fs.len(), frame_count(n, len), "n={n} len={len}");
                for f in &fs {
                    assert!(f.len() <= len);
                    if fd {
                        assert_eq!(fd_len(f.len()), f.len());
                    }
                }
                let mut r = Reassembler::<4100, 2>::new();
                let mut got = None;
                for (k, f) in fs.iter().enumerate() {
                    match r.push(9, f) {
                        Some(Event::Packet(q)) => {
                            assert_eq!(k, fs.len() - 1);
                            got = Some(q.to_vec());
                        }
                        None => {}
                        Some(e) => panic!("n={n}: {e:?}"),
                    }
                }
                assert_eq!(got.as_deref(), Some(&p[..]), "n={n} len={len}");
            }
        }
    }

    #[test]
    fn interleaved_senders() {
        let a: Vec<u8> = (0..300).map(|i| i as u8).collect();
        let b: Vec<u8> = (0..500).map(|i| (i * 7) as u8).collect();
        let (fa, fb) = (frames(&a, 0, 8, false), frames(&b, 1, 8, false));
        let mut r = Reassembler::<600, 2>::new();
        let mut out = Vec::new();
        for k in 0..fa.len().max(fb.len()) {
            for (src, f) in [(1u8, fa.get(k)), (2, fb.get(k))] {
                if let Some(f) = f
                    && let Some(Event::Packet(p)) = r.push(src, f)
                {
                    out.push((src, p.to_vec()));
                }
            }
        }
        assert_eq!(out, [(1, a), (2, b)]);
    }

    #[test]
    fn losses_are_dropped_not_misjoined() {
        let p: Vec<u8> = (0..400).map(|i| (i * 3) as u8).collect();
        let fs = frames(&p, 1, 8, false);
        let mut r = Reassembler::<600, 1>::new();
        // A lost middle frame: dropped, and the next packet still arrives.
        let mut events = Vec::new();
        for (k, f) in fs.iter().enumerate() {
            if k == 10 {
                continue;
            }
            if let Some(e) = r.push(4, f) {
                events.push(matches!(e, Event::Dropped(Dropped::Gap)));
            }
        }
        assert_eq!(events, [true]);
        let mut last = None;
        for f in &fs {
            if let Some(Event::Packet(q)) = r.push(4, f) {
                last = Some(q.to_vec());
            }
        }
        assert_eq!(last, Some(p.clone()));
        // Exactly 16 frames lost: the sequence matches again, the CRC catches it.
        let mut res = None;
        for (k, f) in fs.iter().enumerate() {
            if (5..21).contains(&k) {
                continue;
            }
            if let Some(e) = r.push(4, f) {
                res = Some(matches!(e, Event::Dropped(_)));
            }
        }
        assert_eq!(res, Some(true));
        // Too long for the buffer.
        let big = [0u8; 700];
        let f = frames(&big, 0, 8, false);
        assert_eq!(r.push(4, &f[0]), Some(Event::Dropped(Dropped::TooLong)));
    }

    #[test]
    fn bad_frame_lengths_refused() {
        assert!(Segmenter::new(&[1], 0, 9, false).is_none());
        assert!(Segmenter::new(&[1], 0, 13, true).is_none());
        assert!(Segmenter::new(&[1], 0, 64, true).is_some());
    }
}

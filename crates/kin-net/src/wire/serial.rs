//! Serial framing (docs/milestone-hw.md §2): packets over a byte stream that can lose or
//! corrupt bytes (UART, USB CDC, a radio modem's serial port).
//!
//! A frame on the wire is `COBS(packet ‖ crc16 LE) ‖ 0x00`:
//! - **COBS** (Consistent Overhead Byte Stuffing) removes every zero byte, so `0x00` only ever
//!   marks a frame's end. A receiver that joins mid-stream or loses bytes resynchronises at the
//!   next zero. Overhead: 1 byte per 254 plus the delimiter.
//! - **CRC-16/CCITT-FALSE** (poly 0x1021, init 0xFFFF) over the packet drops line noise before
//!   the node spends a signature check or an AEAD open on it. It is not a security check:
//!   sessions authenticate their own packets.
//!
//! [`encode`] writes one frame into a caller buffer; [`Deframer`] cuts frames out of received
//! bytes with a fixed buffer, so the same code runs on the PC and on an MCU.

/// Bytes added around a packet of `len` bytes, at most: CRC (2), COBS code bytes, delimiter.
pub const fn max_overhead(len: usize) -> usize {
    2 + (len + 2) / 254 + 1 + 1
}

/// Largest encoded frame for a packet of `len` bytes.
pub const fn max_frame_len(len: usize) -> usize {
    len + max_overhead(len)
}

/// CRC-16/CCITT-FALSE (check value of `"123456789"`: `0x29B1`).
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Encodes `packet` as one frame into `out`; returns the frame's length (delimiter included),
/// or `None` when `out` is shorter than [`max_frame_len`] needs for this packet.
pub fn encode(packet: &[u8], out: &mut [u8]) -> Option<usize> {
    if out.len() < max_frame_len(packet.len()) {
        return None;
    }
    let crc = crc16(packet).to_le_bytes();
    let mut code_at = 0;
    let mut w = 1;
    let mut code: u8 = 1;
    for &b in packet.iter().chain(crc.iter()) {
        if b == 0 {
            out[code_at] = code;
            code_at = w;
            w += 1;
            code = 1;
        } else {
            out[w] = b;
            w += 1;
            code += 1;
            if code == 0xFF {
                out[code_at] = code;
                code_at = w;
                w += 1;
                code = 1;
            }
        }
    }
    out[code_at] = code;
    out[w] = 0;
    Some(w + 1)
}

/// Why a received frame was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Longer than the deframer's buffer.
    TooLong,
    /// A COBS code byte pointed past the frame's end.
    BadCobs,
    /// Shorter than the CRC, or the CRC didn't match.
    BadCrc,
}

/// What [`Deframer::push`] found at a delimiter.
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// A frame passed the checks; this is its packet.
    Packet(&'a [u8]),
    /// A frame was dropped.
    Dropped(FrameError),
}

/// Cuts frames out of a byte stream with an `N`-byte buffer (the largest *encoded* frame it
/// takes, delimiter excluded). Empty frames (two zeros in a row) are skipped silently: a
/// sender may send a zero first to end whatever garbage the line had before.
#[derive(Debug, Clone)]
pub struct Deframer<const N: usize> {
    buf: [u8; N],
    len: usize,
    overflow: bool,
}

impl<const N: usize> Default for Deframer<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Deframer<N> {
    /// An empty deframer.
    pub const fn new() -> Self {
        Deframer {
            buf: [0; N],
            len: 0,
            overflow: false,
        }
    }

    /// Takes one received byte. At a delimiter, returns the frame's packet or why it was dropped.
    pub fn push(&mut self, b: u8) -> Option<Event<'_>> {
        if b != 0 {
            if self.len < N {
                self.buf[self.len] = b;
                self.len += 1;
            } else {
                self.overflow = true;
            }
            return None;
        }
        let len = core::mem::take(&mut self.len);
        if core::mem::take(&mut self.overflow) {
            return Some(Event::Dropped(FrameError::TooLong));
        }
        if len == 0 {
            return None;
        }
        Some(match decode_in_place(&mut self.buf[..len]) {
            Err(e) => Event::Dropped(e),
            Ok(n) if n < 2 => Event::Dropped(FrameError::BadCrc),
            Ok(n) => {
                let (p, c) = self.buf[..n].split_at(n - 2);
                if crc16(p).to_le_bytes() == [c[0], c[1]] {
                    Event::Packet(p)
                } else {
                    Event::Dropped(FrameError::BadCrc)
                }
            }
        })
    }
}

/// Undoes COBS in place (the output is never longer than the input); returns the decoded length.
fn decode_in_place(buf: &mut [u8]) -> Result<usize, FrameError> {
    let mut r = 0;
    let mut w = 0;
    while r < buf.len() {
        let code = usize::from(buf[r]);
        if code == 0 || r + code > buf.len() {
            return Err(FrameError::BadCobs);
        }
        r += 1;
        for _ in 1..code {
            buf[w] = buf[r];
            w += 1;
            r += 1;
        }
        if code != 0xFF && r < buf.len() {
            buf[w] = 0;
            w += 1;
        }
    }
    Ok(w)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(p: &[u8]) {
        let mut out = [0u8; 2048];
        let n = encode(p, &mut out).unwrap();
        assert!(n <= max_frame_len(p.len()));
        assert_eq!(out[n - 1], 0);
        assert!(!out[..n - 1].contains(&0));
        let mut d = Deframer::<2048>::new();
        for &b in &out[..n - 1] {
            assert_eq!(d.push(b), None);
        }
        assert_eq!(d.push(0), Some(Event::Packet(p)));
    }

    #[test]
    fn crc_check_value() {
        assert_eq!(crc16(b"123456789"), 0x29B1);
    }

    #[test]
    fn known_frame() {
        // Packet [0x11, 0x00, 0x22]: CRC appended LE, then COBS.
        let crc = crc16(&[0x11, 0x00, 0x22]).to_le_bytes();
        let mut out = [0u8; 16];
        let n = encode(&[0x11, 0x00, 0x22], &mut out).unwrap();
        assert_eq!(
            &out[..n],
            &[0x02, 0x11, 0x04, 0x22, crc[0], crc[1], 0x00][..]
        );
    }

    #[test]
    fn roundtrips() {
        roundtrip(&[]);
        roundtrip(&[0]);
        roundtrip(&[0, 0, 0]);
        let mut v = [0u8; 1500];
        for (i, b) in v.iter_mut().enumerate() {
            *b = (i % 7) as u8; // Zeros every 7 bytes.
        }
        roundtrip(&v);
        let ones = [0xAAu8; 1500]; // Long runs without zeros: 254-byte blocks.
        for len in [253, 254, 255, 508, 509, 1500] {
            roundtrip(&ones[..len]);
        }
    }

    #[test]
    fn short_buffer() {
        let mut out = [0u8; 8];
        assert_eq!(encode(&[1, 2, 3, 4, 5], &mut out), None);
    }

    #[test]
    fn resync_after_garbage_and_errors() {
        let mut out = [0u8; 64];
        let n = encode(b"hello", &mut out).unwrap();
        let mut d = Deframer::<32>::new();
        // Garbage then a delimiter: dropped, then the next frame is clean.
        for &b in &[0x05, 0x01] {
            d.push(b);
        }
        assert!(matches!(d.push(0), Some(Event::Dropped(_))));
        // A flipped bit: CRC catches it.
        let mut bad = out;
        bad[2] ^= 0x10;
        let mut dropped = false;
        for &b in &bad[..n] {
            dropped |= matches!(d.push(b), Some(Event::Dropped(_)));
        }
        assert!(dropped);
        for &b in &out[..n - 1] {
            d.push(b);
        }
        assert_eq!(d.push(0), Some(Event::Packet(&b"hello"[..])));
        // Too long for the buffer.
        let mut big = [0u8; 128];
        let m = encode(&[7u8; 60], &mut big).unwrap();
        let mut last = None;
        for &b in &big[..m] {
            if let Some(Event::Dropped(e)) = d.push(b) {
                last = Some(e);
            }
        }
        assert_eq!(last, Some(FrameError::TooLong));
        // Empty frames are skipped.
        assert_eq!(d.push(0), None);
    }
}

//! KISS framing (the serial protocol of packet radio TNCs and software modems such as
//! Direwolf): `FEND ‖ command ‖ escaped data ‖ FEND`. The command byte's high nibble is the
//! TNC port, its low nibble the command; Kin only sends and accepts data frames (command 0).
//! `FEND` and `FESC` inside the data are escaped as `FESC TFEND` and `FESC TFESC`.

/// Frame delimiter.
pub const FEND: u8 = 0xC0;
/// Escape.
pub const FESC: u8 = 0xDB;
/// Escaped `FEND`.
pub const TFEND: u8 = 0xDC;
/// Escaped `FESC`.
pub const TFESC: u8 = 0xDD;

/// Largest encoded size of `len` data bytes.
pub const fn encoded_len(len: usize) -> usize {
    3 + 2 * len
}

/// Encodes `data` as a data frame for TNC `port` (0–15) into `out`; returns its length, or
/// `None` if `out` is too small.
pub fn encode(port: u8, data: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut n = 0;
    let mut put = |b: u8| -> Option<()> {
        *out.get_mut(n)? = b;
        n += 1;
        Some(())
    };
    put(FEND)?;
    put((port & 0x0F) << 4)?;
    for &b in data {
        match b {
            FEND => {
                put(FESC)?;
                put(TFEND)?;
            }
            FESC => {
                put(FESC)?;
                put(TFESC)?;
            }
            _ => put(b)?,
        }
    }
    put(FEND)?;
    Some(n)
}

/// Puts frames back together from a byte stream, with a buffer of `N` data bytes.
#[derive(Debug, Clone)]
pub struct Decoder<const N: usize> {
    buf: [u8; N],
    len: usize,
    /// Inside a frame (after its first `FEND`).
    open: bool,
    esc: bool,
    /// The frame overflowed or held a bad escape: dropped at its end.
    bad: bool,
}

impl<const N: usize> Default for Decoder<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// What [`Decoder::push`] produced.
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// A data frame for `port`.
    Data {
        /// TNC port that received the frame.
        port: u8,
        /// Decoded frame payload without the command byte.
        data: &'a [u8],
    },
    /// A frame that was too long or badly escaped.
    Bad,
}

impl<const N: usize> Decoder<N> {
    /// Creates a decoder ready for the first frame.
    pub const fn new() -> Self {
        Decoder {
            buf: [0; N],
            len: 0,
            open: false,
            esc: false,
            bad: false,
        }
    }

    /// Takes one byte.
    pub fn push(&mut self, b: u8) -> Option<Event<'_>> {
        if b == FEND {
            let (len, bad, open) = (self.len, self.bad, self.open);
            self.len = 0;
            self.esc = false;
            self.bad = false;
            self.open = true;
            // Back-to-back FENDs (and the bytes before the first one) aren't frames.
            if !open || len == 0 {
                return None;
            }
            if bad || self.esc {
                return Some(Event::Bad);
            }
            let cmd = self.buf[0];
            // Only data frames; other commands (TXDELAY, ...) only go to a TNC.
            if cmd & 0x0F != 0 {
                return None;
            }
            return Some(Event::Data {
                port: cmd >> 4,
                data: &self.buf[1..len],
            });
        }
        if !self.open || self.bad {
            return None;
        }
        let v = if self.esc {
            self.esc = false;
            match b {
                TFEND => FEND,
                TFESC => FESC,
                _ => {
                    self.bad = true;
                    return None;
                }
            }
        } else if b == FESC {
            self.esc = true;
            return None;
        } else {
            b
        };
        match self.buf.get_mut(self.len) {
            Some(slot) => {
                *slot = v;
                self.len += 1;
            }
            None => self.bad = true,
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    fn decode_all(bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut d = Decoder::<600>::new();
        let mut out = Vec::new();
        for &b in bytes {
            match d.push(b) {
                Some(Event::Data { port, data }) => out.push((port, data.to_vec())),
                Some(Event::Bad) => out.push((99, Vec::new())),
                None => {}
            }
        }
        out
    }

    #[test]
    fn round_trip_with_escapes() {
        let data: Vec<u8> = (0..=255u8).chain([FEND, FESC, FEND, TFEND]).collect();
        let mut buf = [0u8; 1024];
        let n = encode(3, &data, &mut buf).unwrap();
        assert!(n <= encoded_len(data.len()));
        assert_eq!(buf[..n].iter().filter(|&&b| b == FEND).count(), 2);
        // Noise before, two frames back to back sharing nothing.
        let mut stream = vec![1, 2, 3];
        stream.extend_from_slice(&buf[..n]);
        stream.extend_from_slice(&buf[..n]);
        assert_eq!(decode_all(&stream), [(3, data.clone()), (3, data)]);
    }

    #[test]
    fn drops_bad_frames_and_commands() {
        // A bad escape, then a good frame.
        let mut s = vec![FEND, 0x00, 1, FESC, 7, 2, FEND];
        s.extend_from_slice(&[0x00, 9, 9, FEND]);
        assert_eq!(decode_all(&s), [(99, vec![]), (0, vec![9, 9])]);
        // A TXDELAY command isn't data.
        assert_eq!(decode_all(&[FEND, 0x01, 50, FEND]), []);
        // Too long for the buffer.
        let mut long = vec![FEND, 0x00];
        long.extend(core::iter::repeat_n(5u8, 700));
        long.push(FEND);
        assert_eq!(decode_all(&long), [(99, vec![])]);
        // Too small an output buffer.
        assert_eq!(encode(0, &[1, 2, 3], &mut [0u8; 4]), None);
    }
}

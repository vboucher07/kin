//! Frames carried inside the decrypted payload of a data packet (docs/milestone-1.md §4.2).
//!
//! A payload is a sequence of frames, each starting with a varint frame type. Frames have no
//! generic length field, so an unknown type makes the rest of the payload unreadable
//! ([`Error::UnknownFrame`]).
//!
//! # Frame types
//!
//! All types fit in a one-byte varint (`< 0x40`). The numbering is our own (compact), but
//! the layouts follow QUIC (RFC 9000 §19, RFC 9221 for DATAGRAM):
//!
//! | type          | frame            | fields after the type                                       |
//! |---------------|------------------|-------------------------------------------------------------|
//! | `0x00`        | PADDING          | — (each padding byte is a type-0 frame; runs are coalesced)  |
//! | `0x01`        | PING             | —                                                           |
//! | `0x02`        | DATAGRAM         | data (runs to the end of the payload)                       |
//! | `0x03`        | DATAGRAM + LEN   | length, data                                                |
//! | `0x04`        | ACK              | largest acked, ack delay, range count, first range, (gap, range)… |
//! | `0x05`        | MAX_DATA         | maximum data                                                |
//! | `0x06`        | MAX_STREAM_DATA  | stream ID, maximum data                                     |
//! | `0x07`        | CLOSE            | error code, reason length, reason                           |
//! | `0x08`–`0x0f` | STREAM           | stream ID, (offset), (length), data                         |
//! | `0x10`        | RESET_STREAM     | stream ID, error code, final size                           |
//! | `0x11`        | STOP_SENDING     | stream ID, error code                                       |
//! | `0x12`        | MAX_STREAMS bidi | maximum streams                                             |
//! | `0x13`        | MAX_STREAMS uni  | maximum streams                                             |
//! | `0x14`–       | reserved         | NEW_LINK_ID, migration, FEC repair… (later milestones)      |
//!
//! STREAM type bits, as in QUIC: `0x04` = OFF (offset field present; absent means 0),
//! `0x02` = LEN (length field present; absent means the data runs to the end of the payload),
//! `0x01` = FIN (this frame ends the stream). DATAGRAM uses bit `0x01` as its LEN bit.
//!
//! All fields are varints. A frame without a length field must be the last in the payload.
//!
//! M2 (docs/milestone-2.md §2) added RESET_STREAM, STOP_SENDING and MAX_STREAMS, with QUIC's
//! layouts (RFC 9000 §19.4, §19.5, §19.11). MAX_STREAMS carries its kind (bidirectional or
//! unidirectional) in the low type bit, like QUIC's 0x12/0x13, and its count is limited to
//! 2^60 (stream IDs are 62-bit varints with two kind bits, RFC 9000 §4.6).
//!
//! The ACK frame has an explicit range count (RFC 9000 §19.3). The task brief described
//! "first range, then (gap, range) pairs"; without a count the pairs would have to run to
//! the end of the payload, so we keep QUIC's count. ECN counts are left out (no ECN in M1).

use core::ops::RangeInclusive;

use super::{Error, Reader, Writer, varint};

/// Frame type values (see the module docs).
pub mod ty {
    /// PADDING.
    pub const PADDING: u64 = 0x00;
    /// PING.
    pub const PING: u64 = 0x01;
    /// DATAGRAM without a length (runs to the end).
    pub const DATAGRAM: u64 = 0x02;
    /// DATAGRAM with a length.
    pub const DATAGRAM_LEN: u64 = 0x03;
    /// ACK.
    pub const ACK: u64 = 0x04;
    /// MAX_DATA.
    pub const MAX_DATA: u64 = 0x05;
    /// MAX_STREAM_DATA.
    pub const MAX_STREAM_DATA: u64 = 0x06;
    /// CLOSE.
    pub const CLOSE: u64 = 0x07;
    /// STREAM base value (OR in the bits below).
    pub const STREAM: u64 = 0x08;
    /// STREAM bit: offset present.
    pub const STREAM_OFF: u64 = 0x04;
    /// STREAM bit: length present.
    pub const STREAM_LEN: u64 = 0x02;
    /// STREAM bit: final frame of the stream.
    pub const STREAM_FIN: u64 = 0x01;
    /// RESET_STREAM.
    pub const RESET_STREAM: u64 = 0x10;
    /// STOP_SENDING.
    pub const STOP_SENDING: u64 = 0x11;
    /// MAX_STREAMS for bidirectional streams.
    pub const MAX_STREAMS_BIDI: u64 = 0x12;
    /// MAX_STREAMS for unidirectional streams.
    pub const MAX_STREAMS_UNI: u64 = 0x13;
    /// PATH_HINT (docs/milestone-4.md Q7).
    pub const PATH_HINT: u64 = 0x14;
}

/// Largest PATH_HINT payload.
pub const MAX_PATH_HINT: usize = 48;

/// Largest stream count a MAX_STREAMS frame may carry (RFC 9000 §19.11): a larger count
/// would allow stream IDs beyond the varint range.
pub const MAX_STREAM_COUNT: u64 = 1 << 60;

/// One decoded frame, borrowing its data from the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame<'a> {
    /// `len` consecutive padding bytes (at least 1).
    Padding {
        /// Number of padding bytes.
        len: usize,
    },
    /// Elicits an ACK; no content.
    Ping,
    /// Acknowledged packet-number ranges.
    Ack(AckFrame<'a>),
    /// Stream data.
    Stream(StreamFrame<'a>),
    /// An unreliable datagram.
    Datagram(DatagramFrame<'a>),
    /// Session-level flow-control credit: the peer may send up to this many bytes in total.
    MaxData(u64),
    /// Stream-level flow-control credit.
    MaxStreamData {
        /// The stream.
        stream_id: u64,
        /// The peer may send up to this offset on the stream.
        max: u64,
    },
    /// The sender abandons its direction of a stream: nothing more is (re)sent on it.
    ResetStream {
        /// The stream.
        stream_id: u64,
        /// Application error code (why it was abandoned).
        error_code: u64,
        /// Bytes the sender had sent on the stream (its final size).
        final_size: u64,
    },
    /// The receiver asks the sender to abandon its direction of a stream.
    StopSending {
        /// The stream.
        stream_id: u64,
        /// Application error code, echoed in the sender's RESET_STREAM.
        error_code: u64,
    },
    /// Stream-open credit: the peer may open streams of this kind with an index below `max`.
    MaxStreams {
        /// Unidirectional (true) or bidirectional (false) streams.
        uni: bool,
        /// Cumulative number of streams of this kind the peer may open (at most
        /// [`MAX_STREAM_COUNT`]).
        max: u64,
    },
    /// How to reach the sender directly (docs/milestone-4.md Q7): opaque to the transport,
    /// at most [`MAX_PATH_HINT`] bytes, length-prefixed.
    PathHint(&'a [u8]),
    /// Closes the session.
    Close {
        /// Application or protocol error code (0 = no error).
        error_code: u64,
        /// Human-readable reason (UTF-8 by convention, not checked here; may be empty).
        reason: &'a [u8],
    },
}

/// A STREAM frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamFrame<'a> {
    /// The stream.
    pub stream_id: u64,
    /// Byte offset of `data` within the stream (0 when the OFF bit is clear).
    pub offset: u64,
    /// The data (may be empty, e.g. a bare FIN).
    pub data: &'a [u8],
    /// This frame ends the stream; its end is the stream's final size.
    pub fin: bool,
    /// Whether a length field is (or will be) on the wire. Without it the data runs to the
    /// end of the payload, so the frame must be the last one; that saves a byte or two in
    /// the common "one big STREAM frame per packet" case.
    pub explicit_len: bool,
}

impl StreamFrame<'_> {
    /// Encoded size of a STREAM frame's type and fields, *excluding* the data. Lets a
    /// packetiser work out how much data fits in the space left.
    pub const fn header_len(
        stream_id: u64,
        offset: u64,
        data_len: usize,
        explicit_len: bool,
    ) -> usize {
        let mut len = 1 + varint::encoded_len(stream_id);
        if offset != 0 {
            len += varint::encoded_len(offset);
        }
        if explicit_len {
            len += varint::encoded_len(data_len as u64);
        }
        len
    }

    fn type_value(&self) -> u64 {
        let mut t = ty::STREAM;
        if self.offset != 0 {
            t |= ty::STREAM_OFF;
        }
        if self.explicit_len {
            t |= ty::STREAM_LEN;
        }
        if self.fin {
            t |= ty::STREAM_FIN;
        }
        t
    }
}

/// A DATAGRAM frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatagramFrame<'a> {
    /// The datagram.
    pub data: &'a [u8],
    /// Whether a length field is (or will be) on the wire; see [`StreamFrame::explicit_len`].
    pub explicit_len: bool,
}

/// A parsed ACK frame (RFC 9000 §19.3 shape).
///
/// Ranges are validated at parse time (no range reaches below packet number 0), so
/// [`AckFrame::ranges`] can iterate without errors. The (gap, range) pairs stay in their
/// encoded form, borrowed from the payload; nothing is copied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckFrame<'a> {
    largest: u64,
    ack_delay: u64,
    first_range: u64,
    range_count: u64,
    /// The encoded (gap, range) pairs, already validated.
    pairs: &'a [u8],
}

impl<'a> AckFrame<'a> {
    /// Largest packet number acknowledged.
    pub fn largest(&self) -> u64 {
        self.largest
    }

    /// The ack delay field, raw. Its unit (and any exponent scaling) is the session layer's
    /// business; M1 suggests microseconds.
    pub fn ack_delay(&self) -> u64 {
        self.ack_delay
    }

    /// Number of ranges (first range included).
    pub fn num_ranges(&self) -> u64 {
        self.range_count.saturating_add(1)
    }

    /// Acknowledged ranges, largest first, each as an inclusive `smallest..=largest`.
    pub fn ranges(&self) -> AckRanges<'a> {
        AckRanges {
            r: Reader::new(self.pairs),
            remaining_pairs: self.range_count,
            first: self.largest.checked_sub(self.first_range),
            largest: self.largest,
            prev_smallest: 0,
        }
    }

    fn parse(r: &mut Reader<'a>) -> Result<Self, Error> {
        let largest = r.varint()?;
        let ack_delay = r.varint()?;
        let range_count = r.varint()?;
        let first_range = r.varint()?;
        let mut smallest = largest.checked_sub(first_range).ok_or(Error::Malformed)?;
        let before = r.remaining();
        // Each pair takes at least 2 bytes, so a huge count runs out of input quickly.
        for _ in 0..range_count {
            let gap = r.varint()?;
            let len = r.varint()?;
            (_, smallest) = next_range(smallest, gap, len).ok_or(Error::Malformed)?;
        }
        let used = before.len() - r.remaining().len();
        let pairs = before.get(..used).ok_or(Error::UnexpectedEnd)?;
        Ok(AckFrame {
            largest,
            ack_delay,
            first_range,
            range_count,
            pairs,
        })
    }

    fn encoded_len(&self) -> usize {
        1 + varint::encoded_len(self.largest)
            + varint::encoded_len(self.ack_delay)
            + varint::encoded_len(self.range_count)
            + varint::encoded_len(self.first_range)
            + self.pairs.len()
    }

    fn write(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.varint(ty::ACK)?;
        w.varint(self.largest)?;
        w.varint(self.ack_delay)?;
        w.varint(self.range_count)?;
        w.varint(self.first_range)?;
        w.bytes(self.pairs)
    }
}

/// Given the smallest packet number of the previous range and a (gap, range length) pair,
/// returns the next range as `(largest, smallest)`, or `None` if it would go below 0.
///
/// RFC 9000 §19.3.1: `largest = previous_smallest - gap - 2`, `smallest = largest - range`.
fn next_range(prev_smallest: u64, gap: u64, len: u64) -> Option<(u64, u64)> {
    let largest = prev_smallest.checked_sub(gap)?.checked_sub(2)?;
    let smallest = largest.checked_sub(len)?;
    Some((largest, smallest))
}

/// Iterator over an [`AckFrame`]'s ranges, largest first. Allocation-free.
#[derive(Debug, Clone)]
pub struct AckRanges<'a> {
    r: Reader<'a>,
    remaining_pairs: u64,
    /// Smallest of the first range, until it has been yielded.
    first: Option<u64>,
    largest: u64,
    prev_smallest: u64,
}

impl Iterator for AckRanges<'_> {
    type Item = RangeInclusive<u64>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(smallest) = self.first.take() {
            self.prev_smallest = smallest;
            return Some(smallest..=self.largest);
        }
        if self.remaining_pairs == 0 {
            return None;
        }
        self.remaining_pairs -= 1;
        // Validated at parse time; the `?`s only guard against misuse, never fire.
        let gap = self.r.varint().ok()?;
        let len = self.r.varint().ok()?;
        let (largest, smallest) = next_range(self.prev_smallest, gap, len)?;
        self.prev_smallest = smallest;
        Some(smallest..=largest)
    }
}

/// Writes an ACK frame for `ranges` and returns its length.
///
/// `ranges` must be non-empty, sorted largest first, and separated by at least one missing
/// packet (`next.end() + 2 <= previous.start()`; adjacent ranges must be merged by the
/// caller). Errors: [`Error::Malformed`] if not, [`Error::ValueTooLarge`] for packet numbers
/// above `2^62 - 1`, [`Error::BufferTooSmall`].
pub fn write_ack(
    buf: &mut [u8],
    ack_delay: u64,
    ranges: &[RangeInclusive<u64>],
) -> Result<usize, Error> {
    let (first, rest) = ranges.split_first().ok_or(Error::Malformed)?;
    if first.start() > first.end() {
        return Err(Error::Malformed);
    }
    let mut w = Writer::new(buf);
    w.varint(ty::ACK)?;
    w.varint(*first.end())?;
    w.varint(ack_delay)?;
    w.varint(rest.len() as u64)?;
    w.varint(first.end() - first.start())?;
    let mut prev_smallest = *first.start();
    for range in rest {
        if range.start() > range.end() {
            return Err(Error::Malformed);
        }
        let gap = prev_smallest
            .checked_sub(*range.end())
            .and_then(|d| d.checked_sub(2))
            .ok_or(Error::Malformed)?;
        w.varint(gap)?;
        w.varint(range.end() - range.start())?;
        prev_smallest = *range.start();
    }
    Ok(w.len())
}

impl<'a> Frame<'a> {
    /// Decodes one frame from the front of `r`.
    fn parse(r: &mut Reader<'a>) -> Result<Self, Error> {
        let start_len = r.remaining().len();
        let t = r.varint()?;
        Ok(match t {
            ty::PADDING => {
                // Coalesce the run of 0x00 bytes that follows.
                let run = r.remaining().iter().take_while(|&&b| b == 0).count();
                r.take(run)?;
                // Counted in bytes consumed, so a (legal) non-minimal type varint round-trips
                // in length.
                Frame::Padding {
                    len: start_len - r.remaining().len(),
                }
            }
            ty::PING => Frame::Ping,
            ty::DATAGRAM => Frame::Datagram(DatagramFrame {
                data: r.rest(),
                explicit_len: false,
            }),
            ty::DATAGRAM_LEN => Frame::Datagram(DatagramFrame {
                data: r.varint_prefixed()?,
                explicit_len: true,
            }),
            ty::ACK => Frame::Ack(AckFrame::parse(r)?),
            ty::MAX_DATA => Frame::MaxData(r.varint()?),
            ty::PATH_HINT => {
                let h = r.varint_prefixed()?;
                if h.len() > MAX_PATH_HINT {
                    return Err(Error::Malformed);
                }
                Frame::PathHint(h)
            }
            ty::MAX_STREAM_DATA => Frame::MaxStreamData {
                stream_id: r.varint()?,
                max: r.varint()?,
            },
            ty::CLOSE => Frame::Close {
                error_code: r.varint()?,
                reason: r.varint_prefixed()?,
            },
            ty::RESET_STREAM => Frame::ResetStream {
                stream_id: r.varint()?,
                error_code: r.varint()?,
                final_size: r.varint()?,
            },
            ty::STOP_SENDING => Frame::StopSending {
                stream_id: r.varint()?,
                error_code: r.varint()?,
            },
            ty::MAX_STREAMS_BIDI | ty::MAX_STREAMS_UNI => {
                let max = r.varint()?;
                if max > MAX_STREAM_COUNT {
                    return Err(Error::Malformed);
                }
                Frame::MaxStreams {
                    uni: t == ty::MAX_STREAMS_UNI,
                    max,
                }
            }
            0x08..=0x0f => {
                let stream_id = r.varint()?;
                let offset = if t & ty::STREAM_OFF != 0 {
                    r.varint()?
                } else {
                    0
                };
                let explicit_len = t & ty::STREAM_LEN != 0;
                let data = if explicit_len {
                    r.varint_prefixed()?
                } else {
                    r.rest()
                };
                // QUIC rule: a stream's end offset can't exceed 2^62 - 1.
                if (data.len() as u64)
                    .checked_add(offset)
                    .is_none_or(|end| end > varint::MAX)
                {
                    return Err(Error::Malformed);
                }
                Frame::Stream(StreamFrame {
                    stream_id,
                    offset,
                    data,
                    fin: t & ty::STREAM_FIN != 0,
                    explicit_len,
                })
            }
            _ => return Err(Error::UnknownFrame),
        })
    }

    /// Encoded length of this frame.
    pub fn encoded_len(&self) -> usize {
        let vl = varint::encoded_len;
        match self {
            Frame::Padding { len } => *len,
            Frame::Ping => 1,
            Frame::Ack(ack) => ack.encoded_len(),
            Frame::Stream(s) => {
                StreamFrame::header_len(s.stream_id, s.offset, s.data.len(), s.explicit_len)
                    + s.data.len()
            }
            Frame::Datagram(d) => {
                1 + if d.explicit_len {
                    vl(d.data.len() as u64)
                } else {
                    0
                } + d.data.len()
            }
            Frame::MaxData(max) => 1 + vl(*max),
            Frame::PathHint(h) => 1 + vl(h.len() as u64) + h.len(),
            Frame::MaxStreamData { stream_id, max } => 1 + vl(*stream_id) + vl(*max),
            Frame::Close { error_code, reason } => {
                1 + vl(*error_code) + vl(reason.len() as u64) + reason.len()
            }
            Frame::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => 1 + vl(*stream_id) + vl(*error_code) + vl(*final_size),
            Frame::StopSending {
                stream_id,
                error_code,
            } => 1 + vl(*stream_id) + vl(*error_code),
            Frame::MaxStreams { max, .. } => 1 + vl(*max),
        }
    }

    /// Serialises this frame at the start of `buf` and returns its length.
    ///
    /// Errors: [`Error::BufferTooSmall`], [`Error::ValueTooLarge`] for a varint field above
    /// `2^62 - 1` (or a stream end offset above it, or a MAX_STREAMS count above
    /// [`MAX_STREAM_COUNT`]), [`Error::Malformed`] for zero-length
    /// padding. Frames without an explicit length must be written last.
    pub fn write(&self, buf: &mut [u8]) -> Result<usize, Error> {
        let mut w = Writer::new(buf);
        match self {
            Frame::Padding { len } => {
                if *len == 0 {
                    return Err(Error::Malformed);
                }
                w.zeros(*len)?;
            }
            Frame::Ping => w.varint(ty::PING)?,
            Frame::Ack(ack) => ack.write(&mut w)?,
            Frame::Stream(s) => {
                if (s.data.len() as u64)
                    .checked_add(s.offset)
                    .is_none_or(|end| end > varint::MAX)
                {
                    return Err(Error::ValueTooLarge);
                }
                w.reserve(self.encoded_len())?;
                w.varint(s.type_value())?;
                w.varint(s.stream_id)?;
                if s.offset != 0 {
                    w.varint(s.offset)?;
                }
                if s.explicit_len {
                    w.varint_prefixed(s.data)?;
                } else {
                    w.bytes(s.data)?;
                }
            }
            Frame::Datagram(d) => {
                w.reserve(self.encoded_len())?;
                if d.explicit_len {
                    w.varint(ty::DATAGRAM_LEN)?;
                    w.varint_prefixed(d.data)?;
                } else {
                    w.varint(ty::DATAGRAM)?;
                    w.bytes(d.data)?;
                }
            }
            Frame::PathHint(h) => {
                if h.len() > MAX_PATH_HINT {
                    return Err(Error::ValueTooLarge);
                }
                w.reserve(self.encoded_len())?;
                w.varint(ty::PATH_HINT)?;
                w.varint_prefixed(h)?;
            }
            Frame::MaxData(max) => {
                w.varint(ty::MAX_DATA)?;
                w.varint(*max)?;
            }
            Frame::MaxStreamData { stream_id, max } => {
                w.varint(ty::MAX_STREAM_DATA)?;
                w.varint(*stream_id)?;
                w.varint(*max)?;
            }
            Frame::Close { error_code, reason } => {
                w.reserve(self.encoded_len())?;
                w.varint(ty::CLOSE)?;
                w.varint(*error_code)?;
                w.varint_prefixed(reason)?;
            }
            Frame::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => {
                w.varint(ty::RESET_STREAM)?;
                w.varint(*stream_id)?;
                w.varint(*error_code)?;
                w.varint(*final_size)?;
            }
            Frame::StopSending {
                stream_id,
                error_code,
            } => {
                w.varint(ty::STOP_SENDING)?;
                w.varint(*stream_id)?;
                w.varint(*error_code)?;
            }
            Frame::MaxStreams { uni, max } => {
                if *max > MAX_STREAM_COUNT {
                    return Err(Error::ValueTooLarge);
                }
                w.varint(if *uni {
                    ty::MAX_STREAMS_UNI
                } else {
                    ty::MAX_STREAMS_BIDI
                })?;
                w.varint(*max)?;
            }
        }
        Ok(w.len())
    }
}

/// Iterator over the frames of a decrypted payload.
///
/// Yields `Ok(frame)` for each frame, or a single `Err` and then stops: after a malformed or
/// unknown frame the rest of the payload can't be located. The session layer should then
/// discard the *whole* packet (and must not have acted on earlier frames before checking —
/// e.g. iterate once to validate, then again to process; parsing is cheap and allocation-free).
#[derive(Debug, Clone)]
pub struct FrameIter<'a> {
    r: Reader<'a>,
    failed: bool,
}

impl<'a> FrameIter<'a> {
    /// Iterates over the frames in `payload` (the AEAD plaintext of a data packet).
    pub fn new(payload: &'a [u8]) -> Self {
        FrameIter {
            r: Reader::new(payload),
            failed: false,
        }
    }
}

impl<'a> Iterator for FrameIter<'a> {
    type Item = Result<Frame<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.r.is_empty() {
            return None;
        }
        let result = Frame::parse(&mut self.r);
        if result.is_err() {
            self.failed = true;
        }
        Some(result)
    }
}

impl core::iter::FusedIterator for FrameIter<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ack_rfc_shape() {
        // Ranges 10..=12, 5..=7, 0..=1: gaps (10 - 7 - 2) = 1, (5 - 1 - 2) = 2.
        let mut buf = [0u8; 32];
        let n = write_ack(&mut buf, 25, &[10..=12, 5..=7, 0..=1]).unwrap();
        assert_eq!(&buf[..n], &[0x04, 12, 25, 2, 2, 1, 2, 2, 1]);
        let mut it = FrameIter::new(&buf[..n]);
        let Some(Ok(Frame::Ack(ack))) = it.next() else {
            panic!()
        };
        assert!(it.next().is_none());
        assert_eq!(ack.largest(), 12);
        assert_eq!(ack.ack_delay(), 25);
        assert_eq!(ack.num_ranges(), 3);
        let mut ranges = ack.ranges();
        assert_eq!(ranges.next(), Some(10..=12));
        assert_eq!(ranges.next(), Some(5..=7));
        assert_eq!(ranges.next(), Some(0..=1));
        assert_eq!(ranges.next(), None);
    }

    #[test]
    fn ack_rejects_bad_ranges() {
        let mut buf = [0u8; 32];
        assert_eq!(write_ack(&mut buf, 0, &[]), Err(Error::Malformed));
        assert_eq!(
            write_ack(&mut buf, 0, &[10..=12, 9..=9]),
            Err(Error::Malformed)
        ); // adjacent
        assert_eq!(
            write_ack(&mut buf, 0, &[5..=7, 10..=12]),
            Err(Error::Malformed)
        ); // ascending
        #[allow(clippy::reversed_empty_ranges)]
        let backwards = 7..=5;
        assert_eq!(write_ack(&mut buf, 0, &[backwards]), Err(Error::Malformed));
        // first range longer than largest.
        assert_eq!(
            FrameIter::new(&[0x04, 3, 0, 0, 4]).next(),
            Some(Err(Error::Malformed))
        );
        // gap underflows.
        assert_eq!(
            FrameIter::new(&[0x04, 3, 0, 1, 0, 2, 0]).next(),
            Some(Err(Error::Malformed))
        );
    }

    #[test]
    fn padding_coalesces() {
        let payload = [0, 0, 0, 1, 0];
        let frames: [_; 3] = core::array::from_fn({
            let mut it = FrameIter::new(&payload);
            move |_| it.next()
        });
        assert_eq!(
            frames,
            [
                Some(Ok(Frame::Padding { len: 3 })),
                Some(Ok(Frame::Ping)),
                Some(Ok(Frame::Padding { len: 1 }))
            ]
        );
    }

    #[test]
    fn unknown_frame_stops_iteration() {
        let mut it = FrameIter::new(&[0x01, 0x15, 0x01]);
        assert_eq!(it.next(), Some(Ok(Frame::Ping)));
        assert_eq!(it.next(), Some(Err(Error::UnknownFrame)));
        assert_eq!(it.next(), None);
    }

    #[test]
    fn path_hint() {
        let mut b = [0u8; 80];
        let f = Frame::PathHint(&[4, 1, 2, 3, 4, 10, 0, 0, 1, 0x10, 0x93]);
        let n = f.write(&mut b).unwrap();
        assert_eq!(n, f.encoded_len());
        assert_eq!(FrameIter::new(&b[..n]).next(), Some(Ok(f)));
        assert_eq!(
            Frame::PathHint(&[0; MAX_PATH_HINT + 1]).write(&mut b),
            Err(Error::ValueTooLarge)
        );
        let mut long = [0u8; 2 + MAX_PATH_HINT + 1];
        long[0] = 0x14;
        long[1] = (MAX_PATH_HINT + 1) as u8;
        assert_eq!(FrameIter::new(&long).next(), Some(Err(Error::Malformed)));
    }
}

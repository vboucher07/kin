//! Frames inside a decrypted payload (`wire/frame.rs`).

use crate::wire::frame::{Frame, FrameIter};

/// Payload bytes the round-trip harnesses explore, every one symbolic: every frame type with
/// 1-byte varints and a few data bytes (RESET_STREAM, the longest fixed part, takes 4). The
/// varint proofs cover longer varints on their own. More bytes run out of memory (16 bytes
/// took over 16 GB).
const N: usize = 8;

/// A payload of up to `M` bytes whose first byte is in `lo..=hi`: its first frame, if it
/// decodes, encodes back to bytes that decode to the same frame. [`FrameIter`] parses each
/// later frame the same way from the bytes left (`Frame::parse` on a reader over them), so
/// this covers every frame it yields. Split by type byte so each proof stays small.
fn round_trip<const M: usize>(lo: u8, hi: u8) {
    let buf: [u8; M] = kani::any();
    let n: usize = kani::any();
    kani::assume(1 <= n && n <= M);
    kani::assume(lo <= buf[0] && buf[0] <= hi);
    if let Some(Ok(frame)) = FrameIter::new(&buf[..n]).next() {
        let mut out = [0u8; 24];
        let len = frame.write(&mut out).expect("a decoded frame encodes");
        assert_eq!(len, frame.encoded_len());
        let mut again = FrameIter::new(&out[..len]);
        assert_eq!(again.next(), Some(Ok(frame)));
    }
}

/// PADDING, PING and both DATAGRAM forms.
#[kani::proof]
#[kani::unwind(10)]
fn frame_round_trip_short() {
    round_trip::<N>(0x00, 0x03);
}

/// ACK (up to three ranges).
#[kani::proof]
#[kani::unwind(10)]
fn frame_round_trip_ack() {
    round_trip::<N>(0x04, 0x04);
}

/// MAX_DATA, MAX_STREAM_DATA and CLOSE.
#[kani::proof]
#[kani::unwind(10)]
fn frame_round_trip_control() {
    round_trip::<N>(0x05, 0x07);
}

/// RESET_STREAM, STOP_SENDING, both MAX_STREAMS and PATH_HINT (0x10–0x14), and the unknown
/// types up to 0x3f.
#[kani::proof]
#[kani::unwind(10)]
fn frame_round_trip_control_high() {
    round_trip::<N>(0x10, 0x3f);
}

/// STREAM, all eight flag combinations.
#[kani::proof]
#[kani::unwind(10)]
fn frame_round_trip_stream() {
    round_trip::<N>(0x08, 0x0f);
}

/// A type sent as a longer varint than it needs (first byte 0x40 and up).
#[kani::proof]
#[kani::unwind(10)]
fn frame_round_trip_long_type() {
    round_trip::<N>(0x40, 0xff);
}

/// Any payload of up to 4 bytes: after an error the iterator yields nothing more, and once
/// it returned `None` it keeps doing so. By induction over the calls, iterating any payload
/// yields at most one error and nothing after it (a loop over all the calls runs out of memory
/// in the model checker).
#[kani::proof]
#[kani::unwind(6)]
fn frames_stop_after_error() {
    // 4 bytes: the property comes from the `failed` flag, not from the payload's length, and
    // three symbolic parses of 8 bytes ran out of memory.
    const M: usize = 4;
    let buf: [u8; M] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= M);
    let mut it = FrameIter::new(&buf[..n]);
    match it.next() {
        Some(Err(_)) | None => {
            assert!(it.next().is_none());
            assert!(it.next().is_none());
        }
        Some(Ok(_)) => {}
    }
}

/// Any ACK frame that decodes: its ranges come out largest first, disjoint, never below
/// zero, and as many as it announces.
#[kani::proof]
#[kani::unwind(14)]
fn ack_ranges_any() {
    // Shorter than [`N`]: every range pair is two varints, so 12 bytes hold up to five.
    const M: usize = 12;
    let buf: [u8; M] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= M);
    kani::assume(n > 0 && buf[0] == 0x04);
    if let Some(Ok(Frame::Ack(ack))) = FrameIter::new(&buf[..n]).next() {
        let mut count = 0u64;
        let mut prev_start: Option<u64> = None;
        for r in ack.ranges().take(M) {
            assert!(r.start() <= r.end());
            if let Some(p) = prev_start {
                // A gap of at least one packet below the previous range.
                assert!(*r.end() + 2 <= p);
            } else {
                assert_eq!(*r.end(), ack.largest());
            }
            prev_start = Some(*r.start());
            count += 1;
        }
        assert_eq!(count, ack.num_ranges());
    }
}

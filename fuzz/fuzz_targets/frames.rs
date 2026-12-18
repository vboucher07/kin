//! The frame decoder on a decrypted payload: iterate every frame, walk every ACK range.
#![no_main]

use kin_net::wire::frame::{Frame, FrameIter};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut n = 0;
    for f in FrameIter::new(data) {
        n += 1;
        assert!(n <= data.len(), "every frame consumes at least one byte");
        if let Ok(Frame::Ack(a)) = f {
            // Ranges must end (or error) within the advertised count.
            let mut k = 0u64;
            for _ in a.ranges() {
                k += 1;
                assert!(k <= a.num_ranges());
            }
        }
    }
});

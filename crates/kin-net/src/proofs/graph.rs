//! Graph values (`graph/codec.rs`): the decoders generated code calls on received bytes.

use crate::graph::codec::{Bytes, Error, Field, Reader, Seq, Str};

/// Any 0–7 input bytes: a `string<4>` decodes without panicking, takes its length prefix (in
/// any of the varint's lengths) and that many bytes, never more than its bound.
#[kani::proof]
#[kani::unwind(10)]
fn str_any() {
    let buf: [u8; 7] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    let mut r = Reader::new(&buf[..n]);
    match Str::<'_, 4>::get(&mut r) {
        Ok(s) => {
            assert!(s.len() <= 4);
            let prefix = 1usize << (buf[0] >> 6);
            assert!(n - r.remaining().len() == prefix + s.len());
        }
        Err(e) => assert!(matches!(
            e,
            Error::UnexpectedEnd | Error::TooLong | Error::BadUtf8
        )),
    }
}

/// Any 0–9 input bytes: `bytes<3>` and `u16[<3]` decode without panicking and within bounds;
/// a decoded sequence yields exactly its length in elements.
#[kani::proof]
#[kani::unwind(12)]
fn seq_any() {
    let buf: [u8; 9] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    if let Ok(b) = Bytes::<'_, 3>::get(&mut Reader::new(&buf[..n])) {
        assert!(b.len() <= 3);
    }
    let mut r = Reader::new(&buf[..n]);
    if let Ok(s) = Seq::<'_, u16, 3>::get(&mut r) {
        assert!(s.len() <= 3);
        let prefix = 1usize << (buf[0] >> 6);
        assert!(n - r.remaining().len() == prefix + 2 * s.len());
        assert!(s.iter().count() == s.len());
    }
}

/// Any byte: `bool` accepts exactly 0 and 1.
#[kani::proof]
fn bool_any() {
    let b: u8 = kani::any();
    let r = bool::get(&mut Reader::new(&[b]));
    assert!(r.is_ok() == (b <= 1));
}

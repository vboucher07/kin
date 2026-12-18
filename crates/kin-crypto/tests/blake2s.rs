//! BLAKE2s against the official vectors: RFC 7693 (Appendix B example and Appendix E self-test)
//! and the BLAKE2 team's KAT files (see `tests/vectors/blake2s/README.md`).

use kin_crypto::blake2s::{Blake2s, blake2s};

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Hashes `data` in one call, keyed when `key` is non-empty.
fn hash(key: &[u8], data: &[u8], out_len: usize) -> Vec<u8> {
    let mut h = if key.is_empty() {
        Blake2s::new(out_len)
    } else {
        Blake2s::new_keyed(key, out_len)
    };
    h.update(data);
    let mut out = vec![0u8; out_len];
    h.finalize(&mut out);
    out
}

#[test]
fn rfc7693_appendix_b() {
    assert_eq!(
        blake2s(b"abc").to_vec(),
        hex("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
    );
}

/// RFC 7693 Appendix E: hashes of pseudorandom inputs over several digest lengths, input
/// lengths and keys, all hashed together into one "grand hash".
#[test]
fn rfc7693_appendix_e_selftest() {
    // Fibonacci byte generator from the RFC's `selftest_seq`.
    fn seq(len: usize, seed: u32) -> Vec<u8> {
        let mut a = 0xDEAD4BADu32.wrapping_mul(seed);
        let mut b = 1u32;
        (0..len)
            .map(|_| {
                let t = a.wrapping_add(b);
                a = b;
                b = t;
                (t >> 24) as u8
            })
            .collect()
    }
    let expected = hex("6a411f08ce25adcdfb02aba641451cec53c598b24f4fc787fbdc88797f4c1dfe");
    let mut grand = Blake2s::new(32);
    for out_len in [16usize, 20, 28, 32] {
        for in_len in [0usize, 3, 64, 65, 255, 1024] {
            let input = seq(in_len, in_len as u32);
            grand.update(&hash(&[], &input, out_len));
            let key = seq(out_len, out_len as u32);
            grand.update(&hash(&key, &input, out_len));
        }
    }
    let mut out = [0u8; 32];
    grand.finalize(&mut out);
    assert_eq!(out.to_vec(), expected);
}

/// `blake2s-kat.json` (BLAKE2s entries of the official `blake2-kat.json`): 256 unkeyed and
/// 256 keyed vectors, inputs 0..=255 bytes.
#[test]
fn kat_json() {
    let text = include_str!("vectors/blake2s/blake2s-kat.json");
    // Tiny line-based parser: each object has `"in": "..."`, `"key": "..."`, `"out": "..."`
    // lines in that order.
    let field = |line: &str, name: &str| -> Option<String> {
        let rest = line.trim().strip_prefix(&format!("\"{name}\": \""))?;
        Some(rest.trim_end_matches(',').trim_end_matches('"').to_string())
    };
    let (mut input, mut key) = (None, None);
    let (mut unkeyed, mut keyed) = (0, 0);
    for line in text.lines() {
        if let Some(v) = field(line, "hash") {
            assert_eq!(v, "blake2s");
        } else if let Some(v) = field(line, "in") {
            input = Some(hex(&v));
        } else if let Some(v) = field(line, "key") {
            key = Some(hex(&v));
        } else if let Some(v) = field(line, "out") {
            let (i, k) = (input.take().unwrap(), key.take().unwrap());
            assert_eq!(
                hash(&k, &i, 32),
                hex(&v),
                "in.len={} key.len={}",
                i.len(),
                k.len()
            );
            if k.is_empty() {
                unkeyed += 1
            } else {
                keyed += 1
            }
        }
    }
    assert_eq!((unkeyed, keyed), (256, 256));
}

/// `blake2s-kat.txt`: 256 keyed vectors (key 00..1f), inputs 0..=255 bytes.
#[test]
fn kat_txt() {
    let text = include_str!("vectors/blake2s/blake2s-kat.txt");
    let (mut input, mut key, mut n) = (None, None, 0);
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("in:") {
            input = Some(hex(v.trim()));
        } else if let Some(v) = line.strip_prefix("key:") {
            key = Some(hex(v.trim()));
        } else if let Some(v) = line.strip_prefix("hash:") {
            let (i, k) = (input.take().unwrap(), key.take().unwrap());
            assert_eq!(hash(&k, &i, 32), hex(v.trim()), "in.len={}", i.len());
            n += 1;
        }
    }
    assert_eq!(n, 256);
}

/// Input split points that straddle the block boundaries.
const CUTS: [usize; 13] = [0, 1, 2, 31, 32, 63, 64, 65, 127, 128, 129, 191, 192];

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + 3) as u8).collect()
}

/// Splitting the input into two or three `update` calls at any point near a block boundary
/// gives the same result as one call. Covers unkeyed and keyed modes and short digests.
#[test]
fn incremental_updates() {
    let key = pattern(32);
    for len in [0usize, 1, 63, 64, 65, 127, 128, 129, 192, 193, 300] {
        let data = pattern(len);
        for (k, out_len) in [
            (&[][..], 32),
            (&key[..], 32),
            (&key[..17], 20),
            (&[][..], 1),
        ] {
            let want = hash(k, &data, out_len);
            for &a in CUTS.iter().filter(|&&a| a <= len) {
                for &b in CUTS.iter().filter(|&&b| b >= a && b <= len) {
                    let mut h = if k.is_empty() {
                        Blake2s::new(out_len)
                    } else {
                        Blake2s::new_keyed(k, out_len)
                    };
                    h.update(&data[..a]);
                    h.update(&[]);
                    h.update(&data[a..b]);
                    h.update(&data[b..]);
                    let mut got = vec![0u8; out_len];
                    h.finalize(&mut got);
                    assert_eq!(got, want, "len={len} cuts={a},{b} key.len={}", k.len());
                }
            }
            // Byte at a time.
            let mut h = if k.is_empty() {
                Blake2s::new(out_len)
            } else {
                Blake2s::new_keyed(k, out_len)
            };
            for byte in &data {
                h.update(core::slice::from_ref(byte));
            }
            let mut got = vec![0u8; out_len];
            h.finalize(&mut got);
            assert_eq!(got, want, "len={len} bytewise");
        }
    }
}

#[test]
fn clone_forks_state() {
    let mut a = Blake2s::new(32);
    a.update(&pattern(100));
    let mut b = a.clone();
    a.update(b"x");
    b.update(b"x");
    let (mut oa, mut ob) = ([0u8; 32], [0u8; 32]);
    a.finalize(&mut oa);
    b.finalize(&mut ob);
    assert_eq!(oa, ob);
    let mut whole = pattern(100);
    whole.push(b'x');
    assert_eq!(oa, blake2s(&whole));
}

#[test]
#[should_panic]
fn out_len_zero_panics() {
    let _ = Blake2s::new(0);
}

#[test]
#[should_panic]
fn out_len_33_panics() {
    let _ = Blake2s::new(33);
}

#[test]
#[should_panic]
fn empty_key_panics() {
    let _ = Blake2s::new_keyed(&[], 32);
}

#[test]
#[should_panic]
fn long_key_panics() {
    let _ = Blake2s::new_keyed(&[0; 33], 32);
}

#[test]
#[should_panic]
fn wrong_out_buffer_panics() {
    let h = Blake2s::new(16);
    h.finalize(&mut [0u8; 32]);
}

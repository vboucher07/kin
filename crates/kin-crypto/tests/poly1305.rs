//! Poly1305 against RFC 8439 (§2.5.2, Appendix A.3 #1–#11), plus incremental-update checks and a
//! comparison with a slow, obviously-correct big-integer reference on stress inputs.

#[path = "vectors/chacha20/rfc8439.rs"]
mod rfc8439;

use kin_crypto::poly1305::Poly1305;
use rfc8439::{array, bytes};

fn mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut p = Poly1305::new(key);
    p.update(msg);
    p.finalize()
}

#[test]
fn rfc_2_5_2() {
    let key: [u8; 32] = array(&["2.5.2.", "Key Material:"]);
    let msg = bytes(&["2.5.2.", "Message to be Authenticated:"]);
    let tag: [u8; 16] = array(&["2.5.2.", "Tag:"]);
    assert_eq!(msg.len(), 34);
    assert_eq!(mac(&key, &msg), tag);
}

#[test]
fn rfc_a_3_vectors_1_to_4() {
    for n in 1..=4 {
        let tv = format!("Test Vector #{n}:");
        let key: [u8; 32] = array(&["A.3.", &tv, "One-time Poly1305 Key:"]);
        let msg = bytes(&["A.3.", &tv, "Text to MAC:"]);
        let tag: [u8; 16] = array(&["A.3.", &tv, "Tag:"]);
        assert_eq!(mac(&key, &msg), tag, "A.3 {tv}");
    }
}

/// The edge cases for limb arithmetic (partial reduction, s overflow, carries, 2^130-5, ...).
#[test]
fn rfc_a_3_vectors_5_to_11() {
    for n in 5..=11 {
        let tv = format!("Test Vector #{n}:");
        let r: [u8; 16] = array(&["A.3.", &tv, "R:"]);
        let s: [u8; 16] = array(&["A.3.", &tv, "S:"]);
        let msg = bytes(&["A.3.", &tv, "data:"]);
        let tag: [u8; 16] = array(&["A.3.", &tv, "tag:"]);
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(&r);
        key[16..].copy_from_slice(&s);
        assert_eq!(mac(&key, &msg), tag, "A.3 {tv}");
    }
}

#[test]
fn incremental_matches_one_shot() {
    let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(1));
    let msg: Vec<u8> = (0..1000u32).map(|i| (i * 131 + 7) as u8).collect();
    for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 100, 1000] {
        let msg = &msg[..len];
        let one_shot = mac(&key, msg);
        for pat in [
            &[1usize][..],
            &[15, 1],
            &[16],
            &[17, 3, 0, 40],
            &[5, 11, 16, 33],
        ] {
            let mut p = Poly1305::new(&key);
            let mut off = 0;
            let mut k = 0;
            while off < msg.len() {
                let n = pat[k % pat.len()].min(msg.len() - off);
                p.update(&msg[off..off + n]);
                off += n;
                k += 1;
            }
            assert_eq!(p.finalize(), one_shot, "len {len} pattern {pat:?}");
        }
    }
}

// ---- Slow reference: textbook Poly1305 on little-endian u32-limb big integers. ----

type Big = Vec<u32>;

fn big_from_le(bytes: &[u8]) -> Big {
    let mut v = vec![0u32; bytes.len().div_ceil(4)];
    for (i, b) in bytes.iter().enumerate() {
        v[i / 4] |= u32::from(*b) << (8 * (i % 4));
    }
    v
}

fn big_add(a: &Big, b: &Big) -> Big {
    let n = a.len().max(b.len()) + 1;
    let mut out = vec![0u32; n];
    let mut c = 0u64;
    for (i, o) in out.iter_mut().enumerate() {
        let t = u64::from(*a.get(i).unwrap_or(&0)) + u64::from(*b.get(i).unwrap_or(&0)) + c;
        *o = t as u32;
        c = t >> 32;
    }
    out
}

fn big_mul(a: &Big, b: &Big) -> Big {
    let mut out = vec![0u64; a.len() + b.len() + 1];
    for (i, x) in a.iter().enumerate() {
        let mut c = 0u64;
        for (j, y) in b.iter().enumerate() {
            let t = out[i + j] + u64::from(*x) * u64::from(*y) + c;
            out[i + j] = t & 0xffff_ffff;
            c = t >> 32;
        }
        let mut k = i + b.len();
        while c != 0 {
            let t = out[k] + c;
            out[k] = t & 0xffff_ffff;
            c = t >> 32;
            k += 1;
        }
    }
    out.into_iter().map(|x| x as u32).collect()
}

fn bit(a: &Big, i: usize) -> u32 {
    a.get(i / 32).map_or(0, |w| (w >> (i % 32)) & 1)
}

/// a >> 130 and a mod 2^130.
fn split130(a: &Big) -> (Big, Big) {
    let mut lo = vec![0u32; 5];
    let mut hi = vec![0u32; a.len()];
    for i in 0..a.len() * 32 {
        if i < 130 {
            lo[i / 32] |= bit(a, i) << (i % 32);
        } else {
            hi[(i - 130) / 32] |= bit(a, i) << ((i - 130) % 32);
        }
    }
    (hi, lo)
}

fn is_zero(a: &Big) -> bool {
    a.iter().all(|w| *w == 0)
}

/// Fully reduces mod p = 2^130 - 5.
fn big_mod_p(a: &Big) -> Big {
    let mut x = a.clone();
    loop {
        let (hi, lo) = split130(&x);
        if is_zero(&hi) {
            break;
        }
        x = big_add(&lo, &big_mul(&hi, &vec![5]));
    }
    // x < 2^130 now; subtract p once if x >= p, i.e. if x + 5 >= 2^130.
    let (hi, lo) = split130(&big_add(&x, &vec![5]));
    if !is_zero(&hi) { lo } else { x }
}

fn reference_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut rb = [0u8; 16];
    rb.copy_from_slice(&key[..16]);
    for i in [3, 7, 11, 15] {
        rb[i] &= 15;
    }
    for i in [4, 8, 12] {
        rb[i] &= 252;
    }
    let r = big_from_le(&rb);
    let s = big_from_le(&key[16..]);
    let mut acc: Big = vec![0];
    for chunk in msg.chunks(16) {
        let mut b = chunk.to_vec();
        b.push(1);
        acc = big_mod_p(&big_mul(&big_add(&acc, &big_from_le(&b)), &r));
    }
    let t = big_add(&acc, &s);
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (t[i / 4] >> (8 * (i % 4))) as u8;
    }
    out
}

/// Small deterministic PRNG (xorshift64*) so the stress test needs no dependencies.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    /// Bytes biased toward 0x00 and 0xff, which stress carries hardest.
    fn byte(&mut self) -> u8 {
        match self.next() % 4 {
            0 => 0xff,
            1 => 0x00,
            _ => self.next() as u8,
        }
    }
}

#[test]
fn matches_reference_on_stress_inputs() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    // Cross-check the reference itself against the RFC example first.
    let key: [u8; 32] = array(&["2.5.2.", "Key Material:"]);
    let msg = bytes(&["2.5.2.", "Message to be Authenticated:"]);
    assert_eq!(reference_mac(&key, &msg), mac(&key, &msg));

    for case in 0..3000 {
        let mut key = [0u8; 32];
        key.iter_mut().for_each(|b| *b = rng.byte());
        if case % 10 == 0 {
            key[..16].fill(0xff); // largest possible r after clamping
        }
        let len = (rng.next() % 200) as usize;
        let msg: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        assert_eq!(mac(&key, &msg), reference_mac(&key, &msg), "case {case}");
    }
    // Long all-ones message with maximal r and s: maximal limb values on every block.
    let key = [0xff; 32];
    let msg = vec![0xff; 4096];
    assert_eq!(mac(&key, &msg), reference_mac(&key, &msg));
}

#[test]
fn debug_hides_key() {
    let p = Poly1305::new(&[0x42; 32]);
    assert_eq!(format!("{p:?}"), "Poly1305 { .. }");
}

/// Poly1305 throughput over 64 MiB in 64 KiB messages. Run with
/// `cargo test --release -p kin-crypto --test poly1305 -- --ignored --nocapture`.
#[test]
#[ignore = "benchmark"]
fn bench_poly1305() {
    const TOTAL: usize = 64 << 20;
    let buf = vec![0x5au8; 64 << 10];
    let mut acc = 0u8;
    let start = std::time::Instant::now();
    for i in 0..TOTAL / buf.len() {
        acc ^= mac(&[i as u8; 32], std::hint::black_box(&buf))[0];
    }
    let secs = start.elapsed().as_secs_f64();
    std::hint::black_box(acc);
    println!("Poly1305: {:.1} MB/s", TOTAL as f64 / secs / 1e6);
}

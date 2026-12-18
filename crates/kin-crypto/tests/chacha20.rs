//! ChaCha20 against RFC 8439 (§2.3.2, §2.4.2, §2.6.2, Appendix A.1, A.2, A.4).
//!
//! Byte strings are read from the vendored RFC text; only the small scalar inputs (block
//! counters, and the §2.3.2/§2.4.2 key and nonce, which the RFC writes inside prose) are typed in.

#[path = "vectors/chacha20/rfc8439.rs"]
mod rfc8439;

use kin_crypto::chacha20::ChaCha20;
use rfc8439::{array, bytes};

fn seq_key() -> [u8; 32] {
    core::array::from_fn(|i| i as u8)
}

fn keystream(key: &[u8; 32], nonce: &[u8; 12], counter: u32, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    ChaCha20::new(key, nonce, counter).apply_keystream(&mut v);
    v
}

#[test]
fn rfc_2_3_2_block_function() {
    let nonce = [0, 0, 0, 0x09, 0, 0, 0, 0x4a, 0, 0, 0, 0];
    let expected = bytes(&["2.3.2.", "Serialized Block:"]);
    assert_eq!(expected.len(), 64);
    assert_eq!(keystream(&seq_key(), &nonce, 1, 64), expected);
}

#[test]
fn rfc_2_4_2_encryption() {
    let nonce = [0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0];
    let pt = bytes(&["2.4.2.", "Plaintext Sunscreen:"]);
    let ks = bytes(&["2.4.2.", "Keystream:"]);
    let ct = bytes(&["2.4.2.", "Ciphertext Sunscreen:"]);
    assert_eq!((pt.len(), ks.len(), ct.len()), (114, 114, 114));
    assert_eq!(keystream(&seq_key(), &nonce, 1, 114), ks);
    let mut buf = pt.clone();
    ChaCha20::new(&seq_key(), &nonce, 1).apply_keystream(&mut buf);
    assert_eq!(buf, ct);
    ChaCha20::new(&seq_key(), &nonce, 1).apply_keystream(&mut buf);
    assert_eq!(buf, pt);
}

#[test]
fn rfc_a_1_block_functions() {
    let counters = [0u32, 1, 1, 2, 0];
    for (n, counter) in counters.into_iter().enumerate() {
        let tv = format!("Test Vector #{}:", n + 1);
        let key: [u8; 32] = array(&["A.1.", &tv, "Key:"]);
        let nonce: [u8; 12] = array(&["A.1.", &tv, "Nonce:"]);
        let ks = bytes(&["A.1.", &tv, "Keystream:"]);
        assert_eq!(ks.len(), 64, "{tv}");
        assert_eq!(keystream(&key, &nonce, counter, 64), ks, "A.1 {tv}");
    }
}

#[test]
fn rfc_a_2_encryption() {
    let counters = [0u32, 1, 42];
    let lens = [64usize, 375, 127];
    for (n, (counter, len)) in counters.into_iter().zip(lens).enumerate() {
        let tv = format!("Test Vector #{}:", n + 1);
        let key: [u8; 32] = array(&["A.2.", &tv, "Key:"]);
        let nonce: [u8; 12] = array(&["A.2.", &tv, "Nonce:"]);
        let pt = bytes(&["A.2.", &tv, "Plaintext:"]);
        let ct = bytes(&["A.2.", &tv, "Ciphertext:"]);
        assert_eq!((pt.len(), ct.len()), (len, len), "A.2 {tv}");
        let mut buf = pt.clone();
        ChaCha20::new(&key, &nonce, counter).apply_keystream(&mut buf);
        assert_eq!(buf, ct, "A.2 {tv}");
    }
}

/// §2.6.2 and A.4: the Poly1305 one-time key is the first 32 bytes of block 0.
#[test]
fn rfc_poly1305_key_generation() {
    let key: [u8; 32] = array(&["2.6.2.", "Key:"]);
    let nonce: [u8; 12] = array(&["2.6.2.", "Nonce:"]);
    let out = bytes(&["2.6.2.", "Output bytes:"]);
    assert_eq!(keystream(&key, &nonce, 0, 32), out);

    for n in 1..=3 {
        let tv = format!("Test Vector #{n}:");
        // TV #1 writes "The ChaCha20 Key:", #2 and #3 "The ChaCha20 Key" (no colon).
        let key: [u8; 32] = array(&["A.4.", &tv, "The ChaCha20 Key"]);
        let nonce: [u8; 12] = array(&["A.4.", &tv, "The nonce:"]);
        let otk = bytes(&["A.4.", &tv, "Poly1305 one-time key:"]);
        assert_eq!(otk.len(), 32);
        assert_eq!(keystream(&key, &nonce, 0, 32), otk, "A.4 {tv}");
    }
}

/// Feeding the keystream in uneven pieces must give the same bytes as one call.
#[test]
fn incremental_matches_one_shot() {
    let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
    let nonce: [u8; 12] = core::array::from_fn(|i| 0xa0 ^ i as u8);
    let one_shot = keystream(&key, &nonce, 5, 1000);

    let patterns: &[&[usize]] = &[
        &[1],
        &[63, 1, 64, 65],
        &[0, 7, 0, 129, 3],
        &[64],
        &[13, 200, 31],
        &[128, 1, 1],
    ];
    for pat in patterns {
        let mut c = ChaCha20::new(&key, &nonce, 5);
        let mut out = vec![0u8; 1000];
        let mut off = 0;
        let mut k = 0;
        while off < out.len() {
            let n = pat[k % pat.len()].min(out.len() - off);
            c.apply_keystream(&mut out[off..off + n]);
            off += n;
            k += 1;
            if k > 100_000 {
                panic!("pattern makes no progress");
            }
        }
        assert_eq!(out, one_shot, "pattern {pat:?}");
    }
}

#[test]
fn debug_hides_key() {
    let c = ChaCha20::new(&[0x42; 32], &[0; 12], 0);
    let s = format!("{c:?}");
    assert_eq!(s, "ChaCha20 { .. }");
}

/// ChaCha20 keystream throughput over 64 MiB in 64 KiB calls. Run with
/// `cargo test --release -p kin-crypto --test chacha20 -- --ignored --nocapture`.
#[test]
#[ignore = "benchmark"]
fn bench_chacha20() {
    const TOTAL: usize = 64 << 20;
    let mut buf = vec![0u8; 64 << 10];
    let mut c = ChaCha20::new(&[3; 32], &[4; 12], 0);
    let start = std::time::Instant::now();
    for _ in 0..TOTAL / buf.len() {
        c.apply_keystream(std::hint::black_box(&mut buf));
    }
    let secs = start.elapsed().as_secs_f64();
    println!("ChaCha20: {:.1} MB/s", TOTAL as f64 / secs / 1e6);
}

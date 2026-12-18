//! SHA-512 against the FIPS 180-4 examples and the NIST CAVP byte-oriented vectors
//! (ShortMsg, LongMsg, Monte Carlo). Sources: `tests/vectors/sha512/README.md`.

use kin_crypto::sha512::{Sha512, sha512};

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Runs a CAVP `ShortMsg`/`LongMsg` file (`Len = bits`, `Msg = hex`, `MD = hex` records) and
/// returns how many vectors were checked. `Len = 0` records carry a dummy `Msg = 00`, so
/// the message is the first `Len / 8` bytes of `Msg`.
fn run_cavp(text: &str) -> usize {
    let (mut len_bits, mut msg, mut n) = (None, None, 0);
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Len = ") {
            len_bits = Some(v.trim().parse::<usize>().unwrap());
        } else if let Some(v) = line.strip_prefix("Msg = ") {
            msg = Some(hex(v.trim()));
        } else if let Some(v) = line.strip_prefix("MD = ") {
            let bits = len_bits.take().unwrap();
            assert_eq!(bits % 8, 0);
            let m = msg.take().unwrap();
            let m = &m[..bits / 8];
            assert_eq!(sha512(m).to_vec(), hex(v.trim()), "Len = {bits}");
            n += 1;
        }
    }
    n
}

#[test]
fn fips180_examples() {
    assert_eq!(
        sha512(b"abc").to_vec(),
        hex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
    // 896-bit two-block message.
    assert_eq!(
        sha512(
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
                 ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        )
        .to_vec(),
        hex(
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        )
    );
}

/// One million 'a' (the classic long-message case), fed in uneven chunks.
#[test]
fn million_a() {
    let chunk = [b'a'; 1000];
    let mut h = Sha512::new();
    let mut fed = 0;
    let mut step = 1;
    while fed < 1_000_000 {
        let n = step.min(1_000_000 - fed).min(chunk.len());
        h.update(&chunk[..n]);
        fed += n;
        step = step % 997 + 13;
    }
    assert_eq!(
        h.finalize().to_vec(),
        hex(
            "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb\
             de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
        )
    );
}

#[test]
fn cavp_short_msg() {
    assert_eq!(
        run_cavp(include_str!("vectors/sha512/SHA512ShortMsg.rsp")),
        129
    );
}

#[test]
fn cavp_long_msg() {
    assert_eq!(
        run_cavp(include_str!("vectors/sha512/SHA512LongMsg.rsp")),
        8
    );
}

/// CAVP Monte Carlo test (SHAVS §6.4): starting from `Seed`, each checkpoint is the result of
/// 1000 chained hashes of the previous three digests concatenated.
#[test]
fn cavp_monte() {
    let text = include_str!("vectors/sha512/SHA512Monte.rsp");
    let mut seed = None;
    let mut n = 0;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Seed = ") {
            seed = Some(hex(v.trim()));
        } else if let Some(v) = line.strip_prefix("MD = ") {
            let s = seed.take().unwrap();
            let mut md = [s.clone(), s.clone(), s];
            for _ in 3..1003 {
                let mut h = Sha512::new();
                h.update(&md[0]);
                h.update(&md[1]);
                h.update(&md[2]);
                md = [md[1].clone(), md[2].clone(), h.finalize().to_vec()];
            }
            assert_eq!(md[2], hex(v.trim()), "checkpoint {n}");
            seed = Some(md[2].clone());
            n += 1;
        }
    }
    assert_eq!(n, 100);
}

/// Split points near the block size (128) and the padding boundary (111/112: the last length
/// byte count that still fits in one block).
const CUTS: [usize; 15] = [
    0, 1, 63, 64, 65, 111, 112, 113, 127, 128, 129, 239, 240, 255, 256,
];

#[test]
fn incremental_updates() {
    for len in [
        0usize, 1, 111, 112, 113, 127, 128, 129, 239, 240, 256, 257, 400,
    ] {
        let data: Vec<u8> = (0..len).map(|i| (i * 13 + 5) as u8).collect();
        let want = sha512(&data);
        for &a in CUTS.iter().filter(|&&a| a <= len) {
            for &b in CUTS.iter().filter(|&&b| b >= a && b <= len) {
                let mut h = Sha512::new();
                h.update(&data[..a]);
                h.update(&[]);
                h.update(&data[a..b]);
                h.update(&data[b..]);
                assert_eq!(h.finalize(), want, "len={len} cuts={a},{b}");
            }
        }
        let mut h = Sha512::new();
        for byte in &data {
            h.update(core::slice::from_ref(byte));
        }
        assert_eq!(h.finalize(), want, "len={len} bytewise");
    }
}

#[test]
fn clone_forks_state() {
    let mut a = Sha512::new();
    a.update(&[7u8; 200]);
    let b = a.clone();
    a.update(b"tail");
    let mut whole = vec![7u8; 200];
    whole.extend_from_slice(b"tail");
    assert_eq!(a.finalize(), sha512(&whole));
    assert_eq!(b.finalize(), sha512(&[7u8; 200]));
}

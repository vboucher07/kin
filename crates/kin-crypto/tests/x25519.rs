//! X25519 against RFC 7748 (§5.2, §6.1) and Project Wycheproof.

#[path = "vectors/x25519/json.rs"]
mod json;

use json::{Json, hex_n};
use kin_crypto::x25519::{dh, x25519, x25519_base};

/// RFC 7748 §5.2, first type: (scalar, u, output).
const RFC7748_5_2: [(&str, &str, &str); 2] = [
    (
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
    ),
    (
        "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
        "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
    ),
];

#[test]
fn rfc7748_vectors() {
    for (k, u, out) in RFC7748_5_2 {
        assert_eq!(x25519(&hex_n(k), &hex_n(u)), hex_n::<32>(out));
    }
}

/// RFC 7748 §5.2, second type: start with k = u = 9; each round sets (k, u) ← (X25519(k, u), k).
fn iterate(n: u32) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[0] = 9;
    let mut u = k;
    for _ in 0..n {
        let r = x25519(&k, &u);
        u = k;
        k = r;
    }
    k
}

#[test]
fn rfc7748_iterated_1() {
    assert_eq!(
        iterate(1),
        hex_n::<32>("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
    );
}

#[test]
fn rfc7748_iterated_1000() {
    assert_eq!(
        iterate(1000),
        hex_n::<32>("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
    );
}

#[test]
#[ignore = "slow: 1,000,000 X25519 operations"]
fn rfc7748_iterated_1000000() {
    assert_eq!(
        iterate(1_000_000),
        hex_n::<32>("7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424")
    );
}

#[test]
fn rfc7748_dh() {
    let a = hex_n::<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let ka = hex_n::<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let b = hex_n::<32>("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let kb = hex_n::<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let k = hex_n::<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(x25519_base(&a), ka);
    assert_eq!(x25519_base(&b), kb);
    assert_eq!(x25519(&a, &kb), k);
    assert_eq!(x25519(&b, &ka), k);
    assert_eq!(dh(&a, &kb), Some(k));
    assert_eq!(dh(&b, &ka), Some(k));
}

#[test]
fn dh_rejects_low_order_points() {
    let sk = [0x42u8; 32];
    // u = 0 is the point (0, 0) of order 2; u = 1 is a point of order 4.
    let mut one = [0u8; 32];
    one[0] = 1;
    assert_eq!(x25519(&sk, &[0u8; 32]), [0u8; 32]);
    assert_eq!(dh(&sk, &[0u8; 32]), None);
    assert_eq!(dh(&sk, &one), None);
}

/// Project Wycheproof `x25519_test.json`. Every case ("valid" and "acceptable") must produce the
/// listed shared secret from `x25519()`; `dh()` must return None exactly when that secret is zero.
#[test]
fn wycheproof() {
    let src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/x25519/x25519_test.json"
    ))
    .unwrap();
    let root = Json::parse(&src);
    let mut count = 0;
    let mut zero = 0;
    for group in root.get("testGroups").arr() {
        assert_eq!(group.get("curve").str(), "curve25519");
        for t in group.get("tests").arr() {
            let id = t.get("tcId");
            let result = t.get("result").str();
            assert!(
                result == "valid" || result == "acceptable",
                "{id:?}: {result}"
            );
            let sk = hex_n::<32>(t.get("private").str());
            let pk = hex_n::<32>(t.get("public").str());
            let shared = hex_n::<32>(t.get("shared").str());
            assert_eq!(x25519(&sk, &pk), shared, "tcId {id:?}");
            if shared == [0u8; 32] {
                assert_eq!(dh(&sk, &pk), None, "tcId {id:?}");
                zero += 1;
            } else {
                assert_eq!(dh(&sk, &pk), Some(shared), "tcId {id:?}");
            }
            count += 1;
        }
    }
    assert_eq!(count, 518);
    eprintln!("wycheproof x25519: {count} cases passed ({zero} with zero shared secret)");
}

/// Timing on the host. Run with `--release -- --ignored --nocapture bench`.
#[test]
#[ignore = "benchmark"]
fn bench_x25519() {
    let mut k = [7u8; 32];
    let n = 2000;
    let start = std::time::Instant::now();
    for _ in 0..n {
        k = x25519_base(std::hint::black_box(&k));
    }
    let per = start.elapsed() / n;
    eprintln!("x25519: {per:?} per operation ({:02x})", k[0]);
}

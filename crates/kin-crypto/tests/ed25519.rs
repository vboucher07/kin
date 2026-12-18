//! Ed25519 against RFC 8032 §7.1 and Project Wycheproof, plus the Ed25519 → X25519 key mapping.

#[path = "vectors/x25519/json.rs"]
mod json;

use json::{Json, hex, hex_n};
use kin_crypto::ed25519::{SigningKey, public_key_to_x25519, verify};
use kin_crypto::x25519::{dh, x25519_base};

struct RfcCase {
    name: String,
    secret: Vec<u8>,
    public: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

/// Parses the "-----TEST" blocks of RFC 8032 §7.1 straight from the vendored RFC text, so no hex
/// is hand-transcribed. Page headers/footers between the hex lines are skipped because they are
/// not pure hex.
fn rfc8032_cases() -> Vec<RfcCase> {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/ed25519/rfc8032.txt"
    ))
    .unwrap();
    let mut cases = Vec::new();
    let mut field = 0usize; // 0 none, 1 secret, 2 public, 3 message, 4 signature
    let mut buf: [String; 5] = Default::default();
    let mut name = String::new();
    let flush = |name: &str, buf: &mut [String; 5], cases: &mut Vec<RfcCase>| {
        if !name.is_empty() {
            cases.push(RfcCase {
                name: name.to_string(),
                secret: hex(&buf[1]),
                public: hex(&buf[2]),
                message: hex(&buf[3]),
                signature: hex(&buf[4]),
            });
        }
        *buf = Default::default();
    };
    let mut found_start = false;
    let mut found_end = false;
    for line in text.lines() {
        if !found_start {
            if line == "7.1.  Test Vectors for Ed25519" {
                found_start = true;
            }
            continue;
        }
        if line == "7.2.  Test Vectors for Ed25519ctx" {
            found_end = true;
            break;
        }
        let l = line.trim();
        if let Some(n) = l.strip_prefix("-----TEST ") {
            flush(&name, &mut buf, &mut cases);
            name = n.to_string();
            field = 0;
        } else if l == "ALGORITHM:" {
            field = 0;
        } else if l == "SECRET KEY:" {
            field = 1;
        } else if l == "PUBLIC KEY:" {
            field = 2;
        } else if l.starts_with("MESSAGE (length") {
            field = 3;
        } else if l == "SIGNATURE:" {
            field = 4;
        } else if field != 0 && !l.is_empty() && l.bytes().all(|c| c.is_ascii_hexdigit()) {
            buf[field].push_str(l);
        }
    }
    assert!(found_start && found_end, "RFC 8032 §7.1/§7.2 markers");
    flush(&name, &mut buf, &mut cases);
    cases
}

#[test]
fn rfc8032_vectors() {
    let cases = rfc8032_cases();
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["1", "2", "3", "1024", "SHA(abc)"]);
    for c in &cases {
        let sk = SigningKey::from_seed(&c.secret.clone().try_into().unwrap());
        let pk: [u8; 32] = c.public.clone().try_into().unwrap();
        let sig: [u8; 64] = c.signature.clone().try_into().unwrap();
        assert_eq!(sk.public_key(), pk, "TEST {}", c.name);
        assert_eq!(sk.sign(&c.message), sig, "TEST {}", c.name);
        assert!(verify(&pk, &c.message, &sig), "TEST {}", c.name);
        // Any single-bit change in message or signature must fail.
        let mut bad = sig;
        bad[0] ^= 1;
        assert!(!verify(&pk, &c.message, &bad));
        let mut bad = sig;
        bad[40] ^= 1;
        assert!(!verify(&pk, &c.message, &bad));
        let mut msg = c.message.clone();
        msg.push(0);
        assert!(!verify(&pk, &msg, &sig));
    }
}

/// Project Wycheproof `ed25519_test.json`. "valid" must verify, "invalid" must not. The
/// "acceptable" cases (small-/mixed-order public keys) may go either way; we report the counts.
#[test]
fn wycheproof() {
    let src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/ed25519/ed25519_test.json"
    ))
    .unwrap();
    let root = Json::parse(&src);
    let (mut valid, mut invalid, mut acc_ok, mut acc_rej) = (0, 0, 0, 0);
    for group in root.get("testGroups").arr() {
        let pk_hex = group.get("publicKey").get("pk").str();
        let pk = hex(pk_hex);
        for t in group.get("tests").arr() {
            let id = t.get("tcId");
            let msg = hex(t.get("msg").str());
            let sig = hex(t.get("sig").str());
            // Wrong-length keys or signatures can't even be passed to the API: that's a reject.
            let ok = match (
                <[u8; 32]>::try_from(pk.as_slice()),
                <[u8; 64]>::try_from(sig.as_slice()),
            ) {
                (Ok(pk), Ok(sig)) => verify(&pk, &msg, &sig),
                _ => false,
            };
            match t.get("result").str() {
                "valid" => {
                    assert!(ok, "tcId {id:?} should verify");
                    valid += 1;
                }
                "invalid" => {
                    assert!(!ok, "tcId {id:?} should be rejected");
                    invalid += 1;
                }
                "acceptable" => {
                    if ok {
                        acc_ok += 1
                    } else {
                        acc_rej += 1
                    }
                }
                r => panic!("unknown result {r}"),
            }
        }
    }
    assert_eq!(valid + invalid + acc_ok + acc_rej, 210);
    eprintln!(
        "wycheproof ed25519: {valid} valid ok, {invalid} invalid rejected, \
         acceptable: {acc_ok} accepted / {acc_rej} rejected"
    );
}

#[test]
fn strict_encodings() {
    let sk = SigningKey::from_seed(&[1u8; 32]);
    let pk = sk.public_key();
    let msg = b"strict";
    let sig = sk.sign(msg);
    assert!(verify(&pk, msg, &sig));

    // S + L is the same scalar mod L but non-canonical: must be rejected (malleability).
    let l = hex_n::<32>("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut s_plus_l = sig;
    let mut carry = 0u16;
    for i in 0..32 {
        let t = sig[32 + i] as u16 + l[i] as u16 + carry;
        s_plus_l[32 + i] = t as u8;
        carry = t >> 8;
    }
    assert_eq!(carry, 0);
    assert!(!verify(&pk, msg, &s_plus_l));

    // A public key with y >= p is rejected (y = p + 1 ≡ 1 would be the identity).
    let mut y_p1 = [0xffu8; 32];
    y_p1[0] = 0xee;
    y_p1[31] = 0x7f;
    assert!(!verify(&y_p1, msg, &sig));
    assert_eq!(public_key_to_x25519(&y_p1), None);

    // x = 0 with the sign bit set: (0, 1) encoded with sign 1.
    let mut neg_zero = [0u8; 32];
    neg_zero[0] = 1;
    neg_zero[31] = 0x80;
    assert_eq!(public_key_to_x25519(&neg_zero), None);
}

#[test]
fn x25519_conversion_matches() {
    let mut seed = [0u8; 32];
    for i in 0..64u32 {
        seed[0] = i as u8;
        seed[7] = (i * 37) as u8;
        seed[31] = (i * 101) as u8;
        let sk = SigningKey::from_seed(&seed);
        let xs = sk.to_x25519_secret();
        let xp = public_key_to_x25519(&sk.public_key()).unwrap();
        assert_eq!(x25519_base(&xs), xp, "seed {i}");

        // And DH between two identities agrees.
        let other = SigningKey::from_seed(&[i as u8 ^ 0x55; 32]);
        let op = public_key_to_x25519(&other.public_key()).unwrap();
        assert_eq!(dh(&xs, &op), dh(&other.to_x25519_secret(), &xp));
    }
}

#[test]
fn x25519_conversion_rejects_small_order() {
    // Identity (0, 1).
    let mut id = [0u8; 32];
    id[0] = 1;
    assert_eq!(public_key_to_x25519(&id), None);
    // (0, -1), order 2: y = p - 1.
    let mut m1 = [0xffu8; 32];
    m1[0] = 0xec;
    m1[31] = 0x7f;
    assert_eq!(public_key_to_x25519(&m1), None);
    // An order-8 torsion point (Wycheproof ed25519 tcId 153).
    let order8 = hex_n::<32>("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");
    assert_eq!(public_key_to_x25519(&order8), None);
}

/// Timing on the host. Run with `--release -- --ignored --nocapture bench`.
#[test]
#[ignore = "benchmark"]
fn bench_ed25519() {
    let sk = SigningKey::from_seed(&[9u8; 32]);
    let pk = sk.public_key();
    let msg = [0x5au8; 64];
    let n = 1000;
    let start = std::time::Instant::now();
    let mut sig = [0u8; 64];
    for _ in 0..n {
        sig = sk.sign(std::hint::black_box(&msg));
    }
    let sign = start.elapsed() / n;
    let start = std::time::Instant::now();
    let mut ok = true;
    for _ in 0..n {
        ok &= verify(&pk, std::hint::black_box(&msg), &sig);
    }
    let ver = start.elapsed() / n;
    assert!(ok);
    let start = std::time::Instant::now();
    for i in 0..n {
        std::hint::black_box(SigningKey::from_seed(&[i as u8; 32]));
    }
    let keygen = start.elapsed() / n;
    eprintln!("ed25519: sign {sign:?}, verify {ver:?}, keygen {keygen:?} (64-byte message)");
}

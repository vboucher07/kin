//! HMAC-BLAKE2s and Noise HKDF.
//!
//! There are no official HMAC-BLAKE2s vectors, so this file checks three ways:
//! 1. against vectors produced by an independent implementation (CPython `hmac` + `hashlib`,
//!    see `tests/vectors/kdf/gen.py` and its README), for key lengths on both sides of the
//!    64-byte block (including keys that must be hashed first);
//! 2. against HMAC rebuilt in this file straight from the RFC 2104 definition on top of
//!    `Blake2s`;
//! 3. HKDF against the Noise rev 34 §4.3 construction written out with `hmac_blake2s`.

use kin_crypto::blake2s::{Blake2s, blake2s};
use kin_crypto::kdf::{hkdf2, hkdf3, hmac_blake2s};

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Parses `name = hex` records separated by blank lines; `#` lines are comments.
fn records(text: &str) -> Vec<Vec<(String, Vec<u8>)>> {
    let mut out = vec![];
    let mut cur = vec![];
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let (k, v) = line.split_once('=').expect("name = value");
        cur.push((k.trim().to_string(), hex(v.trim())));
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn get<'a>(rec: &'a [(String, Vec<u8>)], name: &str) -> &'a [u8] {
    &rec.iter()
        .find(|(k, _)| k == name)
        .unwrap_or_else(|| panic!("missing {name}"))
        .1
}

/// HMAC written directly from RFC 2104: H((K' ^ opad) || H((K' ^ ipad) || m)), where K' is the
/// key (hashed if longer than B = 64) zero-padded to B.
fn reference_hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = if key.len() > 64 {
        blake2s(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(64, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let inner = blake2s(&[ipad, msg.to_vec()].concat());
    blake2s(&[opad, inner.to_vec()].concat())
}

#[test]
fn hmac_vectors() {
    let recs = records(include_str!("vectors/kdf/hmac-blake2s.txt"));
    assert_eq!(recs.len(), 132);
    for rec in &recs {
        let (key, data, mac) = (get(rec, "key"), get(rec, "data"), get(rec, "mac"));
        let ctx = format!("key.len={} data.len={}", key.len(), data.len());
        assert_eq!(hmac_blake2s(key, &[data]).to_vec(), mac, "{ctx}");
        assert_eq!(reference_hmac(key, data).to_vec(), mac, "reference {ctx}");
        // Splitting the message into parts must not change the MAC.
        for cut in [0, 1, 31, 63, 64, 65, data.len() / 2, data.len()] {
            let cut = cut.min(data.len());
            let (a, b) = data.split_at(cut);
            assert_eq!(
                hmac_blake2s(key, &[a, &[], b]).to_vec(),
                mac,
                "{ctx} cut={cut}"
            );
        }
    }
}

/// Every key length 0..=130 against the reference, with a message that spans block edges.
#[test]
fn hmac_matches_definition() {
    let msg: Vec<u8> = (0..150u8).collect();
    for klen in 0..=130 {
        let key: Vec<u8> = (0..klen)
            .map(|i| (i as u8).wrapping_mul(29) ^ 0xA5)
            .collect();
        for mlen in [0, 1, 64, 150] {
            assert_eq!(
                hmac_blake2s(&key, &[&msg[..mlen]]),
                reference_hmac(&key, &msg[..mlen])
            );
        }
    }
}

/// HMAC must not be BLAKE2s's native keyed mode (Noise specifies HMAC).
#[test]
fn hmac_is_not_keyed_blake2s() {
    let key = [0x42u8; 32];
    let mut h = Blake2s::new_keyed(&key, 32);
    h.update(b"msg");
    let mut keyed = [0u8; 32];
    h.finalize(&mut keyed);
    assert_ne!(hmac_blake2s(&key, &[b"msg"]), keyed);
}

#[test]
fn hkdf_vectors() {
    let recs = records(include_str!("vectors/kdf/hkdf-blake2s.txt"));
    assert_eq!(recs.len(), 28);
    for rec in &recs {
        let ck: [u8; 32] = get(rec, "ck").try_into().unwrap();
        let ikm = get(rec, "ikm");
        let (o1, o2, o3) = (get(rec, "out1"), get(rec, "out2"), get(rec, "out3"));
        let (a, b) = hkdf2(&ck, ikm);
        assert_eq!((&a[..], &b[..]), (o1, o2), "hkdf2 ikm.len={}", ikm.len());
        let (a, b, c) = hkdf3(&ck, ikm);
        assert_eq!(
            (&a[..], &b[..], &c[..]),
            (o1, o2, o3),
            "hkdf3 ikm.len={}",
            ikm.len()
        );
    }
}

/// HKDF written out step by step as in Noise rev 34 §4.3.
#[test]
fn hkdf_matches_noise_definition() {
    for ilen in [0usize, 32, 64, 100] {
        let ck = blake2s(b"chaining key");
        let ikm: Vec<u8> = (0..ilen).map(|i| i as u8 ^ 0x5A).collect();
        let temp_key = reference_hmac(&ck, &ikm);
        let out1 = reference_hmac(&temp_key, &[0x01]);
        let out2 = reference_hmac(&temp_key, &[&out1[..], &[0x02]].concat());
        let out3 = reference_hmac(&temp_key, &[&out2[..], &[0x03]].concat());
        assert_eq!(hkdf2(&ck, &ikm), (out1, out2));
        assert_eq!(hkdf3(&ck, &ikm), (out1, out2, out3));
    }
}

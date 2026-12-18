//! SHA-256 (FIPS 180-4) against official NIST ACVP `SHA2-256-1.0` test vectors (AFT + MCT).

use kin_crypto::sha256::{Sha256, sha256};

#[path = "vectors/x25519/json.rs"]
mod json;
use json::Json;

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn as_u64(v: &Json) -> u64 {
    match v {
        Json::Num(s) => s.parse().unwrap(),
        other => panic!("not a number: {other:?}"),
    }
}

#[test]
fn acvp_sha256_aft() {
    let text = include_str!("vectors/sha256/sha256.json");
    let root = Json::parse(text);
    let cases = root.get("aft").arr();
    assert!(!cases.is_empty());

    for tc in cases {
        let id = as_u64(tc.get("tcId"));
        let len = as_u64(tc.get("len")) as usize;
        let msg = decode_hex(tc.get("msg").str());
        let expected = decode_hex(tc.get("md").str());
        assert_eq!(msg.len(), len, "tcId={id}");

        let got = sha256(&msg);
        assert_eq!(got.as_slice(), expected.as_slice(), "one-shot tcId={id}");

        // Also check incremental streaming across odd chunk boundaries.
        let mut h = Sha256::new();
        for chunk in msg.chunks(17) {
            h.update(chunk);
        }
        assert_eq!(
            h.finalize().as_slice(),
            expected.as_slice(),
            "streaming tcId={id}"
        );
    }
}

#[test]
fn acvp_sha256_mct() {
    // NIST ACVP SHA2-256 Alternate Monte Carlo Test (`mctVersion: "alternate"`):
    // 100 outer checkpoints × 1000 inner steps, resizing `A || B || C` to `initial_len`
    // (truncate leftmost or right-pad with zeros).
    let text = include_str!("vectors/sha256/sha256.json");
    let root = Json::parse(text);
    let mcts = root.get("mct").arr();
    assert!(!mcts.is_empty());

    for mct in mcts {
        let mut seed = decode_hex(mct.get("seed").str());
        let target_len = seed.len();
        let expected_list = mct.get("results").arr();
        assert_eq!(expected_list.len(), 100);

        let mut msg = vec![0u8; target_len];
        for (j, exp_val) in expected_list.iter().enumerate() {
            let mut a = seed.clone();
            let mut b = seed.clone();
            let mut c = seed.clone();
            for _ in 0..1000 {
                msg.fill(0);
                let mut pos = 0usize;
                for part in [&a, &b, &c] {
                    let take = (target_len - pos).min(part.len());
                    msg[pos..pos + take].copy_from_slice(&part[..take]);
                    pos += take;
                    if pos == target_len {
                        break;
                    }
                }
                let md = sha256(&msg);
                a = b;
                b = c;
                c = md.to_vec();
            }
            seed = c;
            let expected = decode_hex(exp_val.str());
            assert_eq!(seed.as_slice(), expected.as_slice(), "MCT checkpoint {j}");
        }
    }
}

#[test]
fn million_a() {
    // FIPS 180-4 / NIST classic 1 000 000 × 'a' vector, fed in uneven chunks.
    let chunk = [b'a'; 1000];
    let mut h = Sha256::new();
    let mut fed = 0usize;
    let mut step = 1usize;
    while fed < 1_000_000 {
        let n = step.min(1_000_000 - fed).min(chunk.len());
        h.update(&chunk[..n]);
        fed += n;
        step = step % 997 + 13;
    }
    assert_eq!(
        h.finalize().as_slice(),
        decode_hex("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0").as_slice()
    );
}

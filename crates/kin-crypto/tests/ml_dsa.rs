//! ML-DSA-44 and ML-DSA-65 (FIPS 204) against official NIST ACVP-Server test vectors
//! (`keyGen`, deterministic and hedged `sigGen`, and `sigVer` including invalid signatures),
//! plus edge-case checks and a desktop benchmark (`--ignored --nocapture`).

use kin_crypto::ml_dsa::{MAX_CTX_LEN, MlDsaError, RND_LEN, SEED_LEN, dsa44, dsa65};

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

fn as_bool(v: &Json) -> bool {
    match v {
        Json::Bool(b) => *b,
        other => panic!("not a bool: {other:?}"),
    }
}

#[test]
fn acvp_ml_dsa_keygen_44_and_65() {
    let prompt = Json::parse(include_str!("vectors/ml_dsa/keygen_44_65_prompt.json"));
    let expected = Json::parse(include_str!("vectors/ml_dsa/keygen_44_65_expected.json"));

    let p_groups = prompt.get("testGroups").arr();
    let e_groups = expected.get("testGroups").arr();
    assert_eq!(p_groups.len(), e_groups.len());

    let mut total_44 = 0usize;
    let mut total_65 = 0usize;
    for (pg, eg) in p_groups.iter().zip(e_groups.iter()) {
        let param = pg.get("parameterSet").str();
        let p_tests = pg.get("tests").arr();
        let e_tests = eg.get("tests").arr();
        assert_eq!(p_tests.len(), e_tests.len());

        for (pt, et) in p_tests.iter().zip(e_tests.iter()) {
            let tc_id = as_u64(pt.get("tcId"));
            assert_eq!(tc_id, as_u64(et.get("tcId")));
            let seed: [u8; SEED_LEN] = decode_hex(pt.get("seed").str()).try_into().unwrap();
            let exp_pk = decode_hex(et.get("pk").str());
            let exp_sk = decode_hex(et.get("sk").str());

            match param {
                "ML-DSA-44" => {
                    let (vk, sk) = dsa44::keygen(&seed);
                    assert_eq!(
                        vk.as_bytes().as_slice(),
                        exp_pk.as_slice(),
                        "44 pk tc={tc_id}"
                    );
                    assert_eq!(
                        sk.as_bytes().as_slice(),
                        exp_sk.as_slice(),
                        "44 sk tc={tc_id}"
                    );
                    total_44 += 1;
                }
                "ML-DSA-65" => {
                    let (vk, sk) = dsa65::keygen(&seed);
                    assert_eq!(
                        vk.as_bytes().as_slice(),
                        exp_pk.as_slice(),
                        "65 pk tc={tc_id}"
                    );
                    assert_eq!(
                        sk.as_bytes().as_slice(),
                        exp_sk.as_slice(),
                        "65 sk tc={tc_id}"
                    );
                    total_65 += 1;
                }
                other => panic!("unexpected parameterSet {other}"),
            }
        }
    }
    assert_eq!(total_44, 25);
    assert_eq!(total_65, 25);
}

#[test]
fn acvp_ml_dsa_siggen_44_and_65() {
    let prompt = Json::parse(include_str!("vectors/ml_dsa/siggen_44_65_prompt.json"));
    let expected = Json::parse(include_str!("vectors/ml_dsa/siggen_44_65_expected.json"));

    let p_groups = prompt.get("testGroups").arr();
    let e_groups = expected.get("testGroups").arr();
    assert_eq!(p_groups.len(), e_groups.len());

    let mut total = 0usize;
    for (pg, eg) in p_groups.iter().zip(e_groups.iter()) {
        let param = pg.get("parameterSet").str();
        let deterministic = as_bool(pg.get("deterministic"));
        let p_tests = pg.get("tests").arr();
        let e_tests = eg.get("tests").arr();
        assert_eq!(p_tests.len(), e_tests.len());

        for (pt, et) in p_tests.iter().zip(e_tests.iter()) {
            let tc_id = as_u64(pt.get("tcId"));
            assert_eq!(tc_id, as_u64(et.get("tcId")));
            let sk_bytes = decode_hex(pt.get("sk").str());
            let msg = decode_hex(pt.get("message").str());
            let ctx = decode_hex(pt.get("context").str());
            let rnd: [u8; RND_LEN] = if deterministic {
                [0u8; RND_LEN]
            } else {
                decode_hex(pt.get("rnd").str()).try_into().unwrap()
            };
            let exp_sig = decode_hex(et.get("signature").str());

            match param {
                "ML-DSA-44" => {
                    let sk = dsa44::SigningKey::from_slice(&sk_bytes).unwrap();
                    let sig = if deterministic {
                        sk.sign_deterministic(&msg, &ctx).unwrap()
                    } else {
                        sk.sign_hedged(&msg, &ctx, &rnd).unwrap()
                    };
                    assert_eq!(
                        sig.as_slice(),
                        exp_sig.as_slice(),
                        "ML-DSA-44 sigGen det={deterministic} tc={tc_id}"
                    );
                }
                "ML-DSA-65" => {
                    let sk = dsa65::SigningKey::from_slice(&sk_bytes).unwrap();
                    let sig = if deterministic {
                        sk.sign_deterministic(&msg, &ctx).unwrap()
                    } else {
                        sk.sign_hedged(&msg, &ctx, &rnd).unwrap()
                    };
                    assert_eq!(
                        sig.as_slice(),
                        exp_sig.as_slice(),
                        "ML-DSA-65 sigGen det={deterministic} tc={tc_id}"
                    );
                }
                other => panic!("unexpected parameterSet {other}"),
            }
            total += 1;
        }
    }
    assert_eq!(total, 60);
}

#[test]
fn acvp_ml_dsa_sigver_44_and_65() {
    let prompt = Json::parse(include_str!("vectors/ml_dsa/sigver_44_65_prompt.json"));
    let expected = Json::parse(include_str!("vectors/ml_dsa/sigver_44_65_expected.json"));

    let p_groups = prompt.get("testGroups").arr();
    let e_groups = expected.get("testGroups").arr();
    assert_eq!(p_groups.len(), e_groups.len());

    let mut total = 0usize;
    for (pg, eg) in p_groups.iter().zip(e_groups.iter()) {
        let param = pg.get("parameterSet").str();
        let p_tests = pg.get("tests").arr();
        let e_tests = eg.get("tests").arr();
        assert_eq!(p_tests.len(), e_tests.len());

        for (pt, et) in p_tests.iter().zip(e_tests.iter()) {
            let tc_id = as_u64(pt.get("tcId"));
            assert_eq!(tc_id, as_u64(et.get("tcId")));
            let pk_bytes = decode_hex(pt.get("pk").str());
            let msg = decode_hex(pt.get("message").str());
            let ctx = decode_hex(pt.get("context").str());
            let sig_bytes = decode_hex(pt.get("signature").str());
            let should_pass = as_bool(et.get("testPassed"));

            let res = match param {
                "ML-DSA-44" => {
                    let vk = dsa44::VerifyingKey::from_slice(&pk_bytes).unwrap();
                    let sig: [u8; dsa44::SIG_LEN] = sig_bytes.try_into().unwrap();
                    vk.verify(&msg, &ctx, &sig)
                }
                "ML-DSA-65" => {
                    let vk = dsa65::VerifyingKey::from_slice(&pk_bytes).unwrap();
                    let sig: [u8; dsa65::SIG_LEN] = sig_bytes.try_into().unwrap();
                    vk.verify(&msg, &ctx, &sig)
                }
                other => panic!("unexpected parameterSet {other}"),
            };
            assert_eq!(
                res.is_ok(),
                should_pass,
                "{param} sigVer tc={tc_id}: expected {should_pass}, got {res:?}"
            );
            total += 1;
        }
    }
    assert_eq!(total, 30);
}

#[test]
fn context_length_and_tamper_checks() {
    let seed = [0x17u8; SEED_LEN];
    let (vk44, sk44) = dsa44::keygen(&seed);
    let long_ctx = [0u8; MAX_CTX_LEN + 1];
    assert_eq!(
        sk44.sign_deterministic(b"m", &long_ctx).unwrap_err(),
        MlDsaError::ContextTooLong
    );
    let sig = sk44.sign_deterministic(b"m", &[0u8; MAX_CTX_LEN]).unwrap();
    vk44.verify(b"m", &[0u8; MAX_CTX_LEN], &sig).unwrap();
    assert_eq!(
        vk44.verify(b"m", &long_ctx, &sig).unwrap_err(),
        MlDsaError::ContextTooLong
    );

    // Flip bits across c̃, z, and hint regions.
    for &off in &[
        0usize,
        15,
        31,
        32,
        500,
        dsa44::SIG_LEN - 10,
        dsa44::SIG_LEN - 1,
    ] {
        let mut bad = sig;
        bad[off] ^= 0x01;
        assert_eq!(
            vk44.verify(b"m", &[0u8; MAX_CTX_LEN], &bad).unwrap_err(),
            MlDsaError::InvalidSignature,
            "flipped byte {off}"
        );
    }

    // Wrong slice lengths rejected cleanly.
    assert_eq!(
        dsa44::VerifyingKey::from_slice(&[0u8; 10]).unwrap_err(),
        MlDsaError::InvalidLength
    );
    assert_eq!(
        dsa65::SigningKey::from_slice(&[0u8; 10]).unwrap_err(),
        MlDsaError::InvalidLength
    );

    // Internal and external-mu interfaces agree with verify_internal / verify_external_mu.
    let mut sig_int = [0u8; dsa44::SIG_LEN];
    sk44.sign_internal(b"internal payload", &[0x55u8; RND_LEN], &mut sig_int);
    vk44.verify_internal(b"internal payload", &sig_int).unwrap();
    assert!(vk44.verify_internal(b"other", &sig_int).is_err());

    let mu = [0xABu8; 64];
    let (vk65, sk65) = dsa65::keygen(&seed);
    let mut sig_mu = [0u8; dsa65::SIG_LEN];
    sk65.sign_external_mu(&mu, &[0x11u8; RND_LEN], &mut sig_mu);
    vk65.verify_external_mu(&mu, &sig_mu).unwrap();
    let mut bad_mu = mu;
    bad_mu[0] ^= 1;
    assert!(vk65.verify_external_mu(&bad_mu, &sig_mu).is_err());
}

#[test]
#[ignore]
fn bench_ml_dsa_desktop() {
    use std::time::Instant;

    let seed = [0x33u8; SEED_LEN];
    let rnd = [0x77u8; RND_LEN];
    let msg = b"kin post-quantum area certificate payload";
    let iters = 200u32;

    // ML-DSA-44
    let t0 = Instant::now();
    let (mut vk44, mut sk44) = dsa44::keygen(&seed);
    for i in 0..iters {
        let mut s = seed;
        s[0] = i as u8;
        (vk44, sk44) = dsa44::keygen(&s);
    }
    let kg44 = t0.elapsed();

    let t1 = Instant::now();
    let mut sig44 = [0u8; dsa44::SIG_LEN];
    for _ in 0..iters {
        sk44.sign_hedged_into(msg, b"", &rnd, &mut sig44).unwrap();
    }
    let sg44 = t1.elapsed();

    let t2 = Instant::now();
    for _ in 0..iters {
        vk44.verify(msg, b"", &sig44).unwrap();
    }
    let vf44 = t2.elapsed();

    // ML-DSA-65
    let t3 = Instant::now();
    let (mut vk65, mut sk65) = dsa65::keygen(&seed);
    for i in 0..iters {
        let mut s = seed;
        s[0] = i as u8;
        (vk65, sk65) = dsa65::keygen(&s);
    }
    let kg65 = t3.elapsed();

    let t4 = Instant::now();
    let mut sig65 = [0u8; dsa65::SIG_LEN];
    for _ in 0..iters {
        sk65.sign_hedged_into(msg, b"", &rnd, &mut sig65).unwrap();
    }
    let sg65 = t4.elapsed();

    let t5 = Instant::now();
    for _ in 0..iters {
        vk65.verify(msg, b"", &sig65).unwrap();
    }
    let vf65 = t5.elapsed();

    println!(
        "ML-DSA-44: keygen {:6.1} us, sign {:6.1} us, verify {:6.1} us",
        kg44.as_secs_f64() * 1e6 / iters as f64,
        sg44.as_secs_f64() * 1e6 / iters as f64,
        vf44.as_secs_f64() * 1e6 / iters as f64,
    );
    println!(
        "ML-DSA-65: keygen {:6.1} us, sign {:6.1} us, verify {:6.1} us",
        kg65.as_secs_f64() * 1e6 / iters as f64,
        sg65.as_secs_f64() * 1e6 / iters as f64,
        vf65.as_secs_f64() * 1e6 / iters as f64,
    );
}

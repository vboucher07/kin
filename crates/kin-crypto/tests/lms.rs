//! LMS and HSS (RFC 8554, NIST SP 800-208) against official RFC 8554 Appendix F and
//! NIST ACVP-Server test vectors (keyGen + sigVer), plus state-safety and malformed-input checks,
//! and a firmware parameter-set end-to-end benchmark (`--ignored --nocapture`).

use kin_crypto::lms::{
    FIRMWARE_LMOTS_PARAM, FIRMWARE_LMS_PARAM, FIRMWARE_PUBLIC_KEY_LEN, FIRMWARE_SIGNATURE_LEN,
    HssPublicKey, ID_LEN, LmotsParam, LmsError, LmsParam, LmsPrivateKey, LmsPublicKey,
    MAX_LMS_PUBLIC_KEY_LEN, MAX_LMS_STATE_LEN, verify_hss, verify_lms,
};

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

fn parse_lms_mode(name: &str) -> LmsParam {
    match name {
        "LMS_SHA256_M32_H5" => LmsParam::Sha256M32H5,
        "LMS_SHA256_M32_H10" => LmsParam::Sha256M32H10,
        "LMS_SHA256_M32_H15" => LmsParam::Sha256M32H15,
        "LMS_SHA256_M32_H20" => LmsParam::Sha256M32H20,
        "LMS_SHA256_M32_H25" => LmsParam::Sha256M32H25,
        "LMS_SHA256_M24_H5" => LmsParam::Sha256M24H5,
        "LMS_SHA256_M24_H10" => LmsParam::Sha256M24H10,
        "LMS_SHA256_M24_H15" => LmsParam::Sha256M24H15,
        "LMS_SHA256_M24_H20" => LmsParam::Sha256M24H20,
        "LMS_SHA256_M24_H25" => LmsParam::Sha256M24H25,
        other => panic!("unexpected lmsMode: {other}"),
    }
}

fn parse_lmots_mode(name: &str) -> LmotsParam {
    match name {
        "LMOTS_SHA256_N32_W1" => LmotsParam::Sha256N32W1,
        "LMOTS_SHA256_N32_W2" => LmotsParam::Sha256N32W2,
        "LMOTS_SHA256_N32_W4" => LmotsParam::Sha256N32W4,
        "LMOTS_SHA256_N32_W8" => LmotsParam::Sha256N32W8,
        "LMOTS_SHA256_N24_W1" => LmotsParam::Sha256N24W1,
        "LMOTS_SHA256_N24_W2" => LmotsParam::Sha256N24W2,
        "LMOTS_SHA256_N24_W4" => LmotsParam::Sha256N24W4,
        "LMOTS_SHA256_N24_W8" => LmotsParam::Sha256N24W8,
        other => panic!("unexpected lmOtsMode: {other}"),
    }
}

#[test]
fn rfc8554_appendix_f_test_cases_verify() {
    let root = Json::parse(include_str!("vectors/lms/rfc8554_appendix_f.json"));
    let cases = root.get("testCases").arr();
    assert_eq!(cases.len(), 2);

    for tc in cases {
        let name = tc.get("name").str();
        let pk = decode_hex(tc.get("publicKey").str());
        let msg = decode_hex(tc.get("message").str());
        let sig = decode_hex(tc.get("signature").str());

        verify_hss(&pk, &msg, &sig).unwrap_or_else(|e| panic!("{name} failed verify: {e}"));

        // Trailing byte must fail.
        let mut with_extra = sig.clone();
        with_extra.push(0);
        assert!(
            verify_hss(&pk, &msg, &with_extra).is_err(),
            "{name} trailing"
        );

        // Truncated signature must fail.
        assert!(
            verify_hss(&pk, &msg, &sig[..sig.len() - 1]).is_err(),
            "{name} truncated"
        );

        // Bit-flips in message, top sig, embedded child pk, and final sig must fail.
        let mut bad_msg = msg.clone();
        bad_msg[0] ^= 1;
        assert!(verify_hss(&pk, &bad_msg, &sig).is_err(), "{name} bad msg");

        for &off in &[0usize, 4, 16, sig.len() / 2, sig.len() - 1] {
            let mut bad_sig = sig.clone();
            bad_sig[off] ^= 0x80;
            assert!(
                verify_hss(&pk, &msg, &bad_sig).is_err(),
                "{name} flipped byte {off}"
            );
        }
    }
}

#[test]
fn rfc8554_appendix_f_tc2_keygen_and_sign_exact_match() {
    let root = Json::parse(include_str!("vectors/lms/rfc8554_appendix_f.json"));
    let tc2 = &root.get("testCases").arr()[1];

    let top_seed = decode_hex(tc2.get("topSeed").str());
    let top_id: [u8; ID_LEN] = decode_hex(tc2.get("topI").str()).try_into().unwrap();
    let bot_seed = decode_hex(tc2.get("secondSeed").str());
    let bot_id: [u8; ID_LEN] = decode_hex(tc2.get("secondI").str()).try_into().unwrap();
    let expected_hss_pk = decode_hex(tc2.get("publicKey").str());
    let msg = decode_hex(tc2.get("message").str());
    let expected_hss_sig = decode_hex(tc2.get("signature").str());

    // Generate level-0 (H10/W4) and level-1 (H5/W8) trees from TC2's exact seeds and IDs.
    let (mut sk0, pk0) = LmsPrivateKey::generate(
        LmsParam::Sha256M32H10,
        LmotsParam::Sha256N32W4,
        top_id,
        &top_seed,
    )
    .unwrap();
    let (mut sk1, pk1) = LmsPrivateKey::generate(
        LmsParam::Sha256M32H5,
        LmotsParam::Sha256N32W8,
        bot_id,
        &bot_seed,
    )
    .unwrap();

    // Check top-level public key matches RFC 8554 TC2 HSS public key bytes 4..60.
    let mut pk0_bytes = [0u8; MAX_LMS_PUBLIC_KEY_LEN];
    let pk0_len = pk0.encode(&mut pk0_bytes).unwrap();
    assert_eq!(&pk0_bytes[..pk0_len], &expected_hss_pk[4..]);

    // Check second-level public key matches the embedded pub[1] inside the TC2 HSS signature.
    let sig0_len = pk0.signature_len();
    let mut pk1_bytes = [0u8; MAX_LMS_PUBLIC_KEY_LEN];
    let pk1_len = pk1.encode(&mut pk1_bytes).unwrap();
    assert_eq!(
        &pk1_bytes[..pk1_len],
        &expected_hss_sig[4 + sig0_len..4 + sig0_len + pk1_len]
    );

    // Extract the exact randomizers C used in TC2 (bytes 8..40 of each LMS signature).
    let c0 = &expected_hss_sig[4 + 8..4 + 40];
    let c1 = &expected_hss_sig[4 + sig0_len + pk1_len + 8..4 + sig0_len + pk1_len + 40];

    // Advance sk0 to q=3 and sk1 to q=4 via reserve() (no arbitrary-index signing backdoor).
    for _ in 0..3 {
        let _ = sk0.reserve().unwrap();
    }
    let t0 = sk0.reserve().unwrap();
    assert_eq!(t0.index(), 3);

    for _ in 0..4 {
        let _ = sk1.reserve().unwrap();
    }
    let t1 = sk1.reserve().unwrap();
    assert_eq!(t1.index(), 4);

    // Produce sig[0] over pub[1] and final_signature over msg, assemble HSS signature.
    let mut assembled = vec![0u8; expected_hss_sig.len()];
    assembled[0..4].copy_from_slice(&1u32.to_be_bytes());
    let n0 = t0
        .sign(&pk1_bytes[..pk1_len], c0, &mut assembled[4..4 + sig0_len])
        .unwrap();
    assert_eq!(n0, sig0_len);
    assembled[4 + sig0_len..4 + sig0_len + pk1_len].copy_from_slice(&pk1_bytes[..pk1_len]);
    let n1 = t1
        .sign(&msg, c1, &mut assembled[4 + sig0_len + pk1_len..])
        .unwrap();
    assert_eq!(4 + n0 + pk1_len + n1, expected_hss_sig.len());

    // Byte-for-byte match against RFC 8554 Appendix F Test Case 2!
    assert_eq!(assembled, expected_hss_sig);
    verify_hss(&expected_hss_pk, &msg, &assembled).unwrap();
}

#[test]
fn acvp_lms_keygen() {
    let prompt = Json::parse(include_str!("vectors/lms/acvp_lms_keygen_prompt.json"));
    let expected = Json::parse(include_str!("vectors/lms/acvp_lms_keygen_expected.json"));

    let p_groups = prompt.get("testGroups").arr();
    let e_groups = expected.get("testGroups").arr();
    assert_eq!(p_groups.len(), e_groups.len());

    let mut total = 0usize;
    for (pg, eg) in p_groups.iter().zip(e_groups.iter()) {
        let lms = parse_lms_mode(pg.get("lmsMode").str());
        let lmots = parse_lmots_mode(pg.get("lmOtsMode").str());
        let p_tests = pg.get("tests").arr();
        let e_tests = eg.get("tests").arr();
        assert_eq!(p_tests.len(), e_tests.len());

        for (pt, et) in p_tests.iter().zip(e_tests.iter()) {
            let tc_id = as_u64(pt.get("tcId"));
            assert_eq!(tc_id, as_u64(et.get("tcId")));

            let seed = decode_hex(pt.get("seed").str());
            let id: [u8; ID_LEN] = decode_hex(pt.get("i").str()).try_into().unwrap();
            let exp_pk = decode_hex(et.get("publicKey").str());

            let (_sk, pk) = LmsPrivateKey::generate(lms, lmots, id, &seed).unwrap();
            let mut got_pk = [0u8; MAX_LMS_PUBLIC_KEY_LEN];
            let len = pk.encode(&mut got_pk).unwrap();
            assert_eq!(
                &got_pk[..len],
                exp_pk.as_slice(),
                "ACVP keyGen tcId={tc_id}"
            );
            total += 1;
        }
    }
    assert_eq!(total, 9);
}

fn run_acvp_sigver(prompt_str: &str, expected_str: &str, label: &str) -> usize {
    let prompt = Json::parse(prompt_str);
    let expected = Json::parse(expected_str);

    let p_groups = prompt.get("testGroups").arr();
    let e_groups = expected.get("testGroups").arr();
    assert_eq!(p_groups.len(), e_groups.len());

    let mut total = 0usize;
    for (pg, eg) in p_groups.iter().zip(e_groups.iter()) {
        let pk_bytes = decode_hex(pg.get("publicKey").str());
        let p_tests = pg.get("tests").arr();
        let e_tests = eg.get("tests").arr();
        assert_eq!(p_tests.len(), e_tests.len());

        for (pt, et) in p_tests.iter().zip(e_tests.iter()) {
            let tc_id = as_u64(pt.get("tcId"));
            assert_eq!(tc_id, as_u64(et.get("tcId")));
            let msg = decode_hex(pt.get("message").str());
            let sig = decode_hex(pt.get("signature").str());
            let should_pass = as_bool(et.get("testPassed"));

            let res = verify_lms(&pk_bytes, &msg, &sig);
            assert_eq!(
                res.is_ok(),
                should_pass,
                "{label} tcId={tc_id}: expected {should_pass}, got {res:?}"
            );
            total += 1;
        }
    }
    total
}

#[test]
fn acvp_lms_sigver_sp800_208() {
    let n = run_acvp_sigver(
        include_str!("vectors/lms/acvp_lms_sigver_sp800_208_prompt.json"),
        include_str!("vectors/lms/acvp_lms_sigver_sp800_208_expected.json"),
        "SP800-208",
    );
    assert_eq!(n, 8);
}

#[test]
fn acvp_lms_sigver_1_0() {
    let n = run_acvp_sigver(
        include_str!("vectors/lms/acvp_lms_sigver_1_0_prompt.json"),
        include_str!("vectors/lms/acvp_lms_sigver_1_0_expected.json"),
        "1.0",
    );
    assert_eq!(n, 8);
}

#[test]
fn malformed_inputs_and_param_mismatches_rejected() {
    // Mismatched hash lengths (M32 with N24, M24 with N32).
    assert_eq!(
        LmsPrivateKey::generate(
            LmsParam::Sha256M32H5,
            LmotsParam::Sha256N24W4,
            [0; 16],
            &[0; 32]
        )
        .unwrap_err(),
        LmsError::UnsupportedParam
    );
    assert_eq!(
        LmsPrivateKey::generate(
            LmsParam::Sha256M24H5,
            LmotsParam::Sha256N32W4,
            [0; 16],
            &[0; 24]
        )
        .unwrap_err(),
        LmsError::UnsupportedParam
    );

    // Wrong seed length.
    assert_eq!(
        LmsPrivateKey::generate(
            LmsParam::Sha256M32H5,
            LmotsParam::Sha256N32W4,
            [0; 16],
            &[0; 24]
        )
        .unwrap_err(),
        LmsError::InvalidFormat
    );

    // Arbitrary short slices never panic.
    let zeros = [0u8; 64];
    for len in 0..=64 {
        assert!(LmsPublicKey::from_bytes(&zeros[..len]).is_err());
        assert!(HssPublicKey::from_bytes(&zeros[..len]).is_err());
        assert!(LmsPrivateKey::from_state(&zeros[..len]).is_err());
    }

    // Invalid HSS levels L=0 and L=9.
    let (_, pk) = LmsPrivateKey::generate(
        LmsParam::Sha256M32H5,
        LmotsParam::Sha256N32W8,
        [1; 16],
        &[2; 32],
    )
    .unwrap();
    let mut bad_hss_pk = [0u8; 60];
    pk.encode(&mut bad_hss_pk[4..]).unwrap();
    bad_hss_pk[0..4].copy_from_slice(&0u32.to_be_bytes());
    assert!(HssPublicKey::from_bytes(&bad_hss_pk).is_err());
    bad_hss_pk[0..4].copy_from_slice(&9u32.to_be_bytes());
    assert!(HssPublicKey::from_bytes(&bad_hss_pk).is_err());

    // Invalid next_q > 2^h in serialized state.
    let (sk, _) = LmsPrivateKey::generate(
        LmsParam::Sha256M32H5,
        LmotsParam::Sha256N32W8,
        [1; 16],
        &[2; 32],
    )
    .unwrap();
    let mut state = [0u8; MAX_LMS_STATE_LEN];
    let slen = sk.encode_state(&mut state).unwrap();
    state[8..12].copy_from_slice(&33u32.to_be_bytes()); // > 32
    assert_eq!(
        LmsPrivateKey::from_state(&state[..slen]).unwrap_err(),
        LmsError::InvalidFormat
    );
}

#[test]
#[ignore]
fn firmware_h15_w4_roundtrip_and_bench() {
    use std::time::Instant;

    let id = [0x5Au8; ID_LEN];
    let seed = [0xA5u8; 32];

    let t0 = Instant::now();
    let (mut sk, pk) =
        LmsPrivateKey::generate(FIRMWARE_LMS_PARAM, FIRMWARE_LMOTS_PARAM, id, &seed).unwrap();
    let keygen_dt = t0.elapsed();

    let mut pk_bytes = [0u8; FIRMWARE_PUBLIC_KEY_LEN];
    assert_eq!(pk.encode(&mut pk_bytes).unwrap(), FIRMWARE_PUBLIC_KEY_LEN);

    let msg = b"kin fw manifest v1 test firmware image hash";
    let c = [0x3Cu8; 32];
    let mut sig = vec![0u8; FIRMWARE_SIGNATURE_LEN];

    let t1 = Instant::now();
    let ticket = sk.reserve().unwrap();
    assert_eq!(ticket.index(), 0);
    assert_eq!(sk.next_index(), 1);
    let sig_len = ticket.sign(msg, &c, &mut sig).unwrap();
    let sign_dt = t1.elapsed();
    assert_eq!(sig_len, FIRMWARE_SIGNATURE_LEN);

    let iters = 1000u32;
    let t2 = Instant::now();
    for _ in 0..iters {
        verify_lms(&pk_bytes, msg, &sig).unwrap();
    }
    let verify_dt = t2.elapsed();

    println!(
        "LMS_SHA256_M32_H15 + LMOTS_SHA256_N32_W4 (32768 sigs, pk={}B, sig={}B):",
        FIRMWARE_PUBLIC_KEY_LEN, FIRMWARE_SIGNATURE_LEN
    );
    println!("  keygen: {:.3} s", keygen_dt.as_secs_f64());
    println!("  sign:   {:.3} s", sign_dt.as_secs_f64());
    println!(
        "  verify: {:.1} us ({:.0} verifies/s)",
        verify_dt.as_secs_f64() * 1e6 / iters as f64,
        iters as f64 / verify_dt.as_secs_f64()
    );
}

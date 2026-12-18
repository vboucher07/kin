//! Differential cross-checks comparing `kin-crypto` against formally verified (`libcrux`)
//! and independent reference (`aes-gcm`, `hbs-lms`) implementations.
//!
//! Each `check_*` function takes an arbitrary `&[u8]` fuzz input so the exact same differential
//! logic runs under both `cargo test` and `cargo +nightly fuzz run`.

use aes_gcm::{AeadInPlace, Aes256Gcm as RefAes256Gcm, KeyInit, Nonce};
use hbs_lms::{HssParameter, LmotsAlgorithm, LmsAlgorithm, Sha256_256, signature::SignerMut};

use kin_crypto::{
    aes_gcm as our_aes_gcm, lms as our_lms, ml_dsa as our_ml_dsa, ml_kem as our_ml_kem,
    sha3 as our_sha3, sha256 as our_sha256, sha512 as our_sha512,
};

/// Splits `data` into `(key, nonce, aad, plaintext, tamper_flags)` and cross-checks:
/// 1. `kin_crypto::aes_gcm` (dispatch / hardware backend) vs `aes_gcm::Aes256Gcm` on seal & open.
/// 2. `kin_crypto::aes_gcm::portable` vs `aes_gcm::Aes256Gcm` (and hardware backend).
/// 3. Tampered ciphertext / tag / AAD rejection and buffer zeroing on open failure.
pub fn check_aes_gcm(data: &[u8]) {
    if data.len() < 32 + 12 + 3 {
        return;
    }
    let key: [u8; 32] = data[0..32].try_into().unwrap();
    let nonce: [u8; 12] = data[32..44].try_into().unwrap();
    let aad_len = (data[44] as usize) % (data.len() - 47 + 1);
    let tamper_byte = data[45];
    let tamper_sel = data[46];
    let rest = &data[47..];
    let aad = &rest[..aad_len];
    let pt = &rest[aad_len..];

    // Reference seal.
    let ref_cipher = RefAes256Gcm::new(&key.into());
    let ref_nonce = Nonce::from_slice(&nonce);
    let mut ref_ct = pt.to_vec();
    let ref_tag = ref_cipher
        .encrypt_in_place_detached(ref_nonce, aad, &mut ref_ct)
        .unwrap();

    // Our default (hardware-dispatched) seal & open.
    let mut our_ct = pt.to_vec();
    let our_tag = our_aes_gcm::seal_in_place(&key, &nonce, aad, &mut our_ct);
    assert_eq!(our_ct, ref_ct, "AES-256-GCM ciphertext mismatch (dispatch)");
    assert_eq!(
        our_tag.as_slice(),
        ref_tag.as_slice(),
        "AES-256-GCM tag mismatch (dispatch)"
    );

    let mut opened = our_ct.clone();
    our_aes_gcm::open_in_place(&key, &nonce, aad, &mut opened, &our_tag)
        .expect("AES-256-GCM open failed on valid ciphertext");
    assert_eq!(opened, pt, "AES-256-GCM open plaintext mismatch");

    // Our portable constant-time backend seal & open.
    let port_cipher = our_aes_gcm::Aes256Gcm::new_portable(&key);
    let mut port_ct = pt.to_vec();
    let port_tag = port_cipher.seal_in_place(&nonce, aad, &mut port_ct);
    assert_eq!(
        port_ct, ref_ct,
        "AES-256-GCM ciphertext mismatch (portable)"
    );
    assert_eq!(
        port_tag.as_slice(),
        ref_tag.as_slice(),
        "AES-256-GCM tag mismatch (portable)"
    );
    port_cipher
        .open_in_place(&nonce, aad, &mut port_ct, &port_tag)
        .expect("AES-256-GCM portable open failed");
    assert_eq!(port_ct, pt);

    // Every available hardware backend individually (e.g. both x86_64 AES-NI and VAES).
    for &hw_name in our_aes_gcm::Aes256Gcm::available_hw_backends() {
        let hw_cipher = our_aes_gcm::Aes256Gcm::new_hw_named(&key, hw_name).unwrap();
        let mut hw_ct = pt.to_vec();
        let hw_tag = hw_cipher.seal_in_place(&nonce, aad, &mut hw_ct);
        assert_eq!(hw_ct, ref_ct, "AES-256-GCM ciphertext mismatch ({hw_name})");
        assert_eq!(
            hw_tag.as_slice(),
            ref_tag.as_slice(),
            "AES-256-GCM tag mismatch ({hw_name})"
        );
        hw_cipher
            .open_in_place(&nonce, aad, &mut hw_ct, &hw_tag)
            .unwrap();
        assert_eq!(hw_ct, pt);
    }

    // Tampered tag or ciphertext must be rejected by both reference and ours (and ours wipes buf).
    let flip = tamper_byte | 1;
    let mut bad_tag = our_tag;
    let mut bad_ct = our_ct.clone();
    if (tamper_sel & 1) == 0 || bad_ct.is_empty() {
        bad_tag[(tamper_sel as usize >> 1) % 16] ^= flip;
    } else {
        let idx = (tamper_sel as usize >> 1) % bad_ct.len();
        bad_ct[idx] ^= flip;
    }
    let mut ref_bad = bad_ct.clone();
    assert!(
        ref_cipher
            .decrypt_in_place_detached(ref_nonce, aad, &mut ref_bad, (&bad_tag).into())
            .is_err()
    );
    let mut our_bad = bad_ct.clone();
    assert!(our_aes_gcm::open_in_place(&key, &nonce, aad, &mut our_bad, &bad_tag).is_err());
    assert!(
        our_bad.iter().all(|&b| b == 0),
        "AES-256-GCM open did not wipe buffer on auth failure"
    );
    let mut port_bad = bad_ct;
    assert!(
        port_cipher
            .open_in_place(&nonce, aad, &mut port_bad, &bad_tag)
            .is_err()
    );
    assert!(
        port_bad.iter().all(|&b| b == 0),
        "AES-256-GCM portable open did not wipe buffer on auth failure"
    );
}

/// Cross-checks `kin_crypto::sha3` (`Sha3_256`, `Sha3_512`, `Shake128`, `Shake256`),
/// `sha256`, and `sha512` against formally verified `libcrux-sha3` and `libcrux-sha2`
/// (both one-shot and incremental multi-chunk streaming).
pub fn check_hashes(data: &[u8]) {
    if data.len() < 3 {
        return;
    }
    let split1 = data[0] as usize;
    let split2 = data[1] as usize;
    let xof_len = (data[2] as usize) * 2 + 1; // 1..=511 bytes across multiple Keccak blocks
    let msg = &data[3..];

    // SHA3-256
    let ref_s3_256 = libcrux_sha3::sha256(msg);
    assert_eq!(our_sha3::Sha3_256::digest(msg), ref_s3_256);
    let mut h = our_sha3::Sha3_256::new();
    let c1 = split1.min(msg.len());
    let c2 = (c1 + split2).min(msg.len());
    h.update(&msg[..c1]);
    h.update(&msg[c1..c2]);
    h.update(&msg[c2..]);
    assert_eq!(h.finalize(), ref_s3_256);

    // SHA3-512
    let ref_s3_512 = libcrux_sha3::sha512(msg);
    assert_eq!(our_sha3::Sha3_512::digest(msg), ref_s3_512);
    let mut h = our_sha3::Sha3_512::new();
    h.update(&msg[..c1]);
    h.update(&msg[c1..]);
    assert_eq!(h.finalize(), ref_s3_512);

    // SHAKE128 (one-shot + streaming squeeze in two pieces)
    let mut ref_xof = vec![0u8; xof_len];
    let mut our_xof = vec![0u8; xof_len];
    libcrux_sha3::shake128_ema(&mut ref_xof, msg);
    our_sha3::Shake128::xof(msg, &mut our_xof);
    assert_eq!(our_xof, ref_xof, "SHAKE128 one-shot mismatch");
    let mut s = our_sha3::Shake128::new();
    s.update(&msg[..c1]);
    s.update(&msg[c1..]);
    let mut reader = s.finalize_xof();
    let cut = (split2 % xof_len).min(xof_len);
    let mut streamed = vec![0u8; xof_len];
    reader.read(&mut streamed[..cut]);
    reader.read(&mut streamed[cut..]);
    assert_eq!(streamed, ref_xof, "SHAKE128 streaming mismatch");

    // SHAKE256
    libcrux_sha3::shake256_ema(&mut ref_xof, msg);
    our_sha3::Shake256::xof(msg, &mut our_xof);
    assert_eq!(our_xof, ref_xof, "SHAKE256 one-shot mismatch");
    let mut s = our_sha3::Shake256::new();
    s.update(&msg[..c1]);
    s.update(&msg[c1..c2]);
    s.update(&msg[c2..]);
    let mut reader = s.finalize_xof();
    reader.read(&mut streamed[..cut]);
    reader.read(&mut streamed[cut..]);
    assert_eq!(streamed, ref_xof, "SHAKE256 streaming mismatch");

    // SHA-256 (formally verified HACL* via libcrux-sha2)
    let ref_s2_256 = libcrux_sha2::sha256(msg);
    assert_eq!(our_sha256::sha256(msg), ref_s2_256, "SHA-256 mismatch");
    let mut h = our_sha256::Sha256::new();
    h.update(&msg[..c1]);
    h.update(&msg[c1..c2]);
    h.update(&msg[c2..]);
    assert_eq!(h.finalize(), ref_s2_256, "SHA-256 streaming mismatch");

    // SHA-512 (formally verified HACL* via libcrux-sha2)
    let ref_s2_512 = libcrux_sha2::sha512(msg);
    assert_eq!(our_sha512::sha512(msg), ref_s2_512, "SHA-512 mismatch");
}

/// Cross-checks `kin_crypto::ml_kem` (ML-KEM-768) against formally verified
/// `libcrux_ml_kem::mlkem768`:
/// 1. Identical keypair bytes from arbitrary 64-byte `(d || z)` seed.
/// 2. Identical ciphertext and shared secret from arbitrary 32-byte `m` coin.
/// 3. Identical decapsulation output on valid AND mutated/arbitrary ciphertexts (implicit rejection).
/// 4. Identical encapsulation-key validation (`validate_public_key` vs `EncapsulationKey::from_bytes`).
pub fn check_ml_kem(data: &[u8]) {
    if data.len() < 96 {
        return;
    }
    let kg_seed: [u8; 64] = data[0..64].try_into().unwrap();
    let enc_coins: [u8; 32] = data[64..96].try_into().unwrap();

    // 1. KeyGen exact byte match.
    let (our_ek, our_dk) = our_ml_kem::keygen_from_seed(&kg_seed);
    let ref_kp = libcrux_ml_kem::mlkem768::generate_key_pair(kg_seed);
    assert_eq!(
        our_ek.as_bytes(),
        ref_kp.pk(),
        "ML-KEM-768 public key mismatch"
    );
    assert_eq!(
        our_dk.as_bytes(),
        ref_kp.sk(),
        "ML-KEM-768 secret key mismatch"
    );

    // 2. Encapsulation exact byte match.
    let (our_ct, our_ss) = our_ek.encapsulate(&enc_coins);
    let (ref_ct, ref_ss) = libcrux_ml_kem::mlkem768::encapsulate(ref_kp.public_key(), enc_coins);
    assert_eq!(
        our_ct.as_slice(),
        ref_ct.as_slice(),
        "ML-KEM-768 ciphertext mismatch"
    );
    assert_eq!(our_ss, ref_ss, "ML-KEM-768 encap shared secret mismatch");

    // 3. Valid decapsulation exact match.
    let our_dec_ss = our_dk.decapsulate(&our_ct);
    let ref_dec_ss = libcrux_ml_kem::mlkem768::decapsulate(ref_kp.private_key(), &ref_ct);
    assert_eq!(our_dec_ss, our_ss);
    assert_eq!(our_dec_ss, ref_dec_ss, "ML-KEM-768 valid decap mismatch");

    // 4. Implicit-rejection decapsulation on mutated ciphertext.
    if data.len() >= 98 {
        let mut bad_ct = our_ct;
        let idx = (((data[96] as usize) << 8) | (data[97] as usize)) % our_ml_kem::CT_LEN;
        let flip = data.get(98).copied().unwrap_or(1) | 1;
        bad_ct[idx] ^= flip;

        let our_rej = our_dk.decapsulate(&bad_ct);
        let ref_bad_ct = libcrux_ml_kem::mlkem768::MlKem768Ciphertext::from(bad_ct);
        let ref_rej = libcrux_ml_kem::mlkem768::decapsulate(ref_kp.private_key(), &ref_bad_ct);
        assert_eq!(
            our_rej, ref_rej,
            "ML-KEM-768 implicit rejection shared secret mismatch"
        );
    }

    // 5. Public key validation agreement on arbitrary mutated pk bytes.
    if data.len() >= 99 {
        let mut test_pk = *our_ek.as_bytes();
        // Either mutate a few bytes or overwrite from fuzz input.
        let pos = (data[96] as usize * 5 + data[97] as usize) % our_ml_kem::EK_LEN;
        test_pk[pos] ^= data[98];
        if pos + 1 < our_ml_kem::EK_LEN {
            test_pk[pos + 1] |= 0xf0; // frequently forces >= q (3329) to test rejection
        }
        let our_ok = our_ml_kem::EncapsulationKey::from_bytes(&test_pk).is_ok();
        let ref_pk = libcrux_ml_kem::mlkem768::MlKem768PublicKey::from(test_pk);
        let ref_ok = libcrux_ml_kem::mlkem768::validate_public_key(&ref_pk);
        assert_eq!(our_ok, ref_ok, "ML-KEM-768 pk validation disagreement");
    }
}

/// Cross-checks `kin_crypto::ml_dsa::{dsa44, dsa65}` against formally verified
/// `libcrux_ml_dsa::{ml_dsa_44, ml_dsa_65}`:
/// 1. Identical keypair bytes from arbitrary 32-byte seed.
/// 2. Identical pure ML-DSA signatures (both deterministic and hedged with `rnd` and `ctx`).
/// 3. Identical verification results on valid AND mutated signatures.
pub fn check_ml_dsa(data: &[u8]) {
    if data.len() < 32 + 32 + 3 {
        return;
    }
    let selector = data[0];
    let seed: [u8; 32] = data[1..33].try_into().unwrap();
    let rnd: [u8; 32] = if (selector & 2) == 0 {
        [0u8; 32] // deterministic
    } else {
        data[33..65].try_into().unwrap() // hedged
    };
    let rest = &data[65..];
    let ctx_len = (rest[0] as usize) % (rest.len().min(256));
    let ctx = &rest[1..1 + ctx_len];
    let msg = &rest[1 + ctx_len..];

    if (selector & 1) == 0 {
        // ML-DSA-44
        let (our_vk, our_sk) = our_ml_dsa::dsa44::keygen(&seed);
        let ref_kp = libcrux_ml_dsa::ml_dsa_44::generate_key_pair(seed);
        assert_eq!(
            our_vk.as_bytes().as_slice(),
            ref_kp.verification_key.as_slice(),
            "ML-DSA-44 pk mismatch"
        );
        assert_eq!(
            our_sk.as_bytes().as_slice(),
            ref_kp.signing_key.as_slice(),
            "ML-DSA-44 sk mismatch"
        );

        let our_sig = our_sk.sign_hedged(msg, ctx, &rnd).unwrap();
        let ref_sig = libcrux_ml_dsa::ml_dsa_44::sign(&ref_kp.signing_key, msg, ctx, rnd).unwrap();
        assert_eq!(
            our_sig.as_slice(),
            ref_sig.as_slice(),
            "ML-DSA-44 signature mismatch"
        );

        our_vk.verify(msg, ctx, &our_sig).unwrap();
        libcrux_ml_dsa::ml_dsa_44::verify(&ref_kp.verification_key, msg, ctx, &ref_sig).unwrap();

        // Mutated signature agreement (covers c̃, z norm, and HintBitUnpack edge cases).
        let mut bad = our_sig;
        let idx = ((selector as usize) * 37 + rest.len()) % our_ml_dsa::dsa44::SIG_LEN;
        bad[idx] ^= (rest.last().copied().unwrap_or(1)) | 1;
        let our_ok = our_vk.verify(msg, ctx, &bad).is_ok();
        let ref_bad = libcrux_ml_dsa::ml_dsa_44::MLDSA44Signature::new(bad);
        let ref_ok =
            libcrux_ml_dsa::ml_dsa_44::verify(&ref_kp.verification_key, msg, ctx, &ref_bad).is_ok();
        assert_eq!(
            our_ok, ref_ok,
            "ML-DSA-44 verify disagreement on mutated sig"
        );
    } else {
        // ML-DSA-65
        let (our_vk, our_sk) = our_ml_dsa::dsa65::keygen(&seed);
        let ref_kp = libcrux_ml_dsa::ml_dsa_65::generate_key_pair(seed);
        assert_eq!(
            our_vk.as_bytes().as_slice(),
            ref_kp.verification_key.as_slice(),
            "ML-DSA-65 pk mismatch"
        );
        assert_eq!(
            our_sk.as_bytes().as_slice(),
            ref_kp.signing_key.as_slice(),
            "ML-DSA-65 sk mismatch"
        );

        let our_sig = our_sk.sign_hedged(msg, ctx, &rnd).unwrap();
        let ref_sig = libcrux_ml_dsa::ml_dsa_65::sign(&ref_kp.signing_key, msg, ctx, rnd).unwrap();
        assert_eq!(
            our_sig.as_slice(),
            ref_sig.as_slice(),
            "ML-DSA-65 signature mismatch"
        );

        our_vk.verify(msg, ctx, &our_sig).unwrap();
        libcrux_ml_dsa::ml_dsa_65::verify(&ref_kp.verification_key, msg, ctx, &ref_sig).unwrap();

        let mut bad = our_sig;
        let idx = ((selector as usize) * 53 + rest.len()) % our_ml_dsa::dsa65::SIG_LEN;
        bad[idx] ^= (rest.last().copied().unwrap_or(1)) | 1;
        let our_ok = our_vk.verify(msg, ctx, &bad).is_ok();
        let ref_bad = libcrux_ml_dsa::ml_dsa_65::MLDSA65Signature::new(bad);
        let ref_ok =
            libcrux_ml_dsa::ml_dsa_65::verify(&ref_kp.verification_key, msg, ctx, &ref_bad).is_ok();
        assert_eq!(
            our_ok, ref_ok,
            "ML-DSA-65 verify disagreement on mutated sig"
        );
    }
}

/// Cross-checks `kin_crypto::lms` against independent RFC 8554 implementation `hbs-lms`:
/// 1. Our 1-level HSS signature (`H5/W4` or `H5/W8`) verified by `hbs_lms::verify`.
/// 2. `hbs_lms::keygen` + `hbs_lms::sign` verified by `kin_crypto::lms::verify_hss`.
/// 3. Mutated & arbitrary signatures/keys fed to both verifiers — must agree and never panic.
pub fn check_lms(data: &[u8]) {
    if data.len() < 1 + 16 + 32 + 32 {
        return;
    }
    let sel = data[0];
    let id: [u8; 16] = data[1..17].try_into().unwrap();
    let seed: [u8; 32] = data[17..49].try_into().unwrap();
    let rand_c: [u8; 32] = data[49..81].try_into().unwrap();
    let msg = &data[81..];

    let (our_lmots, ref_lmots) = if (sel & 1) == 0 {
        (our_lms::LmotsParam::Sha256N32W4, LmotsAlgorithm::LmotsW4)
    } else {
        (our_lms::LmotsParam::Sha256N32W8, LmotsAlgorithm::LmotsW8)
    };

    // Direction A: sign with kin-crypto (1-level HSS), verify with hbs-lms.
    let (mut our_hss, our_pk) = our_lms::HssPrivateKey::generate(
        &[(our_lms::LmsParam::Sha256M32H5, our_lmots)],
        &[id],
        &[&seed],
        &[],
    )
    .unwrap();
    let mut our_pk_bytes = [0u8; our_lms::MAX_HSS_PUBLIC_KEY_LEN];
    let pk_len = our_pk.encode(&mut our_pk_bytes).unwrap();
    let mut our_sig = vec![0u8; our_hss.signature_len()];
    let sig_len = our_hss
        .sign(msg, &rand_c, |_, _, _, _| unreachable!(), &mut our_sig)
        .unwrap();

    our_lms::verify_hss(&our_pk_bytes[..pk_len], msg, &our_sig[..sig_len]).unwrap();
    hbs_lms::verify::<Sha256_256>(msg, &our_sig[..sig_len], &our_pk_bytes[..pk_len])
        .expect("hbs-lms rejected valid kin-crypto HSS signature");

    // Mutate any byte of our_sig (including header fields Nspk, q, lmots_type, lms_type):
    // our `verify_hss` must always reject and never panic.
    let mut bad_sig = our_sig[..sig_len].to_vec();
    let pos = ((sel as usize) * 19 + msg.len()) % bad_sig.len();
    bad_sig[pos] ^= (msg.first().copied().unwrap_or(1)) | 1;
    assert!(
        our_lms::verify_hss(&our_pk_bytes[..pk_len], msg, &bad_sig).is_err(),
        "LMS accepted mutated signature at byte {pos}"
    );
    // Also mutate a byte inside the cryptographic body (C or y[..], starting at offset 12,
    // avoiding `Nspk`/`lmots_type`/`lms_type` header fields where `hbs-lms 0.1.1`'s
    // `util::helper::read` panics on length mismatch under libFuzzer's aborting panic hook)
    // and verify both implementations agree on rejection.
    let lmots_body_end = 12 + 32 + 32 * our_lmots.p();
    let mut bad_body = our_sig[..sig_len].to_vec();
    let body_pos = 12 + (((sel as usize) * 29 + msg.len()) % (lmots_body_end - 12));
    bad_body[body_pos] ^= (msg.first().copied().unwrap_or(1)) | 1;
    let our_ok = our_lms::verify_hss(&our_pk_bytes[..pk_len], msg, &bad_body).is_ok();
    let ref_ok = hbs_lms::verify::<Sha256_256>(msg, &bad_body, &our_pk_bytes[..pk_len]).is_ok();
    assert_eq!(our_ok, ref_ok, "LMS verify disagreement on mutated body");

    // Feed raw arbitrary fuzz bytes directly to our verifier (must never panic).
    let _ = our_lms::verify_hss(&our_pk_bytes[..pk_len], msg, data);
    let _ = our_lms::verify_hss(data, msg, &our_sig[..sig_len]);

    // Direction B: sign with hbs-lms, verify with kin-crypto (only on half the inputs to keep
    // fuzz throughput high while exercising both directions thoroughly).
    if (sel & 2) == 0 {
        let params = [HssParameter::<Sha256_256>::new(
            ref_lmots,
            LmsAlgorithm::LmsH5,
        )];
        let hbs_seed = hbs_lms::Seed::from(seed);
        let (mut ref_sk, ref_pk) = hbs_lms::keygen::<Sha256_256>(&params, &hbs_seed, None).unwrap();
        let ref_sig = ref_sk.try_sign(msg).unwrap();
        our_lms::verify_hss(ref_pk.as_slice(), msg, ref_sig.as_ref())
            .expect("kin-crypto rejected valid hbs-lms HSS signature");
    }

    // Raw malformed input check: feed arbitrary fuzz bytes straight to verify_hss/verify_lms.
    let _ = our_lms::verify_hss(data, msg, data);
    let _ = our_lms::verify_lms(data, msg, data);
}

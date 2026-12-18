//! Firmware manifests and the device config blob (`fw.rs`).
//!
//! The signature checks and the config checksum are cryptography, which no solver inverts:
//! the harnesses replace them with stubs that answer either way, so every path after a check
//! is explored as if it had passed or failed. The cryptography itself is tested elsewhere.

use crate::fw::config::Config;
use crate::fw::{MANIFEST_LEN, MAX_MANIFEST_LEN, Manifest, manifest_len};

use kin_crypto::lms::LmsError;

#[allow(dead_code)] // Used through `kani::stub`.
fn any_verdict(_: &[u8; 32], _: &[u8], _: &[u8; 64]) -> bool {
    kani::any()
}

#[allow(dead_code)]
fn any_lms(_: &[u8], _: &[u8], _: &[u8]) -> Result<(), LmsError> {
    if kani::any() {
        Ok(())
    } else {
        Err(LmsError::InvalidFormat)
    }
}

#[allow(dead_code)]
fn any_digest(_: &[u8]) -> [u8; 16] {
    kani::any()
}

/// Any bytes up to [`MAX_MANIFEST_LEN`] + 1: decoding does not panic, accepts only the
/// length [`manifest_len`] gives for its head, and a plain (Ed25519-only) manifest encodes
/// back to the same bytes.
#[kani::proof]
#[kani::unwind(170)]
#[kani::stub(kin_crypto::ed25519::verify, any_verdict)]
#[kani::stub(kin_crypto::lms::verify_lms, any_lms)]
fn manifest_any() {
    let buf: [u8; MAX_MANIFEST_LEN + 1] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    let input = &buf[..n];
    if let Ok(m) = Manifest::decode(input) {
        assert_eq!(manifest_len(input), Some(n));
        if m.lms_signer.is_none() {
            assert_eq!(n, MANIFEST_LEN);
            assert_eq!(&m.encode()[..], input);
        }
    }
}

/// Config blobs of up to 64 bytes (and trailing flash): parsing does not panic, and every
/// entry it then serves lies inside the blob.
#[kani::proof]
#[kani::unwind(40)]
#[kani::stub(crate::fw::config::check, any_digest)]
fn config_any() {
    let buf: [u8; 64] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    if let Some(c) = Config::parse(&buf[..n]) {
        let tag: u8 = kani::any();
        if let Some(v) = c.get(tag) {
            assert!(v.len() <= n);
        }
        let _ = c.owner();
    }
}

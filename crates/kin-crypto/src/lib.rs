//! Cryptographic primitives for Kin (`kin-crypto`).
//!
//! `no_std`, no allocation, no dependencies. The only `unsafe` is the isolated SIMD/hardware
//! modules in `chacha20::simd` and `aes_gcm::hw` (x86_64 and aarch64 only, never built for MCUs).
//! Every primitive is checked against its official test vectors (RFCs, NIST, Project Wycheproof)
//! in `tests/`. Standalone dev-only differential tests and `cargo-fuzz` targets against formally
//! verified / reference implementations (`libcrux-ml-kem`, `libcrux-ml-dsa`, `libcrux-sha3`,
//! `libcrux-sha2`, `aes-gcm`, `hbs-lms`) live in `tools/xcheck/` (outside the
//! main workspace so this crate keeps zero dependencies):
//!
//! ```text
//! cd tools/xcheck
//! cargo test --release
//! cargo +nightly fuzz run xcheck_ml_kem -- -max_total_time=600
//! ```
//! (Targets: `xcheck_aes_gcm`, `xcheck_sha3`, `xcheck_ml_kem`, `xcheck_ml_dsa`, `xcheck_lms`.)
//!
//! On 64-bit targets the field arithmetic (X25519/Ed25519) and Poly1305 switch to 64-bit limb
//! backends automatically; 32-bit targets keep the 32-bit code. Feature `std` adds runtime CPU
//! feature detection for ChaCha20 (AVX2) and AES-256-GCM (AES-NI/PCLMULQDQ, VAES/VPCLMULQDQ, and
//! aarch64 AES/PMULL).
//!
//! Rules for everything in this crate:
//! - No branches, loop bounds or memory indices that depend on secret data.
//! - Must build for `thumbv6m-none-eabi` (Cortex-M0+), which has no 32×32→64 multiply instruction.
//! - Secrets are wiped on drop where the type owns them.
//!
//! Hash a message in chunks or pass the whole slice to the same algorithm.
//!
//! ```
//! use kin_crypto::sha3::Sha3_256;
//!
//! let mut hash = Sha3_256::new();
//! hash.update(b"hello ");
//! hash.update(b"world");
//! assert_eq!(hash.finalize(), Sha3_256::digest(b"hello world"));
//! ```
#![no_std]
#![warn(missing_docs)]
// Docs of public items may link into `util`, which is public with `unstable`.
#![cfg_attr(not(feature = "unstable"), allow(rustdoc::private_intra_doc_links))]

// The optional `std` feature only enables runtime CPU feature detection (x86_64/aarch64 SIMD/AES).
#[cfg(any(test, feature = "std"))]
extern crate std;

/// Declares a module that is public only with the `unstable` feature. Without it the module is
/// private to the crate, and its items are outside the semver promise either way.
macro_rules! unstable_mod {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[cfg(feature = "unstable")]
        pub mod $name;
        $(#[$meta])*
        #[cfg(not(feature = "unstable"))]
        #[allow(dead_code, unused_imports)]
        pub(crate) mod $name;
    };
}

unstable_mod!(util);

pub mod blake2s;
pub mod cpace;
pub mod kdf;
pub mod sha256;
pub mod sha3;
pub mod sha512;

pub mod aead;
pub mod aes_gcm;
pub mod chacha20;
pub mod poly1305;

pub mod ed25519;
mod field25519;
pub mod hash_chain;
pub mod lms;
pub mod ml_dsa;
pub mod ml_kem;
#[cfg(feature = "verify-memo")]
pub mod verify_memo;
pub mod x25519;

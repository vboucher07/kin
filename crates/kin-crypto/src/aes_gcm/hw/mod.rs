//! Hardware-accelerated AES-256-GCM backends (`x86_64` and little-endian `aarch64`).
//!
//! | target  | backend                  | selected |
//! |---------|--------------------------|----------|
//! | x86_64  | VAES + VPCLMULQDQ + AVX2 | compile-time `target_feature`, or run time with `std` |
//! | x86_64  | AES-NI + PCLMULQDQ + SSSE3 | compile-time `target_feature`, or run time with `std` |
//! | aarch64 | ARMv8 AES + PMULL + NEON | compile-time `target_feature`, or run time with `std` |
//!
//! # Unsafe
//!
//! This module is one of the two isolated places in this crate where `unsafe` is allowed (along
//! with `chacha20::simd`). It is used only for:
//!
//! * unaligned vector loads/stores from/to fixed-size `[u8; 16]` / `[u8; 32]` sub-slices (always
//!   in bounds by construction);
//! * calling `#[target_feature(...)]` functions after verifying CPU support;
//! * zeroing POD SIMD key-material arrays on `Drop`.
//!
//! Every `unsafe` block carries a `// SAFETY:` comment.
//!
//! # Constant time
//!
//! Hardware AES (`AESENC`, `VAESENC`, `AESE`/`AESMC`) and carryless multiply (`PCLMULQDQ`,
//! `VPCLMULQDQ`, `PMULL`) execute in fixed time independent of key and plaintext bytes. No
//! secret-dependent branches or memory accesses exist; branches depend only on buffer lengths and
//! CPU capabilities.
#![allow(unsafe_code)]

use crate::aead::AeadError;

use super::{KEY_LEN, NONCE_LEN, TAG_LEN};

#[cfg(target_arch = "x86_64")]
mod x86_aesni;
#[cfg(target_arch = "x86_64")]
mod x86_vaes;

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod aarch64;

#[cfg(target_arch = "x86_64")]
const _: () = assert!(cfg!(target_feature = "sse2"));

/// Hardware-accelerated pre-expanded key.
/// `no_std` (no allocation), so variants are stored inline rather than boxed.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub(super) enum HwKey {
    #[cfg(target_arch = "x86_64")]
    Vaes(x86_vaes::VaesKey),
    #[cfg(target_arch = "x86_64")]
    AesNi(x86_aesni::AesNiKey),
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    ArmAes(aarch64::ArmAesKey),
}

impl HwKey {
    /// Tries to construct the fastest hardware key supported by this CPU.
    pub(super) fn try_new(key: &[u8; KEY_LEN]) -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        {
            if has_vaes() {
                // SAFETY: `has_vaes()` verified `avx2`, `vaes`, `vpclmulqdq`, `aes`, `pclmulqdq`
                // and `ssse3`.
                return Some(Self::Vaes(unsafe { x86_vaes::VaesKey::new(key) }));
            }
            if has_aesni() {
                // SAFETY: `has_aesni()` verified `aes`, `pclmulqdq` and `ssse3`.
                return Some(Self::AesNi(unsafe { x86_aesni::AesNiKey::new(key) }));
            }
            None
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        {
            if has_arm_aes() {
                // SAFETY: `has_arm_aes()` verified `aes` (including PMULL) and `neon`.
                return Some(Self::ArmAes(unsafe { aarch64::ArmAesKey::new(key) }));
            }
            None
        }
    }

    /// Tries to construct a specific named hardware backend (for differential tests & benchmarks).
    pub(super) fn try_new_named(key: &[u8; KEY_LEN], name: &str) -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        match name {
            "x86_vaes" if has_vaes() => {
                // SAFETY: `has_vaes()` verified all required x86_64 features.
                Some(Self::Vaes(unsafe { x86_vaes::VaesKey::new(key) }))
            }
            "x86_aesni" if has_aesni() => {
                // SAFETY: `has_aesni()` verified `aes`, `pclmulqdq` and `ssse3`.
                Some(Self::AesNi(unsafe { x86_aesni::AesNiKey::new(key) }))
            }
            _ => None,
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        match name {
            "aarch64_aes" if has_arm_aes() => {
                // SAFETY: `has_arm_aes()` verified `aes` and `neon`.
                Some(Self::ArmAes(unsafe { aarch64::ArmAesKey::new(key) }))
            }
            _ => None,
        }
    }

    pub(super) fn name(&self) -> &'static str {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::Vaes(_) => "x86_vaes",
            #[cfg(target_arch = "x86_64")]
            Self::AesNi(_) => "x86_aesni",
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            Self::ArmAes(_) => "aarch64_aes",
        }
    }

    pub(super) fn seal_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::Vaes(k) => {
                // SAFETY: `Self::Vaes` is only constructed after verifying `has_vaes()`.
                unsafe { k.seal_in_place(nonce, aad, buf) }
            }
            #[cfg(target_arch = "x86_64")]
            Self::AesNi(k) => {
                // SAFETY: `Self::AesNi` is only constructed after verifying `has_aesni()`.
                unsafe { k.seal_in_place(nonce, aad, buf) }
            }
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            Self::ArmAes(k) => {
                // SAFETY: `Self::ArmAes` is only constructed after verifying `has_arm_aes()`.
                unsafe { k.seal_in_place(nonce, aad, buf) }
            }
        }
    }

    pub(super) fn open_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), AeadError> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::Vaes(k) => {
                // SAFETY: `Self::Vaes` is only constructed after verifying `has_vaes()`.
                unsafe { k.open_in_place(nonce, aad, buf, tag) }
            }
            #[cfg(target_arch = "x86_64")]
            Self::AesNi(k) => {
                // SAFETY: `Self::AesNi` is only constructed after verifying `has_aesni()`.
                unsafe { k.open_in_place(nonce, aad, buf, tag) }
            }
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            Self::ArmAes(k) => {
                // SAFETY: `Self::ArmAes` is only constructed after verifying `has_arm_aes()`.
                unsafe { k.open_in_place(nonce, aad, buf, tag) }
            }
        }
    }

    /// Opens `ct` into `pt_out`: one write of the plaintext with VAES; otherwise a copy, then
    /// [`Self::open_in_place`].
    pub(super) fn open_into(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ct: &[u8],
        pt_out: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), AeadError> {
        #[cfg(target_arch = "x86_64")]
        if let Self::Vaes(k) = self {
            // SAFETY: `Self::Vaes` is only constructed after verifying `has_vaes()`.
            return unsafe { k.open_into(nonce, aad, ct, pt_out, tag) };
        }
        pt_out.copy_from_slice(ct);
        self.open_in_place(nonce, aad, pt_out, tag)
    }
}

/// Whether any hardware AES-256-GCM backend is available on this CPU and build.
pub(super) fn has_hardware_aes() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        has_aesni()
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        has_arm_aes()
    }
}

/// Lists all hardware backend names supported by this CPU at run time (for tests and benchmarks).
pub(super) fn available_backends() -> &'static [&'static str] {
    #[cfg(target_arch = "x86_64")]
    {
        if has_vaes() {
            &["x86_aesni", "x86_vaes"]
        } else if has_aesni() {
            &["x86_aesni"]
        } else {
            &[]
        }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        if has_arm_aes() { &["aarch64_aes"] } else { &[] }
    }
}

// ============================================================================
// CPU feature detection (compile-time, or cached run-time under `std`)
// ============================================================================

#[cfg(all(
    target_arch = "x86_64",
    target_feature = "aes",
    target_feature = "pclmulqdq",
    target_feature = "ssse3"
))]
fn has_aesni() -> bool {
    true
}

#[cfg(all(
    target_arch = "x86_64",
    not(all(
        target_feature = "aes",
        target_feature = "pclmulqdq",
        target_feature = "ssse3"
    )),
    feature = "std"
))]
fn has_aesni() -> bool {
    use core::sync::atomic::{AtomicU8, Ordering};
    static CACHE: AtomicU8 = AtomicU8::new(0);
    match CACHE.load(Ordering::Relaxed) {
        0 => {
            let yes = std::is_x86_feature_detected!("aes")
                && std::is_x86_feature_detected!("pclmulqdq")
                && std::is_x86_feature_detected!("ssse3");
            CACHE.store(1 + u8::from(yes), Ordering::Relaxed);
            yes
        }
        v => v == 2,
    }
}

#[cfg(all(
    target_arch = "x86_64",
    not(all(
        target_feature = "aes",
        target_feature = "pclmulqdq",
        target_feature = "ssse3"
    )),
    not(feature = "std")
))]
fn has_aesni() -> bool {
    false
}

#[cfg(all(
    target_arch = "x86_64",
    target_feature = "avx2",
    target_feature = "vaes",
    target_feature = "vpclmulqdq",
    target_feature = "aes",
    target_feature = "pclmulqdq",
    target_feature = "ssse3"
))]
fn has_vaes() -> bool {
    true
}

#[cfg(all(
    target_arch = "x86_64",
    not(all(
        target_feature = "avx2",
        target_feature = "vaes",
        target_feature = "vpclmulqdq",
        target_feature = "aes",
        target_feature = "pclmulqdq",
        target_feature = "ssse3"
    )),
    feature = "std"
))]
fn has_vaes() -> bool {
    use core::sync::atomic::{AtomicU8, Ordering};
    static CACHE: AtomicU8 = AtomicU8::new(0);
    match CACHE.load(Ordering::Relaxed) {
        0 => {
            let yes = std::is_x86_feature_detected!("avx2")
                && std::is_x86_feature_detected!("vaes")
                && std::is_x86_feature_detected!("vpclmulqdq")
                && std::is_x86_feature_detected!("aes")
                && std::is_x86_feature_detected!("pclmulqdq")
                && std::is_x86_feature_detected!("ssse3");
            CACHE.store(1 + u8::from(yes), Ordering::Relaxed);
            yes
        }
        v => v == 2,
    }
}

#[cfg(all(
    target_arch = "x86_64",
    not(all(
        target_feature = "avx2",
        target_feature = "vaes",
        target_feature = "vpclmulqdq",
        target_feature = "aes",
        target_feature = "pclmulqdq",
        target_feature = "ssse3"
    )),
    not(feature = "std")
))]
fn has_vaes() -> bool {
    false
}

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "aes",
    target_feature = "neon"
))]
fn has_arm_aes() -> bool {
    true
}

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    not(all(target_feature = "aes", target_feature = "neon")),
    feature = "std"
))]
fn has_arm_aes() -> bool {
    use core::sync::atomic::{AtomicU8, Ordering};
    static CACHE: AtomicU8 = AtomicU8::new(0);
    match CACHE.load(Ordering::Relaxed) {
        0 => {
            let yes = std::arch::is_aarch64_feature_detected!("aes")
                && std::arch::is_aarch64_feature_detected!("neon");
            CACHE.store(1 + u8::from(yes), Ordering::Relaxed);
            yes
        }
        v => v == 2,
    }
}

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    not(all(target_feature = "aes", target_feature = "neon")),
    not(feature = "std")
))]
fn has_arm_aes() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::super::portable::PortableKey;
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn fill(&mut self, buf: &mut [u8]) {
            for b in buf.iter_mut() {
                *b = self.next() as u8;
            }
        }
    }

    fn check_against_portable(name: &str, make_hw: impl Fn(&[u8; KEY_LEN]) -> HwKey) {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let mut key = [0u8; KEY_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        let mut aad_buf = std::vec![0u8; 300];
        let mut pt_buf = std::vec![0u8; 4096];

        // Cover every boundary length 0..=300 plus random lengths up to 4096.
        let mut lengths: std::vec::Vec<usize> = (0..=300).collect();
        for _ in 0..200 {
            lengths.push((rng.next() as usize) % 4097);
        }
        lengths.push(1350);
        lengths.push(4096);

        for (i, &len) in lengths.iter().enumerate() {
            rng.fill(&mut key);
            rng.fill(&mut nonce);
            let aad_len = match i % 5 {
                0 => 0,
                1 => (rng.next() as usize) % 17,
                2 => 16,
                3 => 128 + ((rng.next() as usize) % 40),
                _ => (rng.next() as usize) % aad_buf.len(),
            };
            rng.fill(&mut aad_buf[..aad_len]);
            rng.fill(&mut pt_buf[..len]);

            let port = PortableKey::new(&key);
            let hw = make_hw(&key);

            let mut ct_port = pt_buf[..len].to_vec();
            let tag_port = port.seal_in_place(&nonce, &aad_buf[..aad_len], &mut ct_port);

            let mut ct_hw = pt_buf[..len].to_vec();
            let tag_hw = hw.seal_in_place(&nonce, &aad_buf[..aad_len], &mut ct_hw);

            assert_eq!(
                ct_hw, ct_port,
                "{name}: ciphertext mismatch len={len} aad={aad_len}"
            );
            assert_eq!(
                tag_hw, tag_port,
                "{name}: tag mismatch len={len} aad={aad_len}"
            );

            let mut open_hw = ct_hw.clone();
            assert_eq!(
                hw.open_in_place(&nonce, &aad_buf[..aad_len], &mut open_hw, &tag_hw),
                Ok(()),
                "{name}: open failed len={len}"
            );
            assert_eq!(
                open_hw,
                &pt_buf[..len],
                "{name}: plaintext mismatch len={len}"
            );

            // Bad tag must fail and zeroize buffer.
            let mut bad_tag = tag_hw;
            bad_tag[i % TAG_LEN] ^= 1 << (i % 8);
            let mut bad_buf = ct_hw;
            assert_eq!(
                hw.open_in_place(&nonce, &aad_buf[..aad_len], &mut bad_buf, &bad_tag),
                Err(AeadError),
                "{name}: tampered tag accepted len={len}"
            );
            assert!(
                bad_buf.iter().all(|&b| b == 0),
                "{name}: buffer not zeroed on bad tag len={len}"
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_aesni_matches_portable() {
        if !(std::is_x86_feature_detected!("aes")
            && std::is_x86_feature_detected!("pclmulqdq")
            && std::is_x86_feature_detected!("ssse3"))
        {
            std::eprintln!("AES-NI/PCLMULQDQ/SSSE3 not available, skipping");
            return;
        }
        check_against_portable("x86_aesni", |k| {
            // SAFETY: CPU features checked directly above.
            HwKey::AesNi(unsafe { x86_aesni::AesNiKey::new(k) })
        });
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_vaes_matches_portable() {
        if !(std::is_x86_feature_detected!("avx2")
            && std::is_x86_feature_detected!("vaes")
            && std::is_x86_feature_detected!("vpclmulqdq")
            && std::is_x86_feature_detected!("aes")
            && std::is_x86_feature_detected!("pclmulqdq")
            && std::is_x86_feature_detected!("ssse3"))
        {
            std::eprintln!("AVX2/VAES/VPCLMULQDQ not available, skipping");
            return;
        }
        check_against_portable("x86_vaes", |k| {
            // SAFETY: CPU features checked directly above.
            HwKey::Vaes(unsafe { x86_vaes::VaesKey::new(k) })
        });
    }

    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    #[test]
    fn aarch64_aes_matches_portable() {
        if !(std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("neon"))
        {
            std::eprintln!("ARMv8 AES/PMULL not available, skipping");
            return;
        }
        check_against_portable("aarch64_aes", |k| {
            // SAFETY: CPU features checked directly above.
            HwKey::ArmAes(unsafe { aarch64::ArmAesKey::new(k) })
        });
    }
}

//! AES-256-GCM AEAD, as specified in NIST SP 800-38D.
//!
//! 256-bit key, 96-bit nonce, 128-bit authentication tag.
//!
//! Construction, for a key `K` and a 96-bit nonce `N`:
//!
//! 1. The GHASH subkey is `H = AES_K(0^128)`.
//! 2. The initial counter block is `J0 = N || 0x00000001`.
//! 3. The plaintext is encrypted with AES-256-CTR starting at counter `2` (`inc32(J0)`), where
//!    the counter is the big-endian 32-bit suffix.
//! 4. The tag is `GHASH(H, aad || pad16 || ciphertext || pad16 || be64(len(aad)*8) || be64(len(ct)*8)) ^ AES_K(J0)`.
//!
//! The tag always covers the *ciphertext*, so [`open_in_place`] checks it before decrypting and
//! never exposes unauthenticated plaintext.
//!
//! **A (key, nonce) pair must never be used twice.** Reuse reveals the XOR of the two plaintexts
//! and lets an attacker recover the GHASH subkey `H` and forge arbitrary tags.
//!
//! # Backends
//!
//! The portable constant-time backend ([`portable`]) uses bitsliced AES-256 (BearSSL `ct64`
//! layout, Boyar–Peralta S-box) and bit-spaced carryless GHASH with no secret-indexed tables or
//! branches. It builds everywhere, including `thumbv6m-none-eabi` (Cortex-M0+).
//!
//! On `x86_64` (AES-NI + PCLMULQDQ + SSSE3, and VAES + VPCLMULQDQ + AVX2 when available) and
//! little-endian `aarch64` (ARMv8 AES + PMULL), the isolated `hw` module provides
//! hardware-accelerated backends selected at compile time or (under the `std` feature) at run
//! time.

pub use crate::aead::{AeadError, noise_nonce};

mod portable;

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_endian = "little")
))]
mod hw;

/// Key length in bytes (AES-256).
pub const KEY_LEN: usize = 32;

/// Whether this build and CPU support a hardware-accelerated AES-256-GCM backend
/// (`x86_64` AES-NI + PCLMULQDQ + SSSE3, optionally VAES + VPCLMULQDQ + AVX2; or little-endian
/// `aarch64` ARMv8 AES + PMULL).
///
/// Always `false` on MCUs and on builds without `feature = "std"` or compile-time AES target
/// features. Used by Kin to choose suite 2 only when both endpoints have hardware AES.
pub fn has_hardware_aes() -> bool {
    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    ))]
    {
        hw::has_hardware_aes()
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    )))]
    {
        false
    }
}
/// Nonce length in bytes (96-bit IV, NIST SP 800-38D §5.2.1.1).
pub const NONCE_LEN: usize = 12;
/// Authentication tag length in bytes (128-bit tag).
pub const TAG_LEN: usize = 16;

/// Maximum plaintext/ciphertext length allowed under one (key, nonce) pair by NIST SP 800-38D:
/// `(2^32 - 2) * 16` bytes (~64 GiB - 32 B), so the 32-bit counter never wraps into 0 or 1.
const MAX_PLAINTEXT_LEN: u64 = ((1u64 << 32) - 2) * 16;

/// Maximum associated data length in bytes (`(2^64 - 1)` bits => `2^61 - 1` bytes).
const MAX_AAD_LEN: u64 = (1u64 << 61) - 1;

#[inline]
fn check_lengths(aad_len: usize, buf_len: usize) {
    assert!(
        (buf_len as u64) <= MAX_PLAINTEXT_LEN,
        "AES-256-GCM message exceeds 2^36 - 32 bytes"
    );
    assert!(
        (aad_len as u64) <= MAX_AAD_LEN,
        "AES-256-GCM AAD exceeds 2^61 - 1 bytes"
    );
}

/// One packet in a batch passed to [`Aes256Gcm::seal_batch`].
#[derive(Debug)]
pub struct SealPacket<'a> {
    /// 96-bit nonce (must be unique per key).
    pub nonce: [u8; NONCE_LEN],
    /// Associated data.
    pub aad: &'a [u8],
    /// Plaintext encrypted in place.
    pub buf: &'a mut [u8],
    /// Output 16-byte authentication tag written by [`Aes256Gcm::seal_batch`].
    pub tag: [u8; TAG_LEN],
}

/// One packet in a batch passed to [`Aes256Gcm::open_batch`].
#[derive(Debug)]
pub struct OpenPacket<'a> {
    /// 96-bit nonce.
    pub nonce: [u8; NONCE_LEN],
    /// Associated data.
    pub aad: &'a [u8],
    /// Ciphertext decrypted in place (zeroed on authentication failure).
    pub buf: &'a mut [u8],
    /// 16-byte authentication tag to verify before decrypting.
    pub tag: [u8; TAG_LEN],
    /// Set to `true` if authentication succeeded, `false` otherwise.
    pub ok: bool,
}

/// One packet in a batch passed to [`Aes256Gcm::open_into_batch`].
#[derive(Debug)]
pub struct OpenIntoPacket<'a> {
    /// 96-bit nonce.
    pub nonce: [u8; NONCE_LEN],
    /// Associated data.
    pub aad: &'a [u8],
    /// Ciphertext bytes.
    pub ct: &'a [u8],
    /// Output plaintext buffer (same length as `ct`; zeroed on failure).
    pub pt_out: &'a mut [u8],
    /// 16-byte authentication tag to verify before decrypting.
    pub tag: [u8; TAG_LEN],
    /// Set to `true` if authentication succeeded, `false` otherwise.
    pub ok: bool,
}

/// Pre-expanded AES-256-GCM key, amortising key expansion and GHASH subkey setup across messages.
///
/// Key material is wiped on drop. `Debug` prints nothing secret.
#[derive(Debug)]
pub struct Aes256Gcm {
    inner: KeyInner,
}

/// `no_std` (no allocation), so variants are stored inline rather than boxed.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum KeyInner {
    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    ))]
    Hw(hw::HwKey),
    Portable(portable::PortableKey),
}

impl Aes256Gcm {
    /// Expands `key` using the fastest backend supported by this CPU.
    pub fn new(key: &[u8; KEY_LEN]) -> Self {
        #[cfg(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        ))]
        if let Some(hw) = hw::HwKey::try_new(key) {
            return Self {
                inner: KeyInner::Hw(hw),
            };
        }
        Self {
            inner: KeyInner::Portable(portable::PortableKey::new(key)),
        }
    }

    /// Expands `key` using the portable constant-time backend (for tests and benchmarks).
    #[doc(hidden)]
    pub fn new_portable(key: &[u8; KEY_LEN]) -> Self {
        Self {
            inner: KeyInner::Portable(portable::PortableKey::new(key)),
        }
    }

    /// Expands `key` using a specific named hardware backend, if supported (for tests/benchmarks).
    #[doc(hidden)]
    pub fn new_hw_named(key: &[u8; KEY_LEN], name: &str) -> Option<Self> {
        #[cfg(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        ))]
        {
            hw::HwKey::try_new_named(key, name).map(|hw| Self {
                inner: KeyInner::Hw(hw),
            })
        }
        #[cfg(not(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        )))]
        {
            let _ = (key, name);
            None
        }
    }

    /// Hardware backends available in this build on this CPU (for tests and benchmarks).
    #[doc(hidden)]
    pub fn available_hw_backends() -> &'static [&'static str] {
        #[cfg(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        ))]
        {
            hw::available_backends()
        }
        #[cfg(not(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        )))]
        {
            &[]
        }
    }

    /// Name of the active backend (for benchmarks and diagnostics).
    #[doc(hidden)]
    pub fn backend_name(&self) -> &'static str {
        match &self.inner {
            #[cfg(any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little")
            ))]
            KeyInner::Hw(k) => k.name(),
            KeyInner::Portable(_) => "portable",
        }
    }

    /// Encrypts `buf` in place and returns the 16-byte authentication tag over `aad` and the
    /// ciphertext.
    ///
    /// # Panics
    /// If `buf.len() > (2^32 - 2) * 16` or `aad.len() > 2^61 - 1`.
    pub fn seal_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        check_lengths(aad.len(), buf.len());
        match &self.inner {
            #[cfg(any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little")
            ))]
            KeyInner::Hw(k) => k.seal_in_place(nonce, aad, buf),
            KeyInner::Portable(k) => k.seal_in_place(nonce, aad, buf),
        }
    }

    /// Verifies `tag` over `aad` and the ciphertext in `buf`, then decrypts `buf` in place.
    ///
    /// The tag is compared in constant time. On failure nothing is decrypted, `buf` is overwritten
    /// with zeros and [`AeadError`] is returned.
    ///
    /// # Panics
    /// If `buf.len() > (2^32 - 2) * 16` or `aad.len() > 2^61 - 1`.
    pub fn open_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), AeadError> {
        check_lengths(aad.len(), buf.len());
        match &self.inner {
            #[cfg(any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little")
            ))]
            KeyInner::Hw(k) => k.open_in_place(nonce, aad, buf, tag),
            KeyInner::Portable(k) => k.open_in_place(nonce, aad, buf, tag),
        }
    }

    /// [`Self::open_in_place`] from `ct` into `pt_out`, which must be as long: on CPUs with
    /// VAES the plaintext is written once, with no copy of the ciphertext first. On failure
    /// `pt_out` is zeroed and [`AeadError`] is returned.
    ///
    /// # Panics
    /// If `ct.len() != pt_out.len()`, `ct.len() > (2^32 - 2) * 16` or `aad.len() > 2^61 - 1`.
    pub fn open_into(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ct: &[u8],
        pt_out: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), AeadError> {
        assert_eq!(ct.len(), pt_out.len(), "open_into length mismatch");
        check_lengths(aad.len(), ct.len());
        match &self.inner {
            #[cfg(any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little")
            ))]
            KeyInner::Hw(k) => k.open_into(nonce, aad, ct, pt_out, tag),
            KeyInner::Portable(k) => {
                pt_out.copy_from_slice(ct);
                k.open_in_place(nonce, aad, pt_out, tag)
            }
        }
    }

    /// Encrypts a batch of packets in place under this key, writing each packet's authentication
    /// tag into [`SealPacket::tag`].
    ///
    /// On CPUs with hardware AES, computes tag masks in parallel and pipelines per-packet CTR and
    /// GHASH work.
    pub fn seal_batch(&self, packets: &mut [SealPacket<'_>]) {
        for p in packets.iter() {
            check_lengths(p.aad.len(), p.buf.len());
        }
        match &self.inner {
            #[cfg(any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little")
            ))]
            KeyInner::Hw(k) => k.seal_batch(packets),
            KeyInner::Portable(k) => {
                for p in packets {
                    p.tag = k.seal_in_place(&p.nonce, p.aad, p.buf);
                }
            }
        }
    }

    /// Authenticates and decrypts a batch of packets in place under this key.
    ///
    /// Every packet's tag is verified in constant time before its ciphertext is decrypted. A
    /// packet whose tag fails has its buffer zeroed and [`OpenPacket::ok`] set to `false` without
    /// affecting other packets in the batch.
    pub fn open_batch(&self, packets: &mut [OpenPacket<'_>]) {
        for p in packets.iter() {
            check_lengths(p.aad.len(), p.buf.len());
        }
        match &self.inner {
            #[cfg(any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little")
            ))]
            KeyInner::Hw(k) => k.open_batch(packets),
            KeyInner::Portable(k) => {
                for p in packets {
                    p.ok = k.open_in_place(&p.nonce, p.aad, p.buf, &p.tag).is_ok();
                }
            }
        }
    }

    /// Like [`Self::open_batch`], decrypting each packet from `ct` directly into `pt_out`.
    pub fn open_into_batch(&self, packets: &mut [OpenIntoPacket<'_>]) {
        for p in packets.iter() {
            assert_eq!(
                p.ct.len(),
                p.pt_out.len(),
                "open_into_batch length mismatch"
            );
            check_lengths(p.aad.len(), p.ct.len());
        }
        match &self.inner {
            #[cfg(any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_endian = "little")
            ))]
            KeyInner::Hw(k) => k.open_into_batch(packets),
            KeyInner::Portable(k) => {
                for p in packets {
                    p.pt_out.copy_from_slice(p.ct);
                    p.ok = k.open_in_place(&p.nonce, p.aad, p.pt_out, &p.tag).is_ok();
                }
            }
        }
    }
}

/// Encrypts `buf` in place and returns the 16-byte tag over `aad` and the ciphertext.
///
/// For encrypting many messages under the same key, prefer [`Aes256Gcm`] to reuse the expanded
/// key schedule and GHASH subkey powers.
///
/// # Panics
/// If `buf.len() > (2^32 - 2) * 16` or `aad.len() > 2^61 - 1`.
pub fn seal_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; TAG_LEN] {
    Aes256Gcm::new(key).seal_in_place(nonce, aad, buf)
}

/// Verifies `tag` over `aad` and the ciphertext in `buf`, then decrypts `buf` in place.
///
/// The tag is compared in constant time. On failure nothing is decrypted, `buf` is overwritten
/// with zeros (so a caller that ignores the error cannot act on the data) and [`AeadError`] is
/// returned.
///
/// # Panics
/// If `buf.len() > (2^32 - 2) * 16` or `aad.len() > 2^61 - 1`.
pub fn open_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), AeadError> {
    Aes256Gcm::new(key).open_in_place(nonce, aad, buf, tag)
}

//! Leighton-Micali Hash-Based Signatures (LMS) and Hierarchical Signature System (HSS),
//! per RFC 8554 and NIST SP 800-208.
//!
//! Used for post-quantum firmware signing. Verification is
//! streaming and allocation-free so it fits easily on a Cortex-M0+ (`thumbv6m-none-eabi`)
//! with a few hundred bytes of stack.
//!
//! # Supported parameter sets (RFC 8554 + NIST SP 800-208)
//!
//! All SHA-256 (32-byte, `M32`/`N32`) and truncated SHA-256/192 (24-byte, `M24`/`N24`)
//! parameter sets:
//! - LMS heights `H5`, `H10`, `H15`, `H20`, `H25` (`M32` typecodes `5..=9`, `M24` `10..=14`)
//! - LM-OTS Winternitz widths `W1`, `W2`, `W4`, `W8` (`N32` typecodes `1..=4`, `N24` `5..=8`)
//! - Multi-level HSS with `1..=8` levels.
//!
//! # Firmware parameter set
//!
//! Kin firmware signing uses single-level LMS with [`FIRMWARE_LMS_PARAM`]
//! (`LMS_SHA256_M32_H15`, 32 768 signatures) and [`FIRMWARE_LMOTS_PARAM`]
//! (`LMOTS_SHA256_N32_W4`):
//! - Public key: 56 bytes (60 bytes as 1-level HSS)
//! - Signature: 2 668 bytes (2 672 bytes as 1-level HSS)
//! - Verification: ~520 SHA-256 compressions, zero heap, <1 KiB stack.
//!
//! # State safety (no one-time-key reuse)
//!
//! Reusing an LM-OTS leaf index `q` breaks security. The signing API prevents reuse by
//! construction:
//! - [`LmsPrivateKey`] and [`LmsSignTicket`] are neither `Clone` nor `Copy`.
//! - There is no way to supply or rewind a leaf index `q`.
//! - [`LmsPrivateKey::reserve`] increments `next_q` *before* returning a single-use
//!   [`LmsSignTicket`], whose [`LmsSignTicket::sign`] consumes the ticket by value.
//!   Callers persisting state to disk (e.g. `kin fw sign`) MUST call `reserve()`, persist
//!   [`LmsPrivateKey::encode_state`] (which already holds `q + 1`), and only call
//!   `ticket.sign(...)` once the updated state is durably saved.
//!
//! # Side channels
//!
//! Secret material (`SEED`, derived OTS secrets `x_q[i]`, temporary hash states) is wiped on
//! drop. Winternitz chain counts during signing depend only on the public message hash `Q`
//! (derived from `I || q || D_MESG || C || msg`), never on `SEED` or `x_q`. No `unsafe` code.

use crate::sha256::Sha256;
use crate::util::{ct_eq, zeroize};

/// Length in bytes of the LMS key pair identifier `I` (RFC 8554 §5.2).
pub const ID_LEN: usize = 16;

/// Maximum hash output length across supported parameter sets (32 bytes for SHA-256).
pub const MAX_HASH_LEN: usize = 32;

/// Maximum Merkle tree height across supported parameter sets (`H25`).
pub const MAX_TREE_HEIGHT: usize = 25;

/// Maximum number of HSS levels (RFC 8554 §6).
pub const MAX_HSS_LEVELS: usize = 8;

/// Maximum encoded LMS public key size (`4 + 4 + 16 + 32 = 56` bytes).
pub const MAX_LMS_PUBLIC_KEY_LEN: usize = 24 + MAX_HASH_LEN;

/// Maximum encoded HSS public key size (`4 + 56 = 60` bytes).
pub const MAX_HSS_PUBLIC_KEY_LEN: usize = 4 + MAX_LMS_PUBLIC_KEY_LEN;

/// Maximum encoded [`LmsPrivateKey`] serialized state size (`4 + 4 + 4 + 16 + 32 = 60` bytes).
pub const MAX_LMS_STATE_LEN: usize = 28 + MAX_HASH_LEN;

/// Chosen LMS parameter set for Kin firmware signing (32 768 signatures, 256-bit hash).
pub const FIRMWARE_LMS_PARAM: LmsParam = LmsParam::Sha256M32H15;
/// Chosen LM-OTS parameter set for Kin firmware signing (small M0+ verify cost).
pub const FIRMWARE_LMOTS_PARAM: LmotsParam = LmotsParam::Sha256N32W4;
/// Encoded public key size for the firmware parameter set (56 bytes).
pub const FIRMWARE_PUBLIC_KEY_LEN: usize = 56;
/// Encoded signature size for the firmware parameter set (2 668 bytes).
pub const FIRMWARE_SIGNATURE_LEN: usize = 2668;

// RFC 8554 domain separation prefixes (2 bytes each).
const D_PBLC: [u8; 2] = [0x80, 0x80];
const D_MESG: [u8; 2] = [0x81, 0x81];
const D_LEAF: [u8; 2] = [0x82, 0x82];
const D_INTR: [u8; 2] = [0x83, 0x83];
/// RFC 8554 Appendix A pseudorandom key derivation tag.
const D_PRNG_KEY: u8 = 0xff;

/// Errors returned by LMS/HSS operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LmsError {
    /// Unknown or unsupported parameter set, or mismatched LMS/LM-OTS hash sizes.
    UnsupportedParam,
    /// Malformed key, signature, state, seed, or randomizer.
    InvalidFormat,
    /// Caller-supplied output slice is too small.
    BufferTooSmall,
    /// All one-time signatures for this key have been consumed.
    Exhausted,
    /// Signature did not verify against the public key and message.
    InvalidSignature,
}

impl core::fmt::Display for LmsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LmsError::UnsupportedParam => f.write_str("unsupported LMS/LM-OTS parameter set"),
            LmsError::InvalidFormat => f.write_str("invalid LMS/HSS encoding"),
            LmsError::BufferTooSmall => f.write_str("output buffer too small"),
            LmsError::Exhausted => f.write_str("LMS/HSS signing key exhausted"),
            LmsError::InvalidSignature => f.write_str("LMS/HSS signature verification failed"),
        }
    }
}

/// LM-OTS one-time signature parameter sets (RFC 8554 Table 1 + NIST SP 800-208 Table 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
#[non_exhaustive]
pub enum LmotsParam {
    /// SHA-256 with Winternitz width 1.
    Sha256N32W1 = 1,
    /// SHA-256 with Winternitz width 2.
    Sha256N32W2 = 2,
    /// SHA-256 with Winternitz width 4.
    Sha256N32W4 = 3,
    /// SHA-256 with Winternitz width 8.
    Sha256N32W8 = 4,
    /// SHA-256 truncated to 24 bytes with Winternitz width 1.
    Sha256N24W1 = 5,
    /// SHA-256 truncated to 24 bytes with Winternitz width 2.
    Sha256N24W2 = 6,
    /// SHA-256 truncated to 24 bytes with Winternitz width 4.
    Sha256N24W4 = 7,
    /// SHA-256 truncated to 24 bytes with Winternitz width 8.
    Sha256N24W8 = 8,
}

impl LmotsParam {
    /// Decodes a big-endian RFC 8554 / SP 800-208 LM-OTS typecode.
    pub const fn from_typecode(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Sha256N32W1),
            2 => Some(Self::Sha256N32W2),
            3 => Some(Self::Sha256N32W4),
            4 => Some(Self::Sha256N32W8),
            5 => Some(Self::Sha256N24W1),
            6 => Some(Self::Sha256N24W2),
            7 => Some(Self::Sha256N24W4),
            8 => Some(Self::Sha256N24W8),
            _ => None,
        }
    }

    /// Typecode as encoded on the wire.
    pub const fn typecode(self) -> u32 {
        self as u32
    }

    /// Hash output length `n` in bytes (32 for SHA-256, 24 for SHA-256/192).
    pub const fn n(self) -> usize {
        match self {
            Self::Sha256N32W1 | Self::Sha256N32W2 | Self::Sha256N32W4 | Self::Sha256N32W8 => 32,
            Self::Sha256N24W1 | Self::Sha256N24W2 | Self::Sha256N24W4 | Self::Sha256N24W8 => 24,
        }
    }

    /// Winternitz bit width `w` (`1`, `2`, `4`, or `8`).
    pub const fn w(self) -> usize {
        match self {
            Self::Sha256N32W1 | Self::Sha256N24W1 => 1,
            Self::Sha256N32W2 | Self::Sha256N24W2 => 2,
            Self::Sha256N32W4 | Self::Sha256N24W4 => 4,
            Self::Sha256N32W8 | Self::Sha256N24W8 => 8,
        }
    }

    /// Number of Winternitz chains `p = u + v`.
    pub const fn p(self) -> usize {
        match self {
            Self::Sha256N32W1 => 265,
            Self::Sha256N32W2 => 133,
            Self::Sha256N32W4 => 67,
            Self::Sha256N32W8 => 34,
            Self::Sha256N24W1 => 200,
            Self::Sha256N24W2 => 101,
            Self::Sha256N24W4 => 51,
            Self::Sha256N24W8 => 26,
        }
    }

    /// Number of `w`-bit message-hash digits `u = 8 * n / w`.
    const fn u(self) -> usize {
        match self {
            Self::Sha256N32W1 => 256,
            Self::Sha256N32W2 => 128,
            Self::Sha256N32W4 => 64,
            Self::Sha256N32W8 => 32,
            Self::Sha256N24W1 => 192,
            Self::Sha256N24W2 => 96,
            Self::Sha256N24W4 => 48,
            Self::Sha256N24W8 => 24,
        }
    }

    /// Left-shift count `ls` applied to the 16-bit checksum (RFC 8554 §4.4).
    pub const fn ls(self) -> u32 {
        match self {
            Self::Sha256N32W1 => 7,
            Self::Sha256N32W2 => 6,
            Self::Sha256N32W4 => 4,
            Self::Sha256N32W8 => 0,
            Self::Sha256N24W1 => 8,
            Self::Sha256N24W2 => 6,
            Self::Sha256N24W4 => 4,
            Self::Sha256N24W8 => 0,
        }
    }

    /// Maximum digit value `2^w - 1`.
    const fn max_digit(self) -> u8 {
        ((1u16 << self.w()) - 1) as u8
    }

    /// Encoded LM-OTS signature length in bytes: `4 + n * (p + 1)`.
    pub const fn signature_len(self) -> usize {
        4 + self.n() * (self.p() + 1)
    }
}

/// LMS Merkle tree parameter sets (RFC 8554 Table 2 + NIST SP 800-208 Table 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
#[non_exhaustive]
pub enum LmsParam {
    /// SHA-256 with tree height 5.
    Sha256M32H5 = 5,
    /// SHA-256 with tree height 10.
    Sha256M32H10 = 6,
    /// SHA-256 with tree height 15.
    Sha256M32H15 = 7,
    /// SHA-256 with tree height 20.
    Sha256M32H20 = 8,
    /// SHA-256 with tree height 25.
    Sha256M32H25 = 9,
    /// SHA-256 truncated to 24 bytes with tree height 5.
    Sha256M24H5 = 10,
    /// SHA-256 truncated to 24 bytes with tree height 10.
    Sha256M24H10 = 11,
    /// SHA-256 truncated to 24 bytes with tree height 15.
    Sha256M24H15 = 12,
    /// SHA-256 truncated to 24 bytes with tree height 20.
    Sha256M24H20 = 13,
    /// SHA-256 truncated to 24 bytes with tree height 25.
    Sha256M24H25 = 14,
}

impl LmsParam {
    /// Decodes a big-endian RFC 8554 / SP 800-208 LMS typecode.
    pub const fn from_typecode(code: u32) -> Option<Self> {
        match code {
            5 => Some(Self::Sha256M32H5),
            6 => Some(Self::Sha256M32H10),
            7 => Some(Self::Sha256M32H15),
            8 => Some(Self::Sha256M32H20),
            9 => Some(Self::Sha256M32H25),
            10 => Some(Self::Sha256M24H5),
            11 => Some(Self::Sha256M24H10),
            12 => Some(Self::Sha256M24H15),
            13 => Some(Self::Sha256M24H20),
            14 => Some(Self::Sha256M24H25),
            _ => None,
        }
    }

    /// Typecode as encoded on the wire.
    pub const fn typecode(self) -> u32 {
        self as u32
    }

    /// Node hash length `m` in bytes (32 for SHA-256, 24 for SHA-256/192).
    pub const fn m(self) -> usize {
        match self {
            Self::Sha256M32H5
            | Self::Sha256M32H10
            | Self::Sha256M32H15
            | Self::Sha256M32H20
            | Self::Sha256M32H25 => 32,
            Self::Sha256M24H5
            | Self::Sha256M24H10
            | Self::Sha256M24H15
            | Self::Sha256M24H20
            | Self::Sha256M24H25 => 24,
        }
    }

    /// Tree height `h` (`5`, `10`, `15`, `20`, or `25`).
    pub const fn h(self) -> usize {
        match self {
            Self::Sha256M32H5 | Self::Sha256M24H5 => 5,
            Self::Sha256M32H10 | Self::Sha256M24H10 => 10,
            Self::Sha256M32H15 | Self::Sha256M24H15 => 15,
            Self::Sha256M32H20 | Self::Sha256M24H20 => 20,
            Self::Sha256M32H25 | Self::Sha256M24H25 => 25,
        }
    }

    /// Total number of one-time signatures in this tree (`2^h`).
    pub const fn leaf_count(self) -> u32 {
        1u32 << self.h()
    }

    /// Encoded LMS public key length in bytes: `24 + m`.
    pub const fn public_key_len(self) -> usize {
        24 + self.m()
    }

    /// Encoded LMS signature length for this tree paired with `lmots`:
    /// `4 (q) + lmots_sig_len + 4 (lms_type) + m * h`.
    pub const fn signature_len(self, lmots: LmotsParam) -> usize {
        4 + lmots.signature_len() + 4 + self.m() * self.h()
    }

    /// Serialized [`LmsPrivateKey`] state length in bytes: `28 + m`.
    pub const fn state_len(self) -> usize {
        28 + self.m()
    }
}

/// Checks that the LMS and LM-OTS parameter sets use the same hash function / output length.
const fn params_compatible(lms: LmsParam, lmots: LmotsParam) -> bool {
    lms.m() == lmots.n()
}

/// Extracts the `i`-th `w`-bit unsigned integer from `s` (RFC 8554 §3.1.3).
/// `w` is always one of `1, 2, 4, 8`.
#[inline]
fn coef(s: &[u8], i: usize, w: usize) -> u8 {
    let shift_log = match w {
        1 => 3,
        2 => 2,
        4 => 1,
        _ => 0, // w == 8
    };
    let byte = s[i >> shift_log];
    let elems_per_byte_mask = (1usize << shift_log) - 1;
    let pos_in_byte = i & elems_per_byte_mask;
    let shift = 8 - (w * pos_in_byte + w);
    let mask = ((1u16 << w) - 1) as u8;
    (byte >> shift) & mask
}

/// Computes the 16-bit shifted LM-OTS checksum `Cksm(q_hash)` (RFC 8554 Algorithm 2).
fn lmots_checksum(q_hash: &[u8], param: LmotsParam) -> u16 {
    let w = param.w();
    let u = param.u();
    let max_d = param.max_digit() as u16;
    let mut sum: u16 = 0;
    for i in 0..u {
        sum = sum.wrapping_add(max_d - coef(q_hash, i, w) as u16);
    }
    sum << param.ls()
}

/// Computes `Q || Cksm(Q)` in a fixed 34-byte buffer (only `..n + 2` is used).
fn hash_message_with_checksum(
    id: &[u8; ID_LEN],
    q: u32,
    c: &[u8],
    msg: &[u8],
    lmots: LmotsParam,
) -> [u8; MAX_HASH_LEN + 2] {
    let n = lmots.n();
    let mut h = Sha256::new();
    h.update(id);
    h.update(&q.to_be_bytes());
    h.update(&D_MESG);
    h.update(&c[..n]);
    h.update(msg);
    let digest = h.finalize();

    let mut q_cksm = [0u8; MAX_HASH_LEN + 2];
    q_cksm[..n].copy_from_slice(&digest[..n]);
    let cksm = lmots_checksum(&q_cksm[..n], lmots);
    q_cksm[n..n + 2].copy_from_slice(&cksm.to_be_bytes());
    q_cksm
}

/// One Winternitz chain step: `H(I || u32(q) || u16(i) || u8(j) || tmp[..n])`.
#[inline]
fn chain_step(id: &[u8; ID_LEN], q: u32, i: u16, j: u8, tmp: &mut [u8; MAX_HASH_LEN], n: usize) {
    let mut h = Sha256::new();
    h.update(id);
    h.update(&q.to_be_bytes());
    h.update(&i.to_be_bytes());
    h.update(&[j]);
    h.update(&tmp[..n]);
    let out = h.finalize();
    tmp[..n].copy_from_slice(&out[..n]);
}

/// RFC 8554 Appendix A pseudorandom OTS secret element:
/// `x_q[i] = H(I || u32(q) || u16(i) || u8(0xff) || SEED[..n])`.
#[inline]
fn derive_ots_secret(
    id: &[u8; ID_LEN],
    seed: &[u8],
    q: u32,
    i: u16,
    out: &mut [u8; MAX_HASH_LEN],
    n: usize,
) {
    let mut h = Sha256::new();
    h.update(id);
    h.update(&q.to_be_bytes());
    h.update(&i.to_be_bytes());
    h.update(&[D_PRNG_KEY]);
    h.update(&seed[..n]);
    let digest = h.finalize();
    out[..n].copy_from_slice(&digest[..n]);
}

/// Computes the LM-OTS public key hash `K` for leaf `q` directly from `(I, SEED)` (Algorithm 1).
fn compute_ots_public_key_hash(
    id: &[u8; ID_LEN],
    seed: &[u8],
    q: u32,
    lmots: LmotsParam,
) -> [u8; MAX_HASH_LEN] {
    let n = lmots.n();
    let p = lmots.p();
    let steps = lmots.max_digit();

    let mut h_pblc = Sha256::new();
    h_pblc.update(id);
    h_pblc.update(&q.to_be_bytes());
    h_pblc.update(&D_PBLC);

    let mut tmp = [0u8; MAX_HASH_LEN];
    for i in 0..p {
        derive_ots_secret(id, seed, q, i as u16, &mut tmp, n);
        for j in 0..steps {
            chain_step(id, q, i as u16, j, &mut tmp, n);
        }
        h_pblc.update(&tmp[..n]);
    }
    zeroize(&mut tmp);
    h_pblc.finalize()
}

/// Computes leaf node hash `T[2^h + q] = H(I || u32(r) || D_LEAF || K[..m])`.
fn hash_leaf(id: &[u8; ID_LEN], node_num: u32, k: &[u8], m: usize) -> [u8; MAX_HASH_LEN] {
    let mut h = Sha256::new();
    h.update(id);
    h.update(&node_num.to_be_bytes());
    h.update(&D_LEAF);
    h.update(&k[..m]);
    h.finalize()
}

/// Computes internal node hash `T[r] = H(I || u32(r) || D_INTR || left[..m] || right[..m])`.
fn hash_internal(
    id: &[u8; ID_LEN],
    node_num: u32,
    left: &[u8],
    right: &[u8],
    m: usize,
) -> [u8; MAX_HASH_LEN] {
    let mut h = Sha256::new();
    h.update(id);
    h.update(&node_num.to_be_bytes());
    h.update(&D_INTR);
    h.update(&left[..m]);
    h.update(&right[..m]);
    h.finalize()
}

/// Iterative stack-based Merkle tree computation (RFC 8554 Appendix C).
///
/// Uses `O(h)` stack memory (at most `26 * 32 = 832` bytes) and zero heap. When `target` is
/// `Some((target_q, path_out))`, writes the `h * m`-byte authentication path for `target_q`
/// into `path_out` in the same single pass. Returns the tree root `T[1]`.
fn compute_tree_root_and_path(
    lms: LmsParam,
    lmots: LmotsParam,
    id: &[u8; ID_LEN],
    seed: &[u8],
    mut target: Option<(u32, &mut [u8])>,
) -> [u8; MAX_HASH_LEN] {
    let h = lms.h();
    let m = lms.m();
    let leaves = lms.leaf_count();

    let mut stack = [[0u8; MAX_HASH_LEN]; MAX_TREE_HEIGHT + 1];
    let mut stack_level = [0u8; MAX_TREE_HEIGHT + 1];
    let mut sp = 0usize;

    for q in 0..leaves {
        let k = compute_ots_public_key_hash(id, seed, q, lmots);
        let mut node_num = leaves + q;
        let mut node = hash_leaf(id, node_num, &k, m);
        let mut level = 0usize;

        loop {
            if let Some((tq, ref mut path_out)) = target
                && level < h
            {
                let sib = ((leaves + tq) >> level) ^ 1;
                if node_num == sib {
                    path_out[level * m..(level + 1) * m].copy_from_slice(&node[..m]);
                }
            }

            if (node_num & 1) == 1 && sp > 0 && stack_level[sp - 1] as usize == level {
                sp -= 1;
                node_num >>= 1;
                node = hash_internal(id, node_num, &stack[sp], &node, m);
                level += 1;
            } else {
                stack[sp] = node;
                stack_level[sp] = level as u8;
                sp += 1;
                break;
            }
        }
    }

    stack[0]
}

/// Reads a big-endian `u32` at `offset` in `buf`.
#[inline]
fn read_u32_be(buf: &[u8], offset: usize) -> Result<u32, LmsError> {
    let slice = buf.get(offset..offset + 4).ok_or(LmsError::InvalidFormat)?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Decoded LMS public key (`u32(lms_type) || u32(lmots_type) || I(16) || T[1](m)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LmsPublicKey {
    lms: LmsParam,
    lmots: LmotsParam,
    id: [u8; ID_LEN],
    root: [u8; MAX_HASH_LEN],
}

impl LmsPublicKey {
    /// Parses an encoded LMS public key (exact length required).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LmsError> {
        let (pk, rest) = Self::parse_prefix(bytes)?;
        if !rest.is_empty() {
            return Err(LmsError::InvalidFormat);
        }
        Ok(pk)
    }

    /// Parses an LMS public key from the start of `bytes`, returning the key and remaining bytes.
    pub fn parse_prefix(bytes: &[u8]) -> Result<(Self, &[u8]), LmsError> {
        if bytes.len() < 24 {
            return Err(LmsError::InvalidFormat);
        }
        let lms_code = read_u32_be(bytes, 0)?;
        let lmots_code = read_u32_be(bytes, 4)?;
        let lms = LmsParam::from_typecode(lms_code).ok_or(LmsError::UnsupportedParam)?;
        let lmots = LmotsParam::from_typecode(lmots_code).ok_or(LmsError::UnsupportedParam)?;
        if !params_compatible(lms, lmots) {
            return Err(LmsError::UnsupportedParam);
        }
        let pk_len = lms.public_key_len();
        if bytes.len() < pk_len {
            return Err(LmsError::InvalidFormat);
        }
        let mut id = [0u8; ID_LEN];
        id.copy_from_slice(&bytes[8..24]);
        let mut root = [0u8; MAX_HASH_LEN];
        root[..lms.m()].copy_from_slice(&bytes[24..pk_len]);
        Ok((
            Self {
                lms,
                lmots,
                id,
                root,
            },
            &bytes[pk_len..],
        ))
    }

    /// LMS tree parameter set.
    pub const fn lms_param(&self) -> LmsParam {
        self.lms
    }

    /// LM-OTS parameter set.
    pub const fn lmots_param(&self) -> LmotsParam {
        self.lmots
    }

    /// 16-byte key pair identifier `I`.
    pub const fn id(&self) -> &[u8; ID_LEN] {
        &self.id
    }

    /// Root hash `T[1]` (`24` or `32` bytes depending on `lms_param().m()`).
    pub fn root(&self) -> &[u8] {
        &self.root[..self.lms.m()]
    }

    /// Encoded byte length (`24 + m`).
    pub const fn encoded_len(&self) -> usize {
        self.lms.public_key_len()
    }

    /// Expected signature length for this public key.
    pub const fn signature_len(&self) -> usize {
        self.lms.signature_len(self.lmots)
    }

    /// Encodes the public key in RFC 8554 wire format.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, LmsError> {
        let len = self.encoded_len();
        if out.len() < len {
            return Err(LmsError::BufferTooSmall);
        }
        out[0..4].copy_from_slice(&self.lms.typecode().to_be_bytes());
        out[4..8].copy_from_slice(&self.lmots.typecode().to_be_bytes());
        out[8..24].copy_from_slice(&self.id);
        out[24..len].copy_from_slice(&self.root[..self.lms.m()]);
        Ok(len)
    }

    /// Verifies an LMS signature over `msg` (RFC 8554 Algorithms 6a & 4b).
    ///
    /// Rejects trailing bytes, out-of-range leaf indices `q >= 2^h`, mismatched typecodes,
    /// and any signature whose reconstructed root does not match `self.root()`.
    pub fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), LmsError> {
        let rest = self.verify_prefix(msg, signature)?;
        if !rest.is_empty() {
            return Err(LmsError::InvalidFormat);
        }
        Ok(())
    }

    /// Verifies an LMS signature at the start of `signature`, returning any remaining slice.
    fn verify_prefix<'a>(&self, msg: &[u8], signature: &'a [u8]) -> Result<&'a [u8], LmsError> {
        let m = self.lms.m();
        let h = self.lms.h();
        let n = self.lmots.n();
        let p = self.lmots.p();
        let w = self.lmots.w();
        let max_d = self.lmots.max_digit();

        let expected_len = self.signature_len();
        if signature.len() < expected_len {
            return Err(LmsError::InvalidFormat);
        }

        // Algorithm 6a steps 2a–2i.
        let q = read_u32_be(signature, 0)?;
        if q >= self.lms.leaf_count() {
            return Err(LmsError::InvalidSignature);
        }
        let otssigtype = read_u32_be(signature, 4)?;
        if otssigtype != self.lmots.typecode() {
            return Err(LmsError::InvalidSignature);
        }

        let lmots_sig_end = 4 + self.lmots.signature_len();
        let sigtype = read_u32_be(signature, lmots_sig_end)?;
        if sigtype != self.lms.typecode() {
            return Err(LmsError::InvalidSignature);
        }

        // Algorithm 4b: compute candidate LM-OTS public key hash Kc (streaming, zero alloc).
        let c = &signature[8..8 + n];
        let q_cksm = hash_message_with_checksum(&self.id, q, c, msg, self.lmots);

        let mut h_pblc = Sha256::new();
        h_pblc.update(&self.id);
        h_pblc.update(&q.to_be_bytes());
        h_pblc.update(&D_PBLC);

        let y_base = 8 + n;
        let mut tmp = [0u8; MAX_HASH_LEN];
        for i in 0..p {
            let a = coef(&q_cksm, i, w);
            let y_off = y_base + i * n;
            tmp[..n].copy_from_slice(&signature[y_off..y_off + n]);
            for j in a..max_d {
                chain_step(&self.id, q, i as u16, j, &mut tmp, n);
            }
            h_pblc.update(&tmp[..n]);
        }
        let kc = h_pblc.finalize();

        // Algorithm 6a step 4: climb the Merkle authentication path to candidate root Tc.
        let mut node_num = self.lms.leaf_count() + q;
        let mut tc = hash_leaf(&self.id, node_num, &kc, m);
        let path_base = lmots_sig_end + 4;
        for level in 0..h {
            let sibling = &signature[path_base + level * m..path_base + (level + 1) * m];
            let parent = node_num >> 1;
            if (node_num & 1) == 1 {
                tc = hash_internal(&self.id, parent, sibling, &tc, m);
            } else {
                tc = hash_internal(&self.id, parent, &tc, sibling, m);
            }
            node_num = parent;
        }

        if !ct_eq(&tc[..m], &self.root[..m]) {
            return Err(LmsError::InvalidSignature);
        }
        Ok(&signature[expected_len..])
    }
}

/// Verifies a raw RFC 8554 / SP 800-208 LMS signature against a raw LMS public key.
pub fn verify_lms(public_key: &[u8], msg: &[u8], signature: &[u8]) -> Result<(), LmsError> {
    let pk = LmsPublicKey::from_bytes(public_key)?;
    pk.verify(msg, signature)
}

/// Stateful LMS private key (RFC 8554 Appendix A pseudorandom key derivation).
///
/// Intentionally neither `Clone` nor `Copy` so a key cannot be duplicated in memory and
/// reused at the same leaf index `q`. Wiped on drop.
pub struct LmsPrivateKey {
    lms: LmsParam,
    lmots: LmotsParam,
    id: [u8; ID_LEN],
    seed: [u8; MAX_HASH_LEN],
    next_q: u32,
}

impl core::fmt::Debug for LmsPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LmsPrivateKey")
            .field("lms", &self.lms)
            .field("lmots", &self.lmots)
            .field("next_q", &self.next_q)
            .finish_non_exhaustive()
    }
}

impl Drop for LmsPrivateKey {
    fn drop(&mut self) {
        zeroize(&mut self.seed);
        zeroize(&mut self.id);
        self.next_q = u32::MAX;
    }
}

impl LmsPrivateKey {
    /// Generates an LMS key pair from a caller-supplied 16-byte `id` (`I`) and `m`-byte
    /// `seed` (`SEED`, 32 bytes for `M32`, 24 bytes for `M24`), using RFC 8554 Appendix A.
    ///
    /// Computes and returns the corresponding [`LmsPublicKey`].
    pub fn generate(
        lms: LmsParam,
        lmots: LmotsParam,
        id: [u8; ID_LEN],
        seed: &[u8],
    ) -> Result<(Self, LmsPublicKey), LmsError> {
        if !params_compatible(lms, lmots) {
            return Err(LmsError::UnsupportedParam);
        }
        let m = lms.m();
        if seed.len() != m {
            return Err(LmsError::InvalidFormat);
        }
        let mut seed_buf = [0u8; MAX_HASH_LEN];
        seed_buf[..m].copy_from_slice(seed);

        let root = compute_tree_root_and_path(lms, lmots, &id, &seed_buf, None);
        let pk = LmsPublicKey {
            lms,
            lmots,
            id,
            root,
        };
        let sk = Self {
            lms,
            lmots,
            id,
            seed: seed_buf,
            next_q: 0,
        };
        zeroize(&mut seed_buf);
        Ok((sk, pk))
    }

    /// Restores a previously serialized private key state without recomputing the Merkle tree.
    pub fn from_state(bytes: &[u8]) -> Result<Self, LmsError> {
        if bytes.len() < 28 {
            return Err(LmsError::InvalidFormat);
        }
        let lms =
            LmsParam::from_typecode(read_u32_be(bytes, 0)?).ok_or(LmsError::UnsupportedParam)?;
        let lmots =
            LmotsParam::from_typecode(read_u32_be(bytes, 4)?).ok_or(LmsError::UnsupportedParam)?;
        if !params_compatible(lms, lmots) {
            return Err(LmsError::UnsupportedParam);
        }
        if bytes.len() != lms.state_len() {
            return Err(LmsError::InvalidFormat);
        }
        let next_q = read_u32_be(bytes, 8)?;
        if next_q > lms.leaf_count() {
            return Err(LmsError::InvalidFormat);
        }
        let mut id = [0u8; ID_LEN];
        id.copy_from_slice(&bytes[12..28]);
        let mut seed = [0u8; MAX_HASH_LEN];
        let m = lms.m();
        seed[..m].copy_from_slice(&bytes[28..28 + m]);
        Ok(Self {
            lms,
            lmots,
            id,
            seed,
            next_q,
        })
    }

    /// Serializes the current private key state (including the current `next_q`).
    ///
    /// For crash-safe signing on disk: call [`Self::reserve`], call `encode_state` and flush
    /// the returned bytes to durable storage, and only then consume the ticket with
    /// [`LmsSignTicket::sign`].
    pub fn encode_state(&self, out: &mut [u8]) -> Result<usize, LmsError> {
        let len = self.lms.state_len();
        if out.len() < len {
            return Err(LmsError::BufferTooSmall);
        }
        out[0..4].copy_from_slice(&self.lms.typecode().to_be_bytes());
        out[4..8].copy_from_slice(&self.lmots.typecode().to_be_bytes());
        out[8..12].copy_from_slice(&self.next_q.to_be_bytes());
        out[12..28].copy_from_slice(&self.id);
        let m = self.lms.m();
        out[28..28 + m].copy_from_slice(&self.seed[..m]);
        Ok(len)
    }

    /// Computes the corresponding public key (rebuilds the Merkle root from `seed`).
    pub fn compute_public_key(&self) -> LmsPublicKey {
        let root = compute_tree_root_and_path(self.lms, self.lmots, &self.id, &self.seed, None);
        LmsPublicKey {
            lms: self.lms,
            lmots: self.lmots,
            id: self.id,
            root,
        }
    }

    /// LMS tree parameter set.
    pub const fn lms_param(&self) -> LmsParam {
        self.lms
    }

    /// LM-OTS parameter set.
    pub const fn lmots_param(&self) -> LmotsParam {
        self.lmots
    }

    /// Index `q` that will be assigned to the next reserved signature.
    pub const fn next_index(&self) -> u32 {
        self.next_q
    }

    /// Number of unused one-time signatures remaining in this tree.
    pub const fn remaining(&self) -> u32 {
        self.lms.leaf_count().saturating_sub(self.next_q)
    }

    /// Returns `true` when all `2^h` one-time keys have been consumed.
    pub const fn is_exhausted(&self) -> bool {
        self.next_q >= self.lms.leaf_count()
    }

    /// Encoded signature length produced by this key.
    pub const fn signature_len(&self) -> usize {
        self.lms.signature_len(self.lmots)
    }

    /// Atomically reserves the next unused leaf index `q`, advancing `next_q` by 1.
    ///
    /// Once returned, `self.next_index()` is already `q + 1`, so `self.encode_state(...)`
    /// reflects the consumed index immediately. Dropping the returned [`LmsSignTicket`]
    /// without signing safely skips that index.
    pub fn reserve(&mut self) -> Result<LmsSignTicket, LmsError> {
        if self.next_q >= self.lms.leaf_count() {
            return Err(LmsError::Exhausted);
        }
        let q = self.next_q;
        self.next_q += 1;
        Ok(LmsSignTicket {
            lms: self.lms,
            lmots: self.lmots,
            id: self.id,
            seed: self.seed,
            q,
        })
    }

    /// Reserves the next leaf index and signs `msg` in one step.
    ///
    /// `randomizer` must be `lmots_param().n()` fresh random bytes (`C`).
    /// Validates `randomizer` and `out` lengths before advancing `next_q`.
    pub fn sign(
        &mut self,
        msg: &[u8],
        randomizer: &[u8],
        out: &mut [u8],
    ) -> Result<usize, LmsError> {
        if randomizer.len() != self.lmots.n() {
            return Err(LmsError::InvalidFormat);
        }
        if out.len() < self.signature_len() {
            return Err(LmsError::BufferTooSmall);
        }
        let ticket = self.reserve()?;
        ticket.sign(msg, randomizer, out)
    }

    /// Internal deterministic re-emission of a parent-level HSS signature over a fixed child
    /// public key using the exact `(q, C)` originally reserved when that child tree was created.
    fn sign_fixed_child_pk(
        &self,
        q: u32,
        child_pk: &[u8],
        c: &[u8],
        out: &mut [u8],
    ) -> Result<usize, LmsError> {
        let ticket = LmsSignTicket {
            lms: self.lms,
            lmots: self.lmots,
            id: self.id,
            seed: self.seed,
            q,
        };
        ticket.sign(child_pk, c, out)
    }
}

/// Single-use authorization to produce one LMS signature at leaf index `q`.
///
/// Neither `Clone` nor `Copy`; [`Self::sign`] consumes `self` by value so the same leaf index
/// can never be signed twice through the API. Wiped on drop.
pub struct LmsSignTicket {
    lms: LmsParam,
    lmots: LmotsParam,
    id: [u8; ID_LEN],
    seed: [u8; MAX_HASH_LEN],
    q: u32,
}

impl core::fmt::Debug for LmsSignTicket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LmsSignTicket")
            .field("lms", &self.lms)
            .field("lmots", &self.lmots)
            .field("q", &self.q)
            .finish_non_exhaustive()
    }
}

impl Drop for LmsSignTicket {
    fn drop(&mut self) {
        zeroize(&mut self.seed);
        zeroize(&mut self.id);
    }
}

impl LmsSignTicket {
    /// Leaf index `q` reserved by this ticket.
    pub const fn index(&self) -> u32 {
        self.q
    }

    /// Expected encoded signature length in bytes.
    pub const fn signature_len(&self) -> usize {
        self.lms.signature_len(self.lmots)
    }

    /// Required length in bytes of the per-signature randomizer `C` (`n`).
    pub const fn randomizer_len(&self) -> usize {
        self.lmots.n()
    }

    /// Consumes this single-use ticket and writes the LMS signature over `msg` into `out`.
    ///
    /// `randomizer` must be `n` bytes (`32` for `N32`, `24` for `N24`).
    pub fn sign(self, msg: &[u8], randomizer: &[u8], out: &mut [u8]) -> Result<usize, LmsError> {
        let n = self.lmots.n();
        let p = self.lmots.p();
        let w = self.lmots.w();
        let m = self.lms.m();
        let h = self.lms.h();
        let total_len = self.signature_len();

        if randomizer.len() != n {
            return Err(LmsError::InvalidFormat);
        }
        if out.len() < total_len {
            return Err(LmsError::BufferTooSmall);
        }

        // Write q, lmots_type, and C.
        out[0..4].copy_from_slice(&self.q.to_be_bytes());
        out[4..8].copy_from_slice(&self.lmots.typecode().to_be_bytes());
        out[8..8 + n].copy_from_slice(randomizer);

        // Algorithm 3: LM-OTS signature y[0..p].
        let q_cksm = hash_message_with_checksum(&self.id, self.q, randomizer, msg, self.lmots);
        let y_base = 8 + n;
        let mut tmp = [0u8; MAX_HASH_LEN];
        for i in 0..p {
            let a = coef(&q_cksm, i, w);
            derive_ots_secret(&self.id, &self.seed, self.q, i as u16, &mut tmp, n);
            for j in 0..a {
                chain_step(&self.id, self.q, i as u16, j, &mut tmp, n);
            }
            let y_off = y_base + i * n;
            out[y_off..y_off + n].copy_from_slice(&tmp[..n]);
        }
        zeroize(&mut tmp);

        // Write lms_type and authentication path[0..h].
        let lmots_end = 4 + self.lmots.signature_len();
        out[lmots_end..lmots_end + 4].copy_from_slice(&self.lms.typecode().to_be_bytes());
        let path_slice = &mut out[lmots_end + 4..lmots_end + 4 + h * m];
        let _ = compute_tree_root_and_path(
            self.lms,
            self.lmots,
            &self.id,
            &self.seed,
            Some((self.q, path_slice)),
        );

        Ok(total_len)
    }
}

/// Decoded HSS public key (`u32(L) || pub[0]`, RFC 8554 §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HssPublicKey {
    levels: u32,
    root_pk: LmsPublicKey,
}

impl HssPublicKey {
    /// Parses a raw RFC 8554 HSS public key (`1 <= L <= 8`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LmsError> {
        if bytes.len() < 4 {
            return Err(LmsError::InvalidFormat);
        }
        let levels = read_u32_be(bytes, 0)?;
        if levels == 0 || levels as usize > MAX_HSS_LEVELS {
            return Err(LmsError::InvalidFormat);
        }
        let root_pk = LmsPublicKey::from_bytes(&bytes[4..])?;
        Ok(Self { levels, root_pk })
    }

    /// Number of levels `L` (`1..=8`).
    pub const fn levels(&self) -> u32 {
        self.levels
    }

    /// Top-level LMS public key `pub[0]`.
    pub const fn root_public_key(&self) -> &LmsPublicKey {
        &self.root_pk
    }

    /// Encoded byte length (`4 + pub[0].encoded_len()`).
    pub const fn encoded_len(&self) -> usize {
        4 + self.root_pk.encoded_len()
    }

    /// Encodes the HSS public key in RFC 8554 wire format.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, LmsError> {
        let len = self.encoded_len();
        if out.len() < len {
            return Err(LmsError::BufferTooSmall);
        }
        out[0..4].copy_from_slice(&self.levels.to_be_bytes());
        self.root_pk.encode(&mut out[4..len])?;
        Ok(len)
    }

    /// Verifies an HSS signature over `msg` (RFC 8554 §6.3).
    pub fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), LmsError> {
        if signature.len() < 4 {
            return Err(LmsError::InvalidFormat);
        }
        let nspk = read_u32_be(signature, 0)?;
        if nspk != self.levels - 1 {
            return Err(LmsError::InvalidSignature);
        }

        let mut cursor = &signature[4..];
        let mut cur_pk = self.root_pk;

        for _ in 0..nspk {
            // Each signed_pub_key[i] is `sig[i] || pub[i+1]`.
            let sig_len = cur_pk.signature_len();
            if cursor.len() < sig_len {
                return Err(LmsError::InvalidFormat);
            }
            let sig_bytes = &cursor[..sig_len];
            let after_sig = &cursor[sig_len..];
            let (next_pk, after_pk) = LmsPublicKey::parse_prefix(after_sig)?;
            let next_pk_bytes = &after_sig[..next_pk.encoded_len()];
            cur_pk.verify(next_pk_bytes, sig_bytes)?;
            cur_pk = next_pk;
            cursor = after_pk;
        }

        // Final LMS signature over the actual message, with no trailing bytes.
        cur_pk.verify(msg, cursor)
    }
}

/// Verifies a raw RFC 8554 / SP 800-208 HSS signature against a raw HSS public key.
pub fn verify_hss(public_key: &[u8], msg: &[u8], signature: &[u8]) -> Result<(), LmsError> {
    let pk = HssPublicKey::from_bytes(public_key)?;
    pk.verify(msg, signature)
}

/// One level's state inside an [`HssPrivateKey`].
struct HssLevel {
    sk: LmsPrivateKey,
    pk: LmsPublicKey,
    /// For levels `i < L - 1`: the leaf index `q` of `self.sk` that signed `pub[i + 1]`.
    child_sig_q: u32,
    /// For levels `i < L - 1`: the randomizer `C` used when `self.sk` signed `pub[i + 1]`.
    child_sig_c: [u8; MAX_HASH_LEN],
}

impl Drop for HssLevel {
    fn drop(&mut self) {
        zeroize(&mut self.child_sig_c);
    }
}

/// Stateful multi-level HSS private key (RFC 8554 §6, `1..=8` levels).
///
/// Neither `Clone` nor `Copy`, wiped on drop, and zero-allocation. Rather than caching
/// multi-kilobyte intermediate LMS signatures in RAM, each non-bottom level records the
/// `(q, C)` originally reserved to sign its active child public key and re-emits the exact
/// same deterministic parent signature until that child tree exhausts and rotates.
pub struct HssPrivateKey {
    levels: usize,
    tree: [Option<HssLevel>; MAX_HSS_LEVELS],
}

impl core::fmt::Debug for HssPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HssPrivateKey")
            .field("levels", &self.levels)
            .finish_non_exhaustive()
    }
}

impl HssPrivateKey {
    /// Generates an `L`-level HSS key pair (`1 <= L <= 8`, RFC 8554 Algorithm 7).
    ///
    /// - `params`: `(LmsParam, LmotsParam)` for each level `0..L`.
    /// - `ids`: `L` independent 16-byte identifiers `I`.
    /// - `seeds`: `L` independent seeds (`seeds[i].len() == params[i].0.m()`).
    /// - `parent_randomizers`: `L - 1` randomizers `C` used by level `i` to sign `pub[i + 1]`
    ///   (`parent_randomizers[i].len() == params[i].1.n()`).
    pub fn generate(
        params: &[(LmsParam, LmotsParam)],
        ids: &[[u8; ID_LEN]],
        seeds: &[&[u8]],
        parent_randomizers: &[&[u8]],
    ) -> Result<(Self, HssPublicKey), LmsError> {
        let l = params.len();
        if l == 0
            || l > MAX_HSS_LEVELS
            || ids.len() != l
            || seeds.len() != l
            || parent_randomizers.len() != l - 1
        {
            return Err(LmsError::InvalidFormat);
        }

        let mut tree: [Option<HssLevel>; MAX_HSS_LEVELS] = [const { None }; MAX_HSS_LEVELS];
        for i in 0..l {
            let (lms, lmots) = params[i];
            let (mut sk, pk) = LmsPrivateKey::generate(lms, lmots, ids[i], seeds[i])?;
            let mut child_sig_q = 0u32;
            let mut child_sig_c = [0u8; MAX_HASH_LEN];
            if i + 1 < l {
                let n = lmots.n();
                if parent_randomizers[i].len() != n {
                    return Err(LmsError::InvalidFormat);
                }
                // Reserve leaf 0 of parent level `i` to sign `pub[i + 1]`.
                let ticket = sk.reserve()?;
                child_sig_q = ticket.index();
                child_sig_c[..n].copy_from_slice(parent_randomizers[i]);
            }
            tree[i] = Some(HssLevel {
                sk,
                pk,
                child_sig_q,
                child_sig_c,
            });
        }

        let root_pk = tree[0].as_ref().unwrap().pk;
        let hss_pk = HssPublicKey {
            levels: l as u32,
            root_pk,
        };
        Ok((Self { levels: l, tree }, hss_pk))
    }

    /// Returns the HSS public key (`u32(L) || pub[0]`).
    pub fn public_key(&self) -> HssPublicKey {
        HssPublicKey {
            levels: self.levels as u32,
            root_pk: self.tree[0].as_ref().unwrap().pk,
        }
    }

    /// Number of levels `L`.
    pub const fn levels(&self) -> usize {
        self.levels
    }

    /// Encoded signature length produced by this HSS key.
    pub fn signature_len(&self) -> usize {
        let mut total = 4usize; // Nspk
        for i in 0..self.levels {
            let lvl = self.tree[i].as_ref().unwrap();
            total += lvl.pk.signature_len();
            if i + 1 < self.levels {
                let child = self.tree[i + 1].as_ref().unwrap();
                total += child.pk.encoded_len();
            }
        }
        total
    }

    /// Total remaining signatures across the entire hierarchy (saturates at `u64::MAX`).
    pub fn remaining(&self) -> u64 {
        let mut rem = 0u64;
        for slot in self.tree.iter().take(self.levels) {
            let lvl = slot.as_ref().unwrap();
            let cap = lvl.sk.lms_param().leaf_count() as u64;
            rem = rem
                .saturating_mul(cap)
                .saturating_add(lvl.sk.remaining() as u64);
        }
        rem
    }

    /// Signs `msg` with the next unused leaf of the HSS hierarchy (RFC 8554 Algorithm 8).
    ///
    /// - `msg_randomizer`: fresh `n`-byte randomizer `C` for the bottom-level signature.
    /// - `next_tree_entropy`: called whenever a lower-level tree is exhausted and regenerated.
    ///   Arguments are `(level_index, out_id, out_seed, out_parent_c)` where `out_seed` has
    ///   length `m` for `level_index` and `out_parent_c` has length `n` for `level_index - 1`.
    ///   Must fill all three buffers with fresh independent random bytes.
    pub fn sign<F>(
        &mut self,
        msg: &[u8],
        msg_randomizer: &[u8],
        mut next_tree_entropy: F,
        out: &mut [u8],
    ) -> Result<usize, LmsError>
    where
        F: FnMut(usize, &mut [u8; ID_LEN], &mut [u8], &mut [u8]),
    {
        let l = self.levels;
        let bottom_n = self.tree[l - 1].as_ref().unwrap().sk.lmots_param().n();
        if msg_randomizer.len() != bottom_n {
            return Err(LmsError::InvalidFormat);
        }
        let total_len = self.signature_len();
        if out.len() < total_len {
            return Err(LmsError::BufferTooSmall);
        }

        // Algorithm 8 step 1: find smallest `d` such that levels `d..L` are all exhausted.
        let mut d = l;
        while d > 0 && self.tree[d - 1].as_ref().unwrap().sk.is_exhausted() {
            d -= 1;
        }
        if d == 0 {
            return Err(LmsError::Exhausted);
        }

        // Regenerate any exhausted lower levels `d..L`, advancing each parent's leaf index.
        while d < l {
            let child_lms = self.tree[d].as_ref().unwrap().sk.lms_param();
            let child_lmots = self.tree[d].as_ref().unwrap().sk.lmots_param();
            let parent_n = self.tree[d - 1].as_ref().unwrap().sk.lmots_param().n();

            let mut new_id = [0u8; ID_LEN];
            let mut new_seed = [0u8; MAX_HASH_LEN];
            let mut parent_c = [0u8; MAX_HASH_LEN];
            next_tree_entropy(
                d,
                &mut new_id,
                &mut new_seed[..child_lms.m()],
                &mut parent_c[..parent_n],
            );

            let (new_sk, new_pk) = LmsPrivateKey::generate(
                child_lms,
                child_lmots,
                new_id,
                &new_seed[..child_lms.m()],
            )?;
            zeroize(&mut new_seed);

            // Advance parent `d - 1` by one leaf to bind it to `new_pk`.
            let parent = self.tree[d - 1].as_mut().unwrap();
            let parent_ticket = parent.sk.reserve()?;
            parent.child_sig_q = parent_ticket.index();
            parent.child_sig_c[..parent_n].copy_from_slice(&parent_c[..parent_n]);
            zeroize(&mut parent_c);

            self.tree[d] = Some(HssLevel {
                sk: new_sk,
                pk: new_pk,
                child_sig_q: 0,
                child_sig_c: [0u8; MAX_HASH_LEN],
            });
            d += 1;
        }

        // Reserve the bottom-level leaf BEFORE writing anything so state is always advanced.
        let bottom_ticket = self.tree[l - 1].as_mut().unwrap().sk.reserve()?;

        // Emit `u32(L - 1) || sig[0] || pub[1] || ... || sig[L - 2] || pub[L - 1] || sig[L - 1]`.
        let mut pos = 0usize;
        out[pos..pos + 4].copy_from_slice(&((l - 1) as u32).to_be_bytes());
        pos += 4;

        let mut pk_buf = [0u8; MAX_LMS_PUBLIC_KEY_LEN];
        for i in 0..l - 1 {
            let child_pk = self.tree[i + 1].as_ref().unwrap().pk;
            let pk_len = child_pk.encode(&mut pk_buf)?;

            let parent = self.tree[i].as_ref().unwrap();
            let n = parent.sk.lmots_param().n();
            let sig_len = parent.sk.sign_fixed_child_pk(
                parent.child_sig_q,
                &pk_buf[..pk_len],
                &parent.child_sig_c[..n],
                &mut out[pos..],
            )?;
            pos += sig_len;

            out[pos..pos + pk_len].copy_from_slice(&pk_buf[..pk_len]);
            pos += pk_len;
        }

        let final_len = bottom_ticket.sign(msg, msg_randomizer, &mut out[pos..])?;
        pos += final_len;
        Ok(pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firmware_constants_match_params() {
        assert_eq!(FIRMWARE_LMS_PARAM.public_key_len(), FIRMWARE_PUBLIC_KEY_LEN);
        assert_eq!(
            FIRMWARE_LMS_PARAM.signature_len(FIRMWARE_LMOTS_PARAM),
            FIRMWARE_SIGNATURE_LEN
        );
        assert_eq!(FIRMWARE_LMS_PARAM.leaf_count(), 32_768);
    }

    #[test]
    fn coef_matches_rfc8554_example() {
        // RFC 8554 §3.1.3: S = 0x1234 -> coef(S, 7, 1) == 0, coef(S, 6, 1) == 1.
        let s = [0x12u8, 0x34u8];
        assert_eq!(coef(&s, 7, 1), 0);
        assert_eq!(coef(&s, 6, 1), 1);
        assert_eq!(coef(&s, 0, 4), 1);
        assert_eq!(coef(&s, 1, 4), 2);
        assert_eq!(coef(&s, 2, 4), 3);
        assert_eq!(coef(&s, 3, 4), 4);
        assert_eq!(coef(&s, 0, 8), 0x12);
        assert_eq!(coef(&s, 1, 8), 0x34);
    }

    #[test]
    fn lms_sign_verify_exhaustion_and_state_roundtrip() {
        let id = [0x42u8; ID_LEN];
        let seed = [0x11u8; 32];
        let (mut sk, pk) =
            LmsPrivateKey::generate(LmsParam::Sha256M32H5, LmotsParam::Sha256N32W8, id, &seed)
                .unwrap();
        assert_eq!(sk.remaining(), 32);
        assert_eq!(sk.next_index(), 0);

        let mut pk_bytes = [0u8; MAX_LMS_PUBLIC_KEY_LEN];
        let pk_len = pk.encode(&mut pk_bytes).unwrap();
        assert_eq!(pk_len, 56);

        let mut sig = std::vec![0u8; pk.signature_len()];
        let mut c = [0u8; 32];
        for idx in 0..32u32 {
            c[0] = idx as u8;
            let msg = std::format!("message #{idx}");
            let ticket = sk.reserve().unwrap();
            assert_eq!(ticket.index(), idx);
            assert_eq!(sk.next_index(), idx + 1);

            // Persist and restore state mid-life to verify state encoding.
            let mut state = [0u8; MAX_LMS_STATE_LEN];
            let slen = sk.encode_state(&mut state).unwrap();
            sk = LmsPrivateKey::from_state(&state[..slen]).unwrap();
            assert_eq!(sk.next_index(), idx + 1);

            let n = ticket.sign(msg.as_bytes(), &c, &mut sig).unwrap();
            assert_eq!(n, pk.signature_len());
            verify_lms(&pk_bytes[..pk_len], msg.as_bytes(), &sig).unwrap();

            // Mutating the message or signature must fail verification.
            let mut bad_sig = sig.clone();
            bad_sig[12] ^= 0x01;
            assert!(verify_lms(&pk_bytes[..pk_len], msg.as_bytes(), &bad_sig).is_err());
            assert!(verify_lms(&pk_bytes[..pk_len], b"wrong message", &sig).is_err());
        }

        // Tree is now exhausted: both reserve() and sign() must refuse.
        assert!(sk.is_exhausted());
        assert_eq!(sk.remaining(), 0);
        assert_eq!(sk.reserve().unwrap_err(), LmsError::Exhausted);
        assert_eq!(
            sk.sign(b"one more", &c, &mut sig).unwrap_err(),
            LmsError::Exhausted
        );
    }

    #[test]
    fn hss_rollover_and_exhaustion() {
        // 2-level HSS with H5/W8 at both levels -> 32 * 32 = 1024 signatures.
        let params = [
            (LmsParam::Sha256M32H5, LmotsParam::Sha256N32W8),
            (LmsParam::Sha256M32H5, LmotsParam::Sha256N32W8),
        ];
        let ids = [[0x10u8; 16], [0x20u8; 16]];
        let seed0 = [0xAAu8; 32];
        let seed1 = [0xBBu8; 32];
        let pc0 = [0xCCu8; 32];
        let (mut hss, pk) =
            HssPrivateKey::generate(&params, &ids, &[&seed0, &seed1], &[&pc0]).unwrap();
        assert_eq!(hss.remaining(), 32 * 32);

        let mut pk_bytes = [0u8; MAX_HSS_PUBLIC_KEY_LEN];
        let pk_len = pk.encode(&mut pk_bytes).unwrap();
        let mut sig = std::vec![0u8; hss.signature_len()];

        // Sign 35 messages so level 1 exhausts at #32 and rolls over to a fresh child tree!
        let mut ctr = 1u8;
        for i in 0..35u32 {
            let msg = std::format!("hss msg {i}");
            let mut c = [0u8; 32];
            c[0] = i as u8;
            let len = hss
                .sign(
                    msg.as_bytes(),
                    &c,
                    |_lvl, id_out, seed_out, pc_out| {
                        id_out.fill(ctr);
                        seed_out.fill(ctr.wrapping_add(1));
                        pc_out.fill(ctr.wrapping_add(2));
                        ctr = ctr.wrapping_add(3);
                    },
                    &mut sig,
                )
                .unwrap();
            assert_eq!(len, sig.len());
            verify_hss(&pk_bytes[..pk_len], msg.as_bytes(), &sig).unwrap();
        }
        assert_eq!(hss.remaining(), 32 * 32 - 35);
    }
}

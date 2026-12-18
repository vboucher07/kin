//! Post-quantum DHT records (docs/milestone-5.5.md §2.7, step 9b.4): a destination's
//! [`KIND_PQ_DEST`] and an area's [`KIND_PQ_AREA`], both signed with Ed25519 **and** ML-DSA-65 by
//! the key they speak for. A record is valid only if both signatures are.
//!
//! ```text
//! pq-dest  [version 2][ed25519 pk 32][name hash 8][ml-kem ek 1184][ml-dsa vk 1952]
//!          [area ID 8][area hash 32][chain slot u32 LE][chain token 32]
//!          [issued u64 LE][expires u64 LE][ed25519 sig 64][ml-dsa sig 3309]
//! pq-area  [version 1][ed25519 area pk 32][ml-dsa vk 1952][issued u64 LE][expires u64 LE]
//!          [count 1][count × boundary pk 32][ed25519 sig 64][ml-dsa sig 3309]      count 1..=32
//! ```
//!
//! Both signatures cover `domain ‖ every byte before them`; the ML-DSA context is the domain.
//!
//! - **pq-dest** is stored under the destination's **version-2 address**, which hashes its
//!   Ed25519 key, its post-quantum ID (the ML-KEM key and the ML-DSA key's hash) and its name:
//!   only the destination can make one, and a quantum computer that forges Ed25519 still can't.
//!   It says which area the destination is in and, with the **area hash**
//!   ([`area_hash`] of the area's Ed25519 and ML-DSA keys; all zeros if the area has no pq-area
//!   record), which keys own it: 32 bytes, where the 8-byte area ID alone would be a 64-bit
//!   target for Grover.
//! - **pq-area** is stored under [`pq_area_key`] of the area hash, so it is bound to its key
//!   the same way. The area key lists its boundaries (the nodes whose certificates it signs).
//!
//! - The **chain checkpoint** (version 2) is a released slot of the destination's announce hash
//!   chain and its token ([`crate::chain`]); all zeros: no chain. A resolver checks the
//!   locator's announce against it, so even a first contact can't be given a forged sequence.
//!
//! A boundary resolving a destination checks its locator against both
//! (`dht::pq::check_locator`): same area, every entry's certificate from the listed area key and for a
//! listed boundary. `issued` orders the versions of a record (the highest wins).

use alloc::vec::Vec;

use kin_crypto::blake2s::Blake2s;

use crate::area::AreaId;
use crate::identity::{Address, NameHash, PqId, PublicKey};
use crate::wire::packet::{KEY_LEN, SIGNATURE_LEN};
use crate::wire::{Error, Reader};

/// A record issued more than this far in the future (unix seconds) is invalid.
pub const MAX_CLOCK_SKEW_S: u64 = 3600;

/// Record kind: a destination's post-quantum record (key = its version-2 address).
pub const KIND_PQ_DEST: u8 = 2;
/// Record kind: an area's post-quantum certificate (key = [`pq_area_key`] of its area hash).
pub const KIND_PQ_AREA: u8 = 3;
/// Format version of pq-area records.
pub const VERSION: u8 = 1;
/// Format version of pq-dest records (2: with the chain checkpoint).
pub const DEST_VERSION: u8 = 2;
/// ML-KEM-768 encapsulation key length.
pub const EK_LEN: usize = 1184;
/// ML-DSA-65 verifying key length.
pub const VK_LEN: usize = 1952;
/// ML-DSA-65 signature length.
pub const DSA_SIG_LEN: usize = 3309;
/// Most boundaries listed in a pq-area record.
pub const MAX_BOUNDARIES: usize = 32;
/// Domain of the pq-dest signatures (and the ML-DSA context).
pub const DEST_DOMAIN: &[u8] = b"kin/pq-dest/1";
/// Domain of the pq-area signatures (and the ML-DSA context).
pub const AREA_DOMAIN: &[u8] = b"kin/pq-area/1";
/// Domain of [`area_hash`].
pub const AREA_HASH_DOMAIN: &[u8] = b"kin/pq-area-keys/1";
/// Domain of [`pq_area_key`].
pub const AREA_KEY_DOMAIN: &[u8] = b"kin/pq-area-key";

const DEST_SIGNED: usize = 1 + KEY_LEN + 8 + EK_LEN + VK_LEN + 8 + 32 + 4 + 32 + 8 + 8;
/// Length of a pq-dest record.
pub const DEST_LEN: usize = DEST_SIGNED + SIGNATURE_LEN + DSA_SIG_LEN;
const AREA_FIXED: usize = 1 + KEY_LEN + VK_LEN + 8 + 8 + 1;
/// Length of a pq-area record listing `n` boundaries.
pub const fn area_len(n: usize) -> usize {
    AREA_FIXED + n * KEY_LEN + SIGNATURE_LEN + DSA_SIG_LEN
}

/// `BLAKE2s("kin/pq-area-keys/1" ‖ area Ed25519 key ‖ area ML-DSA key)`: the area's keys
/// in 32 bytes, as a pq-dest names them.
pub fn area_hash(area_key: &PublicKey, area_vk: &[u8]) -> [u8; 32] {
    let mut h = Blake2s::new(32);
    h.update(AREA_HASH_DOMAIN);
    h.update(&area_key.0);
    h.update(area_vk);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// `BLAKE2s("kin/pq-area-key" ‖ area hash)[0..16]`: the DHT key of a pq-area record.
pub fn pq_area_key(area_hash: &[u8; 32]) -> [u8; 16] {
    let mut h = Blake2s::new(32);
    h.update(AREA_KEY_DOMAIN);
    h.update(area_hash);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    let mut k = [0u8; 16];
    k.copy_from_slice(&out[..16]);
    k
}

/// A pq-dest record split into its fields, not verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DestRef<'a> {
    /// The destination's Ed25519 key.
    pub public_key: PublicKey,
    /// Its name hash.
    pub name_hash: NameHash,
    /// Its ML-KEM-768 key.
    pub ek: &'a [u8; EK_LEN],
    /// Its ML-DSA-65 key.
    pub vk: &'a [u8; VK_LEN],
    /// The area it is in.
    pub area: AreaId,
    /// [`area_hash`] of that area's keys; all zeros: the area has no pq-area record.
    pub area_hash: [u8; 32],
    /// A released slot of the destination's announce chain and its token; `None` (all zeros
    /// on the wire): no chain.
    pub checkpoint: Option<(u32, [u8; 32])>,
    /// Unix seconds; orders versions.
    pub issued: u64,
    /// Unix seconds.
    pub expires: u64,
    /// The bytes both signatures cover (after the domain).
    pub signed: &'a [u8],
    /// Ed25519 signature.
    pub ed_sig: &'a [u8; SIGNATURE_LEN],
    /// ML-DSA-65 signature.
    pub dsa_sig: &'a [u8; DSA_SIG_LEN],
}

impl DestRef<'_> {
    /// The post-quantum ID the record's keys hash to.
    pub fn pq_id(&self) -> PqId {
        PqId::of(self.ek, &PqId::dsa_hash(self.vk))
    }

    /// The version-2 address the record is for.
    pub fn address(&self) -> Address {
        Address::derive_v2(&self.public_key, &self.pq_id(), &self.name_hash)
    }
}

/// Splits a pq-dest record. Errors: [`Error::UnexpectedEnd`], [`Error::Malformed`] (trailing
/// bytes), [`Error::UnsupportedVersion`].
pub fn parse_dest(rec: &[u8]) -> Result<DestRef<'_>, Error> {
    let mut r = Reader::new(rec);
    if r.u8()? != DEST_VERSION {
        return Err(Error::UnsupportedVersion);
    }
    let public_key = PublicKey(*r.array()?);
    let name_hash = NameHash(*r.array()?);
    let ek = r.array()?;
    let vk = r.array()?;
    let area = AreaId(*r.array()?);
    let area_hash = *r.array()?;
    let slot = u32::from_le_bytes(*r.array()?);
    let token: [u8; 32] = *r.array()?;
    let issued = r.u64_le()?;
    let expires = r.u64_le()?;
    let ed_sig = r.array()?;
    let dsa_sig = r.array()?;
    if !r.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(DestRef {
        public_key,
        name_hash,
        ek,
        vk,
        area,
        area_hash,
        checkpoint: (slot != 0 || token != [0; 32]).then_some((slot, token)),
        issued,
        expires,
        signed: &rec[..DEST_SIGNED],
        ed_sig,
        dsa_sig,
    })
}

/// A pq-area record split into its fields, not verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AreaRef<'a> {
    /// The area's Ed25519 key (the one its certificates are signed with).
    pub area_key: PublicKey,
    /// The area's ML-DSA-65 key.
    pub vk: &'a [u8; VK_LEN],
    /// Unix seconds; orders versions.
    pub issued: u64,
    /// Unix seconds.
    pub expires: u64,
    /// The boundaries' keys, 1..=[`MAX_BOUNDARIES`].
    pub boundaries: Vec<PublicKey>,
    /// The bytes both signatures cover (after the domain).
    pub signed: &'a [u8],
    /// Ed25519 signature.
    pub ed_sig: &'a [u8; SIGNATURE_LEN],
    /// ML-DSA-65 signature.
    pub dsa_sig: &'a [u8; DSA_SIG_LEN],
}

impl AreaRef<'_> {
    /// [`area_hash`] of the record's keys.
    pub fn area_hash(&self) -> [u8; 32] {
        area_hash(&self.area_key, self.vk)
    }
}

/// Splits a pq-area record. Errors: [`Error::UnexpectedEnd`], [`Error::Malformed`] (no
/// boundaries, more than [`MAX_BOUNDARIES`], trailing bytes), [`Error::UnsupportedVersion`].
pub fn parse_area(rec: &[u8]) -> Result<AreaRef<'_>, Error> {
    let mut r = Reader::new(rec);
    if r.u8()? != VERSION {
        return Err(Error::UnsupportedVersion);
    }
    let area_key = PublicKey(*r.array()?);
    let vk = r.array()?;
    let issued = r.u64_le()?;
    let expires = r.u64_le()?;
    let n = usize::from(r.u8()?);
    if n == 0 || n > MAX_BOUNDARIES {
        return Err(Error::Malformed);
    }
    let mut boundaries = Vec::with_capacity(n);
    for _ in 0..n {
        boundaries.push(PublicKey(*r.array()?));
    }
    let signed_len = AREA_FIXED + n * KEY_LEN;
    let ed_sig = r.array()?;
    let dsa_sig = r.array()?;
    if !r.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(AreaRef {
        area_key,
        vk,
        issued,
        expires,
        boundaries,
        signed: &rec[..signed_len],
        ed_sig,
        dsa_sig,
    })
}

#[cfg(feature = "pq")]
fn domain_msg(domain: &[u8], signed: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(domain.len() + signed.len());
    m.extend_from_slice(domain);
    m.extend_from_slice(signed);
    m
}

#[cfg(feature = "pq")]
fn verify_both(
    domain: &[u8],
    signed: &[u8],
    key: &PublicKey,
    vk: &[u8; VK_LEN],
    ed_sig: &[u8; SIGNATURE_LEN],
    dsa_sig: &[u8; DSA_SIG_LEN],
) -> bool {
    use kin_crypto::ml_dsa::dsa65::VerifyingKey;
    let m = domain_msg(domain, signed);
    key.verify(&m, ed_sig)
        && VerifyingKey::from_bytes(*vk)
            .verify(&m, domain, dsa_sig)
            .is_ok()
}

#[cfg(not(feature = "pq"))]
fn verify_both(
    _domain: &[u8],
    _signed: &[u8],
    _key: &PublicKey,
    _vk: &[u8; VK_LEN],
    _ed_sig: &[u8; SIGNATURE_LEN],
    _dsa_sig: &[u8; DSA_SIG_LEN],
) -> bool {
    false // No ML-DSA in this build: nothing post-quantum verifies.
}

fn fresh(issued: u64, expires: u64, unix_now: u64) -> bool {
    expires > unix_now && issued <= unix_now.saturating_add(MAX_CLOCK_SKEW_S) && issued < expires
}

/// Checks a pq-dest stored under `key` at `unix_now`: both signatures, the record's version-2
/// address is `key`, issued no later than [`MAX_CLOCK_SKEW_S`] ahead, not expired. Builds
/// without `pq` refuse every one.
pub fn verify_dest<'r>(key: &[u8; 16], rec: &'r [u8], unix_now: u64) -> Option<DestRef<'r>> {
    let d = parse_dest(rec).ok()?;
    (fresh(d.issued, d.expires, unix_now)
        && d.address().0 == *key
        && verify_both(
            DEST_DOMAIN,
            d.signed,
            &d.public_key,
            d.vk,
            d.ed_sig,
            d.dsa_sig,
        ))
    .then_some(d)
}

/// Checks a pq-area stored under `key` at `unix_now`: both signatures, `key` is
/// [`pq_area_key`] of its keys, no boundary twice, issued no later than [`MAX_CLOCK_SKEW_S`]
/// ahead, not expired. Builds without `pq` refuse every one.
pub fn verify_area<'r>(key: &[u8; 16], rec: &'r [u8], unix_now: u64) -> Option<AreaRef<'r>> {
    let a = parse_area(rec).ok()?;
    let dup = a
        .boundaries
        .iter()
        .enumerate()
        .any(|(i, b)| a.boundaries[..i].contains(b));
    (!dup
        && fresh(a.issued, a.expires, unix_now)
        && pq_area_key(&a.area_hash()) == *key
        && verify_both(
            AREA_DOMAIN,
            a.signed,
            &a.area_key,
            a.vk,
            a.ed_sig,
            a.dsa_sig,
        ))
    .then_some(a)
}

/// What a resolver keeps of a verified pq-dest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DestFacts {
    /// The area the destination says it is in.
    pub area: AreaId,
    /// Its area's keys, or `None` if the area has no pq-area record.
    pub area_hash: Option<[u8; 32]>,
    /// The destination's post-quantum ID.
    pub pq_id: PqId,
    /// Its announce chain's checkpoint ([`DestRef::checkpoint`]).
    pub checkpoint: Option<(u32, [u8; 32])>,
    /// Unix seconds.
    pub expires: u64,
}

impl From<&DestRef<'_>> for DestFacts {
    fn from(d: &DestRef<'_>) -> Self {
        DestFacts {
            area: d.area,
            area_hash: (d.area_hash != [0; 32]).then_some(d.area_hash),
            pq_id: d.pq_id(),
            checkpoint: d.checkpoint,
            expires: d.expires,
        }
    }
}

/// What a resolver keeps of a verified pq-area.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AreaFacts {
    /// The area's Ed25519 key.
    pub area_key: PublicKey,
    /// Its boundaries.
    pub boundaries: Vec<PublicKey>,
    /// Unix seconds.
    pub expires: u64,
}

impl From<&AreaRef<'_>> for AreaFacts {
    fn from(a: &AreaRef<'_>) -> Self {
        AreaFacts {
            area_key: a.area_key,
            boundaries: a.boundaries.clone(),
            expires: a.expires,
        }
    }
}

/// Builds a pq-dest for `id` (its version-2 address under `name_hash`) in `area`, whose keys
/// hash to `area_hash` (`None`: the area has no pq-area record), with its announce chain's
/// `checkpoint` (a released slot and its token; `None`: no chain).
#[cfg(feature = "pq")]
#[allow(clippy::too_many_arguments)]
pub fn build_dest(
    id: &crate::identity::Identity,
    name_hash: &NameHash,
    area: &AreaId,
    area_hash: Option<&[u8; 32]>,
    checkpoint: Option<(u32, [u8; 32])>,
    issued: u64,
    expires: u64,
) -> Vec<u8> {
    let (ek, _dk) = id.ml_kem_keypair();
    let (vk, sk) = id.ml_dsa_keypair();
    let mut b = Vec::with_capacity(DEST_LEN);
    b.push(DEST_VERSION);
    b.extend_from_slice(&id.public_key().0);
    b.extend_from_slice(&name_hash.0);
    b.extend_from_slice(ek.as_bytes());
    b.extend_from_slice(vk.as_bytes());
    b.extend_from_slice(&area.0);
    b.extend_from_slice(area_hash.unwrap_or(&[0; 32]));
    let (slot, token) = checkpoint.unwrap_or_default();
    b.extend_from_slice(&slot.to_le_bytes());
    b.extend_from_slice(&token);
    b.extend_from_slice(&issued.to_le_bytes());
    b.extend_from_slice(&expires.to_le_bytes());
    sign_both(DEST_DOMAIN, b, id, &sk)
}

/// Builds a pq-area for the area key `area` listing `boundaries` (1..=[`MAX_BOUNDARIES`]).
#[cfg(feature = "pq")]
pub fn build_area(
    area: &crate::identity::Identity,
    boundaries: &[PublicKey],
    issued: u64,
    expires: u64,
) -> Option<Vec<u8>> {
    if boundaries.is_empty() || boundaries.len() > MAX_BOUNDARIES {
        return None;
    }
    let (vk, sk) = area.ml_dsa_keypair();
    let mut b = Vec::with_capacity(area_len(boundaries.len()));
    b.push(VERSION);
    b.extend_from_slice(&area.public_key().0);
    b.extend_from_slice(vk.as_bytes());
    b.extend_from_slice(&issued.to_le_bytes());
    b.extend_from_slice(&expires.to_le_bytes());
    b.push(boundaries.len() as u8);
    for k in boundaries {
        b.extend_from_slice(&k.0);
    }
    Some(sign_both(AREA_DOMAIN, b, area, &sk))
}

/// The area hash of the area key `area` ([`area_hash`] of its Ed25519 and ML-DSA keys).
#[cfg(feature = "pq")]
pub fn area_hash_of(area: &crate::identity::Identity) -> [u8; 32] {
    let (vk, _sk) = area.ml_dsa_keypair();
    area_hash(&area.public_key(), vk.as_bytes())
}

#[cfg(feature = "pq")]
fn sign_both(
    domain: &[u8],
    mut b: Vec<u8>,
    id: &crate::identity::Identity,
    sk: &kin_crypto::ml_dsa::dsa65::SigningKey,
) -> Vec<u8> {
    let m = domain_msg(domain, &b);
    let ed = id.sign(&m);
    // Deterministic: the record is signed again only when its contents change.
    let dsa = sk
        .sign_deterministic(&m, domain)
        .unwrap_or_else(|_| unreachable!("the context is short"));
    b.extend_from_slice(&ed);
    b.extend_from_slice(&dsa);
    b
}

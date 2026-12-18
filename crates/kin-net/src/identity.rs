//! Identities (Ed25519 key, X25519 derived) and destinations/addresses (docs/milestone-1.md §3).
//!
//! An [`Identity`] owns the Ed25519 signing key. A [`Destination`] is an identity's public key
//! plus an application [`NameHash`]; its [`Address`] is a hash of both, so anyone holding
//! `(public key, name hash)` can recompute and check it (addresses are self-certifying).

use core::fmt;

use kin_crypto::blake2s::Blake2s;
use kin_crypto::ed25519::{self, SigningKey};

use crate::rng::Rng;

/// Length of a [`NameHash`] in bytes.
pub const NAME_HASH_LEN: usize = 8;
/// Length of an [`Address`] in bytes.
pub const ADDRESS_LEN: usize = 16;

/// Domain separator for name hashes.
const NAME_DOMAIN: &[u8] = b"kin/name";
/// Domain separator for addresses.
const DEST_DOMAIN: &[u8] = b"kin/dest";
/// Domain separator for version-2 addresses (docs/milestone-5.5.md §2.7, `m55-pq-auth`).
const DEST_V2_DOMAIN: &[u8] = b"kin/dest/2";
/// Domain separator for the post-quantum identity commitment ([`PqId`]).
const PQ_ID_DOMAIN: &[u8] = b"kin/pq-id/1";
/// Domain separator for the hash of the ML-DSA-65 verifying key inside a [`PqId`].
const DSA_HASH_DOMAIN: &[u8] = b"kin/dsa-hash/1";
/// Domain separator for deterministic ML-DSA-65 key derivation from the identity seed.
#[cfg(feature = "pq")]
const MLDSA_SEED_DOMAIN: &[u8] = b"kin/mldsa65-v1";
/// Domain separator for deterministic ML-KEM-768 key derivation from the identity seed.
#[cfg(feature = "pq")]
const MLKEM_SEED_DOMAIN: &[u8] = b"kin/mlkem768-v1";
/// Domain separator for signed ML-KEM-768 key records (docs/milestone-5.5.md §2.2, §2.7).
#[cfg(feature = "pq")]
pub(crate) const KEM_RECORD_DOMAIN: &[u8] = b"kin/kem/1";
/// Length of the signed part of a KEM record after the domain: `pk ‖ ek ‖ dsa_hash`.
#[cfg(feature = "pq")]
const KEM_RECORD_MSG_LEN: usize =
    KEM_RECORD_DOMAIN.len() + 32 + kin_crypto::ml_kem::EK_LEN + PQ_ID_LEN;

/// Length of a [`PqId`] and of the ML-DSA key hash it commits to.
pub const PQ_ID_LEN: usize = 32;

/// An identity's post-quantum keys, committed to as one 32-byte value (docs/milestone-5.5.md
/// §2.7, `m55-pq-auth`): `BLAKE2s("kin/pq-id/1" ‖ ml_kem_ek ‖ dsa_hash)`, where
/// `dsa_hash = BLAKE2s("kin/dsa-hash/1" ‖ ml_dsa65_vk)`.
///
/// A version-2 address hashes it ([`Address::derive_v2`]), so the post-quantum keys are tied
/// to the address by a hash, not by an Ed25519 signature a quantum computer could forge.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct PqId(pub [u8; PQ_ID_LEN]);

impl PqId {
    /// Commits to an ML-KEM-768 encapsulation key and the hash of an ML-DSA-65 verifying key.
    pub fn of(ml_kem_ek: &[u8], dsa_hash: &[u8; PQ_ID_LEN]) -> PqId {
        let mut h = Blake2s::new(32);
        h.update(PQ_ID_DOMAIN);
        h.update(ml_kem_ek);
        h.update(dsa_hash);
        let mut out = [0u8; PQ_ID_LEN];
        h.finalize(&mut out);
        PqId(out)
    }

    /// The hash of an ML-DSA-65 verifying key that [`PqId::of`] takes.
    pub fn dsa_hash(ml_dsa_vk: &[u8]) -> [u8; PQ_ID_LEN] {
        let mut h = Blake2s::new(32);
        h.update(DSA_HASH_DOMAIN);
        h.update(ml_dsa_vk);
        let mut out = [0u8; PQ_ID_LEN];
        h.finalize(&mut out);
        out
    }

    /// Parses 64 hex digits (either case), as [`fmt::Display`] writes them.
    pub fn from_hex(s: &str) -> Option<PqId> {
        let b = s.as_bytes();
        if b.len() != PQ_ID_LEN * 2 {
            return None;
        }
        let mut a = [0u8; PQ_ID_LEN];
        for (i, byte) in a.iter_mut().enumerate() {
            *byte = (nibble(b[2 * i])? << 4) | nibble(b[2 * i + 1])?;
        }
        Some(PqId(a))
    }
}

impl fmt::Display for PqId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// An identity: an Ed25519 key pair. The X25519 key used by the handshake is derived from it.
///
/// `Debug` shows only the public key. Secrets are zeroized on drop by [`SigningKey`].
pub struct Identity {
    key: SigningKey,
}

impl Identity {
    /// Builds an identity from a 32-byte secret seed (the seed-file contents).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Identity {
            key: SigningKey::from_seed(seed),
        }
    }

    /// Generates a fresh identity from `rng`; returns it with the seed to store.
    pub fn generate(rng: &mut impl Rng) -> (Identity, [u8; 32]) {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        (Identity::from_seed(&seed), seed)
    }

    /// The public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.key.public_key())
    }

    /// Signs `msg` (Ed25519).
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.key.sign(msg)
    }

    /// The X25519 secret derived from this identity, for the Noise handshake.
    pub fn x25519_secret(&self) -> [u8; 32] {
        self.key.to_x25519_secret()
    }

    /// Derives this identity's deterministic ML-KEM-768 keypair (FIPS 203, docs/milestone-5.5.md
    /// §2.2).
    #[cfg(feature = "pq")]
    pub fn ml_kem_keypair(
        &self,
    ) -> (
        kin_crypto::ml_kem::EncapsulationKey,
        kin_crypto::ml_kem::DecapsulationKey,
    ) {
        let mut seed = [0u8; kin_crypto::ml_kem::SEED_LEN];
        self.key.derive_subkey(MLKEM_SEED_DOMAIN, &mut seed);
        let pair = kin_crypto::ml_kem::keygen_from_seed(&seed);
        kin_crypto::util::zeroize(&mut seed);
        pair
    }

    /// Derives this identity's deterministic ML-DSA-65 key pair (FIPS 204), the key its
    /// post-quantum records are signed with (docs/milestone-5.5.md §2.7).
    #[cfg(feature = "pq")]
    pub fn ml_dsa_keypair(
        &self,
    ) -> (
        kin_crypto::ml_dsa::dsa65::VerifyingKey,
        kin_crypto::ml_dsa::dsa65::SigningKey,
    ) {
        let mut seed = [0u8; kin_crypto::ml_dsa::SEED_LEN];
        self.key.derive_subkey(MLDSA_SEED_DOMAIN, &mut seed);
        let pair = kin_crypto::ml_dsa::dsa65::keygen(&seed);
        kin_crypto::util::zeroize(&mut seed);
        pair
    }

    /// The key of this identity's announce hash chains ([`crate::chain`]), derived from the
    /// seed so a restarted node rebuilds the same chains.
    #[cfg(feature = "pq")]
    pub fn chain_key(&self) -> [u8; 32] {
        let mut k = [0u8; 32];
        self.key.derive_subkey(crate::chain::KEY_DOMAIN, &mut k);
        k
    }

    /// The hash of this identity's ML-DSA-65 verifying key ([`PqId::dsa_hash`]).
    #[cfg(feature = "pq")]
    pub fn dsa_hash(&self) -> [u8; PQ_ID_LEN] {
        let (vk, _sk) = self.ml_dsa_keypair();
        PqId::dsa_hash(vk.as_bytes())
    }

    /// This identity's post-quantum ID ([`PqId::of`] its ML-KEM-768 key and [`Self::dsa_hash`]):
    /// what its version-2 addresses hash. Derives both post-quantum key pairs, so call it once.
    #[cfg(feature = "pq")]
    pub fn pq_id(&self) -> PqId {
        let (ek, _dk) = self.ml_kem_keypair();
        PqId::of(ek.as_bytes(), &self.dsa_hash())
    }

    /// Signs `ek` as this identity's ML-KEM-768 key record
    /// (`"kin/kem/1" ‖ pk ‖ ek ‖ dsa_hash`).
    #[cfg(feature = "pq")]
    pub fn sign_kem_record(
        &self,
        ek: &kin_crypto::ml_kem::EncapsulationKey,
        dsa_hash: &[u8; PQ_ID_LEN],
    ) -> [u8; 64] {
        let msg = kem_record_msg(&self.public_key().0, ek.as_bytes(), dsa_hash);
        self.sign(&msg)
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("public_key", &self.public_key())
            .finish_non_exhaustive()
    }
}

/// An Ed25519 public key (32 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct PublicKey(pub [u8; 32]);

impl PublicKey {
    /// The matching X25519 public key, or `None` if this isn't a valid curve point.
    pub fn x25519(&self) -> Option<[u8; 32]> {
        ed25519::public_key_to_x25519(&self.0)
    }

    /// Checks an Ed25519 signature over `msg`.
    pub fn verify(&self, msg: &[u8], sig: &[u8; 64]) -> bool {
        ed25519::verify(&self.0, msg, sig)
    }

    /// Checks a signed ML-KEM-768 key record (`"kin/kem/1" ‖ pk ‖ ek ‖ dsa_hash`) against
    /// this key.
    #[cfg(feature = "pq")]
    pub fn verify_kem_record(
        &self,
        ek_bytes: &[u8; kin_crypto::ml_kem::EK_LEN],
        dsa_hash: &[u8; PQ_ID_LEN],
        sig: &[u8; 64],
    ) -> bool {
        let msg = kem_record_msg(&self.0, ek_bytes, dsa_hash);
        self.verify(&msg, sig)
    }
}

#[cfg(feature = "pq")]
fn kem_record_msg(
    pk: &[u8; 32],
    ek: &[u8; kin_crypto::ml_kem::EK_LEN],
    dsa_hash: &[u8; PQ_ID_LEN],
) -> [u8; KEM_RECORD_MSG_LEN] {
    let mut msg = [0u8; KEM_RECORD_MSG_LEN];
    let d = KEM_RECORD_DOMAIN.len();
    let pk_end = d + 32;
    let ek_end = pk_end + kin_crypto::ml_kem::EK_LEN;
    msg[..d].copy_from_slice(KEM_RECORD_DOMAIN);
    msg[d..pk_end].copy_from_slice(pk);
    msg[pk_end..ek_end].copy_from_slice(ek);
    msg[ek_end..].copy_from_slice(dsa_hash);
    msg
}

/// `BLAKE2s("kin/name" ‖ app_name)[..8]`: identifies an application name.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct NameHash(pub [u8; NAME_HASH_LEN]);

impl NameHash {
    /// Hashes an application name such as `"kin.files"`.
    pub fn of(app_name: &str) -> NameHash {
        let mut h = Blake2s::new(32);
        h.update(NAME_DOMAIN);
        h.update(app_name.as_bytes());
        let mut out = [0u8; 32];
        h.finalize(&mut out);
        let mut n = [0u8; NAME_HASH_LEN];
        n.copy_from_slice(&out[..NAME_HASH_LEN]);
        NameHash(n)
    }
}

/// A 16-byte destination address, `BLAKE2s("kin/dest" ‖ pk ‖ name_hash)[..16]`.
/// `Display` prints lowercase hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Address(pub [u8; ADDRESS_LEN]);

impl Address {
    /// Derives the address of the destination `(public_key, name_hash)`.
    pub fn derive(public_key: &PublicKey, name_hash: &NameHash) -> Address {
        let mut h = Blake2s::new(32);
        h.update(DEST_DOMAIN);
        h.update(&public_key.0);
        h.update(&name_hash.0);
        let mut out = [0u8; 32];
        h.finalize(&mut out);
        let mut a = [0u8; ADDRESS_LEN];
        a.copy_from_slice(&out[..ADDRESS_LEN]);
        Address(a)
    }

    /// Derives the version-2 address of `(public_key, pq_id, name_hash)`:
    /// `BLAKE2s("kin/dest/2" ‖ pk ‖ pq_id ‖ name_hash)[..16]` (docs/milestone-5.5.md §2.7).
    pub fn derive_v2(public_key: &PublicKey, pq_id: &PqId, name_hash: &NameHash) -> Address {
        let mut h = Blake2s::new(32);
        h.update(DEST_V2_DOMAIN);
        h.update(&public_key.0);
        h.update(&pq_id.0);
        h.update(&name_hash.0);
        let mut out = [0u8; 32];
        h.finalize(&mut out);
        let mut a = [0u8; ADDRESS_LEN];
        a.copy_from_slice(&out[..ADDRESS_LEN]);
        Address(a)
    }

    /// [`Address::derive`] without a post-quantum ID, [`Address::derive_v2`] with one.
    pub fn derive_any(
        public_key: &PublicKey,
        pq_id: Option<&PqId>,
        name_hash: &NameHash,
    ) -> Address {
        match pq_id {
            Some(id) => Address::derive_v2(public_key, id, name_hash),
            None => Address::derive(public_key, name_hash),
        }
    }

    /// Parses 32 hex digits (either case). `None` on wrong length or a non-hex character.
    pub fn from_hex(s: &str) -> Option<Address> {
        let b = s.as_bytes();
        if b.len() != ADDRESS_LEN * 2 {
            return None;
        }
        let mut a = [0u8; ADDRESS_LEN];
        for (i, byte) in a.iter_mut().enumerate() {
            *byte = (nibble(b[2 * i])? << 4) | nibble(b[2 * i + 1])?;
        }
        Some(Address(a))
    }
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// A destination: an identity's public key hosting an application name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Destination {
    /// The hosting identity's public key.
    pub identity_public: PublicKey,
    /// The application name hash.
    pub name_hash: NameHash,
    /// `Address::derive(identity_public, name_hash)`.
    pub address: Address,
}

impl Destination {
    /// Builds a destination, deriving its address.
    pub fn new(identity_public: PublicKey, name_hash: NameHash) -> Destination {
        Destination {
            identity_public,
            name_hash,
            address: Address::derive(&identity_public, &name_hash),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CountRng(u8);
    impl Rng for CountRng {
        fn fill_bytes(&mut self, buf: &mut [u8]) {
            for b in buf {
                self.0 = self.0.wrapping_add(1);
                *b = self.0;
            }
        }
    }

    #[test]
    fn derivation_is_deterministic_and_distinct() {
        let id = Identity::from_seed(&[7; 32]);
        let n = NameHash::of("kin.files");
        assert_eq!(NameHash::of("kin.files"), n);
        assert_ne!(NameHash::of("kin.chat"), n);
        let a = Address::derive(&id.public_key(), &n);
        assert_eq!(a, Address::derive(&id.public_key(), &n));
        let other = Identity::from_seed(&[8; 32]);
        assert_ne!(a, Address::derive(&other.public_key(), &n));
        assert_eq!(Destination::new(id.public_key(), n).address, a);
    }

    #[test]
    fn known_answer() {
        let id = Identity::from_seed(&[0x42; 32]);
        let n = NameHash::of("kin.files");
        let a = Address::derive(&id.public_key(), &n);
        let mut s = HexBuf::default();
        use core::fmt::Write;
        write!(s, "{a}").unwrap();
        assert_eq!(s.as_str(), "038e0b2d651b782bf9d8b38ff4d756be");
        assert_eq!(n.0, [202, 157, 8, 97, 77, 126, 67, 158]);
    }

    struct HexBuf {
        b: [u8; 512],
        n: usize,
    }
    impl core::fmt::Write for HexBuf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            self.b[self.n..self.n + s.len()].copy_from_slice(s.as_bytes());
            self.n += s.len();
            Ok(())
        }
    }
    impl HexBuf {
        fn default() -> Self {
            HexBuf { b: [0; 512], n: 0 }
        }
        fn as_str(&self) -> &str {
            core::str::from_utf8(&self.b[..self.n]).unwrap()
        }
    }

    #[test]
    fn hex_round_trip() {
        let a = Address([0xab; 16]);
        let mut s = HexBuf::default();
        use core::fmt::Write;
        write!(s, "{a}").unwrap();
        assert_eq!(s.as_str(), "abababababababababababababababab");
        assert_eq!(Address::from_hex(s.as_str()), Some(a));
        assert_eq!(
            Address::from_hex("ABABABABABABABABABABABABABABABAB"),
            Some(a)
        );
        assert_eq!(Address::from_hex("abab"), None);
        assert_eq!(Address::from_hex("zbababababababababababababababab"), None);
    }

    #[test]
    fn sign_verify_round_trip() {
        let (id, seed) = Identity::generate(&mut CountRng(0));
        assert_eq!(Identity::from_seed(&seed).public_key(), id.public_key());
        let sig = id.sign(b"hello");
        assert!(id.public_key().verify(b"hello", &sig));
        assert!(!id.public_key().verify(b"hellp", &sig));
        assert!(id.public_key().x25519().is_some());
        assert_eq!(id.x25519_secret().len(), 32);
    }

    #[test]
    fn debug_hides_secret() {
        use core::fmt::Write;
        let id = Identity::from_seed(&[0x42; 32]);
        let mut s = HexBuf::default();
        write!(s, "{id:?}").unwrap();
        assert!(s.as_str().starts_with("Identity"));
        assert!(
            !s.as_str()
                .contains("66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66, 66")
        );
    }
}

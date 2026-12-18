//! Areas (docs/milestone-5.md §2): area IDs, area certificates and the `kin.area` announce.
//!
//! An **area** is owned by an Ed25519 *area key*; its ID is
//! `BLAKE2s("kin/area" ‖ area public key)[..8]`. A **boundary** node holds an
//! [`AreaCert`] signed by the area key, and announces the well-known destination
//! [`AREA_APP_NAME`] inside its area and on the backbone with app data
//! `[certificate 132][flags 1][location grant 108, if flagged][area hash 32, if flagged]
//! [IP contact hint 0..=19]` ([`AreaInfo`]). That announce is
//! *global* and carries the area ID in its signed part, so it must name the certificate's area.
//!
//! Endpoints learn their area ID from it; backbone relays keep one route per area from it.
//! Checking one costs two Ed25519 verifications (the announce and the certificate).

use core::fmt;

use kin_crypto::blake2s::Blake2s;

use crate::announce::VerifiedAnnounce;
use crate::identity::{Identity, NameHash, PublicKey};
use crate::wire::packet::{AREA_ID_LEN, KEY_LEN, SIGNATURE_LEN};

/// Domain separator for area IDs.
const AREA_DOMAIN: &[u8] = b"kin/area";
/// Domain separator for what an area certificate's signature covers.
const CERT_DOMAIN: &[u8] = b"kin/area-cert";
/// Domain separator for hierarchical location grants (docs/milestone-5.5.md §9).
const GRANT_DOMAIN: &[u8] = b"kin/loc-grant";

/// The well-known application name a boundary announces its area under.
pub const AREA_APP_NAME: &str = "kin.area";
/// `NameHash::of(AREA_APP_NAME)`, so receivers recognise area announces without hashing.
pub const AREA_NAME_HASH: NameHash = NameHash([0x34, 0xab, 0x0c, 0xcd, 0x34, 0xf1, 0xb7, 0x70]);

/// Length of an encoded [`AreaCert`]: `[area pk 32][boundary pk 32][expires u32 LE][sig 64]`.
pub const CERT_LEN: usize = 2 * KEY_LEN + 4 + SIGNATURE_LEN;
/// Length of an encoded [`LocationGrant`]: `[parent pk 32][location 8][expires u32 LE][sig 64]`.
pub const GRANT_LEN: usize = KEY_LEN + AREA_ID_LEN + 4 + SIGNATURE_LEN;
/// Longest IP contact hint (the driver's address encoding, as for `PATH_HINT`).
pub const MAX_HINT: usize = 19;
/// Length of the area hash ([`crate::dht::pq`]'s `area_hash`) after [`AREA_FLAG_PQ`].
pub const AREA_HASH_LEN: usize = 32;
/// Longest `kin.area` app data (certificate + flags + optional location grant + optional area
/// hash + IP hint).
pub const MAX_AREA_APP: usize = CERT_LEN + 1 + GRANT_LEN + AREA_HASH_LEN + MAX_HINT;
/// [`AreaInfo::flags`] bit 0: the boundary runs a DHT node (docs/milestone-5.md §3.1).
pub const AREA_FLAG_DHT: u8 = 0b1;
/// [`AreaInfo::flags`] bit 1: a [`LocationGrant`] follows the flags byte (docs/milestone-5.5.md §9).
pub const AREA_FLAG_LOCATION: u8 = 0b10;
/// [`AreaInfo::flags`] bit 2: the area has a post-quantum certificate (a pq-area record in the
/// DHT) and requires one of each of its global destinations; its area hash follows the grant
/// (docs/milestone-5.5.md §2.7).
pub const AREA_FLAG_PQ: u8 = 0b100;

/// Leading magic byte of a hierarchical [`Location`] encoded inside an 8-byte [`AreaId`].
pub const LOC_MAGIC: u8 = 0xfe;

/// Hierarchical area number (`region.provider.area`, docs/milestone-5.5.md §9 & Q5).
///
/// Encodes into the existing 8-byte [`AreaId`] wire field as
/// `[LOC_MAGIC, depth, region_be(2), provider_be(2), area_be(2)]`, so every existing wire packet
/// (global announces, area-routed initiations, DHT locators, type-5 envelopes) carries locations
/// with zero wire-format changes.
///
/// - `depth = 1`: region prefix `R` (`provider = 0, area = 0`)
/// - `depth = 2`: provider prefix `R.P` (`area = 0`)
/// - `depth = 3`: leaf area `R.P.A`
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Location {
    /// Hierarchy depth: `1` (region), `2` (provider), or `3` (leaf area).
    pub depth: u8,
    /// Region number (`1..=65535`).
    pub region: u16,
    /// Provider number within the region (`1..=65535`, or `0` when `depth < 2`).
    pub provider: u16,
    /// Leaf area number within the provider (`1..=65535`, or `0` when `depth < 3`).
    pub area: u16,
}

impl Location {
    /// Constructs a depth-1 region prefix (`R`). Returns `None` if `region == 0`.
    pub const fn region(region: u16) -> Option<Location> {
        if region == 0 {
            return None;
        }
        Some(Location {
            depth: 1,
            region,
            provider: 0,
            area: 0,
        })
    }

    /// Constructs a depth-2 provider prefix (`R.P`). Returns `None` if any component is 0.
    pub const fn provider(region: u16, provider: u16) -> Option<Location> {
        if region == 0 || provider == 0 {
            return None;
        }
        Some(Location {
            depth: 2,
            region,
            provider,
            area: 0,
        })
    }

    /// Constructs a depth-3 leaf area location (`R.P.A`). Returns `None` if any component is 0.
    pub const fn area(region: u16, provider: u16, area: u16) -> Option<Location> {
        if region == 0 || provider == 0 || area == 0 {
            return None;
        }
        Some(Location {
            depth: 3,
            region,
            provider,
            area,
        })
    }

    /// Encodes the location into an 8-byte [`AreaId`].
    pub const fn to_area_id(self) -> AreaId {
        let r = self.region.to_be_bytes();
        let p = self.provider.to_be_bytes();
        let a = self.area.to_be_bytes();
        AreaId([LOC_MAGIC, self.depth, r[0], r[1], p[0], p[1], a[0], a[1]])
    }

    /// Decodes a hierarchical location from an 8-byte [`AreaId`], or `None` if it is a flat
    /// hashed M5 area ID (or malformed).
    pub const fn from_area_id(id: &AreaId) -> Option<Location> {
        let b = id.0;
        if b[0] != LOC_MAGIC {
            return None;
        }
        let depth = b[1];
        let region = u16::from_be_bytes([b[2], b[3]]);
        let provider = u16::from_be_bytes([b[4], b[5]]);
        let area = u16::from_be_bytes([b[6], b[7]]);
        match depth {
            1 if region != 0 && provider == 0 && area == 0 => Some(Location {
                depth,
                region,
                provider,
                area,
            }),
            2 if region != 0 && provider != 0 && area == 0 => Some(Location {
                depth,
                region,
                provider,
                area,
            }),
            3 if region != 0 && provider != 0 && area != 0 => Some(Location {
                depth,
                region,
                provider,
                area,
            }),
            _ => None,
        }
    }

    /// The parent prefix (`R.P.A → R.P`, `R.P → R`, `R → None`).
    pub const fn parent(self) -> Option<Location> {
        match self.depth {
            3 => Location::provider(self.region, self.provider),
            2 => Location::region(self.region),
            _ => None,
        }
    }

    /// Whether `self` is a prefix of (or equal to) `target`.
    pub const fn matches(self, target: Location) -> bool {
        if self.depth > target.depth || self.region != target.region {
            return false;
        }
        if self.depth >= 2 && self.provider != target.provider {
            return false;
        }
        if self.depth >= 3 && self.area != target.area {
            return false;
        }
        true
    }

    /// Parses `"R"`, `"R.P"`, or `"R.P.A"` (each component `1..=65535`).
    pub fn parse_str(s: &str) -> Option<Location> {
        let mut parts = s.split('.');
        let r: u16 = parts.next()?.parse().ok()?;
        let Some(p_str) = parts.next() else {
            return Location::region(r);
        };
        let p: u16 = p_str.parse().ok()?;
        let Some(a_str) = parts.next() else {
            return Location::provider(r, p);
        };
        let a: u16 = a_str.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Location::area(r, p, a)
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.depth {
            1 => write!(f, "{}", self.region),
            2 => write!(f, "{}.{}", self.region, self.provider),
            _ => write!(f, "{}.{}.{}", self.region, self.provider, self.area),
        }
    }
}

/// Signed delegation of a hierarchical [`Location`] from a parent authority (`parent_key`) to an
/// area's key (`AreaCert::area_key`) until `expires` (docs/milestone-5.5.md §9).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LocationGrant {
    /// Ed25519 public key of the assigning parent area (or network root for depth-1 regions).
    pub parent_key: PublicKey,
    /// Assigned hierarchical location (`R`, `R.P`, or `R.P.A`).
    pub location: Location,
    /// Unix time in seconds after which the grant is invalid.
    pub expires: u32,
    /// Signature by `parent_key` over
    /// `"kin/loc-grant" ‖ parent_key ‖ child_area_key ‖ location_bytes ‖ expires`.
    pub signature: [u8; SIGNATURE_LEN],
}

impl LocationGrant {
    /// Signs a location grant assigning `location` to `child_area_key` until `expires`.
    pub fn issue(
        parent: &Identity,
        child_area_key: &PublicKey,
        location: Location,
        expires: u32,
    ) -> LocationGrant {
        let mut g = LocationGrant {
            parent_key: parent.public_key(),
            location,
            expires,
            signature: [0; SIGNATURE_LEN],
        };
        g.signature = parent.sign(&g.signed_message(child_area_key));
        g
    }

    fn signed_message(
        &self,
        child_area_key: &PublicKey,
    ) -> [u8; GRANT_DOMAIN.len() + 2 * KEY_LEN + AREA_ID_LEN + 4] {
        let mut m = [0u8; GRANT_DOMAIN.len() + 2 * KEY_LEN + AREA_ID_LEN + 4];
        let d = GRANT_DOMAIN.len();
        m[..d].copy_from_slice(GRANT_DOMAIN);
        m[d..d + KEY_LEN].copy_from_slice(&self.parent_key.0);
        m[d + KEY_LEN..d + 2 * KEY_LEN].copy_from_slice(&child_area_key.0);
        m[d + 2 * KEY_LEN..d + 2 * KEY_LEN + AREA_ID_LEN]
            .copy_from_slice(&self.location.to_area_id().0);
        m[d + 2 * KEY_LEN + AREA_ID_LEN..].copy_from_slice(&self.expires.to_le_bytes());
        m
    }

    /// Whether the parent's signature over `child_area_key` and `location` is valid.
    pub fn verify(&self, child_area_key: &PublicKey) -> bool {
        self.parent_key
            .verify(&self.signed_message(child_area_key), &self.signature)
    }

    /// Signature valid and, when the Unix time is known, not expired.
    pub fn valid_at(&self, child_area_key: &PublicKey, unix_s: Option<u64>) -> bool {
        unix_s.is_none_or(|t| t < u64::from(self.expires)) && self.verify(child_area_key)
    }

    /// Decodes the first [`GRANT_LEN`] bytes of `b`.
    pub fn parse(b: &[u8]) -> Option<LocationGrant> {
        let b = b.get(..GRANT_LEN)?;
        let parent_key = PublicKey(b.get(0..32)?.try_into().ok()?);
        let loc_bytes: [u8; AREA_ID_LEN] = b.get(32..40)?.try_into().ok()?;
        let location = Location::from_area_id(&AreaId(loc_bytes))?;
        let expires = u32::from_le_bytes(b.get(40..44)?.try_into().ok()?);
        let signature = b.get(44..GRANT_LEN)?.try_into().ok()?;
        Some(LocationGrant {
            parent_key,
            location,
            expires,
            signature,
        })
    }

    /// Encodes the grant into [`GRANT_LEN`] bytes.
    pub fn to_bytes(&self) -> [u8; GRANT_LEN] {
        let mut b = [0u8; GRANT_LEN];
        b[..32].copy_from_slice(&self.parent_key.0);
        b[32..40].copy_from_slice(&self.location.to_area_id().0);
        b[40..44].copy_from_slice(&self.expires.to_le_bytes());
        b[44..].copy_from_slice(&self.signature);
        b
    }
}

/// An 8-byte area ID.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default)]
pub struct AreaId(pub [u8; AREA_ID_LEN]);

impl AreaId {
    /// The ID of the area owned by `area_key`.
    pub fn of(area_key: &PublicKey) -> AreaId {
        let mut h = Blake2s::new(32);
        h.update(AREA_DOMAIN);
        h.update(&area_key.0);
        let mut out = [0u8; 32];
        h.finalize(&mut out);
        let mut id = [0u8; AREA_ID_LEN];
        id.copy_from_slice(&out[..AREA_ID_LEN]);
        AreaId(id)
    }
}

/// Domain separator of DHT node IDs (docs/milestone-5.md §3.1).
pub const DHT_DOMAIN: &[u8] = b"kin/dht";

/// The DHT node ID of a node key, `BLAKE2s("kin/dht" ‖ key)[0..16]`: backbone relays
/// route type-5 envelopes to a named DHT node with it (no `dht` feature needed).
pub fn dht_node_id(key: &PublicKey) -> [u8; 16] {
    let mut h = Blake2s::new(32);
    h.update(DHT_DOMAIN);
    h.update(&key.0);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    let mut id = [0u8; 16];
    id.copy_from_slice(&out[..16]);
    id
}

impl fmt::Display for AreaId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// A boundary's certificate: the area key says "this node is a boundary of my area until
/// `expires`".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AreaCert {
    /// The area's public key.
    pub area_key: PublicKey,
    /// The boundary node's identity key.
    pub boundary: PublicKey,
    /// Unix time in seconds after which the certificate is invalid.
    pub expires: u32,
    /// The area key's signature over `"kin/area-cert" ‖ area pk ‖ boundary pk ‖ expires`.
    pub signature: [u8; SIGNATURE_LEN],
}

impl AreaCert {
    /// Signs a certificate for `boundary` with the area key `area`.
    pub fn issue(area: &Identity, boundary: &PublicKey, expires: u32) -> AreaCert {
        let mut c = AreaCert {
            area_key: area.public_key(),
            boundary: *boundary,
            expires,
            signature: [0; SIGNATURE_LEN],
        };
        c.signature = area.sign(&c.signed_message());
        c
    }

    fn signed_message(&self) -> [u8; CERT_DOMAIN.len() + 2 * KEY_LEN + 4] {
        let mut m = [0u8; CERT_DOMAIN.len() + 2 * KEY_LEN + 4];
        let d = CERT_DOMAIN.len();
        m[..d].copy_from_slice(CERT_DOMAIN);
        m[d..d + KEY_LEN].copy_from_slice(&self.area_key.0);
        m[d + KEY_LEN..d + 2 * KEY_LEN].copy_from_slice(&self.boundary.0);
        m[d + 2 * KEY_LEN..].copy_from_slice(&self.expires.to_le_bytes());
        m
    }

    /// The area's ID.
    pub fn area_id(&self) -> AreaId {
        AreaId::of(&self.area_key)
    }

    /// Whether the area key's signature is valid (expiry is the caller's: [`Self::valid_at`]).
    pub fn verify(&self) -> bool {
        self.area_key
            .verify(&self.signed_message(), &self.signature)
    }

    /// Signature valid and, when the Unix time is known, not expired.
    pub fn valid_at(&self, unix_s: Option<u64>) -> bool {
        unix_s.is_none_or(|t| t < u64::from(self.expires)) && self.verify()
    }

    /// Decodes the first [`CERT_LEN`] bytes of `b`.
    pub fn parse(b: &[u8]) -> Option<AreaCert> {
        let b = b.get(..CERT_LEN)?;
        let key = |r: core::ops::Range<usize>| b.get(r)?.try_into().ok().map(PublicKey);
        Some(AreaCert {
            area_key: key(0..32)?,
            boundary: key(32..64)?,
            expires: u32::from_le_bytes(b.get(64..68)?.try_into().ok()?),
            signature: b.get(68..CERT_LEN)?.try_into().ok()?,
        })
    }

    /// Encodes the certificate.
    pub fn to_bytes(&self) -> [u8; CERT_LEN] {
        let mut b = [0u8; CERT_LEN];
        b[..32].copy_from_slice(&self.area_key.0);
        b[32..64].copy_from_slice(&self.boundary.0);
        b[64..68].copy_from_slice(&self.expires.to_le_bytes());
        b[68..].copy_from_slice(&self.signature);
        b
    }
}

/// What an `kin.area` announce carries.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AreaInfo<'a> {
    /// The boundary's certificate.
    pub cert: AreaCert,
    /// [`AREA_FLAG_DHT`], [`AREA_FLAG_LOCATION`]; other bits are reserved (sent 0, ignored).
    pub flags: u8,
    /// Optional hierarchical location grant ([`AREA_FLAG_LOCATION`], docs/milestone-5.5.md §9).
    pub grant: Option<LocationGrant>,
    /// The area hash of its post-quantum certificate ([`AREA_FLAG_PQ`], docs/milestone-5.5.md
    /// §2.7): the hash of the area's Ed25519 and ML-DSA keys.
    pub pq_hash: Option<[u8; AREA_HASH_LEN]>,
    /// The boundary's public IP address and port, if it accepts direct backbone links (the
    /// driver's encoding; empty: none).
    pub hint: &'a [u8],
}

impl<'a> AreaInfo<'a> {
    /// Parses `kin.area` app data.
    pub fn parse(app_data: &'a [u8]) -> Option<AreaInfo<'a>> {
        let cert = AreaCert::parse(app_data)?;
        let flags = *app_data.get(CERT_LEN)?;
        let mut off = CERT_LEN + 1;
        let grant = if flags & AREA_FLAG_LOCATION != 0 {
            let g = LocationGrant::parse(app_data.get(off..)?)?;
            off += GRANT_LEN;
            Some(g)
        } else {
            None
        };
        let pq_hash = if flags & AREA_FLAG_PQ != 0 {
            let h: [u8; AREA_HASH_LEN] = app_data.get(off..off + AREA_HASH_LEN)?.try_into().ok()?;
            off += AREA_HASH_LEN;
            Some(h)
        } else {
            None
        };
        let hint = app_data.get(off..)?;
        (hint.len() <= MAX_HINT).then_some(AreaInfo {
            cert,
            flags,
            grant,
            pq_hash,
            hint,
        })
    }

    /// Encodes it into `out`; returns the length. `None` if `out` is too small or the hint
    /// too long.
    pub fn write(&self, out: &mut [u8]) -> Option<usize> {
        if self.hint.len() > MAX_HINT {
            return None;
        }
        let mut flags = if self.grant.is_some() {
            self.flags | AREA_FLAG_LOCATION
        } else {
            self.flags & !AREA_FLAG_LOCATION
        };
        if self.pq_hash.is_some() {
            flags |= AREA_FLAG_PQ;
        } else {
            flags &= !AREA_FLAG_PQ;
        }
        let grant_len = if self.grant.is_some() { GRANT_LEN } else { 0 };
        let pq_len = if self.pq_hash.is_some() {
            AREA_HASH_LEN
        } else {
            0
        };
        let n = CERT_LEN + 1 + grant_len + pq_len + self.hint.len();
        let o = out.get_mut(..n)?;
        o[..CERT_LEN].copy_from_slice(&self.cert.to_bytes());
        o[CERT_LEN] = flags;
        let mut off = CERT_LEN + 1;
        if let Some(g) = self.grant {
            o[off..off + GRANT_LEN].copy_from_slice(&g.to_bytes());
            off += GRANT_LEN;
        }
        if let Some(h) = &self.pq_hash {
            o[off..off + AREA_HASH_LEN].copy_from_slice(h);
            off += AREA_HASH_LEN;
        }
        o[off..].copy_from_slice(self.hint);
        Some(n)
    }
}

/// Why an `kin.area` announce was rejected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AreaError {
    /// Not an `kin.area` announce, or its app data doesn't parse.
    Malformed,
    /// Not global, or its area ID isn't the certificate's.
    WrongArea,
    /// The certificate names another node than the announcing one.
    WrongBoundary,
    /// The area key's signature is invalid, or the certificate expired.
    BadCert,
}

/// Checks a verified `kin.area` announce: certificate for the announcing key, signed by the
/// area key, not expired at `unix_s` (when known), naming the announce's own area. Returns the
/// area ID and what the announce carries.
pub fn check_area_announce<'a>(
    v: &VerifiedAnnounce<'a>,
    unix_s: Option<u64>,
) -> Result<(AreaId, AreaInfo<'a>), AreaError> {
    if v.name_hash != AREA_NAME_HASH {
        return Err(AreaError::Malformed);
    }
    let info = AreaInfo::parse(v.app_data).ok_or(AreaError::Malformed)?;
    if info.cert.boundary != v.public_key {
        return Err(AreaError::WrongBoundary);
    }
    let id = match info.grant {
        Some(g) => {
            if !g.valid_at(&info.cert.area_key, unix_s) {
                return Err(AreaError::BadCert);
            }
            g.location.to_area_id()
        }
        None => info.cert.area_id(),
    };
    if v.area != Some(id.0) {
        return Err(AreaError::WrongArea);
    }
    if !info.cert.valid_at(unix_s) {
        return Err(AreaError::BadCert);
    }
    Ok((id, info))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_hash_constant() {
        assert_eq!(NameHash::of(AREA_APP_NAME), AREA_NAME_HASH);
    }

    #[test]
    fn certificates() {
        let area = Identity::from_seed(&[1; 32]);
        let node = Identity::from_seed(&[2; 32]).public_key();
        let c = AreaCert::issue(&area, &node, 1000);
        assert!(c.verify() && c.valid_at(None) && c.valid_at(Some(999)));
        assert!(!c.valid_at(Some(1000)));
        let b = c.to_bytes();
        assert_eq!(AreaCert::parse(&b), Some(c));
        assert_eq!(AreaCert::parse(&b[..CERT_LEN - 1]), None);
        assert_eq!(c.area_id(), AreaId::of(&area.public_key()));
        // Every field is covered by the signature.
        for i in 0..CERT_LEN {
            let mut t = b;
            t[i] ^= 1;
            assert!(!AreaCert::parse(&t).unwrap().verify(), "byte {i}");
        }
        let info = AreaInfo {
            cert: c,
            flags: AREA_FLAG_DHT,
            grant: None,
            pq_hash: None,
            hint: &[10, 0, 0, 1, 0x10, 0x93],
        };
        let mut out = [0u8; MAX_AREA_APP];
        let n = info.write(&mut out).unwrap();
        assert_eq!(n, CERT_LEN + 7);
        assert_eq!(AreaInfo::parse(&out[..n]), Some(info));
        assert_eq!(AreaInfo::parse(&out[..CERT_LEN]), None);
        assert_eq!(AreaInfo::parse(&[0; MAX_AREA_APP + 1]), None);
    }

    #[test]
    fn locations_and_grants() {
        let reg = Location::region(3).unwrap();
        let prov = Location::provider(3, 17).unwrap();
        let leaf = Location::area(3, 17, 204).unwrap();
        assert_eq!(Location::parse_str("3"), Some(reg));
        assert_eq!(Location::parse_str("3.17"), Some(prov));
        assert_eq!(Location::parse_str("3.17.204"), Some(leaf));
        assert_eq!(Location::parse_str("0.1.2"), None);
        assert_eq!(Location::parse_str("1.2.3.4"), None);
        assert_eq!(leaf.parent(), Some(prov));
        assert_eq!(prov.parent(), Some(reg));
        assert_eq!(reg.parent(), None);
        assert!(reg.matches(leaf) && prov.matches(leaf) && leaf.matches(leaf));
        assert!(!leaf.matches(prov) && !Location::region(4).unwrap().matches(leaf));
        for l in [reg, prov, leaf] {
            assert_eq!(Location::from_area_id(&l.to_area_id()), Some(l));
        }

        let parent = Identity::from_seed(&[10; 32]);
        let area = Identity::from_seed(&[11; 32]);
        let node = Identity::from_seed(&[12; 32]).public_key();
        let cert = AreaCert::issue(&area, &node, 2000);
        let grant = LocationGrant::issue(&parent, &area.public_key(), leaf, 2000);
        assert!(grant.valid_at(&area.public_key(), Some(1999)));
        assert!(!grant.valid_at(&area.public_key(), Some(2000)));
        assert!(!grant.valid_at(&node, Some(1000)));
        let gb = grant.to_bytes();
        assert_eq!(LocationGrant::parse(&gb), Some(grant));
        for i in 0..GRANT_LEN {
            let mut t = gb;
            t[i] ^= 1;
            if let Some(bad) = LocationGrant::parse(&t) {
                assert!(!bad.verify(&area.public_key()), "byte {i}");
            }
        }
        let info = AreaInfo {
            cert,
            flags: AREA_FLAG_DHT | AREA_FLAG_LOCATION,
            grant: Some(grant),
            pq_hash: None,
            hint: &[10, 0, 0, 2, 0x10, 0x93],
        };
        let mut out = [0u8; MAX_AREA_APP];
        let n = info.write(&mut out).unwrap();
        assert_eq!(AreaInfo::parse(&out[..n]), Some(info));
        // With the area hash too (the longest app data), and without the grant.
        for grant in [Some(grant), None] {
            let pq = AreaInfo {
                grant,
                pq_hash: Some([0x5a; AREA_HASH_LEN]),
                hint: &[1; MAX_HINT],
                ..info
            };
            let n = pq.write(&mut out).unwrap();
            assert_eq!(
                n,
                MAX_AREA_APP - if grant.is_some() { 0 } else { GRANT_LEN }
            );
            let back = AreaInfo::parse(&out[..n]).unwrap();
            assert_eq!(back.pq_hash, pq.pq_hash);
            assert!(back.flags & AREA_FLAG_PQ != 0);
            // Cut inside the hash: refused (the hint can't take its place).
            assert!(AreaInfo::parse(&out[..n - MAX_HINT - 1]).is_none());
        }
    }
}

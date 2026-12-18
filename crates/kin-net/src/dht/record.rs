//! DHT records and their checks (docs/milestone-5.md §3.2).
//!
//! ```text
//! locator  [announce len varint][global announce packet][count 1][count × entry]      count 1..=4
//! entry    [cert len varint][area certificate][published_at u64 LE][boundary signature 64]
//! ```
//!
//! The boundary signature is Ed25519 by the certificate's boundary key over
//! `"kin/locator" ‖ address 16 ‖ area ID 8 ‖ published_at u64 LE` ([`locator_entry_message`]).
//! `published_at` is in unix seconds. A site record (rtr-web-spec §8.2) is opaque here: the
//! [`Verifier::site`] hook checks it (kin-apps implements it), so the core doesn't depend on rtr-web.
//!
//! The global-announce and area-certificate formats are M5 steps 1–2's ([`crate::announce`],
//! [`crate::area`]). The DHT reads them only through [`Verifier`]; [`AreaVerifier`] is the real
//! one.

use alloc::vec::Vec;

use kin_crypto::blake2s::Blake2s;

use crate::identity::{ADDRESS_LEN, Address, Identity, PublicKey};
use crate::wire::packet::SIGNATURE_LEN;
use crate::wire::{Error, Reader, Writer, varint};

use super::wire::MAX_RECORD;
use super::{AREA_ID_LEN, AreaId, DhtId};

/// Record kind: a destination locator (key = the destination address).
pub const KIND_LOCATOR: u8 = 0;
/// Record kind: an kin.web site record (key = [`site_key`]).
pub const KIND_SITE: u8 = 1;
/// Most entries (boundaries of the announce's area) in one locator.
pub const MAX_LOCATOR_ENTRIES: usize = 4;
/// Domain separator of the boundary signature.
pub const LOCATOR_DOMAIN: &[u8] = b"kin/locator";
/// Domain separator of site keys.
pub const SITE_DOMAIN: &[u8] = b"kin/site";
/// An entry published more than this far in the future (unix seconds) is invalid.
pub const MAX_CLOCK_SKEW_S: u64 = 3600;

/// What [`Verifier::global_announce`] learns from a valid global announce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalAnnounce {
    /// Derived from the announce's key and name hash.
    pub address: Address,
    /// The signed area ID.
    pub area: AreaId,
    /// The announce sequence (the newest wins).
    pub sequence: u64,
}

/// What [`Verifier::area_cert`] learns from a valid area certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedCert {
    /// The area the certificate is for (a hash of the area key).
    pub area: AreaId,
    /// The boundary node key the area key vouches for.
    pub boundary_key: PublicKey,
    /// Expiry, unix seconds.
    pub expires: u64,
}

/// Checks the signed parts of records. Implementations must check every signature they report on.
pub trait Verifier {
    /// Parses and verifies a global announce (signature, `global` flag, signed area ID). `None` if
    /// it isn't one.
    fn global_announce(&self, announce: &[u8]) -> Option<GlobalAnnounce>;
    /// Parses and verifies an area certificate (the area key's signature). Expiry is checked by
    /// the caller.
    fn area_cert(&self, cert: &[u8]) -> Option<VerifiedCert>;
    /// Verifies a site record stored under `key` (the site key's signature, `key` = [`site_key`]
    /// of its site ID, not expired at `unix_now`) and returns its version (the highest wins).
    /// The default rejects every site record.
    fn site(&self, key: &DhtId, record: &[u8], unix_now: u64) -> Option<u64> {
        let _ = (key, record, unix_now);
        None
    }
}

/// `BLAKE2s("kin/site" ‖ site ID)[0..16]`: the DHT key of a site record.
pub fn site_key(site_id: &[u8]) -> DhtId {
    DhtId(hash16(&[SITE_DOMAIN, site_id]))
}

pub(crate) fn hash16(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Blake2s::new(32);
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    let mut r = [0u8; 16];
    r.copy_from_slice(&out[..16]);
    r
}

/// The bytes a boundary signs for a locator entry.
pub fn locator_entry_message(
    address: &Address,
    area: &AreaId,
    published_at: u64,
) -> [u8; LOCATOR_DOMAIN.len() + ADDRESS_LEN + AREA_ID_LEN + 8] {
    let mut m = [0u8; LOCATOR_DOMAIN.len() + ADDRESS_LEN + AREA_ID_LEN + 8];
    let d = LOCATOR_DOMAIN.len();
    m[..d].copy_from_slice(LOCATOR_DOMAIN);
    m[d..d + ADDRESS_LEN].copy_from_slice(&address.0);
    m[d + ADDRESS_LEN..d + ADDRESS_LEN + AREA_ID_LEN].copy_from_slice(&area.0);
    m[d + ADDRESS_LEN + AREA_ID_LEN..].copy_from_slice(&published_at.to_le_bytes());
    m
}

/// One boundary's entry in a locator (borrowed from the record).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryRef<'a> {
    /// The boundary's area certificate.
    pub cert: &'a [u8],
    /// When the boundary published it, unix seconds.
    pub published_at: u64,
    /// The boundary's signature over [`locator_entry_message`].
    pub signature: &'a [u8; SIGNATURE_LEN],
}

/// A locator split into its parts, not yet verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatorRef<'a> {
    /// The destination's global announce packet.
    pub announce: &'a [u8],
    /// 1..=4 entries.
    pub entries: Vec<EntryRef<'a>>,
}

/// Splits a locator record. Errors: [`Error::Malformed`] (no entries, more than 4, trailing bytes),
/// [`Error::UnexpectedEnd`].
pub fn parse_locator(rec: &[u8]) -> Result<LocatorRef<'_>, Error> {
    let mut r = Reader::new(rec);
    let announce = r.varint_prefixed()?;
    let n = usize::from(r.u8()?);
    if n == 0 || n > MAX_LOCATOR_ENTRIES {
        return Err(Error::Malformed);
    }
    let mut entries = Vec::with_capacity(n);
    // A constant bound (n is at most 4 here) keeps the loop to 4 iterations for the Kani proofs.
    for i in 0..MAX_LOCATOR_ENTRIES {
        if i == n {
            break;
        }
        entries.push(EntryRef {
            cert: r.varint_prefixed()?,
            published_at: r.u64_le()?,
            signature: r.array()?,
        });
    }
    if !r.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(LocatorRef { announce, entries })
}

/// Encoded length of a locator.
pub fn locator_len(announce: &[u8], entries: &[EntryRef<'_>]) -> usize {
    varint::encoded_len(announce.len() as u64)
        + announce.len()
        + 1
        + entries
            .iter()
            .map(|e| varint::encoded_len(e.cert.len() as u64) + e.cert.len() + 8 + SIGNATURE_LEN)
            .sum::<usize>()
}

/// Encodes a locator. Errors: [`Error::Malformed`] (0 or more than 4 entries),
/// [`Error::ValueTooLarge`] (over [`MAX_RECORD`]).
pub fn build_locator(announce: &[u8], entries: &[EntryRef<'_>]) -> Result<Vec<u8>, Error> {
    if entries.is_empty() || entries.len() > MAX_LOCATOR_ENTRIES {
        return Err(Error::Malformed);
    }
    let len = locator_len(announce, entries);
    if len > MAX_RECORD {
        return Err(Error::ValueTooLarge);
    }
    let mut out = alloc::vec![0u8; len];
    let mut w = Writer::new(&mut out);
    w.varint_prefixed(announce)?;
    w.u8(entries.len() as u8)?;
    for e in entries {
        w.varint_prefixed(e.cert)?;
        w.u64_le(e.published_at)?;
        w.bytes(e.signature)?;
    }
    Ok(out)
}

/// Signs a locator entry as the boundary `boundary` (the key its area certificate names).
pub fn sign_locator_entry(
    boundary: &Identity,
    address: &Address,
    area: &AreaId,
    published_at: u64,
) -> [u8; SIGNATURE_LEN] {
    boundary.sign(&locator_entry_message(address, area, published_at))
}

/// A verified locator entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedEntry {
    /// The boundary key from the certificate.
    pub boundary_key: PublicKey,
    /// When it was published, unix seconds.
    pub published_at: u64,
    /// Index of the entry in the record.
    pub index: usize,
}

/// A verified locator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLocator {
    /// The announce's facts.
    pub announce: GlobalAnnounce,
    /// Its entries (all valid, none stale).
    pub entries: Vec<VerifiedEntry>,
}

/// Why a record was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// Bad layout, bad signature, wrong key, a certificate of another area, duplicate boundaries.
    Invalid,
    /// Every entry is older than the record lifetime (or the site record expired).
    Stale,
}

/// Checks a locator stored under `key` at `unix_now`: the announce's signature (a global announce
/// for `key`), each certificate's signature and expiry, certificate area == announce area, each
/// boundary signature, no boundary twice, nothing published more than [`MAX_CLOCK_SKEW_S`] ahead.
/// Entries published more than `lifetime_s` ago are stale; a locator with only stale entries is
/// [`RecordError::Stale`] (so a dead boundary stops being found within one lifetime even if
/// someone replays its old entries).
pub fn verify_locator<'r>(
    v: &dyn Verifier,
    key: &DhtId,
    rec: &'r [u8],
    unix_now: u64,
    lifetime_s: u64,
) -> Result<(LocatorRef<'r>, VerifiedLocator), RecordError> {
    let loc = parse_locator(rec).map_err(|_| RecordError::Invalid)?;
    let announce = v
        .global_announce(loc.announce)
        .ok_or(RecordError::Invalid)?;
    if announce.address.0 != key.0 {
        return Err(RecordError::Invalid);
    }
    let mut entries: Vec<VerifiedEntry> = Vec::with_capacity(loc.entries.len());
    let mut any_fresh = false;
    for (index, e) in loc.entries.iter().enumerate() {
        let cert = v.area_cert(e.cert).ok_or(RecordError::Invalid)?;
        if cert.area != announce.area
            || cert.expires < unix_now
            || e.published_at > unix_now.saturating_add(MAX_CLOCK_SKEW_S)
            || entries.iter().any(|x| x.boundary_key == cert.boundary_key)
        {
            return Err(RecordError::Invalid);
        }
        let msg = locator_entry_message(&announce.address, &announce.area, e.published_at);
        if !cert.boundary_key.verify(&msg, e.signature) {
            return Err(RecordError::Invalid);
        }
        if e.published_at.saturating_add(lifetime_s) >= unix_now {
            any_fresh = true;
        }
        entries.push(VerifiedEntry {
            boundary_key: cert.boundary_key,
            published_at: e.published_at,
            index,
        });
    }
    if !any_fresh {
        return Err(RecordError::Stale);
    }
    entries.retain(|e| e.published_at.saturating_add(lifetime_s) >= unix_now);
    Ok((loc, VerifiedLocator { announce, entries }))
}

/// Checks a record of any kind and returns its ordering value (announce sequence or site version).
pub fn verify_record(
    v: &dyn Verifier,
    kind: u8,
    key: &DhtId,
    rec: &[u8],
    unix_now: u64,
    lifetime_s: u64,
) -> Result<u64, RecordError> {
    match kind {
        KIND_LOCATOR => {
            verify_locator(v, key, rec, unix_now, lifetime_s).map(|(_, l)| l.announce.sequence)
        }
        KIND_SITE => v.site(key, rec, unix_now).ok_or(RecordError::Invalid),
        super::pq::KIND_PQ_DEST => super::pq::verify_dest(&key.0, rec, unix_now)
            .map(|d| d.issued)
            .ok_or(RecordError::Invalid),
        super::pq::KIND_PQ_AREA => super::pq::verify_area(&key.0, rec, unix_now)
            .map(|a| a.issued)
            .ok_or(RecordError::Invalid),
        _ => Err(RecordError::Invalid),
    }
}

/// The largest record of `kind`: [`MAX_RECORD`], or [`super::wire::MAX_LARGE_RECORD`] for the
/// post-quantum kinds (sent in parts).
pub const fn max_len(kind: u8) -> usize {
    if is_large(kind) {
        super::wire::MAX_LARGE_RECORD
    } else {
        MAX_RECORD
    }
}

/// Whether records of `kind` are fetched and stored in parts (the post-quantum kinds).
pub const fn is_large(kind: u8) -> bool {
    matches!(kind, super::pq::KIND_PQ_DEST | super::pq::KIND_PQ_AREA)
}

/// A site-record check: `(key, record, unix_now) → version` ([`Verifier::site`]).
pub type SiteCheck = fn(&DhtId, &[u8], u64) -> Option<u64>;

/// The [`Verifier`] for the formats of M5 steps 1–2: global announces
/// ([`crate::announce::verify_announce`] with the signed area ID) and area certificates
/// ([`crate::area::AreaCert`]). Site records go to `site`, if set (kin-apps, step 6); without it
/// every site record is refused.
#[derive(Debug, Clone, Copy, Default)]
pub struct AreaVerifier {
    /// Checks a site record: `(key, record, unix_now) → version` ([`Verifier::site`]).
    pub site: Option<SiteCheck>,
}

impl Verifier for AreaVerifier {
    fn global_announce(&self, announce: &[u8]) -> Option<GlobalAnnounce> {
        let v = crate::announce::verify_announce(announce).ok()?;
        let area = AreaId(v.area?);
        if v.sequence > crate::wire::packet::MAX_ANNOUNCE_SEQUENCE {
            return None;
        }
        Some(GlobalAnnounce {
            address: v.address,
            area,
            sequence: v.sequence,
        })
    }

    fn area_cert(&self, cert: &[u8]) -> Option<VerifiedCert> {
        if cert.len() == crate::area::CERT_LEN {
            let c = crate::area::AreaCert::parse(cert)?;
            return c.verify().then(|| VerifiedCert {
                area: c.area_id(),
                boundary_key: c.boundary,
                expires: u64::from(c.expires),
            });
        }
        if cert.len() == crate::area::CERT_LEN + crate::area::GRANT_LEN {
            let c = crate::area::AreaCert::parse(&cert[..crate::area::CERT_LEN])?;
            let g = crate::area::LocationGrant::parse(&cert[crate::area::CERT_LEN..])?;
            return (c.verify() && g.verify(&c.area_key)).then(|| VerifiedCert {
                area: g.location.to_area_id(),
                boundary_key: c.boundary,
                expires: u64::from(c.expires.min(g.expires)),
            });
        }
        None
    }

    fn site(&self, key: &DhtId, record: &[u8], unix_now: u64) -> Option<u64> {
        self.site.and_then(|f| f(key, record, unix_now))
    }
}

/// A signed global announce (origin metric) as bytes, for publishing and tests.
pub fn global_announce_bytes(
    dest: &Identity,
    name_hash: &crate::identity::NameHash,
    sequence: u64,
    area: &AreaId,
    app_data: &[u8],
) -> Vec<u8> {
    let mut out = alloc::vec![0u8; 160 + app_data.len()];
    let n = crate::announce::build_announce_area(
        dest,
        name_hash,
        sequence,
        Some(&area.0),
        app_data,
        &mut out,
    )
    .unwrap_or(0);
    out.truncate(n);
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::area::AreaCert as Cert;
    use crate::identity::NameHash;

    pub(crate) fn build_area_cert(
        area: &Identity,
        boundary: &PublicKey,
        expires: u32,
    ) -> [u8; crate::area::CERT_LEN] {
        Cert::issue(area, boundary, expires).to_bytes()
    }

    pub(crate) fn build_global_announce(
        dest: &Identity,
        name_hash: &NameHash,
        sequence: u64,
        area: &AreaId,
        app_data: &[u8],
    ) -> Vec<u8> {
        global_announce_bytes(dest, name_hash, sequence, area, app_data)
    }

    pub(crate) fn area_id(k: &PublicKey) -> AreaId {
        AreaId::of(k)
    }

    pub(crate) const NOW: u64 = 1_800_000_000;
    pub(crate) const LIFE: u64 = 7200;

    pub(crate) struct Fixture {
        pub dest: Identity,
        pub area_key: Identity,
        pub boundaries: Vec<Identity>,
        pub area: AreaId,
        pub address: Address,
    }

    pub(crate) fn fixture(seed: u8) -> Fixture {
        let dest = Identity::from_seed(&[seed; 32]);
        let area_key = Identity::from_seed(&[seed.wrapping_add(100); 32]);
        let boundaries = (0..6)
            .map(|i| Identity::from_seed(&[seed.wrapping_add(200).wrapping_add(i); 32]))
            .collect();
        let area = area_id(&area_key.public_key());
        let address = Address::derive(&dest.public_key(), &NameHash::of("t"));
        Fixture {
            dest,
            area_key,
            boundaries,
            area,
            address,
        }
    }

    impl Fixture {
        /// A locator with sequence `seq` and entries from boundaries `bs` published at `at`.
        pub(crate) fn locator(&self, seq: u64, bs: &[(usize, u64)]) -> Vec<u8> {
            let ann = build_global_announce(&self.dest, &NameHash::of("t"), seq, &self.area, b"");
            let certs: Vec<_> = bs
                .iter()
                .map(|&(b, _)| {
                    build_area_cert(&self.area_key, &self.boundaries[b].public_key(), u32::MAX)
                })
                .collect();
            let sigs: Vec<_> = bs
                .iter()
                .map(|&(b, at)| {
                    sign_locator_entry(&self.boundaries[b], &self.address, &self.area, at)
                })
                .collect();
            let entries: Vec<_> = bs
                .iter()
                .enumerate()
                .map(|(i, &(_, at))| EntryRef {
                    cert: &certs[i],
                    published_at: at,
                    signature: &sigs[i],
                })
                .collect();
            build_locator(&ann, &entries).unwrap()
        }
    }

    #[test]
    fn locator_verifies_and_rejects_tampering() {
        let f = fixture(1);
        let key = DhtId(f.address.0);
        let rec = f.locator(5, &[(0, NOW), (1, NOW - 10)]);
        let v = AreaVerifier::default();
        let (_, l) = verify_locator(&v, &key, &rec, NOW, LIFE).unwrap();
        assert_eq!(
            (l.announce.sequence, l.announce.area, l.entries.len()),
            (5, f.area, 2)
        );
        assert_eq!(
            verify_record(&v, KIND_LOCATOR, &key, &rec, NOW, LIFE),
            Ok(5)
        );
        // Any flipped byte breaks it (layout or a signature).
        for i in 0..rec.len() {
            let mut bad = rec.clone();
            bad[i] ^= 1;
            // The unsigned metric bytes of the announce may change freely.
            let r = verify_locator(&v, &key, &bad, NOW, LIFE);
            if r.is_ok() {
                assert!((124..127).contains(&i), "byte {i} not covered");
            }
        }
        // Wrong key.
        assert_eq!(
            verify_locator(&v, &DhtId([0; 16]), &rec, NOW, LIFE).unwrap_err(),
            RecordError::Invalid
        );
        // Stale: all entries older than the lifetime; mixed: the stale one is dropped.
        let old = f.locator(5, &[(0, NOW - LIFE - 1)]);
        assert_eq!(
            verify_locator(&v, &key, &old, NOW, LIFE).unwrap_err(),
            RecordError::Stale
        );
        let mixed = f.locator(5, &[(0, NOW - LIFE - 1), (1, NOW)]);
        assert_eq!(
            verify_locator(&v, &key, &mixed, NOW, LIFE)
                .unwrap()
                .1
                .entries
                .len(),
            1
        );
        // Too far in the future, duplicate boundary.
        let future = f.locator(5, &[(0, NOW + MAX_CLOCK_SKEW_S + 1)]);
        assert!(verify_locator(&v, &key, &future, NOW, LIFE).is_err());
        let dup = f.locator(5, &[(0, NOW), (0, NOW - 1)]);
        assert!(verify_locator(&v, &key, &dup, NOW, LIFE).is_err());
        // A certificate of another area.
        let other = fixture(2);
        let ann = build_global_announce(&f.dest, &NameHash::of("t"), 5, &f.area, b"");
        let cert = build_area_cert(&other.area_key, &f.boundaries[0].public_key(), u32::MAX);
        let sig = sign_locator_entry(&f.boundaries[0], &f.address, &f.area, NOW);
        let e = [EntryRef {
            cert: &cert,
            published_at: NOW,
            signature: &sig,
        }];
        let rec = build_locator(&ann, &e).unwrap();
        assert!(verify_locator(&v, &key, &rec, NOW, LIFE).is_err());
        // Expired certificate.
        let cert = build_area_cert(&f.area_key, &f.boundaries[0].public_key(), (NOW - 1) as u32);
        let e = [EntryRef {
            cert: &cert,
            published_at: NOW,
            signature: &sig,
        }];
        let rec = build_locator(&ann, &e).unwrap();
        assert!(verify_locator(&v, &key, &rec, NOW, LIFE).is_err());
        // A non-global announce (flag clear) is refused.
        let mut ann2 = ann.clone();
        ann2[0] &= !crate::wire::packet::ANNOUNCE_FLAG_GLOBAL;
        assert!(v.global_announce(&ann2).is_none());
        // Sites are refused by default.
        assert!(verify_record(&v, KIND_SITE, &key, b"x", NOW, LIFE).is_err());
        assert_eq!(parse_locator(&[]).unwrap_err(), Error::UnexpectedEnd);
        assert_eq!(parse_locator(&[0, 0]).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn four_entries_fit_a_kib() {
        let f = fixture(3);
        let rec = f.locator(1, &[(0, NOW), (1, NOW), (2, NOW), (3, NOW)]);
        assert!(rec.len() <= MAX_RECORD, "{}", rec.len());
        assert!(
            super::super::wire::HEADER_LEN + 10 + rec.len() <= super::super::wire::MAX_ENVELOPE
        );
    }
}

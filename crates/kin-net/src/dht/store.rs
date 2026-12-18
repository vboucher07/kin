//! The record store of a DHT node (docs/milestone-5.md §3.2): lifetimes, the newest-sequence rule,
//! at most 4 locator entries (the most recently published), 1 KiB per record (8 KiB for the
//! post-quantum kinds, received in parts: docs/milestone-5.5.md §2.7), a record cap, and a
//! per-publisher allowance per hour.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::identity::PublicKey;
use crate::time::Instant;

use super::record::{
    self, EntryRef, KIND_LOCATOR, MAX_LOCATOR_ENTRIES, RecordError, Verifier, build_locator,
};
use super::wire::{DIGEST_LEN, PART_LEN, Part, record_digest, stored};
use super::{AreaId, DhtId};

const HOUR_US: u64 = 3600 * 1_000_000;
/// A record arriving in parts is dropped if not complete within this long.
pub const PARTIAL_MS: u64 = 10_000;
/// Records being received in parts at once.
pub const MAX_PARTIALS: usize = 32;
/// Records one publisher sends in parts at once.
pub const PARTIALS_PER_PUBLISHER: usize = 2;

/// A record being received in parts.
#[derive(Debug)]
struct Partial {
    digest: [u8; DIGEST_LEN],
    count: u8,
    /// Bit `i`: part `i` arrived.
    have: u8,
    /// The record, `count × PART_LEN` bytes until the last part sets the length.
    buf: Vec<u8>,
    len: usize,
    started: Instant,
}

/// A record kept by this node.
#[derive(Debug, Clone)]
pub struct StoredRecord {
    /// The record bytes as served.
    pub bytes: Vec<u8>,
    /// Announce sequence (locators) or site version.
    pub order: u64,
    /// When it is dropped unless stored again.
    pub expires: Instant,
    area: AreaId,
    /// Locators: `(boundary key, published_at)` per entry, in record order.
    entries: Vec<(PublicKey, u64)>,
}

/// Store limits.
#[derive(Debug, Clone, Copy)]
pub struct StoreLimits {
    /// Most records kept.
    pub max_records: usize,
    /// Records one publisher may create or change per hour.
    pub per_publisher_hour: u32,
    /// Publishers tracked at once (bounds the allowance table).
    pub max_publishers: usize,
    /// Record lifetime after its last STORE.
    pub lifetime_ms: u64,
    /// Most records over 1 KiB kept (the post-quantum kinds, up to 8 KiB each).
    pub max_large_records: usize,
}

/// The record store.
#[derive(Debug)]
pub struct Store {
    limits: StoreLimits,
    records: BTreeMap<(u8, [u8; 16]), StoredRecord>,
    /// Publisher DHT ID → (window start, records created or changed in it).
    publishers: BTreeMap<[u8; 16], (Instant, u32)>,
    /// Records arriving in parts: (publisher, kind, key) → what came so far.
    partials: BTreeMap<([u8; 16], u8, [u8; 16]), Partial>,
}

impl Store {
    /// An empty store.
    pub fn new(limits: StoreLimits) -> Self {
        Store {
            limits,
            records: BTreeMap::new(),
            publishers: BTreeMap::new(),
            partials: BTreeMap::new(),
        }
    }

    /// Number of records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The live record `(kind, key)`.
    pub fn get(&self, now: Instant, kind: u8, key: &DhtId) -> Option<&StoredRecord> {
        self.records.get(&(kind, key.0)).filter(|r| r.expires > now)
    }

    /// Drops expired records and allowance windows.
    pub fn expire(&mut self, now: Instant) {
        self.records.retain(|_, r| r.expires > now);
        self.publishers
            .retain(|_, (start, _)| now.since_us(*start) < HOUR_US);
        self.partials
            .retain(|_, p| now.since_ms(p.started) < PARTIAL_MS);
    }

    /// Records being received in parts.
    pub fn partials(&self) -> usize {
        self.partials.len()
    }

    /// Handles a STORE_PART from `publisher`: keeps the part, and once every part came, stores
    /// the record as [`Self::put`] does. Returns [`stored::PART`] while parts are missing.
    #[allow(clippy::too_many_arguments)]
    pub fn put_part(
        &mut self,
        now: Instant,
        unix_now: u64,
        me: &DhtId,
        kind: u8,
        key: &DhtId,
        part: &Part<'_>,
        publisher: &DhtId,
        v: &dyn Verifier,
    ) -> u8 {
        if part.check().is_err() {
            return stored::INVALID;
        }
        let count = usize::from(part.count);
        if (count - 1) * PART_LEN >= record::max_len(kind) {
            return stored::TOO_BIG;
        }
        if !self.allowance_left(now, publisher) {
            return stored::RATE_LIMITED;
        }
        let id = (publisher.0, kind, key.0);
        let fresh = |p: &Partial| {
            p.digest == part.digest && p.count == part.count && now.since_ms(p.started) < PARTIAL_MS
        };
        if !self.partials.get(&id).is_some_and(fresh) {
            self.partials.remove(&id);
            if self.partials.len() >= MAX_PARTIALS {
                self.partials
                    .retain(|_, p| now.since_ms(p.started) < PARTIAL_MS);
            }
            let mine = self.partials.keys().filter(|k| k.0 == publisher.0).count();
            if self.partials.len() >= MAX_PARTIALS || mine >= PARTIALS_PER_PUBLISHER {
                return stored::FULL;
            }
            self.partials.insert(
                id,
                Partial {
                    digest: part.digest,
                    count: part.count,
                    have: 0,
                    buf: alloc::vec![0u8; count * PART_LEN],
                    len: count * PART_LEN,
                    started: now,
                },
            );
        }
        let Some(p) = self.partials.get_mut(&id) else {
            return stored::FULL;
        };
        let at = usize::from(part.index) * PART_LEN;
        p.buf[at..at + part.bytes.len()].copy_from_slice(part.bytes);
        if part.index + 1 == part.count {
            p.len = at + part.bytes.len();
        }
        p.have |= 1 << part.index;
        if u32::from(p.have) != (1u32 << count) - 1 {
            return stored::PART;
        }
        let Some(mut p) = self.partials.remove(&id) else {
            return stored::FULL;
        };
        p.buf.truncate(p.len);
        if record_digest(&p.buf) != p.digest {
            return stored::INVALID;
        }
        self.put(now, unix_now, me, kind, key, &p.buf, Some(publisher), v)
    }

    /// Handles a STORE from `publisher` (`None`: this node's own record, no allowance); `me` is
    /// this node's ID (decides what to drop when full). Returns a [`stored`] status.
    #[allow(clippy::too_many_arguments)]
    pub fn put(
        &mut self,
        now: Instant,
        unix_now: u64,
        me: &DhtId,
        kind: u8,
        key: &DhtId,
        rec: &[u8],
        publisher: Option<&DhtId>,
        v: &dyn Verifier,
    ) -> u8 {
        if rec.len() > record::max_len(kind) {
            return stored::TOO_BIG;
        }
        if publisher.is_some_and(|p| !self.allowance_left(now, p)) {
            return stored::RATE_LIMITED;
        }
        let lifetime_s = self.limits.lifetime_ms / 1000;
        let expires = now.add_ms(self.limits.lifetime_ms);
        let new = match kind {
            KIND_LOCATOR => match record::verify_locator(v, key, rec, unix_now, lifetime_s) {
                Ok((loc, ver)) => {
                    let old = self.get(now, kind, key);
                    match merge_locator(old, &loc, &ver, unix_now, lifetime_s) {
                        Ok(Some(r)) => StoredRecord { expires, ..r },
                        Ok(None) => {
                            // Same content: a refresh, which costs no allowance.
                            if let Some(r) = self.records.get_mut(&(kind, key.0)) {
                                r.expires = expires;
                            }
                            return stored::OK;
                        }
                        Err(s) => return s,
                    }
                }
                Err(RecordError::Stale) => return stored::STALE,
                Err(RecordError::Invalid) => return stored::INVALID,
            },
            _ => match record::verify_record(v, kind, key, rec, unix_now, lifetime_s) {
                Ok(order) => {
                    if let Some(old) = self.get(now, kind, key) {
                        if order < old.order {
                            return stored::STALE;
                        }
                        if old.bytes == rec {
                            if let Some(r) = self.records.get_mut(&(kind, key.0)) {
                                r.expires = expires;
                            }
                            return stored::OK;
                        }
                    }
                    StoredRecord {
                        bytes: rec.to_vec(),
                        order,
                        expires,
                        area: AreaId([0; 8]),
                        entries: Vec::new(),
                    }
                }
                Err(RecordError::Stale) => return stored::STALE,
                Err(RecordError::Invalid) => return stored::INVALID,
            },
        };
        let large = rec.len() > super::wire::MAX_RECORD;
        if large
            && !self.records.contains_key(&(kind, key.0))
            && self
                .records
                .values()
                .filter(|r| r.bytes.len() > super::wire::MAX_RECORD)
                .count()
                >= self.limits.max_large_records
        {
            self.expire(now);
            if !self.evict_farther_large(me, key) {
                return stored::FULL;
            }
        }
        if !self.records.contains_key(&(kind, key.0))
            && self.records.len() >= self.limits.max_records
        {
            self.expire(now);
            if self.records.len() >= self.limits.max_records && !self.evict_farther(me, key) {
                return stored::FULL;
            }
        }
        if publisher.is_some_and(|p| !self.charge(now, p)) {
            return stored::RATE_LIMITED;
        }
        self.records.insert((kind, key.0), new);
        stored::OK
    }

    fn allowance_left(&self, now: Instant, publisher: &DhtId) -> bool {
        match self.publishers.get(&publisher.0) {
            Some((start, n)) if now.since_us(*start) < HOUR_US => {
                *n < self.limits.per_publisher_hour
            }
            _ => self.limits.per_publisher_hour > 0,
        }
    }

    fn charge(&mut self, now: Instant, publisher: &DhtId) -> bool {
        if !self.publishers.contains_key(&publisher.0)
            && self.publishers.len() >= self.limits.max_publishers
        {
            self.publishers
                .retain(|_, (start, _)| now.since_us(*start) < HOUR_US);
            if self.publishers.len() >= self.limits.max_publishers {
                return false;
            }
        }
        let e = self.publishers.entry(publisher.0).or_insert((now, 0));
        if now.since_us(e.0) >= HOUR_US {
            *e = (now, 0);
        }
        if e.1 >= self.limits.per_publisher_hour {
            return false;
        }
        e.1 += 1;
        true
    }

    /// Drops the large record farthest from `me` if `key` is closer to `me` than it, or there is
    /// room again after expiry.
    fn evict_farther_large(&mut self, me: &DhtId, key: &DhtId) -> bool {
        let large = |r: &StoredRecord| r.bytes.len() > super::wire::MAX_RECORD;
        if self.records.values().filter(|r| large(r)).count() < self.limits.max_large_records {
            return true;
        }
        let far = self
            .records
            .iter()
            .filter(|(_, r)| large(r))
            .map(|(k, _)| *k)
            .max_by_key(|(_, k)| me.distance(&DhtId(*k)));
        match far {
            Some(f) if me.distance(&DhtId(f.1)) > me.distance(key) => {
                self.records.remove(&f);
                true
            }
            _ => false,
        }
    }

    /// Drops the record farthest from `me` if `key` is closer to `me` than it.
    fn evict_farther(&mut self, me: &DhtId, key: &DhtId) -> bool {
        let far = self
            .records
            .keys()
            .max_by_key(|(_, k)| me.distance(&DhtId(*k)))
            .copied();
        match far {
            Some(f) if me.distance(&DhtId(f.1)) > me.distance(key) => {
                self.records.remove(&f);
                true
            }
            _ => false,
        }
    }
}

/// Merges a verified incoming locator with the stored one. `Ok(None)`: nothing changes.
fn merge_locator(
    old: Option<&StoredRecord>,
    loc: &record::LocatorRef<'_>,
    ver: &record::VerifiedLocator,
    unix_now: u64,
    lifetime_s: u64,
) -> Result<Option<StoredRecord>, u8> {
    let seq = ver.announce.sequence;
    let area = ver.announce.area;
    // Candidate entries: (boundary key, published_at, cert, signature).
    let mut cands: Vec<(PublicKey, u64, &[u8], &[u8; 64])> = ver
        .entries
        .iter()
        .map(|e| {
            let r = &loc.entries[e.index];
            (e.boundary_key, e.published_at, r.cert, r.signature)
        })
        .collect();
    let mut announce = loc.announce;
    let old_parsed;
    if let Some(old) = old {
        if seq < old.order {
            return Err(stored::STALE);
        }
        old_parsed = record::parse_locator(&old.bytes).map_err(|_| stored::INVALID)?;
        if seq == old.order {
            // Same announce sequence: keep the announce already held.
            announce = old_parsed.announce;
        }
        if old.area == area {
            for (i, &(bk, at)) in old.entries.iter().enumerate() {
                if at.saturating_add(lifetime_s) < unix_now {
                    continue;
                }
                let r = &old_parsed.entries[i];
                cands.push((bk, at, r.cert, r.signature));
            }
        }
    }
    // One entry per boundary (its newest), then the most recently published first.
    cands.sort_by_key(|c| core::cmp::Reverse(c.1));
    let mut kept: Vec<(PublicKey, u64, &[u8], &[u8; 64])> = Vec::new();
    for c in cands {
        if kept.len() < MAX_LOCATOR_ENTRIES && !kept.iter().any(|k| k.0 == c.0) {
            kept.push(c);
        }
    }
    loop {
        let refs: Vec<EntryRef<'_>> = kept
            .iter()
            .map(|k| EntryRef {
                cert: k.2,
                published_at: k.1,
                signature: k.3,
            })
            .collect();
        match build_locator(announce, &refs) {
            Ok(bytes) => {
                if old.is_some_and(|o| o.bytes == bytes) {
                    return Ok(None);
                }
                return Ok(Some(StoredRecord {
                    bytes,
                    order: seq,
                    expires: Instant(0),
                    area,
                    entries: kept.iter().map(|k| (k.0, k.1)).collect(),
                }));
            }
            Err(_) if kept.len() > 1 => {
                kept.pop();
            }
            Err(_) => return Err(stored::TOO_BIG),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::record::AreaVerifier;
    use super::super::record::tests::{LIFE, NOW, fixture};
    use super::*;

    fn limits() -> StoreLimits {
        StoreLimits {
            max_records: 3,
            per_publisher_hour: 64,
            max_publishers: 4,
            lifetime_ms: LIFE * 1000,
            max_large_records: 2,
        }
    }

    fn entries_of(s: &Store, key: &DhtId) -> Vec<u64> {
        let r = s.get(Instant(0), KIND_LOCATOR, key).unwrap();
        r.entries.iter().map(|e| e.1).collect()
    }

    #[test]
    fn newest_sequence_and_four_newest_entries() {
        let v = AreaVerifier::default();
        let f = fixture(10);
        let key = DhtId(f.address.0);
        let me = DhtId([0; 16]);
        let p = DhtId([9; 16]);
        let mut s = Store::new(limits());
        let t = Instant(0);
        let put =
            |s: &mut Store, rec: &[u8]| s.put(t, NOW, &me, KIND_LOCATOR, &key, rec, Some(&p), &v);
        assert_eq!(put(&mut s, &f.locator(5, &[(0, NOW - 50)])), stored::OK);
        // Same sequence, other boundaries: merged, newest first.
        assert_eq!(
            put(&mut s, &f.locator(5, &[(1, NOW - 40), (2, NOW - 30)])),
            stored::OK
        );
        assert_eq!(entries_of(&s, &key), [NOW - 30, NOW - 40, NOW - 50]);
        // Two more: only the 4 most recently published stay.
        assert_eq!(
            put(&mut s, &f.locator(5, &[(3, NOW - 20), (4, NOW - 10)])),
            stored::OK
        );
        assert_eq!(
            entries_of(&s, &key),
            [NOW - 10, NOW - 20, NOW - 30, NOW - 40]
        );
        // A boundary republishing replaces its own entry.
        assert_eq!(put(&mut s, &f.locator(5, &[(2, NOW)])), stored::OK);
        assert_eq!(entries_of(&s, &key), [NOW, NOW - 10, NOW - 20, NOW - 40]);
        // Older sequence: stale. Newer: replaces the announce, keeps same-area entries.
        assert_eq!(put(&mut s, &f.locator(4, &[(5, NOW)])), stored::STALE);
        assert_eq!(put(&mut s, &f.locator(6, &[(5, NOW + 1)])), stored::OK);
        let r = s.get(t, KIND_LOCATOR, &key).unwrap();
        assert_eq!(r.order, 6);
        assert_eq!(r.entries.len(), 4);
        // Identical content is a refresh; the result always verifies.
        let bytes = r.bytes.clone();
        assert_eq!(put(&mut s, &bytes), stored::OK);
        assert!(record::verify_locator(&v, &key, &bytes, NOW, LIFE).is_ok());
        // Invalid.
        let mut bad = bytes.clone();
        bad[20] ^= 1;
        assert_eq!(put(&mut s, &bad), stored::INVALID);
        // Expiry.
        s.expire(t.add_ms(LIFE * 1000));
        assert!(s.is_empty());
    }

    #[test]
    fn publisher_allowance_and_capacity() {
        let v = AreaVerifier::default();
        let me = DhtId([0; 16]);
        let mut l = limits();
        l.per_publisher_hour = 2;
        let mut s = Store::new(l);
        let fs: Vec<_> = (20..25).map(fixture).collect();
        let t = Instant(0);
        let p = DhtId([1; 16]);
        let key = |i: usize| DhtId(fs[i].address.0);
        let rec = |i: usize, seq| fs[i].locator(seq, &[(0, NOW)]);
        assert_eq!(
            s.put(t, NOW, &me, 0, &key(0), &rec(0, 1), Some(&p), &v),
            stored::OK
        );
        // A refresh doesn't count.
        assert_eq!(
            s.put(t, NOW, &me, 0, &key(0), &rec(0, 1), Some(&p), &v),
            stored::OK
        );
        assert_eq!(
            s.put(t, NOW, &me, 0, &key(1), &rec(1, 1), Some(&p), &v),
            stored::OK
        );
        assert_eq!(
            s.put(t, NOW, &me, 0, &key(2), &rec(2, 1), Some(&p), &v),
            stored::RATE_LIMITED
        );
        // A new hour.
        let t2 = t.add_ms(3600 * 1000);
        assert_eq!(
            s.put(t2, NOW, &me, 0, &key(2), &rec(2, 1), Some(&p), &v),
            stored::OK
        );
        // Full (3 records): a 4th goes in only if it is closer to `me` than the farthest.
        let p2 = DhtId([2; 16]);
        let far = (0..3).map(key).max_by_key(|k| me.distance(k)).unwrap();
        let st = s.put(t2, NOW, &me, 0, &key(3), &rec(3, 1), Some(&p2), &v);
        if me.distance(&key(3)) < me.distance(&far) {
            assert_eq!(st, stored::OK);
            assert!(s.get(t2, 0, &far).is_none());
        } else {
            assert_eq!(st, stored::FULL);
        }
        assert_eq!(s.len(), 3);
    }
}

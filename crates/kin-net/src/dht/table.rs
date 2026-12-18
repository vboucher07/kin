//! The Kademlia routing table (docs/milestone-5.md §3.1, §3.4): 128 buckets of *k* verified
//! contacts ordered least-recently-seen first, at most 2 contacts per backbone neighbour in a
//! bucket, one waiting candidate per full bucket (it replaces the least-recently-seen contact only
//! if that one stops answering).

use alloc::vec::Vec;

use crate::time::Instant;

use super::{Contact, DhtId, NeighbourId};

/// A contact in a bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// Who.
    pub contact: Contact,
    /// The backbone neighbour its PONG came through.
    pub neighbour: NeighbourId,
    /// Last answer from it.
    pub last_seen: Instant,
    /// Requests it failed to answer since its last answer.
    pub fails: u8,
}

#[derive(Debug, Clone, Default)]
struct Bucket {
    /// Least recently seen first.
    entries: Vec<Entry>,
    /// A verified contact waiting for a slot.
    candidate: Option<Entry>,
    /// Last lookup into this bucket's range (refresh timer).
    touched: Instant,
}

/// What [`Table::insert`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insert {
    /// Added or updated.
    Added,
    /// The bucket is full: the contact became its candidate; the caller should PING the returned
    /// least-recently-seen contact and call [`Table::failed`] if it doesn't answer.
    Candidate(Contact),
    /// Refused: its own ID, the per-neighbour cap, or a full bucket that already has a candidate.
    Refused,
}

/// The routing table.
#[derive(Debug, Clone)]
pub struct Table {
    me: DhtId,
    k: usize,
    per_neighbour: usize,
    max_fails: u8,
    buckets: Vec<Bucket>,
}

impl Table {
    /// An empty table for `me`.
    pub fn new(me: DhtId, k: usize, per_neighbour: usize, max_fails: u8) -> Self {
        Table {
            me,
            k,
            per_neighbour,
            max_fails,
            buckets: (0..128).map(|_| Bucket::default()).collect(),
        }
    }

    /// The bucket of `id`: the length of the prefix it shares with this node's ID.
    pub fn bucket_of(&self, id: &DhtId) -> Option<usize> {
        let d = u128::from_be_bytes(self.me.distance(id));
        (d != 0).then(|| d.leading_zeros() as usize)
    }

    /// Number of contacts.
    pub fn len(&self) -> usize {
        self.buckets.iter().map(|b| b.entries.len()).sum()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The entry for `id`.
    pub fn get(&self, id: &DhtId) -> Option<&Entry> {
        let b = self.bucket_of(id)?;
        self.buckets[b].entries.iter().find(|e| e.contact.id == *id)
    }

    /// All entries.
    pub fn iter(&self) -> impl Iterator<Item = &Entry> {
        self.buckets.iter().flat_map(|b| b.entries.iter())
    }

    /// Whether a new verified contact with this ID could join (has a slot, a free candidate
    /// slot, and room under the per-neighbour cap). Saves PINGs that couldn't add anything.
    pub fn would_take(&self, id: &DhtId, neighbour: Option<NeighbourId>) -> bool {
        let Some(b) = self.bucket_of(id) else {
            return false;
        };
        let bucket = &self.buckets[b];
        if bucket.entries.iter().any(|e| e.contact.id == *id) {
            return false;
        }
        if let Some(n) = neighbour
            && bucket.entries.iter().filter(|e| e.neighbour == n).count() >= self.per_neighbour
        {
            return false;
        }
        bucket.entries.len() < self.k || bucket.candidate.is_none()
    }

    /// Adds a verified contact (its PONG checked, or vouched for by a verified area announce).
    pub fn insert(&mut self, contact: Contact, neighbour: NeighbourId, now: Instant) -> Insert {
        let Some(b) = self.bucket_of(&contact.id) else {
            return Insert::Refused;
        };
        let (k, cap) = (self.k, self.per_neighbour);
        let bucket = &mut self.buckets[b];
        let entry = Entry {
            contact,
            neighbour,
            last_seen: now,
            fails: 0,
        };
        if let Some(i) = bucket
            .entries
            .iter()
            .position(|e| e.contact.id == contact.id)
        {
            let mut e = bucket.entries.remove(i);
            // A different neighbour must still respect the cap.
            if e.neighbour != neighbour
                && bucket
                    .entries
                    .iter()
                    .filter(|x| x.neighbour == neighbour)
                    .count()
                    < cap
            {
                e.neighbour = neighbour;
            }
            e.contact.area = contact.area;
            e.last_seen = now;
            e.fails = 0;
            bucket.entries.push(e);
            return Insert::Added;
        }
        if bucket
            .entries
            .iter()
            .filter(|e| e.neighbour == neighbour)
            .count()
            >= cap
        {
            return Insert::Refused;
        }
        if bucket.entries.len() < k {
            bucket.entries.push(entry);
            return Insert::Added;
        }
        if bucket.candidate.is_some_and(|c| c.contact.id != contact.id) {
            return Insert::Refused;
        }
        bucket.candidate = Some(entry);
        Insert::Candidate(bucket.entries[0].contact)
    }

    /// `id` answered a request: it becomes the most recently seen of its bucket.
    pub fn seen(&mut self, id: &DhtId, now: Instant) {
        let Some(b) = self.bucket_of(id) else { return };
        let bucket = &mut self.buckets[b];
        if let Some(i) = bucket.entries.iter().position(|e| e.contact.id == *id) {
            let mut e = bucket.entries.remove(i);
            e.last_seen = now;
            e.fails = 0;
            bucket.entries.push(e);
            // The least-recently-seen contact answered its probe: the candidate loses.
            if i == 0 && bucket.entries.len() >= self.k {
                bucket.candidate = None;
            }
        }
    }

    /// `id` didn't answer. After `max_fails` misses in a row (or at once when `evict`, a failed
    /// liveness probe) it is dropped and the bucket's candidate takes its place. Returns true if
    /// it was dropped.
    pub fn failed(&mut self, id: &DhtId, evict: bool) -> bool {
        let Some(b) = self.bucket_of(id) else {
            return false;
        };
        let max = self.max_fails;
        let bucket = &mut self.buckets[b];
        let Some(i) = bucket.entries.iter().position(|e| e.contact.id == *id) else {
            return false;
        };
        bucket.entries[i].fails = bucket.entries[i].fails.saturating_add(1);
        if !evict && bucket.entries[i].fails < max {
            return false;
        }
        bucket.entries.remove(i);
        if let Some(c) = bucket.candidate.take() {
            bucket.entries.push(c);
        }
        true
    }

    /// Up to `n` contacts closest to `target`, closest first.
    pub fn closest(&self, target: &DhtId, n: usize) -> Vec<Contact> {
        let mut all: Vec<Contact> = self.iter().map(|e| e.contact).collect();
        all.sort_by_key(|c| target.distance(&c.id));
        all.truncate(n);
        all
    }

    /// Marks bucket `b` as looked up at `now`.
    pub fn touch_bucket(&mut self, b: usize, now: Instant) {
        if let Some(bucket) = self.buckets.get_mut(b) {
            bucket.touched = now;
        }
    }

    /// Buckets up to the deepest non-empty one (plus one) not looked up since `before`.
    pub fn stale_buckets(&self, before: Instant) -> Vec<usize> {
        let deepest = self
            .buckets
            .iter()
            .rposition(|b| !b.entries.is_empty())
            .map_or(0, |d| d + 1);
        (0..=deepest.min(127))
            .filter(|&b| self.buckets[b].touched < before)
            .collect()
    }

    /// A random ID in bucket `b`'s range, from 16 random bytes.
    pub fn random_id_in(&self, b: usize, random: [u8; 16]) -> DhtId {
        let me = u128::from_be_bytes(self.me.0);
        let r = u128::from_be_bytes(random);
        // Keep the first `b` bits of `me`, flip bit `b`, random below.
        let low_mask = if b >= 127 { 0 } else { u128::MAX >> (b + 1) };
        let flip = 1u128 << (127 - b);
        let id = ((me & !low_mask) ^ flip) | (r & low_mask);
        DhtId(id.to_be_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::super::AreaId;
    use super::*;

    fn c(id: [u8; 16]) -> Contact {
        Contact {
            id: DhtId(id),
            area: AreaId([1; 8]),
        }
    }

    fn id_in_bucket0(n: u8) -> [u8; 16] {
        let mut id = [0u8; 16];
        id[0] = 0x80;
        id[15] = n;
        id
    }

    #[test]
    fn buckets_lrs_and_candidates() {
        let mut t = Table::new(DhtId([0; 16]), 3, 2, 2);
        assert_eq!(t.bucket_of(&DhtId([0; 16])), None);
        assert_eq!(t.bucket_of(&DhtId(id_in_bucket0(1))), Some(0));
        let mut one = [0u8; 16];
        one[15] = 1;
        assert_eq!(t.bucket_of(&DhtId(one)), Some(127));
        let now = Instant(0);
        assert_eq!(t.insert(c(id_in_bucket0(1)), 1, now), Insert::Added);
        assert_eq!(t.insert(c(id_in_bucket0(2)), 2, now), Insert::Added);
        assert_eq!(t.insert(c(id_in_bucket0(3)), 3, now), Insert::Added);
        // Full: the newcomer waits as the candidate; the LRS (1) is to be probed.
        assert!(t.would_take(&DhtId(id_in_bucket0(4)), Some(4)));
        assert_eq!(
            t.insert(c(id_in_bucket0(4)), 4, now),
            Insert::Candidate(c(id_in_bucket0(1)))
        );
        assert!(!t.would_take(&DhtId(id_in_bucket0(5)), Some(5)));
        assert_eq!(t.insert(c(id_in_bucket0(5)), 5, now), Insert::Refused);
        // The LRS answers: it stays (now most recent) and the candidate loses.
        t.seen(&DhtId(id_in_bucket0(1)), Instant(5));
        assert_eq!(
            t.insert(c(id_in_bucket0(5)), 5, now),
            Insert::Candidate(c(id_in_bucket0(2)))
        );
        // The new LRS (2) fails its probe: 5 takes its place.
        assert!(t.failed(&DhtId(id_in_bucket0(2)), true));
        assert!(t.get(&DhtId(id_in_bucket0(5))).is_some());
        assert!(t.get(&DhtId(id_in_bucket0(2))).is_none());
        // Ordinary failures: dropped after 2 misses.
        assert!(!t.failed(&DhtId(id_in_bucket0(3)), false));
        assert!(t.failed(&DhtId(id_in_bucket0(3)), false));
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn per_neighbour_cap() {
        let mut t = Table::new(DhtId([0; 16]), 8, 2, 2);
        let now = Instant(0);
        assert_eq!(t.insert(c(id_in_bucket0(1)), 7, now), Insert::Added);
        assert_eq!(t.insert(c(id_in_bucket0(2)), 7, now), Insert::Added);
        assert!(!t.would_take(&DhtId(id_in_bucket0(3)), Some(7)));
        assert_eq!(t.insert(c(id_in_bucket0(3)), 7, now), Insert::Refused);
        assert_eq!(t.insert(c(id_in_bucket0(3)), 8, now), Insert::Added);
        // Another bucket has its own allowance.
        let mut other = [0u8; 16];
        other[0] = 0x40;
        assert_eq!(t.insert(c(other), 7, now), Insert::Added);
    }

    #[test]
    fn closest_and_random_ids() {
        let me = DhtId([0x5a; 16]);
        let mut t = Table::new(me, 8, 8, 2);
        let mut seed = 1u64;
        for _ in 0..200 {
            let mut id = [0u8; 16];
            for b in &mut id {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *b = seed as u8;
            }
            t.insert(c(id), (seed % 1000) as u32, Instant(0));
        }
        let target = DhtId([0x33; 16]);
        let cl = t.closest(&target, 8);
        assert_eq!(cl.len(), 8);
        assert!(
            cl.windows(2)
                .all(|w| target.distance(&w[0].id) <= target.distance(&w[1].id))
        );
        for b in [0, 1, 7, 64, 126, 127] {
            let id = t.random_id_in(b, [0xff; 16]);
            assert_eq!(t.bucket_of(&id), Some(b));
            let id = t.random_id_in(b, [0; 16]);
            assert_eq!(t.bucket_of(&id), Some(b));
        }
    }
}

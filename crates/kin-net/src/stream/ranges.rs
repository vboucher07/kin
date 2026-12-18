//! A capacity-bounded set of disjoint half-open `u64` ranges, kept sorted and merged.
//!
//! Used for received packet numbers, received stream bytes, acknowledged stream bytes and
//! stream bytes awaiting retransmission. The capacity is a number of *ranges* (holes + 1),
//! not bytes, so it stays tiny on an MCU. What happens when it's full depends on the use, so
//! there are three insert flavours.
//!
//! The ranges live in a [`RangeStore`]: a fixed array (`[(u64, u64); R]`, no allocation), or
//! with the `alloc` feature a [`VecRanges`] that grows on demand up to `R` ranges and can be
//! released, so an idle stream slot costs a few bytes instead of `16 × R`.

/// Backing store of a range set: a slice of ranges whose length is the capacity available
/// right now.
pub trait RangeStore: AsRef<[(u64, u64)]> + AsMut<[(u64, u64)]> + core::fmt::Debug {
    /// An empty store.
    fn empty() -> Self;
    /// Makes room for at least `n` ranges; `false` if the store can never hold that many.
    fn reserve(&mut self, n: usize) -> bool;
    /// Gives back memory (the set is empty). No-op for fixed arrays.
    fn release(&mut self) {}
}

impl<const R: usize> RangeStore for [(u64, u64); R] {
    fn empty() -> Self {
        [(0, 0); R]
    }
    fn reserve(&mut self, n: usize) -> bool {
        n <= R
    }
}

/// A heap range store holding at most `R` ranges, allocated as needed.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, Default)]
pub struct VecRanges<const R: usize>(alloc::vec::Vec<(u64, u64)>);

#[cfg(feature = "alloc")]
impl<const R: usize> AsRef<[(u64, u64)]> for VecRanges<R> {
    fn as_ref(&self) -> &[(u64, u64)] {
        &self.0
    }
}

#[cfg(feature = "alloc")]
impl<const R: usize> AsMut<[(u64, u64)]> for VecRanges<R> {
    fn as_mut(&mut self) -> &mut [(u64, u64)] {
        &mut self.0
    }
}

#[cfg(feature = "alloc")]
impl<const R: usize> RangeStore for VecRanges<R> {
    fn empty() -> Self {
        VecRanges(alloc::vec::Vec::new())
    }
    fn reserve(&mut self, n: usize) -> bool {
        if n > R {
            return false;
        }
        if n > self.0.len() {
            let len = n.max(2 * self.0.len()).max(4).min(R);
            self.0.resize(len, (0, 0));
        }
        true
    }
    fn release(&mut self) {
        self.0 = alloc::vec::Vec::new();
    }
}

/// Sorted, disjoint, non-touching `[start, end)` ranges, as many as the store allows.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RangeSet<S> {
    r: S,
    len: usize,
}

/// A range set in a fixed array of `R` ranges.
pub(crate) type FixedRanges<const R: usize> = RangeSet<[(u64, u64); R]>;

impl<S: RangeStore> RangeSet<S> {
    pub(crate) fn new() -> Self {
        RangeSet {
            r: S::empty(),
            len: 0,
        }
    }

    /// Empties the set and gives back the store's memory.
    pub(crate) fn release(&mut self) {
        self.len = 0;
        self.r.release();
    }

    pub(crate) fn as_slice(&self) -> &[(u64, u64)] {
        &self.r.as_ref()[..self.len]
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn first(&self) -> Option<(u64, u64)> {
        self.as_slice().first().copied()
    }

    pub(crate) fn clear(&mut self) {
        self.len = 0;
    }

    pub(crate) fn contains(&self, x: u64) -> bool {
        self.as_slice().iter().any(|&(s, e)| s <= x && x < e)
    }

    /// Inserts `[s, e)`, merging with overlapping or touching ranges. Returns `false` (and
    /// leaves the set unchanged) if a new range would be needed but the set is full.
    pub(crate) fn insert(&mut self, s: u64, e: u64) -> bool {
        if s >= e {
            return true;
        }
        let v = &self.r.as_ref()[..self.len];
        // First range that ends at or after `s` (could touch or overlap).
        let i = v.partition_point(|&(_, re)| re < s);
        // First range that starts after `e` (can't touch).
        let j = v.partition_point(|&(rs, _)| rs <= e);
        if i == j {
            if !self.r.reserve(self.len + 1) {
                return false;
            }
            let r = self.r.as_mut();
            r.copy_within(i..self.len, i + 1);
            r[i] = (s, e);
            self.len += 1;
        } else {
            let r = self.r.as_mut();
            let merged = (s.min(r[i].0), e.max(r[j - 1].1));
            r[i] = merged;
            r.copy_within(j..self.len, i + 1);
            self.len -= j - i - 1;
        }
        true
    }

    /// Inserts `[s, e)`; when full, merges ranges across their smallest gap first, so the set
    /// becomes a *superset* of what was inserted. For "bytes to retransmit", where sending a
    /// little extra is harmless but forgetting a range would stall the stream.
    pub(crate) fn insert_superset(&mut self, s: u64, e: u64) {
        while !self.insert(s, e) {
            if self.len < 2 {
                // R == 1 (or 0): widen the single range to cover both.
                if self.r.reserve(1)
                    && let Some(f) = self.r.as_mut().first_mut()
                {
                    *f = if self.len == 0 {
                        (s, e)
                    } else {
                        (f.0.min(s), f.1.max(e))
                    };
                    self.len = 1;
                }
                return;
            }
            let r = self.r.as_mut();
            let mut best = 0;
            for k in 1..self.len - 1 {
                if r[k + 1].0 - r[k].1 < r[best + 1].0 - r[best].1 {
                    best = k;
                }
            }
            r[best].1 = r[best + 1].1;
            r.copy_within(best + 2..self.len, best + 1);
            self.len -= 1;
        }
    }

    /// Inserts `[s, e)`; when full, forgets the lowest range to make room (or drops the new
    /// one if it would itself be the lowest). For received packet numbers: forgetting an old
    /// range only means the peer may retransmit something we already have.
    pub(crate) fn insert_drop_lowest(&mut self, s: u64, e: u64) {
        while !self.insert(s, e) {
            if self.len == 0 || self.r.as_ref()[0].0 > e {
                return;
            }
            self.r.as_mut().copy_within(1..self.len, 0);
            self.len -= 1;
        }
    }

    /// Removes everything below `x`.
    pub(crate) fn remove_below(&mut self, x: u64) {
        let k = self.as_slice().partition_point(|&(_, e)| e <= x);
        self.r.as_mut().copy_within(k..self.len, 0);
        self.len -= k;
        if let Some(f) = self.as_slice().first().copied() {
            self.r.as_mut()[0].0 = f.0.max(x);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_merges() {
        let mut s = FixedRanges::<5>::new();
        assert!(s.insert(10, 20));
        assert!(s.insert(30, 40));
        assert!(s.insert(20, 30));
        assert_eq!(s.as_slice(), &[(10, 40)]);
        assert!(s.insert(0, 5));
        assert!(s.insert(50, 60));
        assert!(s.insert(70, 80));
        assert!(s.insert(90, 95));
        assert!(!s.insert(85, 86));
        assert!(s.insert(3, 75));
        assert_eq!(s.as_slice(), &[(0, 80), (90, 95)]);
        s.remove_below(50);
        assert_eq!(s.as_slice(), &[(50, 80), (90, 95)]);
        s.remove_below(85);
        assert_eq!(s.as_slice(), &[(90, 95)]);
    }

    #[test]
    fn superset_and_drop_lowest() {
        let mut s = FixedRanges::<2>::new();
        s.insert_superset(0, 1);
        s.insert_superset(10, 11);
        s.insert_superset(100, 101);
        assert_eq!(s.as_slice(), &[(0, 11), (100, 101)]);
        let mut s = FixedRanges::<1>::new();
        s.insert_superset(5, 6);
        s.insert_superset(1, 2);
        assert_eq!(s.as_slice(), &[(1, 6)]);
        let mut s = FixedRanges::<2>::new();
        s.insert_drop_lowest(0, 1);
        s.insert_drop_lowest(5, 6);
        s.insert_drop_lowest(9, 10);
        assert_eq!(s.as_slice(), &[(5, 6), (9, 10)]);
        s.insert_drop_lowest(2, 3);
        assert_eq!(s.as_slice(), &[(5, 6), (9, 10)]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn vec_store_grows_to_its_limit_and_releases() {
        let mut s = RangeSet::<VecRanges<6>>::new();
        assert!(s.r.as_ref().is_empty());
        for k in 0..6 {
            assert!(s.insert(10 * k, 10 * k + 1));
        }
        assert!(!s.insert(100, 101));
        assert_eq!(s.r.as_ref().len(), 6);
        s.insert_superset(100, 101);
        assert_eq!(s.as_slice().len(), 6);
        s.release();
        assert!(s.is_empty() && s.r.as_ref().is_empty());
        s.insert_superset(1, 2);
        assert_eq!(s.as_slice(), &[(1, 2)]);
    }
}

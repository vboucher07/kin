//! Time as seen by the core: a monotonic microsecond counter supplied by the platform.
//!
//! Microseconds (not milliseconds) so the pacer can schedule individual packets: at 1 Gbit/s a
//! 1400-byte packet takes 11 µs on the wire. A platform with only a coarse timer may pass
//! `Instant::from_ms(ms)`; everything still works, just with coarser pacing. A `u64` of
//! microseconds wraps after about 584 000 years.

/// Microseconds since an arbitrary, platform-chosen epoch (boot, process start, ...). Monotonic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Instant(pub u64);

impl Instant {
    /// The instant `us` microseconds after the epoch.
    pub const fn from_us(us: u64) -> Instant {
        Instant(us)
    }
    /// The instant `ms` milliseconds after the epoch, saturating.
    pub const fn from_ms(ms: u64) -> Instant {
        Instant(ms.saturating_mul(1000))
    }
    /// Microseconds since the epoch.
    pub const fn as_us(self) -> u64 {
        self.0
    }
    /// Whole milliseconds since the epoch.
    pub const fn as_ms(self) -> u64 {
        self.0 / 1000
    }
    /// `self + us`, saturating.
    pub const fn add_us(self, us: u64) -> Instant {
        Instant(self.0.saturating_add(us))
    }
    /// `self + ms`, saturating.
    pub const fn add_ms(self, ms: u64) -> Instant {
        self.add_us(ms.saturating_mul(1000))
    }
    /// Microseconds from `earlier` to `self`, 0 if `earlier` is later.
    pub const fn since_us(self, earlier: Instant) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
    /// Whole milliseconds from `earlier` to `self` (rounded down), 0 if `earlier` is later.
    pub const fn since_ms(self, earlier: Instant) -> u64 {
        self.since_us(earlier) / 1000
    }
}

#[cfg(test)]
mod tests {
    use super::Instant;

    #[test]
    fn units() {
        let t = Instant::from_ms(3);
        assert_eq!(t.as_us(), 3000);
        assert_eq!(t.add_us(999).as_ms(), 3);
        assert_eq!(t.add_ms(2).since_us(t), 2000);
        assert_eq!(t.add_us(1999).since_ms(t), 1);
        assert_eq!(t.since_us(t.add_us(1)), 0);
        assert_eq!(Instant(u64::MAX - 5).add_ms(1), Instant(u64::MAX));
        assert_eq!(Instant::from_ms(u64::MAX), Instant(u64::MAX));
    }
}

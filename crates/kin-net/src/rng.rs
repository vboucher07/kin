//! Randomness supplied by the platform (OS RNG on PCs, hardware RNG on MCUs).

/// A cryptographically secure random source. Implementations must never return predictable bytes.
pub trait Rng {
    /// Fills `buf` with random bytes.
    fn fill_bytes(&mut self, buf: &mut [u8]);
}

//! SIMD ChaCha20: several keystream blocks at once, one block per vector lane.
//!
//! The 16 state words of `W` consecutive blocks are held "vertically": vector `x[i]` holds word
//! `i` of every block, lane `k` belonging to block counter `c + k`. The quarter rounds are then
//! exactly the scalar ones, applied lane-wise, and at the end a 4×4 transpose turns the vectors
//! back into per-block keystream that is XORed into the buffer.
//!
//! | target  | backend | blocks | selected |
//! |---------|---------|--------|----------|
//! | x86_64  | AVX2    | 8      | `target_feature = "avx2"` at compile time, or at run time with the `std` feature |
//! | x86_64  | SSE2    | 4      | always (part of the x86_64 baseline) |
//! | aarch64 | NEON    | 4      | always on little-endian aarch64 with NEON |
//!
//! # Unsafe
//!
//! This module is the only place in the crate where `unsafe` is allowed. It is used for:
//!
//! * unaligned vector loads/stores (`_mm_loadu_si128`, `vld1q_u8`, ...) from/to 16- or 32-byte
//!   sub-slices of `&mut [u8; 64]` blocks — always in bounds by construction;
//! * calling the AVX2 function, which is only sound on CPUs with AVX2, after checking for it.
//!
//! Everything else (the arithmetic intrinsics) is safe Rust in an environment where the target
//! feature is enabled. Every `unsafe` block has a `SAFETY:` comment.
//!
//! # Constant time
//!
//! The vector code performs the same additions, XORs and rotations as the scalar code, with no
//! table lookups and no data-dependent branches or addresses. Branches depend only on the
//! buffer length and on CPU features.
#![allow(unsafe_code)]

#[cfg(target_arch = "x86_64")]
mod avx2;
#[cfg(target_arch = "x86_64")]
mod sse2;

#[cfg(target_arch = "aarch64")]
mod neon;

#[cfg(target_arch = "x86_64")]
// SSE2 is part of the x86_64 baseline; fail the build if a target ever says otherwise.
const _: () = assert!(cfg!(target_feature = "sse2"));

/// XORs keystream into a run of whole blocks, starting at block counter `state[12]`, in groups
/// of the vector width. Returns how many leading blocks were processed (a multiple of 4); the
/// caller handles the rest with the scalar code and advances the counter by the returned count.
///
/// The caller guarantees that `state[12] + blocks.len() ≤ 2^32`, so the per-lane counters
/// `state[12] + k` never wrap.
pub(super) fn xor_blocks(state: &[u32; 16], blocks: &mut [[u8; 64]]) -> usize {
    debug_assert!(u64::from(state[12]) + blocks.len() as u64 <= 1 << 32);
    #[cfg(target_arch = "x86_64")]
    {
        let mut done = 0;
        if has_avx2() {
            done = blocks.len() / 8 * 8;
            // SAFETY: `has_avx2()` returned true, so this CPU supports AVX2 (the only
            // requirement of a `#[target_feature(enable = "avx2")]` function).
            unsafe { avx2::xor_blocks(state, &mut blocks[..done]) };
        }
        let n = (blocks.len() - done) / 4 * 4;
        // SAFETY: SSE2 is part of the x86_64 baseline, so every x86_64 CPU has it (asserted at
        // compile time above).
        unsafe { sse2::xor_blocks(state, done as u32, &mut blocks[done..done + n]) };
        done + n
    }
    #[cfg(target_arch = "aarch64")]
    {
        let n = blocks.len() / 4 * 4;
        // SAFETY: this module is only compiled with `target_feature = "neon"` enabled for the
        // whole build (see the `cfg` on `mod simd`), so the CPU has NEON.
        unsafe { neon::xor_blocks(state, &mut blocks[..n]) };
        n
    }
}

/// XORs the keystream of four blocks, counters `state[12]..state[12] + 4`, into `blocks` (used
/// to fill the keystream buffer). Unlike [`xor_blocks`] the lane counters may wrap past
/// `u32::MAX`; the caller discards those blocks.
pub(super) fn xor_blocks4(state: &[u32; 16], blocks: &mut [[u8; 64]; 4]) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: SSE2 is part of the x86_64 baseline (asserted at compile time above).
    unsafe {
        sse2::xor_blocks(state, 0, blocks)
    };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is enabled for the whole build (see the `cfg` on `mod simd`).
    unsafe {
        neon::xor_blocks(state, blocks)
    };
}

/// Whether AVX2 may be used: known at compile time.
#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
pub(super) fn has_avx2() -> bool {
    true
}

/// Whether AVX2 may be used: detected at run time once, then cached.
#[cfg(all(target_arch = "x86_64", not(target_feature = "avx2"), feature = "std"))]
pub(super) fn has_avx2() -> bool {
    use core::sync::atomic::{AtomicU8, Ordering};
    /// 0 = not checked yet, 1 = no, 2 = yes. Racing threads compute the same value.
    static CACHE: AtomicU8 = AtomicU8::new(0);
    match CACHE.load(Ordering::Relaxed) {
        0 => {
            let yes = std::is_x86_feature_detected!("avx2");
            CACHE.store(1 + u8::from(yes), Ordering::Relaxed);
            yes
        }
        v => v == 2,
    }
}

/// Whether AVX2 may be used: without `std` there is no run-time detection, so only if the build
/// enables it.
#[cfg(all(
    target_arch = "x86_64",
    not(target_feature = "avx2"),
    not(feature = "std")
))]
pub(super) fn has_avx2() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::super::block_words;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// Reference: scalar keystream XOR for `n` blocks.
    fn scalar(state: &[u32; 16], data: &mut [[u8; 64]]) {
        let mut st = *state;
        for block in data {
            let ks = block_words(&st);
            for (b, w) in block.as_chunks_mut::<4>().0.iter_mut().zip(ks) {
                *b = (u32::from_le_bytes(*b) ^ w).to_le_bytes();
            }
            st[12] = st[12].wrapping_add(1);
        }
    }

    fn random_state(rng: &mut Rng) -> [u32; 16] {
        let mut st = [0u32; 16];
        st.iter_mut().for_each(|w| *w = rng.next() as u32);
        st
    }

    /// Runs `f` on 0..=40 blocks of random data and random states and compares with scalar.
    fn check(name: &str, width: usize, f: impl Fn(&[u32; 16], &mut [[u8; 64]])) {
        let mut rng = Rng(0x5eed_0000_0000_0001);
        for n in (0..=40).map(|n| n / width * width) {
            let mut st = random_state(&mut rng);
            // Counters near the top must not lose lanes (the caller keeps them from wrapping).
            if n % 3 == 0 {
                st[12] = u32::MAX.wrapping_sub(n as u32).wrapping_add(1);
            }
            let mut data = std::vec![[0u8; 64]; n];
            data.iter_mut()
                .flatten()
                .for_each(|b| *b = rng.next() as u8);
            let mut want = data.clone();
            scalar(&st, &mut want);
            f(&st, &mut data);
            assert_eq!(data, want, "{name}, {n} blocks");
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn sse2_matches_scalar() {
        // SAFETY (all `sse2` calls here): SSE2 is part of the x86_64 baseline.
        check("sse2", 4, |st, d| unsafe {
            super::sse2::xor_blocks(st, 0, d)
        });
        // A non-zero start offset within the run.
        check("sse2+8", 4, |st, d| {
            let mut st = *st;
            st[12] = st[12].wrapping_sub(8);
            let mut pad = std::vec![[0u8; 64]; 8];
            pad.extend_from_slice(d);
            unsafe { super::sse2::xor_blocks(&st, 8, &mut pad[8..]) };
            d.copy_from_slice(&pad[8..]);
        });
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn avx2_matches_scalar() {
        if !std::is_x86_feature_detected!("avx2") {
            std::eprintln!("AVX2 not available, skipping");
            return;
        }
        check("avx2", 8, |st, d| {
            // SAFETY: AVX2 support was checked above.
            unsafe { super::avx2::xor_blocks(st, d) }
        });
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn neon_matches_scalar() {
        // SAFETY: NEON is enabled for the whole build (see the `cfg` on `mod simd`).
        check("neon", 4, |st, d| unsafe { super::neon::xor_blocks(st, d) });
    }

    #[test]
    fn dispatch_matches_scalar() {
        check("dispatch", 4, |st, d| {
            assert_eq!(super::xor_blocks(st, d), d.len());
        });
    }
}

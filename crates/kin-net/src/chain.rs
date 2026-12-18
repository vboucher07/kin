//! Post-quantum announces (docs/milestone-5.5.md §2.7, "Post-quantum announces"): each
//! announce of a chain destination carries the hash-chain value of its time slot
//! ([`ANNOUNCE_CAP_PQ_CHAIN`]), so a node that has heard the destination accepts a newer
//! sequence only from whoever knows the next chain value: the destination. A quantum computer
//! that forges Ed25519 still can't make one.
//!
//! - A chain announce's sequence is a slot × [`CHAIN_SLOT_MS`] (Unix time in ms, rounded).
//! - Epoch `k` covers slots `[k·2^22, (k+1)·2^22)` (about 388 days); its chain starts from
//!   `BLAKE2s(key = chain key, "kin/announce-chain/top/1" ‖ address ‖ k)` and steps down
//!   with [`kin_crypto::hash_chain::step`].
//! - [`continues`] is the check; [`AnnounceChain`] the destination's side.
//!
//! [`ANNOUNCE_CAP_PQ_CHAIN`]: crate::wire::packet::ANNOUNCE_CAP_PQ_CHAIN

use kin_crypto::hash_chain;

use crate::identity::Address;
pub use crate::wire::packet::{CHAIN_SLOT_MS, CHAIN_TOKEN_LEN};

/// Domain of the chain key, derived from the identity seed.
pub const KEY_DOMAIN: &[u8] = b"kin/announce-chain-key/1";
/// Domain of an epoch's top value.
pub const TOP_DOMAIN: &[u8] = b"kin/announce-chain/top/1";
/// log2 of the slots in an epoch.
pub const EPOCH_BITS: u32 = 22;
/// Slots in an epoch (2^22 × 8 s ≈ 388 days).
pub const EPOCH_SLOTS: u32 = 1 << EPOCH_BITS;
/// The destination keeps the value of every this many slots: an announce costs at most this
/// many hashes, and the chain 32 KiB.
pub const CHECKPOINT_EVERY: u32 = 4096;
/// A token may be this many slots further ahead than the time since the last one allows
/// (1 h of clock skew).
pub const SKEW_SLOTS: u64 = 450;
/// The most hashes one check takes (2^16 slots, about 6 days of missed announces).
pub const MAX_STEPS: u64 = 1 << 16;

/// The slot of a chain sequence, if it fits.
pub fn slot(sequence: u64) -> Option<u32> {
    u32::try_from(sequence / CHAIN_SLOT_MS).ok()
}

/// The epoch of a slot.
pub fn epoch(slot: u32) -> u32 {
    slot >> EPOCH_BITS
}

/// Whether an announce with `new_seq` and `new` continues the chain of the entry that took
/// `old_seq` with token `old` `elapsed_ms` ago: a token, not further ahead than the elapsed
/// time (plus [`SKEW_SLOTS`], at most [`MAX_STEPS`]), and either the same epoch's chain walked
/// back to `old`, or the first slot heard of a later epoch (trust on first use, the scheme's
/// yearly gap).
pub fn continues(
    addr: &Address,
    old_seq: u64,
    old: &[u8; CHAIN_TOKEN_LEN],
    elapsed_ms: u64,
    new_seq: u64,
    new: Option<&[u8; CHAIN_TOKEN_LEN]>,
) -> bool {
    let (Some(new), Some(o), Some(n)) = (new, slot(old_seq), slot(new_seq)) else {
        return false;
    };
    let ahead = u64::from(n.saturating_sub(o));
    if n <= o || ahead > (elapsed_ms / CHAIN_SLOT_MS + SKEW_SLOTS).min(MAX_STEPS) {
        return false;
    }
    epoch(n) != epoch(o) || hash_chain::verify(&addr.0, o, old, n, new)
}

/// A destination's chain for one epoch: what it puts in its announces.
#[cfg(feature = "alloc")]
pub struct AnnounceChain {
    addr: [u8; 16],
    epoch: u32,
    top: [u8; CHAIN_TOKEN_LEN],
    /// `cps[j]` is the value of slot `epoch start + j × CHECKPOINT_EVERY`.
    cps: alloc::vec::Vec<[u8; CHAIN_TOKEN_LEN]>,
}

#[cfg(feature = "alloc")]
impl core::fmt::Debug for AnnounceChain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The values are secrets until released: not printed.
        f.debug_struct("AnnounceChain")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "alloc")]
impl AnnounceChain {
    /// Builds epoch `epoch`'s chain for `addr` from the identity's chain key
    /// ([`crate::identity::Identity::chain_key`]): [`EPOCH_SLOTS`] hashes (about 1.2 s on a PC).
    /// `None` past the last epoch a `u32` slot can number.
    pub fn new(chain_key: &[u8; 32], addr: &Address, epoch: u32) -> Option<Self> {
        let start = epoch.checked_mul(EPOCH_SLOTS)?;
        let end = start.checked_add(EPOCH_SLOTS)?;
        let mut top = [0u8; CHAIN_TOKEN_LEN];
        let mut h = kin_crypto::blake2s::Blake2s::new_keyed(chain_key, CHAIN_TOKEN_LEN);
        h.update(TOP_DOMAIN);
        h.update(&addr.0);
        h.update(&epoch.to_le_bytes());
        h.finalize(&mut top);
        let mut cps =
            alloc::vec![[0u8; CHAIN_TOKEN_LEN]; (EPOCH_SLOTS / CHECKPOINT_EVERY) as usize];
        hash_chain::checkpoints(&addr.0, &top, start, end, CHECKPOINT_EVERY, &mut cps);
        Some(AnnounceChain {
            addr: addr.0,
            epoch,
            top,
            cps,
        })
    }

    /// The epoch this chain covers.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// The token of `slot` (at most [`CHECKPOINT_EVERY`] hashes); `None` outside the epoch.
    pub fn token(&self, slot: u32) -> Option<[u8; CHAIN_TOKEN_LEN]> {
        if epoch(slot) != self.epoch {
            return None;
        }
        let off = slot - self.epoch * EPOCH_SLOTS;
        let j = off / CHECKPOINT_EVERY + 1;
        let base = self.epoch * EPOCH_SLOTS + j.checked_mul(CHECKPOINT_EVERY)?;
        let v = match self.cps.get(j as usize) {
            Some(v) => v,
            None => &self.top,
        };
        // `base` may be one past the epoch's last slot (the top's position) when j is last.
        Some(hash_chain::walk(&self.addr, base, v, slot))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR: Address = Address([5; 16]);

    #[test]
    fn continues_checks_the_chain_and_the_time() {
        let top = [9u8; 32];
        let t = |s: u32| hash_chain::walk(&ADDR.0, 1000, &top, s);
        let seq = |s: u32| u64::from(s) * CHAIN_SLOT_MS;
        // The next slot, a skipped one, and only with time enough for skips beyond the skew.
        assert!(continues(&ADDR, seq(10), &t(10), 0, seq(11), Some(&t(11))));
        assert!(continues(&ADDR, seq(10), &t(10), 0, seq(13), Some(&t(13))));
        assert!(!continues(
            &ADDR,
            seq(10),
            &t(10),
            0,
            seq(10 + 451),
            Some(&t(461))
        ));
        assert!(continues(
            &ADDR,
            seq(10),
            &t(10),
            8_000,
            seq(10 + 451),
            Some(&t(461))
        ));
        // A wrong, missing or replayed token.
        assert!(!continues(&ADDR, seq(10), &t(10), 0, seq(11), Some(&t(12))));
        assert!(!continues(&ADDR, seq(10), &t(10), 0, seq(11), None));
        assert!(!continues(&ADDR, seq(10), &t(10), 0, seq(10), Some(&t(10))));
        // A new epoch is taken on first use, within the time bound.
        let e = EPOCH_SLOTS;
        assert!(continues(
            &ADDR,
            seq(e - 1),
            &t(10),
            0,
            seq(e),
            Some(&[1; 32])
        ));
        assert!(!continues(
            &ADDR,
            seq(e - 1),
            &t(10),
            0,
            seq(e + 500),
            Some(&[1; 32])
        ));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn destination_tokens_continue() {
        let c = AnnounceChain::new(&[3; 32], &ADDR, 53).unwrap();
        let s0 = 53 * EPOCH_SLOTS;
        let picks = [
            s0,
            s0 + 1,
            s0 + 4095,
            s0 + 4096,
            s0 + 4097,
            s0 + EPOCH_SLOTS - 1,
        ];
        let toks: alloc::vec::Vec<_> = picks.iter().map(|&s| c.token(s).unwrap()).collect();
        for w in 0..picks.len() - 1 {
            assert!(
                hash_chain::verify(&ADDR.0, picks[w], &toks[w], picks[w + 1], &toks[w + 1]),
                "slot {}",
                picks[w + 1]
            );
        }
        assert!(c.token(s0 - 1).is_none());
        assert!(c.token(s0 + EPOCH_SLOTS).is_none());
    }

    /// Timings for docs/milestone-5.5.md §2.7: building an epoch, a token, a one-slot check
    /// and a day-long gap. `cargo test --release -p retirust --features alloc --lib
    /// chain::tests::timings -- --ignored --nocapture`.
    #[cfg(all(feature = "alloc", feature = "std"))]
    #[test]
    #[ignore]
    fn timings() {
        let t = std::time::Instant::now();
        let c = AnnounceChain::new(&[3; 32], &ADDR, 53).unwrap();
        let build = t.elapsed();
        let s0 = 53 * EPOCH_SLOTS + 1_000_000;
        let t = std::time::Instant::now();
        let (a, b) = (c.token(s0).unwrap(), c.token(s0 + 1).unwrap());
        let tok = t.elapsed() / 2;
        let d = c.token(s0 + 10_800).unwrap();
        let t = std::time::Instant::now();
        let mut ok = true;
        for _ in 0..1000 {
            ok &= hash_chain::verify(&ADDR.0, s0, &a, s0 + 1, &b);
        }
        let one = t.elapsed() / 1000;
        let t = std::time::Instant::now();
        ok &= hash_chain::verify(&ADDR.0, s0, &a, s0 + 10_800, &d);
        let day = t.elapsed();
        assert!(ok);
        std::println!("build {build:?}  token {tok:?}  one-slot check {one:?}  day gap {day:?}");
    }
}

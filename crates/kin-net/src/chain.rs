//! Post-quantum announces ("Post-quantum announces"): each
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
/// Number of checkpoints stored for one epoch (`EPOCH_SLOTS / CHECKPOINT_EVERY`).
pub const CHECKPOINT_COUNT: usize = (EPOCH_SLOTS / CHECKPOINT_EVERY) as usize;
/// Serialized cache size: 8-byte header, 16-byte address, 4-byte epoch, 32-byte top,
/// `CHECKPOINT_COUNT` checkpoints, and a 32-byte keyed BLAKE2s MAC.
pub const CACHE_LEN: usize = 8 + 16 + 4 + CHAIN_TOKEN_LEN + CHECKPOINT_COUNT * CHAIN_TOKEN_LEN + 32;
#[cfg(feature = "alloc")]
const CACHE_MAGIC: &[u8; 8] = b"KINCH\x01\x00\x00";
#[cfg(feature = "alloc")]
const CACHE_MAC_DOMAIN: &[u8] = b"kin/announce-chain/cache/1";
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
#[derive(Clone)]
pub struct AnnounceChain {
    addr: [u8; 16],
    epoch: u32,
    top: [u8; CHAIN_TOKEN_LEN],
    /// `cps[j]` is the value of slot `epoch start + j × CHECKPOINT_EVERY`.
    cps: alloc::vec::Vec<[u8; CHAIN_TOKEN_LEN]>,
}

#[cfg(feature = "alloc")]
impl Drop for AnnounceChain {
    fn drop(&mut self) {
        kin_crypto::util::zeroize(&mut self.top);
        for cp in &mut self.cps {
            kin_crypto::util::zeroize(cp);
        }
    }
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
fn top_for(chain_key: &[u8; 32], addr: &Address, epoch: u32) -> [u8; CHAIN_TOKEN_LEN] {
    let mut top = [0u8; CHAIN_TOKEN_LEN];
    let mut h = kin_crypto::blake2s::Blake2s::new_keyed(chain_key, CHAIN_TOKEN_LEN);
    h.update(TOP_DOMAIN);
    h.update(&addr.0);
    h.update(&epoch.to_le_bytes());
    h.finalize(&mut top);
    top
}

#[cfg(feature = "alloc")]
fn cache_mac(chain_key: &[u8; 32], body: &[u8]) -> [u8; 32] {
    let mut mac = [0u8; 32];
    let mut h = kin_crypto::blake2s::Blake2s::new_keyed(chain_key, 32);
    h.update(CACHE_MAC_DOMAIN);
    h.update(body);
    h.finalize(&mut mac);
    mac
}

#[cfg(feature = "alloc")]
impl AnnounceChain {
    /// Builds epoch `epoch`'s chain for `addr` from the identity's chain key
    /// ([`crate::identity::Identity::chain_key`]): [`EPOCH_SLOTS`] hashes (about 1.2 s on a PC).
    /// `None` past the last epoch a `u32` slot can number.
    pub fn new(chain_key: &[u8; 32], addr: &Address, epoch: u32) -> Option<Self> {
        let start = epoch.checked_mul(EPOCH_SLOTS)?;
        let end = start.checked_add(EPOCH_SLOTS)?;
        let top = top_for(chain_key, addr, epoch);
        let mut cps = alloc::vec![[0u8; CHAIN_TOKEN_LEN]; CHECKPOINT_COUNT];
        hash_chain::checkpoints(&addr.0, &top, start, end, CHECKPOINT_EVERY, &mut cps);
        Some(AnnounceChain {
            addr: addr.0,
            epoch,
            top,
            cps,
        })
    }

    /// The destination address this chain belongs to.
    pub fn address(&self) -> Address {
        Address(self.addr)
    }

    /// The epoch this chain covers.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Encodes the checkpoints into [`CACHE_LEN`] bytes authenticated with `chain_key`, so a
    /// host can cache the epoch on disk (with owner-only permissions: the checkpoints are secrets
    /// until their slots pass).
    pub fn to_cache_bytes(&self, chain_key: &[u8; 32]) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec::Vec::with_capacity(CACHE_LEN);
        out.extend_from_slice(CACHE_MAGIC);
        out.extend_from_slice(&self.addr);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.top);
        for cp in &self.cps {
            out.extend_from_slice(cp);
        }
        let mac = cache_mac(chain_key, &out);
        out.extend_from_slice(&mac);
        debug_assert_eq!(out.len(), CACHE_LEN);
        out
    }

    /// Restores a cached chain from [`Self::to_cache_bytes`], verifying the keyed MAC, address,
    /// epoch, and derived top value. Returns `None` if anything does not match.
    pub fn from_cache_bytes(
        chain_key: &[u8; 32],
        addr: &Address,
        epoch: u32,
        bytes: &[u8],
    ) -> Option<Self> {
        if bytes.len() != CACHE_LEN || &bytes[..8] != CACHE_MAGIC {
            return None;
        }
        let (body, mac) = bytes.split_at(CACHE_LEN - 32);
        let expected_mac = cache_mac(chain_key, body);
        if !kin_crypto::util::ct_eq(&expected_mac, mac) {
            return None;
        }
        if &body[8..24] != addr.0.as_slice() {
            return None;
        }
        let stored_epoch = u32::from_le_bytes(body[24..28].try_into().ok()?);
        if stored_epoch != epoch {
            return None;
        }
        let expected_top = top_for(chain_key, addr, epoch);
        let top: [u8; CHAIN_TOKEN_LEN] = body[28..60].try_into().ok()?;
        if !kin_crypto::util::ct_eq(&expected_top, &top) {
            return None;
        }
        let (chunks, rem) = body[60..].as_chunks::<CHAIN_TOKEN_LEN>();
        if !rem.is_empty() || chunks.len() != CHECKPOINT_COUNT {
            return None;
        }
        let cps = chunks.to_vec();
        Some(AnnounceChain {
            addr: addr.0,
            epoch,
            top,
            cps,
        })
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

        // Cache serialization round-trips and rejects wrong key/addr/epoch/tampering.
        let key = [3; 32];
        let raw = c.to_cache_bytes(&key);
        assert_eq!(raw.len(), CACHE_LEN);
        let restored = AnnounceChain::from_cache_bytes(&key, &ADDR, 53, &raw).unwrap();
        for (&s, &want) in picks.iter().zip(&toks) {
            assert_eq!(restored.token(s), Some(want), "restored slot {s}");
        }
        assert!(AnnounceChain::from_cache_bytes(&[4; 32], &ADDR, 53, &raw).is_none());
        assert!(AnnounceChain::from_cache_bytes(&key, &Address([6; 16]), 53, &raw).is_none());
        assert!(AnnounceChain::from_cache_bytes(&key, &ADDR, 54, &raw).is_none());
        assert!(AnnounceChain::from_cache_bytes(&key, &ADDR, 53, &raw[..raw.len() - 1]).is_none());
        for flip in [0, 12, 24, 30, 100, CACHE_LEN - 1] {
            let mut bad = raw.clone();
            bad[flip] ^= 1;
            assert!(
                AnnounceChain::from_cache_bytes(&key, &ADDR, 53, &bad).is_none(),
                "byte {flip}"
            );
        }
    }

    /// Timings: building an epoch, a token, a one-slot check
    /// and a day-long gap. `cargo test --release -p kin-net --features alloc --lib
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

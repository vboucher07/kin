//! The hash chain behind post-quantum announces (docs/milestone-5.5.md §2.7, "Post-quantum
//! announces"): one value per time slot, each the hash of the next, released in slot order.
//!
//! `v_s = BLAKE2s-256("kin/announce-chain/1" ‖ ctx ‖ s (u32 LE) ‖ v_{s+1})`, where `ctx` is
//! the destination address. Naming the slot and the destination in every step means an inverse
//! found for one step is good for that destination and slot only.
//!
//! Releasing `v_s` reveals nothing about `v_{s+1}` (a preimage), so whoever has seen slot `s`
//! still can't produce a later slot's value. Here in the crypto crate so the 2^22 steps of an
//! epoch run optimised in debug builds too.

use crate::blake2s::Blake2s;
use crate::util::ct_eq;

/// Domain of a chain step.
pub const STEP_DOMAIN: &[u8] = b"kin/announce-chain/1";
/// Length of a chain value (an announce's token).
pub const VALUE_LEN: usize = 32;
/// Length of the context (a destination address).
pub const CTX_LEN: usize = 16;

/// `v_slot` from `v_{slot+1}`.
pub fn step(ctx: &[u8; CTX_LEN], slot: u32, next: &[u8; VALUE_LEN]) -> [u8; VALUE_LEN] {
    let mut h = Blake2s::new(VALUE_LEN);
    h.update(STEP_DOMAIN);
    h.update(ctx);
    h.update(&slot.to_le_bytes());
    h.update(next);
    let mut out = [0u8; VALUE_LEN];
    h.finalize(&mut out);
    out
}

/// The value of slot `to` from the value `v` of slot `from` (`to <= from`): `from - to` steps.
pub fn walk(ctx: &[u8; CTX_LEN], from: u32, v: &[u8; VALUE_LEN], to: u32) -> [u8; VALUE_LEN] {
    let mut x = *v;
    for s in (to..from).rev() {
        x = step(ctx, s, &x);
    }
    x
}

/// Whether `new` is slot `new_slot`'s value of the chain whose slot `old_slot` has the value
/// `old` (`old_slot < new_slot`): `new_slot - old_slot` steps, constant-time comparison.
pub fn verify(
    ctx: &[u8; CTX_LEN],
    old_slot: u32,
    old: &[u8; VALUE_LEN],
    new_slot: u32,
    new: &[u8; VALUE_LEN],
) -> bool {
    new_slot > old_slot && ct_eq(&walk(ctx, new_slot, new, old_slot), old)
}

/// Builds the chain from `top` (the value of slot `end`) down to slot `start`, keeping the value
/// of every slot `start + j·every` in `out[j]` (`out.len() == (end - start) / every`). Takes
/// `end - start` steps.
pub fn checkpoints(
    ctx: &[u8; CTX_LEN],
    top: &[u8; VALUE_LEN],
    start: u32,
    end: u32,
    every: u32,
    out: &mut [[u8; VALUE_LEN]],
) {
    let mut x = *top;
    for s in (start..end).rev() {
        x = step(ctx, s, &x);
        let off = s - start;
        if off.is_multiple_of(every)
            && let Some(o) = out.get_mut((off / every) as usize)
        {
            *o = x;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CTX: [u8; CTX_LEN] = [7; CTX_LEN];

    #[test]
    fn walk_and_verify() {
        let top = [1u8; 32];
        let v10 = walk(&CTX, 20, &top, 10);
        let v12 = walk(&CTX, 20, &top, 12);
        assert_eq!(walk(&CTX, 12, &v12, 10), v10);
        assert!(verify(&CTX, 10, &v10, 12, &v12));
        // Not the other way, not the same slot, not another slot or context.
        assert!(!verify(&CTX, 12, &v12, 10, &v10));
        assert!(!verify(&CTX, 10, &v10, 10, &v10));
        assert!(!verify(&CTX, 10, &v10, 13, &v12));
        assert!(!verify(&[8; CTX_LEN], 10, &v10, 12, &v12));
        // One step names its slot.
        assert_ne!(step(&CTX, 1, &top), step(&CTX, 2, &top));
    }

    #[test]
    fn checkpoints_match_walk() {
        let top = [3u8; 32];
        let mut cps = [[0u8; 32]; 4];
        checkpoints(&CTX, &top, 100, 140, 10, &mut cps);
        for (j, cp) in cps.iter().enumerate() {
            assert_eq!(*cp, walk(&CTX, 140, &top, 100 + 10 * j as u32));
        }
    }
}

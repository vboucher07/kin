/-
Hop recovery's receive window over 16-bit wrapping sequence numbers
(`SeqWindow` in `crates/kin-net/src/node/arq.rs`).

The window keeps the largest sequence number received and a 32-bit mask of the 32 numbers before
it. Distances are taken modulo 2^16 (`wrapping_sub`), so the window keeps working when the
sequence number wraps from 65535 to 0.

What is proved, for every window state and every sequence number (all 2^16 × 2^16 × 2^32 states,
not a sample):

* `seen_spec`, `acked_spec`: `seen` and `acked` compute `seenM`: a number counts as received iff
  it is the largest, or 1–32 behind it (mod 2^16) with its mask bit set.
* `receive_dup`: `receive` reports a duplicate (returns `false`) exactly when `seen` says the
  number was received already.
* `receive_records`: after `receive s`, `seen s` holds, unless `s` was more than 32 behind the
  largest (older than the window), in which case the window is left unchanged.
* `receive_frame`: `receive s` changes nothing about any other number `t` inside the new window:
  nothing received is forgotten and nothing new is marked as received.
* `new_spec`: a new window has seen nothing.

None of them panic (no overflow, no shift out of range): a `⦃ ⦄` spec only holds of a call that
returns normally.

Together: a frame is passed up at most once while its number stays within 32 of the largest
received, and never dropped as a duplicate unless it was received before.
-/
import KinNet.Tactics
open Aeneas Aeneas.Std Result

namespace kin_net.SeqWindowProofs
open Bv

attribute [local step] Bv.from32 Bv.sub16 Bv.sub32 Bv.shl32_16 Bv.shl32_32

/-- The specification of "received already", on bit vectors. -/
def seenM (any : Bool) (largest s : BitVec 16) (mask : BitVec 32) : Bool :=
  any && (largest - s == 0 || (largest - s ≤ 32#16 &&
    (mask &&& (1#32 <<< (largest - s - 1#16))) != 0#32))

/-- `seenM` of a window. -/
def seenW (w : node.arq.SeqWindow) (t : BitVec 16) : Bool :=
  seenM w.any w.largest.bv t w.mask.bv

theorem new_spec : node.arq.SeqWindow.new ⦃ w => ∀ t, seenW w t = false ⦄ := by
  unfold node.arq.SeqWindow.new seenW seenM
  simp

theorem seen_spec (w : node.arq.SeqWindow) (s : U16) :
    w.seen s ⦃ b => b = seenW w s.bv ⦄ := by
  unfold node.arq.SeqWindow.seen seenW seenM
  step* <;> bv_finish

theorem acked_spec (s largest : U16) (mask : U32) :
    node.arq.SeqWindow.acked s largest mask ⦃ b => b = seenM true largest.bv s.bv mask.bv ⦄ := by
  unfold node.arq.SeqWindow.acked seenM
  step* <;> bv_finish

theorem receive_dup (w : node.arq.SeqWindow) (s : U16) :
    w.receive s ⦃ r => r.1 = !seenW w s.bv ⦄ := by
  unfold node.arq.SeqWindow.receive seenW seenM
  step* <;> (try split) <;> (try step*) <;> bv_finish

theorem receive_records (w : node.arq.SeqWindow) (s : U16) :
    w.receive s ⦃ r => seenW r.2 s.bv ∨
      (w.any ∧ 32#16 < w.largest.bv - s.bv ∧ w.largest.bv - s.bv ≤ 0x8000#16 ∧
        r.2.any = w.any ∧ r.2.largest.bv = w.largest.bv ∧ r.2.mask.bv = w.mask.bv) ⦄ := by
  unfold node.arq.SeqWindow.receive seenW seenM
  step* <;> (try split) <;> (try step*) <;> bv_finish

theorem receive_frame (w : node.arq.SeqWindow) (s : U16) (t : BitVec 16) :
    w.receive s ⦃ r => t ≠ s.bv → r.2.largest.bv - t ≤ 32#16 → seenW r.2 t = seenW w t ⦄ := by
  unfold node.arq.SeqWindow.receive seenW seenM
  step* <;> (try split) <;> (try step*) <;> bv_finish

end kin_net.SeqWindowProofs

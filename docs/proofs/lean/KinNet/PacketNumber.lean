/-
Packet-number decoding (`decode_packet_number` in `crates/kin-net/src/wire/packet.rs`, RFC 9000
Appendix A.3).

A packet carries only the low 1–4 bytes of its 62-bit packet number; the receiver rebuilds the
full number from the largest one it has processed (`l`), picking the candidate closest to the
number it expects next (`l + 1`, or 0 before the first packet).

What is proved, for every input (no sampling; `bv_decide` checks each of the four lengths over
all 64-bit values):

* `decode_spec`: if the sender's number `pn` is below 2^62, its low `len` bytes are the ones
  sent, and it lies in the half-open window `(expected − win/2, expected + win/2]` around the
  expected number (`win = 2^(8·len)`), then decoding returns exactly `pn`. Any number with those
  low bytes is unique within such a window, so this is "the decoded number is the unique one
  within half the window of the expected value".
* `decode_bad_len`: a length of 0 or more than 4 is refused (`InvalidPacketNumber`).
* `decode_total`: for every input whatsoever the function returns normally: no overflow, no
  shift out of range.

Not covered: what happens when the sender is more than half a window ahead or behind (the
result is then some other number with the same low bytes, which the AEAD then rejects), and the
sender's choice of `len` (`packet_number_len`, proved with Kani in `proofs/packet.rs`).
-/
import KinNet.Tactics
open Aeneas Aeneas.Std Result

namespace kin_net.PacketNumberProofs
open Bv

attribute [local step] Bv.from64 Bv.sub64 add64 div64 sat_step

/-- The window of a `len`-byte packet number. -/
def winB (len : Nat) : BitVec 64 := 1#64 <<< (8 * len)
/-- The number expected next. -/
def expB : Option U64 → BitVec 64
  | none => 0#64
  | some x => x.bv + 1#64

set_option hygiene false in
/-- Splits on the four lengths, turns everything into bit vectors, and calls `bv_decide`. -/
macro "pn_finish" : tactic => `(tactic| (
  obtain h | h | h | h : len.val = 1 ∨ len.val = 2 ∨ len.val = 3 ∨ len.val = 4 := by omega
  all_goals (
    (try simp only [h, winB, expB, Nat.reduceMul] at i_post hlow hlo hhi)
    (try simp only [i_post] at win_post1)
    (try simp only [gt_iff_lt, ge_iff_le, Bv.le_bv, Bv.lt_bv, UScalar.eq_equiv_bv_eq, Bv.bne_bv,
      Bv.beq_bv, UScalar.bv_not, core.result.Result.Ok.injEq, U32.bv, U64.bv, U64.ofNat_bv, UScalarTy.numBits, sat_add_bv] at *)
    bv_decide)))

set_option maxHeartbeats 4000000 in
theorem decode_spec (t : U32) (len : Usize) (l : Option U64) (pn : U64)
    (hlen : 1 ≤ len.val ∧ len.val ≤ 4)
    (hl : ∀ x, l = some x → x.bv < 0x4000000000000000#64)
    (hpn : pn.bv < 0x4000000000000000#64)
    (hlow : pn.bv &&& (winB len.val - 1#64) = t.bv.setWidth 64 &&& (winB len.val - 1#64))
    (hlo : expB l < pn.bv + winB len.val / 2#64)
    (hhi : pn.bv ≤ expB l + winB len.val / 2#64) :
    wire.packet.decode_packet_number t len l ⦃ r => r = .Ok pn ⦄ := by
  unfold wire.packet.decode_packet_number
  simp only [wire.packet.MAX_PN_LEN]
  cases l with
  | none => step* <;> pn_finish
  | some x =>
    have hx := hl x rfl
    step* <;> pn_finish

theorem decode_bad_len (t : U32) (len : Usize) (l : Option U64)
    (hlen : len.val = 0 ∨ 4 < len.val) :
    wire.packet.decode_packet_number t len l ⦃ r => r = .Err wire.error.Error.InvalidPacketNumber ⦄ := by
  unfold wire.packet.decode_packet_number
  simp only [wire.packet.MAX_PN_LEN]
  rcases hlen with h | h
  · have : len = 0#usize := by scalar_tac
    simp [this]
  · have : ¬ len = 0#usize := by scalar_tac
    have : len > 4#usize := by scalar_tac
    simp [*]

set_option maxHeartbeats 4000000 in
theorem decode_total (t : U32) (len : Usize) (l : Option U64) :
    wire.packet.decode_packet_number t len l ⦃ _ => True ⦄ := by
  rcases (by omega : (1 ≤ len.val ∧ len.val ≤ 4) ∨ (len.val = 0 ∨ 4 < len.val)) with hlen | hb
  · unfold wire.packet.decode_packet_number
    simp only [wire.packet.MAX_PN_LEN]
    have hlow : True := trivial
    have hlo : True := trivial
    have hhi : True := trivial
    cases l with
    | none => step*; pn_finish
    | some x => step* <;> pn_finish
  · exact WP.spec_mono (decode_bad_len t len l hb) (fun _ _ => trivial)

end kin_net.PacketNumberProofs

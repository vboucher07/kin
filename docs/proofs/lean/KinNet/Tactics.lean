/-
Helpers shared by the proofs: lemmas that restate the Aeneas scalar operations on bit vectors,
and `bv_finish`, which turns a goal about machine integers into one about bit vectors and hands
it to `bv_decide` (a SAT solver whose answers Lean checks).

None of this is about kin_net itself; it is proof plumbing.
-/
import KinNet.Code
open Aeneas Aeneas.Std Result

namespace kin_net.Bv

theorem le_bv {ty} (x y : UScalar ty) : x ≤ y ↔ x.bv ≤ y.bv := by
  rw [UScalar.le_equiv, BitVec.le_def]; simp
theorem lt_bv {ty} (x y : UScalar ty) : x < y ↔ x.bv < y.bv := by
  rw [UScalar.lt_equiv, BitVec.lt_def]; simp
theorem val_le_bv {ty} (x y : UScalar ty) : x.val ≤ y.val ↔ x.bv ≤ y.bv := by
  rw [BitVec.le_def]; simp
theorem val_lt_bv {ty} (x y : UScalar ty) : x.val < y.val ↔ x.bv < y.bv := by
  rw [BitVec.lt_def]; simp
theorem val_bv {ty} (x : UScalar ty) : x.val = x.bv.toNat := by simp
theorem shl_toNat {w v} (x : BitVec w) (y : BitVec v) : x <<< y.toNat = x <<< y := by
  simp [BitVec.shiftLeft_eq']
theorem beq_bv {ty} (x y : UScalar ty) : (x == y) = (x.bv == y.bv) := by
  by_cases h : x = y <;> simp_all [UScalar.eq_equiv_bv_eq]
theorem bne_bv {ty} (x y : UScalar ty) : (x != y) = (x.bv != y.bv) := by
  rw [bne, bne, beq_bv]

/-- Rewrites machine-integer facts and goals into bit-vector ones, then calls `bv_decide`. -/
macro "bv_finish" : tactic => `(tactic| (
  simp only [gt_iff_lt, ge_iff_le, Bv.bne_bv, Bv.beq_bv, UScalar.eq_equiv_bv_eq, Bv.le_bv,
    Bv.lt_bv, Bv.val_le_bv, Bv.val_lt_bv, Bv.val_bv, Bv.shl_toNat, UScalar.wrapping_sub_bv_eq, UScalar.bv_not,
    core.num.U16.wrapping_sub, U16.ofNat_bv, U32.ofNat_bv, U64.ofNat_bv, U16.bv, U32.bv, U64.bv,
    UScalarTy.numBits, core.result.Result.Ok.injEq] at *
  bv_decide))

/-! Bit-vector versions of the operations' specifications. They are not registered with `step`
globally: a proof file turns on the ones it wants with `attribute [local step]`. -/

theorem from32 (x : U16) :
    lift (core.convert.num.FromU32U16.from x) ⦃ z => z.bv = x.bv.setWidth 32 ⦄ := by
  simp [lift]
theorem from64 (x : U32) :
    lift (core.convert.num.FromU64U32.from x) ⦃ z => z.bv = x.bv.setWidth 64 ⦄ := by
  simp [lift]

theorem sub16 {x y : U16} (h : y.bv ≤ x.bv) : x - y ⦃ z => z.bv = x.bv - y.bv ⦄ := by
  have := U16.sub_bv_spec ((val_le_bv _ _).mpr h); apply WP.spec_mono this; intro r h; exact h.2.2
theorem sub32 {x y : U32} (h : y.bv ≤ x.bv) : x - y ⦃ z => z.bv = x.bv - y.bv ⦄ := by
  have := U32.sub_bv_spec ((val_le_bv _ _).mpr h); apply WP.spec_mono this; intro r h; exact h.2.2
theorem sub64 {x y : U64} (h : y.bv ≤ x.bv) : x - y ⦃ z => z.bv = x.bv - y.bv ⦄ := by
  have := U64.sub_bv_spec ((val_le_bv _ _).mpr h); apply WP.spec_mono this; intro r h; exact h.2.2

theorem shl32_16 (x : U32) (y : U16) (h : y.bv < 32#16) :
    x <<< y ⦃ z => z.bv = x.bv <<< y.bv ⦄ := by
  have := U32.ShiftLeft_spec x y (by have := (val_lt_bv y 32#u16).mpr h; simpa using this)
  apply WP.spec_mono this; intro r h; rw [h.2, BitVec.shiftLeft_eq']; simp
theorem shl32_32 (x : U32) (y : U32) (h : y.bv < 32#32) :
    x <<< y ⦃ z => z.bv = x.bv <<< y.bv ⦄ := by
  have := U32.ShiftLeft_spec x y (by have := (val_lt_bv y 32#u32).mpr h; simpa using this)
  apply WP.spec_mono this; intro r h; rw [h.2, BitVec.shiftLeft_eq']; simp

/-- `saturating_add` on bit vectors: the sum, or all ones when it overflows. -/
theorem sat_add_bv (x y : U64) :
    (core.num.U64.saturating_add x y).bv =
      if x.bv + y.bv < x.bv then BitVec.allOnes 64 else x.bv + y.bv := by
  show BitVec.ofNat 64 (min (UScalar.max .U64) (x.bv.toNat + y.bv.toNat)) = _
  have hx := x.bv.isLt; have hy := y.bv.isLt
  rw [UScalar.max_UScalarTy_U64_eq, U64.max_eq]
  apply BitVec.eq_of_toNat_eq
  split <;> rename_i h <;> rw [BitVec.lt_def, BitVec.toNat_add] at h
  · rw [BitVec.toNat_ofNat, BitVec.toNat_allOnes]; omega
  · rw [BitVec.toNat_ofNat, BitVec.toNat_add]; omega

theorem add64 {x y : U64} (h : x.bv + y.bv ≥ x.bv) : x + y ⦃ z => z.bv = x.bv + y.bv ⦄ := by
  have := U64.add_bv_spec (x := x) (y := y) (by
    have hx := x.bv.isLt; have hy := y.bv.isLt
    have h2 := BitVec.le_def.mp h
    rw [BitVec.toNat_add] at h2
    rw [U64.max_eq]; show x.bv.toNat + y.bv.toNat ≤ _
    omega)
  apply WP.spec_mono this; intro r h; exact h.2

theorem div64 (x y : U64) (h : y.bv ≠ 0#64) : x / y ⦃ z => z.bv = x.bv / y.bv ⦄ := by
  have := U64.div_bv_spec x (y := y) (by intro e; apply h; apply BitVec.eq_of_toNat_eq; simpa using e)
  apply WP.spec_mono this; intro r h; exact h.2

theorem sat_step (x y : U64) :
    lift (core.num.U64.saturating_add x y) ⦃ z =>
      z.bv = if x.bv + y.bv < x.bv then BitVec.allOnes 64 else x.bv + y.bv ⦄ := by
  simp [lift, sat_add_bv]

end kin_net.Bv


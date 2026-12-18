/-
The session's anti-replay window (`ReplayWindow` in `crates/kin-net/src/session.rs`).

The window remembers which of the last `64 × WORDS` packet numbers below the largest one were
received, as a ring of bits indexed by `pn mod (64 × WORDS)` (RFC 6479). `check` says whether a
number may be accepted; `mark` records it, clearing the bits of the numbers the window moves past.

`seen w n` is the specification of "received already": `n` is at most `largest`, within
`64 × WORDS` of it, and its ring bit is set. `tooOld w n`: more than the window below `largest`.

What is proved, for every `WORDS` (1 on microcontrollers, 32 on PCs) and every state (no
invariant on the bits is assumed):

* `check_spec`: `check` returns `Duplicate` exactly when the number was seen, `TooOld` exactly
  when it is too old, and `Ok` otherwise, so every unseen number inside the window is accepted.
* `mark_spec`: after `mark pn` (for a number that is not too old, as `check` ensures), `largest`
  is the larger of the two, `pn` is seen, and every other number is seen exactly when it was
  seen before and is still inside the moved window: nothing else is forgotten, nothing else is
  marked.
* `replay_once`: after `mark pn`, `check pn` returns `Duplicate`: a number is accepted at most once.
* `mark_loop_spec`: the clearing loop clears exactly the slots of the numbers it moves past.

None of them panic (no overflow, no index out of bounds, no shift out of range), for packet
numbers below 2^62 (the protocol's limit).

Precondition worth knowing: `mark` of a number older than the window would set the slot of a
newer number, which would then be refused as a duplicate. The code calls `mark` only after
`check` passed (and the packet authenticated), which rules this out.
-/
import KinNet.Tactics
open Aeneas Aeneas.Std Result
namespace kin_net.ReplayWindowProofs

variable {WORDS : Usize}

/-- Bit `j` of the ring (slot `j` of `64 × WORDS`). -/
def bitOf (a : Array U64 WORDS) (j : Nat) : Bool := (a.val[j / 64]!).bv.getLsbD (j % 64)

/-- Number of packet numbers the window tracks. -/
def size (WORDS : Usize) : Nat := 64 * WORDS.val

/-- `n` is marked as received: inside the window and its bit set. -/
def seen (w : session.ReplayWindow WORDS) (n : Nat) : Bool :=
  match w.largest with
  | none => false
  | some L => n ≤ L.val && L.val - n < size WORDS && bitOf w.bits (n % size WORDS)

/-- `n` is too old to tell: more than the window size below the largest. -/
def tooOld (w : session.ReplayWindow WORDS) (n : Nat) : Bool :=
  match w.largest with
  | none => false
  | some L => n ≤ L.val && size WORDS ≤ L.val - n

@[local step] theorem size_spec (_h : 0 < WORDS.val) (h2 : 64 * WORDS.val ≤ U64.max) :
    session.ReplayWindow.SIZE WORDS ⦃ s => s.val = size WORDS ⦄ := by
  unfold session.ReplayWindow.SIZE size
  step*

theorem test_twoPow (x : BitVec 64) (k : Nat) (hk : k < 64) :
    (x &&& BitVec.twoPow 64 k != 0#64) = x.getLsbD k := by
  rw [BitVec.and_twoPow]
  have : BitVec.twoPow 64 k ≠ 0#64 := by
    intro h; have := congrArg BitVec.toNat h
    rw [BitVec.toNat_twoPow, Nat.mod_eq_of_lt (Nat.pow_lt_pow_right (by decide) hk)] at this
    simp at this
  split <;> simp_all

theorem bit_test (y z : U64) (k : Nat) (hk : k < 64) (hz : z.bv = 1#64 <<< k) :
    ((y &&& z) != 0#u64) = y.bv.getLsbD k := by
  simp only [Bv.bne_bv, UScalar.bv_and, hz, U64.ofNat_bv, UScalarTy.numBits]
  rw [← BitVec.twoPow_eq]
  exact test_twoPow y.bv k hk

@[local step] theorem slot_spec (pn : U64) (h0 : 0 < WORDS.val) (h2 : 64 * WORDS.val ≤ U64.max) :
    session.ReplayWindow.slot WORDS pn ⦃ r =>
      r.1.val = pn.val % size WORDS / 64 ∧ r.1.val < WORDS.val ∧
      r.2.bv = 1#64 <<< (pn.val % size WORDS % 64) ⦄ := by
  unfold session.ReplayWindow.slot
  have hS : pn.val % size WORDS < size WORDS := Nat.mod_lt _ (by simp [size]; omega)
  have hW := WORDS.hBounds
  step*
  have hi1 : i1.val < WORDS.val := by
    rw [i1_post, idx_post, i_post]; simp only [size] at hS ⊢; omega
  have hcast : i2.val = i1.val := by
    rw [i2_post, UScalar.cast_val_eq]
    exact Nat.mod_eq_of_lt (lt_trans hi1 (by simpa using WORDS.hBounds))
  refine ⟨?_, ?_, ?_⟩
  · rw [hcast, i1_post, idx_post, i_post]
  · omega
  · simp only [i4_post1, i3_post, idx_post, i_post, U64.ofNat_bv, UScalarTy.numBits]

theorem check_spec (win : session.ReplayWindow WORDS) (pn : U64) (h0 : 0 < WORDS.val)
    (h2 : 64 * WORDS.val ≤ U64.max) :
    win.check pn ⦃ r => (r = .Err .Duplicate ↔ seen win pn.val) ∧
      (r = .Err .TooOld ↔ tooOld win pn.val) ⦄ := by
  unfold session.ReplayWindow.check
  step*
  · simp_all [seen, tooOld]
  · have : largest.val < pn.val := by scalar_tac
    simp_all [seen, tooOld]
  · have : size WORDS ≤ largest.val - pn.val := by scalar_tac
    simp_all [seen, tooOld]
  all_goals
    have hlt : largest.val - pn.val < size WORDS := by scalar_tac
    have e : i3 = i2 &&& m := (UScalar.eq_equiv_bv_eq _ _).mpr (by rw [i3_post1]; rfl)
    have hb : (i3 != 0#u64) = bitOf win.bits (pn.val % size WORDS) := by
      have hk : pn.val % size WORDS % 64 < 64 := Nat.mod_lt _ (by decide)
      rw [e, bit_test i2 m _ hk w_post2, i2_post, bitOf, ← w_post, getElem!_pos]
    rename_i hc
    rw [hb] at hc
    simp_all [seen, tooOld]

theorem low_ones (n : Nat) (hn : n < 64) : (1#64 <<< n) - 1#64 = BitVec.ofNat 64 (2^n - 1) := by
  apply BitVec.eq_of_toNat_eq
  have h1 : 0 < 2^n := Nat.two_pow_pos n
  have h2 : 2^n < 2^64 := Nat.pow_lt_pow_right (by decide) hn
  simp only [BitVec.toNat_sub, BitVec.toNat_shiftLeft, BitVec.toNat_ofNat, Nat.shiftLeft_eq]
  generalize 2^n = x at h1 h2 ⊢
  omega

theorem mask_bit (n bit k : Nat) (hn : n < 64) (hb : bit + n ≤ 64) (hk : k < 64) :
    (((1#64 <<< n) - 1#64) <<< bit).getLsbD k = decide (bit ≤ k ∧ k < bit + n) := by
  rw [BitVec.getLsbD_shiftLeft, low_ones n hn, BitVec.getLsbD_ofNat, Nat.testBit_two_pow_sub_one]
  by_cases h : k < bit <;> simp [h, hk]
  have e1 : decide (k - bit < 64) = true := by simp; omega
  have e2 : decide (bit ≤ k) = true := by simp; omega
  rw [e1, e2]; simp; omega

theorem slot_run (S W p n j : Nat) (hS : S = 64 * W) (hW : 0 < W) (hj : j < S)
    (hn : p % S % 64 + n ≤ 64) :
    (j / 64 = p % S / 64 ∧ p % S % 64 ≤ j % 64 ∧ j % 64 < p % S % 64 + n) ↔
      ∃ m, p ≤ m ∧ m < p + n ∧ m % S = j := by
  have hp := Nat.div_add_mod p S
  have hr : p % S < S := Nat.mod_lt _ (by omega)
  generalize p % S = r at hp hr hn ⊢
  generalize p / S = q at hp
  constructor
  · rintro ⟨h1, h2, h3⟩
    refine ⟨p + (j % 64 - r % 64), by omega, by omega, ?_⟩
    have : p + (j % 64 - r % 64) = S * q + j := by omega
    rw [this, Nat.mul_add_mod, Nat.mod_eq_of_lt hj]
  · rintro ⟨m, h1, h2, h3⟩
    have e : m = S * q + (r + (m - p)) := by omega
    have hlt : r + (m - p) < S := by omega
    rw [e, Nat.mul_add_mod, Nat.mod_eq_of_lt hlt] at h3
    omega

theorem run_split (S j p a b : Nat) :
    (∃ m, p ≤ m ∧ m < p + (a + b) ∧ m % S = j) ↔
      (∃ m, p ≤ m ∧ m < p + a ∧ m % S = j) ∨ (∃ m, p + a ≤ m ∧ m < p + a + b ∧ m % S = j) := by
  constructor
  · rintro ⟨m, h1, h2, h3⟩
    by_cases h : m < p + a
    · exact Or.inl ⟨m, h1, h, h3⟩
    · exact Or.inr ⟨m, by omega, by omega, h3⟩
  · rintro (⟨m, h1, h2, h3⟩ | ⟨m, h1, h2, h3⟩)
    · exact ⟨m, h1, by omega, h3⟩
    · exact ⟨m, by omega, by omega, h3⟩

theorem bitOf_set (a : Array U64 WORDS) (wi : Usize) (v : U64) (j : Nat)
    (hwi : wi.val < WORDS.val) :
    bitOf (a.set wi v) j = if j / 64 = wi.val then v.bv.getLsbD (j % 64) else bitOf a j := by
  have hl : a.val.length = WORDS.val := a.property
  simp only [bitOf, Array.set_val_eq]
  split
  · rename_i h
    rw [h, getElem!_pos (a.val.set wi.val v) wi.val (by simp; omega)]
    simp
  · rename_i h
    simp only [List.getElem!_eq_getElem?_getD, List.getElem?_set, Ne.symm h, ite_false]

/-- Slot `j` is the slot of some number in `[p, p + left)`. -/
def inRun (S j p left : Nat) : Prop := ∃ m, p ≤ m ∧ m < p + left ∧ m % S = j

attribute [local step] Bv.sub64 in
theorem mask_if_spec (n bit : U64) (hn : 0 < n.val) (hb : bit.val + n.val ≤ 64) :
    (if n = 64#u64 then ok (~~~0#u64) else do
        let i2 ← 1#u64 <<< n
        let i3 ← i2 - 1#u64
        i3 <<< bit) ⦃ m => ∀ k < 64, m.bv.getLsbD k = decide (bit.val ≤ k ∧ k < bit.val + n.val) ⦄ := by
  split
  · rename_i h
    have : n.val = 64 := by rw [h]; rfl
    simp only [WP.spec_ok]
    intro k hk
    simp only [UScalar.bv_not, U64.ofNat_bv, UScalarTy.numBits]
    rw [BitVec.getLsbD_not]
    simp [hk]; omega
  · rename_i h
    have hn64 : n.val < 64 := by
      have : n.val ≠ 64 := fun e => h ((UScalar.eq_equiv _ _).mpr (by simpa using e))
      omega
    step*
    · simp only [i2_post1, U64.ofNat_bv, UScalarTy.numBits, BitVec.le_def, BitVec.toNat_shiftLeft,
        BitVec.toNat_ofNat, Nat.shiftLeft_eq]
      have h1 : 0 < 2^n.val := Nat.two_pow_pos _
      have h2 : 2^n.val < 2^64 := Nat.pow_lt_pow_right (by decide) hn64
      generalize 2^n.val = x at h1 h2 ⊢
      omega
    · simp only [m_post1, i3_post, i2_post1, U64.ofNat_bv, UScalarTy.numBits]
      exact mask_bit n.val bit.val k hn64 hb k_post

theorem body_bits (a a' : Array U64 WORDS) (p p' n bit : Nat) (wi : Usize) (word new : U64)
    (h0 : 0 < WORDS.val)
    (hbit : bit = p' % size WORDS % 64) (hwi : wi.val = p' % size WORDS / 64)
    (hn : bit + n ≤ 64)
    (hword : word = a'.val[wi.val]!)
    (hnew : ∀ k < 64, new.bv.getLsbD k = (word.bv.getLsbD k && !decide (bit ≤ k ∧ k < bit + n)))
    (hle : p ≤ p')
    (hbits : ∀ j < size WORDS, (bitOf a' j ↔ bitOf a j ∧ ¬ inRun (size WORDS) j p (p' - p))) :
    ∀ j < size WORDS, (bitOf (a'.set wi new) j ↔ bitOf a j ∧ ¬ inRun (size WORDS) j p (p' + n - p)) := by
  intro j hj
  have hSW : size WORDS = 64 * WORDS.val := rfl
  have hr : p' % size WORDS < size WORDS := Nat.mod_lt _ (by omega)
  have hwiW : wi.val < WORDS.val := by omega
  have key := slot_run (size WORDS) WORDS.val p' n j hSW h0 hj (by omega)
  have hsplit := run_split (size WORDS) j p (p' - p) n
  have e : p' + n - p = (p' - p) + n := by omega
  have e2 : p + (p' - p) = p' := by omega
  simp only [inRun] at hbits ⊢
  rw [e2] at hsplit
  simp only [e2] at hbits
  rw [e, hsplit, bitOf_set a' wi new j hwiW]
  rw [← key, ← hbit, ← hwi]
  have hb := hbits j hj
  split
  · rename_i hjw
    have hk : j % 64 < 64 := Nat.mod_lt _ (by decide)
    rw [hnew _ hk, hword, ← hjw]
    have : (a'.val[j / 64]!).bv.getLsbD (j % 64) = bitOf a' j := rfl
    rw [this]
    constructor
    · intro h; simp at h; exact ⟨(hb.mp h.1).1, fun h' => h'.elim (hb.mp h.1).2 (fun h'' => by omega)⟩
    · intro h
      have h1 : bitOf a' j = true := hb.mpr ⟨h.1, fun h' => h.2 (Or.inl h')⟩
      simp only [h1, Bool.true_and, Bool.not_eq_eq_eq_not, Bool.not_true, decide_eq_false_iff_not]
      exact fun h' => h.2 (Or.inr ⟨rfl, h'.1, h'.2⟩)
  · rename_i hjw
    rw [hb]
    constructor
    · intro h; exact ⟨h.1, fun h' => h'.elim h.2 (fun h'' => hjw h''.1)⟩
    · intro h; exact ⟨h.1, fun h' => h.2 (Or.inl h')⟩

theorem mark_loop_spec (i : U64) (a : Array U64 WORDS) (p left : U64)
    (hi : i.val = size WORDS) (h0 : 0 < WORDS.val) (_h2 : 64 * WORDS.val ≤ U64.max)
    (hov : p.val + left.val ≤ U64.max) :
    session.ReplayWindow.mark_loop i a p left ⦃ r =>
      ∀ j < size WORDS, (bitOf r j ↔ bitOf a j ∧ ¬ inRun (size WORDS) j p.val left.val) ⦄ := by
  unfold session.ReplayWindow.mark_loop
  apply loop.spec_decr_nat (fun x => x.2.2.val)
    (fun x => x.2.1.val + x.2.2.val = p.val + left.val ∧ p.val ≤ x.2.1.val ∧
      ∀ j < size WORDS, (bitOf x.1 j ↔ bitOf a j ∧ ¬ inRun (size WORDS) j p.val (x.2.1.val - p.val)))
  · rintro ⟨a', p', l'⟩ ⟨hsum, hle, hbits⟩
    simp only at hsum hle hbits
    unfold session.ReplayWindow.mark_loop.body
    simp only
    split
    · rename_i hpos
      have hl0 : 0 < l'.val := by scalar_tac
      step*
      · rw [hi]; simp only [size]; omega
      · have hbit : bit.val < 64 := by rw [bit_post]; omega
        have hnv : n.val = min (64 - bit.val) l'.val := by rw [n_post, core.cmp.impls.OrdU64.min_val, i1_post]
        step with mask_if_spec n bit (by omega) (by omega)
        step*
        all_goals
          have hS : 0 < size WORDS := by simp only [size]; omega
          have hidx : idx.val = p'.val % size WORDS := by rw [idx_post, hi]
          have hidxlt : idx.val < size WORDS := by rw [hidx]; exact Nat.mod_lt _ hS
          have hi4W' : idx.val / 64 < WORDS.val := by simp only [size] at hidxlt; omega
          have hi4 : i4.val = idx.val / 64 := by
            rw [i4_post, UScalar.cast_val_eq, i3_post]
            exact Nat.mod_eq_of_lt (lt_trans hi4W' (by simpa using WORDS.hBounds))
          have hi4W : i4.val < WORDS.val := by omega
        · simpa using hi4W
        · simpa using hi4W
        · refine ⟨by omega, by omega, ?_, by omega⟩
          rw [a1_post, p1_post]
          refine body_bits a a' p.val p'.val n.val bit.val i4 i5 i6 h0
            (by rw [bit_post, hidx]) (by rw [hi4, hidx]) (by omega)
            (by rw [i5_post, getElem!_pos]) ?_ hle hbits
          intro k hk
          simp only [i6_post1, i2_post, UScalar.bv_not, BitVec.getLsbD_and,
            BitVec.getLsbD_not, mask_post k hk]
          simp [hk]
    · rename_i hz
      have hl : l'.val = 0 := by scalar_tac
      simp only [WP.spec_ok]
      intro j hj
      have e : p'.val - p.val = left.val := by omega
      rw [hbits j hj, e]
  · refine ⟨rfl, le_refl _, ?_⟩
    intro j hj; simp only [inRun, Nat.sub_self]; constructor
    · intro h; exact ⟨h, fun ⟨m, h1, h2, _⟩ => by omega⟩
    · exact fun h => h.1

/-- Two different numbers within one window have different slots. -/
theorem slot_ne (S n m x : Nat) (hn : n ≤ x) (hm : m ≤ x) (hxn : x - n < S) (hxm : x - m < S)
    (h : n ≠ m) : n % S ≠ m % S := by
  intro e
  rcases Nat.lt_or_gt_of_ne h with h' | h'
  · have h1 := Nat.sub_mod_eq_zero_of_mod_eq e.symm
    have := Nat.eq_zero_of_dvd_of_lt (Nat.dvd_of_mod_eq_zero h1) (by omega : m - n < S)
    omega
  · have h1 := Nat.sub_mod_eq_zero_of_mod_eq e
    have := Nat.eq_zero_of_dvd_of_lt (Nat.dvd_of_mod_eq_zero h1) (by omega : n - m < S)
    omega

theorem bitOf_setbit (a : Array U64 WORDS) (wi : Usize) (word m : U64) (sl j : Nat)
    (hs : sl < size WORDS) (hwi : wi.val = sl / 64) (hword : word = a.val[wi.val]!)
    (hm : m.bv = 1#64 <<< (sl % 64)) :
    bitOf (a.set wi (word ||| m)) j = (bitOf a j || decide (j = sl)) := by
  have hwiW : wi.val < WORDS.val := by simp only [size] at hs; omega
  rw [bitOf_set a wi _ j hwiW]
  split
  · rename_i hj
    simp only [UScalar.bv_or, BitVec.getLsbD_or, hm, ← BitVec.twoPow_eq, BitVec.getLsbD_twoPow, hword]
    have : (a.val[wi.val]!).bv.getLsbD (j % 64) = bitOf a j := by rw [← hj]; rfl
    rw [this]
    have hk : sl % 64 < 64 := Nat.mod_lt _ (by decide)
    by_cases e : j = sl
    · simp [e, hk]
    · simp [e, hk]; omega
  · rename_i hj
    have : j ≠ sl := by intro e; subst e; exact hj hwi.symm
    simp [this]

theorem bitOf_zero (j : Nat) : bitOf (Array.repeat WORDS 0#u64) j = false := by
  simp only [bitOf, Array.repeat_val]
  rw [List.getElem!_eq_getElem?_getD, List.getElem?_replicate]
  split <;> simp

theorem finish (win : session.ReplayWindow WORDS) (bits2 a1 : Array U64 WORDS) (pn : Nat) (L' : U64)
    (h0 : 0 < WORDS.val)
    (hpnle : pn ≤ L'.val) (hpnw : L'.val - pn < size WORDS)
    (hb : ∀ j, bitOf bits2 j = (bitOf a1 j || decide (j = pn % size WORDS)))
    (hseen : ∀ n, seen win n → n ≤ L'.val)
    (ha1 : ∀ n, n ≠ pn → n ≤ L'.val → L'.val - n < size WORDS →
      (bitOf a1 (n % size WORDS) ↔ seen win n)) :
    seen ⟨bits2, some L'⟩ pn ∧
      ∀ n, n ≠ pn → (seen ⟨bits2, some L'⟩ n ↔ seen win n ∧ L'.val - n < size WORDS) := by
  have hS : 0 < size WORDS := by simp only [size]; omega
  constructor
  · simp [seen, hb, hpnle, hpnw]
  · intro n hn
    simp only [seen, Bool.and_eq_true, decide_eq_true_eq, hb, Bool.or_eq_true]
    constructor
    · rintro ⟨⟨h1, h2⟩, h3⟩
      rcases h3 with h3 | h3
      · exact ⟨(ha1 n hn h1 h2).mp h3, h2⟩
      · exact absurd h3 (slot_ne _ n pn L'.val h1 hpnle h2 hpnw hn)
    · rintro ⟨h1, h2⟩
      have hle := hseen n h1
      exact ⟨⟨hle, h2⟩, Or.inl ((ha1 n hn hle h2).mpr h1)⟩

attribute [local step] mark_loop_spec

/-- The largest number after marking `pn`. -/
def newLargest (win : session.ReplayWindow WORDS) (pn : Nat) : Nat :=
  match win.largest with
  | none => pn
  | some L => max L.val pn

theorem mark_spec (win : session.ReplayWindow WORDS) (pn : U64) (h0 : 0 < WORDS.val)
    (h2 : 64 * WORDS.val ≤ U64.max) (hpn : pn.val < 2^62)
    (hL : ∀ L, win.largest = some L → L.val < 2^62)
    (hold : tooOld win pn.val = false) :
    win.mark pn ⦃ w' => (∃ L', w'.largest = some L' ∧ L'.val = newLargest win pn.val) ∧
      seen w' pn.val ∧
      ∀ n, n ≠ pn.val → (seen w' n ↔ seen win n ∧ newLargest win pn.val - n < size WORDS) ⦄ := by
  unfold session.ReplayWindow.mark
  rcases hlw : win.largest with _ | L
  · simp only
    have hS : 0 < size WORDS := by simp only [size]; omega
    have hs : pn.val % size WORDS < size WORDS := Nat.mod_lt _ hS
    have hseen : ∀ n, seen win n → n ≤ pn.val := by intro n h; simp [seen, hlw] at h
    have hnl : newLargest win pn.val = pn.val := by simp [newLargest, hlw]
    step*
    · have e3 : i3 = i2 ||| m := (UScalar.eq_equiv_bv_eq _ _).mpr (by rw [i3_post1]; rfl)
      have hb := fun j => bitOf_setbit _ w i2 m _ j hs w_post (by rw [i2_post, getElem!_pos]) w_post2
      rw [← e3, ← a2_post] at hb
      have := finish win a2 (Array.repeat WORDS 0#u64) pn.val pn h0 (le_refl _) (by omega) hb hseen
        (fun n _ _ _ => by simp [bitOf_zero, seen, hlw])
      exact ⟨⟨pn, rfl, hnl.symm⟩, this.1, fun n hn => by rw [hnl]; exact this.2 n hn⟩
    · have e3 : i3 = i2 ||| m := (UScalar.eq_equiv_bv_eq _ _).mpr (by rw [i3_post1]; rfl)
      have hb := fun j => bitOf_setbit _ w i2 m _ j hs w_post (by rw [i2_post, getElem!_pos]) w_post2
      rw [← e3, ← a2_post] at hb
      have := finish win a2 a1 pn.val pn h0 (le_refl _) (by omega) hb hseen
        (fun n _ _ _ => by
          have h := a1_post (n % size WORDS) (Nat.mod_lt _ hS)
          simp [bitOf_zero] at h
          simp [h, seen, hlw])
      exact ⟨⟨pn, rfl, hnl.symm⟩, this.1, fun n hn => by rw [hnl]; exact this.2 n hn⟩
  · simp only
    have hS : 0 < size WORDS := by simp only [size]; omega
    have hs : pn.val % size WORDS < size WORDS := Nat.mod_lt _ hS
    have hLb := hL L hlw
    by_cases hgt : pn > L <;> simp only [hgt, ↓reduceIte]
    · have hlt : L.val < pn.val := by scalar_tac
      have hnl : newLargest win pn.val = pn.val := by simp [newLargest, hlw]; omega
      have hseen : ∀ n, seen win n → n ≤ pn.val := by
        intro n h; simp [seen, hlw] at h; omega
      step*
      · have e3 : i3 = i2 ||| m := (UScalar.eq_equiv_bv_eq _ _).mpr (by rw [i3_post1]; rfl)
        have hb := fun j => bitOf_setbit _ w i2 m _ j hs w_post (by rw [i2_post, getElem!_pos]) w_post2
        rw [← e3, ← a2_post] at hb
        have hc : size WORDS ≤ count.val := by scalar_tac
        have := finish win a2 (Array.repeat WORDS 0#u64) pn.val pn h0 (le_refl _) (by omega) hb hseen
          (fun n _ h1 h2 => by
            simp only [bitOf_zero, seen, hlw, Bool.false_eq_true, false_iff, Bool.and_eq_true,
              decide_eq_true_eq, not_and]
            intro h3 h4; omega)
        exact ⟨⟨pn, rfl, hnl.symm⟩, this.1, fun n hn => by rw [hnl]; exact this.2 n hn⟩
      · have e3 : i3 = i2 ||| m := (UScalar.eq_equiv_bv_eq _ _).mpr (by rw [i3_post1]; rfl)
        have hb := fun j => bitOf_setbit _ w i2 m _ j hs w_post (by rw [i2_post, getElem!_pos]) w_post2
        rw [← e3, ← a2_post] at hb
        have := finish win a2 a1 pn.val pn h0 (le_refl _) (by omega) hb hseen
          (fun n hn h1 h2 => by
            rw [a1_post _ (Nat.mod_lt _ hS)]
            simp only [seen, hlw, Bool.and_eq_true, decide_eq_true_eq, inRun]
            by_cases hnL : n ≤ L.val
            · have hno : ¬ ∃ m, start1.val ≤ m ∧ m < start1.val + count.val ∧ m % size WORDS = n % size WORDS := by
                rintro ⟨m, hm1, hm2, hm3⟩
                exact slot_ne _ m n pn.val (by omega) h1 (by omega) h2 (by omega) hm3
              simp only [hno, not_false_eq_true, and_true]
              constructor
              · intro h; exact ⟨⟨hnL, by omega⟩, h⟩
              · intro h; exact h.2
            · have hyes : ∃ m, start1.val ≤ m ∧ m < start1.val + count.val ∧ m % size WORDS = n % size WORDS :=
                ⟨n, by omega, by omega, rfl⟩
              simp only [hyes, not_true_eq_false, and_false, false_iff, not_and]
              intro h; omega)
        exact ⟨⟨pn, rfl, hnl.symm⟩, this.1, fun n hn => by rw [hnl]; exact this.2 n hn⟩
    · have hle : pn.val ≤ L.val := by scalar_tac
      have hnl : newLargest win pn.val = L.val := by simp [newLargest, hlw]; omega
      have hw : L.val - pn.val < size WORDS := by
        simp [tooOld, hlw] at hold; omega
      have hseen : ∀ n, seen win n → n ≤ L.val := by
        intro n h; simp [seen, hlw] at h; omega
      step*
      have e3 : i1 = i ||| m := (UScalar.eq_equiv_bv_eq _ _).mpr (by rw [i1_post1]; rfl)
      have hb := fun j => bitOf_setbit _ w i m _ j hs w_post (by rw [i_post, getElem!_pos]) w_post2
      rw [← e3, ← a1_post] at hb
      have := finish win a1 win.bits pn.val L h0 hle hw hb hseen
        (fun n _ h1 h2 => by simp [seen, hlw, h1, h2])
      exact ⟨⟨L, rfl, hnl.symm⟩, this.1, fun n hn => by rw [hnl]; exact this.2 n hn⟩

/-- A packet number is accepted at most once: once marked, checking it again says `Duplicate`. -/
theorem replay_once (win : session.ReplayWindow WORDS) (pn : U64) (h0 : 0 < WORDS.val)
    (h2 : 64 * WORDS.val ≤ U64.max) (hpn : pn.val < 2^62)
    (hL : ∀ L, win.largest = some L → L.val < 2^62)
    (hold : tooOld win pn.val = false) :
    (do let w' ← win.mark pn; w'.check pn) ⦃ r => r = .Err .Duplicate ⦄ := by
  step with mark_spec win pn h0 h2 hpn hL hold
  step with check_spec w' pn h0 h2
  exact r_post.mpr «Bool.true_post»

end kin_net.ReplayWindowProofs

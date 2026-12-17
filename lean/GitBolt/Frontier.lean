/-!
# Stateful Frontier Cache & Cold-Replay Refinement (`GBFR` v4, `src/chain/cache.rs`, `src/cache/frontier.rs`)

Machine-checked Lean 4 refinement proof of `git-bolt`'s stateful warm-cache vs.
cold-replay boundary (`DigestCache::needs_replay`, `Frontier::may_contain_oid`,
`WalkScratch`, and `VerifySession::standalone`):

1. **Main Refinement Theorem (`warm_refines_cold`):** whenever every hit frontier
   cut was sealed from a valid ancestral verification (`ValidCut`), `mayContain`
   soundly over-approximates store membership (`MayContainSound`), warm
   verification accepts on the subgraph above the cuts, and `needsReplay = false`,
   the full cold verification predicate `ColdValid` holds over the entire
   reachable subgraph (`above ∪ ⋃ cuts.sub`) and all claims (`aboveClaims ++ ⋃ cuts.all`).
2. **Fast-Path Soundness (`absent_external_claim_needs_no_replay`):** a detached
   claim naming an OID absent from the object store (e.g., a submodule commit in
   another repository) with `mayContain oid = false` safely avoids multi-cut
   replay without sacrificing cold equivalence.
3. **Necessity Counterexamples (boundary cases from Round 2 audit H-1 & H-2):**
   - `multi_cut_replay_necessary`: two individually valid cuts (`cutsHit > 1`)
     can hide a cross-cut contradiction on a subject in the other cut; dropping
     the multi-cut branch of `needsReplay` is unsound, and `needsReplay` catches it.
   - `pending_replay_necessary`: a single hit cut can hide a contradiction against
     an unresolved claim from `above`; dropping the `!pending.isEmpty` branch is
     unsound, and `needsReplay` catches it.
   - `standalone_prior_claims_necessary`: `VerifySession::standalone` must
     reconcile against `pending ++ priorClaims`, not `pending` alone.

Explicit assumptions: immutable object store within a transaction (enforced at
runtime by `Frontier::current()` seal recheck before publication), valid cut
sealing (`ValidCut`), and sound store-membership over-approximation
(`MayContainSound`, enforced by `Frontier::may_contain_oid` returning `true` on
any I/O error or loose/pack hit).
-/

namespace GitBolt.Frontier

section Model

variable {S D : Type}

/-- Pairwise claim consistency: no subject is assigned two distinct digests. -/
def Consistent (claims : List (S × D)) : Prop :=
  ∀ s d₁ d₂, (s, d₁) ∈ claims → (s, d₂) ∈ claims → d₁ = d₂

/-- Soundness against a measured domain: every claim whose subject lies in
    `domain` matches the store's true digest `measure s`. -/
def SoundOn (measure : S → Option D) (domain : S → Prop) (claims : List (S × D)) : Prop :=
  ∀ s d, (s, d) ∈ claims → domain s → measure s = some d

/-- Cold full-graph verification acceptance predicate: all reachable claims are
    pairwise consistent and agree with `measure` on every reachable subject. -/
def ColdValid (measure : S → Option D) (reachable : S → Prop) (allClaims : List (S × D)) : Prop :=
  Consistent allClaims ∧ SoundOn measure reachable allClaims

/-- A sealed `GBFR` v4 frontier cut summarizing a previously verified ancestral
    subgraph `sub`, its full historical claim set `all`, and the bounded set of
    still-unresolved claims `openClaims` persisted in the frontier file. -/
structure Cut (S D : Type) where
  sub : S → Prop
  all : List (S × D)
  openClaims : List (S × D)

/-- Invariant established when a frontier cut is sealed after a verified walk:
    all claims inside `sub` were consistent and verified against `measure`,
    every object in `sub` exists in the store, and every claim from `all` whose
    subject lay outside `sub` was preserved in `openClaims`. -/
structure ValidCut (measure : S → Option D) (c : Cut S D) : Prop where
  consistent : Consistent c.all
  sound : SoundOn measure c.sub c.all
  open_sub : ∀ x, x ∈ c.openClaims → x ∈ c.all
  open_complete : ∀ s d, (s, d) ∈ c.all → ¬ c.sub s → (s, d) ∈ c.openClaims
  in_store : ∀ s, c.sub s → ∃ d, measure s = some d

/-- Exact contract of `Frontier::may_contain_oid` (`src/cache/frontier.rs`):
    may over-approximate (return `true` on absent OIDs or I/O errors), but
    never returns `false` for an OID present in the object store. -/
def MayContainSound (measure : S → Option D) (mayContain : S → Bool) : Prop :=
  ∀ s d, measure s = some d → mayContain s = true

/-- Exact mirror of `DigestCache::needs_replay` (`src/chain/cache.rs:149–161`). -/
def needsReplay (pending priorClaims : List (S × D))
    (cutsHit : Nat) (usedFrontier coverageTrial : Bool) (mayContain : S → Bool) : Bool :=
  if !pending.isEmpty && (coverageTrial || usedFrontier) then
    true
  else if cutsHit > 1 && !priorClaims.isEmpty && usedFrontier then
    priorClaims.any (fun p => mayContain p.1)
  else
    false

/-- Reachable domain across `above` and all hit frontier cuts. -/
def Reachable (above : S → Prop) (cuts : List (Cut S D)) (s : S) : Prop :=
  above s ∨ ∃ c ∈ cuts, c.sub s

/-- Full claim set a cold walk would observe across `above` and all hit cuts. -/
def ColdClaims (aboveClaims : List (S × D)) (cuts : List (Cut S D)) : List (S × D) :=
  aboveClaims ++ cuts.flatMap Cut.all

/-- Cumulative open claims loaded from all hit cuts (`DigestCache::prior_claims`). -/
def PriorClaims (cuts : List (Cut S D)) : List (S × D) :=
  cuts.flatMap Cut.openClaims

/-- Helper: if `needsReplay = false` with `usedFrontier = true`, then `pending = []`. -/
theorem needsReplay_false_pending_empty
    {pending priorClaims : List (S × D)} {cutsHit : Nat} {coverageTrial : Bool}
    {mayContain : S → Bool}
    (h : needsReplay pending priorClaims cutsHit true coverageTrial mayContain = false) :
    pending = [] := by
  unfold needsReplay at h
  cases pending with
  | nil => rfl
  | cons x xs =>
    simp at h

/-- Helper: if `needsReplay = false` with `usedFrontier = true` and `cutsHit > 1`,
    no claim in `priorClaims` can have `mayContain s = true`. -/
theorem needsReplay_false_multi_cut_absent
    {pending priorClaims : List (S × D)} {cutsHit : Nat} {coverageTrial : Bool}
    {mayContain : S → Bool}
    (h : needsReplay pending priorClaims cutsHit true coverageTrial mayContain = false)
    (hmulti : cutsHit > 1)
    {s : S} {d : D} (hmem : (s, d) ∈ priorClaims) :
    mayContain s = false := by
  have hp : pending = [] := needsReplay_false_pending_empty h
  subst hp
  unfold needsReplay at h
  have hne : priorClaims.isEmpty = false := by
    cases priorClaims with
    | nil => cases hmem
    | cons _ _ => rfl
  simp [hmulti, hne] at h
  exact h s d hmem

/-- Helper: two distinct elements in a list imply `length > 1`. -/
private theorem length_gt_one_of_ne_mem {α : Type} {l : List α} {a b : α}
    (ha : a ∈ l) (hb : b ∈ l) (hne : a ≠ b) : l.length > 1 := by
  cases l with
  | nil => cases ha
  | cons x xs =>
    cases xs with
    | nil =>
      simp at ha hb
      exact absurd (ha.trans hb.symm) hne
    | cons y ys =>
      simp

/-- **Main Refinement Theorem (`warm_refines_cold`):**
    If every hit cut is a `ValidCut`, `mayContain` soundly over-approximates store
    membership, warm verification accepts on `above` with `priorClaims`, `pending`
    captures all unresolved claims from `aboveClaims` not already in `priorClaims`,
    hitting any cut implies `usedFrontier = true` (maintained in Rust because
    `DigestCache::load_cut` reads through `self.lookup`, which sets `Frontier.used = true`
    before `cuts_hit.insert`), and `needsReplay` returns `false`, then the full cold
    verification predicate `ColdValid` holds over the entire reachable subgraph and
    all claims. -/
theorem warm_refines_cold
    (measure : S → Option D)
    (mayContain : S → Bool)
    (above : S → Prop)
    (aboveClaims pending : List (S × D))
    (cuts : List (Cut S D))
    (usedFrontier coverageTrial : Bool)
    (hValidCuts : ∀ c ∈ cuts, ValidCut measure c)
    (hMaySound : MayContainSound measure mayContain)
    (hUsedOfCut : cuts.length > 0 → usedFrontier = true)
    (hPendingComplete : ∀ s d, (s, d) ∈ aboveClaims → ¬ above s →
        (s, d) ∉ PriorClaims cuts → (s, d) ∈ pending)
    (hWarmConsistent : Consistent (aboveClaims ++ PriorClaims cuts))
    (hWarmSound : SoundOn measure above (aboveClaims ++ PriorClaims cuts))
    (hNoReplay : needsReplay pending (PriorClaims cuts) cuts.length usedFrontier coverageTrial mayContain = false) :
    ColdValid measure (Reachable above cuts) (ColdClaims aboveClaims cuts) := by
  -- First establish SoundOn across Reachable above cuts for all ColdClaims.
  have hSound : SoundOn measure (Reachable above cuts) (ColdClaims aboveClaims cuts) := by
    intro s d hmem hreach
    -- Helper: any claim in PriorClaims cuts cannot hold on a cut subject s ∈ c_target.sub
    -- unless s is also in the source cut's sub (in which case ValidCut gives measure s = some d).
    have hCutClaimInTarget :
        ∀ c_src ∈ cuts, (s, d) ∈ c_src.all → ∀ c_tgt ∈ cuts, c_tgt.sub s → measure s = some d := by
      intro c_src hsrc hclaim c_tgt htgt hsub_tgt
      by_cases hsub_src : c_src.sub s
      · exact (hValidCuts c_src hsrc).sound s d hclaim hsub_src
      · have hopen : (s, d) ∈ c_src.openClaims := (hValidCuts c_src hsrc).open_complete s d hclaim hsub_src
        have hprior : (s, d) ∈ PriorClaims cuts := List.mem_flatMap.mpr ⟨c_src, hsrc, hopen⟩
        have hne : c_src ≠ c_tgt := fun heq => hsub_src (heq ▸ hsub_tgt)
        have hmulti : cuts.length > 1 := length_gt_one_of_ne_mem hsrc htgt hne
        have hpos : cuts.length > 0 := Nat.lt_trans (by decide) hmulti
        have hused : usedFrontier = true := hUsedOfCut hpos
        have hNoReplay' := hNoReplay
        rw [hused] at hNoReplay'
        have hfalse : mayContain s = false :=
          needsReplay_false_multi_cut_absent hNoReplay' hmulti hprior
        obtain ⟨d0, hd0⟩ := (hValidCuts c_tgt htgt).in_store s hsub_tgt
        have htrue : mayContain s = true := hMaySound s d0 hd0
        exact absurd (htrue.symm.trans hfalse) (by decide)
    -- Case split on whether (s, d) came from aboveClaims or from a cut.
    rcases List.mem_append.mp hmem with hAboveClaim | hCutFlat
    · -- (s, d) ∈ aboveClaims
      rcases hreach with hAbove | ⟨c_tgt, htgt, hsub_tgt⟩
      · exact hWarmSound s d (List.mem_append_left _ hAboveClaim) hAbove
      · by_cases hAbove : above s
        · exact hWarmSound s d (List.mem_append_left _ hAboveClaim) hAbove
        · -- Unresolved in `above`: since cuts is non-empty (`c_tgt ∈ cuts`), `usedFrontier = true`,
          -- so `pending = []`, hence `(s, d)` MUST already be in `PriorClaims cuts`.
          have hpos : cuts.length > 0 := List.length_pos_of_mem htgt
          have hused : usedFrontier = true := hUsedOfCut hpos
          have hNoReplay' := hNoReplay
          rw [hused] at hNoReplay'
          have hp_nil : pending = [] := needsReplay_false_pending_empty hNoReplay'
          have hprior : (s, d) ∈ PriorClaims cuts := Classical.byContradiction fun hnot => by
            have hmem_p := hPendingComplete s d hAboveClaim hAbove hnot
            rw [hp_nil] at hmem_p
            cases hmem_p
          rcases List.mem_flatMap.mp hprior with ⟨c_src, hsrc, hopen⟩
          have hall : (s, d) ∈ c_src.all := (hValidCuts c_src hsrc).open_sub (s, d) hopen
          exact hCutClaimInTarget c_src hsrc hall c_tgt htgt hsub_tgt
    · -- (s, d) ∈ c_src.all for some c_src ∈ cuts
      rcases List.mem_flatMap.mp hCutFlat with ⟨c_src, hsrc, hclaim⟩
      rcases hreach with hAbove | ⟨c_tgt, htgt, hsub_tgt⟩
      · by_cases hsub_src : c_src.sub s
        · exact (hValidCuts c_src hsrc).sound s d hclaim hsub_src
        · have hopen : (s, d) ∈ c_src.openClaims := (hValidCuts c_src hsrc).open_complete s d hclaim hsub_src
          have hprior : (s, d) ∈ PriorClaims cuts := List.mem_flatMap.mpr ⟨c_src, hsrc, hopen⟩
          exact hWarmSound s d (List.mem_append_right _ hprior) hAbove
      · exact hCutClaimInTarget c_src hsrc hclaim c_tgt htgt hsub_tgt
  -- Now establish Consistent across all ColdClaims.
  have hConsistent : Consistent (ColdClaims aboveClaims cuts) := by
    intro s d₁ d₂ h₁ h₂
    by_cases hreach : Reachable above cuts s
    · have hm₁ : measure s = some d₁ := hSound s d₁ h₁ hreach
      have hm₂ : measure s = some d₂ := hSound s d₂ h₂ hreach
      exact Option.some.inj (hm₁.symm.trans hm₂)
    · -- Subject `s` is outside `above` and outside every cut `c.sub`, so every claim about `s`
      -- in `ColdClaims` lies in `aboveClaims ++ PriorClaims cuts`, which `hWarmConsistent` checked!
      have toWarm : ∀ d, (s, d) ∈ ColdClaims aboveClaims cuts → (s, d) ∈ aboveClaims ++ PriorClaims cuts := by
        intro d hmem
        rcases List.mem_append.mp hmem with hA | hF
        · exact List.mem_append_left _ hA
        · rcases List.mem_flatMap.mp hF with ⟨c, hc, hclaim⟩
          have hnsub : ¬ c.sub s := fun hsub => hreach (Or.inr ⟨c, hc, hsub⟩)
          have hopen : (s, d) ∈ c.openClaims := (hValidCuts c hc).open_complete s d hclaim hnsub
          exact List.mem_append_right _ (List.mem_flatMap.mpr ⟨c, hc, hopen⟩)
      exact hWarmConsistent s d₁ d₂ (toWarm d₁ h₁) (toWarm d₂ h₂)
  exact ⟨hConsistent, hSound⟩

end Model

/-! ## Concrete Fast-Path Soundness & Necessity Counterexamples -/

section Concrete

/-- **Fast-path soundness (`GBFR` v4 `Frontier::may_contain_oid`):**
    Two hit cuts carrying an external submodule claim `(99, 7)` whose OID is
    absent from the object store (`mayContain 99 = false`) safely skip replay
    (`needsReplay = false`). -/
theorem absent_external_claim_needs_no_replay :
    let mayContain : Nat → Bool := fun s => s == 1 || s == 2
    needsReplay ([] : List (Nat × Nat)) [(99, 7)] 2 true false mayContain = false := by
  decide

/-- **Necessity of multi-cut replay (Round 2 H-1):**
    Two individually valid cuts `c1` (covering subject `1`) and `c2` (covering
    subject `2`) where `c1.openClaims` holds a false claim `(2, 999)` about
    `c2`'s subject `2` (whose true digest is `20`):
    - Both cuts satisfy `ValidCut`;
    - Warm consistency & soundness on `above = ∅` hold vacuously with `pending = []`;
    - Cold verification is FALSE (`¬ ColdValid`);
    - `needsReplay` returns `true` and forces a cold replay, catching the forgery! -/
theorem multi_cut_replay_necessary :
    let measure : Nat → Option Nat := fun s => if s = 1 then some 10 else if s = 2 then some 20 else none
    let mayContain : Nat → Bool := fun s => s == 1 || s == 2
    let c1 : Cut Nat Nat := { sub := (· = 1), all := [(1, 10), (2, 999)], openClaims := [(2, 999)] }
    let c2 : Cut Nat Nat := { sub := (· = 2), all := [(2, 20)], openClaims := [] }
    let cuts := [c1, c2]
    ValidCut measure c1 ∧
    ValidCut measure c2 ∧
    Consistent ([] ++ PriorClaims cuts) ∧
    SoundOn measure (fun _ => False) ([] ++ PriorClaims cuts) ∧
    ¬ ColdValid measure (Reachable (fun _ => False) cuts) (ColdClaims [] cuts) ∧
    needsReplay [] (PriorClaims cuts) cuts.length true false mayContain = true := by
  dsimp only
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · -- ValidCut c1
    refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · intro s d₁ d₂ h₁ h₂
      simp at h₁ h₂
      rcases h₁ with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;> rcases h₂ with ⟨h, rfl⟩ | ⟨h, rfl⟩ <;> first | rfl | cases h
    · intro s d h hs
      subst hs
      simp at h
      simp [h]
    · intro x hx
      simp at hx ⊢
      exact Or.inr hx
    · intro s d h hns
      simp at h ⊢
      rcases h with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
      · exact absurd rfl hns
      · exact ⟨rfl, rfl⟩
    · intro s hs
      subst hs
      exact ⟨10, rfl⟩
  · -- ValidCut c2
    refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · intro s d₁ d₂ h₁ h₂
      simp at h₁ h₂
      exact h₁.2.trans h₂.2.symm
    · intro s d h hs
      subst hs
      simp at h
      simp [h]
    · intro x hx; cases hx
    · intro s d h hns
      simp at h
      exact absurd h.1 hns
    · intro s hs
      subst hs
      exact ⟨20, rfl⟩
  · -- Warm consistent on PriorClaims = [(2, 999)]
    intro s d₁ d₂ h₁ h₂
    simp [PriorClaims] at h₁ h₂
    exact h₁.2.trans h₂.2.symm
  · -- Warm sound on empty above
    intro _ _ _ h; cases h
  · -- NOT ColdValid: (2, 999) and (2, 20) both appear in ColdClaims!
    intro ⟨hCon, _⟩
    have h1 : (2, 999) ∈ ColdClaims ([] : List (Nat × Nat))
        [{ sub := (· = 1), all := [(1, 10), (2, 999)], openClaims := [(2, 999)] },
         { sub := (· = 2), all := [(2, 20)], openClaims := [] }] := by
      simp [ColdClaims]
    have h2 : (2, 20) ∈ ColdClaims ([] : List (Nat × Nat))
        [{ sub := (· = 1), all := [(1, 10), (2, 999)], openClaims := [(2, 999)] },
         { sub := (· = 2), all := [(2, 20)], openClaims := [] }] := by
      simp [ColdClaims]
    have heq := hCon 2 999 20 h1 h2
    cases heq
  · -- needsReplay returns true!
    decide

/-- **Necessity of `!pending.isEmpty` replay (single cut):**
    Even with only ONE hit cut `c1` (`cutsHit = 1`), an unresolved false claim
    `(1, 999)` from `aboveClaims` naming subject `1 ∈ c1.sub` violates `ColdValid`,
    and `needsReplay` returns `true` whenever `pending` is non-empty. -/
theorem pending_replay_necessary :
    let measure : Nat → Option Nat := fun s => if s = 1 then some 10 else none
    let mayContain : Nat → Bool := fun s => s == 1
    let c1 : Cut Nat Nat := { sub := (· = 1), all := [(1, 10)], openClaims := [] }
    let cuts := [c1]
    let aboveClaims := [(1, 999)]
    ValidCut measure c1 ∧
    ¬ ColdValid measure (Reachable (fun _ => False) cuts) (ColdClaims aboveClaims cuts) ∧
    needsReplay aboveClaims (PriorClaims cuts) cuts.length true false mayContain = true := by
  dsimp only
  refine ⟨?_, ?_, ?_⟩
  · refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · intro s d₁ d₂ h₁ h₂; simp at h₁ h₂; exact h₁.2.trans h₂.2.symm
    · intro s d h hs; subst hs; simp at h; simp [h]
    · intro x hx; cases hx
    · intro s d h hns; simp at h; exact absurd h.1 hns
    · intro s hs; subst hs; exact ⟨10, rfl⟩
  · intro ⟨hCon, _⟩
    have h1 : (1, 999) ∈ ColdClaims [(1, 999)] [{ sub := (· = 1), all := [(1, 10)], openClaims := [] }] := by
      simp [ColdClaims]
    have h2 : (1, 10) ∈ ColdClaims [(1, 999)] [{ sub := (· = 1), all := [(1, 10)], openClaims := [] }] := by
      simp [ColdClaims]
    exact absurd (hCon 1 999 10 h1 h2) (by decide)
  · decide

/-- **Necessity of retaining `prior_claims` in `VerifySession::standalone` (Round 2 H-2):**
    When `pending = []` and `priorClaims = [(5, 999)]`, hashing standalone object
    `5` (true digest `50`) looks sound against `pending` alone (`SoundOn ... []`),
    yet violates `SoundOn` against `pending ++ priorClaims`. -/
theorem standalone_prior_claims_necessary :
    let measure : Nat → Option Nat := fun s => if s = 5 then some 50 else none
    let pending : List (Nat × Nat) := []
    let priorClaims : List (Nat × Nat) := [(5, 999)]
    SoundOn measure (· = 5) pending ∧
    ¬ SoundOn measure (· = 5) (pending ++ priorClaims) := by
  dsimp only
  refine ⟨?_, ?_⟩
  · intro _ _ h; cases h
  · intro hS
    have hm := hS 5 999 (by simp) rfl
    simp at hm

end Concrete

end GitBolt.Frontier

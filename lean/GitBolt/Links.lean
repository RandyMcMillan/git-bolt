/-!
# Copying observations (`SPEC-v3.md` §§2,5)

A subject includes the profile, native format, kind, ID and, for a tree, the
complete assertion map. The measurement function must be stable on that domain.
Neither the carrier nor the parent index occurs in the subject. This is a
conditional statement, not a theorem about Git's object store or a byte parser.
-/
namespace GitBolt.Links

variable {Subject Digest : Type}

abbrev Records (S D : Type) := List (List (S × D))

def Sound (measure : Subject → Digest) (rs : Records Subject Digest) : Prop :=
  ∀ r ∈ rs, ∀ claim ∈ r, measure claim.1 = claim.2

/-- Selection with replacement: records may move, be lost, reordered or repeated. -/
def Copies (src dst : Records Subject Digest) : Prop := ∀ r ∈ dst, r ∈ src

theorem copies_trans {a b c : Records Subject Digest} (ab : Copies a b) (bc : Copies b c) :
    Copies a c := fun r hr => ab r (bc r hr)

theorem copy_preserves {measure : Subject → Digest} {a b : Records Subject Digest}
    (orig : Sound measure a) (copied : Copies a b) : Sound measure b :=
  fun r hr => orig r (copied r hr)

/-- Two surviving claims about the same complete subject cannot contradict one
another, even if their new carriers have entirely different actual parents. -/
theorem agree_after_copy {measure : Subject → Digest} {a b : Records Subject Digest}
    (orig : Sound measure a) (copied : Copies a b)
    {r s : List (Subject × Digest)} (hr : r ∈ b) (hs : s ∈ b)
    {k : Subject} {x y : Digest} (hx : (k,x) ∈ r) (hy : (k,y) ∈ s) : x = y := by
  have sound := copy_preserves orig copied
  exact (sound r hr (k,x) hx).symm.trans (sound s hs (k,y) hy)

/-- A separate relation on names only. For a *single* well-formed record, do
its tree and ordered parent names describe the carrier? No digest comparison. -/
def current {Name : Type} [DecidableEq Name] (tree recorded : Name)
    (parents claimed : List Name) : Bool := decide (tree = recorded ∧ parents = claimed)

theorem order_matters {Name : Type} [DecidableEq Name] (tree : Name) {a b : Name}
    (different : a ≠ b) : current tree tree [a,b] [b,a] = false := by
  simp [current, different]

end GitBolt.Links

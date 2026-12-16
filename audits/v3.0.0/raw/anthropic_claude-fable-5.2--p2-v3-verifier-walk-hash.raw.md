# Audit result for partition `p2-v3-verifier-walk-hash`: not a PASS

I found **no Critical or High** defect in the visible code. There are 4 Medium and 7 Low findings. This is a read-only review: nothing was compiled or run. `links.rs`, `parse.rs`, `git.rs` and `crate::cache` are outside this partition, so several soundness properties rest on them and are listed at the end as items to confirm.

---

## Medium

### M1 — The coverage trial can exit 0 where the full walk exits 2 or 1
**Location:** `src/chain/verify/walk.rs`, `walk()`, and `src/chain/hash.rs`, `load_tree_frame()`.
```rust
let (h1, tree_coverage, tip_submodules) = if next == Demand::Coverage {
    (None, TreeCoverage::NotMeasured, scan_tree_gitlink_coverage(repo, &parsed.tree, cache)?)
```
```rust
if mode.needs_digest() {
    validate_sorted_unique(...).map_err(ChainError::mismatch)?;
}
```
**Failure mode:**
1. A hook session has `coverage_trial == true` (reuse on, `Scope::Storage`, no shallow grafts), and the ref is unpinned.
2. A plain commit sits above the stamped history. Its tree has duplicate or unsorted entries, a `100644` entry pointing at a tree object, or a missing blob.
3. On the `Demand::Full` path this gives `Mismatch` (exit 2) or `Incomplete` (exit 1).
4. On the `Demand::Coverage` path the tree is only scanned for gitlinks: no sort or uniqueness check, no blob read. If `pending` is empty, `needs_replay()` is false and the hook passes with exit 0.

The same object graph therefore gets a different verdict depending on a cache or reuse flag.

**Fix:** Run `validate_sorted_unique` unconditionally in `load_tree_frame`. For non-gitlink entries in scan mode, either check existence and kind with `object_info_oid`, or only allow `Demand::Coverage` for commits whose root tree already has a digest-bearing memo or `Fact::Tree`.

### M2 — One copied record or any `g=` permanently disables checkpoints for all descendants
**Location:** `walk.rs`, `walk()` and `Pending::finish()`; `verify.rs`, `VerifiedCommitInfo::fact()`.
```rust
let closed = records.is_empty() || (links.current && records[0].gitlinks.is_empty());
...
i.closed &= checked.closed;
```
```rust
if !self.closed || ... { return None; }
```
**Failure mode:**
1. A commit with a non-current record lands in history. An ordinary rebase or cherry-pick that copies the header does this, and §5 treats that as normal. Any v3 commit with a `g=` assertion has the same effect.
2. `closed == false` is inherited by every descendant, so none of them ever gets a `Fact`.
3. Every later hook re-reads and re-verifies all commits back to that carrier. This cost grows without bound as history grows.
4. If the carrier's unresolved observations stay in `pending`, `needs_replay()` also forces a full uncached replay on every run. Whether they stay there depends on `Evidence::reconcile`, which is not in this partition.

Anyone who can get one commit merged can trigger this. For comparison, a legacy `bolt-gitlink` only suppresses the carrier's own fact.

**Fix:** Persist the carrier's unresolved observations with the catalog and re-inject them into `Evidence` on load, so descendants can be cut. At minimum, mark an observation resolved (and the carrier closed) once reconcile has compared it or shown the subject is absent from the store.

### M3 — Any gitlink assertion forces a full tree re-read and re-hash per commit
**Location:** `hash.rs`, `lookup_plain_tree()` and `walk_tree()`.
```rust
if !mode.uses_plain_cache() { return None; }
...
let cached = lookup_plain_tree(mode, cache, &e.oid)
    .or_else(|| (!mode.uses_plain_cache()).then(|| local_trees.get(&e.oid).cloned()).flatten());
```
**Failure mode:** With a non-empty H1 or H3 map, every subtree is read, re-encoded and hashed again, including subtrees with no gitlinks. `local_trees` only lives for one call. `walk.rs` does this once or twice per carrying commit, after it has already computed `bare`. A monorepo with one asserted submodule costs O(commits × total tree size) instead of O(changed subtrees), which can stall hooks or CI.

**Fix:** In overlay mode, fall back to the plain memo for gitlink-free subtrees. Their digest does not depend on the map.
```rust
.or_else(|| cache.get_plain_tree_memo(&e.oid)
    .filter(|m| m.legacy_gitlinks == 0 && (!need_digest || m.digest.is_some()))
    .map(|m| TreeChildResult::from_plain_memo(m, need_digest)))
```

### M4 — A checkout-state problem is reported as a collision (exit 2)
**Location:** `verify.rs`, `verify_submodules_for_commit()`.
```rust
if sub_repo.object_format != gitlink_oid.format() {
    return Err(ChainError::mismatch(format!("checked-out submodule at {} uses object format ...
```
**Failure mode:** The gitlink comes from the commit's tree, but the repository opened is whatever is currently at that path in the working tree. If an unrelated or converted repository with the other object format sits there, the result is `Mismatch` → `BoltError::collision` → exit 2. No object contradicts any digest. `resolve_local_gitlinks_oid` and `resolve_v3_gitlinks_cached` silently skip the same condition.

**Fix:** Treat it as not independently verifiable: skip and leave the entry counted as asserted, or return `ChainError::incomplete`. Do not use `Mismatch`.

---

## Low

### L1 — Submodule shallow handling is inconsistent
**Location:** `verify.rs`, `verify_submodules_for_commit()`.
```rust
verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, Some(&expected_bytes), allow_shallow, true)?;
...
verified_now = checked_add_cov(verified_now, 1)?;
```
**Failure mode:**
- **Legacy path:** the returned report is dropped. A shallow submodule clone whose tip is a legacy-stamped graft passes using its own `bolt-parent` claims. It is counted in `verified_submodules`, and `shallow_boundary_hit` is lost. `resolve_local_gitlinks_oid` explicitly filters this case.
- **v3 path:** `verify_commit_v3_with_pin` ignores `allow_shallow`. A shallow submodule aborts the whole call with `Incomplete` instead of leaving the entry as asserted.

**Fix:** In the legacy path, keep the report and do not count when `r.shallow_boundary_hit` is set. In the v3 path, map `Incomplete | ShallowBoundary` to "not counted", as the `resolve_*` functions do.

### L2 — Submodules in linked worktrees always fail containment
**Location:** `hash.rs`, `walk_checked_out_gitlinks()`.
```rust
let canon_modules = std::fs::canonicalize(repo.common_dir.join("modules")).ok();
```
**Failure mode:** From my knowledge of Git, a linked worktree keeps its submodule git dirs under `<git_dir>/modules` (that is, `.git/worktrees/<wt>/modules/...`), not under the common dir. Every submodule there fails containment and is silently treated as not checked out. Stamps written in a worktree drop `g=`, verification never reaches "independently verified", and legacy pins fail with "cannot reverify".

**Fix:** Accept both roots: `common_dir/modules` and `git_dir/modules`.

### L3 — Non-Unix: a non-UTF-8 gitlink path is a hard `Malformed` error
**Location:** `hash.rs`, `walk_checked_out_gitlinks()`.
```rust
Err(_) if e.is_gitlink || (e.is_dir && tree_has_gitlink(repo, &e.oid, cache)?) => {
    return Err(ChainError::malformed("non-UTF-8 submodule path cannot be verified on this platform"));
```
**Failure mode:** A valid Git tree makes stamping fail (through `resolve_v3_gitlinks_cached`, even when nothing is asserted) and makes submodule verification fail on Windows. Names containing `\` or `:` are silently skipped with `continue`, so the two cases are inconsistent.

**Fix:** `continue` here too. Legacy pins then surface the existing `Incomplete` naturally.

### L4 — Failure reports claim complete ancestry
**Location:** `verify.rs`, `WalkScratch::fail_report()`.
```rust
ancestry: AncestryCoverageOid::CompleteToRoots, ... shallow_boundary_hit: false,
```
**Failure mode:** A walk aborted by `Malformed` or `DigestMismatch`, possibly inside a shallow repository, still emits "complete to roots" in JSON or human output.

**Fix:** Populate the grafts seen so far, or add an explicit not-evaluated value. At minimum, set `shallow_boundary_hit` from `repo.has_shallow_grafts()`.

### L5 — Wrong or inconsistent error classes
**Locations and code:**
- `walk.rs`: `if requested == Demand::Historical { ChainError::mismatch(why) } else { ChainError::malformed(why) }`. A non-commit OID passed to `compute_commit_digest_oid` is classed as a collision (exit 2). `compute_commit_tree_cached` uses `not_a_commit` (exit 1) for the same condition.
- `verify.rs`, `digest_only`: `_ => Err(ChainError::mismatch("failed to compute commit digest"))`. An internal invariant failure is classed as a collision.
- `verify.rs`, `chain_err_to_status`: `Mismatch | NotACommit => DigestMismatch`, while `From<ChainError> for BoltError` maps `NotACommit` to policy.
- `verify.rs`: an ambiguous `g` context is `malformed("ambiguous gitlink context")` in `verify_submodules_for_commit` but `incomplete(...)` in `verify_link_submodules_oid`. §4 says to report ambiguity, not treat it as malformed.

**Fix:** Use `not_a_commit` for the historical non-commit case and `store_failure` for the invariant. Map `NotACommit` to `Malformed` in `chain_err_to_status`. Use `incomplete` for ambiguity in both places.

### L6 — `iter_computed_digests` exports claim-derived commit IDs as "computed"
**Location:** `cache.rs`, `iter_computed_digests()`.
```rust
CommitMemo::Checked(Value::Known(d), _) | CommitMemo::DigestOnly(Value::Known(d)) => Some((ObjKind::Commit, oid, *d)),
```
**Failure mode:** `DigestOnly` for a carrying commit is built from its unverified `bolt-tree` and `bolt-parent` claims. `Checked` at a shallow boundary uses unverified parent claims. If callers write these rows to the Notebook, that conflicts with §7 ("never insert an unverified claim… into a legacy measurement slot"). I could not see the callers.

**Fix:** Yield only `Checked` entries whose `reachable_grafts` is empty. Expose `DigestOnly` through a separately named iterator.

### L7 — Unbounded memory, and a dropped object kind in tag peeling
**Locations and code:**
- `walk.rs`, `finish()`: `i.reachable_grafts.extend(&checked.reachable_grafts);`. Every commit memo holds its own copy of the graft set, so memory is O(commits × grafts) in heavily grafted shallow repositories.
- `hash.rs`, `peel_target_oid()`: `let (_, raw) = repo.read_object_oid(&cur)...`. The kind returned by the read is discarded after `object_info_oid` said `Tag`, which leaves a window for a loose/packed shadow.

**Fix:** Share the graft set (`Rc<BTreeSet>`, or union by pointer when there is a single parent). In the peel, require `kind == ObjKind::Tag` from the read itself.

---

## Items to confirm in other partitions

Soundness of this partition depends on each of these, and none could be checked here.

- **Provisional "Verified" marks.** `walk.rs` sets `TreeCoverage::Verified` and `ParentCoverage::Verified` before any comparison with the `t=` or `p=` claim. Everything rests on `Evidence::reconcile` comparing `t=` under that record's own `G`; overlay tree digests are not in `DigestCache`, so reconcile must recompute them. An inline `header_mismatch` check in the `SelectedTreeMap::Named` arm would make this locally evident.
- **Record counting.** `from_unchanged_h1` is guarded by `i.links.records == 0`, while `closed` uses `records.is_empty()`. If a well-formed foreign-format record (for example `sha1` on a SHA-256 commit) is counted by one and not the other, H3 would wrongly keep `bolt-links` bytes.
- **Stale legacy maps.** `CommitClassOid::legacy_gitlinks()` must return `None` for `Stale`. Otherwise a copied `bolt-gitlink` on a new tree hits "unmatched gitlink assertion" and becomes `Malformed`.
- **Absent subjects.** `Evidence::reconcile` should drop subjects that are absent from the object store. If it does not, M2 becomes a permanent full replay on every hook.
- **Environment isolation.** `GitRepo::open` for submodules must clear `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY` and `GIT_COMMON_DIR` when run inside hooks.
- **Shallow invalidation.** `HookCache::open` must invalidate the frontier when shallow grafts appear. Only `coverage_trial` checks this in the code shown.

`SPEC-v3.md` §3's size formulas and example field widths are arithmetically consistent.
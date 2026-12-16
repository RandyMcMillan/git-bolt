# Audit of partition `p2-v3-verifier-walk-hash` (`fbec95af`): not a PASS

**Verdict:** 9 concrete defects (3 Medium, 6 Low), none Critical or High. I found no H1/H3 substitution and no path that promotes a shallow graft or unverified claim to a verified v3 stamp in the supplied files.

This is a static review of the five supplied files only; nothing was compiled or run. `links.rs`, `cache.rs`, `parse.rs`, `git.rs` and `canonical.rs` were not visible. Where a conclusion depends on them, I say so, and two open questions are listed at the end.

---

## P2-01 — Medium — Per-commit graft sets grow quadratically on shallow repositories

**Location:** `src/chain/verify.rs`, `VerifiedCommitInfo`; `src/chain/verify/walk.rs`, `Pending::finish`

```rust
reachable_grafts: BTreeSet<GitOid>,
...
i.reachable_grafts.extend(&checked.reachable_grafts);
```

**Failure mode:**
1. A shallow clone has N commits above G boundary commits (a merge-heavy repository cloned with `--depth=50` or deeper can have hundreds to thousands of boundary commits).
2. Every commit memo owns a full copy of the union of its parents' graft sets. Nothing is shared, unlike `open_claims`, which uses `Rc`.
3. All memos are kept in `scratch.done` and then `cache.commits`, so memory is O(N·G) and CPU is O(N·G·log G).
4. Illustrative arithmetic (not measured): 50,000 commits × 2,000 grafts is 10⁸ OID entries, i.e. several GB.
5. Hooks always run with `VerifySession::new(true)`, so CI shallow clones hit this path.

**Fix:** Store `reachable_grafts` as `Rc<BTreeSet<GitOid>>`. Reuse the parent's `Rc` when there is one contributing parent or the sets are equal; allocate a new set only when a merge actually changes it (the same pattern as `inherited_single` / `merged_claims`).

---

## P2-02 — Medium — v3 submodule check aborts on a shallow submodule; `allow_shallow` has no effect

**Location:** `src/chain/verify.rs`, `verify_submodules_for_commit` and `verify_commit_v3_with_pin`

```rust
if is_v3 {
    let actual = verify_commit_v3_with_pin(&mut sub_repo, ctx, &gitlink_oid, legacy.get(&gitlink_oid), allow_shallow)?;
```
```rust
if report.shallow_boundary_hit {
    return Err(ChainError::shallow_boundary(...));
}
```

**Failure mode:**
1. A superproject commit carries a correct `g=S:d`.
2. The submodule is checked out shallow (`git submodule update --depth 1`).
3. `verify_link_submodules_oid(..., allow_shallow = true)` reaches the v3 branch. `verify_commit_v3_with_pin` returns `ShallowBoundary`, and `?` aborts the whole gitlink walk.
4. The caller gets an error instead of "asserted 1, verified 0". Remaining submodules are never visited and the coverage counts are not updated.

With `allow_shallow = false` the parent read fails instead, so the flag never changes the outcome on the v3 path. The legacy branch a few lines below tolerates this case (`if !sub_rep.shallow_boundary_hit { verified_now += 1 }`), and `resolve_v3_gitlinks_cached` skips `Incomplete | ShallowBoundary`. SPEC-v3 §5 says a shallow cutoff that prevents recomputation is partial coverage.

**Fix:**
```rust
match verify_commit_v3_with_pin(&mut sub_repo, ctx, &gitlink_oid, legacy.get(&gitlink_oid), allow_shallow) {
    Ok(actual) if *actual.as_bytes() == expected_bytes => verified_now = checked_add_cov(verified_now, 1)?,
    Ok(actual) => return Err(header_mismatch("bolt-links g", &gitlink_oid, &expected_bytes, actual.as_bytes())),
    Err(e) if allow_shallow && e.kind == ChainErrorKind::ShallowBoundary => {} // stays "asserted"
    Err(e) => return Err(e),
}
```
A legacy pin mismatch still propagates as `Mismatch`, because the pin is checked before the shallow test.

---

## P2-03 — Medium — First error aborts the walk, so a missing or malformed object hides a contradiction elsewhere

**Location:** `src/chain/verify/walk.rs`, `walk`; `src/chain/verify.rs`, `inspect_tip`

```rust
None => repo.read_object_oid(&oid).map_err(ChainError::store)?,
...
if demand != Demand::Historical {
    let reconciled = observations.reconcile(repo, ctx, cache, &scratch.done)?;
```
```rust
if let Err(e) = walk(...) {
    ...
    return Ok(scratch.fail_report(*tip, chain_err_to_status(e)?, unknown));
}
```

**Failure mode:**
1. Merge `M` has parents `[A, B]`.
2. The `A` side contains a missing object (partial clone, damaged store) or a malformed `bolt-links blake3-v3` line.
3. The `B` side, or `M` itself, carries `p=X:<wrong digest>` for a commit `X` that is in scope.
4. The `A` side is walked first, the error returns immediately, and `reconcile` never runs. Claim-versus-recomputation checks only happen in `reconcile`.
5. The result is `Incomplete`/`Malformed` (exit 1), not a contradiction (exit 2).

For legacy `bolt-tree` mismatches, the exit code depends on parent order. SPEC-v3 §5 says "an incomplete or unclaimed branch must not suppress checks on another branch", and §4 says "keep any unambiguous individual findings". The result is still a failure, so this is a wrong-exit-code and spec-conformance defect, not a bypass.

**Fix:** On an `Incomplete`, `StoreFailure` or `Malformed` error for a non-tip subject, record the first such error and mark that commit unmeasured (as a shallow graft is). Finish the traversal, run `reconcile`, and return by severity: `Mismatch` over `Malformed` over `Incomplete`. As a smaller step, at least run `reconcile` on the partial state before returning and prefer any `Mismatch` it finds.

---

## P2-04 — Low — Non-cryptographic conditions are typed `Mismatch` and exit 2

**Location:** `walk.rs`, `walk`; `hash.rs`, `walk_tree`; `verify.rs`, `chain_err_to_status`; `error.rs`

```rust
return Err(if requested == Demand::Historical { ChainError::mismatch(why) } else { ChainError::malformed(why) });
```
```rust
if cur_depth + child.height > MAX_TREE_DEPTH {
    return Err(ChainError::mismatch("git tree cycle or excessive depth"));
...
if cur_depth >= MAX_TREE_DEPTH || !active.insert(e.oid) {
```
```rust
ChainErrorKind::Mismatch | ChainErrorKind::NotACommit => Ok(CommitmentStatus::DigestMismatch { message: e.message }),
```

**Failure mode:**
- `compute_commit_digest_oid` on an unpeeled tag or a tree OID returns `Mismatch`, which `From<ChainError> for BoltError` turns into `collision` (exit 2) for what is a usage error. `compute_commit_tree_cached` returns `not_a_commit` (exit 1) for the same input.
- An intact tree nested deeper than `MAX_TREE_DEPTH` is reported as a collision. Depth is a resource bound; only the `active` re-entry is a real cycle.
- `chain_err_to_status` maps `NotACommit` to `DigestMismatch`, the opposite of `error.rs`. No supplied walk path produces it today; it is a latent inconsistency.

**Fix:** Return `ChainError::not_a_commit` for the non-commit case (or `malformed` for non-tip objects). Split the depth test into `malformed("tree depth exceeds …")` and keep `mismatch` for `!active.insert`. Map `NotACommit` to `Malformed` in `chain_err_to_status`. If 1.x froze `Mismatch` for the Historical case, keep the kind there but map it to exit 1 at the CLI boundary.

---

## P2-05 — Low — Checkpointed `Named` facts lose the v3 submodule coverage

**Location:** `verify.rs`, `VerifiedCommitInfo::fact` and `::complete`; `walk.rs` (`tip_submodules = cov`, the H1 view)

```rust
let a = self.tip_submodules.asserted_blake3_gitlinks;
...
CommitmentStatus::Verified if self.links.verified() => Some(Fact::Named(digest, h3, n, a, claims_id)),
```
```rust
tree: if named { TreeCoverage::Verified { digest: None, submodules: cov } } else { ... },
...
tip_submodules: cov,
```

**Failure mode:**
1. A commit has a current v3 record with `g=S:d`.
2. A fresh walk gives `links.tree.submodules = {legacy 0, asserted 1}` and `tip_submodules = {legacy 1, asserted 0}`.
3. `fact()` persists the H1 pair `(n=1, a=0)`.
4. `complete()` rebuilds both fields from that pair, so the restored tree coverage reads `{legacy 1, asserted 0}`.
5. Warm and cold hook runs now disagree. `verify_link_submodules_oid` on the restored report returns early (`total_asserted == 0`), silently skipping the independent submodule check.

A commit with both stamp families and different map sizes is misrestored in the other direction. Impact is limited to hook-internal sessions; whether any hook path consumes these fields is not visible here.

**Fix:** For `Named`, persist `(n, a)` from `links.tree`'s `TreeCoverage::Verified { submodules }`. In `complete()` set `tip_submodules = {legacy: n + a, asserted: 0}`. Return `None` from `fact()` when `links.verified()` holds and `tip_submodules.asserted_blake3_gitlinks != 0`.

---

## P2-06 — Low — Non-UTF-8 submodule paths: hard `Malformed` on Windows, silent skip on Unix

**Location:** `hash.rs`, `walk_checked_out_gitlinks` and `ContainmentRoots::read_pointer`

```rust
Err(_) if e.is_gitlink || (e.is_dir && tree_has_gitlink(repo, &e.oid, cache)?) => {
    return Err(ChainError::malformed("non-UTF-8 submodule path cannot be verified on this platform"));
}
```
```rust
let raw = std::fs::read_to_string(file).ok()?;
```

**Failure mode:**
- **Windows:** a well-formed tree with a non-UTF-8 gitlink name makes `resolve_v3_gitlinks_cached` (the writer), `resolve_local_gitlinks_oid` and `verify_submodules_for_commit` fail with `Malformed`. Stamping fails even when no `g=` would be emitted. Names containing `:` or `\` are skipped with `continue`, so the two cases are inconsistent.
- **Unix:** a `.git` pointer file with non-UTF-8 bytes fails `read_to_string`, and the submodule is treated as not checked out with no diagnostic.

**Fix:** On Windows, `continue` as for other unrepresentable names; the existing `legacy_pins` check already returns `Incomplete` when a required assertion cannot be re-verified. If a hard stop is wanted, use `ChainError::incomplete`. On Unix, read with `std::fs::read`, split at the first `\n`, strip `gitdir:` and build the path with `OsStr::from_bytes`.

---

## P2-07 — Low — `BoltError` ↔ `String` conversions allow a silent exit 2 → exit 1 downgrade

**Location:** `src/error.rs`

```rust
impl From<String> for BoltError { fn from(message: String) -> Self { Self::policy(message) } }
impl From<BoltError> for String { fn from(e: BoltError) -> Self { e.message } }
```

**Failure mode:** Any `Result<_, String>` function that uses `?` on a `BoltError::collision`, and is itself called with `?` from a `BoltError` function, round-trips to `policy`. The compiler gives no warning, which defeats the module's stated purpose. No instance exists in the supplied files; I could not check the rest of the crate, where this hazard would bite.

**Fix:** Delete `impl From<BoltError> for String` and call `.message` explicitly where a string is needed.

---

## P2-08 — Low — Session rebind discards cumulative evidence without telling the caller

**Location:** `verify.rs`, `VerifySession::bind_repo`

```rust
RepoBinding::Bound { .. } => self.cache = DigestCache::memory_only(),
```

**Failure mode:**
1. An fsck or ref-batch session has verified refs 1..k.
2. A concurrent `git fetch --deepen` or `--unshallow` changes the shallow set.
3. The next `bind_repo` replaces the cache, dropping `pending` and `prior_claims`.
4. Contradictions between records under earlier refs and objects under later refs are never evaluated. Earlier refs have already reported success, so the session's stated cumulative, order-independent verdict no longer holds.

**Fix:** When `common_dir` and format are unchanged, carry `pending` and `prior_claims` across the reset (they are keyed by OID and context, not by graft state). Otherwise return an explicit "repository changed during session" error.

---

## P2-09 — Low — Misleading per-tip report fields

**Location:** `verify.rs`, `inspect_tip` and `WalkScratch::fail_report`

```rust
let counts = if scratch.done.is_empty() { if info.status == CommitmentStatus::Verified { (1, 0) } else { (0, 1) } } else { (scratch.carrying_commits, scratch.plain_commits) };
```
```rust
ancestry: AncestryCoverageOid::CompleteToRoots,
...
shallow_boundary_hit: false,
```

**Failure mode:**
- `carrying_commits` and `plain_commits` count only commits newly walked for this tip. The same ref reports different numbers depending on which refs the shared session saw first, and `(1,0)`/`(0,1)` on a full cache hit.
- A failed report on a shallow repository claims `CompleteToRoots` with no boundary hit.

**Fix:** Document the counts as session-incremental, or compute them per tip. Give `fail_report` an explicit "unknown" ancestry, or omit ancestry from JSON and human output when `status.is_failure()`.

---

## Open questions in adjacent partitions

These decide whether two further issues exist. I could not answer them from the supplied files.

1. **Does `Evidence::reconcile` fail closed for a current carrier's own claims?** `finish` sets `ParentCoverage::Verified` and `TreeCoverage::Verified { digest: Some(computed) }` provisionally, and `walk.rs` never compares the v3 claimed digest itself (unlike the explicit legacy `bolt-tree` check). If `reconcile` can leave a `t=` or `p=` claim pending when the subject is present in `scratch.done` or `cache`, the status is promoted to `Verified` with no comparison.
2. **Does the coverage trial get re-run when claims remain pending?** Under `Demand::Coverage`, plain commits above the newest stamp get `Value::CoverageOnly` and no H3. A record elsewhere in the session that names such a commit (`p=A:<digest>`) is in scope under §5 but cannot be compared. If the caller does not fall back to `Demand::Full` when `pending` names a coverage-only commit, a real contradiction is skipped whenever the trial is active.
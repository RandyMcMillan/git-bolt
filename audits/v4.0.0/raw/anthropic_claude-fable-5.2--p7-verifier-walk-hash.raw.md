# Audit of partition p7-verifier-walk-hash (`git-bolt` v4.0.0, `6c85a509`)

**Result: 7 concrete defects (2 Medium, 5 Low). No Critical or High findings.**

This is a source-reading audit only; nothing was compiled or run. `links.rs`, `cache.rs`, `parse.rs`, `canonical.rs`, `git.rs` and `error.rs` are outside this partition, so anything that depends on them is listed as an open question at the end rather than as a finding.

In the visible code I found no path that:
- substitutes H1 for H3 or the reverse;
- promotes a shallow-blocked v3 claim to `Verified`;
- picks a `g=` map when the context is ambiguous;
- lets a `Fact` be issued for a non-closed, grafted or H3-less commit.

The `SPEC-v3.md` byte-size formulas (134/108, 160/132, 242/292) and the example line widths check out.

---

## P7-01 — Medium — Pending-frame memory is not bounded: parents, records and stack slots escape the `room` budget

**Location:** `src/chain/verify/walk.rs`, `walk()` and `Body::save`

```rust
// Bound retained bodies across *all* pending frames.
...
stack.push((oid, Step::Enter(next)));
if !is_graft {
    stack.extend(parsed.parents.iter().rev().map(|&p| (p, Step::Enter(next))));
}
let measure = h1.map(|t| (Body::save(parsed.raw, &mut room), t));
stack[pos].1 = Step::Exit(Pending { parents: parsed.parents, graft: is_graft, measure, expected_h1, open_records, info });
```

**Failure mode:**
1. Only `raw.capacity()` is charged to `room`. Once the 64 MiB budget is spent the body becomes a 32-byte `Body::Reload`, but everything parsed from it stays live in the frame: `Pending.parents`, `expected_h1`, `open_records`, and `info.links.parents`.
2. Every parent line pushes its own stack slot with no dedup and no memo check. Each slot is a full `(GitOid, Step)`, and `Step` is sized by its largest variant, `Exit(Pending)` — likely a few hundred bytes.
3. An attacker builds a chain of D commits, each close to 64 MiB of `parent <previous-oid>` repeated (about 1.4 M lines on SHA-1). The spec retains parent multiplicity, so these are valid input. Because the lines are identical and each commit deltas against the last, the pack is a few MB.
4. While the walk descends through the first parent, each level keeps roughly 46 MB of `parents` plus about 1.4 M pending `Enter` slots. Peak memory is on the order of D × several hundred MB, so D ≈ 50 is enough to exhaust memory in a post-fetch or receive hook.
5. The same works with a huge non-current `bolt-links … p=X:d p=X:d …` line, which lands in `open_records`.

**Fix:**
- Skip a parent when scheduling if it equals the previously pushed one or already has a usable memo.
- Change the variant to `Step::Exit(Box<Pending>)` so `Enter` slots are about 40 bytes.
- Charge `parents`, `expected_h1` and `open_records` to the same `room`. When the budget is exceeded, drop them and re-parse on exit; `Body::Reload` already re-reads and hash-checks the object.

---

## P7-02 — Medium — "Same Git ID, different bytes on second read" is reported as a store failure (exit 1) with no evidence

**Location:** `src/chain/verify/walk.rs`, `Body::read`; routed through `verify.rs` `chain_err_to_status` and `verify_ref_commit_in_session`

```rust
if kind != ObjKind::Commit || hash_with_context_key(Self::CONTEXT, &raw) != expected {
    return Err(ChainError::store_failure(format!("commit {} changed during verification", oid.to_hex())));
}
```
```rust
ChainErrorKind::StoreFailure => Err(StoreError::failed(e.message)),
...
} else { BoltError::policy(format!("ref {safe_ref}: {}", e.message)) }
```

**Failure mode:**
1. A walk exceeds the 64 MiB body budget, so a commit is held as `Body::Reload(hash)`.
2. Before the frame exits, a loose/packed shadow, a concurrent store edit, or a colliding object swap makes `cat-file` return different bytes for the same OID.
3. This is one ID observed with two contents, which is what the `SeenTwice` class in the brief describes. Here it becomes `StoreFailure`, then `StoreError::failed`, then `BoltError::policy`, which is exit 1.
4. The first copy was reduced to a keyed hash, so neither conflicting object can be captured into `evidence/`.

I am assuming from the brief that `SeenTwice` means this situation; `error.rs` would confirm it.

**Fix:**
- Return a dedicated kind (for example `ChainErrorKind::SeenTwice { oid, first_hash, second: raw }`).
- Map it to the exit-2 `BoltError` class and hand the second raw body, the first hash and the OID to the `EvidenceSink` and watch list.
- Do not route it through `store_failure`.

---

## P7-03 — Low — Structural rejects are reported as `StatedDigest` (exit 2), and all typed causes are lost in a string round trip

**Location:** `src/chain/verify.rs`, `chain_err_to_status`, `verify_tip`, `verify_ref_commit_in_session`

```rust
ChainErrorKind::Mismatch | ChainErrorKind::NotACommit => Ok(CommitmentStatus::DigestMismatch { message: e.message }),
...
CommitmentStatus::DigestMismatch { message } => Err(ChainError::mismatch(message.clone())),
...
if e.kind == ChainErrorKind::Mismatch { BoltError::stated_digest(...) } else { BoltError::policy(...) }
```

**Failure mode:**
1. `ChainErrorKind::Mismatch` is also used for errors that involve no stated digest at all:
   - `"git tree cycle or excessive depth"`
   - unsorted or duplicate tree entries
   - `"expected blob for X, got tree"`
   - `"commit graph cycle at …"`
   - tree parse errors
2. A plain, unstamped commit whose tree nests deeper than `MAX_TREE_DEPTH` therefore exits 2 as a stated-digest disagreement, although no digest was stated anywhere.
3. The path `ChainError → CommitmentStatus{message} → ChainError::mismatch(message) → BoltError` keeps only the string. Any distinction the `Evidence` layer makes between disagreeing records, disagreement with recomputation, and disagreement with prior evidence (SPEC-v3 §5 requires these be distinguished) cannot survive it.

**Fix:**
- Add a separate kind for structural rejects (for example `ChainErrorKind::Structure`) and map it to exit 1.
- Carry the original typed cause through `CommitmentStatus::DigestMismatch` (for example a `cause` field) instead of rebuilding it from the message.
- Reserve `stated_digest` for `header_mismatch` and pinned-digest mismatches.

---

## P7-04 — Low — Failure reports claim `CompleteToRoots` ancestry and zero submodule coverage

**Location:** `src/chain/verify.rs`, `WalkScratch::fail_report`

```rust
ancestry: AncestryCoverageOid::CompleteToRoots,
submodules: SubmoduleCoverage::default(),
```

**Failure mode:**
1. `inspect_commit_chain_oid` returns `Ok(report)` with status `Malformed` or `DigestMismatch` after a walk that aborted partway, possibly inside a shallow clone.
2. That report says ancestry was complete to roots and `shallow_boundary_hit()` is false.
3. A consumer that prints or gates on ancestry (JSON output, `--no-shallow`) emits a completeness claim that was never established.

**Fix:** Make ancestry unknown on failure. Either add an `AncestryCoverageOid::NotEstablished` variant or change the field to `Option<…>` and set it to `None` in `fail_report`. If neither is acceptable, report the grafts seen so far.

---

## P7-05 — Low — `carrying_commits` / `plain_commits` depend on session order and double-count cached tips

**Location:** `src/chain/verify.rs`, `inspect_tip`

```rust
let counts = if scratch.done.is_empty() {
    if info.status == CommitmentStatus::Verified { (1, 0) } else { (0, 1) }
} else {
    (scratch.carrying_commits, scratch.plain_commits)
};
```

**Failure mode:**
1. In a shared `VerifySession`, the counts are "commits newly walked for this tip", not "commits reachable from this tip".
2. Ref B, checked after ref A with shared history, reports only the delta. The same ref gives different numbers depending on order.
3. A tip that is fully memoized (same commit as another ref, an ancestor of one, or a `Cut`) reports a synthetic `(1,0)` or `(0,1)`.
4. Summing across refs over-counts by one per cached tip; reading a single report under-counts. Neither matches the doc claim of "exact per-tip" data on cache hits.

**Fix:** Either compute per-tip counts from the memo graph (store subtree counts in `VerifiedCommitInfo`), or document the fields as session deltas and return `(0,0)` on a pure cache hit so sums stay exact.

---

## P7-06 — Low — Platform and resource limits are reported as `malformed`, with inconsistent handling on Windows

**Location:** `src/chain/hash.rs`, `walk_checked_out_gitlinks`

```rust
if !is_safe_single { continue; }
...
Err(_) if e.is_gitlink || (e.is_dir && tree_has_gitlink(repo, &e.oid, cache)?) => {
    return Err(ChainError::malformed("non-UTF-8 submodule path cannot be verified on this platform"));
}
...
return Err(ChainError::malformed("checked-out submodule scan exceeded node budget"));
```

**Failure mode:**
1. On Windows, a gitlink path containing `:` or `\` is silently skipped and stays native-ID or asserted.
2. A non-UTF-8 gitlink path aborts the whole operation as `Malformed`. The spec treats non-UTF-8 paths as valid, and the same tree passes on Unix.
3. In the writer path (`resolve_v3_gitlinks_cached`) only `Incomplete` and `ShallowBoundary` are swallowed. So on Windows a superproject containing such a path cannot be stamped at all, and verification reports a well-formed commit as malformed.
4. The 100 000-node budget overflow has the same problem: a local scan limit is labelled as object malformation.

**Fix:** In both places return `ChainError::incomplete(...)`, or `continue` exactly as the unsafe-name branch does. Reserve `malformed` for defects in the object bytes.

---

## P7-07 — Low — Submodule history is re-verified once per gitlink occurrence

**Location:** `src/chain/hash.rs`, `resolve_v3_gitlinks_cached`; `src/chain/verify.rs`, `verify_submodules_for_commit`

```rust
match verify_commit_v3_with_pin(&mut sub_repo, ctx, &gitlink_oid, legacy_pins.get(&gitlink_oid), true) {
```

**Failure mode:**
1. Each visited gitlink entry creates a fresh `VerifySession` and walks the full submodule history, even when the same OID was already verified.
2. A superproject with N checked-out paths pinned to the same submodule commit costs N full walks per hook run.

**Fix:** Skip the walk when `out.contains_key(&gitlink_oid)` (writer) or keep a small per-call `HashMap<GitOid, Result>` (verifier). Keep the existing "different measurements for the same gitlink ID" check only for results from distinct repositories.

---

## Open questions that need the adjacent partitions

- **Coverage trial and detached claims.** Under `Demand::Coverage`, plain commits get no H1/H3 and their trees are not hashed. A copied record on another merge branch that names such an in-scope commit or tree is only checked if `Evidence::reconcile` measures it on demand, or if the hook re-runs `Full` when `pending` is non-empty. If neither happens, a real contradiction is missed in that run, contrary to SPEC-v3 §5.
- **Legacy gitlink map on stale stamps.** `parsed.class.legacy_gitlinks()` is applied before `select_tree_map`. If it returns a map for a stale legacy stamp whose tree changed, `walk_tree` will reject the commit with "unmatched gitlink assertion" as `malformed`, instead of treating the stamp as stale.
- **Submodule open on Windows and in hooks.** `GitRepo::open(Some(&canon_child))` receives a canonicalized path, which on Windows is a `\\?\` verbatim path, and may run with an inherited `GIT_DIR`. Both currently fail safe (submodule left unverified), but it should be confirmed that `git.rs` scrubs the environment and returns absolute directories, since `ContainmentRoots::contains` canonicalizes relative to the process working directory.
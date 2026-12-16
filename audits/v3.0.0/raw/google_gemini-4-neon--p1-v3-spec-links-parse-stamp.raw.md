### Partition `p1-v3-spec-links-parse-stamp` Audit Findings

---

#### F1 — High: Re-stamping a legacy v1/v2 commit carrying `bolt-gitlink` assertions fails under an active frontier checkpoint (and replay drops updated `VerifyReportOid`)

- **Location**: `src/chain/stamp.rs`, `stamp_commit_in_cache`
  ```rust
  let input = verify_tip(repo, &ctx, oid, None, true, cache, true)?;
  // A newly resolved submodule may itself be a commit behind a checkpoint.
  if cache.needs_replay() || (cache.used_frontier() && input.submodules.legacy_gitlinks() > 0) {
      *cache = DigestCache::memory_only();
      repo.reset_batch();
      cache.preloaded = Some((*oid, parsed.raw.clone()));
      verify_tip(repo, &ctx, oid, None, true, cache, true)?;
  }
  ...
  let report = verify_tip(repo, &ctx, &new_oid, None, true, cache, true)?;
  if cache.needs_replay() {
      return Err(ChainError::store_failure("new stamp left unresolved claims behind a checkpoint"));
  }
  ```

- **Concrete Failure Mode**:
  1. A repository has an active frontier checkpoint covering a parent commit `P`.
  2. `stamp_commit_in_cache` is called (including via `add_blake3_headers_to_commit_oid_typed`, which initializes `DigestCache::for_hook(repo, Scope::Storage, true)`) on a legacy v1/v2-stamped commit `oid` (`bolt-tree` + `bolt-parent` + `bolt-gitlink blake3 <S> <DS_h1>`) whose tree has no *unasserted* gitlinks (every submodule in `oid`'s tree is already covered by `bolt-gitlink`).
  3. The initial `verify_tip` uses the frontier checkpoint (`cache.used_frontier() == true`). Because `oid` carries no `bolt-links` records yet, `cache.pending` is empty (`cache.needs_replay() == false`). Because every gitlink is asserted under `bolt-gitlink` (`0x02`) rather than native-only (`0x01`/`0x03`), `input.submodules.legacy_gitlinks()` is `0`.
  4. The replay condition is `false`, so `cache.used_frontier()` remains `true`.
  5. `resolve_v3_gitlinks_cached` resolves submodule `S` into `gitlinks = {S: H3(S)}`. `insert_link_record` emits `g=<S>:<H3(S)>`, re-signs if requested, and `cache.write_stamp` writes `new_oid` to `.git/objects`.
  6. The post-write `verify_tip` on `new_oid` runs against the same `cache` (`used_frontier() == true`), adds `S -> H3(S)` to `cache.pending.commits`, and leaves it unresolved because `S` resides in the separate submodule repository.
  7. `cache.needs_replay()` is now `true`, causing `stamp_commit_in_cache` to fail with `ChainError::store_failure("new stamp left unresolved claims behind a checkpoint")`—aborting the upgrade of any legacy `bolt-gitlink` commit on top of a checkpointed parent after already signing/writing an orphaned object. (Conversely, if `S` collided with an object behind the checkpoint, it was never replayed before stamping.)
  8. Additionally, when the replay branch *does* execute, its returned `VerifyReportOid` is discarded rather than updating `input`, so `input.shallow_boundary_hit` (used when classifying missing parent measurements) reflects the pre-replay checkpointed run instead of the full replay.

- **Minimal Defensive Fix**:
  Trigger the memory-only replay whenever `oid` has *either* unasserted gitlinks or legacy `bolt-gitlink` assertions under a frontier checkpoint, and assign the replayed `VerifyReportOid` back to `input`:
  ```rust
  let mut input = verify_tip(repo, &ctx, oid, None, true, cache, true)?;
  let has_legacy_asserted = parsed.class.legacy_gitlinks().is_some_and(|m| !m.is_empty());
  // A newly resolved submodule may itself be a commit behind a checkpoint.
  if cache.needs_replay() || (cache.used_frontier() && (input.submodules.legacy_gitlinks() > 0 || has_legacy_asserted)) {
      *cache = DigestCache::memory_only();
      repo.reset_batch();
      cache.preloaded = Some((*oid, parsed.raw.clone()));
      input = verify_tip(repo, &ctx, oid, None, true, cache, true)?;
  }
  ```

---

#### F2 — Medium: `Evidence::reconcile` misses tree-vs-commit kind mismatches for non-`Verified` `CommitMemo` entries in `cache.commits`

- **Location**: `src/chain/links.rs`, `Evidence::reconcile`
  ```rust
  for (id, claim) in self.commits {
      if cache.saw_tree(&id) || cache.saw_blob(&id) {
          return Err(wrong_kind(id));
      }
      if let Some(measured) = done.get(&id).or_else(|| cache.commits.get(&id)).and_then(CommitMemo::verified).and_then(|v| v.links.digest) {
          claim.check(id, measured)?;
      } else {
          pending.commits.insert(id, claim);
      }
  }
  for ((id, map), claim) in self.trees {
      if done.contains_key(&id) || cache.get_verified(&id).is_some() || cache.saw_blob(&id) || pending.commits.contains_key(&id) {
          return Err(wrong_kind(id));
      }
  ```

- **Concrete Failure Mode**:
  1. In a multi-root `VerifySession` (or shared `DigestCache`), an earlier walk records a known commit OID `X` in `cache.commits` with a non-`Verified` `CommitMemo` variant (the reason line 385 filters `cache.commits.get(&id)` via `CommitMemo::verified` and line 391 checks `done.contains_key(&id)` without requiring `verified()`).
  2. A later root in the same session contains a `bolt-links` record naming `X` in `t=X:<digest>` (claiming a known commit is a tree) without also naming `X` in `p=`/`g=`.
  3. Because `X` is in `cache.commits` rather than the current root's `done`, `done.contains_key(&X)` is `false` and `cache.get_verified(&X)` is `None`.
  4. `reconcile` silently leaves `(X, map)` in `pending.trees` instead of returning `ChainError::malformed("bolt-links object kind mismatch ...")` as required by `SPEC-v3.md §5`, making kind-mismatch detection dependent on traversal order across roots.

- **Minimal Defensive Fix**:
  Check `cache.commits.contains_key(&id)` to match `done.contains_key(&id)`:
  ```rust
  if done.contains_key(&id) || cache.commits.contains_key(&id) || cache.saw_blob(&id) || pending.commits.contains_key(&id) {
      return Err(wrong_kind(id));
  }
  ```

---

#### F3 — Low: `stamp_commit_in_cache` re-signs and writes `new_oid` before checking resolved submodule digests against pending `bolt-links` claims

- **Location**: `src/chain/stamp.rs`, `stamp_commit_in_cache`
  ```rust
  let gitlinks = resolve_v3_gitlinks_cached(repo, &ctx, &parsed.tree, cache, legacy)?;
  for r in records.iter().filter(|r| r.tree.0 == parsed.tree) {
      for (id, expected) in &r.gitlinks {
          let actual = gitlinks.get(id).ok_or_else(|| ChainError::incomplete(format!("cannot reverify submodule {}", id.to_hex())))?;
          if actual != expected {
              return Err(ChainError::mismatch(format!("submodule {} disagrees with bolt-links", id.to_hex())));
          }
      }
  }
  ```

- **Concrete Failure Mode**:
  1. Commit `oid` (in a copied `bolt-links` record whose `t=` names a different tree `T_other != parsed.tree`) or an ancestor of `oid` carries a `bolt-links` claim `g=S:D_old` (or `p=S:D_old`), while the locally checked-out submodule `S` referenced by `parsed.tree` measures to `D_new != D_old`.
  2. The pre-stamp check filters only `records` on `oid` where `r.tree.0 == parsed.tree`, so it misses the conflicting claim already sitting in `cache.pending`.
  3. `stamp_commit_in_cache` proceeds to call `resign_payload` (triggering GPG/SSH signing and potential user prompts on a doomed payload) and `cache.write_stamp` (writing an orphaned object to `.git/objects`), only to fail afterward during the post-write `verify_tip(new_oid)` when `Evidence::add` detects the conflict against `cache.pending`. This violates `SPEC-v3.md §6.2` ("If required inputs, permissions or checks fail, issue no stamp").

- **Minimal Defensive Fix**:
  Add a pre-check on `Evidence` (`pub(super) fn check_commit(&self, id: GitOid, measured: H3Digest) -> Result<(), ChainError>`) and validate every resolved `(&id, &digest)` in `&gitlinks` against `cache.pending` immediately after `resolve_v3_gitlinks_cached`, before re-signing or writing `new_oid`:
  ```rust
  for (&id, &actual) in &gitlinks {
      cache.pending.check_commit(id, actual)?;
  }
  ```

---

#### F4 — Low: `extract_blake3_pin_from_refname` fails open to unpinned on uppercase `blake3-V3-<hex>` tokens

- **Location**: `src/hex.rs`, `looks_like_hex_pin`
  ```rust
  fn looks_like_hex_pin(payload: &str) -> bool {
      if payload.len() >= 8 && payload.starts_with("v3-") {
          let rest = &payload[3..];
          let seg = rest.split(['~', '^', '@', ':', '-']).next().unwrap_or("");
          if seg.len() >= 8 && seg.bytes().all(|b| b.is_ascii_hexdigit()) {
              return true;
          }
      }
      let first_seg = payload.split(['~', '^', '@', ':', '-']).next().unwrap_or("");
      first_seg.len() >= 8 && first_seg.bytes().all(|b| b.is_ascii_hexdigit())
  }
  ```

- **Concrete Failure Mode**:
  1. `extract_blake3_pin_from_refname` intentionally fails closed on `+blake3-v3-<64hex>` (rejecting it as malformed rather than silently treating it as unpinned) and explicitly rejects case variants like `+BLAKE3-...` because uppercase variants can alias lowercase refs on case-insensitive filesystems (macOS APFS / Windows NTFS).
  2. However, for `refs/tags/v3.0.0+blake3-V3-<64hex>`, `payload.starts_with("v3-")` is `false`, `first_seg` is `"V3"` (length 2 < 8), and `payload.contains('-')` is `true`, so `extract_blake3_pin_from_refname` returns `Ok(None)`—silently treating a case-mismatched v3 pin token as unpinned.

- **Minimal Defensive Fix**:
  Match the `v3-` prefix case-insensitively inside `looks_like_hex_pin`:
  ```rust
  if payload.len() >= 8 && payload.as_bytes()[..3].eq_ignore_ascii_case(b"v3-") {
  ```
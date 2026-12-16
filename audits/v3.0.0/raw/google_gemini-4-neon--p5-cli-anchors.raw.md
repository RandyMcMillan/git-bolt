### Finding 1 — High: `git bolt fetch` rollback silently skips `refs/heads/*` and falsely reports pre-fetch refs were restored

- **Location:** `src/main.rs`, `is_local_work_ref`, `FetchSnapshot::restore`, and `cmd_fetch`
  ```rust
  fn is_local_work_ref(name: &str) -> bool {
      name.starts_with("refs/heads/") || name == "refs/stash" || name.starts_with("refs/bisect/")
  }
  ...
  for name in self.refs.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
      if is_local_work_ref(name) {
          continue;
      }
      match (self.refs.get(name), after.get(name)) {
          ...
  ```
  ```rust
  match verify_tags_then_scan(&mut repo, &path, verify_sig, true, read_only) {
      Err(mut err) => {
          let rollback_note = match snapshot.restore(&repo) {
              Ok(()) => "Pre-fetch refs were restored; run `git gc --prune=now --no-cruft` to purge dangling fetched objects.".to_owned(),
              Err(rb) => format!("WARNING: failed to restore pre-fetch refs ({rb}); inspect refs before running `git gc`."),
          };
  ```
- **Concrete Failure Mode:**
  1. A user runs `git bolt fetch` with a refspec targeting `refs/heads/` (e.g., `git bolt fetch origin main:refs/heads/feature` or `git bolt fetch origin +refs/heads/*:refs/heads/*`), or runs `git bolt fetch` in a bare/mirror clone configured with `remote.origin.fetch = +refs/*:refs/*`.
  2. `git fetch` creates or updates one or more `refs/heads/*` refs to a colliding or anchor-tag-violating commit.
  3. `verify_tags_then_scan` detects the contradiction and returns `Err(...)`.
  4. `FetchSnapshot::restore` skips every `refs/heads/*` ref via `is_local_work_ref(name)` and returns `Ok(())`.
  5. `cmd_fetch` prints `"Pre-fetch refs were restored; run \`git gc --prune=now --no-cruft\` to purge dangling fetched objects."`, even though the fetched `refs/heads/*` ref(s) were **not** rolled back, still point to the rejected/colliding commit, and will prevent `git gc` from pruning the malicious objects.
- **Minimal Defensive Fix:**
  In `FetchSnapshot::restore`, do not silently skip changed `refs/heads/*` refs:
  1. Parse the fetched OIDs recorded in post-fetch `FETCH_HEAD` (if present) and check whether the repo is bare (`repo.work_tree().is_none()`).
  2. For any changed `refs/heads/*` ref whose post-fetch OID appears in `FETCH_HEAD` (or for all `refs/heads/*` refs in a bare repository), include it in the compare-and-swap `git update-ref --stdin -z --no-deref` rollback transaction.
  3. If any `is_local_work_ref` ref still differs between `self.refs` and `after` and is intentionally left untouched (e.g., a concurrent local commit), return `Err(...)` listing those refnames so `cmd_fetch` emits the warning instead of falsely claiming `"Pre-fetch refs were restored"`.

---

### Finding 2 — Low: `TagAnchors::for_update` skips SPEC §6.1 tag-rename validation for annotated `+blake3-` tags without body trailers

- **Location:** `src/anchor.rs`, `TagAnchors::for_update`
  ```rust
  /// A hook checks the tag header's name only for an actual anchor.
  /// Ordinary, unanchored tags can still be given local aliases.
  pub(crate) fn for_update(bare: &str, name_commit: Option<B3Digest>, raw: &[u8]) -> Result<Self, ChainError> {
      let tag = parse_anchor_tag_object(raw).map_err(ChainError::malformed)?;
      let anchored = tag.tree_digest.is_some() || tag.commit_digest.is_some();
      Self::combine(bare, name_commit, anchored.then_some(tag))
          .map_err(|err| if err.is_collision() { ChainError::mismatch(err.message) } else { ChainError::malformed(err.message) })
  }
  ```
- **Concrete Failure Mode:**
  1. An annotated tag object has header `tag v1.0.0` and no `Bolt-Tree:`/`Bolt-Commit:` trailers in its body.
  2. A ref update creates `refs/tags/v1.0.0+blake3-<commit-digest>` pointing to that tag object (`name_commit` is `Some(...)`).
  3. `TagAnchors::for_update` computes `anchored = false` and passes `None` to `Self::combine`, skipping the `inner_name != bare` rename check.
  4. The `reference-transaction` hook accepts the renamed digest-bound tag, whereas `TagAnchors::resolve` (used by `verify_anchor_tag_oid` and `verify_signed_anchor_tag_for_commit_typed`) passes `Some(parsed)` for any `ObjKind::Tag` and rejects the exact same ref with `"tag rename mismatch"`.
- **Minimal Defensive Fix:**
  Treat refname-pinned tags as anchored in `TagAnchors::for_update`:
  ```rust
  let anchored = name_commit.is_some() || tag.tree_digest.is_some() || tag.commit_digest.is_some();
  ```
  Ordinary unanchored annotated tags (`name_commit.is_none()` and no `Bolt-*` trailers) remain aliasable, while all anchored tags enforce SPEC §6.1 tag-rename agreement consistently between hooks and verifiers.
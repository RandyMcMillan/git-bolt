Here are the concrete defects identified in partition `p1-v3-spec-links-parse-stamp`:

---

### P1-1 — `Medium`: `Evidence::has_resolved` omits object-kind-mismatch predicates enforced by `Evidence::reconcile`

- **Location:** `src/chain/links.rs`, `Evidence::has_resolved` (lines 470–474)
  ```rust
  /// True if any open claim can be discharged by objects already verified in this walk.
  pub(super) fn has_resolved(&self, cache: &DigestCache, done: &HashMap<GitOid, CommitMemo>) -> bool {
      self.commits.keys().any(|id| done.get(id).or_else(|| cache.commits.get(id)).and_then(CommitMemo::verified).and_then(|v| v.links.digest).is_some())
          || self.trees.keys().any(|(id, _)| cache.saw_tree(id))
  }
  ```
- **Concrete Failure Mode:**
  In `Evidence::reconcile` (lines 491–509), open claims are rejected with `ChainError::malformed("bolt-links object kind mismatch ...")` (`SPEC-v3.md §5`) in five additional cases beyond normal digest matching:
  1. A commit claim (`p=`/`g=`) whose OID was observed as a tree (`cache.saw_tree(id)`) or blob (`cache.saw_blob(id)`).
  2. A tree claim (`t=`) whose OID was observed as a commit (`done.contains_key(id) || cache.commits.contains_key(id)`), a blob (`cache.saw_blob(id)`), or a commit claim (`self.commits.contains_key(id)`).

  Because `has_resolved` only checks for positive commit-digest and `saw_tree` matches, any caller gating `reconcile` or a `GBFR` v4 checkpoint replay on `has_resolved(cache, &done)` receives `false` when an open/sealed claim collides with an object of the wrong Git kind (e.g., a sealed `ClaimSet` carrying a detached `p=<tree_or_blob_oid>:<dig>` or `t=<commit_or_blob_oid>:<dig>` claim whose OID later appears in a subsequent walk, or a commit claim on an ambiguous/shallow commit in `done`/`cache.commits` paired with a `t=` claim for that same OID). As a result, the malformed object-kind mismatch silently escapes checking.
- **Minimal Defensive Fix:**
  Align `Evidence::has_resolved` with every resolution and kind-mismatch branch in `Evidence::reconcile`:
  ```rust
  pub(super) fn has_resolved(&self, cache: &DigestCache, done: &HashMap<GitOid, CommitMemo>) -> bool {
      self.commits.keys().any(|id| {
          cache.saw_tree(id)
              || cache.saw_blob(id)
              || done.get(id).or_else(|| cache.commits.get(id)).and_then(CommitMemo::verified).and_then(|v| v.links.digest).is_some()
      }) || self.trees.keys().any(|(id, _)| {
          cache.saw_tree(id)
              || cache.saw_blob(id)
              || done.contains_key(id)
              || cache.commits.contains_key(id)
              || self.commits.contains_key(id)
      })
  }
  ```

---

### P1-2 — `Low`: `LinkRecord::new` and `insert_link_record` permit emitting self-contradictory or kind-conflicting `bolt-links` records

- **Location:** `src/chain/links.rs`, `LinkRecord::new` (lines 25–31); `src/chain/stamp.rs`, `insert_link_record` (lines 16–64)
  ```rust
  /// Construct a valid single-format v3 observation record.
  pub fn new(tree: Pair, parents: Vec<Pair>, gitlinks: H3GitlinkMap) -> Result<Self, ChainError> {
      let fmt = tree.0.format();
      if parents.iter().any(|(id, _)| id.format() != fmt) || gitlinks.keys().any(|id| id.format() != fmt) {
          return Err(ChainError::malformed("bolt-links entries must share one native object format"));
      }
      Ok(Self { tree, parents, gitlinks })
  }
  ```
- **Concrete Failure Mode:**
  `LinkRecord::new` only validates format uniformity across `tree`, `parents`, and `gitlinks`, and `insert_link_record` only round-trips the output through `parse_commit_detailed` (which does not run `Evidence::add`/`reconcile`). A library caller invoking `LinkRecord::new`, `insert_link_record`, `try_insert_bolt_headers_oid`, or `insert_bolt_headers_oid` can construct and emit a syntactically well-formed `bolt-links` header that violates `SPEC-v3.md §3` ("`t` is a tree. `p` and `g` both name commits ... A commit observed in both roles must agree under the same profile and format"):
  1. Duplicate parent entries `[(P, d1), (P, d2)]` with `d1 != d2` on a commit with repeated parent `[P, P]`.
  2. A commit OID `P` present in both `parents` (`p=`) and `gitlinks` (`g=`) with disagreeing digests.
  3. `tree.0` also present in `parents` or `gitlinks` (same OID claimed as both tree and commit).

  Such emitted commits immediately fail verification with a self-contradiction or object-kind mismatch.
- **Minimal Defensive Fix:**
  Enforce intra-record consistency in `LinkRecord::new` (keeping `parse_line` constructing `LinkRecord { .. }` directly so untrusted commits still flow to `Evidence::add`/`reconcile` and report `ChainErrorKind::Mismatch` on verification):
  ```rust
  pub fn new(tree: Pair, parents: Vec<Pair>, gitlinks: H3GitlinkMap) -> Result<Self, ChainError> {
      let fmt = tree.0.format();
      if parents.iter().any(|(id, _)| id.format() != fmt) || gitlinks.keys().any(|id| id.format() != fmt) {
          return Err(ChainError::malformed("bolt-links entries must share one native object format"));
      }
      let mut commits = HashMap::with_capacity(parents.len() + gitlinks.len());
      for &(id, digest) in &parents {
          if id == tree.0 {
              return Err(ChainError::malformed("bolt-links tree ID cannot also appear as a parent"));
          }
          if commits.insert(id, digest).is_some_and(|prev| prev != digest) {
              return Err(ChainError::malformed("conflicting digests for duplicate parent in bolt-links"));
          }
      }
      for (&id, &digest) in &gitlinks {
          if id == tree.0 {
              return Err(ChainError::malformed("bolt-links tree ID cannot also appear as a gitlink"));
          }
          if commits.get(&id).is_some_and(|&prev| prev != digest) {
              return Err(ChainError::malformed("conflicting parent and gitlink digests for the same commit in bolt-links"));
          }
      }
      Ok(Self { tree, parents, gitlinks })
  }
  ```

---

### P1-3 — `Low`: `Evidence::check_commit` does not reject a detached `t=` claim colliding with a resolved submodule commit OID before signing/writing

- **Location:** `src/chain/links.rs`, `Evidence::check_commit` (lines 399–404), called from `src/chain/stamp.rs`, `stamp_commit_in_cache` (lines 195–197)
  ```rust
  pub(super) fn check_commit(&self, id: GitOid, measured: H3Digest) -> Result<(), ChainError> {
      if let Some(claim) = self.commits.get(&id) {
          claim.check(id, measured)?;
      }
      Ok(())
  }
  ```
- **Concrete Failure Mode:**
  When `stamp_commit_in_cache` stamps a commit whose tree references a checked-out submodule commit `S` while `cache.pending` holds a detached tree claim `t=S:<dig>` (e.g., from a copied header on `C` or an ancestor), `cache.pending.check_commit(S, actual)?` only inspects `self.commits` and returns `Ok(())`. The writer then proceeds to re-sign the commit (if `resign_signed` is enabled, invoking the user's signing key/agent) and write the doomed commit object into Git's object store via `cache.write_stamp`, only failing later during post-write `verify_tip(&new_oid)` when `Evidence::reconcile` detects the `t=` vs `g=` object-kind mismatch (leaving a dangling signed object in the store).
- **Minimal Defensive Fix:**
  Reject tree-claim kind collisions inside `Evidence::check_commit`:
  ```rust
  pub(super) fn check_commit(&self, id: GitOid, measured: H3Digest) -> Result<(), ChainError> {
      if self.trees.keys().any(|(tid, _)| *tid == id) {
          return Err(ChainError::malformed(format!("bolt-links object kind mismatch for {}", id.to_hex())));
      }
      if let Some(claim) = self.commits.get(&id) {
          claim.check(id, measured)?;
      }
      Ok(())
  }
  ```
### Finding 1 — High: `VerifySession::standalone` ignores `prior_claims`, missing detached v3 tree contradictions after `GBFR` v4 checkpoint hits or diamond merges

- **Location:** `src/chain/verify.rs`, `VerifySession::standalone` (lines 285–290), interacting with `src/chain/verify/walk.rs` (`walk`, lines 253–264 and 358–362).
  ```rust
  pub(crate) fn standalone(&mut self, repo: &mut GitRepo, ctx: &ContextKeys, kind: ObjKind, oid: &GitOid) -> Result<(), BoltError> {
      self.bind_repo(repo);
      hash_standalone_object(repo, ctx, kind, oid, &mut self.cache)?;
      self.cache.pending = self.cache.pending.clone().reconcile(repo, ctx, &mut self.cache, &HashMap::new())?;
      Ok(())
  }
  ```
- **Concrete Failure Mode:**
  1. When `walk()` hits a cached commit whose `open_claims` is non-empty — either loaded from a `GBFR` v4 checkpoint via `cache.load_cut(&oid)` or visited a second time within the same walk via a diamond merge / repeated parent — it merges those claims into both `observations` and `prior_claims`.
  2. At the end of `walk()`, `scratch.pending` is computed as `reconciled.subtract_identical(&prior_claims)` and `scratch.prior_claims` is saved into `cache.prior_claims`. Any unresolved detached `bolt-links` observation from `open_claims` (such as a stale/copied `t=<tree_oid>:<forged_digest>` targeting a tree not used by any walked commit) therefore resides only in `cache.prior_claims` and is absent from `cache.pending`.
  3. When a subsequent ref/tag in the same `VerifySession` targets that standalone tree `<tree_oid>`, `VerifySession::standalone` hashes `<tree_oid>` into `self.cache` and reconciles only `self.cache.pending`, never merging `self.cache.prior_claims`.
  4. The contradiction between the detached tree observation in `cache.prior_claims` and the actual tree digest of `<tree_oid>` silently escapes detection (whereas verifying the standalone tree ref before the commit ref catches it), violating order-independence and fail-closed contradiction detection (`SPEC-v3.md §5`).
- **Minimal Defensive Fix:**
  Merge `self.cache.prior_claims` before reconciling in `VerifySession::standalone`, matching `walk.rs`:
  ```rust
  pub(crate) fn standalone(&mut self, repo: &mut GitRepo, ctx: &ContextKeys, kind: ObjKind, oid: &GitOid) -> Result<(), BoltError> {
      self.bind_repo(repo);
      hash_standalone_object(repo, ctx, kind, oid, &mut self.cache)?;
      let mut obs = self.cache.pending.clone();
      obs.merge_from(&self.cache.prior_claims)?;
      let reconciled = obs.reconcile(repo, ctx, &mut self.cache, &HashMap::new())?;
      self.cache.pending = reconciled.subtract_identical(&self.cache.prior_claims);
      Ok(())
  }
  ```

---

### Finding 2 — Medium: v3 `g=` submodule assertions are dropped from `tip_submodules` and `Fact::Named` checkpoints

- **Location:** `src/chain/verify/walk.rs`, `walk` (lines 295–315), interacting with `src/chain/verify.rs` (`VerifiedCommitInfo::fact`, lines 212–226; `VerifiedCommitInfo::complete`, lines 228–251; `VerifiedCommitInfo::to_tip_report`, lines 253–271).
  ```rust
  let (d1, cov) =
      if legacy_map.is_empty() { bare } else { compute_tree_digest_with_lookup(repo, ctx, &parsed.tree, GitlinkLookup::H1(legacy_map), cache)? };
  let tree_cov = match select_tree_map(&records, parsed.tree, legacy_map) {
      SelectedTreeMap::Historical(_) => TreeCoverage::Uncovered { digest: H3Digest::from_bytes(d1), submodules: cov },
      SelectedTreeMap::Named(map) => {
          let (d, v3_cov) =
              if map.is_empty() { bare } else { compute_tree_digest_with_lookup(repo, ctx, &parsed.tree, GitlinkLookup::H3(map), cache)? };
          TreeCoverage::Verified { digest: Some(H3Digest::from_bytes(d)), submodules: v3_cov }
      }
      SelectedTreeMap::Ambiguous => TreeCoverage::Ambiguous,
  };
  (Some(d1), tree_cov, cov)
  ```
- **Concrete Failure Mode:**
  1. On a v3 commit carrying `g=` submodule assertions (and no legacy `bolt-gitlink` headers), `legacy_map` is empty, so `cov` comes from `bare` (`legacy_sha1_gitlinks = N`, `asserted_blake3_gitlinks = 0`), while `v3_cov` has the true counts (`legacy_sha1_gitlinks = N - K`, `asserted_blake3_gitlinks = K`).
  2. `walk()` discards `v3_cov` for `tip_submodules` and assigns `cov` instead.
  3. Consequently:
     - `VerifyReportOid.submodules` (populated from `tip_submodules`) misreports all `K` v3-asserted submodules as unasserted legacy gitlinks (`asserted_blake3_gitlinks: 0`, `legacy_sha1_gitlinks: N`), violating `SPEC-v3.md §4` ("Report native-ID-only, asserted and independently verified submodules separately").
     - `VerifiedCommitInfo::fact()` reads `n` and `a` from `self.tip_submodules` when emitting `Fact::Named(digest, h3, n, a, claims_id)`, so `GBFR` v4 checkpoints always persist `a = 0` and `n = N` for v3 commits.
     - On subsequent checkpoint loads via `VerifiedCommitInfo::complete(n, a, ClosedStamp::Named, ...)`, `LinkReport.tree` is reconstructed with `asserted_blake3_gitlinks = 0` and `legacy_sha1_gitlinks = N`, corrupting `LinkReport`'s submodule coverage as well.
- **Minimal Defensive Fix:**
  Return `v3_cov` as `tip_submodules` when `select_tree_map` resolves to `SelectedTreeMap::Named`:
  ```rust
  let (tree_cov, tip_cov) = match select_tree_map(&records, parsed.tree, legacy_map) {
      SelectedTreeMap::Historical(_) => (TreeCoverage::Uncovered { digest: H3Digest::from_bytes(d1), submodules: cov }, cov),
      SelectedTreeMap::Named(map) => {
          let (d, v3_cov) =
              if map.is_empty() { bare } else { compute_tree_digest_with_lookup(repo, ctx, &parsed.tree, GitlinkLookup::H3(map), cache)? };
          (TreeCoverage::Verified { digest: Some(H3Digest::from_bytes(d)), submodules: v3_cov }, v3_cov)
      }
      SelectedTreeMap::Ambiguous => (TreeCoverage::Ambiguous, cov),
  };
  (Some(d1), tree_cov, tip_cov)
  ```
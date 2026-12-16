Here are the concrete defects identified in partition `p2-v3-verifier-walk-hash`:

---

### P2-1 — High: `GBFR` v4 frontier cuts can hide detached/copied `bolt-links` contradictions targeting commits or trees below the cut

- **Location:** `src/chain/verify/walk.rs`, `walk` (lines 251–265, 357–361)
  ```rust
  if scratch.get(cache, &oid).is_none() && cache.preloaded.is_none() {
      cache.load_cut(&oid);
  }
  if let Some(m) = scratch.get(cache, &oid)
      && (requested == Demand::Historical || m.verified().is_some())
      && (requested == Demand::Coverage || !matches!(m.value(), Value::CoverageOnly))
  {
      if requested != Demand::Historical
          && let Some(rc) = m.verified().and_then(|v| v.open_claims.as_ref())
      {
          observations.merge_from(rc)?;
          prior_claims.merge_from(rc)?;
      }
      continue;
  }
  ```
  ```rust
  if demand != Demand::Historical {
      let reconciled = observations.reconcile(repo, ctx, cache, &scratch.done)?;
      scratch.pending = Some(reconciled.subtract_identical(&prior_claims));
      scratch.prior_claims = Some(prior_claims);
  }
  ```
- **Concrete Failure Mode:**
  1. In an earlier hook verification (`VerifySession::hook` with `reuse = true`), commit `R` (whose ancestor is `X`, with tree `T_X` and H3 digest `H_X`) is verified and persisted as a `GBFR` v4 frontier checkpoint with `open_claims = None`.
  2. In a subsequent hook verification, a new commit `C` arrives on top of `R` (or a merge `M` with parents `R` and `S`), where `C` (or `S`) carries a detached/copied `bolt-links` record naming `p=X:<FORGED_DIGEST>` or `t=T_X:<FORGED_DIGEST>` (for example, an extra copied record alongside `C`'s valid record, or a single copied record).
  3. During `walk`, popping `R` calls `cache.load_cut(&R)` and cuts off traversal before visiting `X` or `T_X` (even in `M(R, S)` where `R` is cut before `S` is even entered).
  4. When `observations.reconcile(repo, ctx, cache, &scratch.done)` runs at the end of `walk`, neither `X` nor `T_X` is present in `scratch.done` or `cache` (`GBFR` is a frontier commit cache and does not populate ancestral trees or non-frontier ancestors). The forged observation is left unresolved in `pending` as if `X`/`T_X` were out of scope, and verification **exits `0`** instead of failing with **Collision (exit `2`)**—whereas a fresh run without `GBFR` v4 detects the contradiction.
- **Minimal Defensive Fix:**
  Track whether any `GBFR` cut was taken during `walk` (`used_cut`). If `used_cut` is `true` and `reconciled` still contains any unresolved observation whose target OID exists in `repo` (checked cheaply via `repo.object_info_oid`, which avoids unnecessary re-walks for external submodule `g=` OIDs absent from the superproject), discard the cut-truncated `scratch` and re-walk `tip` with `Demand::Full` and `GBFR` cut loading disabled for that walk.

---

### P2-2 — High: `open_claims` sealing strips non-ancestral claims resolved by session `cache` or sibling `scratch.done`, dropping contradictions across `GBFR` v4 checkpoints

- **Location:** `src/chain/verify/walk.rs`, `Pending::finish` (lines 173–208)
  ```rust
  if i.closed {
      if merged_claims.is_none()
          && open_records.is_empty()
          && let Some(rc) = &inherited_single
          && !rc.has_resolved(cache, &scratch.done)
      {
          if let Some(d) = i.links.digest {
              rc.check_commit(oid, d)?;
          }
          i.open_claims = Some(Rc::clone(rc));
      } else if merged_claims.is_some() || inherited_single.is_some() || !open_records.is_empty() {
          let mut ev = merged_claims.unwrap_or_else(|| inherited_single.as_ref().map(|r| (**r).clone()).unwrap_or_default());
          for rec in &open_records {
              ev.add(oid, rec)?;
          }
          ev.retain_unresolved(cache, &scratch.done);
          if let Some(d) = i.links.digest {
              ev.check_commit(oid, d)?;
          }
  ```
- **Concrete Failure Mode:**
  `cache` holds commits and plain trees from *other* refs/branches previously verified in the same `VerifySession` as well as plain trees of *descendants* of `oid` already hashed on the way down the DFS stack; `scratch.done` holds commits from *sibling* branches of a merge that finished before `oid`.
  1. Consider a merge `M` with parents `[L, R]` (or two refs `branch1 -> L` and `branch2 -> R` verified in one session), where `R` carries a detached/copied `bolt-links` record naming `p=L:<H_L>` (`L` is *not* an ancestor of `R`), or naming `t=T_M:<H_TM>` (`T_M` is `R`'s child `M`'s tree, already hashed into `cache` before descending into `R`).
  2. When `R` exits `Pending::finish`, `L` is already in `scratch.done`/`cache` (or `T_M` is already in `cache`), so `ev.retain_unresolved(cache, &scratch.done)` **strips** that claim from `R.open_claims`.
  3. `R` is then checkpointed into `GBFR` v4 with an empty `ClaimSet` (`open_claims = None`).
  4. In a later run, a new commit `R2` pushed on top of `R` (without `L` or `M` in scope) carries a contradicting observation `p=L:<H_FORGED>` or `t=T_M:<H_FORGED>`. Walking `R2 -> R` loads `R`'s `GBFR` v4 checkpoint without `R`'s original claim; neither `L` nor `T_M` is walked, so the direct contradiction between parent `R` and child `R2` is **silently missed (exit `0` instead of exit `2`)**.
- **Minimal Defensive Fix:**
  Do not prune `oid`'s `open_claims` using session-wide `cache` or sibling-containing `scratch.done`. Only check and prune a claim against `oid` itself (once `ev.check_commit(oid, d)` succeeds for `i.links.digest == Some(d)`), retaining all other non-current/detached claims in `oid.open_claims` subject to `ev.is_sealable()` (and setting `i.closed = false` if the bound is exceeded so `oid` is not checkpointed with an incomplete claim set).

---

### P2-3 — High: `VerifySession::standalone` ignores `cache.prior_claims`, causing order-dependent verification and missed contradictions on standalone trees

- **Location:** `src/chain/verify.rs`, `VerifySession::standalone` (lines 318–323)
  ```rust
  pub(crate) fn standalone(&mut self, repo: &mut GitRepo, ctx: &ContextKeys, kind: ObjKind, oid: &GitOid) -> Result<(), BoltError> {
      self.bind_repo(repo);
      hash_standalone_object(repo, ctx, kind, oid, &mut self.cache)?;
      self.cache.pending = self.cache.pending.clone().reconcile(repo, ctx, &mut self.cache, &HashMap::new())?;
      Ok(())
  }
  ```
- **Concrete Failure Mode:**
  1. In `walk.rs` (lines 258–263, 358–360), any unresolved observation carried by a cached commit—whether loaded from a `GBFR` v4 checkpoint hit, hit via a shared commit across two refs, or visited twice inside a single diamond merge—is merged into `prior_claims` and removed from `cache.pending` via `reconciled.subtract_identical(&prior_claims)`.
  2. Suppose a branch verified first in a `VerifySession` contains a commit (under a diamond merge or loaded from `GBFR` v4) carrying a detached `bolt-links` observation `t=T:<FORGED_DIGEST>`. After `walk` completes, `t=T:<FORGED_DIGEST>` lives **only** in `self.cache.prior_claims` and **not** in `self.cache.pending`.
  3. When a ref or tag pointing directly to standalone tree `T` is subsequently verified in the same session via `session.standalone(repo, ctx, ObjKind::Tree, &T)`, `standalone` only reconciles `self.cache.pending`, completely ignoring `self.cache.prior_claims`.
  4. The contradiction between `t=T:<FORGED_DIGEST>` and tree `T` is silently missed (exit `0` instead of exit `2`), whereas reversing the ref order (`standalone` before `walk`) catches it—violating `VerifySession`'s order-independence guarantee and `SPEC-v3.md §5`.
- **Minimal Defensive Fix:**
  Merge `self.cache.prior_claims` before reconciling in `VerifySession::standalone`, matching `walk.rs`:
  ```rust
  let mut observations = self.cache.pending.clone();
  observations.merge_from(&self.cache.prior_claims)?;
  let reconciled = observations.reconcile(repo, ctx, &mut self.cache, &HashMap::new())?;
  self.cache.pending = reconciled.subtract_identical(&self.cache.prior_claims);
  ```

---

### P2-4 — High: `Demand::Coverage` (`coverage_trial`) leaves plain commits and trees unhashed, allowing detached `bolt-links` contradictions to escape reconciliation

- **Location:** `src/chain/verify.rs`, `inspect_tip` (line 415); `src/chain/verify/walk.rs`, `walk` (lines 285–299, 357–361)
  ```rust
  // src/chain/verify.rs
  let demand = if cache.coverage_trial && !need_tip_digest && expected_digest.is_none() { Demand::Coverage } else { Demand::Full };
  ```
  ```rust
  // src/chain/verify/walk.rs
  let next = if requested == Demand::Coverage && (!records.is_empty() || matches!(parsed.class, CommitClassOid::Carrying { .. })) {
      Demand::Full
  } else {
      requested
  };
  ...
  let (h1, tree_coverage, tip_submodules) = if next == Demand::Coverage {
      (None, TreeCoverage::NotMeasured, scan_tree_gitlink_coverage(repo, &parsed.tree, cache)?)
  } else { ... };
  ```
- **Concrete Failure Mode:**
  `VerifySession::hook` enables `cache.coverage_trial = true` whenever `reuse && scope == Scope::Storage && !repo.has_shallow_grafts()`. For any unpinned ref with `need_tip_digest = false`, `walk` runs in `Demand::Coverage`, storing plain commits as `Value::CoverageOnly` (`links.digest = None`) and their trees as `PlainTreeMemo { digest: None }`.
  1. **Plain merge over plain `L` and v3 `R`:** `L` and `T_L` are visited in `Demand::Coverage` (`links.digest = None`, `PlainTreeMemo.digest = None`); `R` upgrades to `Demand::Full` and carries a detached `bolt-links` record naming `p=L:<FORGED>` or `t=T_L:<FORGED>`.
  2. **Plain tip `tip` over v3 parent `R`:** `tip`'s tree `T_tip` is scanned in `Demand::Coverage` (`PlainTreeMemo.digest = None`); `R` carries a detached record naming `t=T_tip:<FORGED>` (e.g., `tip` reverts to a tree named by `R`).
  3. **Multi-ref hook batch:** Ref 1 is a plain branch `L` cached as `Value::CoverageOnly` (`links.digest = None`, `PlainTreeMemo.digest = None`), and Ref 2 is a v3 branch `R` carrying a detached record naming `p=L:<FORGED>` or `t=T_L:<FORGED>`.
  At the end of `walk`, `observations.reconcile(repo, ctx, cache, &scratch.done)` cannot verify `p=L:<FORGED>` because `L` has `links.digest = None` (and `links.rs` cannot invoke `walk` to compute `L`'s ancestry), nor `t=T_L:<FORGED>` / `t=T_tip:<FORGED>` against an unhashed `PlainTreeMemo`. The contradiction escapes with exit `0`, whereas `Demand::Full` fails with exit `2`.
- **Minimal Defensive Fix
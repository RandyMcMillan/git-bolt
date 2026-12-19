### Audit Findings — Partition `p1-index-core`

Five concrete defects were identified across `src/index.rs` and `src/chain/cache.rs` (`src/lib.rs` had no issues).

---

#### P1-01 — Critical: `update_index` poisons the persistent `GBFR` v4 `bolt-frontier` cache by publishing un-replayed `VerifySession` facts without checking `needs_replay()` (and ignores commitment failures in `rep.status`)

- **Location**:
  - `src/index.rs`, `update_index`:
    ```rust
    let mut session = VerifySession::hook(repo, Scope::Storage, true);
    let mut dirty_h1: BTreeMap<u8, Vec<([u8; 32], GitOid)>> = BTreeMap::new();
    let mut dirty_h3: BTreeMap<u8, Vec<([u8; 32], GitOid)>> = BTreeMap::new();
    for oid in &target_commits {
        let (h1, h3) = if let Some(pair) = session.cached_commit_ids(oid) {
            pair
        } else {
            let rep = inspect_commit_chain_in_session_oid(repo, &ctx, oid, None, true, &mut session).map_err(BoltError::from)?;
            let h3 = session.links(oid).and_then(|l| l.digest);
            (rep.digest, h3)
        };
        ...
    }
    session.into_cache().persist_stamp();
    ```
  - `src/chain/cache.rs`, `DigestCache::persist_stamp`:
    ```rust
    pub(crate) fn persist_stamp(self) {
        if let Some((cache, facts, claim_sets)) = self.into_hook() {
            cache.publish(None, facts.into_iter(), claim_sets);
        }
    }
    ```

- **Concrete Failure Mode**:
  1. **Detached `bolt-links` contradiction permanently bypassed via frontier poisoning**:
     - Commit `A` (containing object `X` with real digest `D_real`) is verified and cached in `bolt-frontier` (`GBFR` v4).
     - Descendant commit `C` carries a contradictory `bolt-links` claim `X -> D_fake` (`D_fake != D_real`) while leaving `X` unchanged from `A`.
     - `git bolt index update` opens `VerifySession::hook(repo, Scope::Storage, true)` (loading `A` as a `CommitMemo::Cut`) and inspects `C`. Because `X` lies behind cut `A`, `X` is not visited, `X -> D_fake` is placed into `session.pending` and `C.open_claims`, `C` is memoized as `CommitMemo::Checked(Value::Known(d), info)`, and `session.needs_replay()` becomes `true`.
     - `update_index` never checks `session.needs_replay()` and unconditionally calls `session.into_cache().persist_stamp()`, sealing `C` into `bolt-frontier` as a verified `Fact` with `open_claims = {X -> D_fake}`. This violates the `GBFR` v4 soundness invariant that a sealed commit's `open_claims` contain no subjects in its own reachable history.
     - On any subsequent `Scope::Storage` frontier verification of `C` (or a child of `C`), `C` is loaded as a single cut (`cuts_hit.len() == 1`, `pending.is_empty()`), so `DigestCache::needs_replay()` returns `false`, permanently hiding the `X -> D_fake != D_real` contradiction.
  2. **Cross-branch merge contradiction permanently bypassed**:
     - Commit `A1` (in frontier, with valid detached `open_claims = {X -> D_fake}`) and commit `A2` (in frontier, containing `X` with `D_real != D_fake`) are merged by commit `M`.
     - During `git bolt index update`, both `A1` and `A2` are hit as cuts (`cuts_hit.len() == 2`), `needs_replay()` becomes `true`, yet `persist_stamp()` seals `M` as a single verified cut in `bolt-frontier`. Subsequent checks of `M` hit only 1 cut (`M`), `needs_replay()` returns `false`, and the merge contradiction permanently escapes detection.
  3. **Silent exit-0 on broken commitments**:
     - `inspect_commit_chain_in_session_oid` reports header/link mismatches in `rep.status` rather than returning `Err`. `update_index` never checks `rep.status.failure_message()`, so a repository containing a tampered/contradicted commitment succeeds with exit `0` and advances the incremental index checkpoint.

- **Minimal Defensive Fix**:
  1. In `src/chain/cache.rs`, add a structural guard in `DigestCache::persist_stamp` (and/or `into_hook`) so un-replayed sessions can never seal frontier facts:
     ```rust
     pub(crate) fn persist_stamp(self) {
         if self.needs_replay() {
             return;
         }
         if let Some((cache, facts, claim_sets)) = self.into_hook() {
             cache.publish(None, facts.into_iter(), claim_sets);
         }
     }
     ```
  2. In `src/index.rs` (`update_index`):
     - Check `if let Some(msg) = rep.status.failure_message()` and fail closed with `BoltError::stated_digest(...)` (exit `2`).
     - After inspecting `target_commits`, if `session.needs_replay()` is `true`, discard `dirty_h1`/`dirty_h3` and replay `target_commits` in a fresh `VerifySession::hook(repo, Scope::Storage, false)` (cuts disabled) before writing shards or calling `persist_stamp()`.

---

#### P1-02 — High: `Fact::Blob` frontier hits in `DigestCache::blob()` are omitted from `self.blobs` (`saw_blob` / `get_blob_oid`) and `self.cuts_hit`, breaking `GBFR` v4 `bolt-links` claim reconciliation

- **Location**:
  - `src/chain/cache.rs`, `DigestCache`:
    ```rust
    blobs: HashMap<GitOid, B3Digest>,
    ...
    pub(super) fn saw_blob(&self, oid: &GitOid) -> bool {
        self.blobs.contains_key(oid)
    }
    ...
    pub fn get_blob_oid(&self, oid: &GitOid) -> Option<B3Digest> {
        self.blobs.get(oid).copied()
    }

    pub(super) fn blob(&mut self, oid: &GitOid) -> Option<B3Digest> {
        if let Some(d) = self.get_blob_oid(oid) {
            return Some(d);
        }
        if let Some(Fact::Blob(d)) = self.lookup(oid) {
            return Some(d);
        }
    ```

- **Concrete Failure Mode**:
  Unlike trees (`TreeMemo::Computed` / `TreeMemo::Cut` + `self.cuts_hit.insert(*oid)`) and commits (`CommitMemo::Checked` / `CommitMemo::Cut` + `self.cuts_hit.insert(*oid)`), a `Fact::Blob(d)` hit in `DigestCache::blob()` returns `Some(d)` without inserting `oid` into `self.blobs` and without inserting `oid` into `self.cuts_hit`:
  1. Suppose branch `other` was previously verified, caching `Fact::Blob(D_real)` for blob `X` in `bolt-frontier`.
  2. Branch `main` has commit `A` (validly sealed in `bolt-frontier` with detached `open_claims = {X -> D_fake}` because `X` is not in `A`'s history).
  3. A new merge commit `M(P1, A)` (where uncached `P1` contains blob `X` and `A` is the second parent) is verified with the warm frontier:
     - `P1` is walked first; `blob(&X)` resolves `X` via `Fact::Blob(D_real)` in the frontier without inserting `X` into `self.blobs` or `self.cuts_hit`.
     - `A` is then loaded via `load_cut(&A)`, adding `A` to `self.cuts_hit` (`cuts_hit.len() == 1`) and `{X -> D_fake}` to `self.prior_claims`.
     - Because `X` is absent from `self.blobs`, `saw_blob(&X)` returns `false` and `get_blob_oid(&X)` returns `None`, so post-visit reconciliation cannot see `D_real`.
     - Because `X` is absent from `self.cuts_hit`, `self.cuts_hit.len()` is `1` (not `> 1`) and `self.pending` is empty, so `needs_replay()` returns `false`.
     - The contradiction `X -> D_fake != D_real` escapes checking and `M` can be sealed into `bolt-frontier`.

- **Minimal Defensive Fix**:
  Mirror `TreeMemo` with a `BlobMemo` enum in `src/chain/cache.rs`:
  ```rust
  #[derive(Clone, Copy, Debug)]
  enum BlobMemo {
      Computed(B3Digest),
      Cut(B3Digest),
  }
  ```
  - Store `blobs: HashMap<GitOid, BlobMemo>`.
  - On `Some(Fact::Blob(d)) = self.lookup(oid)` in `blob()`:
    ```rust
    self.cuts_hit.insert(*oid);
    self.blobs.insert(*oid, BlobMemo::Cut(d));
    return Some(d);
    ```
  - Return `Some(d)` from `get_blob_oid` for both `Computed(d)` and `Cut(d)`; keep `saw_blob` checking `self.blobs.contains_key(oid)`.
  - Insert `BlobMemo::Computed(d)` in `put_blob` and in the `HookCache::Blobs` fallback branch.
  - Filter `into_hook()` and `iter_computed_digests()` to emit only `BlobMemo::Computed(d)`, preserving Notebook and frontier exclusion of frontier-hit blobs.

---

#### P1-03 — High: `verify_candidates_locally` and `fetch_by_blake3` swallow or downgrade exit-4 `CollisionProof`, exit-3 `OwnFiles`, and non-`StatedDigest` exit-2 disagreements

- **Location**:
  - `src/index.rs`, `verify_candidates_locally`:
    ```rust
        match verify_candidate_commit(repo, kind, digest, oid, no_shallow, strict) {
            Ok(()) => {
                if verified.is_none() {
                    verified = Some(*oid);
                }
            }
            Err(e) if e.kind() == FailureKind::StatedDigest => return Err(e),
            Err(e) => {
                if first_policy_err.is_none() {
                    first_policy_err = Some(e);
                }
            }
        }
    ```
  - `src/index.rs`, `fetch_by_blake3`:
    ```rust
    let verified_oid = match verify_candidates_locally(repo, query.kind, &digest, &candidates, opts.depth.is_none(), opts.strict) {
        Ok(oid) => oid,
        Err(e) if e.kind() == FailureKind::StatedDigest => return Err(e),
        Err(e) => return Err(fetch_err.unwrap_or(e)),
    };
    ```

- **Concrete Failure Mode**:
  1. **Silent exit-0 masking in `verify_candidates_locally`**: If a shard or Notebook lists multiple candidate Git OIDs `[oid1, oid2]` for the same BLAKE3 digest and `oid1` verifies while `oid2` returns `FailureKind::CollisionProof` (exit `4`), `FailureKind::NotebookRecord` / `TwoRecords` / `SeenTwice` / `DetectorRefused` (exit `2`), or `FailureKind::OwnFiles` (exit `3`), the error falls into the `first_policy_err` catch-all and is discarded when `if let Some(oid) = verified { return Ok(oid); }` returns `Ok(oid1)` (exit `0`).
  2. **Exit-code downgrade in `fetch_by_blake3`**: A malicious remote can list `[oid_unfetchable, oid_colliding]` for a digest. Phase 1 fails to fetch `oid_unfetchable` (setting `fetch_err = Some(BoltError::policy(...))`, exit `1`) and fetches `oid_colliding`. If Phase 2 returns exit-4 `CollisionProof`, exit-3 `OwnFiles`, or exit-2 `NotebookRecord`/`SeenTwice`/`DetectorRefused`, the `e.kind() == FailureKind::StatedDigest` guard misses it and `fetch_err.unwrap_or(e)` overwrites the exit-4/3/2 failure with an exit-1 `Policy` error.

- **Minimal Defensive Fix**:
  Propagate every non-`Policy` failure kind immediately in both `verify_candidates_locally` and `fetch_by_blake3`:
  ```rust
  Err(e) if e.kind() != FailureKind::Policy => return Err(e),
  ```

---

#### P1-04 — Medium: `hash_shard_files_batched` calls `git hash-object -w --stdin-paths` without `--no-filters`, allowing `.gitattributes` / `core.autocrlf` filters to corrupt binary `GBIX` shards or execute repository clean filters

- **Location**:
  - `src/index.rs`, `hash_shard_files_batched`:
    ```rust
    let mut paths_input = Vec::new();
    for p in paths {
        paths_input.extend_from_slice(p.to_string_lossy().as_bytes());
        paths_input.push(b'\n');
    }
    let out = repo.run_output_with_input(["hash-object", "-w", "--stdin-paths"], &paths_input).map_err(BoltError::policy)?;
    ```

- **Concrete Failure Mode**:
  `git hash-object -w --stdin-paths` applies Git clean filters and EOL conversion (`.gitattributes` rules such as `* filter=<cmd>` or unconditional `* text` with `core.autocrlf`) unless `--no-filters` is specified. In a repository with wildcard clean filters or `* text`, `git bolt index update` silently corrupts the binary `GBIX` shard blobs (breaking all subsequent `lookup`/`fetch` header and length checks) and/or invokes external filter commands on the temporary shard paths. Additionally, `to_string_lossy()` corrupts non-UTF-8 `TMPDIR` paths on Unix.

- **Minimal Defensive Fix**:
  Pass `--no-filters` to `git hash-object` (and use raw `OsStrExt::as_bytes()` on Unix, rejecting paths containing `\n`, `\r`, `\0`, or leading `"`):
  ```rust
  let out = repo.run_output_with_input(["hash-object", "-w", "--no-filters", "--stdin-paths"], &paths_input).map_err(BoltError::policy)?;
  ```

---

#### P1-05 — Medium: `fetch_by_blake3` populates `.git/FETCH_HEAD` with unverified / rejected candidate commits before Phase 2 cryptographic verification

- **Location**:
  - `src/index.rs`, `fetch_by_blake3`:
    ```rust
    let mut fargs = vec!["fetch".to_owned(), "--quiet".to_owned(), "--no-tags".to_owned()];
    if let Some(d) = opts.depth {
        fargs.push(format!("--depth={d}"));
    }
    fargs.push("--".to_owned());
    fargs.push(fetch_url.clone());
    fargs.push(oid_hex.clone());
    ```

- **Concrete Failure Mode**:
  Phase 1 fetches untrusted candidate commit OIDs directly into `repo` without `--no-write-fetch-head`. When a malicious remote serves a forged commit whose BLAKE3 digest does not match the requested digest, Phase 2 rejects the fetch with exit `2` (`StatedDigest`), but `.git/FETCH_HEAD` in the user's repository has already been overwritten to point to the rejected, unverified commit. Any subsequent `git merge FETCH_HEAD` or `git checkout FETCH_HEAD` will consume the attacker's commit.

- **Minimal Defensive Fix**:
  Pass `--no-write-fetch-head` in Phase 1:
  ```rust
  let mut fargs = vec!["fetch".to_owned(), "--quiet".to_owned(), "--no-tags".to_owned(), "--no-write-fetch-head".to_owned()];
  ```
### Audit Findings — Partition `p1-index-core`

---

#### **F-01 — High: `DigestCache::cached_commit_ids` bypasses `GBFR` v4 `open_claims` verification and `cuts_hit` tracking (cross-cut replay bypass & unverified frontier persistence)**

- **Location:** `src/chain/cache.rs`, `DigestCache::cached_commit_ids` (called from `src/index.rs`, `update_index`):
  ```rust
  pub(crate) fn cached_commit_ids(&mut self, oid: &GitOid) -> Option<(Option<B3Digest>, Option<H3Digest>)> {
      if let Some(m) = self.commits.get(oid) {
          match m {
              CommitMemo::Checked(Value::Known(d), info) | CommitMemo::Cut(d, info) if info.links.digest.is_some() => {
                  return Some((Some(*d), info.links.digest));
              }
              _ => {}
          }
      }
      match self.lookup(oid)? {
          Fact::Plain(h1, h3, ..) | Fact::Carrying(h1, h3, ..) | Fact::Named(h1, h3, ..) => Some((Some(h1), Some(h3))),
          Fact::Tree(..) | Fact::Blob(..) => None,
      }
  }
  ```
- **Concrete Failure Mode:**
  When `update_index` iterates `target_commits` in its `for reuse in [true, false]` session loop, it calls `session.cached_commit_ids(oid)` before `inspect_commit_chain_in_session_oid`. On a `GBFR` v4 frontier hit (`self.lookup(oid)`), `cached_commit_ids` bypasses `load_cut`, discarding `claims_id` and skipping `self.cuts_hit.insert(*oid)`. This causes two distinct soundness failures:
  1. **Dropped `open_claims`:** If a frontier-cached commit `C1` has `claims_id != 0` (e.g., a detached `bolt-links` claim about another commit `C2` on a separate branch), `cached_commit_ids` neither validates `f.claim_set(claims_id)` / `Evidence::from_sealed` nor merges `C1`'s open claims into `self.prior_claims`. Conflicting claims from `C1` against `C2` (whether `C2` is newly added or also in the frontier) are silently ignored instead of rejecting `update_index`.
  2. **Cross-cut `needs_replay()` bypass and unverified frontier persistence:** Suppose `C1` is in `bolt-frontier` (`claims_id == 0`), `C2` is in `bolt-frontier` (`claims_id != 0`, with an open claim targeting `C1` or an object behind `C1` in `bolt-frontier`), and `C3` is a new child of `C2`. During `update_index --rebuild` over `[C3, C2, C1]` with `reuse = true`:
     - `C3` runs `inspect_commit_chain_in_session_oid`, hits `load_cut(C2)` -> `self.cuts_hit = {C2}` (`len == 1`), `self.prior_claims` holds `C2`'s open claim, `self.pending` is empty.
     - `C1` hits `cached_commit_ids(C1)` -> `self.lookup(C1)` returns `Some` **without** inserting `C1` into `self.cuts_hit`.
     - At the end of the loop, `session.needs_replay()` checks `self.cuts_hit.len() > 1` (`1 > 1` is `false`), returning `false`. The `reuse = false` replay is skipped, `C2`'s conflicting claim about `C1` is never checked, and `session.into_cache().persist_stamp()` seals unverified facts for `C3` into `bolt-frontier`.
- **Minimal Defensive Fix:**
  Only fast-path frontier hits that carry no open claims (`claims_id == 0`), and record `*oid` in `self.cuts_hit` so multi-cut replay detection stays sound:
  ```rust
  match self.lookup(oid)? {
      Fact::Plain(h1, h3, _, 0) | Fact::Carrying(h1, h3, _, 0) | Fact::Named(h1, h3, _, _, 0) => {
          self.cuts_hit.insert(*oid);
          Some((Some(h1), Some(h3)))
      }
      _ => None,
  }
  ```
  Returning `None` when `claims_id != 0` routes those commits through `inspect_commit_chain_in_session_oid` -> `load_cut`, ensuring their claim sets are validated, merged into `prior_claims`, reconciled, and replayed when required.

---

#### **F-02 — Medium: `fetch_index --into` permits targeting reserved `refs/bolt/index`, destroying the index and bypassing hooks/audits**

- **Location:** `src/index.rs`, `validate_target_ref` and `fetch_index`:
  ```rust
  fn validate_target_ref(repo: &GitRepo, refname: &str) -> Result<(), BoltError> {
      if !refname.starts_with("refs/") || refname.bytes().any(|b| b <= 0x20 || b == 0x7f) {
          return Err(BoltError::policy(format!("invalid --into ref {:?}: must be a full ref under refs/", sanitize_for_tty(refname))));
      }
      if crate::hex::extract_blake3_pin_from_refname(refname).map_err(BoltError::policy)?.is_some() {
          return Err(BoltError::policy(format!("--into ref {:?} must not carry a +blake3- suffix", sanitize_for_tty(refname))));
      }
      let out = repo.run_output(["check-ref-format", refname]).map_err(BoltError::policy)?;
      if !out.status.success() {
          return Err(BoltError::policy(format!("invalid Git refname for --into: {:?}", sanitize_for_tty(refname))));
      }
      Ok(())
  }
  ```
- **Concrete Failure Mode:**
  `validate_target_ref` accepts `refs/bolt/index`. Running `git bolt index fetch <remote> <64-hex> --into refs/bolt/index` fetches the commit and executes `git update-ref --no-deref refs/bolt/index <verified_oid>`:
  1. It overwrites and corrupts the local `GBIX` v1 commit index with an arbitrary user commit.
  2. Because `is_index_ref("refs/bolt/index")` exempts `refs/bolt/index` from `reference-transaction`, `fsck`, `coverage`, and `scan`, fetching an un-stamped plain commit (without `--strict`) into `refs/bolt/index` bypasses `bolt.missing=error` and all audit coverage checks.
- **Minimal Defensive Fix:**
  Reject `is_index_ref(refname)` in `validate_target_ref`:
  ```rust
  if is_index_ref(refname) {
      return Err(BoltError::policy(format!("--into ref must not overwrite reserved index ref {INDEX_REF}")));
  }
  ```

---

#### **F-03 — Medium: `fetch_index` candidate object fetch omits `-c protocol.ext.allow=never` and `-c core.hooksPath=...`**

- **Location:** `src/index.rs`, `fetch_index`:
  ```rust
  let mut fetch_cmd = repo.cmd();
  fetch_cmd.env("GIT_BOLT_SUPPRESS_REF_TX_HOOK", "1").env("GIT_TERMINAL_PROMPT", "0");
  let fargs = [
      "-c",
      "fetch.recurseSubmodules=false",
      "fetch",
      "--quiet",
      "--no-tags",
      "--no-recurse-submodules",
      "--no-write-fetch-head",
      "--",
      &fetch_url,
      &oid_hex,
  ];
  ```
- **Concrete Failure Mode:**
  The initial `refs/bolt/index` fetch runs in `isolated_scratch_git` (outside `repo/.git/config`, with `-c core.hooksPath={NULL_GIT_CONFIG}`, `-c protocol.ext.allow=never`, and `-c fetch.recurseSubmodules=false`). The subsequent candidate commit fetch runs via `repo.cmd()` (which reads `repo/.git/config`) without `-c protocol.ext.allow=never` or `-c core.hooksPath={NULL_GIT_CONFIG}`. If `repo/.git/config` contains `protocol.ext.allow=always` combined with a `url.ext::....insteadOf` rewrite matching `fetch_url` (or non-bolt hooks under `core.hooksPath`), the scratch fetch succeeds normally and the candidate fetch then executes the `ext::` transport or repo hooks.
- **Minimal Defensive Fix:**
  Add `"-c", &format!("core.hooksPath={NULL_GIT_CONFIG}"), "-c", "protocol.ext.allow=never"` to `fargs` for the internal object-only candidate fetch (leaving the subsequent `--into` `git update-ref` hook-enabled so `reference-transaction` and `bolt.missing=error` remain enforced).

---

#### **F-04 — Medium: `parse_index_tree` parses newline-delimited `git ls-tree` output without `-z` (fails on non-UTF-8 or newline-containing non-`<00..ff>` entries when `core.quotePath=false`)**

- **Location:** `src/index.rs`, `parse_index_tree`, `read_index_shards`, `lookup_index`, and `fetch_index`:
  ```rust
  fn parse_index_tree(raw: &[u8], fmt: ObjectFormat) -> Result<BTreeMap<u8, GitOid>, BoltError> {
      let text = std::str::from_utf8(raw).map_err(|_| BoltError::policy("non-UTF-8 index tree listing"))?;
      let mut shards = BTreeMap::new();
      for line in text.lines() {
          let Some((meta, name)) = line.split_once('\t') else {
              return Err(BoltError::policy("malformed index ls-tree line"));
          };
          if name.len() != 2 || !is_lower_hex(name) {
              continue;
          }
  ```
  Called with `&["ls-tree", ...]` (without `-z`) in `read_index_shards`, `lookup_index`, and `fetch_index`.
- **Concrete Failure Mode:**
  `SPEC.md §6.4` requires v1 readers to ignore non-`<00..ff>` entries in the root tree. When `core.quotePath=false` is set in user/repo Git config, `git ls-tree` without `-z` prints raw entry filenames verbatim:
  1. A non-`<00..ff>` entry containing non-UTF-8 bytes causes `std::str::from_utf8(raw)` to fail, rejecting the whole tree listing in `read_index_shards`.
  2. A crafted non-`<00..ff>` entry containing a literal newline (e.g., `ext\n100644 blob <oid>\t42`) is split by `text.lines()`, injecting a spoofed shard entry `42` or triggering a duplicate-shard / malformed-line error.
- **Minimal Defensive Fix:**
  Pass `"-z"` to `git ls-tree` in `read_index_shards`, `lookup_index`, and `fetch_index`, and parse NUL-terminated byte records in `parse_index_tree`:
  ```rust
  fn parse_index_tree(raw: &[u8], fmt: ObjectFormat) -> Result<BTreeMap<u8, GitOid>, BoltError> {
      let mut shards = BTreeMap::new();
      for rec in raw.split(|&b| b == 0) {
          if rec.is_empty() {
              continue;
          }
          let Some(tab) = rec.iter().position(|&b| b == b'\t') else {
              return Err(BoltError::policy("malformed index ls-tree record"));
          };
          let (meta_bytes, name_bytes) = (&rec[..tab], &rec[tab + 1..]);
          if name_bytes.len() != 2 || !name_bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
              continue;
          }
          let name = std::str::from_utf8(name_bytes).expect("validated ASCII hex");
          let meta = std::str::from_utf8(meta_bytes).map_err(|_| BoltError::policy("non-UTF-8 index tree metadata"))?;
          let parts: Vec<&str> = meta.split_whitespace().collect();
          if parts.len() != 3 || parts[0] != "100644" || parts[1] != "blob" {
              return Err(BoltError::policy(format!("unexpected non-blob shard entry in index tree: {} {name}", sanitize_for_tty(meta))));
          }
          let shard = u8::from_str_radix(name, 16).expect("validated hex");
          let oid = GitOid::from_hex(parts[2], fmt).map_err(BoltError::policy)?;
          if shards.insert(shard, oid).is_some() {
              return Err(BoltError::policy(format!("duplicate shard {name} in index tree")));
          }
      }
      Ok(shards)
  }
  ```

---

#### **F-05 — Low: `fetch_index` offline `--into` fast-path accepts an annotated tag OID and returns the tag OID instead of the commit OID**

- **Location:** `src/index.rs`, `fetch_index`:
  ```rust
  if let Some(into) = &opts.into_ref {
      validate_target_ref(repo, into)?;
      if let Some(existing_oid) = resolve_exact_ref_opt(repo, into)?
          && verify_candidate_commit(repo, query.kind, &exact_digest, &existing_oid, true, opts.strict).is_ok()
      {
          return Ok(FetchResult {
              kind: query.kind,
              digest: exact_digest,
              git_oid: existing_oid,
              into_ref: opts.into_ref.clone(),
              shard_bytes: 0,
              partial_clone: false,
          });
      }
  }
  ```
- **Concrete Failure Mode:**
  If `--into` names an existing annotated tag ref (e.g., `refs/tags/v1.0`) whose tag object `T` points to a commit `C` matching `exact_digest`, `resolve_exact_ref_opt` returns the tag object OID `T`. Because `verify_candidate_commit` delegates to `inspect_revision_links` (which peels tag `T` to commit `C`), verification succeeds and `fetch_index` returns `FetchResult.git_oid = T` (a **tag** OID rather than the commit OID `C`), inconsistent with `verify_candidates_locally` (which checks `existing_commit_mask` / `%(objecttype) == "commit"`).
- **Minimal Defensive Fix:**
  Verify that `existing_oid` is a commit object before taking the offline fast-path:
  ```rust
  if let Some(existing_oid) = resolve_exact_ref_opt(repo, into)?
      && existing_commit_mask(repo, &[existing_oid])?.first().copied().unwrap_or(false)
      && verify_candidate_commit(repo, query.kind, &exact_digest, &existing_oid, true, opts.strict).is_ok()
  ```
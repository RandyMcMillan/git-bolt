### Findings for Partition `p6-git-sign-temp`

#### 1. `P6-1` — **Medium**: `GitRepo::resolve_full_refname` rejects leading-`-` revisions while `rev_parse_oid` resolves them, silently bypassing `+blake3-` / `+blake3-v3-` refname pin checks

- **Location**: `src/git.rs`, `GitRepo::resolve_full_refname` (lines 505–510):
  ```rust
  pub fn resolve_full_refname(&self, rev: &str) -> Result<Option<String>, String> {
      if rev.is_empty() || rev.starts_with('-') {
          return Ok(None);
      }
      let out = self.run_output(["rev-parse", "--verify", "--symbolic-full-name", "--end-of-options", rev])?;
  ```
- **Concrete Failure Mode**:
  1. Git refnames whose component begins with `-` (for example `refs/tags/-v1+blake3-<64-hex>` or `refs/heads/-release+blake3-v3-<64-hex>`) are legal under `git check-ref-format` and can be created locally or fetched from an untrusted remote.
  2. When a caller verifies such a revision (e.g. `git bolt verify -- -v1+blake3-<mismatched-digest>`), `GitRepo::rev_parse_oid` invokes `git rev-parse --verify --end-of-options <rev>` without a leading-`-` guard and resolves the ref to its target OID.
  3. `GitRepo::resolve_full_refname`, however, returns `Ok(None)` immediately on `rev.starts_with('-')` before calling `git rev-parse`, even though line 509 already passes `--end-of-options`.
  4. Because `resolve_full_refname` reports no refname, callers treat the pinned ref as an unnamed revision and silently skip `+blake3-` / `+blake3-v3-` refname pin enforcement (and likewise skip the ambiguous-ref rejection if both `refs/heads/-foo` and `refs/tags/-foo` exist).
- **Minimal Defensive Fix**:
  Remove `|| rev.starts_with('-')` from `GitRepo::resolve_full_refname`, keeping only `if rev.is_empty() { return Ok(None); }` and relying on `--end-of-options` just as `rev_parse_oid` does:
  ```rust
  pub fn resolve_full_refname(&self, rev: &str) -> Result<Option<String>, String> {
      if rev.is_empty() {
          return Ok(None);
      }
      let out = self.run_output(["rev-parse", "--verify", "--symbolic-full-name", "--end-of-options", rev])?;
  ```

---

#### 2. `P6-2` — **Low**: `GitRepo::begin_batch` does not validate `oid.format() == self.object_format`, misclassifying cross-format OID queries (and 1.x SHA-1 reads on SHA-256 repos) as `StoreErrorKind::Missing`

- **Location**: `src/git.rs`, `GitRepo::begin_batch`, `GitRepo::object_info`, and `GitRepo::read_object` (lines 589–633):
  ```rust
  fn begin_batch(&mut self, verb: &str, oid: &GitOid) -> Result<(BatchProc, ObjKind, u64), StoreError> {
      let mut proc = match self.batch.take() {
          Some(p) => p,
          None => BatchProc::spawn(&self.real_git, &self.git_dir)?,
      };
      match proc.send_cmd(verb, oid) {
  ...
  pub fn object_info(&mut self, oid: &Oid) -> Result<(ObjKind, u64), StoreError> {
      self.object_info_oid(&GitOid::Sha1(*oid))
  }
  ...
  pub fn read_object(&mut self, oid: &Oid) -> Result<(ObjKind, Vec<u8>), StoreError> {
      self.read_object_oid(&GitOid::Sha1(*oid))
  }
  ```
- **Concrete Failure Mode**:
  1. Unlike `rev_parse`, `hash_object_write`, and `for_each_ref`—which explicitly fail with a format error on SHA-256 repositories via `require_sha1` / `as_sha1`—`object_info`, `read_object`, and `begin_batch` never check `oid.format() == self.object_format`.
  2. Calling the 1.x `read_object(&sha1_oid)` / `object_info(&sha1_oid)` API (or passing a mismatched `GitOid` variant to `*_oid`) on a SHA-256 repository sends the 40-hex SHA-1 OID directly to `git cat-file --batch-command`, where Git interprets it as a 40-character abbreviated SHA-256 prefix.
  3. When no SHA-256 object matches that prefix, `cat-file` returns `<40-hex> missing`, so `begin_batch` returns `StoreErrorKind::Missing` ("missing git object ...") instead of `StoreErrorKind::Failed` (and likewise when a 64-hex `GitOid::Sha256` is queried on a SHA-1 repository). Any caller branching on `StoreErrorKind::Missing` vs `StoreErrorKind::Failed` misclassifies a format mismatch as a missing object rather than a hard failure.
- **Minimal Defensive Fix**:
  Validate the OID format at the entry of `GitRepo::begin_batch` before spawning or querying `cat-file`:
  ```rust
  fn begin_batch(&mut self, verb: &str, oid: &GitOid) -> Result<(BatchProc, ObjKind, u64), StoreError> {
      if oid.format() != self.object_format {
          return Err(StoreError::failed(format!(
              "cannot query {} oid {} in {} repository",
              oid.format().as_str(),
              oid.to_hex(),
              self.object_format.as_str(),
          )));
      }
      let mut proc = match self.batch.take() {
  ```

---

No concrete defects were found in `src/git/temp.rs` or `src/sign.rs`.
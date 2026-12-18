### Audit Findings — Partition `p1-evidence-error` (`src/evidence.rs`, `src/error.rs`)

---

#### 1. `EVID-01` — **High**: `compare_against_saved_strict` / `compare_preexisting_pairs` / `find_in_repos` discard proved exit-4 collisions and abort remaining checks on a single comparison error

- **Location:** `src/evidence.rs` — `compare_against_saved_inner`, `compare_preexisting_pairs`, `find_in_repos`
  ```rust
  // compare_against_saved_inner
  match prove_files_with(
      hasher,
      format,
      (prev.kind, &prev.path, ObjectLocation::SavedFile(prev.path.clone())),
      (current.kind, current.path, current.location.clone()),
  ) {
      Ok(ProveOutcome::Proved(proof)) => findings.push(BoltError::from(proof)),
      Ok(ProveOutcome::DetectorRefused(refusal)) => findings.push(BoltError::from(refusal)),
      Ok(ProveOutcome::Identical | ProveOutcome::DifferentIds { .. }) => {}
      Err(e) => {
          if strict_errors {
              return Err(BoltError::policy(format!("compare saved evidence for {}: {e}", oid.to_hex())));
          }
          eprintln!("git-bolt: warning: could not compare saved evidence for {}: {e}", oid.to_hex());
      }
  }
  ```
  ```rust
  // compare_preexisting_pairs
  for &oid in index.watched_oids() {
      let objs = index.objects_for(&oid);
      for i in 0..objs.len() {
          if let Some(f) = compare_against_saved_strict(hasher, &objs[i + 1..], objs[i].as_saved_candidate(), oid)? {
              findings.push(f);
          }
      }
  }
  ```
  ```rust
  // find_in_repos
  if index.watched_oids().any(|oid| index.objects_for(oid).len() >= 2) {
      let sys_hasher = GitHasher::from_system().map_err(BoltError::policy)?;
      if let Some(f) = compare_preexisting_pairs(&sys_hasher, &index)? {
          findings.push(f);
      }
  }
  ```
- **Concrete Failure Mode:**
  `EvidenceIndex::load` only `symlink_metadata`s entries; it does not check readability or file size. Suppose `<notebook>/evidence/` contains an unreadable (`chmod 000`), vanished, or >256 MiB evidence file for one watched OID alongside another file for that OID, **and** either:
  1. another pair for the same OID (or another watched OID) is a genuine hash collision (exit 4), or
  2. one of the repositories passed to `git bolt evidence find <repo>...` holds the colliding second copy for a watched OID.

  Step-by-step:
  1. In `compare_against_saved_inner` (`strict_errors == true`), hitting `Err(e)` returns `Err(BoltError::policy(...))` immediately, **dropping any `CollisionProof` (exit 4) or `DetectorRefused` (exit 2) already collected in `findings`** and skipping the rest of `existing`.
  2. In `compare_preexisting_pairs`, the `?` aborts the outer loop, dropping all findings already collected for earlier OIDs and skipping remaining OIDs.
  3. In `find_in_repos`, the `?` on `compare_preexisting_pairs(...)` aborts **before searching any repository in `repo_paths`**.
  4. Result: `git bolt evidence find` exits `1` (`PolicyOrInvalid`) instead of finding and reporting exit `4` (`CollisionProof`) or exit `2` (`DetectorRefused`).
  Additionally, an unreadable/oversized file inside `<notebook>/evidence/` is misclassified as exit `1` (`PolicyOrInvalid`) rather than exit `3` (`OwnFiles`).
- **Minimal Defensive Fix:**
  Never short-circuit out of `compare_against_saved_inner`, `compare_preexisting_pairs`, or `find_in_repos` on comparison errors:
  - When `strict_errors == true`, push the error into `findings` (instead of `return Err(...)`) and continue checking all remaining pairs, returning `Option<BoltError>` (`if findings.is_empty() { None } else { Some(BoltError::join(findings)) }`).
  - In `compare_preexisting_pairs`, collect all `Some(f)` into `findings` without `?`, and in `find_in_repos`, push `compare_preexisting_pairs`'s result into `findings` and still search all `repo_paths`. `BoltError::join(findings)` guarantees `CollisionProof` (rank 7) and `DetectorRefused` (rank 6) always outrank comparison errors while still failing closed when no collision is found.

---

#### 2. `EVID-02` — **Medium**: `find_in_repos` skips scratch comparison when `save_repo_object` fails, missing exit-4 collision proofs against read-only or full evidence directories

- **Location:** `src/evidence.rs` — `find_in_repos`
  ```rust
  let outcome = match save_repo_object(&mut repo, &ev_dir, oid) {
      Ok(o) => o,
      Err(e) => {
          findings.push(BoltError::own_files(format!("save evidence for {}: {e}", oid.to_hex())));
          continue;
      }
  };
  ```
- **Concrete Failure Mode:**
  Unlike `check_watched_in_repo` and `capture_disagreeing_objects_in_dir`, which both fall back to `prove_repo_object_via_scratch` when `save_repo_object` fails, `find_in_repos` unconditionally `continue`s on `Err(e)`. If `<notebook>/evidence/` is on a read-only mount (e.g., an incident-response workflow checking suspect clones against a read-only evidence backup), the filesystem is full, or an existing destination file fails digest verification, `git bolt evidence find <repo>` never compares the repository's object against the already-saved evidence for `oid` and exits `3` (`OwnFiles`) instead of proving the collision and exiting `4` (`CollisionProof`).
- **Minimal Defensive Fix:**
  In the `Err(e)` arm of `save_repo_object` in `find_in_repos`, keep pushing the save failure to `findings`, and also run `prove_repo_object_via_scratch(&mut repo, index.objects_for(&oid), oid, &e.to_string())` and push any `Some(f)` into `findings`. `BoltError::join(findings)` will report exit `4` (with the save failure preserved under `also, ...`) if a collision is proved, or exit `3` otherwise.

---

#### 3. `EVID-03` — **Medium**: Overly broad `is_detector_refusal` matching and unisolated `GitHasher::hash_file` config allow unrelated Git failures to forge `DetectorRefused` (`DetectorWitness`)

- **Location:** `src/evidence.rs` — `is_detector_refusal`, `GitHasher::hash_file`
  ```rust
  /// True when English (`LC_ALL=C`) `stderr` from `git hash-object` reports Git's SHA1DC detector.
  pub fn is_detector_refusal(stderr: &str) -> bool {
      let lower = stderr.to_ascii_lowercase();
      lower.contains("sha1 collision found") || lower.contains("collision attack")
  }
  ```
  ```rust
  // GitHasher::hash_file
  let mut child = scrubbed_git_cmd(&self.real_git, Some(git_dir))
      .env("LC_ALL", "C")
      .args(["hash-object", "--stdin", "--no-filters", "--literally", "-t", kind.as_str()])
      ...
  ```
  ```rust
  if format == ObjectFormat::Sha1 && is_detector_refusal(&stderr) {
      return Ok(HashOutcome::DetectorRefused { stderr: sanitize_single_line(&stderr) });
  }
  ```
- **Concrete Failure Mode:**
  1. `is_detector_refusal` matches the bare substring `"collision attack"` anywhere in `stderr`. If `git hash-object` fails for an unrelated reason in SHA-1 mode and its error message includes a path or config value containing `"collision attack"` (e.g., `fatal: unable to read config file '/tmp/sha1 collision attack/.git/config': Permission denied`, `fatal: detected dubious ownership in repository at '/.../collision attack'`, or a malformed config entry), `GitHasher::hash_file` constructs a `DetectorRefused` outcome and `prove_files_with` issues a `DetectorWitness` (`GIT'S COLLISION DETECTOR REFUSED THESE BYTES`, exit `2`) even though SHA1DC never triggered.
  2. Unlike `init_bare_temp` directly above it, `GitHasher::hash_file` does not set `GIT_CONFIG_GLOBAL` (`NUL` / `/dev/null`), `GIT_CONFIG_NOSYSTEM=1`, or `GIT_TERMINAL_PROMPT=0`, and passes `repo.git_dir` (potentially an untrusted repository's `.git` directory with untrusted `.git/config`) directly to `git hash-object`.
- **Minimal Defensive Fix:**
  1. Tighten `is_detector_refusal` to match Git's actual SHA1DC diagnostic phrasing (`"sha1 collision found with "` or `"sha-1 appears to be part of a collision attack"`), rather than matching bare `"collision attack"` anywhere in a path/config error.
  2. In `GitHasher::hash_file`, scrub `GIT_CONFIG_GLOBAL` (`NUL` / `/dev/null`), `GIT_CONFIG_NOSYSTEM=1`, and `GIT_TERMINAL_PROMPT=0` just like `init_bare_temp`, and prefer hashing against a clean bare temp repo (or isolating `GIT_CONFIG_PARAMETERS`) so untrusted repo `.git/config` cannot interfere with `git hash-object`.

---

#### 4. `EVID-04` — **Low**: `capture_raw_object_bytes` omits recording a watch note when `save_object_bytes` fails

- **Location:** `src/evidence.rs` — `capture_raw_object_bytes`
  ```rust
  match save_object_bytes(evidence_dir, oid, kind, raw) {
      Ok(outcome) => { ... }
      Err(e) => {
          if let Some(f) = prove_raw_bytes_via_scratch(real_git, initial_index.objects_for(&oid), oid, kind, raw, &e.to_string()) {
              return Err(f);
          }
          Ok(format!("evidence NOT saved for {}: {e}", oid.to_hex()))
      }
  }
  ```
- **Concrete Failure Mode:**
  When `save_object_bytes` fails for a reason that still allows writing a small watch note (such as `SaveError::TooLarge` on an object exceeding `MAX_EVIDENCE_OBJECT_BYTES`, or a digest mismatch against a damaged existing file), `capture_raw_object_bytes` does not call `save_watch_note` (unlike `capture_disagreeing_objects_in_dir`, which does). As a result, `oid` is not added to `<notebook>/evidence/` as a watched ID and will not be checked by future `check_watched_in_repo` or `git bolt evidence find` runs.
- **Minimal Defensive Fix:**
  In the `Err(e)` arm of `capture_raw_object_bytes`, call `let _ = save_watch_note(evidence_dir, oid, &format!("disagreement (object not saved: {e})\n"));`, matching `capture_disagreeing_objects_in_dir`.

---

#### 5. `EVID-05` — **Low**: `drain_bounded` exits early on `EINTR`, risking truncated `git hash-object` output or child stall

- **Location:** `src/evidence.rs` — `drain_bounded`
  ```rust
  fn drain_bounded<R: Read>(mut reader: R, limit: usize) -> Vec<u8> {
      let mut kept = Vec::new();
      let mut buf = [0u8; 4096];
      while let Ok(n) = reader.read(&mut buf) {
          if n == 0 {
              break;
          }
          ...
      }
      kept
  }
  ```
- **Concrete Failure Mode:**
  Unlike `read_full_chunk` in the same module, `drain_bounded` stops reading on any `Err`, including `io::ErrorKind::Interrupted` (`EINTR`). Because `drain_bounded` reads from child stdout/stderr pipes in `GitHasher::hash_file`, an `EINTR` (e.g., from `SIGSTOP`/`SIGCONT` or a signal) causes the drain thread to exit early and close the pipe, truncating the `git hash-object` OID or SHA1DC stderr diagnostic (or triggering `SIGPIPE` in `git hash-object`).
- **Minimal Defensive Fix:**
  Loop explicitly with `match reader.read(&mut buf)`: `Ok(0) => break`, `Err(e) if e.kind() == io::ErrorKind::Interrupted => continue`, `Err(_) => break`. Apply the same `Interrupted` retry to `file.read` in `GitHasher::hash_file`, `verify_existing_matches`, and `stage_object_from_reader`.

---

#### 6. `EVID-06` — **Low**: Proof verification commands emit `cat`/`cmp` without `--` (breaks on `-`-prefixed relative paths), and `BoltError::of` + `BoltError::kind` weaken `BoltError`'s documented witness-detail immutability

- **Location:**
  1. `src/evidence.rs` — `standalone_hash_cmd`, `CollisionProof::format_details`, `DetectorRefusal::format_details`
     ```rust
     ObjectLocation::SavedFile(p) => format!("  (printf '{} {}\\0'; cat {}) | {tool}", side.kind.as_str(), side.len, shell_quote(p)),
     ...
     lines.push(format!("  cmp {} {}", shell_quote(p1), shell_quote(p2)));
     ```
  2. `src/error.rs` — `BoltError`
     ```rust
     /// Fields are private so witness-gated findings (`CollisionProof`, `DetectorRefused`)
     /// cannot have their verified details overwritten after construction.
     ...
     pub fn of(kind: FailureKind, msg: impl Into<String>) -> Self { ... }
     pub const fn kind(&self) -> FailureKind { self.kind }
     ```
- **Concrete Failure Mode:**
  1. If a user supplies a relative `--notebook` path beginning with `-` (e.g., `--notebook -mybook`), the printed verification commands (`cat '-mybook/evidence/...'` and `cmp '-mybook/...' '-mybook/...'`) fail because POSIX `cat` and `cmp` parse the leading `-` as an option flag.
  2. Because `ProofWitness` and `DetectorWitness` derive `Copy`, any library caller holding an existing `CollisionProof` / `DetectorRefused` `BoltError` can copy the witness via `err.kind()` and call `BoltError::of(err.kind(), "forged details")` to replace the verified details (contradicting the documented invariant; note that a caller still cannot mint a witness without a real proof/refusal first).
- **Minimal Defensive Fix:**
  1. Use `cat -- {}` and `cmp -- {} {}` in `standalone_hash_cmd`, `CollisionProof::format_details`, and `DetectorRefusal::format_details`.
  2. Restrict `BoltError::of` to `pub(crate)` (keeping the non-witness typed constructors `BoltError::policy`, `stated_digest`, `notebook_record`, `two_records`, `seen_twice`, `own_files` public) so external callers cannot pass an extracted witness into `BoltError::of` to overwrite verified proof/detector details.
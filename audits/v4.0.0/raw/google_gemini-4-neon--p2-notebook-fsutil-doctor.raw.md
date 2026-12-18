Here are the concrete findings from auditing partition `p2-notebook-fsutil-doctor` (`src/fsutil.rs`, `src/notebook.rs`, `src/notebook/continuity.rs`, `src/hooks/doctor.rs`).

---

### P2-1 — Medium: `scan_repo_to_path_in_session` fails to capture evidence or watch non-tip / non-root-tree disagreeing objects on `StatedDigest` (and drops OIDs on `SeenTwice`)

- **Location:** `src/notebook.rs` — `MergeFailure::with_oid_if_stated`, `collect_repo_digests_in_session`, and `scan_repo_to_path_in_session`:
  ```rust
  fn with_oid_if_stated(err: BoltError, oid: GitOid) -> Self {
      let mut oids = BTreeSet::new();
      if err.kind() == FailureKind::StatedDigest {
          oids.insert(oid);
      }
      Self { err, oids }
  }
  ```
  ```rust
  let _ = verify_ref_commit_in_session(repo, &ctx, &safe_ref, &target_oid, pin.as_ref(), true, &mut session)
      .map_err(|e| MergeFailure::with_oid_if_stated(e, target_oid))?;
  ```
  ```rust
  Err(mut f) => {
      if f.err.kind() == FailureKind::StatedDigest {
          let extra: Vec<GitOid> = f.oids.iter().copied().flat_map(|o| evidence::commit_and_root_tree_oids(repo, o)).collect();
          f.oids.extend(extra);
      }
      return Err(capture(repo, f));
  }
  ```
- **Concrete Failure Mode:**
  1. Suppose `refs/heads/main` points to commit `C2`, whose parent is commit `C1`, and either:
     - `C1`'s `bolt-tree` / `bolt-parent` disagrees with `C1`'s tree `T1` or parent `C0`, or
     - `C2` or `C1` has a `bolt-links` header disagreeing with a blob `B` or non-root subtree `T_sub`.
  2. During `git bolt scan`, `verify_ref_commit_in_session` detects the disagreement and returns `Err(BoltError::stated_digest(...))` without returning the disagreeing OID(s).
  3. `collect_repo_digests_in_session` records only the ref tip `target_oid` (`C2`), and `scan_repo_to_path_in_session` expands that only via `evidence::commit_and_root_tree_oids(repo, C2)` (`[C2, root_tree(C2)]`).
  4. The actual disagreeing object (`C1`, `T1`, `C0`, `T_sub`, or `B`) is never passed to `evidence::capture_disagreeing_objects`: its raw bytes are **not** saved into `<notebook>/evidence/` and its Git ID is **not** watched. If this was the first encounter with a colliding blob/subtree/ancestor commit, evidence of the first half is lost (and if the second half was not already watched, exit-4 collision proof upgrade is missed).
  5. Similarly, if `peel_ref_with_anchors`, `session.anchored_tree`, `verify_ref_commit_in_session`, or `session.standalone` returns `FailureKind::SeenTwice`, `with_oid_if_stated` leaves `f.oids` empty and captures zero objects.
- **Minimal Defensive Fix:**
  Propagate the exact offending `GitOid`(s) from `verify_ref_commit_in_session`, `peel_ref_with_anchors`, and `VerifySession` (`anchored_tree`/`standalone`) on `StatedDigest` and `SeenTwice` failures (e.g., returning `MergeFailure` or `(BoltError, Vec<GitOid>)`), and include all reported offending OIDs alongside `target_oid` before calling `evidence::capture_disagreeing_objects`.

---

### P2-2 — Medium: `scan_repo_to_path_in_session` persists Notebook shards before failing on untouched damaged/conflicting shards (and reads all shards unlocked)

- **Location:** `src/notebook.rs` — `scan_repo_to_path_in_session`:
  ```rust
  let (added, matched, merged_total) = match Notebook::merge_and_save_locked_with_oids(notebook_path, &observed, read_only) {
      Ok(ok) => ok,
      Err(f) => return Err(capture(repo, f)),
  };
  let total_entries = if Notebook::is_single_file_path(notebook_path) { merged_total } else { Notebook::count_entries_at(notebook_path)? };
  Ok(ScanReport { added, matched, total_entries, ..report })
  ```
- **Concrete Failure Mode:**
  1. A user has a sharded Notebook where an unrelated shard (e.g., `ff.tsv`) is damaged (`OwnFiles`, exit 3) or holds conflicting records (`TwoRecords`, exit 2).
  2. The user runs `git bolt scan` (`read_only = false`) on a repository whose reachable objects have no OIDs starting with `0xff`.
  3. `Notebook::merge_and_save_locked_with_oids` acquires the lock, loads only the shards touched by `observed`, **writes all newly observed shards to disk**, advances `.bolt-continuity`, and releases the lock.
  4. Immediately afterward, `Notebook::count_entries_at(notebook_path)?` scans all present shards **without holding the writer lock**, hits `ff.tsv`, and fails the entire `git bolt scan` with exit 2 or exit 3 — **after** already mutating the Notebook on disk, breaking fail-before-write atomicity.
  5. Additionally, on Windows, opening all 256 shards for reading outside the Notebook writer lock can race with a concurrent `git-bolt` writer's `fs::rename` (which fails on Windows if another process holds an open read handle to the destination shard).
- **Minimal Defensive Fix:**
  Compute the total Notebook entry count (and validate all shards) **under the writer lock before calling `continuity::append` / `merge.save()`** (e.g., have `merge_and_save_locked_with_oids` or a dedicated `scan` merge helper count untouched shards before persisting `prepared`, while still skipping the lock when `read_only == true`). That guarantees zero disk writes if any shard is damaged/conflicting and eliminates unlocked shard reads during locked writes.

---

### P2-3 — Medium: Notebook own-file write failures are misclassified as exit 1 (`PolicyOrInvalid`) instead of exit 3 (`OwnFiles`)

- **Location:**
  - `src/notebook.rs` — `Notebook::merge_and_save_locked_with_oids`:
    ```rust
    if read_only { Ok(prepared.counts) } else { continuity::append(path, single_file, prepared).map_err(|e| MergeFailure::from_err(BoltError::policy(e))) }
    ```
  - `src/notebook/continuity.rs` — `Notebook::merge_frontier_with_oids`:
    ```rust
    let added = match merge {
        Some(m) => m.save().map_err(|e| super::MergeFailure::from_err(BoltError::policy(e)))?.0,
        None => 0,
    };
    ```
- **Concrete Failure Mode:**
  1. `PreparedMerge::dirty` only contains Notebooks that already passed `validate_serializable()` (which already maps the 256 MiB size cap to `BoltError::policy` in `prepare_merge_with_oids`). Therefore `PreparedMerge::save()` can only fail on Notebook own-file filesystem errors (`atomic_write_new_file`: symlink refusal, unwritable directory, `ENOSPC`, `EROFS`, `sync_all`/`rename` I/O failure).
  2. Concrete trigger: a sharded Notebook directory `<nb>/` already contains `<nb>/.notebook.lock` (`0600`), and `<nb>/` becomes non-writable (`chmod 0500 <nb>/`) or a symlink is placed at an uncreated shard between `load` and `save`.
  3. `FileLock::acquire` succeeds (opening the existing `.notebook.lock` for `r+w` only requires execute permission on `<nb>/` and write permission on the lockfile), `Notebook::load` succeeds, and then `PreparedMerge::save()` fails in `create_unique_temp_file` (or `refuse_symlink`).
  4. Both `merge_and_save_locked_with_oids` and `merge_frontier_with_oids` wrap that error in `BoltError::policy(e)` (**exit 1**), violating the `v4.0.0` typed failure contract where unwritable/symlinked/damaged Notebook files exit **3 (`OwnFiles`)** (as `FileLock::acquire` and `Notebook::load` do).
- **Minimal Defensive Fix:**
  Replace `BoltError::policy(e)` with `BoltError::own_files(e)` in both `src/notebook.rs` (`merge_and_save_locked_with_oids`) and `src/notebook/continuity.rs` (`merge_frontier_with_oids`).

---

### P2-4 — Low: `status_report` outputs untrusted repository error strings without TTY sanitization

- **Location:** `src/hooks/doctor.rs` — `format_optional_file` and `status_report`:
  ```rust
  fn format_optional_file<T>(path: &Path, parse: impl FnOnce(&Path) -> Result<T, String>, fmt_ok: impl FnOnce(T) -> String) -> String {
      match fs::symlink_metadata(path) {
          Err(e) if e.kind() == io::ErrorKind::NotFound => "none".to_owned(),
          Err(e) => format!("{} (invalid: {e})", path.display()),
          Ok(_) => match parse(path) {
              Ok(v) => format!("{} ({})", path.display(), fmt_ok(v)),
              Err(e) => format!("{} (invalid: {e})", path.display()),
          },
      }
  }
  ```
  ```rust
  HeadState::Invalid(e) => format!("HEAD invalid ({e})"),
  ```
- **Concrete Failure Mode:**
  When `git bolt status` is run inside an untrusted repository with a malformed `HEAD` commit/tag or malformed `.git-bolt-policy.toml` / `.git-bolt-pins.tsv` containing ANSI/CSI control sequences in quoted invalid keys or values, `status_report()` prints those error strings directly to the terminal without `sanitize_for_tty` (unlike `diagnose()` in the same file, which wraps `HeadState::Invalid(reason)` in `sanitize_for_tty(&reason)`).
- **Minimal Defensive Fix:**
  Wrap the `Err(e)` display in `format_optional_file` and the `HeadState::Invalid(e)` message in `status_report` with `sanitize_for_tty(&e)`.
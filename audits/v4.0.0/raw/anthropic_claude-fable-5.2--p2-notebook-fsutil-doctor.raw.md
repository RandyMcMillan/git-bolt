# Audit of partition p2-notebook-fsutil-doctor (`git-bolt` v4.0.0, `6c85a509`)

**Result: not a PASS.** I found 2 Medium and 7 Low defects, none Critical or High. This is from reading the four supplied files only; nothing was compiled or run.

`src/evidence.rs`, `src/error.rs` and `src/cache.rs` are outside this partition. Where a finding depends on their behaviour, I say so.

---

## P2-01 — Medium — Shard membership is never validated

**Location:** `src/notebook.rs`, `Notebook::load` / `parse_reader_bounded`, `count_entries_at`, `prepare_merge_with_oids`, `repair_file`.

```rust
by_shard.entry(oid.as_bytes()[0]).or_default().push((kind, oid, dig));
...
by_shard.into_iter().map(|(b, items)| (path.join(format!("{b:02x}.tsv")), items)).collect()
...
let mut nb = match Self::load(&target_path) {   // accepts any OID in any shard file
```

Lookups go strictly to `<first-byte>.tsv`, but `load` accepts records for any Git ID in any shard file.

**Failure mode:**
1. A shard ends up under the wrong name. For example, the user follows the tool's own advice (`"notebook exceeds … limit; use a sharded notebook directory"`) and moves `notebook.tsv` to `notebook/00.tsv`. A restore or sync tool renaming `3f.tsv` to `f3.tsv` has the same effect.
2. `git bolt doctor` reports no integrity problem, `status` shows the full entry count, and `doctor --repair` says "every file loads; nothing to repair".
3. Every merge for an ID whose first byte differs from the file name loads a missing or wrong shard. The object is treated as first-seen (`Added`), and the old BLAKE3 record is never compared.
4. A substituted object with the same SHA-1 therefore passes with exit 0. This is a silent bypass of the Notebook check.
5. The contradictory record is then written to the correct shard. The same Git ID now sits under two records in two files, and nothing ever reports `TwoRecords`.

**Fix:** Pass the expected shard byte into `load` for sharded paths, parsed from the `<hh>.tsv` stem. Reject any record whose `oid.as_bytes()[0]` differs with `BoltError::own_files("line N: record for <oid> does not belong in shard <hh>")`. In `salvage`, count such lines as dropped (the `.damaged-N` backup keeps them), or re-home them under the same lock.

---

## P2-02 — Medium — Lock-free readers report a concurrent atomic rewrite as a damaged own file (exit 3)

**Location:** `src/fsutil.rs`, `open_bounded_regular_file_opt`; reached through `Notebook::load` from `count_entries_at` and from the `read_only` branch of `merge_and_save_locked_with_oids`.

```rust
if fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() {
    return Err(format!("refusing to read swapped {label} {}", path.display()));
}
...
let total_entries = if Notebook::is_single_file_path(notebook_path) { merged_total }
                    else { Notebook::count_entries_at(notebook_path)? };   // after the lock is dropped
```

**Failure mode:**
1. Process A (a hook, `fetch`, or `scan` in another repo) holds the Notebook lock and replaces shard `ab.tsv` via `fs::rename(tmp, path)`. The inode changes.
2. Process B takes no lock. It is either a `--read-only` verification, or any sharded `git bolt scan` in its post-merge `count_entries_at`, or `doctor`/`status`.
3. B does `symlink_metadata(ab.tsv)` (old inode), A renames, B does `File::open` (new inode).
4. B fails with "refusing to read swapped notebook", which becomes `OwnFiles`, exit 3. Doctor then prints the `--repair` hint for a perfectly sound Notebook.

A sharded scan repeats this window for every existing shard after each merge. This violates the stated property that concurrent local Git operations cannot cause wrong exit codes.

A related effect: the post-merge recount can fail with exit 2 or 3 because of a shard this scan never touched, after its own observations were already persisted. The hook path (`merge_frontier_with_oids`) accepts the same Notebook.

**Fix:**
- In `open_bounded_regular_file_opt`, retry the lstat/open/fstat sequence a few times (say 4) on identity mismatch. Fail only if the mismatch persists or any lstat shows a symlink or non-regular file.
- Compute `total_entries` while the writer lock is still held, or sum it from the loads that are already done.

---

## P2-03 — Low — Notebook write failures are classified as exit 1, lock failures as exit 3

**Location:** `src/notebook.rs`, `merge_and_save_locked_with_oids`; `src/notebook/continuity.rs`, `merge_frontier_with_oids`.

```rust
continuity::append(path, single_file, prepared).map_err(|e| MergeFailure::from_err(BoltError::policy(e)))
...
Some(m) => m.save().map_err(|e| super::MergeFailure::from_err(BoltError::policy(e)))?.0,
```

**Failure mode:** Take a Notebook directory with mode `0500`, a full disk, or a shard path occupied by something unwritable.
- If `.notebook.lock` already exists, the lock opens and the temp-file create or rename fails: exit 1 (policy/usage).
- If the lock file is missing, the same root cause surfaces as `LockError::OwnFile`: exit 3.

Callers cannot tell "your policy rejected this" from "your own files are unwritable". `PreparedMerge::save` can also fail after writing some shards, and that partial write is reported as a policy error.

**Fix:** Map I/O failures from `PreparedMerge::save` and `continuity::append` to `BoltError::own_files`. Keep `policy` only for the `validate_serializable` size-limit case.

---

## P2-04 — Low — `git bolt status` prints repo-derived error text without `sanitize_for_tty`

**Location:** `src/hooks/doctor.rs`, `status_report` and `format_optional_file`.

```rust
HeadState::Invalid(e) => format!("HEAD invalid ({e})"),
...
Err(e) => format!("{} (invalid: {e})", path.display()),
```

`diagnose` sanitizes the same value: `format!("head: invalid ({})", sanitize_for_tty(&reason))`.

**Failure mode:** In an untrusted clone, HEAD points at a malformed commit or tag, or the work tree ships a malformed policy or pins file. If the parser's error message echoes any attacker-controlled bytes (I could not confirm this from the partition), `status` writes them raw to the terminal. That allows escape-sequence injection and line spoofing in the "5-line" summary.

**Fix:** Wrap `e` in `sanitize_for_tty(...)` in both places, and likewise the Notebook `invalid: {e}` text. Collapse multi-line errors to one line.

---

## P2-05 — Low — Shard discovery is case-sensitive, shard access is not (macOS, Windows)

**Location:** `src/notebook.rs`, `notebook_files`.

```rust
.and_then(|s| s.strip_suffix(".tsv")).is_some_and(|stem| stem.len() == 2 && crate::hex::is_lower_hex(stem));
```

**Failure mode:** On a case-insensitive filesystem a shard is stored as `3F.tsv` or `3f.TSV`, for example after a restore or copy. Merges and `continuity::snapshot` open it through `path.join("3f.tsv")`. `notebook_files` skips it, so:
- `count_entries_at` under-counts;
- `doctor` never integrity-checks it;
- if it is damaged, every merge fails with exit 3 while `doctor --repair` reports "nothing to repair", leaving the user stuck.

**Fix:** Either enumerate the 256 canonical names (`symlink_metadata(path.join(format!("{b:02x}.tsv")))`) instead of filtering `read_dir`, or match the stem and suffix ASCII-case-insensitively and operate on the canonical lowercase path.

---

## P2-06 — Low — `atomic_write_new_file` never syncs the parent directory after `rename`

**Location:** `src/fsutil.rs`, `atomic_write_new_file`.

```rust
fs::rename(&tmp_path, path).map_err(...)?;
guard.disarm();
Ok(())
```

`backup_unchanged` does call `sync_dir`; this function does not.

**Failure mode:**
- After a power loss, a "successful" merge can revert to the old shard. The trail then fails closed, but the lost first-seen records reopen the first-seen window for those objects.
- If `evidence::save_notebook_snapshot` and `save_watch_note` use this helper (I could not confirm; `evidence.rs` is out of partition), the "durably saved … so the rewrite cannot happen before evidence is saved" guarantee of `ConflictEvidenceSaved` rests on filesystem journal ordering across two directories, not on an fsync.

**Fix:** After the rename, call `sync_dir(parent)` and propagate the error on Unix. At minimum do this for evidence writes and Notebook shards.

---

## P2-07 — Low — Symlink refusal has check-then-use and path-shape gaps

**Location:** `src/fsutil.rs`, `FileLock::acquire`, `ensure_private_dir`, `refuse_symlink`, `open_bounded_regular_file_opt`.

```rust
refuse_symlink(&lock_path)...; let file = opts.open(&lock_path)...; refuse_symlink(&lock_path)...
...
if !existed { let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700)); }
```

All of these need either a co-writer in the Notebook's parent (for example a Notebook under a shared or tmp directory) or an unusual path:

- **Lock file:** `open` with `create(true)` follows a symlink planted between the two checks. If the link is swapped back, the process holds a lock on a foreign inode, and mutual exclusion with other writers is lost.
- **`ensure_private_dir`:** if `dir` appears as a symlink between the `existed` probe and `create_dir_all`, the `chmod 0700` is applied to the link target.
- **Trailing slash:** with `GIT_BOLT_NOTEBOOK=/x/link/`, `lstat("…/link/")` resolves the link, so `refuse_symlink` passes.
- **Windows:** `open_bounded_regular_file_opt` has no post-open identity check at all.

**Fix:**
- After opening the lock, compare `fstat` dev/ino with a fresh `symlink_metadata(lock_path)`, as `open_bounded_regular_file_opt` does.
- In `ensure_private_dir`, chmod only if `symlink_metadata(dir)` is a real directory after creation.
- Strip trailing separators before `refuse_symlink`.
- On Windows, re-check `symlink_metadata` after open and compare file index or attributes.

---

## P2-08 — Low — `salvage` treats an unknown header version as a comment and rewrites the file as v1

**Location:** `src/notebook.rs`, `salvage` and `parse_record`.

```rust
if lineno == 1 && line == Ok(HEADER) { header = true; continue; }
...
if line.is_empty() || line.starts_with('#') { return Ok(None); }
```

**Failure mode:** A file whose first line is `# git-bolt-notebook-v2` (a downgrade from a future format) is correctly refused by `load`. `doctor --repair` then classifies it as "no header line", keeps whatever happens to parse as v1, drops the rest, and writes a v1 header. The active Notebook silently loses records; they survive only in `.damaged-N`. A version mismatch is not damage.

**Fix:** In `repair_file`, if line 1 starts with `# git-bolt-notebook-` and is not `HEADER`, return `Repair::Refused("unsupported notebook version …")`.

---

## P2-09 — Low — Relative `XDG_DATA_HOME` / `GIT_BOLT_NOTEBOOK` make the Notebook depend on the working directory

**Location:** `src/notebook.rs`, `Notebook::default_path`.

```rust
if let Some(xdg) = env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
    return Ok(PathBuf::from(xdg).join("git-bolt").join("notebook"));
```

**Failure mode:** The XDG spec says relative values must be ignored. With `XDG_DATA_HOME=.local/share`, a command run from a subdirectory and a hook run from another working directory (for example the repo top level) resolve to different Notebooks. Records fragment, and each location treats already-recorded IDs as first-seen. A Notebook path can also land inside an untrusted work tree.

**Fix:** Ignore non-absolute `XDG_DATA_HOME` and fall through to `HOME`. Reject a relative `GIT_BOLT_NOTEBOOK`, or absolutize it once against a fixed base.

---

## Minor, unrated

- If `backup_unchanged` succeeds but `rewrite` fails, each retry of `doctor --repair` leaves another full-size `.damaged-N` (up to 256 MiB each), and the message still says "nothing in it was changed" without naming the leftover backup.
- If `sync_dir` fails on a filesystem that rejects directory fsync, the fully written backup is deleted and the repair is refused.
- Orphaned `.<name>.bolt.tmp.*` files left by a SIGKILL are never reaped.

## Checked and found sound in this partition

- **Repair ordering and record preservation:** the backup or evidence witness (`BackedUp`, `ConflictEvidenceSaved`) must exist before any rewrite. Every strict-parse failure maps to a salvage cause, and salvage keeps every parseable non-conflicting record.
- **`--read-only`:** the merge path takes no lock and writes nothing in `notebook.rs`.
- **Continuity trail:** repair, partial saves, foreign writers, cache-disabled writers and crash interleavings all invalidate the trail and lead to `Recheck`, never to acceptance. This assumes `Cutoff`, `FileFingerprint` and `witness` in `cache.rs` are sound.
- **Hook inventory:** NUL framing, duplicate keys, mixed scope and stray `hook.bolt-*` keys all land in `Review` or `Partial`.
- **Terminology:** no user-facing string in this partition calls an unproved disagreement a "collision".
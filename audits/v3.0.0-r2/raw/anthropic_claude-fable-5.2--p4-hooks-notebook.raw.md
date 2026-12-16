# Audit: `git-bolt` v3.0.0-r2, partition p4-hooks-notebook

**Result: not a PASS.** I found no Critical or High defect in `src/hooks.rs` or `src/notebook.rs`, but 4 Medium and 8 Low findings.

This is a read-only review of the two files; nothing was compiled or run. `chain`, `cache`, `anchor`, `hex`, `git` and `notebook::continuity` are outside this partition, so findings that depend on their behaviour are marked **conditional**.

| ID | Severity | Summary |
|---|---|---|
| P4-01 | Medium | Stamping hooks discard `GIT_DIR` and can rewrite a different repository |
| P4-02 | Medium | `+blake3-v3-` pins are not handled anywhere in this partition (partly conditional) |
| P4-03 | Medium | `refs/heads/*` exemption lets incoming plain history bypass `bolt.missing=error` |
| P4-04 | Medium | Tag verification is string-typed and ignores anchors (partly conditional) |
| P4-05 | Low | `scan` silently skips refs that peel to a tag (conditional) |
| P4-06 | Low | Warm-cache errors are not replayed cold; exhaustion message is misleading |
| P4-07 | Low | Hook command pins a symlink-resolved, versioned binary path |
| P4-08 | Low | Global notebook lock: 10 s timeout while whole shards are rewritten |
| P4-09 | Low | `status`/`doctor` can report verification as active when it is bypassed |
| P4-10 | Low | Relative notebook path makes the notebook cwd-dependent |
| P4-11 | Low | Swapped-file check is Unix-only |
| P4-12 | Low | `check_and_record` accepts tag entries that can never be saved |

---

## P4-01 — Medium — Stamping hooks discard `GIT_DIR` and can rewrite a different repository

**Location:** `src/hooks.rs`, `run_post_commit_hook_typed`, `run_post_merge_hook_typed`, `run_post_rewrite_hook_typed`, `stamp_head`

```rust
// Intentionally scrub `GIT_DIR` via `GitRepo::open(None)` so a poisoned `GIT_DIR` env var
// cannot steer `post-commit`/`post-merge`/`post-rewrite` to the wrong repository.
let mut repo = GitRepo::open(None)?;
let head_oid = repo.rev_parse_oid("HEAD")?;
stamp_head(&mut repo, head_oid)
```

The reference-transaction hook does the opposite and honours `GIT_DIR` via `open_repo_for_hook()`.

**Failure mode:**
1. `--stamp-commits` is enabled globally.
2. The user commits with a detached git dir, e.g. `git --git-dir=/srv/a.git --work-tree=/home/u/proj/vendor/x commit` (bare-repo dotfile setups, `core.worktree`, some deploy tools).
3. Git runs `post-commit` with cwd at the work-tree root and `GIT_DIR=/srv/a.git`.
4. `GitRepo::open(None)` discards `GIT_DIR` and discovers from cwd. It finds the enclosing, unrelated repository `/home/u/proj/.git`.
5. `stamp_head` rewrites that repository's `HEAD` commit with `bolt-links`, may re-sign it, and moves its branch with `update-ref` under `GIT_BOLT_SKIP_HOOK=1`.

`post-commit` has no `head_on_remote` guard (unlike `post-merge` and `post-rewrite`), so the rewritten commit may already be published. If no enclosing repository exists, the hook just errors and stamping never happens for such repositories.

**Fix:**
- Open the stamping hooks with `open_repo_for_hook()`, the same trusted source the reference-transaction hook uses.
- Alternatively keep discovery but abort when `GIT_DIR` is set and its canonical path differs from `repo.git_dir`.
- Add `if head_on_remote(&repo, &head_hex)? { return Ok(()); }` to `run_post_commit_hook_typed`.

---

## P4-02 — Medium — `+blake3-v3-` pins are not handled anywhere in this partition

**Location:** `src/hooks.rs`, `parse_digest_bound_tag_name`, `verify_all_bolt_tags`, `inspect_revision_links_typed`, `verify_single_ref_inner`, `stamp_head`

```rust
let Some((prefix, hex_part)) = bare.rsplit_once("+blake3-") else { ... };
let dig = crate::hex::decode_lower_hex::<32>(hex_part)...          // "v3-<64hex>" → error
...
if only_digest_bound && !bare.contains("+blake3-") { continue; }   // also matches "+blake3-v3-"
let _ = verify_bolt_tag(repo, bare)?;
```

**Failure mode (definite):** a repository holds one tag `rel+blake3-v3-<64hex>`. `verify_all_bolt_tags(repo, true)` selects it, `parse_digest_bound_tag_name` fails with "invalid BLAKE3 digest in tag", and the whole run aborts. An intact repository is reported as failing.

**Failure mode (conditional on `hex::extract_blake3_pin_from_refname` and `anchor::peel_ref_with_anchors`):** no path in this file turns a `+blake3-v3-` refname into an H3 obligation.
- `inspect_revision_links_typed` takes `expected_v3` only from its argument: `let pin_dig = extract_blake3_pin_from_refname(&full_ref)?;` yields an H1 `B3Digest`.
- `verify_single_ref_inner` receives only `b3_pin: Option<B3Digest>` from the peel.
- `stamp_head` compares only `pin != b3_commit`.

So, depending on the helper, either every operation on a v3-pinned ref hard-fails, or the v3 pin is silently unenforced in `check`, `fsck`, the hook and `scan`. In the second case `stamp_head` could also move a v3-pinned branch with hooks skipped.

**Fix:**
- Add a typed `RefPin { H1(B3Digest), V3(H3Digest) }` extractor and route `V3` into `expected_v3` or a session H3 obligation in all four paths.
- In `parse_digest_bound_tag_name`, match the `+blake3-v3-` suffix first, so it is never fed to the H1 decoder.
- In `stamp_head`, refuse to stamp when the target ref carries a v3 pin that the stamped `h3` does not equal.

---

## P4-03 — Medium — `refs/heads/*` exemption lets incoming plain history bypass `bolt.missing=error`

**Location:** `src/hooks.rs`, `is_local_operational_ref` and `verify_single_ref_inner`

```rust
|| refname.starts_with("refs/heads/")
...
if !report.tip_carries_lines && !is_local_ref { ...enforce policy... }
```

The doc comment assumes these refs are updated "locally without incoming remote commits". That is false for several ordinary flows.

**Failure mode:** in a non-bare repository with `bolt.missing=error`:
- `git pull https://host/repo main` writes only `FETCH_HEAD` (no ref transaction), then fast-forwards `refs/heads/main` and `HEAD`. Both are exempt.
- `git fetch origin foo:foo` updates `refs/heads/foo` directly.
- A push into a non-bare repository (`receive.denyCurrentBranch=updateInstead`, or a non-checked-out branch) does the same.

In each case fully plain remote history lands with exit 0 and no warning. Chain verification of carrying commits still runs; only the missing-header policy is bypassed.

**Fix:** treat a `refs/heads/*` or `HEAD` update as incoming, and apply `missing_policy`, when the new tip OID appears in `FETCH_HEAD` (`notebook::read_fetch_head_oids` already exists) or when `GIT_REFLOG_ACTION` starts with `pull`, `fetch` or `push`. At minimum, emit the `Warn` path for exempt refs under `Error`.

---

## P4-04 — Medium — Tag verification is string-typed and ignores anchors

**Location:** `src/hooks.rs`, `verify_bolt_tag`, `create_bolt_tag`, `verify_all_bolt_tags`, `check_revision`, `inspect_revision_links_typed`

```rust
pub fn verify_bolt_tag(repo: &mut GitRepo, tag: &str) -> Result<B3Digest, String> {
    ...
    let report = inspect_revision_oid(repo, &full_ref, Some(&expected), true, false)?;
    report.require_verified()
}
```

**Failure mode (a) — exit code (conditional on CLI mapping in another partition):** `fsck`, `coverage`, `inspect` and `scan` all have `_typed` variants, but the tag functions do not. A pinned-tag digest mismatch (collision class) and "tag does not exist" (policy class) both come back as a plain `String`. Unless the CLI scrapes strings, a real mismatch on `git bolt tag --verify` exits with the generic code.

**Failure mode (b) — anchors:** `inspect_revision_links_typed` peels with `peel_to_commit_oid`, not `anchor::peel_ref_with_anchors`. An annotated tag whose message carries a contradictory `Bolt-Tree:` or `Bolt-Commit:` anchor is rejected by the hook, `fsck` and `scan`. The same tag passes `git bolt check <tag>`, `verify_bolt_tag` and `create_bolt_tag`'s "already exists" branch.

**Fix:**
- Add `verify_bolt_tag_typed`, `create_bolt_tag_typed` and `verify_all_bolt_tags_typed` returning `BoltError`, with `DigestMismatch` mapped to `BoltError::collision`; keep the `String` wrappers for 1.x.
- When `rev` resolves to a full refname, run `peel_ref_with_anchors` and enforce `tree_pin`/`b3_pin` exactly as `verify_single_ref_inner` does.

---

## P4-05 — Low — `scan` silently skips refs that peel to a tag (conditional)

**Location:** `src/notebook.rs`, `collect_repo_digests_in_session`

```rust
ObjKind::Tag => continue,
```

**Failure mode:** if `peel_ref_with_anchors` can ever return `ObjKind::Tag` (depth limit, or the `FETCH_HEAD` mode with the flag `false`), that ref is skipped with no error. It is not counted, not verified, and its `pin`/`tree_pin` are not checked. The hook path instead hands the same case to `session.standalone`. If the peel can never return `Tag`, this arm is dead code that would mask a future regression.

**Fix:** replace it with `return Err(BoltError::policy(format!("scan ref {safe_ref}: unresolved tag object {}", target_oid.to_hex())))`.

---

## P4-06 — Low — Warm-cache errors are not replayed cold; exhaustion message is misleading

**Location:** `src/hooks.rs`, `verify_ref_batch_oid`

```rust
check_updates(repo, updates, missing_policy, record_notebook, &mut session, |w| warnings.push(w))?;
...
Err(BoltError::policy("object store changed during verification; retry the ref update"))
```

**Failure mode:**
1. A tentative success on the `reuse = true` pass is validated with `cache.current()` and `needs_replay()`. An error on that pass returns immediately. If a stale `GBFR` checkpoint or `ClaimSet`, or a concurrent repack, can produce a contradiction or transient read error, it is reported (possibly as a collision) without a cold replay. Whether a stale checkpoint can do this depends on `cache`/`chain`.
2. If the cold pass still reports `needs_replay()`, the user is told the "object store changed" and to retry. That retry can never succeed for a deterministic unresolved detached observation.

**Fix:**
- On `Err` during the `reuse == true` iteration, `continue` to the cold pass and report only the cold result.
- After the loop, emit a distinct message when the last cause was `needs_replay()`.

---

## P4-07 — Low — Hook command pins a symlink-resolved, versioned binary path

**Location:** `src/hooks.rs`, `current_exe_str`

```rust
let canon = fs::canonicalize(&exe).unwrap_or(exe);
```

**Failure mode:**
1. `git bolt enable --global` under Homebrew, Nix or similar stores a path like `/opt/homebrew/Cellar/git-bolt/3.0.0/bin/git-bolt`.
2. A routine upgrade and cleanup removes that directory.
3. The fail-closed snippet `[ -x … ] || { …; exit 1; }` now blocks every ref update in every repository until the user removes the config by hand.

`classify_onboarding_config` also drops to `review` after any upgrade, because the expected command embeds the new path.

**Fix:** prefer the stable entry point. If a `git-bolt` found on `PATH` (or the un-canonicalised `current_exe()`) canonicalises to the same file, store that path. Fall back to the canonical path only otherwise.

---

## P4-08 — Low — Global notebook lock: 10 s timeout while whole shards are rewritten

**Location:** `src/notebook.rs`, `FileLock::acquire`, `write_validated`, `atomic_write_new_file`

```rust
for _ in 0..200 { match file.try_lock() { ... WouldBlock => sleep(50ms) ... } }
Err(format!("timed out waiting for lock {}", lock_path.display()))
```

**Failure mode:** every merge rewrites each touched shard in full (`write_validated` serialises all entries; it is not an append) under one global lock. With a multi-million-entry default notebook and a large `git bolt scan` or `fetch --jobs` / `submodule update --jobs`, a concurrent reference-transaction hook in any repository waits 10 s and then rejects the ref update with a policy error. Nothing is wrong with the objects.

Separately, `atomic_write_new_file` syncs the temp file but never the parent directory after `rename`. A power loss can revert a shard while other state (continuity trail, published `GBFR` mark) may already be ahead.

**Fix:**
- In hook context, wait much longer than 10 s, or block on `lock()`.
- On Unix, `File::open(parent)?.sync_all()` after the rename.

---

## P4-09 — Low — `status`/`doctor` can report verification as active when it is bypassed

**Location:** `src/hooks.rs`, `hook_disabled`, `diagnose`, `status_report`, `classify_onboarding_config`

**Failure mode:**
- With `GIT_BOLT_SKIP_HOOK=1` exported in the user's shell, every hook returns `Ok(())` silently. `doctor` still prints `PASS hooks: read-only verification mode`, and `status` prints "read-only (reference-transaction + local notebook…)". Only `GIT_BOLT_NO_NOTEBOOK` is reported.
- The "+ local notebook" text is printed for `verify` mode even when `bolt.notebook` is unset or `false`. Only `status --json` reports the real value.

**Fix:** in `diagnose`, push `WARN hooks.skipped` when `env_flag_enabled("GIT_BOLT_SKIP_HOOK")`. Derive the notebook wording from `bolt_notebook_enabled`.

---

## P4-10 — Low — Relative notebook path makes the notebook cwd-dependent

**Location:** `src/notebook.rs`, `Notebook::default_path`

**Failure mode:** `GIT_BOLT_NOTEBOOK`, `XDG_DATA_HOME` and `HOME` are accepted as-is. A relative value resolves against the hook's cwd, which is the work-tree root for some operations and the git dir for bare repositories. Observations are then spread over several notebooks, cross-repository collision comparison is silently lost, and notebook directories are created inside work trees. The XDG specification requires relative values to be ignored.

**Fix:** ignore a relative `XDG_DATA_HOME`. Reject a relative `GIT_BOLT_NOTEBOOK` or `HOME` with an error, or absolutise it once and store that.

---

## P4-11 — Low — Swapped-file check is Unix-only

**Location:** `src/notebook.rs`, `open_bounded_regular_file_opt`

The post-open `dev`/`ino` comparison is under `#[cfg(unix)]`. On Windows a path swapped between `symlink_metadata` and `File::open` is followed to another regular file. This affects `FETCH_HEAD`, policy, lockfile and notebook reads.

**Fix:** on Windows, open with `FILE_FLAG_OPEN_REPARSE_POINT` and reject reparse points on the opened handle.

---

## P4-12 — Low — `check_and_record` accepts tag entries that can never be saved

**Location:** `src/notebook.rs`, `Notebook::check_and_record`, `validate_serializable`

The public `check_and_record(ObjKind::Tag, …)` inserts an entry. `validate_serializable` then fails every later `save` with "notebook v1 does not support tag entries", and `parse` rejects `tag` rows. `merge_iter` already skips tags.

**Fix:** have `check_and_record` skip or reject `ObjKind::Tag` the same way.

---

## Cross-partition items to confirm

I could not verify these from this partition:

1. **Shared session shallow flag.** `scan_repo_to_path_in_session` takes both `allow_shallow` and a pre-built `VerifySession` with its own shallow flag, and never cross-checks them. Confirm that `verify_tags_then_scan` cannot pass a shallow-permitting session with `allow_shallow = false`.
2. **Shared session plain digests.** Confirm that the session memo is keyed on `compute_plain_digest`. If the tag phase runs with `false`, the scan phase (`true`) could reuse memoised commits and omit their digests from `iter_computed_digests()`, so they would never reach the Notebook.
3. **Read-only merges and continuity.** `merge_and_save_locked_typed(read_only = true)` never enters `continuity::append`. Confirm that a rolled-back or truncated shard is still detected in read-only mode.
4. **Hook stdin limit.** Confirm that `MAX_HOOK_STDIN_BYTES` (`MAX_METADATA_OBJECT_BYTES`) is large enough for mirror-size transactions (roughly 120–170 bytes per ref).
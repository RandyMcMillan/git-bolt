# Audit of `p2-index-cli-and-hooks` (`src/main.rs`, `src/hooks/events.rs`, `src/hooks/inspect.rs`)

**Result: not a PASS.** I found 10 concrete defects (4 Medium, 6 Low) and no Critical or High. Nothing in these three files can forge an exit-4 `CollisionProof`. I reviewed by reading only; nothing was compiled or run. Findings that depend on code outside this partition say so.

---

## P2-01 — Medium — `git bolt fetch` can leave unverified refs live with the hook suppressed

**Location:** `src/main.rs`, `cmd_fetch`
```rust
.env("GIT_BOLT_SKIP_HOOK", "1") ... .status()...?;
repo.refresh_state().map_err(BoltError::policy)?;      // early return
match verify_tags_then_scan(&mut repo, &path, verify_sig, true, read_only) {
```

**Failure mode:**
1. Stock `git fetch` runs with git-bolt's `reference-transaction` hook disabled, so refs, `FETCH_HEAD` and `shallow` are already updated.
2. If `refresh_state()` fails (unreadable or locked `shallow`, a failed helper subprocess), `?` returns exit 1 before verification and before `snapshot.restore`.
3. The fetched refs stay in place, never checked by the hook or the CLI. The comment above ("no post-fetch error can bypass verification or rollback") is false for this line.
4. The same outcome follows a SIGINT, OOM kill or panic during the long scan, because the snapshot exists only in memory.

**Fix:**
- Run everything after the fetch in one fallible block: `let res = repo.refresh_state().map_err(BoltError::policy).and_then(|()| verify_tags_then_scan(...));` and call `snapshot.restore` on any `Err`.
- For process death, write the snapshot to `<git-dir>/bolt-fetch-pending` before spawning `git fetch` and remove it after verify or rollback. Have later `git bolt` commands and the hook refuse or replay while it exists.

---

## P2-02 — Medium — `git bolt fetch` drops checks the suppressed hook would have enforced

**Location:** `src/main.rs`, `cmd_fetch` and `verify_tags_then_scan`
```rust
// ... `verify_tags_then_scan` below is the single authority ...
let tags = verify_all_anchor_tags_in_session(repo, TagFilter::Anchored, opts, &mut session, Some(&sink))?;
let scan = scan_repo_to_path_in_session(repo, notebook_path, allow_shallow, read_only, session)?;
```

**Failure mode:**
- The hook path (`verify_single_ref_located`) enforces `bolt.missing` and per-ref `+blake3-` pins on every updated ref.
- The replacement never loads `bolt.missing`, and no policy is passed into the scan.
- With `bolt.missing=error`, plain `git fetch` rejects a plain remote tip, but `git bolt fetch` prints `OK` and exits 0.
- Pinned non-tag refs (for example `refs/remotes/origin/rel+blake3-<hex>`) are not covered by the tag pass. Whether the scan covers them depends on `notebook.rs`, which I could not see.

**Fix:** After the fetch, diff `snapshot.refs` against the current refs (already computed in `restore`). Run each changed ref through `verify_single_ref_located` with `load_missing_policy(repo)` in the shared session. Treat any error as a verification failure that triggers rollback.

---

## P2-03 — Medium — Rollback is all-or-nothing and cannot represent non-UTF-8 refnames

**Location:** `src/main.rs`, `FetchSnapshot`
```rust
refs: BTreeMap<String, GitOid>,
delete_script.extend_from_slice(format!("delete {name}\0{}\0", cur_oid.to_hex()).as_bytes());
let refs_res = run_update_ref(&delete_script).and_then(|()| run_update_ref(&upsert_script));
```

**Failure mode:**
1. A malicious remote serves the bad object plus a ref whose name is not valid UTF-8 (legal on Linux).
2. Verification fails and `restore` runs.
3. A `String` name cannot round-trip those bytes. Depending on how `for_each_direct_ref_oid` handles them, the listing errors, the name is lossy, or the ref is skipped.
4. If the listing errors or the name is lossy, the whole rollback fails and every fetched ref stays; if the ref is skipped, the rollback reports success while that ref stays.
5. Independently, each script is a single `update-ref --stdin` transaction, so one compare-and-swap miss from a concurrent ref update aborts rollback of all refs.

Related scope gaps in the same function:
- Symbolic refs are not captured (direct refs only), so a fetch-created `refs/remotes/<r>/HEAD` is left dangling while the message says refs "were restored".
- The `FETCH_HEAD` provenance test applies only to `is_local_work_ref`. A concurrent local `git tag` or `git notes add` is deleted or reverted. `events.rs` treats `refs/notes/`, `refs/rewritten/` and `refs/jj/` as local, but `main.rs` does not.

**Fix:**
- Carry refnames as `Vec<u8>` end to end and build scripts from bytes.
- On transaction failure, fall back to one transaction per ref and list exactly which refs were not restored.
- Snapshot symrefs too.
- Apply the "post-fetch value is in `FETCH_HEAD`, or the ref was pruned" test to all refs, and report the rest instead of overwriting them.

---

## P2-04 — Medium — `bolt.missing=error` is bypassed for incoming commits landing on `refs/heads/*`

**Location:** `src/hooks/events.rs`, `is_local_operational_ref` and `verify_single_ref_located`
```rust
|| refname.starts_with("refs/heads/")
...
if !report.tip_carries_lines() && !is_local_ref {
```

**Failure mode:** The doc comment assumes these refs are updated "without incoming remote commits". That is false in three cases:
- `git pull <url> <branch>` writes only `FETCH_HEAD` (no ref transaction), then fast-forwards `refs/heads/main` and `HEAD`, both exempt.
- `git fetch <remote> x:refs/heads/x`.
- A push into a non-bare repository.

Plain remote history is accepted with no warning or error. Digest checks still run; only the missing-header policy is skipped.

**Fix:** Do not apply the exemption when the new tip is listed in `FETCH_HEAD` (`parse_fetch_head_oids` already exists) or when the hook runs under receive-pack (`GIT_PUSH_OPTION_COUNT` or quarantine environment present).

---

## P2-05 — Low — `fsck` / `verify history --all-refs` does not exempt the index ref

**Location:** `src/hooks/inspect.rs`, `fsck_repo`
```rust
for (refname, oid) in &refs {
    let carries = match verify_single_ref_located(repo, &ctx, refname, oid, missing_policy, ...
```

**Failure mode:** `check_updates` and `coverage_report` both skip `crate::index::is_index_ref`, but `fsck_repo` does not. After `git bolt index update`, `refs/bolt/index` is a plain commit on a non-operational ref. With `bolt.missing=error`, `git bolt fsck` fails with exit 1; with `warn`, it prints a spurious warning. This holds unless `refs_with_detached_head` filters the ref itself, which I could not see.

**Fix:** Add `if crate::index::is_index_ref(refname) { continue; }` at the top of the loop.

---

## P2-06 — Low — `stamp_head` replaces a branch symref with a direct ref

**Location:** `src/hooks/events.rs`, `stamp_head`
```rust
let target_ref = repo.head_symref()...unwrap_or_else(|| "HEAD".to_owned());
.args(["update-ref", "--no-deref", "-m", ..., &target_ref, &new_oid.to_hex(), &head_oid.to_hex()])
```

**Failure mode:** With `HEAD -> refs/heads/alias -> refs/heads/main`, Git checks the old value through the symref and then overwrites `refs/heads/alias` itself. The alias becomes a regular branch at the stamped commit and `main` keeps the unstamped one. The refname-pin check also reads the alias name, not the ref actually holding the commit.

**Fix:** Resolve to the final ref (`rev-parse --symbolic-full-name HEAD`) for both the pin check and the update. Use `--no-deref` only for a detached `HEAD`.

---

## P2-07 — Low — `doctor` collapses every failure to exit 1

**Location:** `src/main.rs`, `cmd_doctor`
```rust
if report.ok { Ok(()) } else { Err(BoltError::policy("doctor found one or more problems above")) }
```
The `--json` and `--repair` branches do the same.

**Failure mode:** A Notebook file that does not load is exit-3 (`OwnFiles`) everywhere else, and a Git ID under two records is exit-2 (`TwoRecords`). `doctor` reports both as exit 1, contradicting the exit-code table printed by `USAGE`.

**Fix:** Have the doctor reports carry the worst `FailureKind` (or a `BoltError`) and return it. Keep `policy` only for environment or setup problems.

---

## P2-08 — Low — Hook loses typed classification and evidence in some paths

**Location:** `src/hooks/events.rs`
```rust
let (kind, raw) = repo.read_object_oid(&head_oid).map_err(|e| BoltError::policy(e.message))?;   // run_post_merge_hook
if let Some(path) = &nb_path && err.kind() == FailureKind::StatedDigest {                         // verify_ref_batch
```

**Failure mode:**
- In post-merge, a typed read failure (for example a detector refusal) is flattened to a policy error, exit 1. Other call sites use `BoltError::from(e)`.
- With `bolt.notebook` disabled, a rejected `StatedDigest` update captures no evidence and skips the watched-ID check. CLI paths capture through `EvidenceSink::default_for_cli` regardless. The rejected objects become unreachable and are eventually pruned.

**Fix:** Use `BoltError::from(e)` in post-merge. In the hook, fall back to `EvidenceSink::default_for_cli(false)` when `nb_path` is `None`.

---

## P2-09 — Low — `--json` output is unreliable as a machine contract

**Location:** `src/main.rs`, `cmd_verify_history`
```rust
let _ = writeln!(std::io::stdout(), "{}", format_inspection_json(&report, links.as_ref()));
status_res?;
```

**Failure mode:**
- A failed stdout write (disk full, closed pipe) is ignored and the command can still exit 0 with no or truncated JSON.
- `--strict`, `--strict-v3` and `--verify-submodules` failures happen after the JSON is emitted, so the JSON carries no trace of the reason for exit 1.

**Fix:** Evaluate all strict checks first and include a `"result"`/`"error"` field in the JSON. Propagate the write error as a non-zero exit.

---

## P2-10 — Low — `println!`/`eprintln!` panics produce exit 101

**Location:** all three files, for example `print_warning` in `events.rs`, called at the end of `verify_ref_batch` after the Notebook merge and `cache.publish`.

**Failure mode:** A closed stdout or stderr makes the macro panic. The process exits 101, outside the 0–4 contract. In the `prepared` hook this aborts a ref transaction whose observations are already recorded.

**Fix:** Route output through a helper that uses `writeln!` and maps errors to a `BoltError`, or ignores them for advisory text. Print warnings before persisting.

---

## Needs confirmation in other partitions

These are suspicious from here but depend on code I could not see:

- **`+blake3-v3-` refname pins.** No path in these files carries an H3 ref pin. `peel_ref_with_anchors` returns only an H1 pin, and `stamp_head` compares the pin only against `b3_commit` (H1). Confirm that `extract_blake3_pin_from_refname` and `peel_ref_with_anchors` either enforce or reject `+blake3-v3-` names. They must not ignore them, and must not return them as an untyped `[u8; 32]`.
- **Two failure predicates.** `inspect_revision_links` gates the Bolt-Tree and `--expect blake3-v3:` checks on `!status.is_failure()`. The pin check and the CLI use `failure_message()`. If these ever disagree for a variant such as `Unsupported`, those checks are skipped with exit 0. Use one predicate.
- **`git bolt policy --missing <raw>`.** The value reaches `set_missing_policy` unparsed and without the leading-`-` guard, unlike `enable`. Confirm that the callee validates it.
- **`memo.into_hook() == None`.** This branch of `verify_ref_batch` saves to the Notebook with no `cache.current()` check for a concurrent store edit. Confirm it is unreachable when a concurrent edit matters.
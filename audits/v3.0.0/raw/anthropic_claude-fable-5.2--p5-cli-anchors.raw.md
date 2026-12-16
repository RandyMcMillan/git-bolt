# Audit of `git-bolt` v3.0.0, partition p5-cli-anchors (`src/main.rs`, `src/anchor.rs`, `src/error.rs`)

**Verdict: not a pass.** I found 11 defects by reading these three files only; nothing was compiled or run. `chain.rs`, `hooks.rs`, `git.rs`, `hex.rs`, `notebook.rs` and `pins.rs` were not in the partition. P5-02 is the one finding whose severity depends on unseen code; further open questions are listed at the end.

---

## P5-01 — High — Fetch rollback skips `refs/heads/*` yet reports "Pre-fetch refs were restored"

**Location:** `src/main.rs`, `FetchSnapshot::restore`, `is_local_work_ref`, `cmd_fetch`

```rust
for name in self.refs.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
    if is_local_work_ref(name) {
        continue;
    }
```
```rust
Ok(()) => "Pre-fetch refs were restored; run `git gc --prune=now --no-cruft` to purge dangling fetched objects.".to_owned(),
```

**Failure mode:**
1. Use a mirror or bare repository (`remote.origin.fetch = +refs/*:refs/*`), or run `git bolt fetch origin feature:feature`, or pass `-u` / `--update-head-ok`. In each case the fetch writes directly to `refs/heads/*`.
2. The remote serves an object that fails verification (Notebook contradiction or anchor mismatch, exit 2).
3. `restore` skips every `refs/heads/*`, `refs/stash` and `refs/bisect/*` entry. The script may be empty, in which case `refs_res = Ok(())`.
4. The user is told refs were restored and to run `git gc`. The branches still point at the rejected objects, so gc purges nothing and a mirror keeps serving them.

**Fix:**
- Do not skip work refs in bare repositories.
- In non-bare repositories, restore any work ref that is not the checked-out branch. The `update <ref> <old> <cur>` form already carries an expected-old guard, so a concurrent local commit makes the transaction fail rather than be clobbered.
- If any changed ref is intentionally left alone, list it and replace the "restored" note with a WARNING.

---

## P5-02 — Medium (High if `verify_commit_chain_oid` can return a mismatch as a status) — Bolt-Commit equality enforced only by `debug_assert_eq!`; `report.status` ignored

**Location:** `src/anchor.rs`, `verify_anchor_tag_oid` and `create_anchor_tag_typed`; `src/main.rs`, `cmd_id`

```rust
let report = verify_commit_chain_oid(repo, &ctx, &commit_oid, anchors.commit.as_ref(), opts.allow_shallow, anchors.commit.is_some())?;
if require_carrying { let _ = report.require_verified()?; }
...
let dig = report.digest.ok_or_else(|| ...)?;
debug_assert_eq!(dig, exp_commit);
(Some(dig), dig)
```
```rust
let report = verify_commit_chain_oid(repo, &ctx, &commit_oid, None, opts.allow_shallow, true)?;   // create
let report = verify_commit_chain_oid(&mut repo, &ctx, &commit_oid, None, true, true)?;            // cmd_id
```

**Failure mode:**
- In release builds nothing in this file compares the computed digest with the signed `Bolt-Commit:` or `+blake3-` value. The check is delegated entirely to the callee.
- `CommitmentStatus::DigestMismatch { message }` exists as a non-`Err` status, and `main.rs` checks it explicitly after `inspect_revision_links_typed`. None of the three call sites above look at `report.status`.
- If any path in `chain.rs` returns `Ok(report)` with a mismatch status, the consequences are:
  - a non-strict `verify tag`, `tag --verify`, `verify` or `fetch` prints `OK` with exit 0;
  - `git bolt tag` signs an anchor over a contradicted history;
  - `git bolt id` prints a digest with exit 0.
- In debug builds the same condition panics with exit 101 instead of exit 2.

**Fix:**
- Replace the assert with a hard check: `if dig != exp_commit { return Err(BoltError::collision(...)) }`.
- At all three sites, map `report.status` the way `check_commitment_status` does: `DigestMismatch` → collision, any other failure → policy.

---

## P5-03 — Medium — `TagFilter::Anchored` pre-filter hard-fails on unanchored tags that do not parse

**Location:** `src/anchor.rs`, `verify_all_anchor_tags_filtered` and `parse_anchor_tag_object`

```rust
let has_body_anchor = kind == ObjKind::Tag && {
    let p = parse_anchor_tag_object(&raw)?;
    p.tree_digest.is_some() || p.commit_digest.is_some()
};
```
```rust
let name = std::str::from_utf8(name_bytes).map_err(|_| "malformed tag object: `tag ` header is not valid UTF-8".to_string())?;
```

**Failure mode:**
1. A remote publishes one ordinary annotated tag with a non-UTF-8 name (legal in Git, e.g. Latin-1). It has no Bolt trailers and no `+blake3-` suffix.
2. `git bolt verify` and `git bolt fetch` call `verify_tags_then_scan` with `TagFilter::Anchored`.
3. The `?` aborts the whole batch with exit 1 before the "is it anchored at all?" decision is made.
4. `git bolt fetch` then rolls back every fetched ref. This repeats on every fetch.

This is a false failure on an intact tag that makes no BLAKE3 claim. The code comment on `for_update` says ordinary tags are meant to pass.

**Fix:** decide anchoredness without the header parse. Scan `signed_tag_body` for `Bolt-Tree:` / `Bolt-Commit:` lines first. Only when a trailer or name pin is present, run the strict header parse and fail closed. Otherwise `continue`.

---

## P5-04 — Medium — Hook path skips the §6.1 rename check for name-pinned tags; hook and `verify` disagree

**Location:** `src/anchor.rs`, `TagAnchors::for_update` versus `TagAnchors::resolve`

```rust
let anchored = tag.tree_digest.is_some() || tag.commit_digest.is_some();
Self::combine(bare, name_commit, anchored.then_some(tag))
```

**Failure mode:**
1. Take a publisher-signed tag object whose header reads `tag v1.0` and whose body has no trailers.
2. Publish it under `refs/tags/v2.0+blake3-<H1 of that commit>`.
3. The hook calls `combine(.., Some(pin), None)`. The inner-name comparison never runs, and the pin matches the commit, so the update is admitted.
4. `git bolt verify` goes through `resolve`, which always passes `Some(parsed)` for an annotated tag, and rejects the same ref with "tag rename mismatch".

So the transaction hook accepts a renamed signed tag carrying an anchor. Every later `verify` or `fetch` then fails with exit 1.

**Fix:** `let anchored = name_commit.is_some() || tag.tree_digest.is_some() || tag.commit_digest.is_some();`

---

## P5-05 — Medium — `--json` output is printed before the gates, and one fallible gate runs only in human mode

**Location:** `src/main.rs`, `cmd_verify_history`

```rust
if json { println!("{}", format_inspection_json(&report, links.as_ref())); }
check_commitment_status(&report.status)?;
... strict / strict_v3 / submodule gates ...
if !json {
    println!("{}", format_inspection_human(target, &report, links.as_ref())?);
```

**Failure mode:**
- The JSON document is complete on stdout before the strict gates run: partial v3 coverage, "lacks one complete, verified v3 stamp", `require_verified`, unverified submodule gitlinks. A consumer parsing stdout sees no trace of the failure that produced exit 1.
- `format_inspection_human(...)?` can return `Err`, but it is called only without `--json`. Any state that makes it fail gives exit 1 in human mode and exit 0 with `--json` for the same repository.

**Fix:** compute one final outcome first (status, strict gates, and whatever validation `format_inspection_human` performs). Embed that outcome and the exit class in the JSON. Print afterwards in both modes.

---

## P5-06 — Low — `resolve_tag_ref` classifies by scraping stderr; a silent git failure becomes "tag absent"

**Location:** `src/anchor.rs`, `resolve_tag_ref`, used by `tag_has_bolt_anchor`, create and verify

```rust
if !stderr.is_empty() && !stderr.contains("not a valid ref") { return Err(...); }
return Ok(None);
```

**Failure mode:**
- If `git show-ref` dies with empty stderr (signal, OOM, spawn wrapper), the result is `Ok(None)`. `tag_has_bolt_anchor` then returns `Ok(false)`, meaning "not anchored", which is fail-open for any caller using it to decide whether to verify.
- If `repo.cmd()` does not force `LC_ALL=C` (not visible here), a localized Git turns every missing tag into a hard error.

**Fix:** do not parse the message. Use `git for-each-ref --format=%(objectname) refs/tags/<name>` with an exact-match check, where empty output and exit 0 means absent. Treat every non-zero exit as `Err`.

---

## P5-07 — Low — `--personal` silently drops the local policy layer when the repository cannot be opened

**Location:** `src/main.rs`, `PinCliArgs::load_policy` and `repo_worktree_root`

```rust
if let Ok(repo) = GitRepo::open(None) {
    push_if_present(&repo.git_dir.join("bolt").join("policy"), "local-personal")?;
}
```

**Failure mode:** in a CI container with a `safe.directory` ownership error, or with any transient git failure, `open` fails. The `local-personal` layer is omitted, `repo_worktree_root()` falls back to `.`, and `verify pins --personal` proceeds under a weaker policy with no diagnostic.

**Fix:** when `--personal` is set, propagate the `GitRepo::open` error. If running outside a repository is meant to be supported, distinguish a positive "not a git repository" result and print a notice.

---

## P5-08 — Low — Shallow-mutating fetch flags are forwarded, but `.git/shallow` is not rolled back

**Location:** `src/main.rs`, `is_forbidden_fetch_arg` and `FetchSnapshot`

**Failure mode:**
1. Run `git bolt fetch --depth=1` (or `--deepen`, `--shallow-since`, `--shallow-exclude`, `--update-shallow`) on a full clone.
2. Verification fails and refs are restored.
3. The new grafts in `.git/shallow` remain. Later default verifications use `allow_shallow = true` and stop at the graft, and `git bolt tag` starts refusing to run.

**Fix:** either add these flags to `FORBIDDEN_LONG`, or snapshot and restore `shallow` alongside `FETCH_HEAD`.

Related: `fs::write(&fh, ..)` in `restore` is non-atomic and follows a symlink swapped in after `checked_fetch_head_path`. Write to a temp file in `git_dir` and rename.

---

## P5-09 — Low — `git bolt verify` exits 0 when workflows exist but `.bolt/` is absent

**Location:** `src/main.rs`, `cmd_verify_all`

```rust
if !configured {
    if wf_files.is_empty() { "0 pin files".to_owned() } else { "pins not configured (no .bolt/policy or .bolt/pins.lock)".to_owned() }
```

**Failure mode:** a pull request deletes `.bolt/policy` and `.bolt/pins.lock` and repoints a workflow SHA. The gate prints `git-bolt verify: OK (...; pins not configured ...)` and exits 0. A PR that can delete `.bolt/` can also edit it, so this adds little attacker power. The issue is that the downgrade is silent.

**Fix:** add `--require-pins` (or make it the default when `GITHUB_ACTIONS` is set) so that workflows containing SHA pins with no configuration exit 1.

---

## P5-10 — Low — `--unsigned` breaks the documented "Git 2.0+" claim

**Location:** `src/anchor.rs`, `create_anchor_tag_typed`: `args.push("--no-sign")`

**Failure mode:** I recall `git tag --no-sign` arriving in Git 2.23 (worth confirming). On older Git, `git bolt tag --unsigned` fails with an unknown-option error.

**Fix:** for the unsigned case pass `-c tag.gpgSign=false` together with `-a`, or correct the documented minimum version.

---

## P5-11 — Low — `git bolt tag --verify` prints an unlabeled digest

**Location:** `src/main.rs`, `cmd_tag`, `TagMode::VerifyOne`

```rust
println!("OK {} ({}{sig_note})", v.tag, to_hex(&v.digest));
```

**Failure mode:** for a tag carrying only `Bolt-Tree:`, `v.digest` is the tree digest. It is printed with no scope label, so it reads as a commit digest. `verify tag` already uses `displayed_scope()`.

**Fix:** print `{scope}:blake3:{hex}` here too.

---

## Open questions that need the other partitions

These are visible risk patterns in this partition that I could not resolve without the other files. I have not counted them as findings.

1. **v3 contradictions and exit 2.** `cmd_verify_history` and `cmd_id --v3` derive the exit code only from `report.status`. `links.status()` is consulted only for `Partial`. Confirm that `inspect_revision_links_typed` folds every `bolt-links` contradiction into `CommitmentStatus::DigestMismatch` or returns `Err`. Otherwise a contradicted v3 record exits 0 without `--strict-v3` and exits 1 with it.
2. **`--strict-v3` implies legacy `strict`.** It forces `report.require_verified()` on the H1 report. If a commit carrying only `bolt-links blake3-v3` is "plain" to the legacy report, `--strict-v3` can never succeed on canonical v3 output.
3. **Fetches that update only `FETCH_HEAD`.** `git bolt fetch <url> <ref>` updates no ref. If `scan_repo_to_path_typed` walks refs only, the command prints `OK` having verified nothing that was fetched.
4. **`+blake3-v3-<hex>` refname pins.** `anchor.rs` only handles `Option<B3Digest>` (H1) from `extract_blake3_pin_from_refname`. Confirm that function neither returns `Err` for the v3 form (which would abort the Anchored batch) nor returns the bytes as an H1 pin.
5. **`cmd_policy` passes `--missing` unvalidated** to `set_missing_policy`, whereas `enable` runs `MissingPolicy::parse` first. Confirm the callee rejects unknown values.
6. **`AnchorTagOptions.allow_shallow = true`** (library only). Confirm it cannot yield a `Bolt-Commit:` computed over a grafted history.
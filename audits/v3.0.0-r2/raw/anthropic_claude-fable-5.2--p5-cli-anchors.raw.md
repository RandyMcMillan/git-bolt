# Audit of `git-bolt` v3.0.0-r2, partition p5-cli-anchors: 11 concrete defects (5 Medium, 6 Low), no Critical/High

**Scope:** `src/lib.rs`, `src/main.rs`, `src/anchor.rs`, `src/error.rs`, reviewed by reading only; nothing was compiled or run. `hooks.rs`, `chain.rs`, `git.rs`, `notebook.rs`, `pins.rs` and `hex.rs` are outside this partition, so items that depend on them are listed separately at the end as unconfirmed.

**Result:** not a PASS. The Medium findings are in the `git bolt fetch` rollback path, the pin-skip exit code, and `--json` output. `lib.rs` and `error.rs` have no findings of their own.

---

## Medium

### P5-01 — Medium — `git bolt fetch` leaves unverified refs in place if interrupted

**Location:** `src/main.rs`, `cmd_fetch`

```rust
let status = scrubbed_git_cmd(&real_git, None)...args(["fetch", "--no-recurse-submodules"]).args(&git_args).status()...;
match verify_tags_then_scan(&mut repo, &path, verify_sig, true, read_only) {
    Err(mut err) => { let rollback_note = match snapshot.restore(&repo) { ...
```

**Failure mode:**
1. `git fetch` commits the ref updates.
2. Verification starts; the snapshot exists only in process memory.
3. The process dies before `restore` runs: Ctrl-C during a long scan, OOM kill (see P5-09), a panic (`eprintln!` on a closed stderr, any `expect`), or power loss.
4. The fetched refs and `FETCH_HEAD` stay, never verified and never rolled back. No later command knows a verification is pending.

**Fix:**
- Before spawning `git fetch`, write the snapshot (refs, `FETCH_HEAD`, `shallow`) to a fsynced journal such as `$GIT_DIR/bolt/fetch-pending`.
- Delete it only after verification succeeds or `restore` succeeds.
- At the start of every `git-bolt` command and hook, replay a stale journal or refuse with exit 1.
- Wrap the verify step in `catch_unwind` so panics also roll back.

### P5-02 — Medium — Rollback is one all-or-nothing transaction that a remote can make fail

**Location:** `src/main.rs`, `FetchSnapshot::restore`

```rust
script.extend_from_slice(format!("create {name}\0{}\0", old_oid.to_hex()).as_bytes());
...
script.extend_from_slice(format!("delete {name}\0{}\0", cur_oid.to_hex()).as_bytes());
...
.args(["update-ref", "--stdin", "-z", "--no-deref"])
...
let _ = stdin.write_all(&script);
```

**Failure mode (remote-triggerable when `fetch.prune=true` or `-p` is used):**
1. The remote deletes branch `rel` and creates `rel/x` pointing at a contradicting object.
2. Fetch prunes `refs/remotes/origin/rel`, then creates `refs/remotes/origin/rel/x`.
3. Verification fails. The rollback script contains both `create …/rel` and `delete …/rel/x`.
4. Git rejects a transaction touching both `X` and `X/Y` ("cannot process … at the same time"). This is from my memory of Git's ref code, not tested here.
5. The whole transaction aborts, so no ref is restored, including unrelated poisoned ones. Only a WARNING is appended.

The same total failure occurs if any single ref moved concurrently (old-value mismatch). A failed stdin write is also discarded.

**Fix:**
- Run deletions in a first transaction and creates/updates in a second, as `git fetch` does with prune.
- On transaction failure, fall back to per-ref restore and report exactly which refs remain.
- Propagate the `write_all` error.

### P5-03 — Medium — Rollback reverts or deletes concurrent ref updates that the fetch did not make

**Location:** `src/main.rs`, `is_local_work_ref` and `FetchSnapshot::restore`

```rust
fn is_local_work_ref(name: &str) -> bool {
    name.starts_with("refs/heads/") || name == "refs/stash" || name.starts_with("refs/bisect/")
}
...
if is_local_work_ref(name) && !repo.is_bare && !cur.is_some_and(|oid| post_fetch_oids.contains(oid)) {
```

**Failure mode:**
- **Non-bare repo:** while `git bolt fetch` runs, another terminal runs `git tag v2`, `git notes add`, or `git replace`. Verification fails. The new ref is not in the "work ref" list, so the script emits `delete refs/tags/v2 <cur>` and the user's tag or note ref is silently removed.
- **Bare repo:** every ref is restored, so a concurrent push to `refs/heads/*` is reverted.

In both cases the message claims "Pre-fetch refs were restored".

**Fix:** apply the `FETCH_HEAD` attribution test to every namespace and to bare repos. Roll back a ref only if its current OID is in `post_fetch_oids` or it was pruned. Report all other changed refs as "changed concurrently, not touched".

### P5-04 — Medium — `git bolt verify` exits 0 when pin configuration is absent but workflows exist

**Location:** `src/main.rs`, `cmd_verify_all`

```rust
let configured = !layers.is_empty() || locks.is_some() || pin_args.opts.unlisted_override.is_some() || pin_args.personal;
if !configured {
    if wf_files.is_empty() { "0 pin files".to_owned() } else { "pins not configured (no .bolt/policy or .bolt/pins.lock)".to_owned() }
```

**Failure mode:**
1. A pull request deletes `.bolt/policy` and `.bolt/pins.lock` and repoints a workflow SHA pin.
2. CI runs `git bolt verify`.
3. Output is `git-bolt verify: OK (…; pins not configured …)` with exit 0.

Explicit `--full-history`, `--map`, `--github-base` and `--allow-custom-remotes` are also silently ignored on this branch. This may be intentional for repos that never adopted pins, but it contradicts the stated property that `.bolt/` changes cannot silently bypass verification.

**Fix:** when workflow files exist and no policy or lockfile is found, return `BoltError::policy` (exit 1) unless `--skip-pins` is passed. Treat any explicit pin flag as "configured".

### P5-05 — Medium — `--json` is printed before the strict gates run

**Location:** `src/main.rs`, `cmd_verify_history`

```rust
if json { println!("{}", format_inspection_json(&report, links.as_ref())); }
check_commitment_status(&report.status)?;
if strict && links.as_ref().is_some_and(|l| l.status() == LinkStatus::Partial) { return Err(...) }
if strict_v3 && !links.as_ref().is_some_and(|l| l.verified()) { return Err(...) }
```

**Failure mode:** `git bolt check --json --strict-v3` (or `--strict --verify-submodules`) on a commit that fails only a strict gate. Stdout already holds a complete JSON document with no failure indication; the process then exits 1 with the reason on stderr only. A consumer that parses stdout sees success. Conversely, if `inspect_revision_links_typed` itself errors, no JSON is emitted at all.

**Fix:** evaluate all strict gates first into an `Option<BoltError>`. Emit JSON once, with `ok`, `exit_code` and `error` fields, then return. Emit a JSON error object on early failures.

---

## Low

### P5-06 — Low — `shallow` is restored unconditionally and without Git's lock

**Location:** `src/main.rs`, `FetchSnapshot::restore` and `restore_optional_git_file`

```rust
let sh_res = restore_optional_git_file(&repo.common_dir.join("shallow"), "shallow", self.shallow.as_deref());
refs_res.and(fh_res).and(sh_res)?;
```

**Failure mode:**
1. A `--depth` or `--deepen` fetch is rejected.
2. Ref rollback fails (P5-02) or some work refs are deliberately left in place.
3. `shallow` is still rewritten to its pre-fetch content.
4. The remaining refs point at new shallow commits whose graft entries were just removed. Parents are missing and later Git commands report corruption.

The rename also bypasses `shallow.lock`, racing concurrent Git processes.

**Fix:** restore `shallow` only when `refs_res.is_ok() && unrestored_work_refs.is_empty()`. Write via `shallow.lock` (`create_new`, then rename).

### P5-07 — Low — Rollback attribution and coverage gaps

**Location:** `src/main.rs`, `is_forbidden_fetch_arg` and `FetchSnapshot::restore`

```rust
let post_fetch_oids: BTreeSet<GitOid> = read_optional_git_file(...).ok().flatten()...unwrap_or_default();
```

**Failure mode:**
- `git bolt fetch --no-write-fetch-head -u origin main:main` (or `--dry-run` variants): `FETCH_HEAD` is stale, so a rejected update to a local branch is classified as "changed for another reason" and left in place.
- A read error on `FETCH_HEAD` is swallowed, with the same effect.
- `--set-upstream` config writes are not rolled back.
- A `refs/remotes/<r>/HEAD` symref created by newer Git is probably not rolled back either, assuming `for_each_direct_ref_oid` excludes symrefs (not confirmed).

**Fix:** add `--no-write-fetch-head`, `--write-fetch-head`, `--dry-run` and `--set-upstream` to `FORBIDDEN_LONG`. Propagate the `FETCH_HEAD` read error. Snapshot symrefs too.

### P5-08 — Low — A signature-valid but unparsable tag aborts the whole candidate loop

**Location:** `src/anchor.rs`, `verify_signed_anchor_tag_for_commit_typed`

```rust
let parsed = parse_anchor_tag_object(&raw)?;
```

**Failure mode:** commit C has a valid signed anchor tag and a second validly signed tag whose object fails parsing (non-UTF-8 `tag` header, duplicate or malformed `Bolt-*` line). The `?` returns immediately, so pin verification fails even though a good tag exists. Every other non-collision problem in this loop is pushed to `candidate_errors` and skipped. The earlier `read_object_oid(...)?` behaves the same way.

**Fix:** handle both like the other cases: `Err(e) => { candidate_errors.push(format!("{bare}: {e}")); continue; }`.

### P5-09 — Low — `Anchored` filter reads every tag target fully into memory

**Location:** `src/anchor.rs`, `verify_all_anchor_tags_in_session`

```rust
let (kind, raw) = repo.read_object_oid(&tag_oid).map_err(|e| BoltError::policy(e.message))?;
let has_body_anchor = kind == ObjKind::Tag && tag_body_mentions_bolt_anchor(&raw);
```

**Failure mode:** an untrusted remote publishes a lightweight tag pointing at a multi-GB blob. `git bolt fetch` or `git bolt verify` loads it whole just to learn it is not a tag object. Unless `read_object_oid` caps size (not visible here), this is an OOM, which then triggers P5-01.

**Fix:** query the object type and size first. Read the body only for `ObjKind::Tag` under a small cap.

### P5-10 — Low — Signature-armor cut differs from Git's signed-payload boundary

**Location:** `src/anchor.rs`, `signed_tag_body`

```rust
if rest.starts_with(b"-----BEGIN ") { return &body[..offset]; }
```

**Failure mode:** as I recall Git's rule, the payload ends at the last recognised signature marker; this code cuts at the first line starting with `-----BEGIN `. That is safe for authenticity, since the result is always a subset of the signed payload. But a third-party or older-version tag whose message quotes a PEM block before its signed `Bolt-Tree:`/`Bolt-Commit:` trailers is treated as unanchored. `TagFilter::Anchored` then silently skips it in `verify` and `fetch`.

**Fix:** cut at the last line matching one of Git's four markers (`PGP SIGNATURE`, `PGP MESSAGE`, `SIGNED MESSAGE`, `SSH SIGNATURE`). Alternatively, fail closed when a `Bolt-*` line appears after any `-----BEGIN ` line.

### P5-11 — Low — `allow_shallow` argument is ignored when a session is supplied

**Location:** `src/anchor.rs`, `verify_anchor_tag_oid` and the public `verify_all_anchor_tags_in_session`

```rust
Some(s) => crate::chain::verify_commit_chain_in_session_oid(repo, &ctx, &commit_oid, anchors.commit.as_ref(), anchors.commit.is_some(), s)?,
None => verify_commit_chain_oid(..., opts.allow_shallow, ...)?,
```

**Failure mode:** a library caller passes `allow_shallow=false` with a session built by `VerifySession::new(true)`. Tags are verified across a shallow boundary despite the explicit `false`. The CLI call sites happen to pass matching values.

**Fix:** remove the redundant parameter and read it from the session, or return a policy error on mismatch.

---

## Unconfirmed — depends on code outside this partition

These are possible defects I could not confirm from the four files. Each needs a check against the named module.

1. **Shallow flag polarity (`hooks.rs`).** `cmd_verify_history` passes `no_shallow` straight into `inspect_revision_links_typed`; `cmd_id --v3` passes `false`; `tag --format` passes `true` with the message "(shallow history?)". Every other call site passes `!no_shallow` into an `allow_shallow` parameter. If the fifth parameter is `allow_shallow`, `verify history --no-shallow` is inverted.
2. **Ignored report status (`chain.rs`).** `cmd_id` (H1 path), `create_anchor_tag_typed` and `verify_anchor_tag_oid` never inspect `report.status` from `verify_commit_chain_oid`. If that function can return `Ok` with `DigestMismatch`, `git bolt id` prints a digest and `git bolt tag` signs an anchor over a contradicted history. `cmd_id` also hard-codes `allow_shallow = true` with no shallow guard, unlike tag creation.
3. **`--strict-v3` implies legacy strict (`chain.rs`).** It sets `strict = true`, so `report.require_verified()` on the H1 report also runs. If that requires legacy `bolt-*` stamps, `--strict-v3` cannot pass on a pure-v3 history.
4. **`+blake3-v3-` refname pins (`hex.rs`).** Everything in `anchor.rs` is H1-typed (`B3Digest`). Depending on what `extract_blake3_pin_from_refname` returns for a v3 pin, such tags either hard-fail every `verify`/`fetch` or are silently treated as unanchored.
5. **Nested tags (`chain.rs`).** If `peel_target_oid` invokes the callback for each nested tag, `peel_ref_with_anchors` overwrites the outer `tree_pin` and raises a false "tag rename mismatch" on the inner tag.
6. **Policy value validation (`hooks.rs`).** `cmd_policy` passes the raw `--missing` value to `set_missing_policy`; `enable` validates it first with `MissingPolicy::parse`.
7. **Stale repo state across fetch (`git.rs`).** `cmd_fetch` opens `GitRepo` before the fetch. Any cached shallow or pack state would be stale during verification.
8. **GPG trust level (design).** `run_verify_tag_oid` relies on plain `git verify-tag`. As I recall, Git by default accepts good signatures from keys of unknown validity, so "authorized" may mean "any key in the keyring" unless `pins.rs` restricts signers.
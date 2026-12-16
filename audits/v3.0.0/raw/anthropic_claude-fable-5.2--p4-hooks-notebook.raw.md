# Audit of `git-bolt` v3.0.0, partition p4-hooks-notebook

**Verdict: not a PASS.** I found 13 defects (5 Medium, 8 Low; no Critical or High) in `src/hooks.rs` and `src/notebook.rs`. `src/lib.rs` and `src/error.rs` have no defects of their own.

**Limits of this review:**
- This is a read-only review; nothing was compiled or run.
- `src/notebook/continuity.rs` (`merge_frontier`, `append`, `HookMerge`) is declared by `mod continuity;` but was not in the partition, so the Notebook continuity trail itself is unaudited.
- Findings that depend on unseen modules (`chain`, `anchor`, `cache`, `hex`, `main.rs`) are marked **conditional**.

---

## Medium

### P4-01 — Medium — `post-rewrite` stamps and re-signs commits that were not rewritten

**Location:** `src/hooks.rs`, `run_post_rewrite_hook_typed`
```rust
if !text.lines().any(|line| line.split(' ').nth(1) == Some(head_hex.as_str())) {
    return Ok(());
}
stamp_head(&mut repo, head_oid)
```

**Failure mode:**
1. Stamp mode is enabled and `bolt.resign` is at its default (`true`).
2. The user runs a rebase that fast-forwards a pick, for example `git rebase -x 'make test' origin/main` or `git rebase -i -r` over a range containing a colleague's signed, already-pushed commits.
3. From my reading of Git's sequencer (not tested here), a fast-forwarded pick is still written to the rewritten list, so the hook receives `<B> <B>`.
4. HEAD equals the "new" OID, so `stamp_head` rewrites the foreign commit `B`, re-signs it with the local key and moves the branch.

`post-merge` guards against exactly this with reflog evidence and `head_on_remote`; `post-rewrite` has neither guard. The branch silently diverges from upstream and third-party content ends up under the local signature.

**Fix:** Parse both columns, require `old != new` on the line whose new OID is HEAD, and skip when `head_on_remote(&repo, &head_hex)?` is true.
```rust
let fresh = text.lines().any(|l| {
    let mut it = l.split(' ');
    matches!((it.next(), it.next()), (Some(o), Some(n)) if n == head_hex && o != n)
});
if !fresh || head_on_remote(&repo, &head_hex)? { return Ok(()); }
```

---

### P4-02 — Medium — Stamping hooks discard Git's exported `GIT_DIR` and can mutate the wrong repository

**Location:** `src/hooks.rs`, `run_post_commit_hook_typed`, `run_post_merge_hook_typed`, `run_post_rewrite_hook_typed`
```rust
// Intentionally scrub `GIT_DIR` via `GitRepo::open(None)` ...
let mut repo = GitRepo::open(None)?;
let head_oid = repo.rev_parse_oid("HEAD")?;
stamp_head(&mut repo, head_oid)
```
The reference-transaction hook, by contrast, honours it via `open_repo_for_hook()`.

**Failure mode:**
1. The user commits with a separate git dir: `git --git-dir=/srv/x.git --work-tree=/w commit` (also `GIT_DIR=…`, yadm, vcsh, `core.worktree` layouts).
2. Git runs the hook with cwd `/w` and `GIT_DIR=/srv/x.git`.
3. The hook drops `GIT_DIR` and rediscovers from cwd.
4. If `/w` is inside another repository, the hook rewrites and possibly re-signs that repository's HEAD. `post-commit` has no remote check, so this can be a foreign, already-pushed commit.
5. If `/w` is not inside a repository, stamping fails on every commit.

**Fix:** Use `open_repo_for_hook()` in all four handlers. If the "poisoned env" defence is wanted, open from `GIT_DIR` and refuse when cwd discovery finds a different git dir, rather than preferring the discovered one.

---

### P4-03 — Medium — `bolt.missing=error` is bypassed for incoming remote history in non-bare repositories

**Location:** `src/hooks.rs`, `is_local_operational_ref`, used by `verify_single_ref_inner`
```rust
|| refname.starts_with("refs/heads/")
|| refname.starts_with("refs/notes/")
|| refname.starts_with("refs/bisect/") ...
...
if !report.tip_carries_lines && !is_local_ref { /* missing policy */ }
```

**Failure mode:** The doc comment assumes these refs are updated "without incoming remote commits". That is false for:
- `git fetch origin main:main` or `git fetch origin 'refs/heads/*:refs/heads/*'`;
- `git fetch origin 'refs/notes/*:refs/notes/*'`, the standard way to fetch notes;
- `git push` into a non-bare repository (non-current branch, or `receive.denyCurrentBranch=updateInstead`).

Plain or partially covered remote history then lands with exit 0 and no warning under `bolt.missing=error|warn`. Chain verification still runs; only the missing-header policy is skipped.

**Fix:** Drive the exemption by provenance, not name. Exempt only when the transaction is not a fetch or receive, or when the new tip was created locally. At minimum, apply the missing policy when the commit is not already reachable from pre-transaction local refs.

---

### P4-04 — Medium (conditional) — Nested annotated tags drop the outer `Bolt-Tree` anchor

**Location:** `src/hooks.rs`, `verify_single_ref_inner`
```rust
let anchors = crate::anchor::TagAnchors::for_update(bare, b3_pin, raw)?;
tree_pin = anchors.tree;
b3_pin = anchors.commit;
```

**Failure mode:** This applies if `peel_target_oid` calls the callback once per tag layer (not visible here).
1. The commit pin is threaded through each call via the `b3_pin` argument.
2. `tree_pin` is overwritten unconditionally by each layer.
3. A signed outer tag with `Bolt-Tree: X` pointing to an inner tag with no anchor ends with `tree_pin = None`.
4. The signed anchor is never checked, so a substituted inner tag or commit passes the hook and `fsck`.

**Fix:** Accumulate instead of overwrite, and treat disagreement as a failure:
```rust
tree_pin = agree(tree_pin, anchors.tree, |a, b| format!("conflicting Bolt-Tree anchors {} / {}", to_hex(a), to_hex(b)))?;
```
Alternatively, reject anchors on anything but the outermost tag.

---

### P4-05 — Medium (conditional) — Refname pins are H1-only everywhere in this file

**Location:** `src/hooks.rs`: `verify_single_ref_inner`, `stamp_head`, `parse_digest_bound_tag_name`, `verify_all_bolt_tags`
```rust
let mut b3_pin: Option<B3Digest> = extract_blake3_pin_from_refname(refname)?;
...
let Some((prefix, hex_part)) = bare.rsplit_once("+blake3-") ...
decode_lower_hex::<32>(hex_part)
...
if only_digest_bound && !bare.contains("+blake3-") { continue; }
```

**Failure mode:** This applies if SPEC-v3 defines `+blake3-v3-<64>` pins, as the audit brief implies.
- No code path here carries an `H3Digest` refname obligation into the hook, `fsck`, scan or `stamp_head`. If `hex.rs` returns `Ok(None)` for the v3 form, v3-pinned refs are accepted unverified.
- `verify_all_bolt_tags(true)` selects `x+blake3-v3-<hex>` by substring. `parse_digest_bound_tag_name` then fails on `v3-<hex>`, aborting verification of every remaining tag.

**Fix:**
- Have pin extraction return a profile-tagged enum (`Pin::H1(B3Digest) | Pin::H3(H3Digest)`).
- Enforce H3 pins against `session.links(&commit).digest`, failing closed when it is `None`.
- Handle the `v3-` form explicitly in `parse_digest_bound_tag_name`.
- Filter with the strict parser, not `contains`.

---

## Low

### P4-06 — Low — Tag-pin verification has no typed error path, so a real digest contradiction cannot exit 2

**Location:** `src/hooks.rs`: `verify_bolt_tag`, `verify_all_bolt_tags`, `create_bolt_tag`, `check_revision`
```rust
let report = inspect_revision_oid(repo, &full_ref, Some(&expected), true, false)?;
report.require_verified()            // -> Result<_, String>
...
if let Some(msg) = report.status.failure_message() { return Err(msg.to_owned()); }
```

**Failure mode:** `error.rs` states that exit 2 "never depends on scraping error message text".
- A tag `v1+blake3-<D>` whose commit computes `D' != D` produces `CommitmentStatus::DigestMismatch`, flattened to `String`.
- `From<String> for BoltError` makes that `policy`, so exit 1, unless `main.rs` scrapes text.
- The same applies to the `--expect-v3` mismatch, which is only encoded into `report.status`.

**Fix:** Add `*_typed` variants that map `CommitmentStatus::DigestMismatch` to `BoltError::collision`, and keep the `String` wrappers only as 1.x shims.

---

### P4-07 — Low (conditional) — Hook can return success with no store-currency check

**Location:** `src/hooks.rs`, `verify_ref_batch_oid`
```rust
} else if cache.prior().is_some() || !obs.is_empty() {
    ... Notebook::merge_frontier(&path, &obs, cache.prior(), || cache.current())? ...
}
// else: falls through
warnings.into_iter().for_each(print_warning);
return Ok(());
```

**Failure mode:**
1. `bolt.notebook=true`, and a reuse pass is fully covered by the frontier, so `obs` is empty.
2. The checkpoint has no prior Notebook mark. This is possible if `HookMerge::Accepted(None)` is ever published.
3. The hook returns 0 without calling `cache.current()` and without a cold replay.
4. A concurrent loose or packed shadow or store edit during the walk is therefore not detected.

The `!record_notebook` branch always checks `cache.current()`.

Separately, if `needs_replay()` or `Recheck` is still set after the cold pass, the hook reports "object store changed during verification". That is misleading when the real cause is an unresolved detached observation or a Notebook continuity miss.

**Fix:** Add `else if !cache.current() { continue; }` to the chain. Return distinct messages for the three exhaustion causes.

---

### P4-08 — Low — Terminal-escape injection through unsanitised strings

**Location:** `src/hooks.rs`
- `format_inspection_human`: `report.unknown_companion_algorithms.join(", ")`
- `stamp_head`: `eprintln!("… could not re-sign commit {} ({reason}); …")`
- `stamp_head` and `create_bolt_tag`: raw `String::from_utf8_lossy(&out.stderr)`

**Failure mode:** Companion algorithm labels come from commit headers on untrusted remote history. Unless `chain` restricts them to a safe alphabet, `git bolt check` prints attacker bytes (ESC, OSC, bidi) to the TTY. Every other untrusted string in this file goes through `sanitize_for_tty`.

**Fix:** Wrap each of these in `sanitize_for_tty`.

---

### P4-09 — Low — `check` and `scan` do not enforce `Bolt-Tree` / `Bolt-Commit` tag anchors

**Location:**
- `src/hooks.rs`, `inspect_revision_links_typed`: `peel_to_commit_oid(repo, &oid)?`
- `src/notebook.rs`, `collect_repo_digests`: `peel_target_oid(repo, oid, |_| Ok(()))`

**Failure mode:** A tag whose signed anchor contradicts its target is rejected by the hook and `fsck`. The same tag is reported clean by `git bolt check refs/tags/x`, `verify_bolt_tag`, and the zero-hook `scan`/`fetch` path, which enforces refname pins but not anchors. If another command covers anchors on the zero-hook path, this is only an inconsistency.

**Fix:** Route both through the same `TagAnchors::for_update` callback as `verify_single_ref_inner` when the ref is under `refs/tags/`.

---

### P4-10 — Low — Arbitrary revision expressions are treated as refnames for pin extraction

**Location:** `src/hooks.rs`, `inspect_revision_links_typed`
```rust
let full_ref = repo.resolve_full_refname(rev)?.unwrap_or_else(|| rev.to_owned());
let pin_dig = extract_blake3_pin_from_refname(&full_ref)?;
```

**Failure mode:** `git bolt check 'v1+blake3-<hex>~1'` or `'…^{}'` does not resolve to a full refname, so the raw expression is fed to the pin parser. Depending on `hex.rs`, this either gives a hard "malformed pin" error for a legitimate query, or the parent is checked against the tip's pin and reported as a false mismatch.

**Fix:** Extract a pin only when `resolve_full_refname` returns `Some`; otherwise set `pin_dig = None`.

---

### P4-11 — Low — `doctor` / `status` diagnostics are wrong or silent in several cases

**Location:** `src/hooks.rs`, `diagnose`; `src/notebook.rs`, `check_notebook_writable`

1. **Stamp mode emits nothing.** `"stamp" => {}` produces no summary line and no JSON check, although `verify` and `off` do.
2. **Config read failure reported as PASS.** For `bolt.missing`, `_ => push("policy.missing", "PASS", "… = ignore (default)")` also fires when `git config` exits 128 on a corrupt config. The real hook would fail on that config.
3. **False FAIL for a relative, not-yet-created notebook path.**
   ```rust
   while fs::symlink_metadata(cur).is_err() {
       match cur.parent().filter(|p| !p.as_os_str().is_empty()) { Some(p) => cur = p, None => break }
   }
   let meta = fs::metadata(cur)…
   ```
   With `GIT_BOLT_NOTEBOOK=nb`, the loop breaks on the still-missing `nb` and reports "inspect nb: No such file", although the real path (`ensure_private_dir`) would succeed.
4. **Invalid repair hint.** `git config --{scope} --remove-section` is invalid when `scope` is `command`.

**Fix:**
1. Push a `hooks.stamp` PASS line.
2. Treat only exit code 1 as "unset"; anything else is FAIL.
3. Fall back to `Path::new(".")` when the parent is empty.
4. Emit the hint only for `local` and `global`.

Also consider rejecting relative `GIT_BOLT_NOTEBOOK` / `XDG_DATA_HOME` in `default_path`, since hook cwd varies and would silently split the Notebook.

---

### P4-12 — Low — Notebook persistence: durability, lock timeout, swallowed error

**Location:** `src/notebook.rs`

1. **No directory fsync after rename.** `atomic_write_new_file` does `sync_all` on the temp file, then `fs::rename`, and never syncs the parent directory. After power loss the rename can be lost while a later `cache.publish(mark, …)` survives. Whether continuity catches this depends on the unseen `continuity.rs`.
2. **Partial shard updates.** `PreparedMerge::save` writes shards sequentially, so a mid-loop failure such as ENOSPC leaves some shards updated and others not.
3. **Hard 10-second lock timeout.** `FileLock::acquire` gives up after `for _ in 0..200 { … sleep(50ms) }`. The lock is held while every touched shard is fully reloaded and rewritten, so a large `scan` merge can make concurrent hooks in other repositories fail with "timed out waiting for lock" and reject otherwise valid ref updates.
4. **Swallowed count error.** `scan_repo_to_path_typed` uses `Notebook::count_entries_at(notebook_path).unwrap_or(merged_total)`, which hides a corrupt or symlinked shard behind a plausible-looking total.

**Fix:**
1. On Unix, open the parent directory and `sync_all()` it after the rename.
2. Make the trail record the commit point (write the trail last).
3. Scale the timeout or make it configurable, and say so in the error.
4. Propagate the count error.

---

### P4-13 — Low — Hook command pins a symlink-resolved, version-specific binary path

**Location:** `src/hooks.rs`, `current_exe_str`
```rust
let canon = fs::canonicalize(&exe).unwrap_or(exe);
```

**Failure mode:**
1. `git-bolt` is installed through a versioned prefix (Homebrew Cellar, Nix store, asdf).
2. `git bolt enable --global` stores `…/Cellar/git-bolt/3.0.0/bin/git-bolt`.
3. An upgrade removes that path.
4. The fail-closed snippet (`[ -x … ] || exit 1`) then blocks every ref update in every repository until the user repairs config by hand.

**Fix:** Store the stable invoked path (absolute, verbatim prefix stripped, not symlink-resolved) when it exists and is executable. Compare with the same rule in `classify_onboarding_config`.
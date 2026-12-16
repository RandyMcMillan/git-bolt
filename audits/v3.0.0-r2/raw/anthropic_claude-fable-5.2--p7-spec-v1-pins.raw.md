# Audit of partition `p7-spec-v1-pins` (`v3.0.0-r2`, `fbec95af`)

**Verdict: not a PASS.** I found no Critical or High defects in this partition, but there are 4 Medium and 6 Low findings. This is a read-through of the three supplied files only; nothing was compiled or run, and behaviour inside `anchor`, `chain`, `notebook` and `git` helpers is assumed, not checked.

---

## Medium

### P7-01 — Medium — A personal-layer `signed-tag` rule removes the repo policy's lockfile requirement

**Location:** `src/pins/mod.rs`, `RepoPolicy::resolve` / `is_signed_only` / `needs_lock`, used by `verify_pins` and `lock_pins`.

```rust
fn is_signed_only(&self) -> bool { !self.signed_layers.is_empty() && !self.has_required_pin }
fn needs_lock(&self) -> bool { !self.is_signed_only() }
...
if !policy.is_governed() && lock_hit.is_none() { ... "UNLISTED / MISSING PIN" ... }
if policy.needs_lock() && lock_hit.is_none() { ... "MISSING PIN" ... }
```

**Failure mode:**
1. Repo `.bolt/policy` has `unlisted = error` and does not list `foo/bar`. With the repo layer alone, `foo/bar@<sha>` passes only if `pins.lock` holds a matching digest.
2. The user enables `--personal` with a personal layer containing `signed-tag foo/bar`.
3. `signed_layers` is now non-empty and `has_required_pin` is false, so `is_signed_only()` is true and `needs_lock()` is false.
4. A new, unlocked SHA for `foo/bar` now passes `verify pins` with any tag signature Git accepts. SPEC §5.3 notes there is no per-repo key scoping.
5. `lock_pins` also skips the repo (`if policy.is_signed_only() { continue; }`), so `git bolt lock --personal` stops maintaining rows that CI without `--personal` still requires.

This contradicts SPEC §6.3: "a personal layer can only tighten requirements, never weaken repo policy".

**Fix:** Evaluate the lock requirement per layer and AND the results. A `signed-tag` rule should waive the lock only for the layer that declares it. Concretely, set `needs_lock = has_required_pin || !repo_layer.signed_tags.contains_key(repo)`; a personal `signed-tag` then only adds the signature requirement. Apply the same predicate in `lock_pins`.

### P7-02 — Medium — `lock_pins` returns on the first error, so a collision can exit `1` instead of `2`

**Location:** `src/pins/mod.rs`, `lock_pins` main loop.

```rust
let fetched_digest = computed.get_or_fetch(&url, oid, scope, false)?.digest;
...
let observed_prev = ... computed.get_or_fetch(&url, oid, prev.scope, false)?.digest;
...
return Err(PinError::policy(format!("refusing to downgrade ...")));
```

**Failure mode:**
1. Workflow order is pin A, then pin B.
2. Pin A hits a routine error: a transient fetch failure, or "refusing to downgrade" because an old `commit` row exists and `--full-history` was not passed.
3. Pin B's fetched digest differs from its locked digest. That result is already in `computed` from the parallel prefetch.
4. The loop returns at A with `PolicyOrMissing` (exit `1`, "routine Dependabot bump"). The collision on B is never reported.

`verify_pins` aggregates through `ErrorCollector` and gives collisions precedence; `lock_pins` does not, despite the "collision precedence" claim on `prefetch`.

**Fix:** Run the whole `lock_plan` through an `ErrorCollector` (as `verify_pins` does) before writing anything. Return `Collision` if any entry mismatched.

### P7-03 — Medium (spec; needs cross-check) — Notebook `tree` rows are keyed by OID, but v1 `b3_tree` is not a function of the tree object

**Location:** `SPEC.md` §2.2, §3.2 step 1, §3.3, §6.2.

> "if the commit includes a `bolt-gitlink blake3 <sub_oid> <sub_b3>` header … MUST encode that entry with tag `0x02 || sub_b3`. Otherwise (including for all plain commits) … `0x01 || sha1[20]`"
> "the hook also records and checks every verified commit, tree, and blob in the session"
> "Duplicate `<git-oid>` rows with … a different BLAKE3 digest … MUST be rejected as a collision."

**Failure mode:**
1. A superproject has a submodule under `vendor/`.
2. Commit A is plain. Its child B is a v1/v2 carrying commit with a `bolt-gitlink` header and leaves `vendor/` untouched.
3. The same Git tree OID for `vendor/` (and every ancestor tree up to the root, if unchanged) now has two legitimate v1 digests: `0x01` under A and `0x02` under B.
4. Recording both as §3.3 and §6.2 literally require produces a Notebook "collision" on an intact repository.

§3.2 step 1 hints at the problem (it memoises only "plain trees"), but §3.3 and §6.2 have no carve-out. I cannot see the Notebook code from this partition.

**Fix:** In §6.2/§3.3, state that only gitlink-free trees are recorded, or only the `0x01`/`0x03` encoding. Confirm the Notebook writer does exactly that, and add a mixed plain/asserting regression test.

### P7-04 — Medium (coverage gap, conforms to spec) — Local composite actions are skipped without scanning their nested `uses:`

**Location:** `src/pins/policy.rs`, `parse_uses_after_dash`; `collect_workflow_files`.

```rust
if val.starts_with("./") || val.starts_with(".\\") || val.starts_with("docker://") {
    return Ok(UsesLine::IgnoredUses);
}
```

**Failure mode:**
1. A PR adds `uses: ./.github/actions/setup` to a workflow.
2. The PR's `.github/actions/setup/action.yml` contains `uses: evil/action@main`.
3. `verify pins` scans only `*.yml`/`*.yaml` directly under the workflow directory, so it exits `0`.
4. The runner executes the floating third-party action.

This is the "unverified PR change to workflow files" bypass the design aims to exclude, although SPEC §6.3 scopes the scan to `.github/workflows/*.yml`.

**Fix:** When a `./path` `uses:` resolves inside the worktree, scan `path/action.yml` or `action.yaml` with the same parser (after containment and symlink checks). Otherwise fail closed under `unlisted = error`. At minimum, document the gap in §6.3.

---

## Low

### P7-05 — Low — `lock` and `verify pins` do not share the same scope derivation

**Location:** `src/pins/mod.rs`. `verify_pins` uses `policy.scope.max(le.scope)`. `lock_pins` uses `lock_plan.push((pin.repo, oid, policy.scope, url))` and then hard-fails with "refusing to downgrade".

**Failure mode:** After one `git bolt lock --full-history`, every later plain `git bolt lock` aborts on the unchanged `commit` row. That includes automation on a Dependabot bump of an unrelated action. `verify pins` accepts the same state. SPEC §6.3 says the two "share the exact same effective scope derivation".

**Fix:** In `lock_pins`, use `scope = policy.scope.max(prev.scope)` when a row exists. The row is kept and re-verified at `commit`. The downgrade refusal then becomes unreachable through this path (rows are parsed with the same enum the writer emits).

### P7-06 — Low — The `uses:` scanner silently misses keys behind a second `- ` and misreads a quoted first token after `- `

**Location:** `src/pins/policy.rs`.

```rust
fn strip_yaml_dash(s: &str) -> &str { s.strip_prefix('-')...map_or(s, str::trim_start) }   // one dash only
if let Some((_, v)) = stripped.split_once(':') { ... }                                     // line_opens_flow: first ':' only
let mut at_node_start = true;  // strip_yaml_comment_outside_quotes: not reset after "- "
```

**Failure mode:**
- `- - uses: evil/x@main` yields `after_dash = "- uses: …"`, which is classified `NonUses` with no error. `key_indent` is also two columns short, so a following `- - name: |` hides a sibling `uses:`.
- `"a:b": [ { uses: evil/x@main } ]` is not recognised as flow because the first colon is inside the key.
- `- "a # b": …` is cut at ` #` because the quote after the dash is not treated as a node start.

I believe GitHub's schema rejects all three shapes today (not verified here), so this is defence in depth. But the parser's contract is fail-closed, and these paths return `Ok(None)`.

**Fix:** Strip dashes in a loop (or reject a second leading `- `). In `line_opens_flow` and block-header detection, split at the first `is_yaml_colon_sep` position outside quotes. Set `at_node_start = true` after a leading `- `.

### P7-07 — Low — `lock_pins` picks its lock target and its "existing" set from probes that swallow errors

**Location:** `src/pins/mod.rs`, `lock_pins`.

```rust
let lock_target = parent.and_then(|d| GitRepo::open(Some(d)).ok())
    .or_else(|| GitRepo::open(None).ok()) ...
let existing = if fs::symlink_metadata(lockfile_path).is_ok() { parse_lockfile(..)? } else { BTreeMap::new() };
```

**Failure mode:**
- On first run `.bolt/` does not exist, so `GitRepo::open(Some(d))` fails and the lock falls back to the current directory's repository. If invoked from elsewhere, that is a different repository, and two concurrent runs can hold different locks for the same lockfile (lost update).
- Any `symlink_metadata` error other than `NotFound` (for example `EACCES`) is treated as "no lockfile". The overwrite and downgrade checks then compare against an empty set.

**Fix:** Derive the lock target from the nearest existing ancestor of `lockfile_path`. Match on `ErrorKind::NotFound` explicitly and propagate every other error.

### P7-08 — Low — A personal layer that omits `unlisted` silently forces `error`

**Location:** `src/pins/policy.rs`, `parse_policy_file` (`unlisted.unwrap_or(UnlistedPolicy::Error)`), combined with `PinOptions::effective_unlisted` (`any(|l| l.unlisted == Error)`).

**Failure mode:** The repo policy says `unlisted = ignore`. A personal file containing only `signed-tag x/y` flips the whole run to `error`, and every unlisted pin fails. An omitted directive is indistinguishable from an explicit one.

**Fix:** Store `Option<UnlistedPolicy>` per layer. Fold only layers that state it, and default to `Error` only when no layer does.

### P7-09 — Low — Remote git calls have no time or size bound

**Location:** `src/pins/mod.rs`, `run_temp_git` (`.output()`), `ls_remote_matching_refs`, and the fallback `refs/heads/*` + `refs/tags/*` fetch.

**Failure mode:** A hostile or stalled remote can do any of the following:
- hang up to six workers indefinitely;
- stream an unbounded ref advertisement into memory;
- at `commit` scope, force a full clone of every branch and tag.

`GIT_TERMINAL_PROMPT=0` does not stop `ssh` from prompting on `/dev/tty`.

**Fix:** Add `-c http.lowSpeedLimit`/`http.lowSpeedTime`, set `GIT_SSH_COMMAND` with `-oBatchMode=yes` when unset, add a wall-clock kill, and cap captured `ls-remote` output.

### P7-10 — Low (spec) — §2.3 leaves unbound bytes after `tree`/`parent`

**Location:** `SPEC.md` §2.3 step 3, against the §5.1 "NOT bound" list.

**Failure mode:** Step 3 strips "all immediately following continuation lines" for every stripped header, including `tree ` and `parent `. The validation rules do not forbid a space-prefixed line directly after `tree` or after the last `parent`. `tree X\n <arbitrary>\nauthor …` therefore has the same `b3_commit` as the clean commit. §5.1 does not list this channel.

**Fix:** Add a validation rule rejecting a continuation line directly after a `tree` or `parent` line, with a negative vector.

---

## Unconfirmed spec items

These are lower-confidence notes on `SPEC.md`, not numbered findings.

- **§2.3 step 5 wording.** "if at least one header line or parent line was emitted" does not say whether the `tree` line or the emitted blank line counts. Depending on the reading, two of `tree X`, `tree X\n` and `tree X\n\n` canonicalise identically. The Lean model in `lean/GitBolt/Links.lean` should pin one reading.
- **§4 pin heuristic.** "begins with `>= 8` ASCII hex digits followed by `-`" rejects date-stamped names such as `refs/heads/blake3-20261128-rollout` as malformed pins. Under §3.3 that fails the ref transaction, including fetches of a remote branch with such a name.
- **§2.2 tree-mode rule in a frozen profile.** If `v2.0.0` hashed out-of-class modes as blobs, the new rejection narrows `git-bolt-blake3-v1`, which §0.1 calls permanent. Confirm against the previous tag and `vectors/v1.json`. Separately, the listed examples `40755` and `160755` are described as modes whose `canon_mode()` classification "differs", but Git classifies them as directory and gitlink; the rejection is fine, the stated reason is not.
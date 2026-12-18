**Verdict: not a PASS.** I found three Medium and five Low defects in this partition, and no Critical or High ones.

This is a read-through of the three supplied files only; nothing was compiled or run. Where a finding depends on a module I was not given (`error.rs`, `evidence.rs`, `fsutil.rs`, `git.rs`, `anchor.rs`), I say so.

---

## P5-01 — Medium — Scope upgrade in `git bolt lock` checks the old pin against a different fetch than the one it records

**Location:** `src/pins/mod.rs`, `lock_pins` (same pattern in `verify_pins` when `lock_ent.scope != task.scope`)

```rust
// Always verify against the previously recorded scope even when upgrading scope!
let (observed_prev, hit_for_ev) = if prev.scope == entry.scope {
    (entry.digest, computed.get_or_fetch(&url, oid, scope, false).ok())
} else {
    match computed.get_or_fetch(&url, oid, prev.scope, false) {
```

**Failure mode:**
1. `pins.lock` holds `a/b <oid> tree:blake3:D`.
2. Policy changes to `pin a/b commit` (or `--full-history`), and `git bolt lock` runs.
3. The cache key is `(url, oid, scope)`, so two independent temp repos are fetched: a `--depth=1` one for `Tree` and a full one for `Commit`.
4. A remote holding two colliding objects under `<oid>` can tell the requests apart, because only one carries a depth request.
5. It serves the benign object to the shallow fetch, so `observed_prev == D` passes.
6. It serves the colliding object to the full fetch, and that `b3_commit` is written to the lockfile.
7. The lockfile diff looks like a routine tree-to-commit upgrade, and later `verify pins` runs check only the new commit digest.

The tip tree of the commit-scope fetch is never compared with `D`, so the old pin does not carry over to the new one. This is inside the stated threat model (colliding SHA-1 objects, untrusted remote).

**Fix:** Compute the tip `b3_tree` in the same temp repo during a `PinScope::Commit` fetch and store it on `FetchedPin`. When `prev.scope == Tree && entry.scope == Commit`, compare `prev.digest` against that field instead of doing a second fetch. Do the same in `verify_pins` for a tree lock entry checked alongside a commit-scope task.

---

## P5-02 — Medium — `--full-history` / commit scope silently not enforced, and reported as `commit`, for tree-locked pins when no layer requires a lock

**Location:** `src/pins/mod.rs`, `verify_pins` (workflow branch and standalone branch)

```rust
if req_scope == PinScope::Commit && le.scope == PinScope::Tree && policy.needs_lock() {
...
"  OK {}@{} <- {} [{}:blake3:{}...]", ..., task.scope.as_str(), &b3_hex[..12]
```

**Failure mode:**
1. `.bolt/policy` contains `unlisted = ignore` and no rule for `a/b`; `pins.lock` has `a/b <oid> tree:blake3:D`.
2. Run `git bolt verify pins --full-history`.
3. `RepoPolicy::resolve` gives `scope = Commit`, `needs_lock = false`, and no signed layers.
4. The guard is skipped because `needs_lock()` is false, so the task is queued with `scope: Commit`.
5. The only check performed is the lock check at `lock_ent.scope` (Tree, `--depth=1`).
6. Output is `OK a/b@… <- pins.lock (tree) [commit:blake3:<prefix of the TREE digest>...]`.

`PinOptions::full_history` is documented as "Force full-history `Bolt-Commit` verification on every pin", and SPEC §6.3 says the same of `--full-history`. Here no history is verified and a tree digest is printed under a `commit:` label.

**Fix:** Change the guard in both places to:

```rust
req_scope == PinScope::Commit && le.scope == PinScope::Tree
    && (policy.needs_lock() || policy.signed_layers.is_empty())
```

Keeping the signed-only exemption matters, because `lock_pins` skips signed-only repos and could never upgrade their entries. Also print the scope that was actually verified for `last_observed`, not `task.scope`.

---

## P5-03 — Medium — `ErrorCollector` flattens typed failures to exit 1, and the signed-tag path rebuilds errors from `kind()` alone

**Location:** `src/pins/mod.rs`, `ErrorCollector::push_verify` / `finish` / `finish_with_upgrades`, and the signed-tag branch of `verify_pins`

```rust
} else {
    self.other.entry((repo.to_owned(), oid)).or_insert_with(|| (Vec::new(), err.message().to_owned())).0.push(loc);
}
...
return if other.is_empty() { Ok(()) } else { Err(BoltError::policy(other.join("\n"))) };
...
return Err(BoltError::of(e.kind(), msg));
```

**Failure mode:**
- **Flattening.** Only proof, `DetectorRefused` and `StatedDigest` keep their kind. Any other kind from `fetch_and_compute` is stored as a bare string and re-emitted as `BoltError::policy`, exit 1. That would include `OwnFiles` (exit 3) from `sink.capture_stated_oid` on a damaged `evidence/` directory, or `NotebookRecord` / `TwoRecords` / `SeenTwice` (exit 2). `finish_with_upgrades` does the same for `other`.
- **Rebuilding.** If `tag_status` is `Err(e)` and `e` is a witness-backed proof, `BoltError::of(e.kind(), msg)` builds a new error from the kind and a string. Either this drops the `ProofWitness` (and `push_verify` then demotes it to exit 1), or `of` can mint an exit-4 kind without a witness. Both break exit-code honesty.

I could not confirm which kinds `capture_stated_oid` and `verify_signed_anchor_tag_for_commit` actually return, so reachability needs checking against `evidence.rs` and `anchor.rs`. The collector is lossy by construction regardless.

**Fix:** Store `BoltError` values (not `String`) in `stated` and `other`, and build the result with `BoltError::join` so the strongest kind survives. In the tag branch, use `e.clone().prefix(format_args!(…))` so the witness travels with the error, as `map_chain_err` already does.

---

## P5-04 — Low — Local actions (`./…`) are dropped without scanning what they reference

**Location:** `src/pins/policy.rs`, `parse_uses_after_dash`; `collect_workflow_files`

```rust
if val.starts_with("./") || val.starts_with(".\\") || val.starts_with("docker://") {
    return Ok(UsesLine::IgnoredUses);
}
```

**Failure mode:** A workflow step uses `./.github/actions/setup`. That directory's `action.yml` (composite) contains `uses: evil/action@main`. Only `.github/workflows/*.yml|yaml` is collected, so the floating third-party ref is never seen and `verify pins` passes under `unlisted = error`.

**Fix:** When a local `uses:` resolves inside the worktree, scan its `action.yml` / `action.yaml` (or the referenced local reusable workflow) with the same parser. At minimum, state the exclusion in SPEC §6.3 and print a count of unscanned local actions.

---

## P5-05 — Low — Repo specs from `pins.lock` / policy are printed without redaction or TTY sanitising

**Location:** `src/pins/policy.rs`, `validate_remote_spec`; `src/pins/mod.rs`, messages in `verify_pins` / `lock_pins`

```rust
spec.chars().any(|c| c.is_control() || c.is_ascii_whitespace())
...
"`{}@{}` ({}): locked blake3:{}, fetched blake3:{}", task.repo, ...
"  OK {}@{} <- {} [...]", task.repo, ...
```

**Failure mode:** `char::is_control` covers only category Cc. A URL-form `<repo-spec>` in a PR-controlled `pins.lock` may contain U+202E, U+2066–2069 or zero-width characters. It is echoed with `{}` in `OK`, mismatch and `MISSING PIN` lines, which allows visual spoofing of CI output. `user:token@host` URLs are also printed raw on these paths, although `redact_url_for_tty` exists and is used for `safe_url`.

**Fix:** Restrict URL specs to printable ASCII in `validate_remote_spec`, and pass `task.repo` / `repo` through `redact_url_for_tty` in every message and report line.

---

## P5-06 — Low — Unbounded interaction with the untrusted remote

**Location:** `src/pins/mod.rs`, `run_temp_git`, `ls_remote_matching_refs`, `fetch_and_compute`

```rust
scrubbed_git_cmd(real_git, None).current_dir(dir).env("GIT_TERMINAL_PROMPT", "0").args(args).output()
...
let specs: Vec<String> = tag_refs.iter().map(|tr| format!("+{tr}:{tr}")).collect();
```

**Failure mode:**
- There is no timeout, so a stalling remote hangs `verify pins` and `lock`; `lock_pins` holds `bolt-pins-lock` for the whole time.
- `ls-remote` stdout is buffered whole, so a remote advertising millions of refs causes unbounded memory use.
- Every tag pointing at the pinned commit becomes an argv refspec. Anyone with tag-push rights upstream can add enough tags to exceed the command-line limit (about 32 K characters on Windows), which fails the fetch and blocks the valid signed tag. That is contrary to the "decoy tags cannot DoS" intent of SPEC §6.1 rule 6.
- The fallback `refs/heads/*` + `refs/tags/*` fetch has no size bound.

**Fix:** Add a deadline to the child processes, cap `ls-remote` output and the number of matching tags, and fetch tags in batches or via `--stdin`.

---

## P5-07 — Low — Workflow scanner edge cases

**Location:** `src/pins/policy.rs`, `YamlBlockState::scan_line`, `strip_yaml_dash`, `detect_unsupported_uses_syntax`

```rust
if let Some((key, rhs)) = after_dash.split_once(':') { ... self.block_indent = Some(key_indent);
...
if stripped.starts_with('*') { return Err("YAML alias mapping key (`*...`) is not supported; ...
```

**Failure modes:**
- **False reject.** Block scalars are tracked only for `key: |`. A sequence-item scalar (`- |`) or a header on its own line is not tracked, so prose such as `uses: foo@v1` inside it is parsed as a real pin and rejected.
- **False reject.** `- *checkout` is an alias used as a sequence value, which GitHub Actions now accepts. It is rejected as an "alias mapping key", although the anchored definition is already scanned.
- **Possible miss.** `strip_yaml_dash` removes one dash only. For `- - run: |`, `key_indent` is two columns short, so a sibling `uses:` at the real key column is treated as block content and skipped. `- - uses: x@v1` is not recognised at all. GitHub rejects nested step sequences today, so this is defence-in-depth.

**Fix:** Set `block_indent` when `after_dash` itself is a block-scalar header. Strip dashes in a loop while accumulating the column. Restrict the alias rejection to `*x` followed by `:`.

---

## P5-08 — Low — `SPEC.md` contradicts the v4 terminology rule and the "exclusively locked" expectation

**Location:** `SPEC.md` §6.2; `src/pins/mod.rs`, `lock_pins`

> "Duplicate `<git-oid>` rows with either a different BLAKE3 digest or a different `<kind>` … MUST be rejected as a collision." / "failing atomically with zero partial writes on collision"

**Failure modes:**
- v4 reserves "collision" for witness-backed exit 4; these cases are `TwoRecords` / `NotebookRecord` disagreements (exit 2). The normative text now misstates the classification. The §6.2 title "collision notebook" has the same problem.
- `refuse_symlink(dir)` runs once before the lock, and `create_dir_all(parent)` plus the write happen after the network phase. A `.bolt` swapped for a symlink in that window is followed, unless `atomic_write_new_file` re-checks.
- Outside a Git repo the lock target falls back to `lockfile_path`, whose parent may not exist yet, because the directory is only created after the lock is taken.

**Fix:** Reword §6.2 to "rejected as a record disagreement (exit 2)". Create and re-validate the parent directory immediately before both the lock acquisition and the write.

---

## Needs confirmation against modules outside this partition

- **Temp repo isolation.** `init_bare_temp` runs `git init --bare` without `--template=`, and later commands rely on cwd discovery (`scrubbed_git_cmd(real_git, None)`). If `scrubbed_git_cmd` does not neutralise `init.templateDir`, global `core.hooksPath` and `safe.bareRepository=explicit`, then user hooks run inside the temp repo during the untrusted fetch, or every fetch fails. This could include git-bolt's own `reference-transaction` hook.
- **Lockfile exit code.** `lock_pins` maps every `parse_lockfile` failure to `BoltError::policy` (exit 1), including conflicting rows for the same `(repo, oid)`. If `error.rs` intends `TwoRecords` (exit 2) or `OwnFiles` (exit 3) for the machine-maintained lockfile, this is a misclassification.

I found no bypass in the hex, pin-token, policy or lockfile parsing, in refspec and argv construction (`--` is used consistently and `is_safe_remote_refname` is adequate), or in the canonical encoding rules of SPEC §1–§5.
**Verdict: not a PASS.** I found two Medium and nine Low defects in this partition; nothing here forges an exit 4 from the CLI or defeats the installer's hash check.

I reviewed only the four files supplied (`src/main.rs`, `install.sh`, `release-artifacts.yml`, `src/error.rs`). Library code (`evidence.rs`, `notebook.rs`, `hooks/*`, `anchor.rs`, `pins.rs`, `git.rs`) and `tools/*.py|sh` were not visible, so anything that depends on them is marked "conditional". Nothing was executed; all findings are from reading the source.

## Medium

### P4-01 · Medium · `git bolt fetch` disables the hook, then has no interruption safety

**Location:** `src/main.rs`, `cmd_fetch`
```rust
let snapshot = FetchSnapshot::capture(&repo).map_err(BoltError::policy)?;   // in memory only
...
let status = scrubbed_git_cmd(&real_git, None)
    .current_dir(&cwd)
    .env("GIT_BOLT_SKIP_HOOK", "1")
    .args(["fetch", "--no-recurse-submodules"])
...
match verify_tags_then_scan(&mut repo, &path, verify_sig, true, read_only) {
```

**Failure mode:**
1. The user has `git bolt enable` active, so a plain `git fetch` would be verified inside the `reference-transaction` hook.
2. `git bolt fetch` runs the fetch with the hook suppressed, and Git commits the new refs unverified.
3. The wrapper dies before or during `verify_tags_then_scan`: Ctrl-C, SIGHUP on terminal close, SIGTERM, OOM, or a panic (for example `println!` on a closed pipe).
4. The snapshot existed only in process memory. There is no verification, no rollback, and no on-disk marker.
5. The refs now point at objects that neither the hook nor the wrapper checked.

The wrapper is therefore weaker than the plain `git fetch` it replaces whenever it is interrupted.

**Fix:** Journal the snapshot before spawning `git fetch`.
- Write refs, `FETCH_HEAD` and `shallow` atomically to `<git_dir>/bolt/fetch-pending`.
- Remove it only after verification succeeds or the rollback completes.
- Have `fetch`, `verify`, `scan`, the hook and `doctor` detect a leftover journal and roll back or re-verify before doing anything else.

### P4-02 · Medium · Value-taking options swallow the next flag, so `--read-only` can be dropped and the Notebook written

**Location:** `src/main.rs`, `PinCliArgs::take` (also `cmd_tag` `--verify`, `cmd_policy` `--missing`)
```rust
"--policy" => self.policy = Some(PathBuf::from(it.next().ok_or("--policy requires a path")?)),
"--lockfile" => self.lockfile = Some(PathBuf::from(it.next().ok_or("--lockfile requires a path")?)),
"--github-base" => self.opts.github_base = it.next().ok_or("--github-base requires a URL")?.clone(),
```
`next_path_arg` was written for exactly this hazard, and its doc comment says so, but only `--notebook` uses it.

**Failure mode:**
- `git bolt verify --skip-pins --lockfile --read-only` (path forgotten): `--read-only` becomes the lockfile path, `read_only` stays `false`, the scan writes the Notebook and `evidence/`, pins are skipped, and the command prints `verify: OK` with exit 0.
- `git bolt verify --policy --read-only`: the Notebook is written first (scan runs before policy loading), then the command fails with exit 1.
- `git bolt verify --github-base --read-only`: same write. In a repo with no workflow files it then exits 0.
- `git bolt tag --verify --verify-sig`: verifies a tag literally named `--verify-sig` with `verify_sig = false`. `refs/tags/--verify-sig` is a legal refname that a remote can publish.
- Repeated `--policy a --policy b` or `--notebook a --notebook b` silently keep only the last.
- Related: `git bolt fetch --notebook=/p` or a typo such as `--readonly` is forwarded to Git, which rejects it; the post-fetch scan still runs non-read-only against the default Notebook.

**Fix:**
- Route every value-taking option (`--policy`, `--lockfile`, `--github-base`, `--map`, `--unlisted`, `--missing`, `--verify`) through one helper that rejects values starting with `-`.
- Reject repeated single-valued options.
- In `cmd_fetch`, reject `--notebook=…`, `--read-only=…` and near-miss spellings before spawning Git.

## Low

### P4-03 · Low · Fetch rollback reverts unrelated concurrent ref changes and can abort before rolling anything back

**Location:** `src/main.rs`, `FetchSnapshot::restore`
```rust
let post_fetch_oids: BTreeSet<GitOid> = read_optional_git_file(&repo.git_dir.join("FETCH_HEAD"), "FETCH_HEAD")? ...
if is_local_work_ref(name) && !repo.is_bare && !cur.is_some_and(|oid| post_fetch_oids.contains(oid)) {
    unrestored_work_refs.push(name.clone());
```

**Failure mode:**
- **Misattribution.** Only `refs/heads/*`, `refs/stash` and `refs/bisect/*` get the "did this come from the fetch?" test. Every other ref that changed between snapshot and restore is blamed on the fetch.
  - The window covers the whole network fetch plus the scan.
  - A `git tag -a`, `git notes add`, `git replace`, or a second fetch in another terminal is silently deleted or reverted if verification then fails.
  - Tags have no reflog, so the user gets no trace.
- **Early abort.** The `?` on reading `FETCH_HEAD` (and on `for_each_direct_ref_oid`) runs before any ref is restored. An unreadable `FETCH_HEAD` post-fetch means no rollback at all, and in bare repos `FETCH_HEAD` is not even needed.
- **Unrecoverable report.** The "local work ref(s) changed and were not overwritten" message lists names only. A branch pruned by the fetch cannot be recreated because the old OID, which the snapshot holds, is not printed.

**Fix:**
- Apply the `FETCH_HEAD` membership test to all created or updated refs, not just work refs; report the rest instead of overwriting.
- Treat a `FETCH_HEAD` read failure as an empty set plus a recorded error, and still roll back.
- Print `name old→cur` OIDs for every ref left alone.

### P4-04 · Low · `doctor` flattens every finding to exit 1 and cannot reach a `--notebook` Notebook

**Location:** `src/main.rs`, `cmd_doctor`
```rust
return if report.ok { Ok(()) } else { Err(BoltError::policy("doctor --repair left one or more Notebook files as they were (see above)")) };
...
other => return Err(BoltError::policy(format!("unexpected argument `{other}` for `doctor`; ...
```

**Failure mode:**
- A damaged Notebook file gives exit 3 from `scan` but exit 1 from `doctor`. A file left with two records after `--repair` (class `TwoRecords`, exit 2) also gives exit 1. The typed classification is lost in `ok: bool`.
- `scan`, `verify`, `fetch` and `evidence` accept `--notebook <path>`; `doctor` rejects it.
- The exit-3 text in `error.rs` tells the user to run `git bolt doctor --repair`. For a custom Notebook that command inspects the default one and can report all-clear.

**Fix:**
- Have `doctor_report` and `doctor_repair` return `Result<_, BoltError>` (or carry the gravest `FailureKind`) and exit with it.
- Add `--notebook <path>` to `doctor`, and name the path in the exit-3 advice.

### P4-05 · Low · Witness-gated errors can be replayed or re-worded despite the "cannot be overwritten" claim

**Location:** `src/error.rs`
```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum FailureKind { ... CollisionProof(ProofWitness) ... }
pub fn of(kind: FailureKind, msg: impl Into<String>) -> Self
pub const fn kind(&self) -> FailureKind
pub fn prefix(mut self, ...) / pub fn with_note(mut self, ...)
```

**Failure mode:**
- The witness is `Copy` and is returned by `kind()`. Given any one genuine proof, `BoltError::of(real.kind(), "arbitrary text")` produces an exit-4 "PROOF OF A HASH COLLISION" about unrelated content.
- `prefix` and `with_note` mutate proved details in place; `cmd_fetch` already does `err.with_note(...)` on any kind.
- `join` re-mints a proof whose body includes unproved "also, …" lines.
- The doc comment says the fields are private so verified details cannot be overwritten. That is not true as written.

This needs in-process library misuse, so the CLI cannot be driven to a false exit 4 through it.

**Fix:**
- Make `of` refuse `CollisionProof` and `DetectorRefused`; give `evidence.rs` a `pub(crate)` constructor.
- Keep proved details in an immutable field and have `prefix`/`with_note`/`join` append to a separate `notes` field.
- Make the witnesses non-`Copy`, or bind them to a digest of the proved text.

### P4-06 · Low · `git bolt fetch` hard-codes `allow_shallow = true` and reuses a pre-fetch repo handle

**Location:** `src/main.rs`, `cmd_fetch`
```rust
let mut repo = GitRepo::open(Some(&cwd))...;          // before fetch
...
verify_tags_then_scan(&mut repo, &path, verify_sig, true, read_only)
```

**Failure mode:**
- `verify` and `scan` offer `--no-shallow`; `fetch` cannot be made strict. `--depth` and `--update-shallow` are not forbidden, so newly created grafts are always accepted.
- Conditional on `git.rs`: if `GitRepo` caches `shallow` (or pack/ref state) at open, verification after `--unshallow` or `--deepen` runs against stale grafts.

**Fix:** Add `--no-shallow` to `fetch`, and re-open `GitRepo` after the fetch returns.

### P4-07 · Low (conditional) · `git bolt policy --missing` is not validated at the CLI

**Location:** `src/main.rs`, `cmd_policy`
```rust
"--missing" => missing = Some(it.next()...as_str()),
...
set_missing_policy(global, pol)
```
`cmd_enable_disable` parses the same value with `MissingPolicy::parse`; `cmd_policy` passes the raw string.

**Failure mode:** If `set_missing_policy` does not validate, `policy --missing eror` or `policy --missing --global` writes junk into `bolt.missing`. Depending on how the reader falls back, that could silently downgrade the policy.

**Fix:** Parse with `MissingPolicy::parse` in `cmd_policy` and pass `pol.as_str()`.

### P4-08 · Low · Workflow claims cross-architecture parity for the Windows `.exe` but never checks it

**Location:** `.github/workflows/release-artifacts.yml`, `verify-reproducibility`
```sh
for base in git-bolt-x86_64-unknown-linux-gnu git-bolt-x86_64-pc-windows-gnu.exe; do
  cmp "dist-x86-a/$base" "dist-x86-b/$base"
```

**Failure mode:** The header says both independent Linux builders (x86-64 and AArch64) produce an identical `.crate` and `.exe`. The `.exe` is compared only between two x86-64 runners on the same image. A host-architecture-dependent difference would ship unnoticed.

**Fix:** Add `cmp` of `dist-arm/…exe` and `dist-arm-b/…exe` (plus sidecars) against `dist-x86-a`, or correct the header.

### P4-09 · Low · Build jobs keep the checkout token while running build scripts

**Location:** `.github/workflows/release-artifacts.yml`, `build-linux-and-windows` and `build-macos`

Both `actions/checkout` steps omit `persist-credentials: false`; only the staging job sets it. The Linux job then runs `docker run --rm -v "$PWD":/src ...`.

**Failure mode:** The `GITHUB_TOKEN` in `.git/config` is readable by cargo build scripts and by everything in the container. It is `contents: read` on a public repo, so impact is small.

**Fix:** Set `persist-credentials: false` in both build jobs. Optionally use `ref: refs/tags/<tag>` on release events so a same-named branch cannot be checked out (the `EVENT_SHA` guard already catches this, so today it is denial of service only).

### P4-10 · Low · The stamped `install.sh` has no digest of its own

**Location:** `install.sh` header; "Stage files for upload" step

**Failure mode:** The embedded digests pin the binaries, but the script is fetched from the same mutable release-asset store. Anyone who can replace a binary can replace the script. `to-upload/` contains no `install.sh.sha256` or `.b3`.

**Fix:** Emit sidecars for the stamped `install.sh`, and document a verify-then-run form next to the `curl | sh` line.

### P4-11 · Low · The terminology-hygiene test has blind spots

**Location:** `src/error.rs`, `nothing_in_src_outside_comments_says_collision`
```rust
text.split("#[cfg(test)]").next().unwrap().lines()
let checked = if is_doc { trimmed } else { line.split("//").next().unwrap() };
```

**Failure mode:**
- Scanning stops at the first `#[cfg(test)]`, so a single test-gated item mid-file hides everything after it.
- A string literal containing `//` (any URL) hides the rest of that line.

**Fix:** Strip only real `//` comments (not inside string literals), and skip only the body of test modules rather than everything after the first marker.

## Hardening notes (below finding threshold)

- `BoltError::join` indexes `found[0]` and panics (exit 101) on an empty vector; return `Option` or assert at call sites.
- `From<ChainError>` uses `_ => policy`; make the match exhaustive so a new disagreement kind cannot default to exit 1.
- `cmd_verify_history` should itself assert that `--expect blake3-v3:…` was compared (error if `links` or `links.digest` is `None`) rather than rely on the library.
- `PinCliArgs::load_policy` swallows a `GitRepo::open` error under `--personal` and silently drops the local-personal layer.
- Pass `--no-auto-maintenance` to the wrapped fetch so a detached gc does not rewrite the store during the scan.
- Non-UTF-8 arguments are rejected outright, so non-UTF-8 tag or rev names cannot be verified from the CLI on Unix. This fails closed.
- Conditional on `for_each_direct_ref_oid`: a symref such as `refs/remotes/<r>/HEAD` created by Git 2.48+ during fetch may survive rollback as a dangling ref.

## Checked and found sound

- **`install.sh`:** truncation-safe (`main "$@"` on the last line), verifies the hash before `chmod` or execution, installs with a same-directory `mv`, keeps HTTPS-only on redirects, and quotes correctly.
- **Workflow staging job:** validates `SOURCE_SHA` by regex before writing `$GITHUB_OUTPUT`, passes the tag through `env` rather than inline expansion, recomputes every sidecar, and has no write permissions.
- **`FetchSnapshot`:** the `update-ref -z` argument order and delete-before-upsert ordering are correct.
- **`is_forbidden_fetch_arg`:** covers every unambiguous abbreviation of the listed flags.
- **`error.rs`:** the exit-code table, rank order and first lines are internally consistent.
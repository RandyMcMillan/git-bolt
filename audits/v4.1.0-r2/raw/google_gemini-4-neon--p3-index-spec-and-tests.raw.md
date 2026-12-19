### Partition `p3-index-spec-and-tests` Audit Findings

---

#### P3-01 (`Medium`) — `tests/index.rs`: `scrub_git_env` escapes `TestDir` into shared `std::env::temp_dir()/.bolt-test-home`

- **Location:** `tests/index.rs`, `scrub_git_env` (lines 48–61), triggered by `index_update_incremental_noop_determinism_and_lookup_in_sha1_and_sha256` (lines 136–139), `index_fetch_untagged_commit_from_remote_offline_idempotency_and_rejects_poisoned_index` (line 255), `index_rule2_regressions_...` (lines 369, 386), and `index_v41_audit_regressions_...` (line 461).
  ```rust
  fn scrub_git_env(cmd: &mut Command, dir: &Path) {
      for k in GIT_LOCAL_ENV_VARS {
          cmd.env_remove(k);
      }
      let home = dir.parent().unwrap_or(dir).join(".bolt-test-home");
      let _ = fs::create_dir_all(&home);
      cmd.env("HOME", &home)
          .env("XDG_DATA_HOME", home.join("data"))
          .env("XDG_CONFIG_HOME", home.join("config"))
          .env("GIT_BOLT_NOTEBOOK", home.join("notebook"))
  ```
- **Concrete Failure Mode:**
  1. `TestDir::create(label)` creates `std::env::temp_dir().join("git-bolt-index-<label>-<pid>-<n>")`. Whenever `git`, `git_raw`, or `run_bolt` is called with `dir == TestDir::path()` (all commands in `index_update_incremental_noop_determinism_and_lookup_in_sha1_and_sha256`, plus bare-repo `init` and shallow `clone` calls in the other tests), `dir.parent()` evaluates to `std::env::temp_dir()` (e.g., `/tmp`).
  2. This creates and shares a single global `/tmp/.bolt-test-home` (including `GIT_BOLT_NOTEBOOK=/tmp/.bolt-test-home/notebook`) across all concurrent `nextest` test processes, across repeated test runs (since `TestDir::drop` never cleans up `/tmp/.bolt-test-home`), and across different Unix users on a shared host (where a `0700` `notebook` directory owned by another user causes permission errors).
  3. Because `index_update_incremental_noop_determinism_and_lookup_in_sha1_and_sha256` performs a `NotFound` lookup (line 229) that triggers Notebook fallback against `GIT_BOLT_NOTEBOOK`, any stale/corrupt/concurrently written state in `/tmp/.bolt-test-home/notebook` leaks directly into test outcomes.
- **Minimal Defensive Fix:**
  Initialize the repository inside a subdirectory `let repo = dir.path().join("repo"); fs::create_dir_all(&repo).unwrap();` in `index_update_incremental_noop_determinism_and_lookup_in_sha1_and_sha256`, and confine `home` inside `TestDir` in `scrub_git_env`:
  ```rust
  let base = if dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("git-bolt-index-")) {
      dir
  } else {
      dir.parent().unwrap_or(dir)
  };
  let home = base.join(".bolt-test-home");
  ```

---

#### P3-02 (`Medium`) — `tests/index.rs`: `.gitattributes` filter regression test is >99.9% vacuous

- **Location:** `tests/index.rs`, `index_v41_audit_regressions_remote_branch_filters_empty_repo_and_ref_confinement` (lines 437–450).
  ```rust
  git(&filt, &["config", "core.autocrlf", "true"]);
  fs::write(filt.join(".git/info/attributes"), "* text eol=lf\n").unwrap();
  for i in 1..=12 {
      make_commit(&filt, "data.txt", &format!("commit {i}\n"), &format!("c{i}"));
  }
  let h1_tip = bolt_id(&filt, "HEAD", false);
  let fu = run_bolt(&filt, &["index", "update"]);
  assert!(fu.status.success(), "index update under * text failed: {}", String::from_utf8_lossy(&fu.stderr));
  let fl = run_bolt(&filt, &["index", "lookup", &h1_tip, "--json"]);
  ```
- **Concrete Failure Mode:**
  1. This test is intended to prove `SPEC.md §6.4` rule 4 ("write raw shard blobs with Git attribute/smudge filters disabled").
  2. On object checkin (`hash-object`), `core.autocrlf = true` + `* text eol=lf` ONLY modifies input that happens to contain the exact 2-byte sequence `0x0D 0x0A` (`\r\n`).
  3. The `GBIX` 8-byte header contains no `0x0D 0x0A`, and a single-row SHA-1 shard has only 52 pseudo-random record bytes. The probability that `h1_tip`'s shard contains `0x0D 0x0A` is `~51 / 65536 ≈ 0.08%` (and `< 1%` across all 12 commits combined, while only `h1_tip` is looked up). If `--no-filters` were accidentally removed from shard writes, this regression test would still pass >99.9% of the time.
- **Minimal Defensive Fix:**
  Configure a deterministic clean filter immediately before `git bolt index update` (after the `make_commit` loop) so any filtered shard write unconditionally destroys the `"GBIX"` magic header on 100% of runs across Linux, macOS, and Windows (Git executes clean filters via POSIX `sh`):
  ```rust
  for i in 1..=12 {
      make_commit(&filt, "data.txt", &format!("commit {i}\n"), &format!("c{i}"));
  }
  git(&filt, &["config", "filter.boltcorrupt.clean", "printf CORRUPT"]);
  fs::write(filt.join(".git/info/attributes"), "* text eol=lf filter=boltcorrupt\n").unwrap();
  ```

---

#### P3-03 (`Low`) — `tests/index.rs`: `write_poisoned_index` spawns raw `git mktree` without `scrub_git_env` or exit-status check

- **Location:** `tests/index.rs`, `write_poisoned_index` (lines 119–121).
  ```rust
  let mut mkt = Command::new(resolve_real_git().unwrap()).current_dir(bare).args(["mktree"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
  mkt.stdin.take().unwrap().write_all(format!("100644 blob {b_oid}\t{:02x}\n", claimed_digest[0]).as_bytes()).unwrap();
  let root_tree = String::from_utf8(mkt.wait_with_output().unwrap().stdout).unwrap().trim().to_owned();
  ```
- **Concrete Failure Mode:**
  Unlike `git_raw`/`git`/`git_env`, this `Command` does not call `scrub_git_env` and ignores `status.success()`. When tests run in an environment where `GIT_DIR` or other `GIT_LOCAL_ENV_VARS` are set (e.g., `git rebase --exec`, git hooks, or CI wrappers), `git mktree` operates on the caller's repository rather than `bare`, polluting the caller's object store and causing subsequent `git commit-tree` in `bare` to fail.
- **Minimal Defensive Fix:**
  Build the `Command`, call `scrub_git_env(&mut cmd, bare)` before `.spawn()`, and assert `out.status.success()` before parsing `out.stdout`.

---

#### P3-04 (`Low`) — `SPEC.md`: Normative scope mismatch in §6.4 root-tree validation and missing `refs/bolt/index` exemption in §3.3

- **Location:**
  1. `SPEC.md` §6.4 Tree layout (line 301) vs. §6.4 Normative validation & security rule 1 (line 327):
     > Any entry named `<00..ff>` that is not `100644 blob`, or any duplicate `<00..ff>` name, MUST be rejected; non-`<00..ff>` root entries are ignored by v1 readers as a forward-compatibility extension point.
     >
     > Both local `index lookup` and remote `index fetch` inspect the requested `<00..ff>` entry via bounded root-tree lookup, rejecting non-`100644 blob` entries at that path.
  2. `SPEC.md` §3.3 `reference-transaction` hook and `bolt.missing` policy (lines 170–189) vs. §6.4 rule 5 (line 331):
     > For each update whose target changes to a non-zero object ID: ... 2. ... No other refs are local/operational. ... 5. If the peeled tip commit is not a carrying commit and the ref is NOT a local/operational ref (that is, any remote-tracking ref `refs/remotes/*`, tag `refs/tags/*`, `refs/replace/*`, or any ref in a bare repository): ... `error`: abort the transaction.
     >
     > 5. **Hook & audit isolation:** Strictly `refs/bolt/index` alone (never any ref under `refs/remotes/`, `refs/heads/`, or `refs/tags/`) is skipped by `reference-transaction`, `fsck`, `coverage`, and `scan`.
- **Concrete Failure Mode:**
  1. **Tree layout vs. rule 1:** Line 301 requires rejecting *any* non-`100644 blob` or duplicate `<00..ff>` entry in the root tree, whereas rule 1 limits `index lookup`/`index fetch` to inspecting only the *requested* `<00..ff>` path and omits mentioning duplicate-entry rejection at that path. Two conformant implementations can disagree on an index tree containing a valid queried shard `ab` alongside a symlink/subtree at `cd`, or a duplicate `ab` entry.
  2. **§3.3 vs. §6.4 rule 5:** An implementer following §3.3 directly will abort `refs/bolt/index` updates under `bolt.missing = error` (including in bare repos) and record GBIX shard blobs into the Notebook under `bolt.notebook = true`. Conversely, §6.4 rule 5 does not clarify that stdin line-format validation in §3.3 MUST still run before skipping `refs/bolt/index`.
- **Minimal Defensive Fix:**
  1. Align §6.4 Tree layout and rule 1: either require all readers to parse and validate the full root tree (it has at most 256 entries and is already transferred by `--depth=1 --filter=blob:none`), or explicitly distinguish full-tree validation (all `<00..ff>` entries) from single-shard lookup validation (the requested `<00..ff>` path, explicitly rejecting duplicate entries at that path).
  2. Add a sentence in §3.3 (after stdin line-format validation and before step 1) explicitly cross-referencing §6.4 rule 5: updates whose `<refname>` is exact `refs/bolt/index` are skipped (while all other refnames, including `refs/remotes/*/bolt/index`, follow steps 1–5).

---

#### P3-05 (`Low`) — `tools/controls.py`: Locale-dependent unclosed `open()` and `subprocess.run(..., text=True)` break on Windows non-UTF-8 locales

- **Location:** `tools/controls.py`, `main` (lines 581, 603, 605, 607, 624).
  ```python
  orig = open(full).read()
  ...
  open(full, "w").write(orig.replace(old, new, 1))
  try:
      res = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True)
  finally:
      open(full, "w").write(orig)
  ```
- **Concrete Failure Mode:**
  On Windows without `PYTHONUTF8=1`, `open()` and `subprocess.run(..., text=True)` default to the active ANSI codepage (e.g., `cp1252` or `cp932`). Any Rust source file in `CONTROLS`/`FRONTIER_CONTROLS` (or test stdout/stderr) containing UTF-8 bytes unmapped in that codepage (such as `0x9D` in `”` or `0x90` in `←` under `cp1252`, or `§`/`—` under CJK locales) raises `UnicodeDecodeError`, aborting `tools/controls.py`. Additionally, omitting `with` leaves write handles open until GC rather than deterministically closing before `cargo` reads the file, and omitting `newline="\n"` rewrites LF Rust sources as CRLF.
- **Minimal Defensive Fix:**
  Use context managers with explicit UTF-8 encoding and LF newlines (`with open(full, "r", encoding="utf-8") as f:` and `with open(full, "w", encoding="utf-8", newline="\n") as f:`), and pass `encoding="utf-8", errors="replace"` to every `subprocess.run(..., text=True)` call.
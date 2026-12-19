# Audit of `git-bolt` v4.1.0-r2, partition p3-index-spec-and-tests

**Result: FAIL — 14 concrete defects (9 Medium, 5 Low), no Critical or High.**

This partition contains only `SPEC.md`, `tests/index.rs` and `tools/controls.py`. I could not inspect `src/index.rs`, `src/main.rs` or `src/hooks/*`, and nothing was compiled or run. Findings that depend on implementation behaviour are marked "cross-check in src".

---

## Medium

### P3-01 — Medium — "existing `--into` ref stays untouched" assertion is vacuous

**Location:** `tests/index.rs`, `index_rule2_regressions_rewind_oracle_sha256_fetch_relative_remote_shallow_and_missing_local`

```rust
write_poisoned_index(&bare256, dir.path(), ObjectFormat::Sha256, dig_s1, &s2);
let f_poison = run_bolt(&cli256, &["index", "fetch", "../remote256.git", &h1_s1, "--into", "refs/heads/pinned-h3"]);
...
assert_eq!(git(&cli256, &["rev-parse", "refs/heads/pinned-h3"]).trim(), s2, "existing --into ref must stay untouched on failed fetch");
assert!(!cli256.join(".git/FETCH_HEAD").exists(), ...);
```

**Failure mode:**
1. `refs/heads/pinned-h3` already holds `s2`, and the poisoned candidate is also `s2`.
2. An implementation that wrongly writes the unverified candidate into `--into` before failing leaves the ref at `s2`, so the assertion passes.
3. `s2` is already present locally, so the target fetch may be a no-op and the `FETCH_HEAD` assertion is weakly exercised.
4. The `client2` scenario in the other fetch test is the one that certainly performs a target fetch and then fails, and it has no `FETCH_HEAD` assertion.
5. No test anywhere asserts that `remote.*.promisor`, `remote.*.partialclonefilter` or `extensions.partialclone` are absent after a fetch, although §6.4 rule 5 requires it.

**Fix:**
- Create a third commit `s3` and fetch it into `refs/heads/pinned-s3` before poisoning.
- Poison `h1_s1 -> s2`, fetch `h1_s1 --into refs/heads/pinned-s3`, and assert the ref is still `s3`.
- In both failure scenarios (`client2` and `cli256`) assert no `FETCH_HEAD`, an unchanged `git for-each-ref` snapshot, and empty `git config --get-regexp '(promisor|partialclonefilter|partialclone)'`.

### P3-02 — Medium — incremental-vs-rebuild determinism (§6.4 rule 4) is never exercised

**Location:** `tests/index.rs`, tests 1 and 4

```rust
// test 1: --rebuild is run only after the FULL build, before the incremental step
let out_reb = run_bolt(repo, &["index", "update", "--rebuild", "--json"]);
...
// test 4:
assert!(j_shrink.contains("\"incremental\":false"), ...);
...
assert_eq!(commit_after_shrink, commit_after_rebuild, "incremental and clean rebuild commit OIDs must match bit-for-bit");
```

**Failure mode:**
- Test 1 compares a full build with a rebuild. After the only genuinely incremental update (`j3`, `"incremental":true`), no rebuild comparison follows.
- Test 4 compares an automatic rebuild (already asserted `"incremental":false`) with `--rebuild`, so it compares rebuild to rebuild despite the assertion message.
- A merge bug in the incremental path (wrong `kinds` OR-merge, row order, stale row) would produce an index that differs from the canonical one and pass every test.

**Fix:**
- After `j3` in test 1, record `rev-parse refs/bolt/index`, run `index update --rebuild --json`, and assert `"updated":false` with an identical OID.
- Additionally clone the repo, run `index update` there, and assert the same OID to cover cross-writer determinism.

### P3-03 — Medium — filter-disable regression test detects the bug in about 1% of runs

**Location:** `tests/index.rs`, `index_v41_audit_regressions_remote_branch_filters_empty_repo_and_ref_confinement`

```rust
git(&filt, &["config", "core.autocrlf", "true"]);
fs::write(filt.join(".git/info/attributes"), "* text eol=lf\n").unwrap();
for i in 1..=12 { make_commit(&filt, "data.txt", ...); }
```

**Failure mode:**
1. `* text eol=lf` alters a shard only if its bytes contain an adjacent `0x0D 0x0A` pair.
2. Twelve plain commits give about 12 rows of 52 bytes, so the chance is roughly 624/65536 ≈ 1% per run.
3. Commit dates are not pinned, so digests differ on every run.
4. If shard writes regress to filtered `hash-object`, the test passes about 99% of the time and fails randomly otherwise.
5. `tools/controls.py` has no planted fault for this rule.

**Fix:** make the corruption deterministic.
- After creating the commits, set `filter.poison.clean "exit 1"` and `filter.poison.required true`.
- Write `* filter=poison` to `.git/info/attributes`.
- Then run `index update` and `index lookup`; any filtered write now fails every time.
- Add a matching planted control that removes the no-filter flag.

### P3-04 — Medium — test `HOME` and Notebook resolve to a shared, predictable, never-cleaned directory

**Location:** `tests/index.rs`, `scrub_git_env`

```rust
let home = dir.parent().unwrap_or(dir).join(".bolt-test-home");
...
.env("XDG_DATA_HOME", home.join("data")).env("XDG_CONFIG_HOME", home.join("config")).env("GIT_BOLT_NOTEBOOK", home.join("notebook"))
```

**Failure mode:**
1. In test 1, `repo = dir.path()`, so `dir.parent()` is `std::env::temp_dir()`. The same happens for `git(dir.path(), …)` calls in other tests.
2. `HOME`, `XDG_*` and `GIT_BOLT_NOTEBOOK` therefore point at `$TMPDIR/.bolt-test-home`, shared by the SHA-1 and SHA-256 iterations, all parallel nextest processes, all past runs and all local users.
3. `TestDir::drop` never removes it.
4. `look_miss` (which expects exit 1) triggers the Notebook fallback and reads that shared Notebook. A stale or damaged shard left by any earlier or concurrent process turns exit 1 into exit 2 or 3.
5. On a multi-user host another user can pre-create the directory. Git honours `$XDG_CONFIG_HOME/git/attributes` even with `GIT_CONFIG_GLOBAL` set to the null device, so a planted attributes file would affect `git add` and `hash-object` in the tests.

**Fix:**
- Give `TestDir` a `home()` under its own root and pass it explicitly to `scrub_git_env`; never derive it from `parent()`.
- Also set `XDG_CACHE_HOME`.

### P3-05 — Medium — ref-confinement witness covers only the hook, accepts any error, and never proves fsck/scan skipping

**Location:** `tests/index.rs`, test 5 and `index_unobtrusive_with_hooks_fsck_coverage_scan_and_notebook_fallback_on_not_found`; `tools/controls.py`, `v41_is_index_ref_rejects_remote_branch`

```rust
let res = git_bolt::hooks::verify_ref_batch(&mut r, &[upd]);
assert!(res.is_err(), "remote branch `refs/remotes/origin/bolt/index` must NOT bypass bolt.missing=error");
...
assert!(scan.status.success(), "scan with refs/bolt/index failed: ...");
```

**Failure mode:**
- `is_err()` is satisfied by any error (store error, config error), not specifically the `bolt.missing=error` rejection.
- The call is a synthetic in-process `RefUpdate`. The remote that was set up is never actually fetched, so stdin parsing in `src/hooks/events.rs` is not exercised.
- Only `refs/remotes/origin/bolt/index` through the hook is tested. `refs/heads/bolt/index`, `refs/tags/bolt/index` and the `fsck`, `coverage` and `scan` paths are untested. If any of those uses its own predicate, the single planted fault in `is_index_ref` will not catch a bypass (cross-check in src).
- `scan` and `fsck` returning success does not show they skipped `refs/bolt/index`. A `scan` that records the index commit and shard blobs into the Notebook also succeeds.

**Fix:**
- Replace the synthetic call with a real `git fetch origin` in `watcher`. Assert it fails, stderr contains `bolt.missing=error`, and `refs/remotes/origin/bolt/index` is absent.
- Create `refs/remotes/x/bolt/index`, `refs/heads/bolt/index` and `refs/tags/bolt/index`, and assert `fsck`, `coverage` and `scan` report or record each of them.
- For the real `refs/bolt/index`, assert the Notebook holds no row for the index commit OID or shard blob OIDs after `scan`.

### P3-06 — Medium — §6.4 leaves the root tree unbounded and contradicts itself on duplicate/non-blob scope

**Location:** `SPEC.md §6.4`

> "Any entry named `<00..ff>` that is not `100644 blob`, or any duplicate `<00..ff>` name, MUST be rejected; non-`<00..ff>` root entries are ignored by v1 readers…"

> "…inspect the requested `<00..ff>` entry via bounded root-tree lookup, rejecting non-`100644 blob` entries at that path."

**Failure mode:**
- No numeric bound is given, although the preamble says stated caps are normative. A malicious root tree with millions of "ignored" extension entries must be read and parsed, which is a memory and CPU denial of service, and it still conforms.
- The first sentence requires whole-tree validation. The second requires only the requested path. Two conformant readers can disagree on the same tree, for example when shard `cd` is a symlink or duplicated and the lookup is for `ab`.
- Duplicate detection is impossible with a first-match lookup such as `ls-tree <tree> -- ab` (cross-check in src).

**Fix:** state all of the following normatively.
- The root tree object MUST be at most a fixed size (for example 1 MiB), checked from the object header before buffering.
- Readers MUST parse the raw tree once and reject any non-`100644 blob` or duplicate `<00..ff>` entry anywhere in it, not only at the requested path.

### P3-07 — Medium — §3.3 contradicts §6.4 rule 5; symbolic `refs/bolt/index` and `--into` semantics are unspecified

**Location:** `SPEC.md §3.3` and `§6.4`

> §3.3: "For each update whose target changes to a non-zero object ID: … Run chain verification"

> §6.4 rule 5: "Strictly `refs/bolt/index` alone … is skipped by `reference-transaction`"

> §6.4 rule 4: "publish atomically via compare-and-swap ref update on `refs/bolt/index`"

**Failure mode:**
- §3.3 is the normative hook algorithm and has no carve-out. An implementer following it will reject `index update` in bare or `bolt.missing=error` repositories.
- Nothing says how a symbolic `refs/bolt/index` is handled. If it is a symref to `refs/heads/main`, a dereferencing compare-and-swap writes the orphan index commit onto the branch. A skip keyed on the refname also lets `ref:` updates through unverified (cross-check in src).
- `--into <ref>` has no stated rules for:
  - namespace, including whether `--into refs/bolt/index` is allowed (it would then be hook-skipped);
  - names beginning with `-`;
  - agreement with a §4 digest pin in the refname;
  - symbolic targets;
  - old-value compare-and-swap between the offline probe and the write (the "concurrent ref updates" threat);
  - overwriting a non-fast-forward existing ref.
- `<remote-or-url>` values beginning with `-` (argument injection) are not addressed, and no test uses a named remote.

**Fix:**
- Add the exemption to §3.3: applies only to exact `refs/bolt/index`, only for direct (non-`ref:`) updates, with symbolic values failing.
- Require `--no-deref` and rejection of a symbolic `refs/bolt/index` by all readers and writers.
- Specify `--into` as a `check-ref-format`-valid name under `refs/`, not equal to `refs/bolt/index`, direct-only, pin-agreeing, and updated with compare-and-swap on the probed old value.
- Require `--` or rejection for remotes and refs beginning with `-`.
- Add tests for each.

### P3-08 — Medium — candidate semantics are inconsistent and let an untrusted index suppress a resolvable lookup

**Location:** `SPEC.md §6.4` rules 2 and 3

> "cap returned candidates per digest at `8` in ascending raw OID byte order"

> "Every locally available candidate commit MUST be cryptographically verified … MUST fail fast"

> "falls back to … Notebook whenever `refs/bolt/index` is absent or has no matching H1 entry"

**Failure mode:**
1. A poisoned shard lists 8 non-existent OIDs that sort below the genuine OID for digest D.
2. The cap silently drops the genuine row, so "every candidate" cannot be honoured.
3. No candidate is local, so lookup exits 1.
4. The Notebook fallback is suppressed because a matching H1 entry exists.
5. A lookup that would succeed with no index at all now fails.

Separately, multi-candidate results are legitimate (§5.1: plain and stamped counterparts share H1), but the spec does not say whether success requires all local candidates to verify or just the first, nor which OID is printed. The outcome therefore depends on OID order.

**Fix:**
- Treat more than 8 matching rows as an explicit error, or iterate all rows.
- Run the Notebook fallback whenever the index yields no locally available candidate, not only when there is no matching row.
- Define that all local candidates are verified, that any exit 2/3/4 fails, and that the lowest verified OID is printed.

### P3-09 — Medium — the offline `--into` probe's "non-fatal" clause conflicts with the never-mask rule

**Location:** `SPEC.md §6.4` rule 2

> "if the existing `--into` target does not match the requested digest, the probe is non-fatal and normal remote fetch proceeds"

Rule 3 says exit 2/3/4 "must never be masked".

**Failure mode:** the spec does not separate a clean tip-digest inequality from other probe failures. Examples are a broken commitment inside the existing ref's chain (exit 2), a damaged Notebook or cache (exit 3) and a collision proof (exit 4). An implementation that swallows all probe errors then proceeds to the network and can end with exit 0 or 1, masking a 3 or 4 (cross-check in src).

**Fix:**
- Specify that only "ref absent", "ref not a commit" and "chain verified but tip digest ≠ requested" are non-fatal.
- Every other probe error propagates with its own exit code.
- Add a test with a corrupt Notebook shard plus an existing `--into` ref.

---

## Low

### P3-10 — Low — no normative bound on fetch subprocesses or on writer overflow of the shard cap

**Location:** `SPEC.md §6.4` rule 5 ("bounds and sanitizes remote stderr") and the shard format ("capped at `16 MiB` per shard")

**Failure mode:**
- Only stderr is bounded. A remote that ignores `--filter`, sends a huge pack, or stalls forever is not covered by any stated timeout or size limit, despite the "subprocess hangs" threat.
- Writer behaviour is undefined once a shard exceeds 322,638 SHA-1 rows or 262,143 SHA-256 rows. Digests can be ground to a chosen first byte in about 256 tries each, so one pusher can overflow a shard and either break `index update` permanently or cause an oversize shard that every reader rejects.
- Objects fetched from an unverified candidate remain in the target object store; the spec is silent on this.

**Fix:**
- Specify a wall-clock and low-speed timeout, kill-and-reap behaviour, and a scratch size limit.
- Specify that a writer MUST fail with a distinct error on shard overflow and never emit a shard over 16 MiB.

### P3-11 — Low — harness spawns and in-process library calls bypass the environment scrub

**Location:** `tests/index.rs`, `write_poisoned_index`, `GIT_LOCAL_ENV_VARS`, and in-process `GitRepo::open` / `add_blake3_headers_to_commit` / `verify_ref_batch`

```rust
let mut mkt = Command::new(resolve_real_git().unwrap()).current_dir(bare).args(["mktree"])...
let b_oid = git(bare, &["hash-object", "-w", sf.to_str().unwrap()])
```

**Failure mode:**
- `mktree` is the only git spawn without `scrub_git_env`, and its exit status is unchecked. With an ambient `GIT_DIR` (tests run from a hook or worktree) the tree lands in the wrong repository.
- `hash-object -w <path>` runs path filters on the binary shard, the opposite of rule 4.
- In-process library calls inherit the developer's real `HOME`, global config and `GIT_BOLT_NOTEBOOK`. With a global `bolt.notebook=true`, `verify_ref_batch` could write test objects into the developer's real Notebook (cross-check whether `GitRepo::open` scrubs).
- The scrub list omits `GIT_SHALLOW_FILE`, `GIT_GRAFT_FILE`, `GIT_NO_REPLACE_OBJECTS`, `GIT_REPLACE_REF_BASE`, `GIT_PREFIX`, `GIT_IMPLICIT_WORK_TREE`, `GIT_ALLOW_PROTOCOL` and `GIT_TEMPLATE_DIR`.
- `.git/info/attributes` is written without `create_dir_all`, which fails when no init template is installed.

**Fix:**
- Route `mktree` through a scrubbed helper and assert its status.
- Use `hash-object -w --no-filters`.
- Replace in-process calls with CLI subprocesses.
- Extend the scrub list to match `git rev-parse --local-env-vars` plus the two extra variables above.

### P3-12 — Low — `controls.py` reads and writes sources with locale encoding and newline translation

**Location:** `tools/controls.py`, `main`

```python
orig = open(full).read()
...
open(full, "w").write(orig.replace(old, new, 1))
```

**Failure mode:** on Windows the default encoding is the ANSI code page and newlines are translated.
- Any source with a UTF-8 byte undefined in cp1252 (for example `”` or `←`) or invalid in cp932 raises `UnicodeDecodeError`.
- LF-checked-out files are rewritten as CRLF on restore.
- The script is otherwise Windows-aware (`git-bolt.exe`).

**Fix:** use `open(full, encoding="utf-8", newline="")` for both reads and writes.

### P3-13 — Low — normative §6.4 rules with no test and no planted control

**Location:** `tools/controls.py` (four index-era controls) and `tests/index.rs`

No witness in this partition covers:
- local `index lookup` candidate verification (the planted fault covers only fetch);
- `flags != 0`, `shard_byte` mismatch, `oid_len` mismatch, and the 16 MiB size-before-buffer check;
- tolerance of reserved `kinds` bits and filtering before ambiguity detection;
- ambiguous-prefix rejection and the 8-candidate cap;
- non-blob, symlink, `100755` and duplicate tree entries;
- `--hint-only --allow-shallow` rejection (only `--strict` is tested);
- the `blake3:<hex>` query form, odd-length prefixes (only 10 and 12 hex are used), uppercase, and 7- or 65-hex rejection;
- `index fetch` rejecting short prefixes;
- scratch isolation (hooks, `ext::`, submodules) and stderr sanitisation;
- the hook, `fsck`, `coverage` and `scan` skip call sites.

**Fix:** add one planted fault and witness per rule, at minimum lookup-verify, kinds-filter-before-ambiguity, non-blob entry, flags, and the size cap.

### P3-14 — Low — weak or fragile assertions

**Location:** `tests/index.rs`

- **Tree layout:** `ls_tree_blobs` discards mode and type, and the check is `k.len() == 2 && !k.contains('/')`. Shards emitted as `100755` or `120000`, or named `ZZ`, pass. Assert mode `100644`, type `blob`, and a name matching `[0-9a-f]{2}`.
- **Canonical commit:** checked with three `contains`/`ends_with` calls. An extra header such as `gpgsig` or `encoding` passes. Compare against the exact bytes `tree <oid>\nauthor …\ncommitter …\n\ngit-bolt index v1\n`.
- **Shallow refusal:** the clone is taken after `reset --hard c1`, when the source's only history is one root commit. Refusal then relies on Git still writing `.git/shallow` for a root tip at `--depth=1`. Clone from a source with at least two commits.
- **Empty repository:** the test never asserts that the first update creates the ref on the canonical empty tree.

---

## Minor

`SPEC.md`'s front matter is stale relative to §6.4. The status line says "`git-bolt` `2.0` specification". Layer 4 and the §6 introduction describe "three strictly parsed text formats", but §6.4 adds a fourth, binary one. Reader behaviour for a non-canonical index commit (parents, different author or message) is unspecified, though the tests rely on readers accepting one. Update the preamble and state that readers ignore everything in the index commit except its tree.
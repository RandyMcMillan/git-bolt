# Audit of partition p3-index-spec-and-tests (`git-bolt` v4.1.0, `26db2fb7`)

**Result: 14 concrete defects — 5 Medium, 9 Low, no Critical or High.** This is not a PASS.

Only `SPEC.md`, `tests/index.rs` and `tools/controls.py` were in the partition, and I ran nothing. Each finding is tagged:

- **[confirmed]** — provable from the three files alone.
- **[cross-check]** — the spec text is defective or fail-open as written; whether the code shares the defect must be checked in the named `src/` file.

---

## Medium

### P3-01 — Medium — Name-based hook/audit exemption also covers an ordinary remote branch called `bolt/index` [cross-check: `src/hooks/*`]

- **Location:** `SPEC.md` §6.4 rule 5:
  > "`refs/bolt/index` (and `refs/remotes/*/bolt/index`) is skipped by `reference-transaction`, `fsck`, `coverage`, and `scan`"

  `tests/index.rs::index_unobtrusive_with_hooks_fsck_coverage_scan_and_notebook_fallback` asserts only the positive skip.
- **Failure mode:**
  1. Under the default refspec `+refs/heads/*:refs/remotes/origin/*`, a remote branch `refs/heads/bolt/index` lands at `refs/remotes/origin/bolt/index`. That is byte-identical to the exempted pattern.
  2. A hostile remote publishes a branch `bolt/index` holding arbitrary history (contradictory `bolt-links`, plain commits under `bolt.missing=error`, objects conflicting with the Notebook).
  3. `git fetch` skips §3.3 entirely for that ref: no chain verification, no missing-policy check, no Notebook check, no evidence capture.
  4. `fsck`, `scan` and `coverage` then skip it permanently.
  5. Content consumed without a local ref update is never verified: `git archive origin/bolt/index`, `git checkout origin/bolt/index -- .`, `git show origin/bolt/index:path`.
- **Fix:** Never exempt by name inside `refs/remotes/`. Exempt only the exact configured local index ref, and only after the target commit's tree passes the GBIX structural validation. Track remote indexes under a non-branch namespace such as `refs/bolt/remotes/<name>/index`. Add a negative test: a remote branch `bolt/index` with a plain tip under `bolt.missing=error` must be rejected and must appear in `fsck`.

### P3-02 — Medium — Integration tests inherit `GIT_*` and the user's real Notebook/evidence location [confirmed]

- **Location:** `tests/index.rs`, `git_raw` and `run_bolt_env`:
  ```rust
  cmd.current_dir(dir).args(args).env("GIT_CONFIG_GLOBAL", NULL_CFG).env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_TERMINAL_PROMPT", "0");
  ```
  The in-process `GitRepo::open(Some(repo))` calls inherit the same environment. Nothing removes `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, `GIT_CONFIG_COUNT/KEY_*/VALUE_*` or `GIT_CONFIG_PARAMETERS`. Only one of the four tests sets `GIT_BOLT_NOTEBOOK`; none overrides `HOME` or `XDG_DATA_HOME`.
- **Failure mode:**
  1. Run the suite from a context that exports an absolute `GIT_DIR` (a hook in a linked worktree, `git rebase -x 'cargo nextest run'`, some CI wrappers). `current_dir(dir)` is then ignored. The tests would run `git init`, `git config user.name`, `git commit`, `git update-ref HEAD <stamped>`, `git branch -D side` and `git reset --hard -q <c1>` against the developer's real repository.
  2. `f_bad`, `look_bad` and `f_poison` deliberately trigger exit-2 `StatedDigest` disagreements with the default Notebook path in effect. If index disagreements capture evidence (as the pins and Notebook paths do, per `controls.py`), every test run writes never-deleted files into the real `~/.local/share/git-bolt/notebook/evidence/`.
  3. The Notebook fallback of `index lookup` (exercised in test 3) reads the real Notebook in the other tests. `look_miss == Some(1)` then depends on host state; a damaged real Notebook would give exit 3.
- **Fix:** In both helpers, `env_remove` every name printed by `git rev-parse --local-env-vars`, plus `GIT_CONFIG_COUNT`, `GIT_CONFIG_PARAMETERS`, `GIT_NAMESPACE` and `GIT_CEILING_DIRECTORIES`. Set `HOME`, `XDG_DATA_HOME`, `XDG_CONFIG_HOME` and `GIT_BOLT_NOTEBOOK` to paths inside the `TestDir`. Apply the same scrub around the in-process `GitRepo::open` calls.

### P3-03 — Medium — Workflow scan scope is specified as `*.yml` only [cross-check: `src/pins/policy.rs`]

- **Location:** `SPEC.md` §6.3:
  > "Workflow YAML files (`.github/workflows/*.yml`) are strictly read-only"

  This is the only definition of the scan set.
- **Failure mode:** GitHub Actions executes `.github/workflows/*.yaml` identically. An implementation that follows the spec never sees `uses: evil/action@main` in `release.yaml`. `unlisted = error`, floating-ref rejection, lock enforcement and `signed-tag` are all bypassed silently, and `verify pins` exits 0.
- **Fix:** Specify and implement `*.yml` and `*.yaml`. Add a regression test with a floating ref in a `.yaml` file. If the code already scans both, correct the spec.

### P3-04 — Medium — §3.2 step 3 leaves the outcome undefined when a pinned tip digest cannot be computed under `allow_shallow` [cross-check: `src/chain/verify.rs`]

- **Location:** `SPEC.md` §3.2 step 3:
  > "compute `tip`'s `b3_commit` if not yet memoized and fail if it differs"

  §5.1 says a plain shallow graft's edge "cannot be recomputed" and that missing parents are "acceptable". The control pattern in `tools/controls.py` shows the comparison is over an optional value: `(Some(exp), Some(actual)) if actual != exp => (`.
- **Failure mode:**
  1. `git fetch --depth=1 origin tag v1.2.3+blake3-<H>` where the tip is a plain commit (the common case for unstamped upstreams).
  2. `b3_commit(tip)` needs every ancestor, so it is not computable; `actual` is `None`.
  3. The spec does not say whether this is a failure, a store error or a pass. A reading in which "missing parents are acceptable at a graft" wins makes the pin unenforced, yet §5.3 promises the hook checks it "during `git fetch`".
- **Fix:** Add normative text: "If an expected digest was supplied and the tip's `b3_commit` cannot be computed (including because of a shallow boundary), verification MUST fail; it MUST NOT be reported as verified or skipped." Confirm the `(Some(_), None)` arm in `verify.rs` errors, and add a planted-fault control for that arm.

### P3-05 — Medium — §4 pin grammar has drifted from the code and silently ignores wrong-case prefixes [confirmed drift; case issue cross-check: `src/hex.rs`]

- **Location:** `SPEC.md` §4 step 2, third reject rule:
  > "has length `>= 40` with no `'-'` separator"

  versus the code line quoted in `tools/controls.py` (`v4_hex_pin_double_hyphen_rejected`):
  ```rust
  payload.split(['~', '^', '@', ':', '-']).any(|seg| seg.len() >= 40 && seg.bytes().all(|b| b.is_ascii_hexdigit()))
  ```
  Step 2 also matches only tokens "starting with `"blake3-"`" (case-sensitive).
- **Failure mode:**
  1. `refs/tags/v1+blake3--<64hex>` or `v1+blake3-x-<64hex>`: the spec's three reject rules all miss (the payload contains `-` and does not start with 8 hex digits). A spec-conformant verifier treats the ref as unpinned and passes; the shipped code rejects. The normative text is the fail-open one.
  2. `v1+BLAKE3-<64hex>` or `v1+Blake3-<64hex>`: not a pin token at all, so it is silently unpinned. Uppercase hex in the payload, by contrast, "MUST be rejected". On case-insensitive loose-ref stores (macOS, Windows), the lowercase name a user types resolves to that ref, which was fetched without pin enforcement.
- **Fix:** Replace the third rule with the implemented one ("any `~ ^ @ : -`-separated segment of ≥40 hex digits"). Add: "a token matching `blake3-` ASCII-case-insensitively but not byte-exactly MUST be rejected as a malformed pin." Mirror both in `hex.rs` and in the vectors.

---

## Low

### P3-06 — Low — Notebook `tree` records are single-valued, but `b3_tree` depends on gitlink context [cross-check: `src/notebook.rs`]

- **Location:** `SPEC.md` §6.2 (`tree\t<git-oid>\t<b3>`; a different digest for the same OID "MUST be rejected as a disagreement"), §3.3 note ("records and checks every verified commit, tree, and blob"), and §2.2 (a gitlink is encoded `0x02||sub_b3` or `0x01`/`0x03` depending on the carrying commit's `bolt-gitlink` headers).
- **Failure mode:** Git tree `T` contains a submodule. Commit A carries `bolt-gitlink` for it; commit B (a plain revert or amend back to `T`) does not. Both verify, with two different `b3_tree(T)` values. Recording both under OID `T` is an exit-2 `SeenTwice`/`NotebookRecord` on an intact history. Recording only the first makes the outcome order-dependent.
- **Fix:** State in §6.2 that the recorded digest is the context-free digest (every gitlink encoded `0x01`/`0x03`), or that trees with a gitlink descendant under a non-empty assertion map are not recorded. Add a test with one tree under two contexts.

### P3-07 — Low — Exit-code assertions accept any failure, including panics and wrong classes [confirmed]

- **Location:** `tests/index.rs`:
  ```rust
  assert!(!def_look.status.success(), "default lookup must fail when hinted commit is not locally verifiable");
  assert!(!sh_upd.status.success(), "shallow repo must refuse index update");
  assert!(!run_bolt(&repo, &["index", "lookup", &h1_side]).status.success(), "deleted branch commit must be absent");
  ```
  Also substring JSON checks such as `j1.contains("\"total_h1\":4")`, which match `40` or `41`.
- **Failure mode:** A panic (exit 101), a false exit 4, or exit 3 on these paths all satisfy `!success()`. Exit-code honesty is the property under test and is not actually pinned.
- **Fix:** Assert `status.code() == Some(1)` (or the intended class) and that stderr contains no `panicked`. Match JSON numbers with a trailing delimiter (`"total_h1":4,` or `}`).

### P3-08 — Low — The "rebuild oracle" is tautological; the untrusted-published-ref rule is untested [confirmed]

- **Location:** `tests/index.rs::index_rule2_regressions_…`:
  ```rust
  assert!(j_shrink.contains("\"incremental\":false"), ...);
  ...
  assert_eq!(tree_after_shrink, tree_after_rebuild, "incremental and clean rebuild root trees must match bit-for-bit");
  ```
- **Failure mode:**
  - The test first asserts the shrink update was a full rebuild, then compares it with another full rebuild. The real incremental path (test 1, step 3) is never compared against `--rebuild`, so a mis-merged dirty shard goes undetected.
  - §6.4 rule 4 ("separate trusted local incremental checkpoints from untrusted published refs") has no test. In the poisoned-index test, `src` fetches the poisoned `refs/bolt/index` but `index update` is never run afterwards. An implementation that incrementally extends the poisoned ref would keep the forged `h1_c1 → c3` row.
- **Fix:**
  - After the incremental update in test 1, record `refs/bolt/index^{tree}`, run `--rebuild`, and assert equality.
  - After the poisoned fetch in `src`, add a commit, run `index update --json`, and assert `"incremental":false` and that `index lookup <h1_c1>` returns `c1` with exit 0.

### P3-09 — Low — Witness-less controls count any failure as "caught"; no timeout; thin index coverage [confirmed]

- **Location:** `tools/controls.py`:
  ```python
  cases = [(*case, None) for case in CONTROLS] + FRONTIER_CONTROLS
  ...
  if res.returncode != 100 or "failed" not in (res.stdout + res.stderr):
  ...
  if witness and f"test {witness} ... FAILED" not in res.stdout + res.stderr:
  ```
- **Failure mode:**
  - Every entry in `CONTROLS` runs the whole suite with `witness=None`. That list holds all the evidence, exit-code, read-only and `doctor --repair` controls. Any unrelated or flaky test failing produces `CAUGHT`, contradicting the file's own comment ("Require that test to fail, not an unrelated failure").
  - `subprocess.run` has no `timeout`. A mutation that makes a loop non-terminating (for example `ignore_malformed_ref_tx_line` replacing a `return Err` with `continue;`) would hang the gate forever.
  - Only two index controls exist. Nothing plants a fault in local `index lookup` verification, `--into` preservation, `reserved == 0`, kind/`shard_byte`/`oid_len` checks, full-digest-only fetch, or shallow refusal.
- **Fix:** Give every `CONTROLS` entry a named witness and apply the same `test {witness} ... FAILED` check. Pass `timeout=` and treat expiry as a failure. Add controls for the rule 1–4 checks listed above.

### P3-10 — Low — Mutation harness uses locale-encoded, newline-translating, unclosed file I/O [confirmed]

- **Location:** `tools/controls.py`:
  ```python
  orig = open(full).read()
  ...
  open(full, "w").write(orig.replace(old, new, 1))
  ```
- **Failure mode:** The script has Windows handling (`git-bolt.exe`), but on Windows the default text encoding is cp1252. Any source file containing a UTF-8 byte undefined in cp1252 (for example U+201D `”`, bytes `E2 80 9D`) raises `UnicodeDecodeError` and aborts the gate. On non-refcounting interpreters the unclosed write handle may not be flushed before `cargo` starts, so the mutant is not built.
- **Fix:** `with open(full, encoding="utf-8", newline="") as f:` for the read and both writes.

### P3-11 — Low — Full-history anchor verification does not require any BLAKE3 trailer [cross-check: `src/anchor.rs`, `src/pins/mod.rs`]

- **Location:** `SPEC.md` §6.1 rule 5:
  > "recompute `b3_tree` (when `Bolt-Tree:` is present) and `b3_commit` (when `Bolt-Commit:` or a §4 name pin is present)"

  Only `--tree-only` mode has a "MUST be present".
- **Failure mode:** A validly signed tag with no `Bolt-*` trailer and no name pin passes full-history anchor verification with nothing bound in BLAKE3. For a signed-only repository with no lock entry (the control file shows `is_signed_only()` exists), the result is only SHA-1-strength, which is what the tool exists to prevent.
- **Fix:** Require `Bolt-Commit:` or a §4 name pin in full-history mode for any `signed-tag` policy line. Absence should be exit 1, not success.

### P3-12 — Low — §2.3 step 5 (bodyless commit) is ambiguous and non-injective under one reading [confirmed, spec text]

- **Location:** `SPEC.md` §2.3 step 5:
  > "`header_bytes.split('\n')` emits any trailing empty element as a blank line, and if at least one header line or parent line was emitted, strip the single trailing `\n`."
- **Failure mode:** It is unspecified whether the emitted `tree` line or the blank element counts as a "header line". Under the reading "tree does not count, blank does", raw `tree X` gives `tree <b3>\n` unstripped, and raw `tree X\n` gives `tree <b3>\n\n` stripped to `tree <b3>\n`. Two distinct raw commits then share one `b3_commit`, and independent implementations can diverge.
- **Fix:** State the rule as a byte formula, for example: "if the separator is absent, the output is `join('\n', emitted_lines)` where `emitted_lines` includes the tree line, parent lines, and a final empty element iff `header_bytes` ends in `\n`." Add both edge cases to `vectors/v1*.json`.

### P3-13 — Low — Terminology hygiene: an unproved disagreement is called a "collision" [confirmed]

- **Location:**
  - `SPEC.md` §6.2: "failing atomically with zero partial writes on collision". This comes one sentence after the spec states that only two distinct objects constitute proof of a collision.
  - `tools/controls.py`: `"skip_notebook_collision_reject"`.
- **Failure mode:** This violates the v4.0.0 rule that unproved disagreements are never called collisions, inside the normative text that defines exit 2 versus exit 4.
- **Fix:** Use "on disagreement" and rename the control `skip_notebook_disagreement_reject`.

### P3-14 — Low — §6.4 does not specify H1/H3 family selection or the Notebook fallback; no cross-family negative test [confirmed gap]

- **Location:** `SPEC.md` §6.4 rule 2 ("Prefix lookups accept `8..=64` lowercase hex characters") and `tests/index.rs`, which uses bare hex for H1, `blake3-v3:<hex>` for H3, and asserts a `"notebook "` fallback source.
- **Failure mode:** The spec never says a bare digest selects `h1/` only, that `blake3-v3:` selects `h3/` only, or that the Notebook fallback exists and obeys rule 3. An implementation that searches both families for a bare digest lets an H3 row answer an H1 query. No test asserts that an H3 hex queried bare, or an H1 hex queried with `blake3-v3:`, exits 1.
- **Fix:** Add to rule 2: "the query's profile label selects exactly one family; a miss MUST NOT fall through to the other family; Notebook-derived candidates are hints subject to rule 3." Add both negative lookups to test 1.
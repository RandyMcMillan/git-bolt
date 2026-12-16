# Audit of `git-bolt` v3.0.0, partition p7-spec-v1-pins (`SPEC.md`, `src/pins/policy.rs`, `src/pins/mod.rs`)

**Result: not a PASS.** I found three High defects, three Medium and three Low. All three High findings let a pull request hide an unpinned third-party `uses:` from `git bolt verify pins` and `git bolt lock`.

Everything here was traced by reading the code; nothing was compiled or run. Where a finding depends on code outside this partition, I say so.

---

## High

### P7-01 — High — A job named `run` hides a flow-style `uses:` from the scanner

**Location:** `src/pins/policy.rs`, `line_opens_flow` (the same exemption is in `flow_depth_delta`)

```rust
if let Some((k, v)) = stripped.split_once(':') {
    if k.trim() != "run" {
        let val = strip_yaml_doc_and_properties(v);
        if val.starts_with('{') || val.starts_with('[') {
            return true;
```

**Failure mode:** `run` is a valid job ID, and a job body may be a flow mapping.

```yaml
jobs:
  run: { runs-on: ubuntu-latest, steps: [ { uses: evil-org/evil-action@main } ] }
```

1. `parse_uses_after_dash` sees no `uses` prefix and calls `detect_unsupported_uses_syntax`.
2. `line_opens_flow` returns `false` because the key is `run`, so `contains_flow_uses_key` never runs.
3. `scan_line` does not track flow depth either, and returns `Ok(None)`.
4. The floating action is invisible, and `verify pins` reports clean.

A job-level reusable workflow hides the same way: `run: { uses: evil/repo/.github/workflows/x.yml@main }`.

**Fix:** Delete the `k.trim() != "run"` guard in `line_opens_flow`, and the matching early return in `flow_depth_delta`. A YAML plain scalar cannot begin with `{` or `[`, so `run: {…` is always a flow node and the exemption protects nothing valid. Add a regression test with a job ID of `run`.

---

### P7-02 — High — Multi-line quoted scalars desynchronise the line scanner

**Location:** `src/pins/policy.rs`, `YamlBlockState::scan_line`, `strip_yaml_comment_outside_quotes`, `flow_depth_delta`

```rust
if trimmed.is_empty() || trimmed.starts_with('#') {
    return Ok(None);
}
...
if is_yaml_block_scalar_header(rhs.trim()) {
    self.block_indent = Some(key_indent);
    return Ok(None);
}
```

and, in the quote handling, `if !closed { break; }`.

Each line is scanned with fresh quote state. An unterminated quote is silently tolerated, so the continuation line of a quoted scalar is parsed as if it were outside quotes.

**Failure mode A (continuation line read as a comment):**

```yaml
    steps: [ { name: "a
      #", uses: evil-org/evil-action@main } ]
```

1. Line 1 opens the flow; the unterminated `"` just stops the bracket counter.
2. Line 2 starts with `#` after trimming, so it is skipped as a comment.
3. In YAML, line 2 is `name: "a #"` followed by a real `uses:` key.

**Failure mode B (continuation line read as a block-scalar header):**

```yaml
    steps: [ { name: "a
      b: |
        c", uses: evil-org/evil-action@main } ]
```

1. Line 2 (`b: |`) is inside the quoted string in YAML.
2. The scanner sets `block_indent = 6`, even though `flow_depth > 0`.
3. Line 3, and every later line indented more than 6, is skipped as block-scalar content.

**Failure mode C (block context, lenient parsers only):** a continuation line such as ` y: | #"` at indent 1 sets `block_indent = 1`, which swallows the rest of the file. This needs a parser that accepts under-indented quoted continuations; I believe the libyaml family does, but did not confirm it for GitHub's parser.

**Fix:**
- Fail closed when a quote that begins a token is unterminated on its line (error: "multi-line quoted scalar not supported"). Alternatively, carry quote state across lines.
- Never set `block_indent` while `self.flow_depth > 0`.
- Add both snippets above as regression tests expecting `Err`.

---

### P7-03 — High — A mid-word apostrophe is treated as an opening quote and hides `uses:`

**Location:** `src/pins/policy.rs`, `contains_flow_uses_key`, `flow_depth_delta`, `strip_yaml_comment_outside_quotes`

```rust
let (tok, is_suspicious_escape, is_quoted) = if b == b'"' || b == b'\'' {
    let (end, closed, has_escape) = scan_yaml_quoted(bytes, i);
```

```rust
b'\'' | b'"' => {
    let (end, closed, _) = scan_yaml_quoted(bytes, i);
```

In YAML a quote only opens a quoted scalar at the start of a token. `a 'b` and `d'` are ordinary plain scalars.

**Failure mode A (single line):**

```yaml
      - { name: a 'b, uses: evil-org/evil-action@main, with: { k: d' } }
```

1. `contains_flow_uses_key` reads `a`, then treats `'b, uses: … k: d'` as one quoted token.
2. The `uses` key is inside that token, so the function returns `false`.
3. YAML sees `name: "a 'b"`, `uses: evil-org/evil-action@main`, `with: {k: "d'"}`, which is a valid step.

**Failure mode B (depth desync):**

```yaml
    steps: [ { name: it's, with: { a: b's } }, { name: y's, with: { w: v's },
      id: z, uses: evil-org/evil-action@main } ]
```

1. In `flow_depth_delta`, each apostrophe pair hides one `{`, so line 1 nets to 0 while the real depth is 2.
2. Line 2 is scanned as block context, starts with `id:`, and is classified `NonUses`.

**Fix:**
- In all three functions, call `scan_yaml_quoted` only when the quote is at a token start. That means start of line, or preceded by ASCII whitespace, `,`, `[`, `{`, or a separator colon.
- As defence in depth, in any flow line fail closed if `uses`, optionally followed by a closing quote and whitespace, is followed by `:` anywhere in the raw line. A false positive there is an error, not a bypass.

---

## Medium

### P7-04 — Medium — Local composite actions are never scanned

**Location:** `src/pins/policy.rs`, `parse_uses_after_dash` and `collect_workflow_files`

```rust
if val.starts_with("./") || val.starts_with(".\\") || val.starts_with("docker://") {
    return Ok(UsesLine::IgnoredUses);
}
```

**Failure mode:**
1. A PR adds `.github/actions/build/action.yml` (composite) containing `uses: evil-org/evil-action@main`.
2. The workflow references it as `uses: ./.github/actions/build`, which is `IgnoredUses`.
3. Only `*.yml` / `*.yaml` directly inside the given workflow paths are parsed, so the composite action's `uses:` lines are never seen under `unlisted = error`.

**Fix:** For `./` values, resolve the path inside the worktree, refusing symlinks and `..` escapes. Scan `action.yml` / `action.yaml` there with the same `YamlBlockState`, recursively with a visited set. If full support is deferred, fail closed on local-action `uses:` unless an explicit `--allow-local-actions` is passed, and document the gap in §6.3.

---

### P7-05 — Medium — `git bolt lock` prunes entries the spec says MUST be preserved

**Location:** `src/pins/mod.rs`, `lock_pins`

```rust
workflow_repos.insert(pin.repo.clone());
if policy.is_signed_only() {
    continue;
}
...
for (k, &v) in &existing {
    if !workflow_repos.contains(&k.0) {
        desired.entry(k.clone()).or_insert(v);
    }
}
```

SPEC §6.3 defines standalone entries by `(repo-spec, git-oid)` and says `lock` MUST preserve them. The code preserves by repo only.

**Failure mode:**
1. `ci.yml` uses `actions/checkout@A` and `release.yml` uses `actions/checkout@B`; both are locked.
2. `git bolt lock .github/workflows/ci.yml` drops the `B` row because the repo appears in a scanned workflow.
3. With an ungoverned repo and `unlisted = ignore`, `verify_pins` then skips `B` silently, so a previously verified pin becomes unverified.
4. The recorded digest is also lost, so re-locking `B` later is a fresh trust-on-first-use.

A second path: adding a `signed-tag` rule makes the repo signed-only, and every existing row for it (including `commit`-scoped rows) is dropped. That happens without the collision check and without the downgrade refusal.

**Fix:** Preserve every existing `(repo, oid)` key not referenced by a scanned workflow, as the spec says, and prune only under an explicit `--prune`. For signed-only repos, keep the existing rows, or verify them at their recorded scope before removal. Update the doc comment that currently says "prunes stale SHAs of workflow repos".

---

### P7-06 — Medium — `SPEC.md` does not classify `bolt-links blake3-v3` commits consistently

**Location:** `SPEC.md` §2.3 step 3, §3.1 and §5.2

> Plain commit (`status: absent`): contains no `bolt-tree`, `bolt-parent`, or `bolt-gitlink` headers of any algorithm.

> Unsupported-only commit (`status: unsupported`): contains no `blake3` headers, and one or more `bolt-*` headers whose algorithm token is … other than `blake3`

**Failure mode:**
- A commit carrying only `bolt-links blake3-v3 …` satisfies both definitions at once.
- The §2.3 strip list does not include `bolt-links `, so under H1 that header is copied verbatim into `CanonicalCommit`. Nothing in this document states whether that is intended.
- Two conforming H1 implementations can therefore disagree on status, on `bolt.missing` handling, and on whether H1 of a v3-stamped commit equals H1 of its plain counterpart. The second point affects `+blake3-` pins, `Bolt-Commit:` anchors, `commit:` lock rows and Notebook rows.
- §5.2 still says the hook "inserts `bolt-*` headers" and that the new signature covers `b3_tree` and `b3_parent`, which contradicts the v3-writer note in §3.1.

I could not see `SPEC-v3.md`, so it may already settle this; if so, `SPEC.md` needs the cross-reference.

**Fix:** Add one normative paragraph to §3.1 and §2.3 stating that under `git-bolt-blake3-v1` a `bolt-links` header is not an overlay header. It should say the header is copied verbatim and bound by H1, and that a commit with only `bolt-links` has H1 status `absent` (or whichever outcome the code implements). Enumerate the exact header names in the "unsupported-only" definition instead of writing `bolt-*`. Add a v1 conformance vector with a `bolt-links` header, and update the §5.2 wording.

---

## Low

### P7-07 — Low — Credentials in mapped or custom remote URLs are echoed to output

**Location:** `src/pins/mod.rs`, `ls_remote_matching_refs`, `run_temp_fetch`, `fetch_and_compute`, `map_chain_err`

```rust
let ctx = format!("git ls-remote {}", sanitize_for_tty(remote_url));
...
let safe_url = sanitize_for_tty(remote_url);
```

**Failure mode:** With `--map org/private=https://x-access-token:TOKEN@github.com/org/private.git`, any fetch or chain failure prints the full URL, userinfo included, to stderr and CI logs. `sanitize_for_tty` strips control characters, not secrets.

A related gap: `validate_remote_spec` rejects only ASCII control bytes. A URL repo-spec in a PR-controlled `pins.lock` can carry C1 controls such as U+009B, and it is printed raw in the "conflicting lockfile entries" and "MISSING PIN … standalone" messages.

**Fix:** Redact userinfo (`scheme://***@host/...`) before formatting any message. Reject non-ASCII and C1 bytes in `validate_remote_spec`, or pass `repo` through `sanitize_for_tty` at every print site.

---

### P7-08 — Low — Untrusted remotes can consume unbounded time, memory and disk

**Location:** `src/pins/mod.rs`, `run_temp_git` and `fetch_and_compute`

```rust
scrubbed_git_cmd(real_git, None).current_dir(dir).env("GIT_TERMINAL_PROMPT", "0").args(args).output()
...
vec!["refs/heads/*:refs/bolt-tmp/heads/*".into(), "refs/tags/*:refs/bolt-tmp/tags/*".into()]
```

**Failure mode:**
- `.output()` buffers the whole `ls-remote` advertisement with no cap.
- There is no timeout or low-speed abort, so a stalling remote hangs `verify pins`. Whether an `ssh://` remote can also block on an interactive prompt depends on what `scrubbed_git_cmd` sets, which I could not see.
- The wildcard fallback at `commit` scope downloads every branch and tag of the remote.
- A failed fetch is not cached, so N workflow lines naming the same failing `repo@sha` cause N full retries.
- `String::from_utf8_lossy` on ref names turns a non-UTF-8 tag into a refspec that cannot exist, which fails the whole signed-tag fetch.

**Fix:** Stream `ls-remote` stdout with a byte cap. Set `-c http.lowSpeedLimit=… -c http.lowSpeedTime=…`, `GIT_SSH_COMMAND="ssh -oBatchMode=yes"` and an overall deadline. Drop the wildcard fallback at `commit` scope, or bound it. Cache `Err` results per `(url, oid, scope)`. Skip ref names that are not valid UTF-8.

---

### P7-09 — Low — Canonical encoding of an all-zero tree mode is undefined

**Location:** `SPEC.md` §2.2

> Leading `'0'` digits from stock Git trees MUST be stripped (for example, `040000` becomes `40000`).

**Failure mode:** A tree entry with mode `0` or `000` is "a valid 32-bit unsigned integer" in ASCII octal. Stripping leading zeros yields either an empty mode or `0`, and the spec does not say which. Independent implementations of the permanent H1 profile can produce different `b3_tree` values for the same stored bytes.

**Fix:** State the rule the frozen implementation already follows (for example "strip leading zeros but keep one digit", or "reject"). Add a positive or negative vector to `vectors/v1.json` and `vectors/v1-sha256.json`.

---

## Could not verify from this partition

- **Bare temp repo discovery.** `run_temp_git` relies on `current_dir(dir)` to find the bare repo. If `scrubbed_git_cmd` does not set `GIT_DIR` or override `safe.bareRepository`, users with `safe.bareRepository=explicit` will see every pin fetch fail. That fails closed, but with a confusing error.
- **H1 in lock rows.** `rep.digest` and `compute_commit_tree_digest_oid` must return H1 for `(tree|commit):blake3:` rows. If v3 changed what `VerifyReport.digest` means for `bolt-links` commits, lock rows would silently mix H1 and H3.
- **v3 refname pins.** Under §4 as written, a token `blake3-v3-<hex>` is a descriptive name, not a pin, even when truncated. The v3 pin parser should apply its own malformed-pin rules to that prefix.
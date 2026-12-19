# `git-bolt` v4.1.0-r2, partition `p1-index-core`: audit findings

**Verdict: FAIL — 13 concrete findings (2 High, 5 Medium, 6 Low).** This is a source-reading audit only; nothing was compiled or run. Several findings depend on code outside this partition (`chain/verify.rs`, `cache.rs`, `git.rs`, `hooks/inspect.rs`), and each says where.

---

### IDX-01 — High — `index update` skips the invalid-commitment check for memoised commits

**Location:** `src/chain/cache.rs`, `DigestCache::cached_commit_ids`; consumed in `src/index.rs`, `update_index`.

```rust
CommitMemo::Checked(Value::Known(d), info) | CommitMemo::Cut(d, info) if info.links.digest.is_some() => {
    return Some((Some(*d), info.links.digest));
}
```
```rust
let (h1, h3) = if let Some(pair) = session.cached_commit_ids(oid) { pair } else {
    let rep = inspect_commit_chain_in_session_oid(...)?;
    if let Some(msg) = rep.status.failure_message() { return Err(BoltError::stated_digest(...)) }
```

**Failure mode:**
1. `rev-list` emits children before parents, so inspecting a tip memoises every ancestor as `Checked(..)`.
2. `Checked` memos can carry non-`Verified` statuses; `verified_count()` filters on `status == Verified` and `info.fact()` returns `Option`, which both imply this.
3. When the loop reaches an ancestor, the memory hit returns `(h1, h3)` and `rep.status.failure_message()` is never evaluated for it.
4. An ancestor with an invalid stated commitment under a plain descendant is therefore indexed with exit 0. The same commit as a branch tip aborts with exit 2.

The outcome depends on ref topology and masks exit 2 (property 1). This holds unless `verify.rs` guarantees a failing commit is never stored as `Checked(Value::Known, links.digest = Some)`; nothing in this partition enforces that.

**Fix:** return the status alongside the digests and reject failures in `update_index`. Alternatively, restrict the memory branch to `info.status == CommitmentStatus::Verified` or a state where `info.fact(..)` is `Some`, and fall through to `inspect_commit_chain_in_session_oid` otherwise.

---

### IDX-02 — High — Frontier commit hits bypass `cuts_hit` and drop open claims

**Location:** `src/chain/cache.rs`, `cached_commit_ids` (frontier branch).

```rust
match self.lookup(oid)? {
    Fact::Plain(h1, h3, ..) | Fact::Carrying(h1, h3, ..) | Fact::Named(h1, h3, ..) => Some((Some(h1), Some(h3))),
```

**Failure mode:** `blob()`, `get_plain_tree_memo()` and `load_cut()` all do `self.cuts_hit.insert(*oid)`, and `load_cut` resolves `claims_id` into `open_claims`. This path does neither; `..` discards `claims_id`.

1. Tips T1 and T2 are both warm in the frontier, each with `claims_id != 0`.
2. `index update` serves both from `lookup`, so `cuts_hit` stays empty and `prior_claims` stays empty.
3. `needs_replay()` requires `cuts_hit.len() > 1 && !prior_claims.is_empty()`, so it returns false.
4. The multi-cut session is accepted without the cut-free replay, and `persist_stamp()` proceeds.

This is the cross-cut replay bypass the v4.1.0 hardening targets (property 5). It also means a detached claim in T1 about a subject now visible behind T2 is never re-checked before T1 is indexed. If `load_cut` later runs for an OID already consumed here, the cut count is still under-reported.

**Fix:** implement the frontier branch as `self.load_cut(oid)` followed by a read of the resulting `CommitMemo::Cut`. That records `cuts_hit`, loads the claim set, and returns `None` when the claim set is unavailable. Add a Lean/Rust vector for two commit cuts consumed via `cached_commit_ids`.

---

### IDX-03 — Medium — `index fetch --into` fast path swallows every error class

**Location:** `src/index.rs`, `fetch_index`.

```rust
if let Some(existing_oid) = resolve_exact_ref_opt(repo, into)?
    && verify_candidate_commit(repo, query.kind, &exact_digest, &existing_oid, true, opts.strict).is_ok()
```

**Failure mode:**
1. `--into refs/heads/x` already exists and verifying it raises a non-policy failure (store or collision class, or an invalid commitment on that commit).
2. `.is_ok()` discards the error and execution continues to the network path.
3. The command ends with exit 0 or exit 1, and the ref whose verification just failed is silently overwritten (see IDX-04).

This contradicts the fail-closed contract documented on `verify_candidates_locally` (property 1).

A second defect: `existing_oid` comes from `for-each-ref` unpeeled. For an annotated tag, the fast path reports the tag object's OID as `git_oid`, while the slow path always reports a commit OID. This assumes `inspect_revision_links` peels its revision argument.

**Fix:** match on the error. Treat only `FailureKind::PolicyOrInvalid` and the plain "different digest" outcome as a fast-path miss, and return everything else. Peel `existing_oid` to a commit before verifying and reporting.

---

### IDX-04 — Medium — `--into` publish is an unconditional, non-CAS overwrite

**Location:** `src/index.rs`, `fetch_index`.

```rust
run_git_checked(repo, &["update-ref", "--no-deref", into, &new_hex], None, ...)
```

**Failure mode:** the ref is read once for the fast path, then network fetches and verification run, then the ref is written with no `<oldvalue>`.
- A concurrent push or commit to that ref in the window is silently clobbered.
- An existing branch pointing elsewhere is force-moved.
- A symbolic ref is replaced by a direct ref.

`update_index` already does this correctly with `expected_old`.

**Fix:** capture the pre-state and pass it: `update-ref --no-deref <into> <new> <old-or-zero-oid>`. Refuse to move an existing ref that points elsewhere unless an explicit force flag is given.

---

### IDX-05 — Medium — `existing_commit_mask` turns Git failures into "candidate absent"

**Location:** `src/index.rs`, `existing_commit_mask`.

```rust
if !out.status.success() { return Ok(vec![false; oids.len()]); }
...
if lines.len() != oids.len() { return Ok(vec![false; oids.len()]); }
```

**Failure mode:**
1. `cat-file --batch-check` fails or returns short output (corrupt object database, I/O error, killed child).
2. `verify_candidates_locally` skips every candidate.
3. The result is `policy("no locally available commit could be verified")`, exit 1, for what is a repository failure.

This is a downgrade to exit 1 (property 1). In `update_index` the same path only forces a rebuild, which is safe.

**Fix:** return an error of the store-failure kind in both branches. Keep the "treat as not incremental" behaviour only at the `update_index` call site (`.unwrap_or(false)` there).

---

### IDX-06 — Medium — No timeout or size bound on remote-driven subprocesses

**Location:** `src/index.rs`: `run_bounded_status_stderr`, `read_blob_bounded_in`, `drain_bounded_stderr`, and the fetch calls in `fetch_index`.

```rust
let err_bytes = drain_bounded_stderr(child.stderr.take());   // reads to EOF
let status = child.wait()
```

**Failure modes:**
- **Stalled remote.** A remote that stalls mid-pack blocks the scratch fetch, the up-to-8 candidate fetches, and the lazy blob fetch inside `cat-file --batch` (where `read_line` blocks) indefinitely. There is no deadline and no low-speed limit.
- **Inherited stderr pipe.** `child.kill()` signals only the direct `git` process. A surviving transport helper (`git-remote-*`, `ssh`, a local `upload-pack`, the lazy-fetch `git fetch`) keeps the write end open, so `err_h.join()` and `drain_bounded_stderr` never see EOF. This is a hang plus an orphaned process.
- **Unbounded bytes on disk.** The 16 MiB check runs only after the lazy fetch has stored the blob. The `--depth=1` fallback (no filter) downloads all shards of any size. `blob:none` still pulls arbitrarily large subtrees hung under ignored non-`<00..ff>` names. Each candidate fetch pulls arbitrary history into the target object database before verification.

All three violate property 2.

**Fix:**
- Add a watchdog deadline with kill and reap; on Unix use `process_group(0)` and kill the group, on Windows a job object.
- Pass `-c http.lowSpeedLimit=… -c http.lowSpeedTime=…` and make the deadline cover all transports.
- Use `--filter=combine:blob:none+tree:1` for the scratch fetch and fetch the single shard blob explicitly.
- Poll the scratch or quarantine directory size and abort above a cap.

---

### IDX-07 — Medium (conditional) — Root-tree listing depends on cwd; incremental base not sanity-checked

**Location:** `src/index.rs`: `read_index_shards`, `lookup_index`, `update_index`.

```rust
&["ls-tree", &index_commit.to_hex()]
&["ls-tree", &idx_oid.to_hex(), "--", query.shard_name()]
(if cp.tips.is_empty() { shard_map.is_empty() } else { existing_commit_mask(..)... })
```

**Failure mode:** `git ls-tree` without `--full-tree` is relative to the cwd prefix. This applies if `GitRepo::cmd()` runs in the caller's cwd with a discovered work tree; `git.rs` is not in this partition.

1. The user runs `git bolt index update` from `sub/`.
2. The listing is empty, so `shard_map` is empty.
3. The `else` arm never checks `!shard_map.is_empty()`, so the incremental path is taken.
4. A new index containing only the delta commits is published with a matching checkpoint. All earlier rows are lost until `--rebuild`.

Under the same condition, `lookup` from a subdirectory reports `NotFound`. Independently of cwd, a checkpoint with tips paired with a shard-less tree is accepted as a valid base (stale-checkpoint case).

**Fix:** use `ls-tree --full-tree -z` in all three places and parse NUL-separated records. Require `!shard_map.is_empty()` when `cp.tips` is non-empty and the old tips cover at least one commit; otherwise rebuild.

---

### IDX-08 — Low — `--into` accepts the reserved, audit-skipped `refs/bolt/index`

**Location:** `src/index.rs`, `validate_target_ref`.

**Failure mode:** `git bolt index fetch <remote> <id> --into refs/bolt/index` is accepted.
- The verified user commit is written to the one ref that `reference-transaction`, `fsck`, `coverage` and `scan` skip.
- The local index is destroyed.
- On case-insensitive filesystems with the files backend (macOS, Windows), `refs/Bolt/Index` aliases the same loose ref.

This touches properties 4 and 6.

**Fix:** reject `--into` when the refname equals, or is under, `refs/bolt/` compared ASCII-case-insensitively.

---

### IDX-09 — Low — Untrusted index shadows the local Notebook; candidate cap allows crowd-out

**Location:** `src/index.rs`: `lookup_index` (`if matches!(lookup, ShardLookup::NotFound) && query.kind == IndexKind::H1`) and `lookup_shard` (`if oids.len() < MAX_CANDIDATES_PER_DIGEST`).

**Failure mode:**
- A poisoned shard lists digest D with 8 bogus OIDs that sort below the real one. The real row is cut off by the cap, verification fails, and the Notebook (which has the correct mapping) is never consulted.
- For prefix queries, an index listing one digest suppresses the Notebook's knowledge of a second matching digest. Ambiguity detection is only as good as the untrusted index.

No wrong commit is accepted. The effect is denial of lookup, and prefix uniqueness is weaker than the output suggests.

**Fix:** for H1, merge Notebook candidates with index candidates before verification. Choose the up-to-8 survivors after `existing_commit_mask` in local lookup. For non-exact queries, union the digests from both sources before deciding ambiguity.

---

### IDX-10 — Low — Definite digest mismatch classified as policy (exit 1)

**Location:** `src/index.rs`, `verify_candidate_commit`.

```rust
IndexKind::H1 if report.digest != Some(*expected_digest) => Err(BoltError::policy("could not verify H1 digest ... (incomplete or shallow history)"))
```

**Failure mode:** when the digest is `Some(other)`, this is a real mismatch but is reported as exit 1 with a misleading "shallow" message. Whether this is reachable depends on `inspect_revision_links` always converting an expected-digest mismatch into a failing status (not in this partition). The H3 arm has the same shape.

**Fix:** split the arms. `Some(d) if d != expected` returns `BoltError::stated_digest(..)`; only `None` returns the policy error.

---

### IDX-11 — Low — Branch tips that fail to peel are silently dropped

**Location:** `src/index.rs`, `collect_user_commit_tips`.

```rust
if let Ok(commit) = crate::chain::peel_to_commit_oid(repo, &oid) { tips.insert(commit); }
```

**Failure mode:** a `refs/heads/*` ref pointing to a missing or corrupt object is skipped. The update publishes an incomplete index and a checkpoint, and exits 0. A store failure is masked as success.

**Fix:** skip only tags whose peeled target is a non-commit. Propagate every other peel error, and all errors under `refs/heads/`.

---

### IDX-12 — Low — Incremental update is not forward-compatible

**Location:** `src/index.rs`: `update_index` → `decode_shard` → `encode_shard`, and `write_root_tree`.

**Failure mode:** this needs a checkpoint that matches an index this binary did not write — for example a later v1 writer sharing the checkpoint format — or a forged checkpoint.
- `decode_shard` preserves reserved `kinds` bits, then `encode_shard` rejects them with `invalid GBIX v1 writer kinds bitmask`. The error does not suggest `--rebuild`.
- `write_root_tree` silently discards the non-`<00..ff>` extension entries that readers are told to tolerate.

**Fix:** if any carried-over row has reserved bits or the tree has extension entries, fall back to a full rebuild (`incremental = false`). Do not error or silently drop.

---

### IDX-13 — Low — Ambiguity path is untested in this file; test comment is wrong

**Location:** `src/index.rs`, `gbix_unified_roundtrip_merging_forward_compat_and_golden_bytes`.

**Failure mode:** the comment says "Ambiguous H3 prefix returns raw 32-byte digests for both d1 and d2", but the assertions are `NotFound` and `Found`. `d1` and `d2` differ at byte 2, so no 8-hex prefix can match both. `ShardLookup::Ambiguous`, `MAX_AMBIGUOUS_REPORTED`, and filtering by `kinds` before ambiguity are not exercised here (property 6).

**Fix:** add digests that share at least 4 bytes and assert:
- `Ambiguous([d1, d2])` for the shared prefix;
- `Found` when one row lacks the wanted kind bit;
- the 8-entry cap.

---

### Not verifiable from this partition

These rely on code outside `p1-index-core` and should be confirmed there:

- **`scrubbed_git_cmd` environment.** It must remove `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_OBJECT_DIRECTORY` and `GIT_CONFIG_*`. Otherwise, when run from a hook or alias, the scratch `init`/`config remote.origin.promisor` commands hit the target repository (property 3).
- **Config-defined hooks.** `core.hooksPath=/dev/null` does not disable Git 2.54 `[hook]` config hooks. Scratch isolation holds only if global and system config are nulled.
- **`repo.cmd()` defaults.** It should set `GIT_NO_LAZY_FETCH=1` and `GIT_NO_REPLACE_OBJECTS=1`. Otherwise `existing_commit_mask` on untrusted OIDs can trigger promisor fetches, and `rev-list` follows `refs/replace/*`.
- **Target candidate fetch hardening.** It lacks the scratch fetch's `protocol.ext.allow=never`. It also sets `GIT_BOLT_SUPPRESS_REF_TX_HOOK=1`, although a bare-OID fetch should make no ref update; dropping the suppression would fail safe.
- **`hash_shard_files_batched` paths.** It overrides `current_dir` and passes relative file names. Absolute paths would be safer if `repo.cmd()` ever uses `-C`.
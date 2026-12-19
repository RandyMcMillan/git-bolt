**Verdict: not a PASS.** I found 11 concrete defects in `src/index.rs` and `src/chain/cache.rs`, plus one lower-confidence observation; `src/lib.rs` is clean.

I reviewed only the three files in this partition and nothing was compiled or run. Where a finding depends on code outside the partition (`inspect_revision_links`, `scrubbed_git_cmd`, `Frontier::publish`, the callers of `is_index_ref`), I say so in the finding.

---

## P1-01 — High — `is_index_ref` classifies an ordinary remote branch as the index ref

**Location:** `src/index.rs`, `is_index_ref`
```rust
refname == DEFAULT_INDEX_REF || (refname.starts_with("refs/remotes/") && refname.ends_with("/bolt/index"))
```

**Failure mode:**
1. The default fetch refspec `+refs/heads/*:refs/remotes/origin/*` never maps `refs/bolt/index` under `refs/remotes/`. It does map the branch `refs/heads/bolt/index` to `refs/remotes/origin/bolt/index`.
2. Anyone with push access creates a branch named `bolt/index` (or `x/bolt/index`, since the test is `ends_with`).
3. Every clone then holds a normal remote-tracking branch for which `is_index_ref` returns true. Per the doc comment, hooks, `scan`, `fsck` and `coverage` treat it as an "untrusted lookup hint ref", i.e. exempt it from branch verification.
4. The unit test asserts `!is_index_ref("refs/heads/bolt/index")` but `is_index_ref("refs/remotes/origin/bolt/index")`, so the asymmetry is baked in.

The impact depends on how the callers act on the predicate, which is outside this partition.

**Fix:** Match only `DEFAULT_INDEX_REF` exactly. If a tracking copy is wanted, define a namespace that no default refspec can populate (for example `refs/bolt/remotes/<name>/index`) and match that exactly. Never suffix-match under `refs/remotes/`.

---

## P1-02 — High — Exit-2/3/4 failures during candidate verification are masked or downgraded to exit 1

**Location:** `src/index.rs`, `verify_candidates_locally` and `fetch_by_blake3`
```rust
Err(e) if e.kind() == FailureKind::StatedDigest => return Err(e),
Err(e) => { if first_policy_err.is_none() { first_policy_err = Some(e); } }
...
if let Some(oid) = verified { return Ok(oid); }
```
```rust
Err(e) if e.kind() == FailureKind::StatedDigest => return Err(e),
Err(e) => return Err(fetch_err.unwrap_or(e)),
```

**Failure mode:** Only `StatedDigest` is fail-fast. Every other kind that `inspect_revision_links(...)?` can propagate (`NotebookRecord`, `TwoRecords`, `SeenTwice`, `DetectorRefused`, `OwnFiles`, `CollisionProof`) is stored as a "policy" error.
- **Masked by success:** the index lists candidates `[A, B]` for one digest. Verifying A raises, say, `NotebookRecord` or `OwnFiles`; B verifies. The function returns `Ok(B)` and the process exits 0.
- **Downgraded by an attacker:** in `fetch`, an untrusted remote index adds one unfetchable junk OID to the candidate list. `fetch_err` is set, so any non-`StatedDigest` error from verifying the real candidate is replaced by a plain `policy` "failed to fetch candidate" (exit 1).

I could not confirm which kinds `inspect_revision_links` actually returns; the masking logic is wrong for any of them.

**Fix:** Treat as fail-fast every kind whose exit class is not policy. Use `fetch_err` only when the verification error is itself policy-class *and* no candidate was present locally:
```rust
Err(e) if e.kind() != FailureKind::Policy => return Err(e),
```

---

## P1-03 — Medium — "Verified" means "no failure message", not "digest matched"

**Location:** `src/index.rs`, `verify_candidate_commit`
```rust
let (report, _) = inspect_revision_links(repo, &oid_hex, exp_h1.as_ref(), exp_h3.as_ref(), no_shallow, false)?;
if let Some(msg) = report.status.failure_message() { ... }
if strict && report.status != CommitmentStatus::Verified { ... }
Ok(())
```

**Failure mode:** The function never compares a computed digest with `expected_digest`, and it discards the second tuple element. With `--allow-shallow` (lookup) or `--depth N` without `--strict` (fetch), `no_shallow` is false. `chain/cache.rs` states "A truncated plain history cannot produce a digest". If the callee reports such a commit with a non-failing status, the result is `LookupResult { verified: true }`, or `--into` is updated, for a commit whose digest was never computed. That is an untrusted hint promoted to verified. This needs confirming against `inspect_revision_links`; the gap here is that this function does not enforce the match itself.

**Fix:** After the call, require positive evidence. For H1, `report.digest == Some(*expected_digest)`. For H3, the computed links digest must equal `expected`. Otherwise return a policy error ("could not compute digest; not verified"). Do not discard the second return value without checking what it carries.

---

## P1-04 — Medium — `cached_commit_ids` short-circuits on half-known memos, so index rows are silently dropped

**Location:** `src/chain/cache.rs`, `DigestCache::cached_commit_ids`; consumed in `src/index.rs`, `update_index`
```rust
let h1 = match m.value() { Value::Known(d) => Some(d), _ => None };
let h3 = m.verified().and_then(|v| v.links.digest);
if h1.is_some() || h3.is_some() { return Some((h1, h3)); }
```

**Failure mode:** `update_index` walks `rev-list` output newest-first, so inspecting a tip memoizes its ancestors.
- An ancestor left as `Checked(Value::CoverageOnly | Value::Shallow, info)` yields `(None, Some(h3))`, and the H1 row is never written.
- An ancestor left as `DigestOnly(Known)` yields `(Some(h1), None)`, and the H3 row is never written.

In both cases the fallback full inspection, which would upgrade the memo, is skipped. The index is published as complete and the checkpoint records those tips as done, so incremental runs never repair it.

**Fix:** Short-circuit only for memos that are complete for this purpose:
```rust
match m { CommitMemo::Checked(Value::Known(d), info) | CommitMemo::Cut(d, info) => return Some((Some(*d), info.links.digest)), _ => {} }
```
Let everything else fall through to `inspect_commit_chain_in_session_oid`.

---

## P1-05 — Medium — The builder publishes shards that its own reader rejects; any pusher can make a digest unresolvable

**Location:** `src/index.rs`, `lookup_shard` and `group_notebook_matches` versus `encode_shard` and `update_index`
```rust
if oids.len() >= MAX_CANDIDATES_PER_DIGEST {
    return Err(BoltError::policy(format!("index shard {shard_byte:02x} lists more than ...
```
`encode_shard` applies no per-digest cap.

**Failure mode:** H1 and H3 are "Git-hash-free, signature-free" (`lib.rs`). A contributor takes commit C, writes nine copies differing only in `gpgsig` junk, and pushes them as branches or tags. All nine have distinct Git OIDs and the same BLAKE3 ID. After the next `index update`, the shard holds nine rows for that digest. Every `index lookup` or `index fetch` for C's ID, including prefix queries that land on it, then hard-fails, even though all nine candidates would verify. Benign re-signing more than eight times has the same effect.

**Fix:** Do not hard-fail in the reader. Collect the first `MAX_CANDIDATES_PER_DIGEST` rows, skip the rest, and let verification decide. Optionally also cap deterministically in `encode_shard` so the builder and reader agree.

---

## P1-06 — Medium — Shard blobs are written through Git's clean/EOL filters

**Location:** `src/index.rs`, `hash_shard_files_batched`
```rust
paths_input.extend_from_slice(p.to_string_lossy().as_bytes());
paths_input.push(b'\n');
let out = repo.run_output_with_input(["hash-object", "-w", "--stdin-paths"], &paths_input)
```

**Failure mode:**
- `hash-object --stdin-paths` runs `convert_to_git` using each path for attribute lookup. A basename-matching rule in `$GIT_DIR/info/attributes` or the global attributes file (`* text`, `* eol=lf`, `* filter=…`, `* ident`, `* working-tree-encoding=…`) rewrites the binary shard, for example by dropping every `0d` before `0a`.
- The stored blob then differs from `encoded`, while `total_bytes` and the counts describe the unfiltered bytes. Later lookups and incremental updates fail with "GBIX shard length … does not match header count", or an OID is silently shifted. `--rebuild` reproduces the corruption.
- Separately, `to_string_lossy` plus newline framing breaks if `TMPDIR` is non-UTF-8 or contains `\n`, or if the path begins with `"` (which `--stdin-paths` C-unquotes).

**Fix:** Pass `--no-filters` (it is compatible with `--stdin-paths`) and add `-z` with NUL framing; `-z` with `--stdin-paths` requires Git 2.x recent enough, which the Git 2.54+ baseline covers. Alternatively feed each shard on stdin with `hash-object -w --stdin`. Reject non-UTF-8 temp paths rather than converting lossily.

---

## P1-07 — Medium — Candidate fetch can recurse into submodules with the reference-transaction hook suppressed

**Location:** `src/index.rs`, `fetch_by_blake3`, Phase 1
```rust
fetch_cmd.env("GIT_BOLT_SUPPRESS_REF_TX_HOOK", "1").env("GIT_TERMINAL_PROMPT", "0");
let mut fargs = vec!["fetch".to_owned(), "--quiet".to_owned(), "--no-tags".to_owned()];
```

**Failure mode:**
1. The candidate OIDs come from the untrusted remote index.
2. With the default `fetch.recurseSubmodules=on-demand` (or `true`), fetching a candidate whose tree moves a populated submodule's gitlink to a commit not present locally makes Git spawn `git fetch` inside that submodule.
3. Those child fetches inherit `GIT_BOLT_SUPPRESS_REF_TX_HOOK=1` and update the submodule's remote-tracking refs with git-bolt's reference-transaction hook disabled.
4. This happens before any verification of the candidate.

This rests on the variable doing what its name says; its handling is outside this partition.

**Fix:** Add `--no-recurse-submodules` to the Phase-1 fetch (and `-c fetch.recurseSubmodules=false`). Adding `--no-write-fetch-head` also stops an unverified fetch from clobbering `FETCH_HEAD`.

---

## P1-08 — Medium — Unbounded, unsanitized remote stderr on all network fetches

**Location:** `src/index.rs`, `fetch_by_blake3`
```rust
.args(["fetch", "--quiet", "--depth=1", "--no-tags", "--filter=blob:none", "origin", &refspec]).output()
...
String::from_utf8_lossy(&full_out.stderr).trim()
...
format!("failed to fetch candidate commit {oid_hex}: {}", String::from_utf8_lossy(&fout.stderr).trim())
```

**Failure mode:**
- `.output()` buffers the whole of stderr. `--quiet` does not suppress server sideband (`remote: …`) text, so a hostile remote can stream unbounded data into memory. This bypasses the bounded-capture helpers used everywhere else in the file.
- The same bytes are embedded raw in the error text. `remote_or_url` is passed through `sanitize_for_tty` but the remote-controlled stderr is not. Unless the top-level error printer sanitizes (not visible here), a remote can inject terminal escape sequences.

**Fix:** Run all three fetches through a bounded helper that caps stderr at 8 KiB and keeps draining, and pass the excerpt through `sanitize_for_tty` before formatting.

---

## P1-09 — Medium — Prefix lookups return `verified: true` against a digest chosen by the untrusted index

**Location:** `src/index.rs`, `lookup_index` (`MIN_PREFIX_HEX = 8`)
```rust
let verified_oid = verify_candidates_locally(repo, query.kind, &digest, &oids, !opts.allow_shallow, false)?;
Ok(LookupResult { kind: query.kind, digest, git_oid: verified_oid, source, verified: true })
```

**Failure mode:** For a non-exact query, `digest` is whatever full digest the shard says matches the prefix. A party who controls `refs/bolt/index` (for example, one fetched from a remote) builds a commit whose BLAKE3 ID shares the victim's 8-hex prefix, which costs about 2³² work. It then lists only that commit and omits the real row so no ambiguity appears. The result is `verified: true`, with only 32 bits bound to what the user asked for. `fetch` already requires 64 hex characters for this reason.

**Fix:** Set `verified: true` only when `query.is_exact()`. For prefixes, return a distinct state ("resolved by untrusted index; full ID verified, prefix not binding") or require the exact ID unless `--hint-only` is given. At minimum, raise the floor substantially.

---

## P1-10 — Low — Ref writes are not confined: `--ref` and `--into` can replace any ref

**Location:** `src/index.rs`, `validate_refname`, `update_index`, `fetch_by_blake3`
```rust
if !refname.starts_with("refs/") || refname.starts_with('-') || ...
...
repo.run_output(["update-ref", "--no-deref", into, &verified_oid.to_hex()])
```

**Failure mode:**
- `git bolt index update --ref refs/heads/main` passes validation. The compare-and-swap uses the branch's current value, so it succeeds, and `main` becomes a parentless "git-bolt index v1" commit.
- `--into refs/heads/main` overwrites unconditionally. There is no old-value check, no fast-forward check and no check for a checked-out branch.
- The `starts_with('-')` test is dead code after `starts_with("refs/")`.

**Fix:** Restrict the index ref to `refs/bolt/` and reject `refs/heads/`, `refs/tags/` and `refs/remotes/`. For `--into`, create-only by default (pass an all-zero old value) and require an explicit `--force` to replace.

---

## P1-11 — Low — Scratch repo and target repo do not necessarily talk to the same repository

**Location:** `src/index.rs`, `isolated_scratch_git` and `resolve_fetch_location`
```rust
cmd.env("GIT_CONFIG_GLOBAL", NULL_GIT_CONFIG).env("GIT_CONFIG_NOSYSTEM", "1")
```

**Failure mode:** When the argument is a URL rather than a remote name, `remote get-url` fails and the raw URL is used. The scratch fetch runs with no global or system config; Phase 1 runs with the user's full config. `url.*.insteadOf`, credential helpers, `http.proxy`, `http.sslCAInfo` and `core.sshCommand` therefore apply to one fetch and not the other. This contradicts the doc claim that both "always talk to the exact same repository". In practice, private HTTPS remotes fail the index fetch with prompting disabled, and a rewritten URL means the index and the candidates come from different endpoints. Integrity holds because of post-fetch verification.

**Fix:** Either resolve the effective URL once in the caller's context (for example `git ls-remote --get-url -- <arg>`, which applies `insteadOf`) and pass the transport and credential settings to the scratch command with `-c`, or correct the doc claim.

---

## Lower-confidence observation

**P1-12 — Low — `update_index` discards the verifier verdict but persists the session's frontier.** In `update_index`, `rep.status` is never inspected, `needs_replay()` is never consulted, and `session.into_cache().persist_stamp()` then calls `publish(None, …)`. Two effects follow:
- Rows are published for commits whose own headers fail verification, and a later `lookup` reports those as "untrusted index hint disagrees" (exit 2), blaming the index.
- `GBFR` facts are written via the stamping shortcut, without the replay gate that the `needs_replay` doc comment requires "before accepting any such result".

Whether this is unsound depends on `VerifiedCommitInfo::fact` and `publish(None, …)`, which are not in this partition. The cheap defensive change is to open this session with `reuse = false` or memory-only and not persist at all.

---

## Checked and found sound

- **GBIX codec:** header, length and overflow checks, strict sort and duplicate checks, prefix-range arithmetic including odd nibbles, and H1/H3 kind-byte isolation.
- **Bounded readers:** `read_blob_bounded_in` framing and kill/reap paths, and the bounded two-level tree reader.
- **Publication:** compare-and-swap of the index ref, including the all-zero old value for SHA-256.
- **Checkpoint:** binding to ref, format and index commit, plus the history-shrank rebuild check.
- **`chain/cache.rs`:** `load_cut` falls back to full verification when a claim set cannot be loaded; fact lookups are type-guarded; `into_hook` excludes `DigestOnly`, `Cut`, `Shallow` and `CoverageOnly` memos and drops facts when the claim-set table is full.
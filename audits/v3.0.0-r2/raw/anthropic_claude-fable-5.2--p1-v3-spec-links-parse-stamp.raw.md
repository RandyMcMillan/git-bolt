# Audit of `git-bolt` v3.0.0-r2, partition `p1-v3-spec-links-parse-stamp`

**Verdict: not a PASS.** I found 1 High, 4 Medium and 5 Low findings. Nothing was compiled or run; all findings come from reading the partition's source. Several depend on code outside this partition (`chain/cache.rs`, `chain/verify.rs`, `chain/hash.rs`, `sign.rs`), and I say so where that affects confidence.

| ID | Severity | File | Summary | Confidence |
|---|---|---|---|---|
| P1-01 | High | `chain/stamp.rs`, `canonical.rs` | 1.x formatter APIs relabel untyped (H1) digests as H3 and swallow errors | High |
| P1-02 | Medium | `chain/stamp.rs` | Stamp path drops retained open claims but keeps commit memos | Medium |
| P1-03 | Medium | `chain/links.rs` | `retain_unresolved` discharges claims without comparing them | Medium (caller-dependent) |
| P1-04 | Medium | `chain/links.rs` | Cross-root pending evidence makes the failing root order-dependent | Medium |
| P1-05 | Medium | `chain/stamp.rs` | Prior submodule assertions silently downgraded on amend/rebase | Medium (depends on `resolve_v3_gitlinks_cached`) |
| P1-06 | Low | `chain/links.rs` | Non-occurring `g` keys on a checked tree are not reported | Medium (depends on `hash.rs`) |
| P1-07 | Low | `chain/stamp.rs` | Replay replaces the caller's cache and loses its flags | Medium |
| P1-08 | Low | `chain/stamp.rs` | Late failures after the object is written; error kind collapsed to `Malformed` | High |
| P1-09 | Low | `chain/parse.rs` | Both-view parse changes the historical H1 class | High |
| P1-10 | Low | `links.rs`, `canonical.rs` | Minor conformance and labelling issues | High |

---

## P1-01 — High — 1.x formatter APIs relabel H1 digests as H3

**Location:** `src/chain/stamp.rs`, `try_insert_bolt_headers_oid`, `insert_bolt_headers_oid`, `insert_bolt_headers`; `src/canonical.rs`, `H3Digest::from_bytes` / `from_hex`.

```rust
let parent_pairs = parents.into_iter().zip(parent_digests).map(|(id, &d)| (id, H3Digest::from_bytes(d))).collect();
let gl = gitlinks.iter().map(|(&id, &d)| (id, H3Digest::from_bytes(d))).collect();
let record = LinkRecord::new((*tree, H3Digest::from_bytes(*tree_digest)), parent_pairs, gl)?;
...
pub fn insert_bolt_headers_oid(...) -> Vec<u8> {
    try_insert_bolt_headers_oid(raw, tree, td, parents, gitlinks).unwrap_or_else(|_| raw.to_vec())
}
```

**Failure mode:**
1. A 1.x/2.x consumer calls `insert_bolt_headers(raw, tree, &compute_tree_digest(..), &[compute_commit_digest(parent)], &resolve_local_gitlinks(..))`. The signature is unchanged, and every input type (`B3Digest`, `GitlinkMap`) is documented in this crate as H1.
2. The function now emits `bolt-links blake3-v3 … p=<parent>:<H1(parent)>`, an H1 value under the H3 label. Only a doc comment ("H3 inputs only") guards this.
3. While no ancestor carries a v3 record and no gitlinks are involved, H1 equals H3 numerically, so tests pass.
4. Once any ancestor is v3-stamped, H1 differs from H3 (H1 keeps the `bolt-links` line, H3 omits it). The record then fails with "bolt-links p mismatch … forged header" on an intact history.
5. The bad claim is immutable in history, so it conflicts in `Evidence` with every correct claim on the same key from then on.

This breaks SPEC-v3 §7 ("Never insert … a different profile into a legacy measurement slot") and the H1/H3 isolation that `H3Digest` claims to provide. `from_bytes` and `from_hex` are public, while only `from_unchanged_h1` is described as "the single legitimate identity crossing".

The infallible wrappers also return the input unchanged on any error (signed commit, bodyless commit, count mismatch, foreign companion). A caller cannot tell "stamped" from "silently not stamped".

**Fix:**
- Make the untyped `insert_bolt_headers*` wrappers `#[deprecated]` and have them always decline, or change their parameters to `H3Digest` / `H3GitlinkMap`. A major version permits the break.
- Keep `insert_link_record` as the only formatter.
- Restrict `H3Digest::from_bytes` and `from_hex` to `pub(crate)`. If a public constructor is needed, name it explicitly, for example `H3Digest::assert_measured_h3`.
- Remove the `unwrap_or_else(|_| raw.to_vec())` swallow and return `Result`.

---

## P1-02 — Medium — Stamp path drops open claims but keeps commit memos

**Location:** `src/chain/stamp.rs`, `stamp_commit_in_cache`.

```rust
if !cache.used_frontier() && !cache.coverage_trial {
    cache.pending = Evidence::default();
}
let mut input = verify_tip(repo, &ctx, oid, None, true, cache, true)?;
```

`Evidence::reconcile` documents that unresolved claims are retained "for subsequent roots in the same session". That implies memoized commits do not re-contribute their records. The replay path, by contrast, resets pending and memos together (`*cache = DigestCache::memory_only()`). This reset clears only pending.

**Failure mode** (rebase of `C1`, `C2` onto `A`, one hook cache, no frontier checkpoint in use):
1. `A` carries a copied or forged record `t=T9:<wrong>`. `T9` is not in `A`'s ancestry, so the claim is legitimately unresolved.
2. Stamping `C1` walks `A`. The `T9` claim goes to `cache.pending` and `A` is memoized.
3. Stamping `C2`, whose tree or a subtree is `T9`, clears pending. `C1'` and `A` are memo hits, so their records are not re-added.
4. `T9` is hashed with no claim to compare. A stamp `t=T9:<right>` is issued and the final `verify_tip` passes.
5. A later cold `verify` collects both claims and fails with "conflicting bolt-links observations" (exit 1).

The hook has issued a stamp that a fresh verification of the same graph rejects, contrary to §6.2 ("If required … checks fail, issue no stamp"). The outcome also depends on whether `C2` is stamped alone or as part of a stack.

**Fix:** Do not clear `cache.pending` on its own. Either keep it, or clear the commit memos with it (the same full reset the replay path does). If the intent is to stop a failed earlier commit poisoning later ones, scope the claims per root instead of dropping them.

**Caveat:** this is not a defect if memo hits re-inject a per-commit `ClaimSet` in `cache.rs` / `verify.rs`. Please confirm.

---

## P1-03 — Medium — `retain_unresolved` discharges claims without checking them

**Location:** `src/chain/links.rs`, `Evidence::retain_unresolved` (and `has_resolved`).

```rust
self.commits.retain(|id, _| done.get(id).or_else(|| cache.commits.get(id)).and_then(CommitMemo::verified).and_then(|v| v.links.digest).is_none());
self.trees.retain(|(id, _), _| !cache.saw_tree(id));
```

**Failure mode:** A commit claim is removed whenever a measured H3 exists, with no `claim.check`. A tree claim is removed whenever the tree OID was merely seen, with no recomputation of `Tree3(T, G)` under that claim's own `G`. This is safe only if every caller has already run `reconcile` on exactly this evidence in a walk that later succeeds.

If it is applied to a per-ancestry `ClaimSet` before sealing a `GBFR` v4 checkpoint, the claim is gone from the checkpoint. That covers a claim resolved by an object seen on another branch, or a set sealed before the global `reconcile` fails. The first run then fails and the second run, using the checkpoint, exits 0.

**Fix:** Replace it with a checked variant, `fn discharge_checked(&mut self, …) -> Result<(), ChainError>`, that performs the same comparison as `reconcile` before removing anything. Alternatively make `reconcile` the only discharge path and delete this function. Seal checkpoints only after a successful reconcile.

---

## P1-04 — Medium — Cross-root pending evidence makes the failing root order-dependent

**Location:** `src/chain/links.rs`, `record`, `Evidence::add`, `Evidence::reconcile`; `ChainError` in `src/chain/parse.rs` carries only `{kind, message}`.

```rust
let prior = map.entry(key).or_insert(claim);
if prior.digest != claim.digest { return Err(ChainError::mismatch(...)) }
...
claim.check(id, measured)?;   // claim may come from an earlier, unrelated root
```

**Failure mode** (shared `VerifySession`, as in `verify_tags_then_scan`):
1. An untrusted tag `X` carries a forged detached record `p=K:<wrong>`. `K` is a commit on `main` and not an ancestor of `X`.
2. Root `X` is verified first. The claim is unresolved and retained, and `X` passes.
3. Root `v2.0` on `main` is verified next. Either `Evidence::add` of the honest `p=K:<right>` hits the retained claim, or `reconcile` checks the forged claim against the measured `K`. The error surfaces while verifying `v2.0`.
4. With the opposite ref order, the failure lands on `X`.

An intact trusted root fails, or not, depending on enumeration order. The offending carrier appears only inside the message string, so the caller cannot attribute the failure structurally. The copy guarantee itself is not violated, because the contradiction is real within the session. The defect is the blame: an untrusted ref can turn a trusted root red.

**Fix:**
- Record the originating root (or at least expose `carrier`) on `Claim`.
- Return a structured contradiction, such as `ChainErrorKind::Mismatch { carriers: [GitOid; 2] }`.
- In `verify.rs`, fail only roots whose graph contains a disagreeing carrier or whose own recomputation disagrees. Report the other root explicitly.

---

## P1-05 — Medium — Prior submodule assertions can be silently downgraded

**Location:** `src/chain/stamp.rs`, `stamp_commit_in_cache`.

```rust
let legacy = parsed.class.legacy_gitlinks().unwrap_or(&empty);          // only if class == Carrying
let gitlinks = resolve_v3_gitlinks_cached(repo, &ctx, &parsed.tree, cache, legacy)?;
for r in records.iter().filter(|r| r.tree.0 == parsed.tree) {            // only same-tree records
    for (id, expected) in &r.gitlinks { ... "cannot reverify submodule" ... }
}
```

**Failure mode:**
1. Commit `C` has `t=T1 … g=S:d`.
2. `git commit --amend` copies the header (Git preserves extra headers on amend) onto `C'` with tree `T2`, which still contains gitlink `S`.
3. The submodule repository is not available, for example in a fresh worktree or CI.
4. The old record's tree differs, so `S` is not treated as required. For a v2 stamp the class is `Stale`, so `legacy` is empty.
5. A new, apparently complete record is written with no `g`. `S` falls back to `01 || SHA-1`, and no error or outcome variant signals this.

SPEC-v3 §6.2 says "Never silently downgrade a required assertion".

**Fix:** Before emitting, collect every submodule OID asserted by any prior recognized stamp on the candidate (all v3 records, plus legacy `bolt-gitlink` headers even when `Stale`). Keep those that still occur as `160000` targets in the new tree. If any is missing from the resolved `gitlinks`, decline with `Incomplete`, or return an explicit downgraded outcome.

**Caveat:** this is moot if `resolve_v3_gitlinks_cached` already enforces it through `bolt.missing`. Please confirm.

---

## P1-06 — Low — Non-occurring `g` keys on a checked tree are not reported

**Location:** `src/chain/links.rs`, `Evidence::reconcile`.

```rust
let (measured, _) = compute_tree_digest_with_lookup(repo, ctx, &id, GitlinkLookup::H3(&map), cache)?;
claim.check(id, H3Digest::from_bytes(measured))?;
```

**Failure mode:** A record `t=T:Tree3(T,{}) g=Z:z`, where `Z` is not a gitlink in `T`, has the same digest as the empty-map case. The check passes and the usage/coverage result is discarded. SPEC-v3 §3 and the §5 table require the specific invalidity to be reported ("non-occurring `g` on a checked tree"). The junk `g=Z` is also registered as a commit claim.

**Fix:** Have the tree hasher return the set of map keys it actually consumed. In `reconcile`, and for the carrier's own tree, return `ChainError::malformed("bolt-links g=<id> does not occur in tree <T>")` if `consumed != map.keys()`.

**Caveat:** not a defect if `compute_tree_digest_with_lookup` already errors on unused keys.

---

## P1-07 — Low — Replay replaces the caller's cache and loses its flags

**Location:** `src/chain/stamp.rs`, `stamp_commit_in_cache`.

```rust
*cache = DigestCache::memory_only();
```

**Failure mode:** The caller's hook cache (scope, `coverage_trial`, frontier and lock state) is overwritten in place. `coverage_trial` is read a few lines earlier and is then lost for the rest of the hook run. Later `cache.write_stamp` and `cache.persist_stamp()` calls operate on a memory-only cache, as does every subsequent commit in the same stack. Whether those calls are safe on a memory-only cache depends on `cache.rs`.

**Fix:** Use a local `let mut replay = DigestCache::memory_only();` for the replayed verification and write. Otherwise add `DigestCache::reset_for_replay(&mut self)` that preserves `coverage_trial`, scope and write/lock context.

---

## P1-08 — Low — Late failures after the object is written; error kind collapsed

**Location:** `src/chain/stamp.rs`, end of `stamp_commit_in_cache`.

```rust
let new_oid = cache.write_stamp(repo, &final_bytes)?;
...
if cache.needs_replay() { return Err(ChainError::store_failure("new stamp left unresolved claims behind a checkpoint")); }
...
let b3_commit = report.require_verified().map_err(ChainError::malformed)?;
```

**Failure mode:**
- `needs_replay()` after the write is a hard store failure with an orphan object. Earlier in the same function the same condition triggers a transparent replay. A commit whose new `g=`/`p=` claims name objects behind a checkpoint cannot be stamped until the cache is discarded.
- Every `require_verified` failure (shallow, incomplete, store) is reclassified as `Malformed`. That can select the wrong exit code.

**Fix:** On `needs_replay()` after the write, rerun the final verification on a fresh memory-only cache instead of failing. Have `require_verified` return a typed `ChainError`, or map by cause.

---

## P1-09 — Low — Both-view parse changes the historical H1 class

**Location:** `src/chain/parse.rs`, `parse_commit_detailed`.

```rust
links::parse_line(line, continued, &mut records, &mut st.unknown_algos)
...
classify_parsed_commit(tree_parents, first_bolt_err, st, !unknown_algorithms.is_empty())
```

**Failure mode:** `parse_commit_links_oid` documents that its first result "retains the legacy positional H1 fields". A commit whose only bolt-like header is `bolt-links <other-token> …` is `Plain` under `parse_commit_oid` but `Unsupported` under `ParseView::Both`. Its `unknown_algorithms` list also differs. Any H1 or strict decision taken from the Both-view `class` diverges from the literal historical evaluation, contrary to §7.

**Fix:** Collect unknown `bolt-links` tokens into a separate set, for example returned alongside `records`. Compute `class` only from the legacy `bolt-tree` / `bolt-parent` / `bolt-gitlink` state.

---

## P1-10 — Low — Minor conformance and labelling issues

- **Unterminated record accepted.** `links::parse_line` (via `HeaderBlocks`) accepts a `blake3-v3` record on the final header line of a bodyless commit with no trailing LF. The grammar requires `LF`, and the writer refuses to create this form. Such a carrier can be reported as current and verified. Fix: when `body.is_none()` and the record is the last unterminated line, treat it as malformed or as not current.
- **Bodyless non-injectivity.** In `canonical_commit_bytes`, bodyless inputs `"tree T"` and `"tree T\n"` (also `"tree T\ngpgsig …"` with or without LF) both canonicalize to `"tree X\n"`, because `kept_any || parent_count > 0` is false in the first case. These are distinct raw objects with the same H1/H3. H1 is frozen, so document it there. For H3, decide deliberately; for example pop the LF when the raw input lacked one.
- **Structural flag named "verified".** `LinkReport::plan` sets `legacy_verified: matches!(parsed.class, Carrying { .. })`, which is a structural fact. Initialise it to `false` and set it only after the H1 check passes.
- **Misleading label.** `TreeCoverage::NotMeasured.as_str()` returns `"uncovered"`, the same as a measured-but-unclaimed tree. Emit `"not-measured"`.
- **Incomplete terminal sanitising.** `sanitize_for_tty` misses U+00AD, U+180E, U+2060–U+2064, U+206A–U+206F and the tag block U+E0001 / U+E0020–U+E007F. Add them.

---

## Files with no concrete defects

- **`SPEC-v3.md`:** the size formulas (134/160 + 108/132·n; 242/292) and the example line widths check out against `LinkRecord::encode` and `encoded_len`.
- **`lean/GitBolt/Links.lean`:** consistent with the `Evidence` keying (commit by ID; tree by ID plus full `G`) and with `LinkRecord::matches`.
- **`src/hex.rs`:** no bypass found. One documented false-positive worth knowing: date-like names such as `blake3-20261216` or `x-blake3-20261216` are rejected as malformed pins.
- **`src/chain/mod.rs`:** only a stale module doc ("writing `bolt-*` headers").

## Outside this partition — please confirm

1. `sign::resign_payload` verifies the original signature before re-signing, and the new signature is verified after the write (§6.4). `stamp.rs` only checks `has_gpgsig_header`.
2. `GitOid::from_hex` and `ObjectFormat::from_name` are strictly lowercase, fixed-width and accept exactly `sha1` / `sha256`.
3. Checkpoints (`ClaimSet`) are persisted only after a successful `reconcile`.
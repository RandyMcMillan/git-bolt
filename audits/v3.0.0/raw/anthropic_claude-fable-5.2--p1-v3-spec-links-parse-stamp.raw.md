# Audit of partition `p1-v3-spec-links-parse-stamp` (git-bolt v3.0.0)

**Verdict: not a PASS.** Six defects are fully visible in this partition (P1-01 to P1-06). Five more (P1-07 to P1-11) are gaps visible here whose impact depends on `cache.rs`, `hash.rs`, `verify.rs` or `sign.rs`, which I could not see. Nothing was compiled or run; all findings are from reading the source.

## Defects confirmed within this partition

### P1-01 — High — Legacy formatter API relabels untyped (H1) digests as H3 and swallows failures
**Location:** `src/chain/stamp.rs`, `try_insert_bolt_headers_oid`, `insert_bolt_headers_oid`, `insert_bolt_headers`
```rust
let parent_pairs = parents.into_iter().zip(parent_digests).map(|(id, &d)| (id, H3Digest::from_bytes(d))).collect();
let gl = gitlinks.iter().map(|(&id, &d)| (id, H3Digest::from_bytes(d))).collect();
…
try_insert_bolt_headers_oid(raw, tree, td, parents, gitlinks).unwrap_or_else(|_| raw.to_vec())
```
**Failure mode:**
1. A 1.x/2.x caller follows the old contract: `compute_commit_digest_oid` (documented as always H1) plus `resolve_local_gitlinks_oid` (`GitlinkOidMap` of `B3Digest`), then `insert_bolt_headers[_oid]`.
2. The same signature now emits `bolt-links blake3-v3` with those H1 values in H3 slots.
3. Once any ancestor carries a v3 line, H1 ≠ H3, because H1 keeps the line as bytes and H3 omits it.
4. The next verification reports `bolt-links p mismatch … forged header` on an honest history.
5. Separately, a signed, oversized or link-mismatched input returns `raw` unchanged with no signal, so the caller writes an unstamped object believing it is stamped.

This defeats the `H3Digest` newtype and violates SPEC-v3 §7 ("do not put H3 under a label that promises H1", in mirror image).

**Fix:**
- Make `try_insert_bolt_headers_oid` take `&[H3Digest]` and `&H3GitlinkMap`.
- Mark the two infallible shims `#[deprecated]` and stop converting `B3Digest` to `H3Digest` in them. Removing them in this major release is cleaner than a silent no-op.
- Never return the input on `Err`.

### P1-02 — Medium — Replay path replaces the caller's cache and discards the replay report
**Location:** `src/chain/stamp.rs`, `stamp_commit_in_cache`
```rust
*cache = DigestCache::memory_only();
repo.reset_batch();
cache.preloaded = Some((*oid, parsed.raw.clone()));
verify_tip(repo, &ctx, oid, None, true, cache, true)?;
```
**Failure mode:**
- `input` still holds the report from the frontier-cut walk. The later `if input.shallow_boundary_hit { shallow_boundary } else { incomplete }` uses that stale flag. If the shallow boundary sits behind the checkpoint (for example the repo was shallowed after the checkpoint was written), an unmeasurable parent is reported as `Incomplete` instead of `ShallowBoundary`, giving the wrong error class to exit-code and `bolt.missing` handling.
- The caller's `&mut DigestCache` is overwritten wholesale. Scope, `coverage_trial`, stamp bookkeeping and session evidence are lost for the rest of the hook run. `cache.persist_stamp()` in `add_blake3_headers_to_commit_oid_typed` then runs on a memory-only cache.

**Fix:** assign the replay result (`input = verify_tip(…)?`). Replace the wholesale overwrite with a method that drops only the frontier facts and keeps scope, flags and stamp tracking.

### P1-03 — Low/Medium — Case and version variants of a v3 refname pin are silently treated as unpinned
**Location:** `src/hex.rs`, `looks_like_hex_pin`
```rust
if payload.len() >= 8 && payload.starts_with("v3-") {
```
**Failure mode:**
- `x+blake3-V3-<64hex>`: the `v3-` test is case-sensitive, the first segment is `V3`, and the payload contains `-`, so the result is `Ok(None)` (no pin).
- On macOS or Windows that loose ref aliases `x+blake3-v3-<64hex>`. The code already fails closed on `+BLAKE3-` for exactly this reason.
- `blake3-v3--<64hex>` and `blake3-v4-<64hex>` also return `Ok(None)`, so a typo or future profile passes as "no pin" instead of "unsupported".

**Fix:** match an optional `v<digits>-` prefix case-insensitively. Treat any `-`-separated segment of 40 or more hex digits as pin-shaped and return `Err`. Report unknown versions as unsupported.

### P1-04 — Low — Operational refusals are typed `Malformed`; foreign companions produce a misleading error
**Location:** `src/chain/stamp.rs`, `insert_link_record` and `stamp_commit_in_cache`
```rust
return Err(ChainError::malformed("cannot change an existing signature's payload"));
return Err(ChainError::malformed("stamped commit exceeds metadata limit"));
let b3_commit = report.require_verified().map_err(ChainError::malformed)?;
```
**Failure mode:**
- Size limits, signed input and any H1 report failure are all reported as evidence malformation, including after the new object has already been written.
- A commit with `bolt-tree blake3 …` plus a retained `bolt-parent <other-algo> …` loses its only `bolt-tree` line through `owned_header`. The self-check then fails with "bolt-parent/bolt-gitlink header(s) without bolt-tree header". SPEC §6.3 wants a decline, not a malformed verdict on a valid commit.

**Fix:** pre-check for retained non-`blake3` `bolt-parent`/`bolt-gitlink` companions and return an explicit decline outcome. Use a non-`Malformed` kind for limit and signature refusals. Preserve the original kind from `require_verified`.

### P1-05 — Low — Evidence checks report a nondeterministic first error
**Location:** `src/chain/links.rs`, `Evidence`
```rust
commits: HashMap<GitOid, Claim>,
trees: HashMap<(GitOid, H3GitlinkMap), Claim>,
```
**Failure mode:** with two or more bad claims, `reconcile` returns whichever the randomized iteration reaches first. That can be `Mismatch` on one run and `Malformed` ("object kind mismatch") on the next, giving flaky diagnostics and possibly flaky error class. It also reports only one of several contradictions.

**Fix:** use `BTreeMap` (both key types are `Ord`), or collect all failures before returning.

### P1-06 — Low — Writer form ignores placement, and commits without `committer` are stamped
**Location:** `src/chain/links.rs`, `LinkRecord::matches`; `src/chain/stamp.rs`, `insert_link_record`
```rust
let at = insert_at.unwrap_or_else(|| chunks.len() - …);
```
**Failure mode:**
- A single record placed elsewhere (for example after `encoding`) counts as `current`, and when its links verify, stamping returns `Unchanged`. Bytes that differ from writer output are therefore treated as writer form (§5, §6.3).
- A commit lacking `committer` gets a record appended instead of being refused (§3 requires "a valid new commit").

**Fix:** for `current`, require the record to be the block immediately after the `committer` block. Return an error from `insert_link_record` when no `committer` exists.

## Gaps visible here that need confirmation in other files

### P1-07 — Medium — Session evidence is dropped before stamping
**Location:** `src/chain/stamp.rs`, `stamp_commit_in_cache`
```rust
if !cache.used_frontier() && !cache.coverage_trial {
    cache.pending = Evidence::default();
}
```
**Failure mode:**
1. Stamp A in a shared cache. Unresolved claims from A's ancestry (say a copied `p=Z:bad`) are held in `pending`.
2. Stamp B, a merge of A′ and M, where Z is in M's ancestry. `pending` is cleared first.
3. If `verify_tip` stops at memoized commits and does not re-add their records, the claim about Z is never compared.
4. The stamp succeeds where a fresh `verify` would report a mismatch. That makes the result depend on traversal order, contrary to §5.

**Confirm:** whether `verify_tip` re-collects records from memoized commits.

**Fix:** do not clear. If cross-root isolation is the intent, tag claims by root and reconcile the union for commits reachable from the current tip.

### P1-08 — Medium — Re-sign path checks only that a signature header exists
**Location:** `src/chain/stamp.rs`, `stamp_commit_in_cache`
```rust
Ok(raw) if has_gpgsig_header(&raw) => raw,
```
**Failure mode:** §6.4 requires re-reading the final object and checking its signature. Only links are re-verified. A misconfigured `gpg.program`, wrong key or bad attach replaces a validly signed commit with one whose signature does not verify, and the outcome is still `Stamped { resigned: true }`.

A related case: if `extract_and_strip_gpgsig` removes only the header for `fmt` while both `gpgsig` and `gpgsig-sha256` exist, `insert_link_record` returns `Malformed` rather than `ResignFailed`.

**Confirm:** whether `sign::resign_payload` or `attach_gpgsig_header` already verify.

**Fix:** after readback, verify the signature on `new_oid` with Git. Assert that stripping the signature reproduces `unsigned` byte for byte. Return `ResignFailed` otherwise.

### P1-09 — Low — Detached tree claims are not checked for non-occurring `g` keys
**Location:** `src/chain/links.rs`, `Evidence::reconcile`
```rust
let (measured, _) = compute_tree_digest_with_lookup(repo, ctx, &id, GitlinkLookup::H3(&map), cache)?;
```
**Failure mode:** a copied record `t=T:Tree3(T,∅) g=X:…`, where X is not a `160000` entry of T and T is in scope, hashes to the same value and passes. §5 requires "non-occurring `g` on a checked tree" to be reported.

Each distinct `(T, G)` key also forces a recompute. A 64 MiB header can carry very many such keys, so CPU is not obviously bounded.

**Confirm:** whether `compute_tree_digest_with_lookup` rejects unused keys.

**Fix:** use the discarded return value, or return the consumed key set, and require it to equal `map.keys()`. Cap recomputations per carrier.

### P1-10 — Low — No-downgrade loop covers only v3 records
**Location:** `src/chain/stamp.rs`, `stamp_commit_in_cache`
```rust
for r in records.iter().filter(|r| r.tree.0 == parsed.tree) {
```
**Failure mode:** when a legacy `Carrying` stamp is regenerated, nothing here requires each key in `legacy` to be present in the freshly resolved `gitlinks`. If `resolve_v3_gitlinks_cached` omits an unavailable submodule, the assertion drops to native-ID-only without notice (§6.2).

**Confirm:** whether `resolve_v3_gitlinks_cached` enforces this, and that it never copies legacy H1 values into the H3 map.

**Fix:** add `for id in legacy.keys() { gitlinks.get(id).ok_or_else(incomplete)?; }`.

### P1-11 — Low — Panic on a cache invariant in the hook path
**Location:** `src/chain/stamp.rs`, `stamp_commit_in_cache`
```rust
let prior = &cache.get_verified(oid).expect("verified input").links;
```
**Failure mode:** if `verify_tip` returns `Ok` without leaving a verified memo for the tip, the hook aborts with a panic exit status instead of 0, 1 or 2.

**Confirm:** whether `verify_tip` can return `Ok` in that state (shallow tip, or after the cache swap in P1-02).

**Fix:** replace `expect` with `ok_or_else(|| ChainError::store_failure(…))?`.

## Checked with no defect found

- The `bolt-links` grammar in `parse_line`: field order, strict `g` ordering, declared-format widths, and rejection of trailing spaces, tabs, CRs and continuations.
- `encoded_len` against the §3 byte formulas.
- `HeaderBlocks` and bodyless or final-newline handling in `canonical_commit` and `insert_link_record`.
- H1 keeps `bolt-links` lines and H3 strips only `blake3-v3` lines.
- `Evidence` keys match the Lean subject model, with tree context included.
- `H1 blake3-<64hex>` can never decode a `v3-` payload.
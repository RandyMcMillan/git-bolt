**Verdict: not a PASS.** This partition has one confirmed fail-open (P6-01) and two confirmed low-severity defects (P6-02, P6-03). Three further items depend on code outside the partition and are marked as such. Nothing was compiled or executed; every finding comes from reading the supplied files.

---

## Confirmed findings

### P6-01 — Medium — Pin-shaped ref tokens with an empty or short leading segment are silently treated as unpinned

**Location:** `src/hex.rs`, `looks_like_hex_pin` and `extract_blake3_pin_from_refname`

```rust
let first_seg = payload.split(['~', '^', '@', ':', '-']).next().unwrap_or("");
first_seg.len() >= 8 && first_seg.bytes().all(|b| b.is_ascii_hexdigit())
...
} else if looks_like_hex_pin(payload) || (payload.len() >= 40 && !payload.contains('-')) {
    return Err(format!("malformed blake3 digest pin token {token:?}"));
}
```

**Failure mode:**
1. A consumer references `v2.1.0+blake3--<64 hex>` (a doubled hyphen, from a typo or an attacker-published look-alike tag).
2. The token is `blake3--<64hex>`, so the payload is `-<64hex>` (65 bytes, not 64).
3. `looks_like_hex_pin` takes the first segment, which is empty, and returns `false`.
4. The length fallback is skipped because the payload contains `-`.
5. The function returns `Ok(None)`: no pin, no error, and verification proceeds unpinned.

The same happens for `+blake3-v-<64hex>`, `+blake3-h1-<64hex>`, `+blake3-h3-<64hex>`, `+blake3-sha256-<64hex>` and `+blake3-v3x-<64hex>`. The versioned branch already handles `v3--<hex>` via `trim_start_matches('-')`, so the intent to fail closed is there; the general path just misses it. H3-labelled look-alikes fall through as well.

**Fix:** In `looks_like_hex_pin`, also return `true` if any `-`-delimited segment of the payload is at least 40 hex characters:

```rust
payload.split(['~','^','@',':','-'])
    .any(|s| s.len() >= 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
```

Descriptive names such as `blake3-migrate-hashing-subsystem-…` remain accepted. Add `blake3--<64hex>`, `blake3-v-<64hex>` and `blake3-h3-<64hex>` to the reject vectors.

---

### P6-02 — Low — `parse_line` bypasses `LinkRecord::new`, and reader and writer classify the same invalidity differently

**Location:** `src/chain/links.rs`, `parse_line` versus `LinkRecord::new`; `src/chain/stamp.rs`, `stamp_commit_in_cache`

```rust
records.push(LinkRecord { tree, parents, gitlinks });     // parse_line: no invariant check
...
return Err(ChainError::malformed("conflicting parent and gitlink digests for the same commit in bolt-links")); // new()
...
let record = LinkRecord::new((parsed.tree, H3Digest::from_bytes(tree_bytes)), parent_pairs, gitlinks)?;         // stamp.rs
```

**Failure mode:**
- **Reader accepts what the constructor forbids.** `t=X:d p=X:d'`, `p=A:d1 p=A:d2` and `p=A:d1 g=A:d2` all parse successfully. `parse_link_records` and `parse_commit_links_oid` therefore return records that violate the "valid record" invariant.
- **Structural callers see a current stamp.** `is_carrying_commit` and `LinkReport::plan` treat such a record as current, so anything built on them (the code comment names `status`/`doctor`) reports the commit as carrying.
- **Rejection is deferred and mislabelled.** It only happens if the caller runs `Evidence::add` and `reconcile`. It then surfaces as a `Mismatch` reading "conflicting observations … on C vs … on C", which presents one self-contradictory record as two disagreeing sources.
- **Writer uses the opposite class.** In `stamp_commit_in_cache`, a measured disagreement between a parent's digest and the submodule-resolved digest for the same native ID is returned through `LinkRecord::new` as `Malformed`. That condition is a real same-key, different-digest disagreement, which `SPEC-v3.md` §5 calls a contradiction.

Verification still fails closed in all cases; the defect is classification and API consistency. How `ChainErrorKind` maps to exit codes is in `src/error.rs`, outside this partition, so I cannot say which exit code each path produces.

**Fix:**
- Add one `LinkRecord::validate()` and call it from both `new` and `parse_line`.
- Return `Malformed` for an ID used as both `t` and `p`/`g` (wrong object kind within one record).
- Return `Mismatch` for conflicting digests on one commit ID, with a message that names a single carrier.
- In `stamp_commit_in_cache`, compare `parent_pairs` against `gitlinks` before construction and return `ChainError::mismatch` so the disagreement and evidence paths see it.

---

### P6-03 — Low — `+Blake3-…` descriptive names hard-fail while the lowercase form is accepted

**Location:** `src/hex.rs`, `extract_blake3_pin_from_refname`

```rust
if !candidate.starts_with(BLAKE3_PREFIX) {
    return Err(format!("non-lowercase blake3 digest pin prefix in token {token:?}"));
}
```

**Failure mode:** A branch named `docs/Blake3-notes` is rejected even though its payload is not pin-shaped. `docs/blake3-notes` is accepted. This is a false rejection, not a bypass.

**Fix:** Raise the error only when the payload is pin-shaped: 64 characters long, or `looks_like_hex_pin` is true, or the ≥40-characters-without-hyphen rule applies.

---

## Findings that depend on code outside this partition

### P6-04 — Low (Medium if the call-site assumption holds) — Linear scans over attacker-sized pending evidence

**Location:** `src/chain/links.rs`, `Evidence::check_commit` and `Evidence::has_resolved`

```rust
if self.trees.keys().any(|(tid, _)| *tid == id) {
```

**Failure mode:**
1. One commit may carry about 64 MiB of headers, which is roughly 470,000 well-formed `bolt-links` records at 134 bytes each.
2. If each names a distinct tree ID that never appears in the walk, those claims are never discharged: `reconcile` keeps a tree claim pending until `cache.saw_tree(id)` is true.
3. Every `check_commit` call then scans all pending tree claims. `has_resolved` scans every claim when nothing resolves.

If either is called once per measured commit, a single crafted ancestor makes the walk cost commits × claims. The per-commit call is my assumption from the function names and the per-gitlink use in `stamp.rs`; the call sites are in `verify.rs` and `cache.rs`, which I have not seen. Such a set probably also exceeds `MAX_CLAIMS_PER_SET` and so could never be checkpointed, repeating the cost on every run; that too is an assumption about `cache.rs`.

**Fix:** Replace the scan with a range lookup on the existing `BTreeMap`:

```rust
self.trees.range((id, H3GitlinkMap::new())..).next().is_some_and(|((tid, _), _)| *tid == id)
```

The empty map is the smallest value in the ordering, so this finds the first key for `id`. Also cap pending claims per walk and return an explicit `Incomplete` when the cap is exceeded, and keep a per-ID index so `has_resolved` is driven by newly seen objects.

---

### P6-05 — Low — `reconcile` cannot report a non-occurring `g` on a checked tree

**Location:** `src/chain/links.rs`, `Evidence::reconcile`

```rust
let (measured, _) = compute_tree_digest_with_lookup(repo, ctx, &id, GitlinkLookup::H3(&map), cache)?;
claim.check(id, H3Digest::from_bytes(measured))?;
```

**Failure mode:** `SPEC-v3.md` §3 and §5 require a specific invalidity when a `g` key does not occur as a `160000` target in the named tree. Here the tree is recomputed for a claim that is not the carrier's own tree (a copied or detached record whose tree is in scope). The second return value, the only visible place an unused-key signal could come from, is discarded. A record `t=T:Tree3(T,G) g=X:d`, where `X` is not in `T`, would then be accepted, and its `g=X:d` claim would enter `Evidence.commits`.

This is conditional on `compute_tree_digest_with_lookup` not rejecting unused keys itself; that function is in `hash.rs`, which I have not seen.

**Fix:** Have the helper return the set or count of map keys it consumed. In `reconcile`, return `ChainError::malformed("bolt-links g names a commit that does not occur in the tree")` when that count is less than `map.len()`.

---

### P6-06 — Low — Two bodyless root commits canonicalise to the same bytes

**Location:** `src/canonical.rs`, `canonical_commit_bytes`

```rust
} else if kept_any || parent_count > 0 {
    out.pop();
}
```

**Failure mode:** The raw objects `tree X` and `tree X\n` (no parents, no other headers, no body) both produce `tree <digest>\n`. For the second, the trailing empty line sets `kept_any`, adds a newline, and the `pop` removes it again. With one or more parents the two forms stay distinct, so only this corner loses the final-newline distinction that §3 says to preserve.

Whether it is reachable depends on whether `parse_commit_tree_and_parents_oid` (in `git.rs`, not seen) accepts commits with no author or committer.

**Fix:** H1 bytes are frozen, so do not change the encoding. Reject commits lacking `author`/`committer` at the parse layer for both profiles, or record this as a documented reject vector.

---

## Items to confirm in other partitions

- **`Evidence::retain_unresolved`** drops claims without comparing them. Every call must follow a successful `reconcile` of the same set against the same cache state, or a contradicting prior or sealed claim would be discharged unchecked.
- **`verify_preloaded_with_replay`** replaces the caller's cache with `DigestCache::memory_only()` on replay. Confirm that `write_stamp` and `persist_stamp` on the replacement keep whatever read-only, Notebook and evidence-sink guarantees the hook cache had.
- **`insert_link_record`** (public) drops every `bolt-links blake3-v3 …` line, including malformed ones, with no prior validation. `stamp_commit_in_cache` validates first, but direct library callers can overwrite malformed evidence, which §6.1 forbids.
- **`is_stripped_commit_header`** strips `tree ` and `parent ` lines anywhere in the header block. This is only safe if the native parser rejects such lines after `author`.

## Reviewed with no defect found

- **`SPEC-v3.md`:** the byte-length formulas match `encoded_len` exactly (134/160 + 108/132 × n).
- **`lean/GitBolt/Links.lean`:** the subject model (tree keyed by ID plus full `g` map; commits keyed by ID regardless of `p`/`g` role) matches `Evidence`.
- **`src/chain/parse.rs`:** legacy stale, malformed and companion-token rules match §7; no defect found. `mod.rs` is re-exports only.
- **`src/chain/links.rs` grammar:** `parse_line` enforces single spaces, no trailing space, field order, strictly increasing `g`, declared-format widths and no continuations.
- **`src/canonical.rs`:** `HeaderBlocks` excludes continuations and embedded `mergetag` content; H1 retains `bolt-links` lines and H3 omits only `blake3-v3` lines; tree-mode and sort validation fail closed.
- **`src/chain/stamp.rs`:** `insert_link_record` handles committer placement, bodyless commits and the size limit correctly.
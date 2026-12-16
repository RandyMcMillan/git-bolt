# Audit of `p3-frontier-cache-continuity` (`v3.0.0-r2`, `fbec95af`)

**Result: 6 concrete defects (1 Medium, 5 Low). No Critical or High defect is provable from these six files alone.**

This is a source-reading audit; nothing was compiled or run. I found no path in this partition where a stale cut, cross-repo fact or broken Notebook trail is accepted. The remaining soundness risk sits in `chain/verify.rs` and `chain/links.rs`, listed at the end.

---

## P3-01 — Medium — Blob fallback rejects its own stamp output

**Location:** `src/chain/cache.rs`, `DigestCache::write_stamp`; `src/cache.rs`, `BlobCache::current`

```rust
if let Some(cache @ HookCache::Blobs { .. }) = &self.backing
    && !cache.current()
{ return Err(changed()); }
```
```rust
live.packs == packs && live.loose == self.index.loose
```

**Failure mode:** `Frontier::after_stamp` re-seals to absorb the new loose commit; the blob fallback has no equivalent and never refreshes `self.index`.
1. The frontier is unavailable and the blob cache is used (shallow repo, or `Copies::verify` failing because Windows lacks symlink privilege).
2. A blob-cache hit sets `used = true`.
3. The first `write_stamp` succeeds and writes a new loose commit.
4. The second `write_stamp` on the same `DigestCache` sees that extra loose file, `current()` returns false, and the stamp fails with "object store changed during stamping; retry".

A retry re-runs the same sequence. A later `HookCache::current()` used as `store_covered` in the same operation also returns false, forcing a `Recheck`.

**Caveat:** this needs a caller that stamps more than once per `DigestCache`, or stamps and then merges. That caller is outside this partition; the budget bookkeeping in `after_stamp` suggests it exists.

**Fix:** add `BlobCache::after_stamp(oid)`. Re-scan, require every old pack and loose entry to be unchanged, admit only `oid` as new (or as freshened), then replace `self.index.loose`. On any other difference, drop the cache and replay rather than return exit 2.

---

## P3-02 — Low — `after_stamp` treats Git's own freshening as a store change

**Location:** `src/cache/frontier.rs`, `Frontier::after_stamp` → `Seal::capture`

```rust
Some((_, None)) => return None,
```

**Failure mode:**
1. The stamp output already exists in a pack with no witness digest (pack over 64 MiB, or enrolled in this process).
2. `git hash-object -w` writes nothing but freshens the pack with `utime`, so `pack_fp` changes.
3. `still_same` fails, `Seal::capture` hits the arm above, and `after_stamp` returns false.
4. If `f.used` is true, the stamp fails with "retry".

The same happens for an existing loose copy whose digest is `None`. The retry succeeds only because the generation is now unusable and the frontier starts fresh, so the cost is one spurious exit 2 plus a lost checkpoint.

**Fix:** if the returned OID already existed in the seal, accept a fingerprint change confined to that object's file or owning pack when everything else satisfies `still_same`. Otherwise fall back to an uncached replay, not an error.

---

## P3-03 — Low — `publish` writes run files before it knows the manifest can be written

**Location:** `src/cache/frontier.rs`, `Frontier::publish`; `src/cache/catalog.rs`, `Catalog::extend`

```rust
self.catalog.extend(&dir, facts)?;          // may overwrite pages-{slot}
...
if buf.len() as u64 > MAX_MANIFEST || ... || !self.seal.still_same(...) { return None; }
```

**Failure mode:**
- **Run destroyed:** with `RUNS == 4`, `extend` evicts a run and reuses its slot file. If the size check, the second `still_same`, or the manifest write then fails, the on-disk manifest still references the old root page. That run is permanently lost; this is safe but silent. Two concurrent hooks picking the same free slot do the same to each other.
- **Repeated overflow:** the individual bounds do not fit `MAX_MANIFEST` together. 65,536 loose entries at 121 bytes each in a SHA-256 repo is about 7.9 MiB before packs, hot set and claim sets. Tree claims at the caps can reach tens of MiB. Once over, every hook redoes pack witnessing and a run write of up to about 240 MB, then discards it.

**Fix:** encode the seal and claim sets and check size and `still_same` before calling `extend`. Write the new run to a slot the current manifest does not reference, and reclaim the evicted slot only after the manifest rename succeeds.

---

## P3-04 — Low — Unix racy boundary uses the process clock, not the filesystem clock

**Location:** `src/cache/frontier.rs`, `Cutoff::capture` (fallback `fraction = 0`); `src/cache.rs`, `ObjectIndex::scan` (`scan_started_sec`) and `BlobCache::loose_cacheable`

```rust
let fraction = if seconds == sec && (0..=i64::from(now.subsec_nanos())).contains(&tick) { tick } else { 0 };
```
```rust
fp.stable_before((self.index.scan_started_sec, 0))
```

**Failure mode:**
- **Second boundary:** Linux stamps inodes from the coarse clock, which lags `SystemTime::now()` by up to one jiffy (1–10 ms). A file written at real time `S+0.001` is stamped `(S-1).99x`. A cutoff of `(S, 0)` taken in that window calls it stable, yet a same-size in-place rewrite before the next tick leaves the fingerprint unchanged.
- **Clock skew:** on NFS with the server clock behind the client, every recently written file looks stable; the `dev` check does not help.

Both need an in-place writer that is not Git, hence Low. The directory-ctime branch is sound; only the wall-clock fallback and the blob cache are affected. Windows already has a 2-second guard.

**Fix:** derive the fallback boundary from a timestamp issued by the same filesystem, for example the ctime of a probe file created in `bolt-frontier/` or the Notebook directory. At minimum, subtract one second on Unix when `fraction == 0` and in `loose_cacheable`.

---

## P3-05 — Low — Windows loose-blob caching contradicts its documented invariant

**Location:** `src/cache.rs`, `BlobCache::loose_cacheable`, `FileFingerprint::from_metadata` (Windows)

```rust
/// ... Windows `MetadataExt` does not expose NTFS `ChangeTime`, so Windows restricts
/// disk caching to content-addressed packfiles.
fn loose_cacheable(&self, fp: &FileFingerprint) -> bool {
    fp.stable_before((self.index.scan_started_sec, 0))
}
```

**Failure mode:** since `83c573bc`, `stable_before` on Windows returns true for any file older than `cutoff - 2s`, so loose blobs are persisted to `bolt-cache`. The Windows fingerprint has `ino: 0`, no volume or file ID, and uses creation time in place of change time. NTFS name tunnelling preserves creation time across delete-and-recreate within 15 seconds, and both timestamps are settable by any writer. The inode-reuse and in-place-edit protection the comment claims does not exist on Windows.

**Fix:** either gate with `cfg!(unix) && ...` to match the comment, or keep the feature and add real identity (volume serial plus file index) and correct both doc blocks.

---

## P3-06 — Low — Writer and reader bounds disagree, producing manifests that cannot be read back

**Location:** `src/cache/catalog.rs`, `SealedClaim::encode` / `decode`; `src/cache/frontier.rs`, `after_stamp` / `Seal::decode`

```rust
put_u32_count(out, gitlinks.len())?;          // encode: unbounded
let count = r.count(max_gitlinks)?;           // decode: <= 64
```
```rust
let budget = LooseBudget { scan: self.budget.scan + 1, retain: self.budget.retain + 1 };
for _ in 0..r.count(MAX_LOOSE)? {             // decode: <= 65_536
```

**Failure mode:**
- **Gitlinks:** a `SealedClaim::Tree` with more than 64 gitlinks encodes and checksums, but `Frontier::load` rejects the whole manifest. This holds unless `Evidence::to_sealed` (not in this partition) enforces the cap.
- **Loose count:** a stamp at exactly `MAX_LOOSE` loose objects publishes 65,537 entries, which `Seal::decode` rejects.

In both cases the generation is silently discarded on the next open.

**Fix:** reject `gitlinks.len() > MAX_GITLINKS_PER_CLAIM` in `encode_claim_sets`, and refuse to publish when `seal.loose.len() > MAX_LOOSE`.

---

## Cannot be closed from this partition

These are obligations on code I was not given, not confirmed defects.

1. **Open claims across two cuts.** `needs_replay()` looks only at `pending`. If branch A's cut carries an open claim about a subject that sits behind branch B's cut, a contradiction is caught only if `verify.rs` moves the loaded `open_claims` into `pending` or resolves them some other way.
2. **`record_input` coverage.** `put_blob` records its own input; `put_tree_plain` and direct inserts into `commits` do not. Every tree, commit and `preloaded` object behind a published fact must be recorded by the caller. Otherwise a fact can be sealed for an object the `Seal` does not cover, such as Git's synthesised empty tree.
3. **Git view isolation.** `StoreFiles::scan` guards alternates, grafts, shallow and four environment variables. It does not guard `refs/replace/*` or the commit-graph. Git invocations must use `--no-replace-objects` and must not take parents or trees from the commit-graph.
4. **`Evidence::to_sealed` determinism.** `into_hook` deduplicates claim sets by exact `Vec<SealedClaim>` equality, so ordering must be canonical and the per-set caps enforced there.
5. **`iter_computed_digests` and `DigestOnly`.** It emits `DigestOnly(Value::Known)` commits, while `into_hook` excludes them. Confirm no hook path feeds those rows to `merge_frontier` as observations.
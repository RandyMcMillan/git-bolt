# Audit of `git-bolt` v3.0.0, partition p3-frontier-cache-continuity

**Result: no Critical or High defects found; 9 concrete Low-severity defects and 3 cross-partition assumptions to confirm.**

This was a static read of the five supplied files only; nothing was compiled or run. Callers (the hook driver, `PreparedMerge`, `GitRepo`, `atomic_write_new_file`) are outside this partition, so findings that depend on them are marked conditional.

The core designs held up under review. I found no path where a stale checkpoint, loose/packed shadow, cross-repo or cross-Notebook manifest, or shallow store yields a hit, apart from the racy-boundary gaps in P3-01 and P3-02. I found no panic sites on malformed `.idx`, manifest, page, trail or cache input.

---

## Findings

### P3-01 — Low: racy boundary falls back to the process wall clock

**Location:** `src/cache/frontier.rs`, `Cutoff::capture`; same pattern in `src/cache.rs`, `ObjectIndex::scan` / `BlobCache::loose_cacheable`.

```rust
let fraction = if seconds == sec && (0..=i64::from(now.subsec_nanos())).contains(&tick) { tick } else { 0 };
Some(Self { device, nanos: sec.checked_mul(Self::BILLION)?.checked_add(fraction)? })
```
```rust
let scan_started_sec = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
```

**Failure mode:** when the directory's ctime is not in the current second (the normal case for `objects/`), the cutoff is `floor(CLOCK_REALTIME)`. File timestamps come from a different clock.

1. On Linux, inode timestamps use the coarse clock, which lags the fine clock by up to one tick (1–10 ms). At fine time `S+0.001` a file can still be stamped `S-0.003`.
2. That file compares `< S`, so `stable()` / `loose_cacheable()` return true and no byte witness is taken.
3. A second same-size, same-inode write in the same coarse tick leaves `(dev, ino, size, mtime, ctime)` identical.
4. On NFS/SMB the window is the full client–server clock skew rather than one tick.

This is the case the racy rule exists to exclude. The trigger is narrow (it needs inode reuse or an in-place edit of equal size), but the `bolt-cache` loose path has no witness fallback at all.

**Fix:** derive the boundary only from filesystem-issued timestamps.
- Create or touch a probe file on the same device (e.g. under `bolt-frontier/` or the Notebook directory) and use its ctime as the cutoff, requiring `fp.dev == probe.dev`.
- If no probe is possible, treat everything as unstable: always witness in the frontier, and never cache loose blobs in `BlobCache`.

### P3-02 — Low: pack, `.idx` and multi-pack-index fingerprints are exempt from the racy rule

**Location:** `src/cache/frontier.rs`, `Seal::capture`, `Seal::still_same`, `pack_mapping`; `src/cache.rs`, `try_load_existing`.

```rust
Some((p, d)) if *p == id => *d,
...
&& self.packs.iter().map(|(p, _)| p).eq(&files.packs)
```

**Failure mode:** loose entries need `t.stable(fp)` or a byte witness. Packs, indexes and the midx are trusted on fingerprint equality alone, even if captured in the current tick.

1. A pack or idx is replaced under the same name within one timestamp tick, with equal size and a reused inode number.
2. The fingerprint is unchanged, so every bound fact and the `pack_contains` shortcut are reused against bytes that were never validated.
3. On Windows the fingerprint has no inode, and NTFS tunnelling preserves creation time across delete-and-recreate, so only size plus a 100 ns mtime distinguish the files.

Git does not normally replace same-named packs, so this is defence-in-depth.

**Fix:**
- Apply the `Cutoff` rule to `pack_fp` and `idx_fp`: if not stable against the stored cutoff, require a matching witness digest.
- Witness the `.idx` (it is small) whenever it is unstable.
- Refuse to enrol a midx file that is unstable.

### P3-03 — Low: `after_stamp` widens the loose budget but does not keep it

**Location:** `src/cache/frontier.rs`, `Frontier::after_stamp`, `current`, `publish`.

```rust
// The output may be the first file over either input limit.
let budget = LooseBudget { scan: self.budget.scan + 1, retain: self.budget.retain + 1 };
...
self.seal = seal;
true
```
```rust
store(&self.common, self.fmt, self.budget)   // current() and publish(): old budget
|| self.seal.loose.len() > MAX_LOOSE         // publish()
```

**Failure mode:**
1. The store has exactly 16,384 loose objects (`MAX_LOOSE`).
2. A stamp writes object 16,385. `after_stamp` scans with budget +1, reseals with 16,385 entries and returns `true`.
3. `current()` then scans with the old budget. In Notebook scope the scan returns `None`; in Storage scope it takes the oversized branch with an empty loose map. Either way `still_same` is false.
4. `publish()` fails for the same reason and also on `> MAX_LOOSE`.

So the code reports "stamp is consistent" and then "store changed" for the same state. If the caller treats `current() == false` as anything other than a silent re-walk, the hook fails or loops at this boundary (conditional on the caller).

**Fix:** on success set `self.budget = budget`, and make the publish check `self.seal.loose.len() > self.budget.retain`. Alternatively, return `false` from `after_stamp` when the output exceeds the original budget.

### P3-04 — Low: `Fact::encode` accepts values that `Fact::decode` rejects

**Location:** `src/cache/catalog.rs`, `Fact::encode` / `Fact::decode`, `Catalog::extend`.

```rust
out.extend_from_slice(&(height as u16).to_le_bytes()); // MAX_TREE_DEPTH = 4096
...
(3, 1..=MAX_TREE_DEPTH, n) => Some(Self::Tree(dig, height, n)),
```

**Failure mode:** nothing validates a fact before it is written.
1. The walker emits `Fact::Tree(_, 0, _)` (e.g. if an empty or leaf tree is given height 0) or a height above 4096.
2. It is written to the hot set or a page; `height as u16` silently truncates large values.
3. On the next load `Fact::decode` returns `None`. In the hot set this fails `Catalog::decode` and the whole manifest; in a run it drops the whole run.
4. The checkpoint is lost again after every republish.

Whether the walker can emit such a fact is outside this partition.

**Fix:** in `Catalog::extend`, drop any row that does not round-trip (`matches!(fact, Fact::Tree(_, h, _) if !(1..=MAX_TREE_DEPTH).contains(&h))` and similar), or make `encode` return `Option`.

### P3-05 — Low: nondeterministic winner among duplicate facts

**Location:** `src/cache/catalog.rs`, `Catalog::extend`.

```rust
rows.extend(std::mem::take(&mut self.hot));
rows.sort_unstable_by_key(|&(oid, _)| oid);
rows.dedup_by_key(|row| row.0);
```

**Failure mode:** if the same OID appears twice (new fact plus older hot entry, or twice in one transaction) with different values such as `Plain` vs `Named`, the unstable sort decides which survives. The small-transaction path (`self.hot.extend(rows)`) always keeps the new one, so the two paths disagree.

**Fix:** append the hot rows after the new rows, use a stable `sort_by_key`, then `dedup_by_key`, so the newest fact always wins.

### P3-06 — Low: `publish` replaces a page file before its final validity checks

**Location:** `src/cache/frontier.rs`, `Frontier::publish`; `src/cache/catalog.rs`, `Run::write`.

```rust
self.catalog.extend(&dir, facts)?;          // may rotate out a run and overwrite pages-N
...
if buf.len() as u64 > MAX_MANIFEST || ... || !self.seal.still_same(...) { return None; }
```
```rust
if level.len() != 1 || u64::from(offset) > MAX_BYTES { return Err("frontier index too large".into()); }
```

**Failure mode:**
- With all four run slots full, `extend` reuses a live slot's file. If `still_same` then fails, the manifest still on disk points at an overwritten file and that run is lost. This is fail-safe (the checksum mismatch gives misses only), but valid facts are destroyed by a publication that was rejected.
- The `MAX_BYTES` check runs after the whole run has been written. A commit-heavy store (SHA-256 rows of 107 bytes × up to 3M rows ≈ 321 MB against a 256 MB cap) writes over 256 MB, fails, and repeats on every hook without ever publishing.

**Fix:**
- Run the size, `MAX_LOOSE` and `still_same` checks before `catalog.extend`, and keep the existing post-check too.
- Cap `rows` up front so the worst-case encoded size fits `MAX_BYTES`, e.g. `min(MAX_RECORDS, MAX_BYTES / max_row_len)`, rather than failing after the write.

### P3-07 — Low: witness budget is consumed in `HashMap` order

**Location:** `src/cache/frontier.rs`, `Seal::capture`.

```rust
let mut budget = MAX_RECENT_BYTES;
for (&oid, &fp) in &files.loose {
    ...
    let fresh = witness(&loose_path(common, &oid), fp, &mut budget);
    if let Some((_, (_, d))) = prev && (fresh.is_none() || fresh != d) { return None; }
```

**Failure mode:**
1. An earlier hook left unstable loose objects with digests; these must be re-witnessed.
2. New loose objects arrive, and the combined size exceeds 32 MB.
3. Iteration order is random. If new objects drain the budget first, a mandatory re-witness returns `None` and the whole prior catalog is discarded.

The same store state gives different outcomes run to run. On Windows every loose object is always unstable, so this hits whenever loose bytes exceed 32 MB.

**Fix:** make two passes: witness the entries that have a prior digest first, then spend what remains on new entries. Or use separate budgets.

### P3-08 — Low: `GIT_BOLT_NO_CACHE` honours only the literal `1`

**Location:** `src/cache.rs`, `enabled`.

```rust
env::var("GIT_BOLT_NO_CACHE").as_deref() != Ok("1")
```

**Failure mode:** `GIT_BOLT_NO_CACHE=true`, `yes`, `on`, ` 1`, or a non-UTF-8 value silently leaves both caches active. An operator trying to force uncached verification gets the opposite with no diagnostic.

**Fix:** use `env::var_os`. Treat any non-empty value other than `0`/`false` as "disabled", or error out (exit 2) on an unrecognised value.

### P3-09 — Low: duplicate-copy verification depends on symlink privilege on Windows

**Location:** `src/cache/copies.rs`, `single_pack` / `link_file`.

```rust
#[cfg(windows)]
use std::os::windows::fs::symlink_file as link_file;
...
link_file(&source.join(&name), &dest.join(&name)).ok()?;
```

**Failure mode:** without Developer Mode or `SeCreateSymbolicLinkPrivilege`, `symlink_file` fails. `Copies::verify` returns `None` and no checkpoint is taken, for as long as any object is duplicated across packs. A thin fetch that appends a locally held base creates exactly such a duplicate, so this persists until a repack. It fails closed, silently.

**Fix:** on symlink failure, fall back to a bounded copy of the `.idx` and `.pack` into the temp view, capped by `MAX_BYTES`. Do not use hard links; the existing comment on ctime is correct.

---

## Cross-partition assumptions to confirm

These are not defects in this partition, but its soundness depends on them.

1. **`continuity::append` assumes every merge is append-only.** It advances the trail for any `PreparedMerge`. If any caller can replace or delete rows (for example the `false` flag to `prepare_merge` being `true` elsewhere), an older frontier mark would stay "covered" while the Notebook row it relied on has changed. If such a mode exists, `append` must skip `advance` so the trail breaks.

2. **`advance` keys its early return on `added == 0`.** If `save()` can rewrite a shard while adding zero rows, the returned mark is stale. That is fail-safe (the next hook rechecks) but wasteful; keying on "no shard written" would be exact.

3. **The seal does not bind `refs/replace/*` or `objects/info/commit-graph*`.** Every object read behind a `Fact` must therefore use `--no-replace-objects` (or `GIT_NO_REPLACE_OBJECTS=1`) and must not take parents or trees from the commit-graph.
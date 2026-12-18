# Audit of partition p8-frontier-cache (`git-bolt` v4.0.0, `6c85a509`)

**Verdict: not a PASS.** I found eight defects: two Medium and six Low. None is an unconditional verification bypass or false exit-4 path. P8-01 and P8-08 depend on code outside this partition (`chain/links.rs`, `chain/verify.rs`, `git.rs`), which I could not see. Nothing was compiled or run; all findings come from reading the supplied source.

---

## P8-01 — Medium (conditional on `links.rs`): prior open claims are not replayed when the subject sits behind a tree cut

**Location:** `src/chain/cache.rs`, `DigestCache::needs_replay`, `get_plain_tree_memo`, `load_cut`

```rust
if self.cuts_hit.len() > 1
    && !self.prior_claims.is_empty()
    && let Some(HookCache::Frontier(f)) = &self.backing
    && f.used
{ return self.prior_claims.any_subject_in(|oid| f.may_contain_oid(oid)); }
```

`cuts_hit` is only filled in `load_cut`, so it counts commit cuts only. `get_plain_tree_memo` inserts `TreeMemo::Cut` and skips the whole subtree without counting anything. Pending claims are handled conservatively (any frontier use triggers replay), but prior claims restored from a cut are not.

**Failure mode:**
1. Push 1 delivers commit `B` carrying a copied `bolt-links` tree claim about tree `S` with a wrong H3. `S` is not in `B`'s closure, so the claim is sealed as an open claim of `B`.
2. Tree `R`, which contains `S` as a nested subtree, is already cached as `Fact::Tree` from another branch.
3. Push 2 delivers `B'` (child of `B`) whose tree contains `R`.
4. The walk hits one commit cut (`B`) and one tree cut (`R`). `S` is never observed, `pending` is empty, `cuts_hit.len() == 1`, so `needs_replay()` returns false.
5. The contradiction between the claim and the real `S` is never checked. The same two commits sent in one push would trigger a replay and exit 2.

This holds only if nested subtrees count as claim subjects. The existence of `saw_tree` over all memoized trees suggests they do, but that logic is in `links.rs`. The Lean vectors (`cuts=`, `prior=`) appear to share the same blind spot.

**Fix:** track tree and blob catalog hits (for example a `subtree_cuts` counter incremented in `get_plain_tree_memo` and in the frontier arm of `blob`). Change the guard to `(self.cuts_hit.len() > 1 || self.subtree_cuts > 0)`. Add a Lean/Rust vector for "1 commit cut + tree cut + present prior subject → replay".

---

## P8-02 — Medium: on Windows, loose objects skip byte comparison on forgeable timestamps, contradicting the code's own invariant

**Location:** `src/cache/frontier.rs`, `Cutoff::stable`; `src/cache.rs`, `FileFingerprint::stable_before` and `from_metadata` (Windows)

```rust
#[cfg(windows)]
{ (fp.dev & (1u64 << 63)) != 0 && fp.stable_before((self.nanos / Self::BILLION, self.nanos % Self::BILLION)) }
```

The `Cutoff` doc says "Ties, other devices **and Windows** still require a byte comparison." `BlobCache::loose_cacheable` refuses loose caching on Windows because "Windows `MetadataExt` does not expose NTFS `ChangeTime`". The frontier does the opposite: any loose file older than 2 s is accepted in `Seal::capture` and `Seal::still_same` without a witness.

The Windows fingerprint is `{attributes, size, last_write_time, creation_time}` with `ino = 0`. Both timestamps are user-settable and there is no file identity.

**Failure mode:**
1. A same-size loose object is rewritten in place, or swapped by a timestamp-preserving tool (robocopy `/COPY:DAT`, a backup restore, anything calling `SetFileTime`).
2. The fingerprint is unchanged, so `still_same` returns true.
3. Cached commit, tree and blob facts keep being served for bytes that changed. On Unix the same action bumps `ctime` and is caught.

A writer holding a handle open, or using a memory mapping, can also delay the `LastWriteTime` update past the 2 s margin.

**Fix:** make the `#[cfg(windows)]` arm of `Cutoff::stable` return `false`, so loose files are always witnessed, as documented. Update the `win_old` assertion in `only_prior_ticks_on_the_same_device_can_skip_file_bytes`. Alternatively, refuse to seal loose entries without a digest on Windows.

---

## P8-03 — Low: declared claim-set limits exceed `MAX_MANIFEST` by about 8×, and the table only grows, so crafted history can disable publication indefinitely

**Location:** `src/cache/frontier.rs`, `MAX_CLAIM_SETS`/`MAX_CLAIMS_PER_SET`/`MAX_GITLINKS_PER_CLAIM` and `Frontier::publish`; `src/chain/cache.rs`, `DigestCache::into_hook`

```rust
if (prefix.len() as u64) + Catalog::MAX_ENCODED_BYTES + (claims_buf.len() as u64) + 32 > MAX_MANIFEST { return None; }
```
```rust
} else if claim_sets.len() < MAX_CLAIM_SETS {
    let id = (claim_sets.len() + 1) as u32;
    claim_sets.push(sealed.clone());      // before info.fact() / size check
```

One maximal SHA-256 claim set is 64 × (1+32+32+4+64×64+32) ≈ 268 KB. A full table of 256 sets is about 68.8 MB (55.8 MB for SHA-1) against an 8 MiB manifest. With a maximal seal (65,536 loose entries plus 1,024 packs ≈ 8.11 MB) only about 246 KB remains, so a single valid maximal set is rejected.

**Failure mode:**
1. An untrusted remote supplies a few dozen commits whose detached or `g=` claims form distinct large sets.
2. `into_hook` appends every set without checking size.
3. `publish` returns `None` for the whole transaction, dropping all facts and the new Notebook `Mark`.
4. The offending commits are never cached, so every later hook re-walks them, re-adds the sets and fails again.

Separately, a set is appended before `info.fact(d, claims_id)` is evaluated. If that returns `None`, the set is orphaned and permanently uses one of the 256 slots.

This is fail-safe (acceleration is lost, not correctness), but it is remotely triggerable and persistent.

**Fix:**
- In `into_hook`, keep a running encoded-size budget (for example ≤ 128 KB total) and `continue` past commits whose set would exceed it.
- Only push a set after `info.fact(..)` returns `Some`.
- Lower the constants so `MAX_CLAIM_SETS × max_set_bytes` plus the maximal seal and catalog provably fit in `MAX_MANIFEST`, and add a unit test like the existing catalog one.

---

## P8-04 — Low: `has_active_lines` is laxer than Git's alternates parser

**Location:** `src/cache.rs`, `has_active_lines`

```rust
let t = l.trim();
!t.is_empty() && !t.starts_with('#')
```

Git's alternates parser does not trim. It skips only empty entries and entries whose first byte is `#`. A line such as `␠#old` or `␠` is a relative alternate path for Git (`objects/ #old`, `objects/ `), but git-bolt treats it as a comment or blank.

**Failure mode:**
1. `objects/info/alternates` contains a whitespace-led line that names an existing directory.
2. Git serves objects from that unsealed store, including shadow copies of sealed OIDs.
3. `StoreFiles::scan` returns `Some`, so both the frontier and the blob cache are enabled over storage they do not fingerprint.

**Fix:** treat any non-empty line whose first byte is not `#` as active, with no trim: `text.split('\n').any(|l| !l.is_empty() && !l.starts_with('#'))`. The same rule is safe for `info/grafts`.

---

## P8-05 — Low: packs, `.idx` files and the multi-pack-index are never subject to the racy-timestamp rule

**Location:** `src/cache/frontier.rs`, `Seal::capture`, `Seal::still_same`, `pack_mapping`

```rust
None => None, // Optional witnesses for new packs wait until publication.
Some((p, d)) if *p == id => *d,
...
&& self.packs.iter().map(|(p, _)| p).eq(&files.packs)
```

Loose files need `cutoff.stable(fp)` or a byte witness. Pack files are accepted on fingerprint equality alone, even when written in the same tick as the scan. That is the normal case for post-fetch and reference-transaction hooks. Packs over 64 MiB never get a witness.

**Failure mode:** a same-size in-place rewrite, or an inode-reusing replacement, of a `.pack`, `.idx` or midx within one timestamp granule after the scan is invisible to `still_same`. Git itself replaces these files rather than editing them, so this needs a non-Git writer.

**Fix:** in `Seal::capture`, and before `publish` writes the manifest, require for every pack `cutoff.stable(id.idx_fp) && (cutoff.stable(id.pack_fp) || digest.is_some())`. Otherwise skip publication and lookup for this run. Apply the same stability test to the midx fingerprints.

---

## P8-06 — Low: the cutoff's second boundary comes from the fine wall clock, which can run ahead of the filesystem's timestamp clock

**Location:** `src/cache/frontier.rs`, `Cutoff::capture` (the `fraction == 0` case); `src/cache.rs`, `ObjectIndex::scan` (`scan_started_sec`) and `BlobCache::loose_cacheable`

```rust
let fraction = if seconds == sec && (0..=i64::from(now.subsec_nanos())).contains(&tick) { tick } else { 0 };
Some(Self { device, nanos: sec.checked_mul(Self::BILLION)?.checked_add(fraction)? })
```

`SystemTime::now()` is fine-grained. Linux before 6.13 stamps inodes from the coarse clock, which lags by up to one jiffy (1–10 ms). An NFS or SMB server's clock can lag by any amount.

**Failure mode:**
1. A file is written at coarse time `(sec-1).996`.
2. The scan runs at wall time `sec.001`, while the coarse clock still reads `(sec-1).99x`. The file is judged stable.
3. A same-size rewrite in that same jiffy leaves an identical fingerprint, with no witness.

On a network filesystem with a lagging server clock, the cutoff test is effectively void.

**Fix:** when no filesystem-issued tick is available (`fraction == 0`), use `sec - 1` as the boundary. Use `scan_started_sec - 1` in `loose_cacheable`. Keep the directory-ctime shortcut, which is filesystem-issued and sound.

---

## P8-07 — Low: the blob cache is not bound to the multi-pack-index

**Location:** `src/cache.rs`, `BlobCache::current`, `BlobCache::persist`, `try_load_existing`

```rust
live.packs == packs && live.loose == self.index.loose
```

`frontier.rs` says "A multi-pack-index also participates in Git's choice of pack and offset" and seals it through `pack_mapping`. The `GBBL` cache binds only `.pack` and `.idx` fingerprints.

**Failure mode:** a midx that is added, replaced or damaged between hooks or during one can change which bytes Git returns for a "UniquePack" blob. `current()` and `persist()` still succeed, and a pack-bound digest is served or stored for different bytes. Git does not re-hash packed objects on read.

**Fix:** capture `pack_mapping(common_dir)` in `ObjectIndex::scan`. Compare it in `current()` and `persist()`, and store it in the `GBBL` header so `try_load_existing` drops all pack entries on mismatch. The simpler option is to refuse the blob cache when `multi-pack-index` or `multi-pack-index.d` exists.

---

## P8-08 — Low (conditional on `GitOid::from_hex`): duplicate pack stems are silently merged

**Location:** `src/cache.rs`, `StoreFiles::scan`

```rust
pack_paths.insert(parse_pack_stem(name, ".pack", format)?, entry.path());
...
idx_paths.insert(parse_pack_stem(name, ".idx", format)?, entry.path());
```

If `from_hex` accepts uppercase, then on a case-sensitive filesystem `pack-ABC….{pack,idx}` and `pack-abc….{pack,idx}` map to one key. Git loads both packs. git-bolt would then:
- fingerprint whichever file was inserted last;
- parse and witness the lowercase path (`index_path`) regardless;
- leave the other pack's objects, which may shadow sealed ones, entirely out of the disjointness check and the seal.

**Fix:** require `is_lower_hex(stem)` in `parse_pack_stem`, and fail closed on a duplicate key: `if map.insert(..).is_some() { return None; }`.

---

## Caveats

Soundness of this partition also depends on properties I could not see in the supplied files:
- `record_input` is called for every commit and tree that becomes a fact (only `put_blob` does this here).
- `Evidence::to_sealed` produces a canonical order and enforces the per-set limits.
- The caller checks `HookCache::prior()` against the live Notebook before trusting cuts.
- Git subprocesses run with replace refs disabled.
- No walk uses `rev-list`, since the commit-graph is not sealed.
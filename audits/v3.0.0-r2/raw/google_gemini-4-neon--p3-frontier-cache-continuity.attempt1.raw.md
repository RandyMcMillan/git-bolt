### Findings for Partition `p3-frontier-cache-continuity`

---

#### Finding 1 — High: Windows `FileFingerprint::stable_before` / `Cutoff::stable` skips byte-witnessing and enables loose blob caching without `ChangeTime` or `FileIndex` (`ino = 0`)

- **Location:**
  - `src/cache.rs`, `FileFingerprint::stable_before` and `FileFingerprint::from_metadata`:
    ```rust
        #[cfg(windows)]
        {
            // NTFS FILETIME ticks can lag wall-clock seconds by ~15.6 ms; require a
            // conservative 2-second margin so any recent/same-tick write is always
            // byte-witnessed while older untouched files avoid repeated full re-hashing.
            let safe = (cutoff.0.saturating_sub(2), cutoff.1);
            (self.ctime_sec, self.ctime_nsec) < safe && (self.mtime_sec, self.mtime_nsec) < safe
        }
    ```
    ```rust
        let (mtime_sec, mtime_nsec) = windows_filetime_to_unix(meta.last_write_time())?;
        let (ctime_sec, ctime_nsec) = windows_filetime_to_unix(meta.creation_time())?;
        Some(Self {
            dev: (1u64 << 63) | u64::from(meta.file_attributes()),
            ino: 0,
            size: meta.file_size(),
            mtime_sec,
            mtime_nsec,
            ctime_sec,
            ctime_nsec,
        })
    ```
  - `src/cache.rs`, `BlobCache::loose_cacheable`:
    ```rust
    /// Loose-object disk caching relies on kernel-enforced inode change time (`ctime`) and the
    /// classic racy-git smudge rule (both `mtime` and `ctime` strictly precede scan start) so
    /// in-place edits or sub-tick inode reuse cannot false-hit. Windows `MetadataExt` does not
    /// expose NTFS `ChangeTime`, so Windows restricts disk caching to content-addressed packfiles.
    fn loose_cacheable(&self, fp: &FileFingerprint) -> bool {
        fp.stable_before((self.index.scan_started_sec, 0))
    }
    ```
  - `src/cache/frontier.rs`, `Cutoff::stable` (used by `Seal::capture`, `Seal::still_same`, and `src/notebook/continuity.rs::snapshot`):
    ```rust
        #[cfg(windows)]
        {
            (fp.dev & (1u64 << 63)) != 0 && fp.stable_before((self.nanos / Self::BILLION, self.nanos % Self::BILLION))
        }
    ```

- **Concrete Failure Mode:**
  On Unix, skipping byte reads via `stable_before` is sound because `FileFingerprint` binds `(dev, ino)` and the kernel-enforced, unforgeable inode `ctime`. On Windows, `FileFingerprint` sets `ino: 0` (no NTFS `FileIndex`), does not bind the volume serial number (`dev` only encodes `file_attributes`), and stores `creation_time()` in `ctime_sec`/`ctime_nsec` rather than NTFS `ChangeTime`. Both `creation_time` and `last_write_time` are freely settable by unprivileged userspace via `SetFileTime` and are routinely preserved by Windows file-copy, archive, backup-restore, and sync tools (e.g., `robocopy /COPY:DAT`), and NTFS file tunneling automatically preserves `creation_time` on delete+recreate within 15 seconds.

  Because `stable_before` on Windows now returns `true` for any file whose `(creation_time, last_write_time)` precedes `cutoff - 2s`:
  1. `BlobCache::loose_cacheable` caches loose blobs on Windows (directly violating its own documented invariant).
  2. `Frontier` (`Seal::capture` / `Seal::still_same`) skips `witness()` for loose objects > 2 seconds old on Windows.
  3. `Notebook` continuity (`src/notebook/continuity.rs::snapshot`) skips `witness()` for Notebook shards > 2 seconds old on Windows.

  If a >2s-old loose object or Notebook shard on Windows is modified or replaced with a same-size file keeping the same `creation_time` and `last_write_time`, `FileFingerprint` is identical and `witness()` is bypassed—causing `BlobCache` / `Frontier` to serve stale cached digests/verification cuts for a replaced loose object, or `Trail::load` / `merge_frontier` to accept a tampered or rolled-back Notebook shard without rechecking.

- **Minimal Defensive Fix:**
  Under `#![forbid(unsafe_code)]`, stable `std::os::windows::fs::MetadataExt` does not expose NTFS `ChangeTime` or `FileIndex`. Restore fail-closed behavior on Windows by returning `false` in `FileFingerprint::stable_before` for `#[cfg(windows)]` (so Windows restricts `BlobCache` to packs as documented and always byte-witnesses loose objects and Notebook shards), and update `only_prior_ticks_on_the_same_device_can_skip_file_bytes` in `src/cache/frontier.rs` to assert `!cutoff.stable(...)` on Windows.

---

#### Finding 2 — Medium: `BlobCache::persist` does not revalidate loose-object fingerprints before writing `<common_dir>/bolt-cache`

- **Location:**
  - `src/cache.rs`, `BlobCache::put_blob` and `BlobCache::persist`:
    ```rust
    pub(crate) fn put_blob(&mut self, oid: GitOid, dig: B3Digest) {
        match self.index.locate(&oid) {
            ObjectLocation::UniquePack(i) => upsert(&mut self.blobs_pack, &mut self.dirty, oid, (i, dig)),
            ObjectLocation::UniqueLoose(fp) if self.loose_cacheable(&fp) => upsert(&mut self.blobs_loose, &mut self.dirty, oid, (fp, dig)),
            _ => {}
        }
    }
    ```
    ```rust
    pub fn persist(&mut self) {
        if !self.dirty {
            return;
        }
        let Some(fresh) = ObjectIndex::scan(&self.common_dir, self.index.format) else {
            return;
        };
        let packs_unchanged = fresh.store_is_disjoint && fresh.packs.iter().map(|p| p.id).eq(self.index.packs.iter().map(|p| p.id));
        if !packs_unchanged {
            return;
        }
    ```

- **Concrete Failure Mode:**
  1. `BlobCache::open` snapshots `self.index.loose` at hook startup, recording loose blob `O` with fingerprint `fp1` (bytes `B1`).
  2. Before `git-bolt` reads `O`, a concurrent operation replaces loose object `O` with `fp2` (bytes `B2`, digest `D2`).
  3. `git-bolt` reads `O` via Git (getting `B2`, digest `D2`) and calls `put_blob(O, D2)`. Because `put_blob` consults the stale startup snapshot `self.index`, it binds `O` to the old fingerprint `(fp1, D2)` in `self.blobs_loose`.
  4. `BlobCache::persist` rescans `fresh`, checks only `fresh.store_is_disjoint` and `fresh.packs == self.index.packs`, and never verifies that `self.index.loose` (or `self.blobs_loose`) still matches `fresh.loose`. It writes the mismatched `(O, fp1) -> D2` entry into `.git/bolt-cache`.

- **Minimal Defensive Fix:**
  In `BlobCache::persist`, verify that every pre-existing loose object fingerprint in `self.index.loose` is still unchanged in `fresh.loose` (which still allows newly written loose objects such as a freshly stamped commit):
  ```rust
  let packs_unchanged = fresh.store_is_disjoint
      && fresh.packs.iter().map(|p| p.id).eq(self.index.packs.iter().map(|p| p.id))
      && self.index.loose.iter().all(|(oid, fp)| fresh.loose.get(oid) == Some(fp));
  ```

---

#### Finding 3 — Medium: Racy-timestamp blind spot for `.pack`, `.idx`, and `multi-pack-index` files in `Frontier` (`Seal::capture` / `Seal::still_same`)

- **Location:**
  - `src/cache/frontier.rs`, `Seal::capture`, `Seal::still_same`, and `pack_mapping`:
    ```rust
        for &id in &files.packs {
            let prev = old.and_then(|s| s.packs.iter().find(|(p, _)| p.hash == id.hash));
            let digest = match prev {
                None => None, // Optional witnesses for new packs wait until publication.
                Some((p, d)) if *p == id => *d,
                Some((_, None)) => return None,
                ...
            };
            packs.push((id, digest));
        }
    ```
    ```rust
    fn still_same(&self, common: &Path, files: &StoreFiles) -> bool {
        let mut budget = MAX_RECENT_BYTES;
        pack_mapping(common) == Some(self.mapping)
            && self.packs.iter().map(|(p, _)| p).eq(&files.packs)
            && files.loose.len() == self.loose.len()
            && self.loose.iter().all(|(oid, &(fp, digest))| {
                files.loose.get(oid) == Some(&fp)
                    && (self.cutoff.stable(fp) || (digest.is_some() && witness(&loose_path(common, oid), fp, &mut budget) == digest))
            })
    }
    ```

- **Concrete Failure Mode:**
  Unlike loose objects (which are mandatorily byte-witnessed when `!cutoff.stable(fp)` and re-witnessed in both `Seal::still_same` and the next `Seal::capture` until a later cutoff proves a tick elapsed), `.pack`, `.idx`, and `multi-pack-index` files never check `cutoff.stable(...)`:
  1. Immediately after `git fetch` / `git index-pack` / `git repack` writes a new `.pack`/`.idx`/`multi-pack-index`, a hook runs in the same filesystem timestamp tick (`!cutoff.stable(fp)`).
  2. Even when `Frontier::publish` already computed a byte witness `Some(d)` for a pack (`<= 64 MiB`), `Seal::capture` takes `Some((p, d)) if *p == id => *d` and `Seal::still_same` checks `self.packs.iter().map(|(p, _)| p).eq(&files.packs)` without checking `cutoff.stable(id.pack_fp)` or `cutoff.stable(id.idx_fp)`.
  3. On Windows (where `FileFingerprint` sets `ino: 0`), an atomic replacement of a same-size `.pack`, `.idx`, or `multi-pack-index` within the same ~15.6 ms NTFS tick (or with preserved timestamps) leaves `FileFingerprint` identical; on Unix with coarse timestamps (1 s or 4 ms jiffies), an in-place same-size write within the same tick leaves `(dev, ino, size, mtime, ctime)` identical. Because `PackInfo::parse_v2` never verifies `.pack` bytes against the pack checksum, the modified pack or MIDX silently passes both `still_same` and future `Seal::capture
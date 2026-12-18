### Finding P8-1 — High: Tree cuts are omitted from `DigestCache::cuts_hit`, allowing detached `t=` claims from a commit cut to bypass verification

- **Location**: `src/chain/cache.rs` — `DigestCache::get_plain_tree_memo` and `DigestCache::needs_replay`
  ```rust
  pub(super) fn get_plain_tree_memo(&mut self, oid: &GitOid) -> Option<PlainTreeMemo> {
      if let Some(hit) = self.trees.get(oid) {
          return Some(hit.memo());
      }
      let Fact::Tree(d, height, legacy_gitlinks) = self.lookup(oid)? else { return None };
      let memo = PlainTreeMemo { height, legacy_gitlinks, digest: Some(d) };
      self.trees.insert(*oid, TreeMemo::Cut(memo));
      Some(memo)
  }
  ```
  ```rust
  pub(crate) fn needs_replay(&self) -> bool {
      if !self.pending.is_empty() && (self.coverage_trial || self.used_frontier()) {
          return true;
      }
      if self.cuts_hit.len() > 1
          && !self.prior_claims.is_empty()
          && let Some(HookCache::Frontier(f)) = &self.backing
          && f.used
      {
          return self.prior_claims.any_subject_in(|oid| f.may_contain_oid(oid));
      }
      false
  }
  ```

- **Concrete Failure Mode**:
  1. Branch `B1` contains a verified commit `C1` whose ancestry carries a detached/copied v3 `bolt-links` claim `t=<T_sub>:<wrong_h3>`, where `T_sub` does not appear in `C1`'s history. `C1` is published to the `GBFR` v4 frontier with `open_claims = [SealedClaim::Tree { id: T_sub, ..., digest: wrong_h3 }]`.
  2. Branch `B2` contains a verified tree `T2` (height $\ge 2$) that includes subtree `T_sub` (whose real H3 digest is `real_h3 != wrong_h3`). `T2` is published to the same `GBFR` v4 frontier as `Fact::Tree(D_T2, height, legacy_gitlinks)`.
  3. A new commit `C2` is created with single parent `C1` and tree `T2` (for example via squash-merge, `git checkout B2 -- .`, or `git commit-tree T2 -p C1`).
  4. When a hook verifies `C2` with `DigestCache::for_hook(..., reuse=true)`:
     - Walking parent `C1` hits `load_cut(C1)`, inserting `C1` into `self.cuts_hit` (`cuts_hit.len() == 1`) and loading `C1`'s `open_claims` (`T_sub -> wrong_h3`) into `self.prior_claims`.
     - Walking `C2`'s tree `T2` hits `get_plain_tree_memo(T2)`, returning `TreeMemo::Cut` without traversing `T2`'s children — so `T_sub` is never visited or checked against `self.prior_claims` — and without inserting `T2` into `self.cuts_hit`.
     - `C2` introduces no new unresolved claims, so `self.pending` is empty.
     - `needs_replay()` evaluates `self.cuts_hit.len() > 1` (`1 > 1` is `false`) and returns `false`.
  5. `C2` is accepted as verified (and can be checkpointed into the frontier), silently bypassing a real `StatedDigest` contradiction that raw `git bolt check` rejects with exit code `2`.

- **Minimal Defensive Fix**:
  Record tree cuts in `self.cuts_hit` inside `DigestCache::get_plain_tree_memo` whenever a `Fact::Tree` is loaded from the frontier:
  ```rust
  let Fact::Tree(d, height, legacy_gitlinks) = self.lookup(oid)? else { return None };
  let memo = PlainTreeMemo { height, legacy_gitlinks, digest: Some(d) };
  self.cuts_hit.insert(*oid);
  self.trees.insert(*oid, TreeMemo::Cut(memo));
  Some(memo)
  ```

---

### Finding P8-2 — Medium: `Cutoff::stable` skips byte-witness verification on Windows without `ChangeTime` or inode identity, contradicting its documented invariant and `BlobCache`'s Windows policy

- **Location**: `src/cache/frontier.rs` (`Cutoff::stable`) and `src/cache.rs` (`FileFingerprint::from_metadata`, `FileFingerprint::stable_before`, `BlobCache::loose_cacheable`)
  ```rust
  // src/cache/frontier.rs
  /// Ties, other devices and Windows still require a byte comparison.
  ...
  pub(crate) fn stable(self, fp: FileFingerprint) -> bool {
      ...
      #[cfg(windows)]
      {
          (fp.dev & (1u64 << 63)) != 0 && fp.stable_before((self.nanos / Self::BILLION, self.nanos % Self::BILLION))
      }
  ```
  ```rust
  // src/cache.rs
  #[cfg(windows)]
  pub(crate) fn from_metadata(meta: &fs::Metadata) -> Option<Self> {
      ...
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
  }
  ```

- **Concrete Failure Mode**:
  On Windows, `FileFingerprint` has `ino = 0`, `dev` derived only from `file_attributes()`, `ctime` set to NTFS `creation_time` (not kernel-enforced `ChangeTime`), and `mtime` set to `last_write_time`. Unlike Unix `ctime`, an unprivileged process (or backup/sync/restore tool) can overwrite a loose object or Notebook shard in-place with same-size bytes while preserving `creation_time` and restoring `last_write_time` via `SetFileTime` (or replace it within NTFS's 15-second creation-time tunneling window). Because `Cutoff::stable` returns `true` on Windows for any file older than `cutoff - 2s`, `Seal::capture`, `Seal::still_same`, and Notebook `Mark.cutoff` checks skip `witness()` byte hashing and accept the modified file as unchanged. (`BlobCache::loose_cacheable` explicitly disables loose-object caching on Windows for this exact reason.)

- **Minimal Defensive Fix**:
  Enforce the documented `Cutoff` invariant by returning `false` from `Cutoff::stable` on Windows (requiring byte-witness verification for loose objects and Notebook shards) unless `FileFingerprint` is upgraded to query NTFS `ChangeTime` and `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)`.

---

### Finding P8-3 — Low: `Seal::capture` and `Seal::still_same` do not apply the racy-timestamp `Cutoff::stable` check to packfiles and indexes

- **Location**: `src/cache/frontier.rs` — `Seal::capture` and `Seal::still_same`
  ```rust
  for &id in &files.packs {
      let prev = old.and_then(|s| s.packs.iter().find(|(p, _)| p.hash == id.hash));
      let digest = match prev {
          None => None, // Optional witnesses for new packs wait until publication.
          Some((p, d)) if *p == id => *d,
          Some((_, None)) => return None,
          Some((_, d)) => { ... }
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
          ...
  ```

- **Concrete Failure Mode**:
  If a `.pack` or `.idx` file is written in the same filesystem timestamp tick as `old.cutoff` (racy write) and subsequently edited in-place (or replaced on Windows where `ino = 0`) within that same tick while keeping the same byte length and pack filename, `*p == id` matches in both `Seal::capture` and `Seal::still_same`, skipping `witness()` even when a pack witness digest `d` is available.

- **Minimal Defensive Fix**:
  In `Seal::capture` and `Seal::still_same`, check `cutoff.stable(id.pack_fp) && cutoff.stable(id.idx_fp)` before accepting a pack by `PackIdentity` equality alone; if unstable, require `witness` verification of the `.pack` against its recorded digest (and fail closed if no witness digest exists or `idx_fp` is unstable).
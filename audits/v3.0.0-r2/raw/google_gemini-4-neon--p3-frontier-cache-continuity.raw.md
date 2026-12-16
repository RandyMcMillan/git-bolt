### Finding 1 — `Low`: `Frontier::after_stamp` can publish a manifest with `MAX_LOOSE + 1` entries that `Seal::decode` rejects

- **Location:** `src/cache/frontier.rs`, `Frontier::after_stamp` (lines 527–541), `Frontier::publish` (lines 551, 594), and `Seal::decode` (line 293)
  ```rust
  pub(crate) fn after_stamp(&mut self) -> bool {
      // The output may be the first file over either input limit.
      let budget = LooseBudget { scan: self.budget.scan + 1, retain: self.budget.retain + 1 };
      ...
      self.budget = budget;
      self.seal = seal;
      true
  }
  ```
  ```rust
  // Seal::decode:
  for _ in 0..r.count(MAX_LOOSE)? {
  ```

- **Concrete Failure Mode:**
  1. A repository has exactly `MAX_LOOSE` (`65_536`) loose objects when `Frontier::open` runs for a stamp (`Scope::Storage`, `budget.retain == MAX_LOOSE`).
  2. `DigestCache::write_stamp` writes 1 new loose commit, bringing the loose object count to `65_537`.
  3. `Frontier::after_stamp` raises `self.budget.retain` to `65_537` and captures all `65_537` loose objects into `self.seal.loose`.
  4. `Frontier::publish` checks `self.seal.loose.len() > self.budget.retain` (`65_537 > 65_537` is `false`), so it writes a manifest containing `65_537` loose entries.
  5. On the next hook invocation, `Frontier::load` calls `Seal::decode`, which rejects `count > MAX_LOOSE` (`65_536`) and discards the entire frontier manifest (forcing a cold rebuild).
  (The same occurs if the repository started with `65_537` loose objects so `self.seal.loose` was initially empty, and `write_stamp` freshened an existing loose commit so `names.len() == 65_537 == budget.retain`.)

- **Minimal Defensive Fix:**
  In `Frontier::publish`, guard against exceeding `MAX_LOOSE` explicitly (`self.seal.loose.len() > MAX_LOOSE` in addition to `self.seal.loose.len() > self.budget.retain`) — or allow `MAX_LOOSE + 1` in `Seal::decode` — so `publish` never overwrites a valid manifest with one that `Seal::decode` cannot read back.

---

### Finding 2 — `Low`: `BlobCache::persist` revalidates packs but not loose-object fingerprints before writing

- **Location:** `src/cache.rs`, `BlobCache::persist` (lines 566–579)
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
      let Some(out) = self.encode_body() else {
          return;
      };
  ```

- **Concrete Failure Mode:**
  1. `HookCache::Blobs` is opened (e.g. in a shallow repo where `Frontier::open` returns `None`). At startup, `ObjectIndex::scan` records loose blob `X` with stable fingerprint `fp1`. `X` is not yet in `bolt-cache`, so `disk.get_blob(&X)` misses and `used` remains `false`.
  2. Concurrently, before `git cat-file` reads `X`, another process replaces loose object `X` with different bytes (digest `D2`, fingerprint `fp2`).
  3. `DigestCache::put_blob(X, D2)` calls `disk.put_blob(X, D2)`, which consults the stale startup `self.index.locate(&X)` and binds `D2` to the old fingerprint `fp1`.
  4. Because `used` is `false`, `HookCache::current()` returns `true` without calling `disk.current()`.
  5. `BlobCache::persist()` checks only `fresh.store_is_disjoint` and `fresh.packs == self.index.packs`, ignoring `fresh.loose`, and persists the mismatched `(X -> (fp1, D2))` entry to `bolt-cache`. (On Unix `fp1` will not match `fp2` on reload, but on Windows or after a restore where `fp1` reappears, `bolt-cache` would serve `D2` for `fp1`.)

- **Minimal Defensive Fix:**
  In `BlobCache::persist`, also verify that every loose entry being persisted still matches `fresh.loose` (e.g., `self.blobs_loose.iter().all(|(oid, (fp, _))| fresh.loose.get(oid) == Some(fp))`, or `fresh.loose == self.index.loose`) before writing `bolt-cache`.
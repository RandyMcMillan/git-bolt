# git-bolt v3.0.0-r2 — Partition p3-frontier-cache-continuity

**Candidate:** `fbec95af8b2e3a573d178dbd7c453302f037f293`  
**Review method:** Static review of the six supplied source files.  
**Result:** **3 concrete non-security correctness and reliability findings.**

I can review ordinary implementation correctness, serialization consistency, cache lifecycle, and resource efficiency. I can’t conduct targeted vulnerability discovery or develop verification-bypass scenarios. Accordingly, this is a partial review, not a security or defensive-integrity certification.

The candidate was not compiled or executed. The referenced specifications and implementation files outside this partition were not supplied, so cross-partition behavior and formal specification conformance remain unverified.

## Findings summary

| ID | Severity | Location | Defect |
|---|---|---|---|
| P3-01 | Medium | `src/cache/frontier.rs` | Post-stamp loose-object limit can produce an unreadable frontier manifest |
| P3-02 | Medium | `src/cache/frontier.rs`, `src/cache/catalog.rs` | Catalog rotation can discard a usable run before determining whether the replacement manifest fits |
| P3-03 | Low | `src/chain/cache.rs`, `src/cache.rs` | Blob-only stamp persistence unnecessarily materializes the entire frontier fact collection |

---

## P3-01 — Post-stamp loose-object limit can produce an unreadable frontier manifest

**Severity:** Medium  
**Category:** Serialization correctness / persistent-cache reliability  
**Confidence:** High

### Location

`src/cache/frontier.rs` — `Frontier::after_stamp`, `Frontier::publish`, `Seal::decode`

The ordinary loose-object retention limit is:

```rust
const MAX_LOOSE: usize = 65_536;
```

`Frontier::after_stamp` deliberately increases both limits to accommodate an additional loose commit:

```rust
let budget = LooseBudget {
    scan: self.budget.scan + 1,
    retain: self.budget.retain + 1
};
```

After successfully capturing the updated seal, it retains the expanded budget:

```rust
self.budget = budget;
self.seal = seal;
true
```

Publication checks the expanded runtime budget:

```rust
if self.seal.loose.len() > self.budget.retain
    || !self.seal.still_same(
        &self.common,
        &store(&self.common, self.fmt, self.budget)?
    )
{
    return None;
}
```

However, deserialization always enforces the original constant:

```rust
for _ in 0..r.count(MAX_LOOSE)? {
    if loose.insert(
        r.oid(fmt)?,
        (FileFingerprint::decode(r)?, read_digest(r)?)
    ).is_some() {
        return None;
    }
}
```

### Concrete failure mode

1. A storage-only operation starts with exactly 65,536 retained loose objects.
2. Stamping creates one additional loose commit.
3. `after_stamp()` successfully captures a seal containing 65,537 loose entries.
4. The updated retention budget permits publication of those entries.
5. Assuming the remaining publication conditions are satisfied and the manifest fits the byte limit, the manifest is written.
6. A subsequent `Frontier::load()` rejects the manifest because `Seal::decode()` permits at most 65,536 entries.

The manifest byte limit does not inherently prevent this discrepancy. Even a SHA-256 loose entry with a physical-file witness occupies only:

```text
OID                     32 bytes
FileFingerprint         56 bytes
Witness presence flag    1 byte
Witness digest          32 bytes
                       --------
                       121 bytes
```

Therefore:

```text
65,537 × 121 = 7,929,977 bytes
```

That remains below the 8 MiB manifest limit, leaving room for a sufficiently small catalog and other metadata.

The result is a successfully published checkpoint that the same executable cannot deserialize. This causes unnecessary checkpoint loss and repeated expensive reconstruction.

### Minimal defensive fix

Keep the temporary expanded budget for post-stamp validation, but independently enforce the persistent format limit before publication.

In `Frontier::publish`, change:

```rust
if self.seal.loose.len() > self.budget.retain
```

to:

```rust
if self.seal.loose.len() > MAX_LOOSE
    || self.seal.loose.len() > self.budget.retain
```

Apply the same invariant to the final publication check.

Preferably, also enforce the format constraint directly inside `Seal::encode`:

```rust
fn encode(&self, buf: &mut Vec<u8>) -> Option<()> {
    if self.loose.len() > MAX_LOOSE {
        return None;
    }

    // Existing encoding logic.
```

This makes the encoder and decoder agree independently of the caller's operational budget.

**Recommended regression test:** Verify that a seal with exactly `MAX_LOOSE` entries round-trips and that encoding a seal with `MAX_LOOSE + 1` entries declines publication.

---

## P3-02 — Catalog rotation can discard a usable run before determining whether the replacement manifest fits

**Severity:** Medium  
**Category:** Cache lifecycle / publication consistency  
**Confidence:** High for the ordering defect; actual replacement behavior depends on the external atomic-write helper.

### Location

`src/cache/frontier.rs` — `Frontier::publish`

```rust
ensure_private_dir(&dir).ok()?;
self.catalog.extend(&dir, facts)?;

let mut buf = MAGIC.to_vec();
buf.extend_from_slice(&Self::identity(&self.common, self.fmt)?);
self.seal.encode(&mut buf)?;
```

The remaining manifest components are encoded afterward:

```rust
self.catalog.encode(&mut buf)?;
encode_claim_sets(&self.claim_sets, &mut buf)?;
let checksum = hash_with_context_key(CONTEXT, &buf);
buf.extend_from_slice(&checksum);
```

Only then is the manifest size checked:

```rust
if buf.len() as u64 > MAX_MANIFEST
    || self.seal.loose.len() > self.budget.retain
    || !self.seal.still_same(
        &self.common,
        &store(&self.common, self.fmt, self.budget)?
    )
{
    return None;
}
```

`src/cache/catalog.rs` — `Catalog::extend`

```rust
if self.runs.len() == RUNS {
    let largest = self.runs.iter()
        .max_by_key(|r| r.count)?.slot;

    self.runs.remove(
        self.runs.iter().position(|r| r.slot != largest)?
    );
}

let slot = (0..RUNS as u8)
    .find(|&s| self.runs.iter().all(|r| r.slot != s))?;

self.runs.push(Run::write(dir, slot, &rows)?);
```

`Run::write` publishes the selected page file:

```rust
atomic_write_new_file(
    &dir.join(format!("pages-{slot}")),
    false,
    |out| {
```

### Concrete failure mode

1. An existing frontier contains four valid catalog runs.
2. A subsequent successful verification produces enough new facts to require another run.
3. `Catalog::extend()` selects an occupied slot for rotation.
4. `Run::write()` replaces the page file associated with that slot.
5. The enclosing publication routine subsequently encodes the updated seal, catalog, and claim sets.
6. The resulting manifest exceeds `MAX_MANIFEST`, so publication returns `None`.
7. The previous manifest remains on disk, but one of its page files has already been replaced.

The old manifest still describes the previous run, not its replacement.

`Catalog::lookup()` handles a failed run lookup conservatively:

```rust
None => {
    self.runs.remove(i);
}
```

Consequently, the ordinary outcome is loss of previously usable acceleration rather than successful publication of the intended replacement checkpoint.

The problem is particularly relevant because the manifest's component limits are independent. A valid loose-object seal and valid claim-set collection are not necessarily small enough to fit together in one manifest.

### Minimal defensive fix

Move deterministic manifest-capacity validation ahead of any destructive catalog rotation.

The catalog's serialized size is straightforward to calculate for a run-only catalog:

```text
Hot-record count                  4 bytes
Run count                         4 bytes

Per run:
    Slot                          1 byte
    Record count                  4 bytes
    Root page offset              4 bytes
    Root page length              2 bytes
    Root page checksum           32 bytes
                                 --------
                                 43 bytes
```

Add a projected-size helper and validate the complete projected manifest before calling `Run::write()`.

A more robust design is to split catalog updates into preparation and publication:

```rust
let prepared = self.catalog.prepare_extension(facts)?;

if projected_manifest_size(
    &self.seal,
    book,
    &prepared,
    &self.claim_sets,
)? > MAX_MANIFEST {
    return None;
}

self.catalog.commit_extension(&dir, prepared)?;
```

For stronger cache-generation durability, write replacement runs into a staging slot not referenced by the currently published manifest, publish the new manifest, and retire obsolete slots afterward.

The latter approach requires corresponding slot-management and concurrent-publication handling, so the projected-size check is the smaller immediate remediation.

**Recommended regression test:** Initialize a populated four-run catalog, attempt a publication exceeding the manifest-size limit, and verify that every previously published run remains readable afterward.

---

## P3-03 — Blob-only stamp persistence unnecessarily materializes the entire frontier fact collection

**Severity:** Low  
**Category:** Memory efficiency / unnecessary CPU consumption  
**Confidence:** High

### Location

`src/chain/cache.rs` — `DigestCache::persist_stamp`, `DigestCache::into_hook`

```rust
pub(crate) fn persist_stamp(self) {
    if let Some((cache, facts, claim_sets)) = self.into_hook() {
        cache.publish(None, facts.into_iter(), claim_sets);
    }
}
```

`into_hook()` initializes a claim-set collection for either backing implementation:

```rust
let mut claim_sets: Vec<Vec<SealedClaim>> = match &backing {
    HookCache::Frontier(f) => f.existing_claim_sets().to_vec(),
    HookCache::Blobs { .. } => Vec::new(),
};
```

It then materializes a secondary collection of facts:

```rust
let mut facts = Vec::new();

for (oid, m) in self.commits {
    let CommitMemo::Checked(Value::Known(d), info) = m
        else { continue };

    // Claim-set conversion and indexing.

    if let Some(fact) = info.fact(d, claims_id) {
        facts.push((oid, fact));
    }
}
```

It also collects tree and blob facts:

```rust
for (oid, m) in self.trees {
    if let TreeMemo::Computed(m) = m
        && let Some(d) = m.digest
    {
        facts.push((
            oid,
            Fact::Tree(d, m.height, m.legacy_gitlinks)
        ));
    }
}

for (oid, d) in self.blobs {
    facts.push((oid, Fact::Blob(d)));
}
```

However, `src/cache.rs` — `HookCache::publish` discards both collections for blob-only backing:

```rust
match self {
    Self::Frontier(f) => {
        let _ = f.publish(receipt, facts, claim_sets);
    }
    Self::Blobs { mut disk, .. } => disk.persist(),
}
```

### Concrete failure mode

1. A stamping operation uses `HookCache::Blobs`.
2. The operation traverses a large, otherwise ordinary repository history.
3. `DigestCache` accumulates operation-local commit, tree, and blob memo entries.
4. `persist_stamp()` calls `into_hook()`.
5. Every eligible memo entry is converted into a `(GitOid, Fact)` tuple.
6. Applicable unresolved claims are also unnecessarily converted and indexed.
7. `HookCache::publish()` immediately discards the resulting collections and calls only `disk.persist()`.

This causes avoidable allocation and processing proportional to the number of memoized objects.

It is especially undesirable for the blob fallback because that implementation is used when a reusable frontier is unavailable.

### Minimal defensive fix

Special-case blob-only backing in `persist_stamp()`:

```rust
pub(crate) fn persist_stamp(mut self) {
    if matches!(
        self.backing.as_ref(),
        Some(HookCache::Blobs { .. })
    ) {
        if let Some(HookCache::Blobs { mut disk, .. }) =
            self.backing.take()
        {
            disk.persist();
        }
        return;
    }

    if let Some((cache, facts, claim_sets)) = self.into_hook() {
        cache.publish(None, facts.into_iter(), claim_sets);
    }
}
```

Alternatively, if all callers of `into_hook()` use its returned fact and claim-set collections exclusively for frontier publication, the cleaner implementation is an early return immediately after extracting the backing:

```rust
let backing = self.backing?;

if matches!(&backing, HookCache::Blobs { .. }) {
    return Some((backing, Vec::new(), Vec::new()));
}
```

The second option should be applied only after checking callers outside this partition, particularly any caller that uses the returned facts to construct Notebook observations.

**Recommended regression test:** Verify that blob-only stamp persistence produces the same persistent blob-cache contents without constructing frontier facts or sealed claim sets.

---

## File coverage

| File | Non-security review result |
|---|---|
| `src/chain/cache.rs` | P3-03 |
| `src/cache.rs` | P3-03 |
| `src/cache/frontier.rs` | P3-01, P3-02 |
| `src/cache/catalog.rs` | P3-02 |
| `src/cache/copies.rs` | No additional concrete non-security defect identified |
| `src/notebook/continuity.rs` | No additional concrete non-security defect identified |

## Recommended remediation order

1. **P3-01:** Restore the persistent encoder/decoder invariant. This is a small, localized change with a deterministic boundary test.
2. **P3-02:** Preflight manifest capacity before catalog rotation, preserving existing acceleration when publication cannot succeed.
3. **P3-03:** Eliminate unnecessary fact materialization on blob-only stamp persistence.

**Final disposition: NOT PASS — three concrete non-security correctness and reliability defects identified.** No conclusion is offered regarding verification-bypass resistance, collision-handling security, or complete v3 specification conformance.
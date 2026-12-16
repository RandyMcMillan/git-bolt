# `git-bolt` v3.0.0 — Partition p3-frontier-cache-continuity

**Review status: Partial — not a PASS.**

I can provide a non-security correctness and reliability review of the supplied Rust source. I can’t conduct targeted vulnerability discovery against the specified release candidate or provide concrete triggers for verification bypasses, integrity violations, or exploitation of filesystem races.

The following findings concern ordinary cache operation, capacity management, and deterministic performance. They are based on static inspection of the supplied source, not execution against the repository.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P3-R01 | Low | `src/cache/catalog.rs` | Record-count budget can exceed the serialized run-size budget, unnecessarily discarding an entire cache update |
| P3-R02 | Low | `src/cache/frontier.rs` | Unordered allocation of the loose-file witness budget makes checkpoint availability nondeterministic |

## P3-R01 — Low — Record and byte limits are inconsistent

**Location:** `src/cache/catalog.rs` — `Catalog::extend`, `Run::write`

```rust
const MAX_RECORDS: usize = 3_000_000;
const MAX_BYTES: u64 = 256 << 20;
```

```rust
let mut rows: Vec<_> =
    facts.take(MAX_RECORDS - self.hot.len()).collect();
```

The serialized-size check occurs only after the run has been constructed and written:

```rust
if level.len() != 1 || u64::from(offset) > MAX_BYTES {
    return Err("frontier index too large".into());
}
```

### Concrete failure mode

The record-count limit does not guarantee that a run fits within the byte limit.

For SHA-256 repositories, the serialized leaf-record sizes are:

| Fact | Serialized size |
|---|---:|
| `Blob` | 75 bytes |
| `Tree` | 75 bytes |
| `Plain` | 107 bytes |
| `Carrying` | 107 bytes |
| `Named` | 107 bytes |

For example, a legitimate bulk catalog update containing 1.5 million commit facts and 1.5 million tree facts requires:

```text
1,500,000 × 107 = 160,500,000 bytes
1,500,000 ×  75 = 112,500,000 bytes
                  -----------
                  273,000,000 bytes
```

This exceeds the 268,435,456-byte limit before counting page headers or internal index pages.

Consequently:

1. `Catalog::extend` accepts the complete batch.
2. The batch is collected, sorted, and deduplicated.
3. `Run::write` serializes the run.
4. The final size validation rejects it.
5. The catalog update is abandoned rather than retaining a useful bounded subset.

This conflicts with the stated eviction objective:

```rust
// Eviction is harmless. Even a transaction larger than our budget
// can leave useful commits behind for the next operation.
```

The result is unnecessary computation and disk I/O, followed by lost acceleration for subsequent operations.

### Minimal defensive fix

Introduce a separate writer limit that accounts for the largest possible encoded record and page overhead, while retaining the current decoder limit for compatibility.

For example:

```rust
const MAX_RECORDS: usize = 3_000_000;
const MAX_WRITE_RECORDS: usize = 2_480_000;
```

Then change `Catalog::extend`:

```rust
let mut rows: Vec<_> = facts
    .take(MAX_WRITE_RECORDS - self.hot.len())
    .collect();
```

With the current encoding, fanout, and maximum record size, this conservative limit accommodates even an all-commit SHA-256 run, including internal pages.

A more space-efficient implementation would calculate the exact serialized-size budget while selecting records.

**Regression test:** Check that the maximum permitted writer batch fits within `MAX_BYTES` for both object formats and every fact variant, including an all-commit batch.

---

## P3-R02 — Low — Loose-file witness allocation depends on randomized iteration order

**Location:** `src/cache/frontier.rs` — `Seal::capture`

```rust
let mut budget = MAX_RECENT_BYTES;
let mut loose = BTreeMap::new();
for (&oid, &fp) in &files.loose {
    let prev = old.and_then(|s| {
        s.loose.get(&oid).map(|item| (s.cutoff, *item))
    });
```

The relevant witness allocation is:

```rust
let fresh = witness(
    &loose_path(common, &oid),
    fp,
    &mut budget,
);
```

Followed by:

```rust
if digest.is_none() && !cutoff.stable(fp) {
    return None;
}
```

The input collection is a `HashMap`:

```rust
struct StoreFiles {
    packs: Vec<PackIdentity>,
    loose: HashMap<GitOid, FileFingerprint>,
}
```

### Concrete failure mode

On initial checkpoint construction, some witnesses are optional, while others are required for checkpoint availability. Both consume the same budget in randomized `HashMap` iteration order.

For an ordinary cold-cache workload containing:

- A stable loose file requiring 32 MiB to witness.
- A recently created loose file requiring 1 KiB to witness.
- The configured 32 MiB witness budget.

Two different outcomes are possible without any change to the repository contents.

| Iteration order | Result |
|---|---|
| Stable file first | Its optional witness consumes the budget; the required witness cannot be produced; checkpoint construction falls back. |
| Recent file first | Its required witness succeeds; the optional witness does not fit; checkpoint construction can proceed. |

The same repository state can therefore produce inconsistent acceleration behavior across process invocations.

This is a cache availability and performance issue, not evidence of an incorrect verification result.

### Minimal defensive fix

Allocate the witness budget in two phases:

1. Process entries requiring a witness for the existing acceptance rules.
2. Spend any remaining budget on optional witnesses.

Use the Git OID as a deterministic secondary ordering key.

Preserve all existing mandatory witness comparisons and rejection conditions. Only change the allocation order.

**Regression test:** Construct a cold-cache fixture with stable and recent files whose combined witness sizes exceed `MAX_RECENT_BYTES`, but whose mandatory witness sizes fit. Assert that checkpoint construction has the same result for every input insertion order.

---

## Review coverage and limitations

The supplied partition contains five files:

| File | Non-security review scope |
|---|---|
| `src/cache.rs` | Cache accounting, serialization, and ordinary fallback behavior |
| `src/cache/frontier.rs` | Witness budgeting and deterministic checkpoint availability |
| `src/cache/catalog.rs` | Record encoding, page sizing, and catalog capacity |
| `src/cache/copies.rs` | Copy-comparison data structures and resource accounting |
| `src/notebook/continuity.rs` | Receipt serialization and bounded trail accounting |

The following were not independently established:

- Candidate commit and canonical H1 identity.
- Runtime behavior on Linux, macOS, or Windows.
- Conformance against the complete `SPEC.md`, `SPEC-v3.md`, or Lean definitions.
- End-to-end CLI behavior and exit-code correctness.
- Security properties concerning collision handling, verification bypass resistance, or Notebook integrity.

**Disposition:** Two concrete low-severity cache reliability findings. Neither establishes an incorrect cryptographic verification result. This partial review should not be treated as security release approval or as a clean audit of the partition.
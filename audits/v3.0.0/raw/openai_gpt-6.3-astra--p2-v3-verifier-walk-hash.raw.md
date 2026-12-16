# git-bolt v3.0.0 — Partition p2-v3-verifier-walk-hash

**Review result: 3 concrete correctness and reporting findings (2 Medium, 1 Low).**

I reviewed the supplied source for ordinary functional correctness, API consistency, diagnostic accuracy, and specification conformance. I can provide those findings, but not conduct the requested vulnerability-discovery work targeting verification bypasses, checkpoint evasion, or exploitable filesystem races.

This is a static review of the supplied excerpts, not an independently checked-out or executed build of `ba0bdf954c45822f3ceea865d827a54f192890e6`.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P2-001 | Medium | `src/chain/verify.rs` | Per-tip commit counts depend on session cache history |
| P2-002 | Medium | `src/chain/hash.rs`, `src/error.rs` | Tag-depth limit is classified as a cryptographic collision |
| P2-003 | Low | `src/chain/verify.rs` | Failed inspections report complete ancestry without establishing it |

---

## P2-001 — Medium — Inconsistent per-tip commit counts on session reuse

**Location:** `src/chain/verify.rs` — `inspect_tip`

```rust
let counts = if scratch.done.is_empty() {
    if info.status == CommitmentStatus::Verified { (1, 0) } else { (0, 1) }
} else {
    (scratch.carrying_commits, scratch.plain_commits)
};
```

Related location: `src/chain/verify/walk.rs` — `Pending::finish`

```rust
if !scratch.done.contains_key(&oid) {
    if i.status == CommitmentStatus::Verified {
        scratch.carrying_commits += 1;
    } else {
        scratch.plain_commits += 1;
    }
}
```

### Concrete failure mode

Consider an ordinary, complete repository containing two plain commits:

```text
A ← B
```

1. Create a fresh `VerifySession`.
2. Inspect `B` through `inspect_commit_chain_in_session_oid`.
3. Both commits are processed, producing `plain_commits = 2`.
4. Inspect `B` again using the same session.
5. The existing memo satisfies the request without populating `scratch.done`.
6. `inspect_tip` substitutes `(0, 1)`.

The same immutable commit, repository, verification options, and session now produce different counts.

| Inspection | `carrying_commits` | `plain_commits` |
|---|---:|---:|
| Fresh session, inspect B | 0 | 2 |
| Same session, inspect B again | 0 | 1 |
| Fresh session, inspect A then B | 0 | 1 for B |

The implementation has neither consistent reachable-history semantics nor consistent newly-processed-work semantics. Under the latter interpretation, the second inspection should report zero newly processed commits, not one.

This inconsistency also propagates through the SHA-1 compatibility conversion into `VerifyReport`.

### Minimal defensive fix

Define and consistently implement the counter semantics.

If these are **per-tip reachable-history counts**, preserve sufficient graph information to count distinct reachable commits, including memoized commits. Deduplicate shared ancestry rather than summing parent totals, which would double-count merge ancestors.

If they are intended as **operation-local work counters**, remove the fabricated cache-hit count:

```rust
let counts = (scratch.carrying_commits, scratch.plain_commits);
```

Document that interpretation on both public report structures. Before selecting this alternative, confirm that it preserves the historical 1.x reporting contract.

**Regression tests:** Require consistent documented behavior for repeated tips, ancestor-first inspection, descendant-first inspection, and merges with shared ancestry.

---

## P2-002 — Medium — Tag-depth policy violation classified as a collision

**Location:** `src/chain/hash.rs` — `peel_target_oid`

```rust
const MAX_TAG_DEPTH: usize = 64;
```

```rust
if depth == MAX_TAG_DEPTH {
    break;
}
```

```rust
Err(ChainError::mismatch(format!(
    "tag chain exceeds depth {MAX_TAG_DEPTH}"
)))
```

Related location: `src/error.rs` — `impl From<ChainError> for BoltError`

```rust
match e.kind {
    ChainErrorKind::Mismatch => Self::collision(e.message),
    _ => Self::policy(e.message),
}
```

And `BoltError::exit_code`:

```rust
match self.kind {
    FailureKind::PolicyOrInvalid => 1,
    FailureKind::Collision => 2,
}
```

### Concrete failure mode

Consider an acyclic sequence of 65 correctly encoded annotated tags terminating in an ordinary commit, with all declared target types matching their actual types.

1. Tag peeling successfully processes the first 64 tag objects.
2. The next object is another tag.
3. The implementation correctly refuses to exceed the documented maximum.
4. It reports the refusal through `ChainError::mismatch`.
5. Conversion through `From<ChainError> for BoltError` classifies the result as `FailureKind::Collision`.
6. That error has exit code `2`.

No cryptographic digest disagreement has been established. The failure arises solely from exceeding an implementation limit.

This is inconsistent with the stated distinction in `src/error.rs`:

```rust
//! Typed failure classification so exit code `2` (cryptographic contradiction /
//! collision) never depends on scraping error message text.
```

The **64-layer limit itself is implemented correctly**. The defect is its error classification.

### Minimal defensive fix

Return the existing invalid-input classification instead:

```rust
Err(ChainError::malformed(format!(
    "tag chain exceeds depth {MAX_TAG_DEPTH}"
)))
```

This retains the depth limit and descriptive message while producing the policy/invalid classification through the existing conversion.

If compatibility requires distinguishing resource limits from malformed objects, introduce a dedicated limit error kind and map it to `PolicyOrInvalid`, rather than expanding the meaning of `Mismatch`.

**Regression tests:**

| Tag layers | Terminal object | Expected result |
|---:|---|---|
| 63 | Commit | Successful peel |
| 64 | Commit | Successful peel |
| 65 | Commit | Depth-limit error; policy/invalid classification |

Exercise both SHA-1 and SHA-256 repositories.

---

## P2-003 — Low — Failed inspection fabricates complete ancestry coverage

**Location:** `src/chain/verify.rs` — `WalkScratch::fail_report`

```rust
VerifyReportOid {
    commit_oid: tip,
    digest: None,
    status,
    unknown_companion_algorithms: unknown,
    ancestry: AncestryCoverageOid::CompleteToRoots,
    submodules: SubmoduleCoverage::default(),
    carrying_commits: self.carrying_commits,
    plain_commits: self.plain_commits,
    tip_carries_lines: false,
    shallow_boundary_hit: false,
}
```

Called from `inspect_tip`:

```rust
if let Err(e) = walk(repo, ctx, tip, cache, allow_shallow, demand, &mut scratch) {
    let unknown = std::mem::take(&mut scratch.tip_unknown);
    return Ok(scratch.fail_report(*tip, chain_err_to_status(e)?, unknown));
}
```

### Concrete failure mode

1. A caller requests inspection of a commit containing a malformed recognized header.
2. Parsing fails before the parent walk has completed, potentially before any parent has been examined.
3. `chain_err_to_status` converts the parsing error into `CommitmentStatus::Malformed`.
4. `fail_report` returns a structured report containing:

```text
status               = Malformed
digest               = None
ancestry             = CompleteToRoots
shallow_boundary_hit = false
```

The ancestry result was never established.

The problem is particularly clear given the documented meaning of `CompleteToRoots`:

```rust
/// Every reachable ancestor path terminated at a root commit (zero parents).
CompleteToRoots,
```

A failed walk cannot generally establish that statement. Consumers displaying the ancestry field independently of the failure status can consequently produce misleading diagnostics.

This finding concerns the accuracy of the returned report; the failure status itself remains a failure.

### Minimal defensive fix

Represent unavailable ancestry explicitly in newly introduced reporting interfaces:

```rust
pub enum AncestryCoverageOid {
    CompleteToRoots,
    ShallowBoundary { grafts: Vec<GitOid> },
    NotEstablished,
}
```

Then use:

```rust
ancestry: AncestryCoverageOid::NotEstablished,
```

in `fail_report`.

However, adding a variant to an existing public Rust enum can break downstream exhaustive matches. If preserving the frozen API prevents that change, add a nonbreaking accessor instead:

```rust
impl VerifyReportOid {
    pub fn established_ancestry(&self) -> Option<&AncestryCoverageOid> {
        if self.status.is_failure() && self.digest.is_none() {
            None
        } else {
            Some(&self.ancestry)
        }
    }
}
```

Provide the equivalent accessor on `VerifyReport`, document the legacy field limitation, and have structured and human-readable reporting use the accessor.

**Regression tests:** Distinguish an inspection that failed before completing traversal from a completed traversal whose independently supplied expected digest subsequently disagreed.

---

## Review coverage and limitations

| Supplied file | Ordinary correctness review |
|---|---|
| `SPEC-v3.md` | Used as the supplied normative reference |
| `src/chain/hash.rs` | Reviewed; P2-002 |
| `src/chain/verify.rs` | Reviewed; P2-001, P2-003 |
| `src/chain/verify/walk.rs` | Reviewed; contributes to P2-001 |
| `src/chain/cache.rs` | Reviewed for ordinary API and memoization semantics |
| `src/error.rs` | Reviewed; contributes to P2-002 |

The following referenced implementation and specification dependencies were not included in the partition, so their behavior cannot be independently established from these excerpts:

- `SPEC.md` and `lean/GitBolt/Links.lean`
- `src/chain/links.rs` and the implementation of `Evidence::reconcile`
- Commit and header parser implementations
- Canonical encoding implementations
- Persistent checkpoint and Notebook implementations
- Git subprocess and object-store implementations
- CLI dispatch, output formatting, and integration tests

**Final disposition: 2 Medium and 1 Low ordinary correctness findings.** The supplied partition does not receive a `PASS`. This disposition is not a security assessment or certification of the release candidate's defensive-integrity properties.
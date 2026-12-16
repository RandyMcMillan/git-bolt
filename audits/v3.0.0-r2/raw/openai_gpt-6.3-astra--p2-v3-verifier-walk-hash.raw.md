# git-bolt v3.0.0-r2 — Partition p2-v3-verifier-walk-hash

**Candidate:** `fbec95af8b2e3a573d178dbd7c453302f037f293`  
**Review method:** Static examination of the five supplied files. No compilation or execution performed.

I can review ordinary software correctness, specification consistency, and API reporting behavior. I can’t conduct the vulnerability-discovery portion of the requested audit or provide verification-bypass triggers involving cryptographic evidence, checkpoint trust, or repository manipulation.

The following findings concern concrete, non-security reporting and API correctness issues.

## Summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P2-001 | Medium | `src/chain/verify.rs` | Per-tip commit counts depend on session cache warmth |
| P2-002 | Low | `src/chain/verify/walk.rs` | Stale and unsupported commits are counted as plain commits |
| P2-003 | Low | `src/chain/verify.rs` | Failure reports unconditionally claim complete ancestry |

---

## P2-001 — Medium — Per-tip commit counts depend on session cache warmth

**Location:** `src/chain/verify.rs`, `inspect_tip`

### Offending code

```rust
let counts = if scratch.done.is_empty() {
    if info.status == CommitmentStatus::Verified { (1, 0) } else { (0, 1) }
} else {
    (scratch.carrying_commits, scratch.plain_commits)
};
```

Related code in `src/chain/verify/walk.rs`, `Pending::finish`:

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

Consider an ordinary, intact history consisting of three plain commits:

```text
A ← B ← C
```

1. Create a fresh `VerifySession`.
2. Inspect `C` with `inspect_commit_chain_in_session_oid`.
3. The initial traversal processes three commits and reports `plain_commits = 3`.
4. Inspect `C` again using the same session.
5. The cache satisfies the request without populating `scratch.done`.
6. The second inspection reports `plain_commits = 1`.

The repository, requested tip, ancestry, and inspection options have not changed.

The same inconsistency occurs when inspecting overlapping branches: previously processed shared ancestry does not contribute to the second tip's counters.

Consequently, the public report's counters are neither consistent per-tip ancestry totals nor consistent counts of newly processed commits. A fully cached inspection processes zero new commits but reports one.

### Minimal defensive fix

Define the counter semantics explicitly and implement them consistently.

If these are intended to be **per-tip ancestry totals**, retain the parent adjacency information associated with inspected commits and count distinct reachable commits for the requested report, including cached commits.

In particular, remove the synthetic fallback:

```rust
if info.status == CommitmentStatus::Verified {
    (1, 0)
} else {
    (0, 1)
}
```

Do not simply sum stored parent totals, because merges would double-count shared ancestors.

If the intended contract is instead traversal-work accounting, use:

```rust
let counts = (
    scratch.carrying_commits,
    scratch.plain_commits,
);
```

and document that a fully cached inspection reports zero newly processed commits. That alternative is simpler but requires checking the historical API contract before adoption.

**Regression test:** Inspect the same three-commit history twice in one session and compare the counters against their documented semantics. Repeat with two tips sharing an ancestor.

---

## P2-002 — Low — Stale and unsupported commits are counted as plain commits

**Location:** `src/chain/verify/walk.rs`, `Pending::finish`

### Offending code

```rust
if !scratch.done.contains_key(&oid) {
    if i.status == CommitmentStatus::Verified {
        scratch.carrying_commits += 1;
    } else {
        scratch.plain_commits += 1;
    }
}
```

The same classification is repeated in `src/chain/verify.rs`, `inspect_tip`:

```rust
if info.status == CommitmentStatus::Verified { (1, 0) } else { (0, 1) }
```

### Concrete failure mode

The public status model explicitly distinguishes plain commits from other non-failure statuses:

```rust
/// Target commit carries no `bolt-*` headers of any algorithm (plain commit).
Absent,
```

It also distinguishes:

```rust
Stale,
Unsupported { algorithms: Vec<String> },
```

However, the counter implementation treats all three statuses identically.

For example:

1. Inspect an otherwise valid commit carrying an unsupported extension algorithm.
2. The individual commitment status correctly reports `Unsupported`.
3. The aggregate counter nevertheless includes that commit in `plain_commits`.

Likewise, a stale stamped commit contributes to the plain-commit count despite carrying recognized historical evidence.

This produces inconsistent terminology between the structured status and aggregate reporting fields.

### Minimal defensive fix

Use an explicit status classification rather than treating every non-verified status as plain:

```rust
match &i.status {
    CommitmentStatus::Verified => {
        scratch.carrying_commits += 1;
    }
    CommitmentStatus::Absent => {
        scratch.plain_commits += 1;
    }
    CommitmentStatus::Stale
    | CommitmentStatus::Unsupported { .. } => {
        // Neither verified carrying nor plain.
    }
    CommitmentStatus::Malformed { .. }
    | CommitmentStatus::DigestMismatch { .. } => {
        // Failure statuses are handled separately.
    }
}
```

Apply the same classification wherever cached reports construct their counters.

If compatibility requires `plain_commits` to mean *all commits without a verified stamp*, preserve the numerical behavior but explicitly document that historical meaning on both `VerifyReport` and `VerifyReportOid`. Avoid describing this counter as the number of header-free commits.

**Regression test:** Exercise one commit of each non-failure status and assert that aggregate classifications agree with the documented counter definitions.

---

## P2-003 — Low — Failure reports unconditionally claim complete ancestry

**Location:** `src/chain/verify.rs`, `WalkScratch::fail_report`

### Offending code

```rust
fn fail_report(
    &self,
    tip: GitOid,
    status: CommitmentStatus,
    unknown: Vec<String>,
) -> VerifyReportOid {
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
}
```

### Concrete failure mode

`CompleteToRoots` is documented as a positive statement about ancestry:

```rust
/// Every reachable ancestor path terminated at a root commit (zero parents).
CompleteToRoots,
```

The failure-report constructor, however, assigns that value independently of how much ancestry was actually examined.

An inspection that terminates during initial commit parsing can therefore return a structured report containing both:

```text
status: malformed
ancestry: complete_to_roots
```

The failure status itself remains a failure. The defect is that the accompanying ancestry information makes an affirmative claim unsupported by the completed work.

The constructor also unconditionally supplies default submodule coverage, which is indistinguishable from a successfully examined tree containing zero submodules.

### Minimal defensive fix

Represent unavailable coverage separately from successfully established coverage.

For the format-aware reporting API, the clearest representation would be an additional ancestry state:

```rust
pub enum AncestryCoverageOid {
    CompleteToRoots,
    ShallowBoundary { grafts: Vec<GitOid> },
    NotEstablished,
}
```

Use `NotEstablished` when constructing an early failure report.

Because adding variants to a public Rust enum can break downstream exhaustive matches, a compatibility-preserving alternative is to document coverage fields as unavailable on failed reports and expose an additive accessor:

```rust
impl VerifyReportOid {
    pub fn established_ancestry(&self) -> Option<&AncestryCoverageOid> {
        if self.status.is_failure() {
            None
        } else {
            Some(&self.ancestry)
        }
    }
}
```

Provide the equivalent accessor for `VerifyReport`, and ensure report consumers do not render unavailable ancestry or submodule information as affirmative coverage.

**Regression test:** Construct a failed inspection report before ancestry traversal completes and verify that report consumers distinguish unavailable coverage from confirmed complete ancestry.

---

## Review disposition

| Area | Disposition |
|---|---|
| Public report counter consistency | Findings P2-001 and P2-002 |
| Failure-report metadata correctness | Finding P2-003 |
| Historical API compatibility | Counter semantics require confirmation against previously released contracts |
| Compilation and runtime regression testing | Not performed |
| Cryptographic verification and security assurance | Not assessed |

**Result: Three non-security correctness findings.** This is not a complete defensive-integrity audit or a security release sign-off. A partition-wide `PASS` would therefore be unwarranted.
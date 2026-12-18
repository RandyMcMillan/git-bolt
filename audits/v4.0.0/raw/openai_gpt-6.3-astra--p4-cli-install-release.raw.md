# git-bolt v4.0.0 — Partition p4-cli-install-release

**Review type:** Static source review of the four supplied files  
**Candidate:** `6c85a5099f9cab2e9dafd2b8fd2aa4f753214387`  
**Scope:** Non-security correctness, diagnostic consistency, and release-build specification conformance.

I can review ordinary correctness and specification conformance, but I can’t conduct targeted vulnerability discovery or provide step-by-step security-bypass triggers against this release candidate.

The following findings are based on the supplied source, without executing the repository, building the candidate, or independently validating its canonical digest.

## Findings summary

| ID | Severity | File | Finding |
|---|---|---|---|
| P4-001 | Medium | `src/main.rs` | Doctor diagnostics discard typed failure classification |
| P4-002 | Medium | `.github/workflows/release-artifacts.yml` | Windows reproducibility comparison does not implement its documented cross-architecture guarantee |
| P4-003 | Low | `src/main.rs` | JSON inspection output errors are silently discarded |
| P4-004 | Low | `src/error.rs` | Public error aggregation API panics on empty input |

---

## P4-001 — Medium — Doctor diagnostics discard typed failure classification

**Location:** `src/main.rs` — `cmd_doctor`

```rust
return if ok {
    Ok(())
} else {
    Err(BoltError::policy("doctor found one or more problems"))
};
```

```rust
return if report.ok {
    Ok(())
} else {
    Err(BoltError::policy(
        "doctor --repair left one or more Notebook files as they were (see above)"
    ))
};
```

The ordinary human-readable diagnostic path has the same behavior:

```rust
if report.ok {
    Ok(())
} else {
    Err(BoltError::policy("doctor found one or more problems above"))
}
```

**Concrete failure mode**

The published exit-code classification distinguishes:

- Exit `1`: policy or usage failure.
- Exit `2`: disagreement, including two Notebook records.
- Exit `3`: damaged or unreadable git-bolt files.

However, all three doctor reporting paths reduce their unsuccessful result to `PolicyOrInvalid`.

Consequently, a diagnostic report whose sole failure is an unreadable Notebook file cannot communicate exit `3` through this CLI interface. An unsuccessful doctor report always becomes exit `1`, irrespective of the underlying diagnostic category.

This matters for automation that distinguishes configuration problems from files requiring recovery.

**Minimal defensive fix**

Preserve typed failures in the doctor reporting interface rather than returning only a success Boolean.

For example:

```rust
pub struct DoctorReport {
    pub lines: Vec<String>,
    pub failure: Option<BoltError>,
}
```

After printing the report:

```rust
match report.failure {
    Some(err) => Err(err),
    None => Ok(()),
}
```

Use the existing `BoltError::join` ranking for multiple diagnostics, and derive the JSON success field from the same typed result.

If doctor is intentionally exempt from the general exit-code contract, explicitly document that exception in its help and specification.

---

## P4-002 — Medium — Windows reproducibility comparison does not implement its documented cross-architecture guarantee

**Location:** `.github/workflows/release-artifacts.yml` — workflow header and `verify-reproducibility`

The workflow documents:

```yaml
# architectures (ubuntu-24.04 x86-64 and ubuntu-24.04-arm AArch64) inside the
# hash-pinned Ubuntu 26.04 container, plus macOS Arm64, and verifies that BOTH
# independent Linux builders produce byte-for-byte identical:
#   - git-bolt-*.crate
#   - git-bolt-x86_64-pc-windows-gnu.exe
```

The actual Windows comparison is:

```sh
for base in git-bolt-x86_64-unknown-linux-gnu git-bolt-x86_64-pc-windows-gnu.exe; do
  echo "=== Comparing $base across ubuntu-24.04-a vs ubuntu-24.04-b ==="
  sha256sum "dist-x86-a/$base" "dist-x86-b/$base"
  cmp "dist-x86-a/$base" "dist-x86-b/$base"
  cmp "dist-x86-a/$base.sha256" "dist-x86-b/$base.sha256"
  cmp "dist-x86-a/$base.b3" "dist-x86-b/$base.b3"
```

**Concrete failure mode**

The workflow performs these comparisons:

| Artifact | Independent x86-64 builds | Independent AArch64 builds | Cross-architecture comparison |
|---|---:|---:|---:|
| `.crate` | Yes | Yes | Yes |
| Linux x86-64 | Yes | N/A | N/A |
| Linux AArch64 | N/A | Yes | N/A |
| Windows x86-64 | Yes | No | No |
| macOS AArch64 | Yes, on macOS runners | N/A | N/A |

The Windows executable comparison establishes reproducibility between two x86-64 runners, not across the two documented Linux host architectures.

Whether the AArch64 builders actually produce the Windows executable cannot be established from the supplied workflow alone.

**Minimal defensive fix**

If the AArch64 builders produce the Windows executable, give that executable a separate cross-architecture comparison:

```sh
base=git-bolt-x86_64-pc-windows-gnu.exe

for dir in dist-x86-b dist-arm dist-arm-b; do
    cmp "dist-x86-a/$base" "$dir/$base"
    cmp "dist-x86-a/$base.sha256" "$dir/$base.sha256"
    cmp "dist-x86-a/$base.b3" "$dir/$base.b3"
done
```

Otherwise, amend the documented reproducibility guarantee to accurately describe independent same-architecture Windows builds.

---

## P4-003 — Low — JSON inspection output errors are silently discarded

**Location:** `src/main.rs` — `cmd_verify_history`

```rust
if json {
    use std::io::Write;
    let _ = writeln!(
        std::io::stdout(),
        "{}",
        format_inspection_json(&report, links.as_ref())
    );
}
```

**Concrete failure mode**

1. A caller requests JSON inspection output.
2. The inspection itself completes successfully.
3. Writing the serialized report fails, for example because the output filesystem is full.
4. The `io::Result` is discarded.
5. Assuming subsequent checks succeed, the command returns exit `0` despite not delivering its requested output.

This makes JSON-mode success unreliable as an indication that a complete machine-readable report was delivered.

**Minimal defensive fix**

Retain the output result and propagate it after evaluating the verification result, so an output failure does not replace a more significant typed finding.

For example:

```rust
let output_res = if json {
    use std::io::Write;

    writeln!(
        std::io::stdout(),
        "{}",
        format_inspection_json(&report, links.as_ref())
    )
    .map_err(|e| BoltError::policy(
        format!("write JSON report: {e}")
    ))
} else {
    Ok(())
};
```

Keep the existing verification and strict-policy checks, then propagate:

```rust
output_res?;
```

before the final successful return.

Exit `1` is appropriate for this output-delivery failure under the supplied classification; it is not damage to a Notebook or evidence file.

---

## P4-004 — Low — Public error aggregation API panics on empty input

**Location:** `src/error.rs` — `BoltError::join`

```rust
pub fn join(mut found: Vec<Self>) -> Self {
    found.sort_by(|a, b| {
        b.kind.rank().cmp(&a.kind.rank())
            .then_with(|| a.message.cmp(&b.message))
    });
    found.dedup();
    let kind = found[0].kind;
```

**Concrete failure mode**

The function documents a nonempty input requirement:

```rust
/// first line that is not its own. `found` holds at least one.
```

Nevertheless, its public signature accepts an arbitrary `Vec<Self>`. An ordinary library caller aggregating the results of a variable number of checks can supply an empty vector, causing an indexing panic.

This is a public API robustness issue. It is not evidence that an existing CLI execution path currently supplies an empty vector.

**Minimal defensive fix**

Encode the nonempty requirement in the function signature:

```rust
pub fn join(first: Self, rest: Vec<Self>) -> Self {
    let mut found = Vec::with_capacity(rest.len() + 1);
    found.push(first);
    found.extend(rest);

    // Existing sorting, deduplication, and formatting.
}
```

Alternatively, provide a fallible aggregation entry point:

```rust
pub fn try_join(found: Vec<Self>) -> Option<Self> {
    if found.is_empty() {
        None
    } else {
        Some(Self::join(found))
    }
}
```

The first approach makes the precondition structurally enforceable. The second minimizes changes to existing callers.

---

## Review disposition

| File | Non-security review result |
|---|---|
| `src/main.rs` | Two correctness and diagnostic findings |
| `install.sh` | No additional ordinary functional defect established from the supplied source |
| `.github/workflows/release-artifacts.yml` | One reproducibility-contract discrepancy |
| `src/error.rs` | One public API robustness finding |

**Result: Four findings — two Medium and two Low.**

This is not a security certification or a full release `PASS`. The supplied partition also does not contain the implementations of evidence handling, Notebook repair, Git object verification, frontier checkpoints, canonicalization, or the release-stamping utilities, so their behavioral guarantees cannot be independently established from these four files.
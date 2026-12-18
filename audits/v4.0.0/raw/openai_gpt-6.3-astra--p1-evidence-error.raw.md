# git-bolt v4.0.0 — Partition p1-evidence-error

**Review status: Limited correctness review — not a security certification.**

I can review the supplied Rust code for ordinary correctness, API behavior, portability, and specification consistency. I can’t conduct targeted vulnerability discovery or provide procedures for defeating this release candidate’s verification, evidence-preservation, or collision-proof mechanisms.

The following findings are confined to non-security correctness and diagnostic behavior visible in the supplied source.

**Scope:** `src/evidence.rs` and `src/error.rs`, including their unit tests. I have not independently retrieved the candidate commit, verified its canonical H1, compiled the repository, or executed its tests.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P1-C01 | Medium | `src/evidence.rs::find_in_repos` | Evidence size-limit rejection incorrectly classified as damaged own files |
| P1-C02 | Low | `src/evidence.rs::shell_quote` | Generated POSIX verification commands cannot faithfully represent non-UTF-8 paths |

---

## P1-C01 — Evidence size-limit rejection incorrectly classified as damaged own files

**Severity:** Medium  
**Location:** `src/evidence.rs`, `find_in_repos`

### Offending code

```rust
let outcome = match save_repo_object(&mut repo, &ev_dir, oid) {
    Ok(o) => o,
    Err(e) => {
        findings.push(BoltError::own_files(format!(
            "save evidence for {}: {e}", oid.to_hex()
        )));
        continue;
    }
};
```

The evidence module explicitly distinguishes an oversized object from an I/O failure:

```rust
pub enum SaveError {
    TooLarge { limit: u64 },
    Io(String),
}
```

Its configured limit is:

```rust
pub const MAX_EVIDENCE_OBJECT_BYTES: u64 = 256 * 1024 * 1024;
```

However, `find_in_repos` discards that distinction when converting `SaveError` into `BoltError`.

### Concrete failure mode

1. A repository contains a legitimate Git object larger than the configured evidence limit.
2. That object is among the watched IDs.
3. The evidence search encounters the object and correctly declines to save it because of its size.
4. `find_in_repos` converts `SaveError::TooLarge` into `BoltError::own_files`.
5. In the absence of a higher-ranked finding, the operation returns exit **3** and reports:

   > ONE OF GIT-BOLT'S OWN FILES IS DAMAGED OR CANNOT BE READ

No git-bolt-owned file needs to be damaged or unreadable for this result to occur.

The suggested Notebook repair guidance is consequently misleading. The operation encountered a configured resource policy, not Notebook damage.

### Minimal defensive fix

Preserve the existing typed distinction when mapping the save error:

```rust
let outcome = match save_repo_object(&mut repo, &ev_dir, oid) {
    Ok(o) => o,

    Err(e @ SaveError::TooLarge { .. }) => {
        findings.push(BoltError::policy(format!(
            "save evidence for {}: {e}",
            oid.to_hex()
        )));
        continue;
    }

    Err(e @ SaveError::Io(_)) => {
        findings.push(BoltError::own_files(format!(
            "save evidence for {}: {e}",
            oid.to_hex()
        )));
        continue;
    }
};
```

This preserves the existing size limit and nonpublication behavior while assigning the documented policy exit code **1** to size-limit rejection.

**Recommended regression test:** Assert that an evidence size-limit rejection produces `FailureKind::PolicyOrInvalid`, rather than `FailureKind::OwnFiles`, and that its report does not recommend Notebook repair.

---

## P1-C02 — Generated POSIX verification commands cannot faithfully represent non-UTF-8 paths

**Severity:** Low  
**Location:** `src/evidence.rs`, `shell_quote`, called by `standalone_hash_cmd`, `CollisionProof::format_details`, and `DetectorRefusal::format_details`

### Offending code

```rust
fn shell_quote(path: &Path) -> String {
    let s = sanitize_for_tty(&path.to_string_lossy());
    format!("'{}'", s.replace('\'', "'\\''"))
}
```

The result is incorporated into executable command examples:

```rust
ObjectLocation::SavedFile(p) => format!(
    "  (printf '{} {}\\0'; cat {}) | {tool}",
    side.kind.as_str(),
    side.len,
    shell_quote(p)
),
```

And into comparison instructions:

```rust
lines.push(format!(
    "  cmp {} {}",
    shell_quote(p1),
    shell_quote(p2)
));
```

### Concrete failure mode

On Unix, a valid filesystem path need not be UTF-8.

1. A user stores their Notebook beneath a directory containing a non-UTF-8 filename component.
2. Rust's `PathBuf` retains the original filesystem representation.
3. `shell_quote` converts the path using `to_string_lossy()`.
4. The conversion replaces unrepresentable bytes with Unicode replacement characters.
5. The generated command no longer necessarily names the original filesystem entry.

Shell quoting cannot recover bytes discarded before quoting.

This is a portability and diagnostic correctness problem: a user can receive a verification command that does not work for an otherwise valid local Notebook location.

### Minimal defensive fix

Separate human-readable path rendering from executable command rendering. Do not emit an executable command when the path cannot be represented faithfully.

For example:

```rust
fn shell_quote(path: &Path) -> Option<String> {
    let s = path.to_str()?;

    if sanitize_for_tty(s) != s {
        return None;
    }

    Some(format!("'{}'", s.replace('\'', "'\\''")))
}
```

Update command-formatting callers to handle `None` with an explicit diagnostic, such as:

```text
Automatic command rendering unavailable for this filesystem path.
Use the original native filesystem path for independent verification.
```

Continue using sanitized, lossy rendering where a path is intended solely for human-readable diagnostics.

**Recommended regression tests:**

- Ordinary UTF-8 filenames.
- Filenames containing spaces and apostrophes.
- Unix filenames containing non-UTF-8 bytes.
- Paths whose terminal-safe rendering differs from their filesystem representation.

The last two cases should not produce a misleading executable command.

---

## Coverage and disposition

| Review area | Status |
|---|---|
| Ordinary error classification | Limited static review; P1-C01 |
| Diagnostic portability | Limited static review; P1-C02 |
| Supplied unit-test source | Inspected; not executed |
| Proof security and verification bypass resistance | Not assessed |
| Notebook recovery and doctor implementation | Source not supplied |
| H1/H3 isolation and `ClaimSet` sealing | Source not supplied |
| GBFR frontier and checkpoint implementation | Source not supplied |
| Lean models and specification conformance | Source not supplied |
| Installer and release workflow | Source not supplied |
| Cross-platform runtime behavior | Not executed |
| Candidate commit and canonical H1 authenticity | Not independently verified |

**Disposition: Two ordinary correctness findings. Security audit status remains undetermined.**

A `PASS — no concrete defects found.` conclusion would not be justified by this limited review.
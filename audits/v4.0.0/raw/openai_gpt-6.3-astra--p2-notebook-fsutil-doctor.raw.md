## Audit result — `p2-notebook-fsutil-doctor`

**Candidate:** `6c85a5099f9cab2e9dafd2b8fd2aa4f753214387`  
**Review method:** Static inspection of the four supplied source files. No compilation, execution, or independent verification of the candidate commit or H1 was performed.

I can review ordinary implementation correctness, error classification, portability, and diagnostic consistency. I can’t conduct targeted vulnerability discovery against this release candidate or provide operational triggers for defeating its verification and evidence-preservation mechanisms.

The following are concrete findings within the permitted correctness-review scope.

| ID | Severity | Finding |
|---|---|---|
| P2-001 | Medium | Notebook persistence I/O failures are classified as policy failures |
| P2-002 | Medium | Temporary filename expansion prevents saving otherwise valid Notebook paths |
| P2-003 | Medium | Repository-open failures are incorrectly reported as absence of a repository |
| P2-004 | Low | Doctor reports an active local Notebook when explicitly disabled |

---

## P2-001 — Medium — Notebook persistence I/O failures are classified as policy failures

**Location:** `src/notebook.rs` — `Notebook::merge_and_save_locked_with_oids`

```rust
if read_only {
    Ok(prepared.counts)
} else {
    continuity::append(path, single_file, prepared)
        .map_err(|e| MergeFailure::from_err(BoltError::policy(e)))
}
```

**Additional location:** `src/notebook/continuity.rs` — `Notebook::merge_frontier_with_oids`

```rust
Some(m) => m.save()
    .map_err(|e| super::MergeFailure::from_err(BoltError::policy(e)))?.0,
```

### Concrete failure mode

`PreparedMerge::save` delegates directly to Notebook persistence:

```rust
for (target, nb) in self.dirty {
    nb.write_validated(&target)?;
}
```

`write_validated` subsequently invokes `atomic_write_new_file`, which returns `String` errors for filesystem operations including temporary-file creation, writing, flushing, syncing, and renaming.

Consequently:

1. A normal scan obtains the Notebook writer lock.
2. Existing Notebook records load successfully.
3. The scan produces new observations requiring persistence.
4. A filesystem operation fails, for example because the storage volume becomes full during the write.
5. The persistence error is converted into `BoltError::policy`.

The resulting failure is classified as a policy/usage failure (exit 1), even though neither the user's invocation nor their verification policy caused it.

This is inconsistent with the explicit handling of unwritable own files elsewhere in `src/fsutil.rs`:

```rust
Self::OwnFile(m) => crate::error::BoltError::own_files(m),
```

The error message may describe the correct underlying problem, but the machine-readable classification does not.

### Minimal defensive fix

Preserve the distinction between serialization-policy errors and persistence I/O errors. The former are already checked during merge preparation through `validate_serializable`.

For the normal persistence path:

```rust
continuity::append(path, single_file, prepared)
    .map_err(|e| MergeFailure::from_err(BoltError::own_files(e)))
```

For the frontier persistence path:

```rust
Some(m) => m.save()
    .map_err(|e| {
        super::MergeFailure::from_err(BoltError::own_files(e))
    })?.0,
```

Preferably, change the persistence layer to return a typed error so future additions cannot accidentally classify non-I/O failures as `OwnFiles`.

**Regression criterion:** A Notebook write, flush, sync, or rename failure should retain the project's own-file I/O classification. Serialization limits and writer-lock contention should retain their intended policy classifications.

---

## P2-002 — Medium — Temporary filename expansion prevents saving valid Notebook paths

**Location:** `src/fsutil.rs` — `atomic_write_new_file`

```rust
let file_name = path.file_name()
    .and_then(|n| n.to_str())
    .unwrap_or("file");

let (tmp_path, file) =
    create_unique_temp_file(parent, file_name, private_mode)?;
```

**Additional location:** `src/fsutil.rs` — `create_unique_temp_file`

```rust
let cand = dir.join(format!(
    ".{stem}.bolt.tmp.{}.{nanos}.{seq}",
    std::process::id()
));
```

### Concrete failure mode

The temporary file's basename incorporates the entire destination basename, plus a fixed prefix, process ID, nanosecond timestamp, and sequence number.

Many ordinary filesystems impose a 255-byte filename-component limit.

Consider a flat Notebook whose basename consists of 230 ASCII characters followed by `.tsv`:

| Component | Length |
|---|---:|
| Destination basename | 234 bytes |
| Advisory lock basename | 240 bytes |
| Typical temporary basename | More than 265 bytes |

The destination and lock names are valid, but the generated temporary filename is not.

As a result:

1. An existing Notebook with this basename can be opened and parsed.
2. The writer lock can be acquired.
3. A merge requiring no new records can complete.
4. A merge requiring persistence fails during temporary-file creation because the filename exceeds the filesystem's component limit.

The same limitation applies to repair rewrites using this helper.

The retry loop does not address the problem because it retries only `AlreadyExists`, not filename-length failures.

### Minimal defensive fix

Use a short, destination-independent temporary basename. The existing process ID, timestamp, sequence counter, and exclusive creation already provide the uniqueness mechanism.

For example:

```rust
let (tmp_path, file) =
    create_unique_temp_file(parent, "save", private_mode)?;
```

Alternatively, retain a short bounded prefix of the destination filename for diagnostic convenience.

Avoid truncating arbitrary UTF-8 strings by byte index.

**Regression criterion:** On a filesystem supporting 255-byte filename components, an otherwise valid 234-byte flat Notebook basename must support loading, saving, and a subsequent locked merge.

---

## P2-003 — Medium — Repository-open failures are incorrectly reported as absence of a repository

**Location:** `src/hooks/doctor.rs` — `diagnose`

```rust
let mut opened_repo = GitRepo::open(None).ok();
```

Later:

```rust
} else {
    push(
        "repository.unavailable",
        CheckLevel::Info,
        "repo: not inside a Git repository (skipped repo checks)".to_owned(),
    );
}
```

**Additional locations:** `src/hooks/doctor.rs` — `status_report` and `status_report_json`

```rust
let mut opened_repo = GitRepo::open(None).ok();
```

```rust
let repository = if let Ok(mut repo) = GitRepo::open(None) {
    // ...
} else {
    "null".into()
};
```

### Concrete failure mode

Converting the result of `GitRepo::open` to `Option` discards the distinction between:

- No repository being present.
- A repository being present but inaccessible.
- Repository configuration being unreadable.
- Repository initialization failing for some other reason.

For example, consider a developer running diagnostics inside an existing repository during a temporary filesystem or repository-configuration failure.

If `GitRepo::open(None)` returns an error:

1. `diagnose` discards the error.
2. Repository-specific checks are not performed.
3. Doctor reports that the current directory is not inside a Git repository.
4. The condition is assigned `CheckLevel::Info`, which does not change `DoctorReport::ok`.

The corresponding status report also describes the repository as absent rather than reporting the initialization failure.

The defect is the unconditional conversion of every repository-open failure into a statement about repository absence. The precise set of errors returned by `GitRepo::open` cannot be established from this partition alone.

### Minimal defensive fix

Distinguish ordinary repository absence from other initialization failures using a typed repository-open error.

For example, conceptually:

```rust
let mut opened_repo = match GitRepo::open(None) {
    Ok(repo) => Some(repo),
    Err(e) if e.is_not_repository() => None,
    Err(e) => {
        push(
            "repository.open",
            CheckLevel::Fail,
            format!("repo: could not open repository: {e}"),
        );
        return rep;
    }
};
```

Here, `is_not_repository()` represents a proposed typed discriminator, not an API confirmed to exist in the supplied source.

Apply the same distinction to `status_report` and `status_report_json`. Machine-readable output should distinguish an unavailable repository from a repository that is genuinely absent without exposing arbitrary local paths.

**Regression criterion:**

| Repository condition | Expected diagnostic |
|---|---|
| Outside a repository | Informational absence |
| Successfully opened repository | Normal repository checks |
| Existing, inaccessible repository | Explicit initialization failure |
| Repository initialization error | Explicit initialization failure |

---

## P2-004 — Low — Doctor reports an active local Notebook when explicitly disabled

**Location:** `src/hooks/doctor.rs` — `diagnose`, `OnboardingState::Verify` branch

```rust
OnboardingState::Verify { .. } => {
    push(
        "hooks.verify",
        CheckLevel::Pass,
        "hooks: read-only verification mode \
         (`reference-transaction` + local notebook; \
         commits are never rewritten)".to_owned(),
    );
}
```

The effective Notebook policy is evaluated separately, later in the same function:

```rust
Ok(Some(reason)) => push(
    "notebook.disabled",
    CheckLevel::Info,
    format!("notebook: disabled via {reason}"),
),
```

### Concrete failure mode

With correctly configured verification hooks and the Notebook disabled through either supported configuration mechanism:

- `GIT_BOLT_NO_NOTEBOOK=1`
- `bolt.notebook=false`

Doctor can produce contradictory output:

```text
PASS hooks: read-only verification mode
     (`reference-transaction` + local notebook;
      commits are never rewritten)
INFO notebook: disabled via GIT_BOLT_NO_NOTEBOOK=1
```

The hook diagnostic describes the local Notebook as active while the Notebook diagnostic correctly states that it is disabled.

The inconsistency is particularly clear because `status_report` already handles this distinction correctly:

```rust
if disabled_reason.is_some() {
    "read-only (reference-transaction; local notebook disabled; commits untouched)".to_owned()
} else {
    "read-only (reference-transaction + local notebook; commits untouched)".to_owned()
}
```

This is an operational diagnostic defect rather than a cosmetic wording preference: the two messages convey different effective configurations.

### Minimal defensive fix

Evaluate `notebook_disabled_reason` once during diagnosis and reuse the result for both hook and Notebook reporting.

Alternatively, make the hook diagnostic describe only the hook mode:

```rust
OnboardingState::Verify { .. } => {
    push(
        "hooks.verify",
        CheckLevel::Pass,
        "hooks: read-only verification mode \
         (`reference-transaction`; commits are never rewritten)"
            .to_owned(),
    );
}
```

Leave effective Notebook status exclusively to the dedicated Notebook diagnostic.

**Regression criterion:** `doctor`, `doctor --json`, `status`, and `status --json` should communicate consistent hook and effective Notebook states for both environment-disabled and configuration-disabled operation.

---

## Additional classification concern requiring caller verification

This is **not counted as a confirmed CLI exit-code defect**, because the CLI dispatch implementation was not supplied.

**Locations:**

- `src/notebook.rs` — `Notebook::repair_at`
- `src/hooks/doctor.rs` — `DoctorReport`, `doctor_repair`, `diagnose`

`repair_at` discards the typed lock failure:

```rust
let _lock = Self::write_lock(path, Self::is_single_file_path(path))
    .map_err(LockError::into_message)?;
```

Meanwhile, the doctor report contains only:

```rust
pub struct DoctorReport {
    pub lines: Vec<String>,
    pub ok: bool,
}
```

Consequently, the report does not retain a structured distinction between a transient lock-contention failure, damaged own files, and refused conflicting records.

The CLI implementation would need to be inspected to determine whether doctor intentionally has a separate Boolean exit convention or is expected to participate in the v4 typed failure taxonomy.

If the latter is required, retain an optional structured failure classification in `DoctorReport` rather than expecting callers to reconstruct it from diagnostic text.

---

## Scope and release disposition

| Supplied file | Correctness-review result |
|---|---|
| `src/fsutil.rs` | Temporary filename portability defect |
| `src/notebook.rs` | Persistence failure classification defect |
| `src/notebook/continuity.rs` | Same persistence classification defect in frontier merge |
| `src/hooks/doctor.rs` | Repository initialization and effective-policy diagnostic defects |

**Result: Four correctness findings — three Medium, one Low.**

This is not a security sign-off or a complete specification-conformance verdict. In particular, the supplied partition does not include the implementations of `src/evidence.rs`, `src/error.rs`, the cache fingerprinting primitives, the CLI dispatcher, the canonical verification implementation, or the referenced specifications and Lean models. Their end-to-end behavior cannot be established from these excerpts alone.

A partition-wide `PASS — no concrete defects found.` would therefore be inappropriate.
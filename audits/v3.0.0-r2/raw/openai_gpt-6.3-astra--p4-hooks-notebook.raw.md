# git-bolt v3.0.0-r2 — Partition p4-hooks-notebook

**Review scope:** Static review of the supplied `src/hooks.rs` and `src/notebook.rs` for ordinary functional correctness, CLI reporting, diagnostic consistency, and library API behavior.

I can provide concrete findings in those areas, but not conduct vulnerability discovery against the release candidate or develop verification-bypass triggers. Accordingly, this is a **partial correctness review**, not a security clearance or a `PASS` verdict.

The referenced `src/notebook/continuity.rs`, verification engine, cache implementation, specifications, and Lean model were not included in the supplied source. I have not compiled or executed the candidate.

## Findings summary

| ID | Severity | Location | Defect |
|---|---|---|---|
| P4-001 | Medium | `src/hooks.rs` — `fsck_repo_with_options_typed` | Successfully checked non-commit refs are omitted from the reported ref count |
| P4-002 | Medium | `src/hooks.rs` — `diagnose` | Invalid HEAD inspection results are silently discarded |
| P4-003 | Medium | `src/hooks.rs` — `status_report`, `diagnose` | Human-readable onboarding reports claim Notebook recording without checking its effective configuration |
| P4-004 | Low | `src/notebook.rs` — `Notebook::merge_and_save_locked` | Returned entry-count semantics differ between flat and sharded Notebooks |

---

## P4-001 — `fsck` undercounts successfully checked refs

**Severity:** Medium  
**Location:** `src/hooks.rs` — `fsck_repo_with_options_typed`, `verify_single_ref_inner`

### Offending code

```rust
for (refname, oid) in &refs {
    if let Some(carries) = verify_single_ref_inner(
        repo, &ctx, refname, oid, missing_policy,
        false, &mut session, print_warning
    )? {
        checked += 1;
        if carries {
            carrying_tips += 1;
        }
    }
}
```

The non-commit branch of `verify_single_ref_inner` performs standalone verification and returns `None`:

```rust
session.standalone(repo, ctx, kind, &commit_oid)
    .map_err(|e| e.prefix(format_args!("ref {safe_ref}")))?;
return Ok(None);
```

### Concrete failure mode

1. A repository contains a normal commit branch and a tag pointing directly to a blob.
2. `fsck_repo_with_options_typed` processes both refs successfully.
3. The commit ref contributes one to `checked`.
4. The blob ref undergoes standalone verification but contributes nothing to `checked`.
5. The summary reports one checked ref despite successfully checking two.

This also affects tree refs and annotated tags resolving to non-commit objects.

The discrepancy is particularly apparent when compared with `collect_repo_digests_in_session` in `src/notebook.rs`, which increments `refs_checked` after successful standalone verification.

### Minimal defensive fix

Count every successfully processed ref independently of whether it has a commit tip:

```rust
for (refname, oid) in &refs {
    let carries = verify_single_ref_inner(
        repo,
        &ctx,
        refname,
        oid,
        missing_policy,
        false,
        &mut session,
        print_warning,
    )?;

    checked += 1;
    if carries == Some(true) {
        carrying_tips += 1;
    }
}
```

This preserves the existing `Option<bool>` API and carrying-tip semantics.

**Regression test:** A repository containing one commit ref, one blob ref, and one tree ref should report three checked refs, with the carrying-tip count determined exclusively by the commit ref.

---

## P4-002 — `doctor` silently discards invalid HEAD inspection results

**Severity:** Medium  
**Location:** `src/hooks.rs` — `diagnose`, `inspect_head_state`

### Offending code

```rust
if let HeadState::Commit { oid, carrying } = inspect_head_state(&mut repo) {
    let short = &oid.to_hex()[..7];
    if carrying {
        push("head.carrying", "PASS",
            format!("head: {short} carries BLAKE3 headers"));
    } else {
        push("head.plain", "INFO",
            format!("head: {short} is plain (no BLAKE3 headers yet)"));
    }
}
```

The inspection helper explicitly distinguishes four outcomes:

```rust
enum HeadState {
    Unborn,
    Unavailable,
    Commit { oid: GitOid, carrying: bool },
    Invalid(String),
}
```

However, `diagnose` handles only `Commit`.

### Concrete failure mode

1. Git repository discovery succeeds.
2. HEAD inspection encounters an ordinary local object-read or parsing error.
3. `inspect_head_state` returns `HeadState::Invalid` with a diagnostic message.
4. `diagnose` discards that result.
5. Provided the remaining checks succeed, `DoctorReport.ok` remains `true`.

Meanwhile, the status interfaces already distinguish this condition:

```rust
HeadState::Invalid(_) => "invalid",
```

and:

```rust
HeadState::Invalid(e) => format!("HEAD invalid ({e})"),
```

Consequently, `status` can identify an invalid HEAD while `doctor` omits the condition entirely.

### Minimal defensive fix

Replace the conditional destructuring with an exhaustive match:

```rust
match inspect_head_state(&mut repo) {
    HeadState::Commit { oid, carrying } => {
        let short = &oid.to_hex()[..7];
        if carrying {
            push(
                "head.carrying",
                "PASS",
                format!("head: {short} carries BLAKE3 headers"),
            );
        } else {
            push(
                "head.plain",
                "INFO",
                format!("head: {short} is plain (no BLAKE3 headers yet)"),
            );
        }
    }
    HeadState::Unborn => {
        push("head.unborn", "INFO", "head: unborn".to_owned());
    }
    HeadState::Unavailable => {
        push("head.unavailable", "WARN", "head: unavailable".to_owned());
    }
    HeadState::Invalid(e) => {
        push(
            "head.invalid",
            "FAIL",
            format!("head: invalid ({})", sanitize_for_tty(&e)),
        );
    }
}
```

This uses the existing `DoctorReport::push` behavior to update the overall diagnostic result.

**Regression test:** Exercise all four `HeadState` variants and confirm that the human and JSON diagnostic reports assign consistent categories and severity levels.

---

## P4-003 — Human-readable status and doctor misreport Notebook configuration

**Severity:** Medium  
**Location:** `src/hooks.rs` — `status_report`, `diagnose`, `status_report_json`

### Offending code

`status_report` derives the following statement exclusively from hook inventory:

```rust
"verify" =>
    "read-only (reference-transaction + local notebook; commits untouched)"
        .to_owned(),
```

Similarly, `diagnose` emits:

```rust
push(
    "hooks.verify",
    "PASS",
    "hooks: read-only verification mode (`reference-transaction` + local notebook; commits are never rewritten)".to_owned(),
);
```

But hook inventory and Notebook configuration are independent.

The actual Notebook configuration is determined separately:

```rust
fn bolt_notebook_enabled(repo: &GitRepo) -> Result<bool, String> {
    if env_flag_enabled("GIT_BOLT_NO_NOTEBOOK") {
        return Ok(false);
    }
    repo_config_bool(repo, "bolt.notebook", false)
}
```

The JSON status implementation already reads that effective value:

```rust
let notebook = bolt_notebook_enabled(&repo)?;
```

### Concrete failure mode

1. A repository has a complete read-only hook configuration.
2. Its effective Notebook recording setting is `false`.
3. `HookInventory::read` correctly classifies the hooks as `"verify"`.
4. Human-readable status describes the configuration as including a local Notebook.
5. JSON status reports `"notebook": false` for the same repository.

Additionally, `diagnose` can report a writable Notebook location without establishing whether recording is enabled. Writability and enablement are different properties.

This creates inconsistent user-facing descriptions of the same configuration.

### Minimal defensive fix

Separate hook installation mode from effective Notebook recording state.

First, make the hook-mode descriptions describe only the hooks:

```rust
"verify" =>
    "read-only (reference-transaction; commits untouched)".to_owned(),
```

Then include the effective recording setting in the existing Notebook status line:

```rust
let recording = match opened_repo.as_ref() {
    Some(repo) => {
        if bolt_notebook_enabled(repo)? {
            "enabled"
        } else {
            "disabled"
        }
    }
    None => "unknown",
};
```

For example:

```text
hooks:    read-only (reference-transaction; commits untouched)
notebook: /home/user/.local/share/git-bolt/notebook (124 entries; recording disabled)
```

In `diagnose`, report effective enablement separately from the writable-path probe using stable machine-readable categories such as:

- `notebook.enabled`
- `notebook.disabled`
- `notebook.config_invalid`

The fix should preserve the existing JSON schema where possible.

**Regression test:** Compare human status, JSON status, human doctor, and JSON doctor across enabled, disabled, default, and invalid Notebook configurations.

---

## P4-004 — Public Notebook merge API returns inconsistent entry counts

**Severity:** Low  
**Location:** `src/notebook.rs` — `Notebook::merge_and_save_locked`, `Notebook::prepare_merge`, `scan_repo_to_path_in_session`

### Offending code

The public merge API returns an undocumented numeric tuple:

```rust
pub fn merge_and_save_locked(
    path: &Path,
    observed: &[(ObjKind, GitOid, B3Digest)],
    read_only: bool,
) -> Result<(usize, usize, usize), String>
```

For a sharded Notebook, `prepare_merge` constructs targets exclusively from the observations:

```rust
by_shard.into_iter()
    .map(|(b, items)| (path.join(format!("{b:02x}.tsv")), items))
    .collect()
```

It subsequently accumulates the third count only across those targets:

```rust
total_persisted += if read_only { before } else { nb.len() };
```

The scan wrapper compensates for this difference:

```rust
let total_entries = if Notebook::is_single_file_path(notebook_path) {
    merged_total
} else {
    Notebook::count_entries_at(notebook_path)?
};
```

### Concrete failure mode

Consider two logically equivalent Notebooks containing 100 entries:

- A flat TSV Notebook.
- A sharded Notebook with 50 entries in each of two shards.

A caller submits one observation matching an existing entry in the first shard.

The public merge API returns:

| Layout | Added | Matched | Third count |
|---|---:|---:|---:|
| Flat | 0 | 1 | 100 |
| Sharded | 0 | 1 | 50 |

With an empty observation batch, the difference becomes more pronounced: the flat implementation loads the existing file, whereas the sharded implementation has no targets and consequently returns zero for its third count.

The persistence behavior need not be incorrect for this discrepancy to be observable. It is an API accounting inconsistency.

### Minimal defensive fix

Preserve the internal touched-shard optimization while explicitly defining the public API's count semantics.

If the third value is intended to represent the total Notebook size, normalize it in the public wrapper:

```rust
pub fn merge_and_save_locked(
    path: &Path,
    observed: &[(ObjKind, GitOid, B3Digest)],
    read_only: bool,
) -> Result<(usize, usize, usize), String> {
    let (added, matched, persisted) =
        Self::merge_and_save_locked_typed(path, observed, read_only)
            .map_err(String::from)?;

    let total = if Self::is_single_file_path(path) {
        persisted
    } else {
        Self::count_entries_at(path)?
    };

    Ok((added, matched, total))
}
```

This follows the existing scan-wrapper convention, although it requires a separate counting pass and does not guarantee a single-snapshot count under concurrent writers.

Alternatively, if the third value is intentionally the number of persisted entries in touched storage units, document that explicitly rather than changing its behavior or imposing additional I/O on existing callers. The frozen library compatibility requirements should determine which approach is appropriate.

**Regression test:** Exercise equivalent flat and sharded Notebooks using empty, matching, and adding observation batches, asserting the documented third-count semantics.

---

## Review disposition

The four findings above concern observable reporting and API correctness:

- **3 Medium**
- **1 Low**

The first three can be addressed without changing canonical digests, serialization formats, verification algorithms, or the public verification API. The fourth requires an explicit library-contract decision.

**No overall `PASS` verdict is issued.** The findings are based on static inspection of the supplied two files only; they do not establish cryptographic soundness, verification completeness, checkpoint correctness, Notebook continuity correctness, or release readiness.
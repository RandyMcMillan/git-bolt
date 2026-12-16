# `git-bolt` v3.0.0 — Partition p4-hooks-notebook

**Review type:** Static, non-security correctness, compatibility, and diagnostic reliability review  
**Candidate:** `ba0bdf954c45822f3ceea865d827a54f192890e6` (as supplied)  
**Result:** **7 concrete correctness findings**

I can review the supplied code for ordinary functional defects, API compatibility, reporting accuracy, and operational reliability. I can’t perform targeted vulnerability discovery or develop verification-bypass scenarios against this release candidate.

The findings below are based on the supplied source, without executing the candidate. The referenced specifications, other implementation modules, and `src/notebook/continuity.rs` were not included, so this is not a full specification-conformance or security certification.

## Findings summary

| ID | Severity | File | Finding |
|---|---|---|---|
| P4-001 | Medium | `src/hooks.rs` | Valid non-UTF-8 symbolic ref targets are rejected |
| P4-002 | Medium | `src/notebook.rs` | Scan can report a partial Notebook count as the total |
| P4-003 | Medium | `src/hooks.rs` | Doctor reports default missing policy on configuration read errors |
| P4-004 | Medium | `src/hooks.rs` | Coverage conflates incomplete v3 records with plain commits |
| P4-005 | Low | `src/notebook.rs` | Doctor incorrectly rejects creatable relative Notebook directories |
| P4-006 | Low | `src/hooks.rs` | Human-readable hook status misreports Notebook enablement |
| P4-007 | Low | `src/hooks.rs` | `fsck` ref count excludes checked non-commit refs |

---

## P4-001 — Valid non-UTF-8 symbolic ref targets are rejected

**Severity:** Medium — compatibility

**Location:** `src/hooks.rs` — `parse_ref_tx_lines`, `parse_ref_tx_token`

### Offending code

```rust
let old_s = std::str::from_utf8(old_b)
    .map_err(|_| "malformed reference-transaction old ID: non-UTF-8".to_string())?;

let new_s = std::str::from_utf8(new_b)
    .map_err(|_| "malformed reference-transaction new ID: non-UTF-8".to_string())?;
```

The subsequent parser explicitly recognizes symbolic targets:

```rust
if let Some(sym) = tok.strip_prefix("ref:") {
    if sym.is_empty() {
        return Err(format!(
            "malformed reference-transaction {label}: empty symbolic target"
        ));
    }
    return Ok(RefTargetOid::Symbolic(sym.to_owned()));
}
```

### Concrete failure mode

1. A Git repository contains a valid branch whose name includes a non-UTF-8 byte.
2. A reference transaction contains that name as a symbolic target.
3. `parse_ref_tx_lines` attempts to decode the entire symbolic-target token as UTF-8.
4. Decoding fails before `parse_ref_tx_token` can recognize the `ref:` prefix.

The implementation already acknowledges that Git refnames are byte strings:

```rust
let refname = String::from_utf8_lossy(refname_b).into_owned();
```

However, that accommodation applies only to the third transaction field, not symbolic targets in the first two fields.

The existing `parse_ref_tx_lines_accepts_non_utf8_refname` test consequently covers only part of the compatibility requirement.

### Minimal defensive fix

Parse transaction targets as bytes. Recognize `b"ref:"` before interpreting the token as an ASCII Git object ID.

Prefer a byte-preserving private representation:

```rust
enum RefTargetOid {
    Delete,
    Object(GitOid),
    Symbolic(Vec<u8>),
}
```

Keep UTF-8 validation for hexadecimal OID tokens. Perform any necessary string conversion only at the historical public `RefTarget::Symbolic(String)` API boundary.

Add ordinary round-trip tests for non-UTF-8 old and new symbolic targets.

---

## P4-002 — Scan can report a partial Notebook count as the total

**Severity:** Medium — reporting correctness

**Location:** `src/notebook.rs` — `scan_repo_to_path_typed`, `Notebook::prepare_merge`

### Offending code

```rust
let total_entries =
    if Notebook::is_single_file_path(notebook_path) {
        merged_total
    } else {
        Notebook::count_entries_at(notebook_path).unwrap_or(merged_total)
    };
```

For a sharded Notebook, `merged_total` is accumulated only over the shards selected for the current merge:

```rust
for (target_path, items) in targets {
    let mut nb = Self::load(&target_path)?;
    let before = nb.len();
```

```rust
total_persisted += if read_only { before } else { nb.len() };
```

### Concrete failure mode

1. A sharded Notebook contains 50,000 entries across numerous shards.
2. A scan observes objects belonging to a subset of those shards.
3. The selected shards contain 5,000 entries after the merge.
4. A subsequent full-count operation encounters an I/O error while reading another shard.
5. `unwrap_or(merged_total)` discards that error.
6. The returned `ScanReport.total_entries` is 5,000, presented as though it were the complete Notebook count.

The value is not a known total. It is a subtotal whose scope depends on the current scan.

This also contradicts the explicit error-handling contract documented on `count_entries_at`:

```rust
/// Returns `Ok(0)` only when the path genuinely does not exist;
/// permission, symlink, or parse errors fail closed.
```

### Minimal defensive fix

Do not substitute a subtotal for a failed total:

```rust
let total_entries = if Notebook::is_single_file_path(notebook_path) {
    merged_total
} else {
    Notebook::count_entries_at(notebook_path)
        .map_err(BoltError::policy)?
};
```

If reporting errors are intentionally nonfatal, introduce an explicit unavailable-count representation in a new report API rather than silently returning an incorrect `usize`. Preserve the existing public structure for compatibility where required.

---

## P4-003 — Doctor reports default missing policy on configuration read errors

**Severity:** Medium — diagnostic correctness

**Location:** `src/hooks.rs` — `diagnose`

### Offending code

```rust
let missing_out = scrubbed_git_cmd(&real_git, None)
    .args(["config", "--get", "--", "bolt.missing"])
    .output();

match missing_out {
    Ok(o) if o.status.success() => match MissingPolicy::parse(
        String::from_utf8_lossy(&o.stdout).trim()
    ) {
        Ok(p) => push(
            "policy.missing",
            "PASS",
            format!("policy: bolt.missing = {}", p.as_str())
        ),
        Err(e) => push(
            "policy.missing",
            "FAIL",
            format!("policy: {e}")
        ),
    },
    _ => push(
        "policy.missing",
        "PASS",
        "policy: bolt.missing = ignore (default)".to_owned()
    ),
}
```

### Concrete failure mode

The wildcard branch combines materially different outcomes:

- The configuration key is absent.
- Git could not read its configuration.
- Git returned another error.
- The subprocess could not be started.

For example, if a configuration file becomes unreadable during diagnostics, the policy check may print:

```text
PASS policy: bolt.missing = ignore (default)
```

The effective policy is actually unknown.

The adjacent `bolt.resign` diagnostic already makes a better distinction between absent values, invalid values, and subprocess errors.

### Minimal defensive fix

Recognize only Git's missing-key exit status as the default case:

```rust
Ok(o) if o.status.code() == Some(1) => push(
    "policy.missing",
    "PASS",
    "policy: bolt.missing = ignore (default)".to_owned(),
),
Ok(o) => push(
    "policy.missing",
    "FAIL",
    format!(
        "policy: could not read bolt.missing: {}",
        sanitize_for_tty(String::from_utf8_lossy(&o.stderr).trim())
    ),
),
Err(e) => push(
    "policy.missing",
    "FAIL",
    format!("policy: could not read bolt.missing ({e})"),
),
```

Retain the existing successful-value parsing branch.

---

## P4-004 — Coverage conflates incomplete v3 records with plain commits

**Severity:** Medium — v3 reporting correctness

**Location:** `src/hooks.rs` — `coverage_report_verbose_typed`

### Offending code

```rust
if rep.tip_carries_lines {
    carrying_refs += 1;
} else {
    plain_refs.push(refname.clone());
}
```

The result is subsequently described as:

```rust
let mut out = format!(
    "git-bolt coverage (policy: bolt.missing={}): \
     {carrying_refs}/{total_refs} ref tips carry BLAKE3 headers.",
    missing_policy.as_str()
);
```

```rust
out.push_str(&format!(
    "\n  plain tip: {}",
    sanitize_for_tty(r)
));
```

### Concrete failure mode

Elsewhere in the same file, `verify_single_ref_inner` explicitly recognizes that `tip_carries_lines == false` does not necessarily mean an absence of headers:

```rust
if !report.tip_carries_lines && !is_local_ref {
    if let Some(links) = session.links(&commit_oid)
        && links.records > 0
    {
        let why = if links.current {
            "current v3 record has incomplete coverage"
        } else {
            "copied v3 observations do not fully cover this tip"
        };
```

Consequently:

1. A repository contains a commit with v3 records but incomplete coverage.
2. The verification report identifies the tip as not fully carrying.
3. `coverage_report_verbose_typed` puts the ref in `plain_refs`.
4. The user receives a `plain tip` description despite the presence of v3 headers.

This obscures an important distinction introduced in v3: record presence versus completeness of coverage.

### Minimal defensive fix

Distinguish at least three reporting categories:

```rust
if rep.tip_carries_lines {
    carrying_refs += 1;
} else if let Some(links) = session.links(&commit_oid)
    && links.records > 0
{
    incomplete_refs.push(refname.clone());
} else {
    plain_refs.push(refname.clone());
}
```

Use correspondingly accurate output, for example:

```text
3/6 ref tips have complete BLAKE3 coverage.
  incomplete v3 tip: refs/heads/example
  plain tip: refs/heads/other
```

Keep the underlying verification decisions unchanged; this is a presentation correction.

---

## P4-005 — Doctor incorrectly rejects creatable relative Notebook directories

**Severity:** Low — operational reliability

**Location:** `src/notebook.rs` — `check_notebook_writable`

### Offending code

```rust
let mut cur = probe_dir;

while fs::symlink_metadata(cur).is_err() {
    match cur.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(p) => cur = p,
        None => break,
    }
}

let meta = fs::metadata(cur)
    .map_err(|e| with_notebook_hint(
        format!("inspect {}: {e}", cur.display())
    ))?;
```

### Concrete failure mode

Consider an ordinary relative Notebook configuration:

```text
GIT_BOLT_NOTEBOOK=notebook
```

The working directory is writable, but `notebook` has not yet been created.

1. `probe_dir` is `Path::new("notebook")`.
2. `symlink_metadata` returns `NotFound`.
3. The parent of `notebook` is the empty relative path.
4. The filter removes that parent.
5. The loop exits with `cur` still pointing to `notebook`.
6. `fs::metadata(cur)` fails.

Doctor therefore reports a Notebook error even though the normal writer can create the directory.

This file already provides the correct relative-parent normalization helper:

```rust
fn parent_or_dot(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}
```

### Minimal defensive fix

Use `parent_or_dot` when ascending from a missing relative directory, and distinguish `NotFound` from other inspection errors:

```rust
loop {
    match fs::symlink_metadata(cur) {
        Ok(_) => break,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let parent = parent_or_dot(cur);
            if parent == cur {
                return Err(with_notebook_hint(
                    format!("inspect {}: {e}", cur.display())
                ));
            }
            cur = parent;
        }
        Err(e) => {
            return Err(with_notebook_hint(
                format!("inspect {}: {e}", cur.display())
            ));
        }
    }
}
```

Add tests for both `notebook` and `state/notebook` when neither directory exists.

---

## P4-006 — Human-readable hook status misreports Notebook enablement

**Severity:** Low — CLI consistency

**Location:** `src/hooks.rs` — `status_report`, `diagnose`, `status_report_json`

### Offending code

In `status_report`:

```rust
"verify" => "read-only (reference-transaction + local notebook; commits untouched)"
    .to_owned(),
```

In `diagnose`:

```rust
"hooks: read-only verification mode (\
reference-transaction + local notebook; commits are never rewritten)"
    .to_owned(),
```

However, the effective Notebook setting is independently determined by:

```rust
fn bolt_notebook_enabled(repo: &GitRepo) -> Result<bool, String> {
    if env_flag_enabled("GIT_BOLT_NO_NOTEBOOK") {
        return Ok(false);
    }
    repo_config_bool(repo, "bolt.notebook", false)
}
```

The JSON status correctly obtains this effective setting:

```rust
let notebook = bolt_notebook_enabled(&repo)?;
```

### Concrete failure mode

1. Read-only hooks are installed.
2. The effective Notebook configuration is subsequently changed to `false`.
3. The installed hook commands and event bindings remain unchanged.
4. `HookInventory` continues to classify the hook mode as `verify`.
5. Human-readable status describes the mode as including a local Notebook.
6. JSON status reports `"notebook":false`.

The human and machine-readable reports describe the same configuration differently.

### Minimal defensive fix

Make hook mode and Notebook enablement independent reporting properties.

For example:

```rust
"verify" => {
    "read-only (reference-transaction; commits untouched)".to_owned()
}
```

Then include the effective setting in the Notebook line:

```text
hooks:    read-only (reference-transaction; commits untouched)
notebook: disabled (1234 stored entries)
```

Use the existing `bolt_notebook_enabled` helper in both diagnostic paths.

---

## P4-007 — `fsck` ref count excludes checked non-commit refs

**Severity:** Low — reporting correctness

**Location:** `src/hooks.rs` — `fsck_repo_with_options_typed`, `verify_single_ref_inner`

### Offending code

```rust
for (refname, oid) in &refs {
    if let Some(carries) = verify_single_ref_inner(
        repo,
        &ctx,
        refname,
        oid,
        missing_policy,
        false,
        &mut session,
        print_warning,
    )? {
        checked += 1;
        if carries {
            carrying_tips += 1;
        }
    }
}
```

The non-commit branch of `verify_single_ref_inner` performs work but returns `None`:

```rust
session.standalone(repo, ctx, kind, &commit_oid)
    .map_err(|e| e.prefix(format_args!("ref {safe_ref}")))?;

return Ok(None);
```

### Concrete failure mode

1. A repository contains a normal branch pointing to a commit and a lightweight tag pointing to a blob.
2. `fsck_repo_with_options_typed` processes both refs.
3. Verification of the blob invokes `session.standalone`.
4. That invocation succeeds, and the helper returns `Ok(None)`.
5. The `checked` counter increments only for the branch.

The resulting report says one ref was checked even though two were processed successfully.

In a repository containing exclusively non-commit refs, the report can say zero refs were checked.

### Minimal defensive fix

Count every successfully processed ref independently of whether its target is a commit:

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

Alternatively, if the existing counter is intentionally restricted to commit targets, rename its output to `commit-targeting ref(s) checked`.

---

## File-level review summary

| File | Review observations |
|---|---|
| `src/lib.rs` | No independent functional defect identified in the supplied module declarations. |
| `src/hooks.rs` | Five concrete compatibility and diagnostic correctness findings. |
| `src/notebook.rs` | Two concrete reporting and operational reliability findings. |
| `src/error.rs` | No independent functional defect identified in the supplied error type definitions and conversion implementations. |

## Recommended regression coverage

| Test | Expected result |
|---|---|
| Non-UTF-8 symbolic old target | Accepted as a valid byte-oriented symbolic target |
| Non-UTF-8 symbolic new target | Accepted as a valid byte-oriented symbolic target |
| Sharded Notebook total-count I/O error | Explicit error or explicitly unavailable total |
| Missing `bolt.missing` key | Default `ignore` reported |
| Failed `bolt.missing` configuration read | Diagnostic failure, not default-policy success |
| Incomplete v3 coverage | Distinguished from absence of headers |
| Nonexistent relative Notebook directory | Writability determined from existing parent |
| Read-only hooks with Notebook disabled | Consistent human and JSON reports |
| Mixed commit and blob refs | Accurate total checked-ref count |
| Repository with only tree/blob refs | Accurate nonzero checked-ref count |

**Disposition:** The supplied partition has concrete functional correctness issues and therefore does not qualify for an unconditional `PASS`. The seven findings above are limited to compatibility, reporting, and operational reliability; they do not establish a conclusion about the candidate's cryptographic security properties.
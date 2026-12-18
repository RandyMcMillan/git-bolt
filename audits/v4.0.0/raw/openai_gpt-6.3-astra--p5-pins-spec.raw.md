I can review the supplied partition for ordinary functional correctness, interoperability, and specification consistency. I can’t conduct the requested vulnerability-discovery exercise or provide security-bypass triggers against this release candidate.

The following findings are limited to non-security correctness and specification conformance. They are based on static inspection of all three supplied files, without executing the repository.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P5-01 | Medium | `src/pins/policy.rs` | Ordinary YAML mapping keys named `uses` are misclassified as action dependencies |
| P5-02 | Medium | `src/pins/policy.rs` | Valid multiline flow-sequence values are incorrectly rejected as mapping keys |
| P5-03 | Medium | `src/pins/mod.rs` | Lossy UTF-8 conversion changes legitimate non-UTF-8 Git refnames |
| P5-04 | Low | `SPEC.md` §6.2 | Notebook terminology contradicts the stated v4 failure-classification contract |
| P5-05 | Low | `SPEC.md` §3.1–§3.2 | The verification algorithm omits an explicitly defined commit classification |

---

## P5-01 — Ordinary YAML mapping keys named `uses` are misclassified as action dependencies

**Severity:** Medium  
**Location:** `src/pins/policy.rs` — `YamlBlockState::scan_line`, `parse_uses_after_dash`, `parse_workflow_file`

### Offending code

```rust
let Some(rhs) = (!in_flow)
    .then(|| after_dash.strip_prefix("uses")
        .and_then(|s| s.trim_start().strip_prefix(':')))
    .flatten()
else {
    let flow_delta = detect_unsupported_uses_syntax(after_dash, in_flow)
        .map_err(|reason| format!("{}:{line_no}: {reason}", source.display()))?;
    return Ok(UsesLine::NonUses { flow_delta });
};
```

The scanner maintains only block-scalar indentation and flow depth:

```rust
#[derive(Default)]
struct YamlBlockState {
    block_indent: Option<usize>,
    flow_depth: usize,
}
```

It does not maintain the enclosing YAML mapping context.

### Concrete failure mode

Consider a legitimate workflow defining an environment variable named `uses`:

```yaml
name: Build
on: push

jobs:
  build:
    runs-on: ubuntu-latest
    env:
      uses: production
    steps:
      - run: cargo build
```

1. `parse_workflow_file` passes the environment-variable declaration to `scan_line`.
2. `parse_uses_after_dash` recognizes the literal `uses:` prefix.
3. The scanner interprets `production` as an external action specification.
4. `rsplit_once('@')` returns `None`.
5. Parsing fails with a missing-`@<ref>` diagnostic.

The workflow contains no external action dependency. Both `verify_pins` and `lock_pins` nevertheless reject it.

The same problem applies to ordinary user-defined input names under `with:` and other mappings.

### Minimal defensive fix

Maintain enclosing mapping context in `YamlBlockState`, rather than identifying action dependencies exclusively by key spelling.

Recognize dependency-bearing `uses` keys in the GitHub Actions schema positions:

- `jobs.<job_id>.uses`
- `jobs.<job_id>.steps[*].uses`

Treat ordinary scalar entries in established data mappings such as `env` as data rather than action declarations.

Add a regression test asserting that the example above produces an empty `Vec<WorkflowPin>`.

---

## P5-02 — Multiline YAML flow-sequence values are incorrectly rejected as mapping keys

**Severity:** Medium  
**Location:** `src/pins/policy.rs` — `scan_flow_line`, `detect_unsupported_uses_syntax`, `YamlBlockState::scan_line`

### Offending code

```rust
let mut expect_key = true;
let mut at_node_start = true;
```

Later:

```rust
let rest = code[i..].trim_start();
let followed_by_colon = rest.starts_with(':');
let could_colon_next_line = rest.is_empty();

if expect_key
    && (followed_by_colon || could_colon_next_line)
    && (tok == "uses" || is_suspicious_escape)
{
    saw_uses = true;
}
```

The persistent state records only the nesting depth:

```rust
self.flow_depth = self.flow_depth.saturating_add_signed(delta);
```

The type of enclosing collection and its grammar position are discarded between lines.

### Concrete failure mode

A legitimate branch filter can contain a branch literally named `uses`:

```yaml
name: Build

on:
  push:
    branches: [
      uses
    ]

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: cargo build
```

1. `branches: [` opens a YAML flow sequence.
2. The following line is scanned with `in_flow = true`.
3. `scan_flow_line` initializes `expect_key = true`.
4. The token is `uses`, and the remainder of that line is empty.
5. `could_colon_next_line` becomes true.
6. The scanner reports an unsupported flow-collection `uses:` declaration.

There is no `uses:` mapping key in this collection, only a scalar sequence element.

This is a false rejection of ordinary workflow data, rather than a rejection of the unsupported action syntax described in SPEC §6.3.

### Minimal defensive fix

Replace the depth-only model with a small persistent collection-state stack that distinguishes:

```rust
enum FlowCollection {
    Sequence,
    Mapping,
}
```

Retain the corresponding scalar/key/value position between lines. Classify a scalar as a mapping key according to its syntactic role, rather than solely because it occurs at the end of a physical line.

Add a regression test confirming that the branch-filter example returns no workflow pins.

---

## P5-03 — Lossy UTF-8 conversion changes legitimate non-UTF-8 Git refnames

**Severity:** Medium  
**Location:** `src/pins/mod.rs` — `ls_remote_matching_refs`

### Offending code

```rust
for line in String::from_utf8_lossy(&out.stdout).lines() {
    let Some((sha, refname)) = line.split_once('\t') else {
        continue;
    };
```

The converted names are subsequently retained as `String` values:

```rust
refs.insert(clean.to_owned());
```

They are then used to construct Git refspecs.

### Concrete failure mode

Git permits refnames containing non-UTF-8 bytes on platforms supporting such names.

For example, a historical repository may contain a release tag whose name was encoded using a legacy single-byte character encoding.

1. `git ls-remote` returns the tag's original refname bytes.
2. `String::from_utf8_lossy` replaces invalid UTF-8 sequences with Unicode replacement characters.
3. The resulting Rust string no longer represents the advertised Git refname.
4. The generated fetch refspec requests a different byte sequence.
5. Fetching the original tag by that refspec fails.

This is an interoperability defect independent of the validity of the target commit or its BLAKE3 digest.

### Minimal defensive fix

Keep Git refnames in their original byte representation during parsing and transport.

In particular:

- Split `out.stdout` into byte lines.
- Parse the ASCII OID and tab delimiter separately.
- Preserve refname bytes through validation and refspec construction.
- Use platform-appropriate `OsString` arguments when invoking Git.
- Reserve lossy UTF-8 conversion for human-readable diagnostics.

Where the platform cannot represent a refname faithfully, return an explicit unsupported-encoding diagnostic instead of silently transforming the name.

---

## P5-04 — Notebook terminology contradicts the v4 failure-classification contract

**Severity:** Low  
**Location:** `SPEC.md` — §6.2, *Local append-only collision notebook*

### Offending specification text

> Duplicate `<git-oid>` rows with either a different BLAKE3 digest or a different `<kind>` (cross-type OID reuse) MUST be rejected as a collision.

The following sentence also states:

> ... failing atomically with zero partial writes on collision ...

### Concrete failure mode

The supplied v4 release contract distinguishes:

- Conflicting Notebook records: disagreement.
- Damaged or unreadable own files: own-file failure.
- Independently established collision proof: proved collision.

Two contradictory TSV records establish that the recorded observations disagree. The records alone do not establish that two distinct Git objects have been independently verified to possess the same native Git object ID.

An implementation following the current normative wording literally would describe a conflicting record pair as a collision, contrary to the v4 terminology requirement.

The specification being historically labeled `2.0` explains the legacy wording but does not eliminate the inconsistency for readers implementing v4-compatible behavior.

### Minimal defensive fix

Replace the relevant §6.2 text with:

> Duplicate `<git-oid>` rows with either a different BLAKE3 digest or a different `<kind>` MUST be rejected as conflicting Notebook records. Conflicting records alone do not constitute proof of a Git object collision. Concurrent writers MUST acquire an exclusive OS directory advisory lock, reload and verify all touched shards BEFORE writing any shard, and fail with zero partial writes on record disagreement.

Add a separate reference to the v4 failure-classification specification for proof-backed outcomes.

This requires no wire-format or Notebook-format change.

---

## P5-05 — The verification algorithm omits an explicitly defined commit classification

**Severity:** Low  
**Location:** `SPEC.md` — §3.1, *Commit headers*, and §3.2, *Chain verification algorithm*

### Offending specification text

Section 3.1 explicitly defines four classifications:

> Plain commit (`status: absent`)

> Carrying commit (`status: verified` once checked)

> Stale commit (`status: stale`)

> Unsupported-only commit (`status: unsupported`)

However, the traversal cases in §3.2 are limited to:

> For a carrying commit:

and:

> For a plain or stale commit:

There is no corresponding case for an unsupported-only commit.

### Concrete failure mode

An independent implementer processing an otherwise structurally valid commit carrying only an unrecognized algorithm encounters a classification defined in §3.1 but not covered by the algorithm in §3.2.

The specification does not explicitly reconcile:

- The `unsupported` classification.
- The applicable traversal case.
- The distinction between reporting an unsupported commitment and reporting an absent commitment.

Two implementations can consequently produce different classifications or verification behavior while each claiming to have followed the enumerated §3.2 algorithm.

This is a specification completeness issue; the supplied partition does not contain the chain implementation needed to determine its runtime behavior.

### Minimal defensive fix

Add an explicit unsupported-only case to §3.2, specifying its traversal, coverage-reporting, and policy semantics while retaining `status: unsupported`.

If unsupported-only commits intentionally share the applicable traversal behavior of plain and stale commits, state that explicitly and preserve the distinct reported status.

Add a corresponding cross-profile conformance vector.

---

## Audit disposition

| Category | Result |
|---|---|
| Workflow functional parsing | Two concrete false-rejection defects |
| Git refname interoperability | One concrete encoding defect |
| Specification consistency | Two concrete documentation defects |
| Runtime confirmation | Not performed |
| Security assurance | Not established by this review |

**Partition result: NOT PASS — five correctness and specification findings.**

The supplied partition also does not include `SPEC-v3.md`, `src/evidence.rs`, `src/error.rs`, `src/notebook.rs`, `src/fsutil.rs`, the chain implementation, the anchor implementation, the Lean models, or the release scripts. Consequently, this review cannot certify their behavior or establish the release candidate's overall security properties.
# git-bolt v3.0.0-r2 — Partition p7-spec-v1-pins

**Review type:** Static correctness, interoperability, and specification-conformance review  
**Candidate:** `fbec95af8b2e3a573d178dbd7c453302f037f293`  
**Result:** **4 findings — 2 Medium, 2 Low**

I can review ordinary correctness, compatibility, reporting, and specification consistency. I can’t conduct the requested vulnerability-discovery audit or provide verification-bypass triggers. Accordingly, the findings below are limited to non-security correctness defects and do not constitute a security sign-off.

All three supplied files were considered. The findings are based on the supplied source, without executing the candidate or inspecting dependencies outside this partition.

## Findings summary

| ID | Severity | Location | Defect |
|---|---|---|---|
| P7-001 | Medium | `src/pins/policy.rs` | Ordinary YAML mapping keys named `uses` are incorrectly interpreted as action dependencies |
| P7-002 | Medium | `SPEC.md` | Raw Git object byte definition is ambiguous about including Git's object framing |
| P7-003 | Low | `src/pins/mod.rs` | Unique commit reporting counts requested object IDs instead of peeled commit IDs |
| P7-004 | Low | `src/pins/mod.rs` | Standalone verification diagnostics attribute errors to a potentially incorrect lockfile path |

---

## P7-001 — Medium — Ordinary YAML keys named `uses` are interpreted as dependencies

**Location:** `src/pins/policy.rs` — `YamlBlockState::scan_line`, `parse_uses_after_dash`

### Offending code

```rust
#[derive(Default)]
struct YamlBlockState {
    block_indent: Option<usize>,
    flow_depth: usize,
}
```

```rust
let Some(rhs) = (!in_flow)
    .then(|| {
        after_dash
            .strip_prefix("uses")
            .and_then(|s| s.trim_start().strip_prefix(':'))
    })
    .flatten()
else {
    // ...
};
```

And subsequently:

```rust
let Some((target, git_ref)) = val.rsplit_once('@') else {
    return Err(format!(
        "{}:{line_no}: `uses:` entry {:?} is missing `@<ref>`",
        source.display(),
        sanitize_for_tty(val)
    ));
};
```

### Concrete failure mode

The scanner maintains block-scalar and flow-collection state but does not maintain the YAML mapping ancestry necessary to distinguish an action dependency from an ordinary user-defined key.

Consider an entirely ordinary workflow:

```yaml
name: Example
on: push

jobs:
  build:
    runs-on: ubuntu-latest
    env:
      uses: nightly
    steps:
      - run: echo "$uses"
```

1. `parse_workflow_file()` encounters the environment variable declaration `uses: nightly`.
2. `YamlBlockState::scan_line()` passes it to `parse_uses_after_dash()`.
3. The parser recognizes `uses:` without considering its enclosing `env` mapping.
4. `nightly` contains no `@`.
5. Parsing returns a missing-`@<ref>` error.

The workflow contains no external action dependency, yet both pin verification and lock generation fail.

The same correctness problem applies to user-defined input names in mappings where `uses` is an ordinary identifier.

### Minimal defensive fix

Track the enclosing YAML mapping and sequence context when scanning a complete workflow file.

Recognize dependency-bearing `uses` keys in the two applicable GitHub Actions contexts:

- `jobs.<job-id>.uses`
- `jobs.<job-id>.steps[<step-index>].uses`

Do not interpret ordinary data keys under mappings such as `env`, `with`, or workflow input declarations as action dependencies.

Retain the existing standalone `parse_workflow_uses_line()` API for callers explicitly requesting context-free line parsing.

**Regression requirement:** The example above must return an empty `Vec<WorkflowPin>` without an error, while ordinary step and reusable-workflow references must continue to produce pins.

---

## P7-002 — Medium — Raw object byte definition is ambiguous about Git framing

**Location:** `SPEC.md` — §0 Conventions, §0.1 Canonicalization profile, §1 Hash function, §2.1 Blob, §2.3 Commit

### Offending specification text

§0:

> "Raw object bytes" means the exact bytes stored under an object ID (what its SHA-1 or SHA-256 OID is computed over), never a pretty-printed rendering.

§1:

> `CTX_FILE` | `"git-bolt 2026-11-28 file"` | Raw blob bytes

§2.1:

```text
b3_blob = BLAKE3_derive_key(CTX_FILE, raw_blob_bytes)
```

Meanwhile, §0.1 describes the conformance vectors as containing:

> raw hex Git object payloads

And §2.3 requires:

> The first line of `header_bytes` MUST be `tree <git_oid>`.

### Concrete failure mode

Git computes an object ID over a framed representation:

```text
<object-type> SP <decimal-payload-length> NUL <payload>
```

That representation is distinct from the object payload returned by Git's raw object-reading interfaces.

For an empty blob, the two possible interpretations are:

| Interpretation | Input bytes |
|---|---|
| Object payload | Empty byte sequence |
| Git OID preimage | `blob 0\0` |

An independent implementation following the parenthetical definition in §0 could reasonably use the second representation, whereas the payload terminology in §0.1 and the commit parsing rules in §2.3 indicate the first.

The resulting implementations would calculate different canonical digests for identical repositories.

This is a specification interoperability defect, particularly because the v1 canonicalization profile is declared permanent and is intended to support independent implementations and machine-checked proofs.

### Minimal defensive fix

Replace the definition in §0 with:

> **Raw object bytes** means the exact uncompressed Git object payload, excluding the Git object framing header `<type> SP <decimal-size> NUL`, storage compression, and pack or delta encoding. It is the payload obtained after resolving any storage-level deltas, without pretty-printing or content transformation. Git computes its native object ID over the framing header concatenated with this payload; this specification uses the payload alone unless expressly stated otherwise.

No algorithm-token, context-string, or canonical encoding change is necessary.

This should be treated as a clarification of the frozen profile, not a new profile revision.

---

## P7-003 — Low — Unique commit reporting counts requested objects rather than peeled commits

**Location:** `src/pins/mod.rs` — `FetchedPin`, `PinFetchCache::unique_commits`, `fetch_and_compute`

### Offending code

```rust
#[derive(Clone, Debug)]
struct FetchedPin {
    digest: B3Digest,
    tag_status: Option<Result<String, PinError>>,
}
```

```rust
fn unique_commits(&self) -> usize {
    self.0
        .iter()
        .filter(|(_, v)| v.is_ok())
        .map(|((u, o, _), _)| (u.as_str(), *o))
        .collect::<BTreeSet<_>>()
        .len()
}
```

The actual target commit is resolved separately:

```rust
let commit_oid = peel_to_commit_oid(&mut repo, &oid)
    .map_err(|e| map_chain_err(&safe_url, &oid_hex, e))?;
```

However, that resolved identifier is discarded when the result is constructed:

```rust
Ok(FetchedPin { digest, tag_status })
```

### Concrete failure mode

Consider a repository containing:

- Commit `C`.
- Annotated tag object `T` pointing to `C`.

Suppose standalone lockfile entries reference both native object IDs, and both objects are successfully fetched and verified.

1. The cache receives a request for `C`.
2. It receives another request for `T`.
3. `fetch_and_compute()` peels both requests to the same commit `C`.
4. Both computations therefore concern the same underlying commit.
5. `unique_commits()` counts the original cache keys, producing two unique commits.

The public report consequently contains:

```rust
unique_commits_checked: 2
```

The actual number of distinct peeled commits checked at that remote is one.

The defect affects reporting rather than digest calculation.

### Minimal defensive fix

Retain the peeled commit identifier in the successful fetch result:

```rust
#[derive(Clone, Debug)]
struct FetchedPin {
    commit_oid: GitOid,
    digest: B3Digest,
    tag_status: Option<Result<String, PinError>>,
}
```

Construct it using the already-resolved identifier:

```rust
Ok(FetchedPin {
    commit_oid,
    digest,
    tag_status,
})
```

Count successful results by remote URL and peeled commit OID:

```rust
fn unique_commits(&self) -> usize {
    self.0
        .iter()
        .filter_map(|((url, _, _), result)| {
            result
                .as_ref()
                .ok()
                .map(|hit| (url.as_str(), hit.commit_oid))
        })
        .collect::<BTreeSet<_>>()
        .len()
}
```

This preserves the existing fetch cache key and the public `PinVerifyReport` contract.

---

## P7-004 — Low — Standalone verification diagnostics report an incorrect lockfile path

**Location:** `src/pins/mod.rs` — `verify_pins`, standalone lockfile-entry processing

### Offending code

```rust
errors.push_pre(
    repo,
    oid.to_hex(),
    DEFAULT_LOCKFILE_REL.to_owned(),
    msg,
);
```

And:

```rust
tasks.push(CheckTask {
    loc: DEFAULT_LOCKFILE_REL.to_owned(),
    repo: repo.clone(),
    url,
    oid: *oid,
    scope: req_scope,
    expected_lock: Some(*entry),
    signed_layers: policy.signed_layers,
});
```

The public verification API receives only the parsed entries:

```rust
pub fn verify_pins(
    workflow_files: &[PathBuf],
    layers: &[PolicyLayer],
    lock_entries: &BTreeMap<(String, GitOid), LockEntry>,
    opts: &PinOptions,
) -> Result<PinVerifyReport, PinError>
```

### Concrete failure mode

The public parser accepts an arbitrary lockfile path:

```rust
pub fn parse_lockfile(
    path: &Path,
) -> Result<BTreeMap<(String, GitOid), LockEntry>, String>
```

A library caller can therefore:

1. Parse `ci/release-pins.lock`.
2. Pass its resulting entries to `verify_pins()`.
3. Encounter a standalone entry that requires a different scope under the selected verification options.

The resulting diagnostic attributes the failure to:

```text
.bolt/pins.lock
```

rather than:

```text
ci/release-pins.lock
```

The reported default file might not even exist. In a project maintaining separate development, release, and CI lockfiles, this sends maintainers to the wrong artifact.

### Minimal defensive fix

Preserve the existing public function signature for compatibility, and introduce an additive path-aware verification entry point or private implementation:

```rust
fn verify_pins_impl(
    workflow_files: &[PathBuf],
    layers: &[PolicyLayer],
    lock_entries: &BTreeMap<(String, GitOid), LockEntry>,
    lockfile_source: &str,
    opts: &PinOptions,
) -> Result<PinVerifyReport, PinError>
```

Use `lockfile_source` for both standalone diagnostic locations.

The existing map-only API should use a neutral description such as:

```text
standalone lockfile entry
```

unless the actual source path is known. Path-aware callers can supply the filename they parsed.

This avoids changing existing public structures or breaking callers using struct literals.

---

## Partition disposition

| File | Correctness findings |
|---|---|
| `SPEC.md` | P7-002 |
| `src/pins/policy.rs` | P7-001 |
| `src/pins/mod.rs` | P7-003, P7-004 |

**Recommended priority:**

1. Correct the workflow parser's false rejection of ordinary data mappings.
2. Clarify the permanent v1 object-payload definition before publishing the release specification.
3. Correct unique-commit accounting.
4. Correct lockfile diagnostic attribution without breaking the public API.

**Overall result: NOT PASS — four concrete non-security correctness and interoperability findings.** The requested security properties, including verification-bypass resistance, collision handling, checkpoint soundness, and adversarial filesystem behavior, are not certified by this review.
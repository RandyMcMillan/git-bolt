# Audit — `p7-spec-v1-pins`

**Release candidate:** `git-bolt v3.0.0`  
**Commit:** `ba0bdf954c45822f3ceea865d827a54f192890e6`  
**Review method:** Static review of the three supplied files.

I can review ordinary correctness, reliability, backward compatibility, and specification conformance. I can’t conduct targeted vulnerability discovery or develop verification-bypass triggers. Accordingly, the findings below are limited to functional defects and specification discrepancies, not a security certification of the release.

## Summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P7-01 | Medium | `src/pins/mod.rs` — `lock_pins` | Standalone lockfile entries are incorrectly pruned |
| P7-02 | Medium | `src/pins/policy.rs` — `flow_depth_delta` | Valid YAML containing ordinary apostrophes can cause subsequent workflow steps to be rejected |
| P7-03 | Medium | `src/pins/mod.rs` — `ls_remote_matching_refs` | Lossy UTF-8 conversion prevents fetching valid non-UTF-8 Git refnames |
| P7-04 | Low | `SPEC.md` — §5.1 | Duplicate gitlink assertion behavior contradicts the canonicalization description |
| P7-05 | Low | `SPEC.md` — §5.1 | Wildcard description of stripped Signet headers contradicts the exact canonicalization rules |

## Findings

### P7-01 — Medium — Standalone lockfile entries are incorrectly pruned

**Location:** `src/pins/mod.rs`, `lock_pins`

```rust
let mut workflow_repos: BTreeSet<String> = BTreeSet::new();
```

```rust
workflow_repos.insert(pin.repo.clone());
```

```rust
// Preserve standalone lockfile entries for repositories not referenced by any workflow file.
for (k, &v) in &existing {
    if !workflow_repos.contains(&k.0) {
        desired.entry(k.clone()).or_insert(v);
    }
}
```

**Specification requirement:** `SPEC.md` §6.3:

> MUST preserve standalone entries (entries whose `(repo-spec, git-oid)` is not referenced by any scanned workflow)

The specification defines standalone status by the complete **repository/OID pair**. The implementation determines it using only the repository.

**Concrete failure mode:**

1. A repository maintains two dependency records for different revisions of the same upstream project.
2. One revision is referenced by a workflow; the other is maintained independently.
3. `git bolt lock` processes the workflow revision and inserts the repository name into `workflow_repos`.
4. The preservation loop excludes the independent revision because its repository name is present.
5. The independently maintained record is counted as pruned and removed from the rewritten lockfile.

This is a reproducible data-retention regression under ordinary dependency maintenance.

**Minimal defensive fix:**

Track complete workflow keys rather than repository names:

```rust
let mut workflow_keys: BTreeSet<(String, GitOid)> = BTreeSet::new();
```

After extracting a valid OID:

```rust
workflow_keys.insert((pin.repo.clone(), oid));
```

Preserve entries using the complete key:

```rust
for (k, &v) in &existing {
    if !workflow_keys.contains(k) {
        desired.entry(k.clone()).or_insert(v);
    }
}
```

Update the function documentation, which currently explicitly describes repository-level pruning contrary to §6.3.

If automatic pruning of obsolete workflow revisions is desired, the lockfile needs an explicit provenance mechanism or a separate pruning operation. The existing format cannot distinguish a previously referenced revision from an independently maintained one.

---

### P7-02 — Medium — Valid YAML containing ordinary apostrophes can cause subsequent workflow steps to be rejected

**Location:** `src/pins/policy.rs`, `flow_depth_delta`, with related behavior in `scan_yaml_quoted` and `YamlBlockState::scan_line`

```rust
match bytes[i] {
    b'\'' | b'"' => {
        let (end, closed, _) = scan_yaml_quoted(bytes, i);
        if !closed {
            break;
        }
        i = end + 1;
    }
```

The scanner treats every ASCII apostrophe or quotation mark encountered during depth calculation as the beginning of a quoted YAML scalar.

YAML permits apostrophes within plain scalars. Such apostrophes do not necessarily introduce quoted strings.

**Concrete failure mode:**

Consider an ordinary workflow containing:

```yaml
env: { MESSAGE: It's ready }

steps:
  - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

1. `line_opens_flow` recognizes the flow mapping in the `env` line.
2. `flow_depth_delta` counts its opening `{`.
3. The apostrophe in `It's` is incorrectly interpreted as a quote opener.
4. `scan_yaml_quoted` reports an unclosed quote.
5. The depth scanner breaks before accounting for the closing `}`.
6. `YamlBlockState.flow_depth` remains nonzero.
7. The subsequent ordinary block-style `uses:` entry is incorrectly classified as part of a flow collection and rejected.

The workflow uses valid plain-scalar YAML syntax and a conventional block-style dependency declaration.

**Minimal defensive fix:**

Make quote recognition dependent on YAML token position rather than the presence of a quote byte alone.

In particular, distinguish:

- Beginning a quoted scalar.
- Continuing an existing plain scalar.
- Reading quoted-scalar contents.

Use the same lexical rules in:

- `strip_yaml_comment_outside_quotes`
- `contains_flow_uses_key`
- `flow_depth_delta`

Avoid maintaining three independent interpretations of quotation boundaries.

**Regression test:** A workflow containing the example above should produce exactly one parsed `WorkflowPin`, with the expected repository and OID.

---

### P7-03 — Medium — Lossy UTF-8 conversion prevents fetching valid non-UTF-8 Git refnames

**Location:** `src/pins/mod.rs`, `ls_remote_matching_refs`

```rust
for line in String::from_utf8_lossy(&out.stdout).lines() {
    let Some((sha, refname)) = line.split_once('\t') else {
        continue;
    };
```

The resulting refname is subsequently converted into a fetch refspec:

```rust
let specs: Vec<String> =
    tag_refs.iter().map(|tr| format!("+{tr}:{tr}")).collect();
```

**Concrete failure mode:**

1. A Unix-hosted Git repository contains a legitimate historical tag whose name uses a legacy character encoding rather than UTF-8.
2. `git ls-remote` returns the tag name as its original bytes.
3. `String::from_utf8_lossy` replaces invalid UTF-8 sequences with Unicode replacement characters.
4. The generated fetch refspec no longer contains the original Git refname.
5. Fetching the selected tag can fail even though the advertised tag exists.

This is a representational compatibility defect. Git refnames are not universally required to contain valid UTF-8.

**Minimal defensive fix:**

Parse the `ls-remote` output as bytes:

- Split records on `b'\n'`.
- Split fields on `b'\t'`.
- Compare the advertised OID against `oid_hex.as_bytes()`.
- Preserve refname bytes throughout selection and refspec construction.
- On Unix, pass the resulting refspec through `OsString` using the platform's byte-preserving conversion.

Where a platform cannot represent a particular refname, return an explicit unsupported-encoding error rather than silently modifying the name.

Lossy conversion remains appropriate for sanitized human-readable diagnostics, but not for constructing operational Git arguments.

---

### P7-04 — Low — Duplicate gitlink assertion behavior contradicts the canonicalization description

**Location:** `SPEC.md`, §3.1 and §5.1

Section 3.1 permits duplicate assertions provided they do not conflict:

> conflicting duplicate entries for the same `<sub_oid>` MUST be rejected

Section 5.1 states:

> Adding or removing a `bolt-gitlink` header **does** change `b3_tree` and `b3_commit` because it changes the submodule entry's canonical encoding (§2.2).

The latter statement is too broad.

**Concrete failure mode:**

1. A carrying commit has a valid gitlink assertion for a submodule.
2. An identical second assertion is present.
3. The two assertions produce the same effective submodule mapping.
4. Section 2.2 selects the same `0x02 || sub_b3` canonical encoding.
5. Section 2.3 strips both assertion headers.
6. The canonical tree and commit bytes remain unchanged when one identical duplicate is removed.

The unconditional claim in §5.1 therefore disagrees with the canonical object model.

**Minimal defensive fix:**

Replace the unconditional statement with:

> Adding, removing, or modifying a `bolt-gitlink` assertion changes the canonical tree and commit encodings when it changes the effective gitlink assertion map for a referenced submodule OID. Adding or removing an identical duplicate assertion does not change that map. Conflicting duplicate assertions are malformed.

This is a documentation correction only; it does not require changing the frozen H1 encoding.

---

### P7-05 — Low — Wildcard description of stripped Signet headers contradicts the exact canonicalization rules

**Location:** `SPEC.md`, §2.3 and §5.1

Section 2.3 specifies the exact Signet header names removed during canonicalization:

> `signet-tree ` and `signet-parent `

Section 5.1 subsequently states:

> Adding or removing `bolt-tree`, `bolt-parent`, or `signet-*` headers never changes `b3_commit`.

The wildcard `signet-*` describes a larger set of header names than the normative stripping list.

**Concrete failure mode:**

A conforming implementation following §2.3 preserves an unrelated custom header such as:

```text
signet-note example
```

An independent implementation interpreting §5.1 literally might strip it.

The implementations would consequently produce different canonical commit bytes for the same raw commit.

This matters for interoperability because the specification describes H1 as stable and permanent.

**Minimal defensive fix:**

Replace:

> Adding or removing `bolt-tree`, `bolt-parent`, or `signet-*` headers never changes `b3_commit`.

With:

> Adding or removing the specifically stripped `bolt-tree`, `bolt-parent`, `signet-tree`, or `signet-parent` headers does not change the canonical commit encoding, provided the resulting commit remains otherwise valid and its effective tree and parent digests are unchanged.

Do not broaden the actual canonicalization algorithm to strip arbitrary `signet-*` headers.

---

## Recommended regression coverage

| Test | Expected result |
|---|---|
| `lock_preserves_standalone_oid_in_workflow_repo` | Independently maintained same-repository OID remains present |
| `lock_check_preserves_standalone_oid_in_workflow_repo` | Check-only mode reports no unintended pruning |
| `workflow_plain_apostrophe_does_not_poison_flow_depth` | Subsequent valid block-style `uses:` parses successfully |
| `remote_refname_round_trips_non_utf8_unix` | Refname bytes survive discovery and fetch argument construction |
| `h1_identical_gitlink_duplicate_is_digest_neutral` | Removing an identical duplicate preserves canonical bytes |
| `h1_preserves_unknown_signet_header` | Unlisted Signet header remains in canonical bytes |

## Review limitations

The supplied partition does not include `SPEC-v3.md`, the H1/H3 canonicalization implementations, anchor verification implementation, Notebook implementation, checkpoint implementation, CLI exit-code dispatch, or Lean proofs. Their behavior cannot be established from these three files alone.

No compilation, Git integration testing, or cross-platform execution was performed.

**Functional audit disposition: NOT PASS — five concrete correctness, compatibility, or specification findings.** The standalone-entry retention discrepancy should be resolved before release because ordinary lockfile maintenance can remove records that §6.3 explicitly requires preserving.
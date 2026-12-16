# Round 2 Audit — `p1-v3-spec-links-parse-stamp`

**Candidate:** `fbec95af8b2e3a573d178dbd7c453302f037f293`  
**Release:** `v3.0.0-r2`  
**Review method:** Static review of the eight supplied files.

I can review ordinary correctness, specification consistency, and diagnostic behavior. I can’t conduct vulnerability discovery targeting verification bypasses, collision-handling weaknesses, or other exploitable security-boundary failures.

The following findings concern diagnostic conformance and API semantics. They are not findings of exploitable vulnerabilities.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P1-001 | Low | `src/chain/links.rs` | Conflicting-observation diagnostics omit available observation roles |
| P1-002 | Low | `src/chain/stamp.rs` | Submodule disagreement diagnostics omit both measured and expected values |
| P1-003 | Low | `src/chain/parse.rs` | Combined parser changes historical classification based on v3-only unsupported algorithms |

---

## P1-001 — Conflicting-observation diagnostics omit available observation roles

**Severity:** Low  
**Location:** `src/chain/links.rs`, `record<K: Ord>`

### Offending code

```rust
if prior.digest != claim.digest {
    return Err(ChainError::mismatch(format!(
        "conflicting bolt-links observations for {} {}: {} on {} vs {} on {}",
        id.format().as_str(),
        id.to_hex(),
        prior.digest.to_hex(),
        prior.carrier.to_hex(),
        claim.digest.to_hex(),
        claim.carrier.to_hex()
    )));
}
```

### Concrete failure mode

`SPEC-v3.md` §5 requires:

> Same key, different digests | Contradiction, even on an otherwise old record. Report both sources.

The diagnostic identifies the carrier commits and digest values but omits the observation roles, despite that information already being retained in `Claim`:

```rust
struct Claim {
    carrier: GitOid,
    role: ClaimRole,
    digest: H3Digest,
}
```

This becomes particularly unhelpful when two disagreeing observations originate from the same carrier. Both displayed source identifiers are then identical, and the diagnostic does not distinguish the originating fields.

The implementation already provides a `ClaimRole::as_str()` method suitable for this purpose.

### Minimal defensive fix

Include each observation's role in the existing diagnostic:

```rust
return Err(ChainError::mismatch(format!(
    "conflicting bolt-links observations for {} {}: \
     {}={} on {} vs {}={} on {}",
    id.format().as_str(),
    id.to_hex(),
    prior.role.as_str(),
    prior.digest.to_hex(),
    prior.carrier.to_hex(),
    claim.role.as_str(),
    claim.digest.to_hex(),
    claim.carrier.to_hex()
)));
```

This requires no change to digest calculation, evidence comparison, or serialized state.

---

## P1-002 — Submodule disagreement diagnostics omit both measured and expected values

**Severity:** Low  
**Location:** `src/chain/stamp.rs`, `stamp_commit_in_cache`

### Offending code

```rust
if actual != expected {
    return Err(ChainError::mismatch(format!(
        "submodule {} disagrees with bolt-links",
        id.to_hex()
    )));
}
```

### Concrete failure mode

When stamping encounters a disagreement between an existing submodule assertion and the independently obtained submodule measurement, the resulting error identifies the submodule but omits:

- The carrier commit containing the assertion.
- The asserted H3 digest.
- The independently computed H3 digest.

Consequently, a user investigating an ordinary failed regeneration cannot determine the two compared values from the diagnostic.

This is inconsistent with the more informative diagnostic already implemented in `Claim::check`:

```rust
"bolt-links {} mismatch for {} {}: header {} on {}, computed {} ..."
```

It also falls short of the source-reporting intent of `SPEC-v3.md` §5.

### Minimal defensive fix

Use the information already available at the comparison site:

```rust
if actual != expected {
    return Err(ChainError::mismatch(format!(
        "bolt-links g mismatch for {} {}: \
         header {} on {}, computed {}",
        id.format().as_str(),
        id.to_hex(),
        expected.to_hex(),
        oid.to_hex(),
        actual.to_hex()
    )));
}
```

Alternatively, factor the common measurement-disagreement formatting into one internal helper shared with `Claim::check`.

---

## P1-003 — Combined parser changes historical classification based on v3-only unsupported algorithms

**Severity:** Low  
**Location:** `src/chain/parse.rs`, `parse_commit_detailed`, `classify_parsed_commit`

### Offending code

The combined parser collects unknown algorithms from both header families into the same collection:

```rust
let result = if view == ParseView::Both && line.starts_with(b"bolt-links") {
    links::parse_line(
        line,
        continued,
        &mut records,
        &mut st.unknown_algos
    )
} else {
    parse_bolt_header_line(line, continued, fmt, &mut st)
};
```

That combined collection subsequently participates in legacy classification:

```rust
let unknown_algorithms: Vec<String> =
    std::mem::take(&mut st.unknown_algos)
        .into_iter()
        .collect();

match classify_parsed_commit(
    tree_parents,
    first_bolt_err,
    st,
    !unknown_algorithms.is_empty()
) {
```

Specifically:

```rust
None if st.parent_claims.is_empty() && st.gitlinks.is_empty() => {
    if has_unknown_algos {
        CommitClassOid::Unsupported
    } else {
        CommitClassOid::Plain
    }
}
```

### Concrete failure mode

Consider an otherwise ordinary commit containing an unsupported future `bolt-links` algorithm and no legacy overlay headers.

The two public parsing interfaces yield different classifications for the same commit:

| Interface | Resulting `CommitClassOid` |
|---|---|
| `parse_commit_oid` | `Plain` |
| `parse_commit_links_oid(...).0` | `Unsupported` |

The difference arises solely from the inclusion of the newer header family in the combined parser's unknown-algorithm collection.

This is an API-semantics inconsistency because `parse_commit_links_oid` describes its first returned object as retaining the historical positional H1 fields:

```rust
/// Validate both families in one pass. The first result retains the legacy
/// positional H1 fields; the second contains all named H3 records.
```

The behavior may be intentional if `class` is supposed to represent aggregate support status rather than historical classification. However, that distinction is currently implicit, and callers cannot derive which header family produced `Unsupported` from the classification alone.

### Minimal defensive fix

Separate algorithm discovery by header family during parsing, while retaining a combined collection for public reporting.

Conceptually:

```rust
let mut unknown_links_algos = BTreeSet::new();
```

Collect unsupported link tokens separately:

```rust
links::parse_line(
    line,
    continued,
    &mut records,
    &mut unknown_links_algos,
)
```

Capture the historical classification input before combining diagnostic collections:

```rust
let has_unknown_legacy_algos = !st.unknown_algos.is_empty();

let mut unknown = std::mem::take(&mut st.unknown_algos);
unknown.extend(unknown_links_algos);

let unknown_algorithms: Vec<String> =
    unknown.into_iter().collect();
```

Then supply `has_unknown_legacy_algos` to `classify_parsed_commit`.

If aggregate classification is intentional, the smaller alternative is to document that contract explicitly and distinguish aggregate classification from historical classification in the public API documentation.

---

## File coverage

| File | Review scope | Result |
|---|---|---|
| `SPEC-v3.md` | Internal terminology, encoding arithmetic, diagnostic requirements | Reference for findings |
| `lean/GitBolt/Links.lean` | Stated theorem scope and mathematical consistency | No concrete non-security defect identified |
| `src/hex.rs` | Hexadecimal codecs and documented public API behavior | No concrete non-security defect identified |
| `src/canonical.rs` | Encoding structure, header iteration, and compatibility API shape | No concrete non-security defect identified |
| `src/chain/mod.rs` | Public exports and compatibility type conversions | No concrete non-security defect identified |
| `src/chain/parse.rs` | Parser classification and public API consistency | P1-003 |
| `src/chain/links.rs` | Record formatting and diagnostic behavior | P1-001 |
| `src/chain/stamp.rs` | Writer diagnostics and API behavior | P1-002 |

## Review limitations

The supplied partition does not include several implementations necessary to establish end-to-end correctness, including:

- `src/chain/cache.rs`
- `src/chain/hash.rs`
- `src/chain/verify.rs`
- Persistent checkpoint and Notebook implementations.
- Git object-store and subprocess implementations.
- Signing and re-signing implementations.
- CLI exit-code mapping.
- The historical `SPEC.md` and executable conformance vectors.

No compilation, Lean elaboration, runtime tests, or independent candidate-commit verification were performed.

**Disposition: Three low-severity diagnostic/API findings. No release-wide or security-conformance PASS is established by this review.**
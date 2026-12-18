# git-bolt v4.0.0 — Partition p3-hooks-anchor

**Candidate:** `6c85a5099f9cab2e9dafd2b8fd2aa4f753214387`  
**Review method:** Static inspection of the six supplied source files.

I can review ordinary functional correctness, compatibility, and diagnostic accuracy in the supplied code. I can’t conduct targeted vulnerability discovery or provide procedures for defeating the verification, evidence, collision-proof, or signing mechanisms.

The following findings are limited to non-security correctness issues. I have not executed the candidate or independently checked the repository, release identifier, or omitted specification files.

## Findings summary

| ID | Severity | File | Finding |
|---|---|---|---|
| P3-001 | Medium | `src/anchor.rs` | Valid non-UTF-8 annotated tag names are rejected during anchor parsing |
| P3-002 | Low | `src/hooks/inspect.rs` | `fsck` can incorrectly report that no BLAKE3 commitments were verified |
| P3-003 | Low | `src/error.rs` | Public error aggregation API panics on an empty collection |

---

## P3-001 — Medium — Non-UTF-8 annotated tag names are rejected

**Location:** `src/anchor.rs` — `parse_anchor_tag_object`, `ParsedAnchorTag`

```rust
pub struct ParsedAnchorTag {
    pub inner_name: String,
    pub tree_digest: Option<B3Digest>,
    pub commit_digest: Option<B3Digest>,
}
```

```rust
let name = std::str::from_utf8(name_bytes)
    .map_err(|_| "malformed tag object: `tag ` header is not valid UTF-8".to_string())?;
```

**Concrete failure mode**

Git refnames and annotated tag names are not universally restricted to UTF-8. This partition explicitly accommodates that fact elsewhere:

```rust
// Git refnames are byte strings; decode lossily if non-UTF-8 so valid
// non-UTF-8 refnames cannot abort transactions while ASCII hex OIDs
// remain strictly validated.
```

However:

1. A repository contains an annotated tag whose name contains a valid Git refname byte sequence that is not UTF-8.
2. The tag contains otherwise well-formed anchor trailers.
3. `parse_anchor_tag_object` encounters the `tag ` header.
4. The UTF-8 conversion fails before the anchor trailers can be processed.

Consequently, a Git-valid annotated tag cannot be processed through this API, even though the parser already supports non-UTF-8 bytes elsewhere in the same tag object.

This is a compatibility limitation. Whether it additionally violates a normative git-bolt requirement depends on the omitted specification.

**Minimal defensive fix**

Keep the parsed tag name as bytes internally:

```rust
pub struct ParsedAnchorTag {
    pub inner_name: Vec<u8>,
    pub tree_digest: Option<B3Digest>,
    pub commit_digest: Option<B3Digest>,
}
```

Parse without imposing UTF-8:

```rust
if name_bytes.is_empty() {
    return Err("malformed tag object: empty `tag ` header".into());
}

inner_name = Some(name_bytes.to_vec());
```

Preserve the original refname bytes through the relevant internal interfaces and perform name comparisons using those bytes. Restrict lossy UTF-8 conversion to sanitized diagnostic output.

If the public `ParsedAnchorTag` representation must remain unchanged, introduce a separate internal byte-oriented representation.

**Regression coverage**

- UTF-8 annotated tag name.
- Non-UTF-8 annotated tag name.
- Non-UTF-8 tagger with an ASCII tag name.
- Empty and duplicate tag headers.
- Both SHA-1 and SHA-256 repositories.

---

## P3-002 — Low — `fsck` can incorrectly report that no BLAKE3 commitments were verified

**Location:** `src/hooks/inspect.rs` — `fsck_repo`

```rust
let carrying_commits = session.verified_carrying_commits();
if carrying_commits == 0 {
    Ok(format!(
        "git-bolt fsck: {checked} ref(s) checked \
         (0 carrying tips, 0 carrying commits — \
         no BLAKE3 commitments verified)."
    ))
}
```

**Concrete failure mode**

The reporting logic equates the number of verified header-carrying commits with the existence of any verified BLAKE3 commitment.

Those are different measurements in a system supporting zero-mutation anchor tags.

1. A repository has an ordinary, entirely plain commit history.
2. An annotated release tag carries a valid `Bolt-Tree:` anchor.
3. `verify_single_ref_located` computes and compares the anchored tree digest:

   ```rust
   if let Some(exp_tree) = tree_pin {
       let actual_tree = session.anchored_tree(repo, ctx, &commit_oid)
           .map_err(|e| {
               (BoltError::from(e).prefix(format_args!("ref {safe_ref}")), commit_oid)
           })?;
       if actual_tree != exp_tree {
           // ...
       }
   }
   ```

4. The comparison succeeds, but the history still contains no header-carrying commits.
5. If `verified_carrying_commits()` counts carrying commits as its name indicates, `fsck_repo` reports that no BLAKE3 commitments were verified.

The final sentence contradicts the successful external anchor comparison.

**Minimal defensive fix**

Remove the unsupported inference and report only the measurements actually collected:

```rust
if carrying_commits == 0 {
    Ok(format!(
        "git-bolt fsck: {checked} ref(s) checked \
         (0 carrying tips, 0 carrying commits)."
    ))
}
```

Alternatively, explicitly maintain separate counts for:

- Header-carrying commits.
- Verified refname pins.
- Verified tree anchors.
- Verified commit anchors.

Only print the broader statement when all applicable counters are zero.

**Regression coverage**

Exercise `fsck` on:

- Plain history without anchors.
- Plain history with a valid tree anchor.
- Plain history with a valid commit anchor.
- Mixed plain and carrying history.

Assert that successful external anchor verification is not described as the absence of all BLAKE3 commitments.

---

## P3-003 — Low — Public error aggregation API panics on an empty collection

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

The method documents a nonempty-input precondition:

```rust
/// first line that is not its own. `found` holds at least one.
```

However, its public Rust signature accepts an empty vector.

An ordinary library consumer collecting results from an iterator can produce an empty error collection when every operation succeeds. Passing that collection to `BoltError::join` causes an indexing panic rather than returning a typed result.

The supplied code does not establish that any production CLI call site passes an empty vector, so this is a library API robustness defect rather than a demonstrated CLI failure.

**Minimal defensive fix**

Represent the nonempty precondition in the function signature:

```rust
pub fn join(
    first: Self,
    remaining: impl IntoIterator<Item = Self>,
) -> Self {
    let mut found: Vec<Self> = std::iter::once(first)
        .chain(remaining)
        .collect();

    found.sort_by(|a, b| {
        b.kind.rank()
            .cmp(&a.kind.rank())
            .then_with(|| a.message.cmp(&b.message))
    });
    found.dedup();

    // Existing aggregation logic.
    // ...
}
```

Alternatively, provide a checked aggregation API returning `Option<BoltError>`:

```rust
pub fn try_join(found: Vec<Self>) -> Option<Self> {
    if found.is_empty() {
        None
    } else {
        Some(Self::join(found))
    }
}
```

The second option permits an additive API change while retaining the existing method.

Do not manufacture a policy error for an empty collection: the absence of findings is not itself a policy failure.

**Regression coverage**

Test empty, singleton, duplicate, and mixed-kind collections, including the existing severity-ordering expectations.

---

## Review disposition

The supplied partition contains **one compatibility finding and two lower-severity correctness or robustness findings** within the review scope above.

Several dependencies required for an end-to-end conformance determination were not included, notably:

- `src/chain.rs` and its subordinate modules.
- `src/evidence.rs`.
- `src/git.rs`.
- `src/notebook.rs`.
- `src/hooks/doctor.rs`.
- The cache implementation.
- `SPEC.md` and `SPEC-v3.md`.
- The Lean specifications.
- The installer and release workflow.

Accordingly, this is **not a security certification, a release-readiness determination, or a partition-wide PASS**.
# git-bolt v4.1.0 — Partition p3-index-spec-and-tests

**Candidate:** `26db2fb7a6dec033256366b254aa72f2d14aead4`  
**Review method:** Static review of the three supplied files. No compilation or runtime testing was performed.

I can review specification consistency, functional correctness, test reliability, and regression-control methodology. I can’t conduct targeted vulnerability discovery or develop verification-bypass triggers against this release candidate.

The findings below are limited to concrete documentation and test-harness correctness issues. They do not establish defects in the production verifier.

## Summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P3-01 | Medium | `tools/controls.py` — `main()` | Legacy mutation controls accept unrelated test failures as successful detection |
| P3-02 | Medium | `SPEC.md` — §3.1, §3.2 | Unsupported-only commits lack a defined traversal rule |
| P3-03 | Low | `tests/index.rs` — SHA-1 remote fixture | Bare repository initialization depends on ambient object-format configuration |
| P3-04 | Low | `tests/index.rs` — incremental update assertions | Numeric JSON assertions accept incorrect larger values |
| P3-05 | Low | `tests/index.rs` — incremental shard comparison | Incremental-update oracle does not establish the complete expected shard map |
| P3-06 | Low | `SPEC.md` — §3.3, §6.4 | Index-reference exception is missing from the general hook algorithm |

---

## P3-01 — Legacy mutation controls accept unrelated test failures

**Severity:** Medium  
**Location:** `tools/controls.py`, `main()`

### Offending code

```python
cases = [(*case, None) for case in CONTROLS] + FRONTIER_CONTROLS
```

```python
if res.returncode != 100 or "failed" not in (res.stdout + res.stderr):
    print(f"FAIL: planted fault {name} exited {res.returncode} (expected 100):\n{res.stdout}\n{res.stderr}", file=sys.stderr)
    return 1
if witness and f"test {witness} ... FAILED" not in res.stdout + res.stderr:
    print(f"FAIL: control {name}: expected failure of {witness}:\n{res.stdout}\n{res.stderr}", file=sys.stderr)
    return 1
```

### Concrete failure mode

1. The clean baseline succeeds.
2. A legacy entry from `CONTROLS` is selected. Its `witness` is unconditionally `None`.
3. The mutated test suite encounters an unrelated intermittent failure, such as a temporary filesystem error.
4. Nextest returns its ordinary test-failure exit code, `100`.
5. The output contains `"failed"`.
6. The witness-specific assertion is skipped.
7. The script increments `caught` and reports the mutation as successfully detected.

Consequently, the reported mutation-detection count does not necessarily establish that the intended regression was detected.

The newer controls explicitly recognize this distinction:

```python
# Each new control has a specific runtime witness. Require that test to
# fail, not an unrelated failure, compilation error, or empty selection.
```

But that requirement is not applied to the original control collection.

### Minimal defensive fix

Give every legacy control at least one explicit expected test witness. Use the same witness-selection and failure-attribution machinery for both collections.

Remove the implicit `None` conversion:

```python
cases = CONTROLS + FRONTIER_CONTROLS
```

Require all entries to have a witness:

```python
if not witness:
    print(f"FAIL: control {name} has no runtime witness", file=sys.stderr)
    return 1
```

Prefer structured test-result parsing over human-readable output matching where supported by the pinned nextest version.

---

## P3-02 — Unsupported-only commits lack a defined traversal rule

**Severity:** Medium  
**Location:** `SPEC.md`, §3.1 “Commit headers” and §3.2 “Chain verification algorithm”

### Offending text

Section 3.1 defines:

> Unsupported-only commit (`status: unsupported`): contains no `blake3` v1 headers, and one or more `bolt-tree`, `bolt-parent`, or `bolt-gitlink` headers whose algorithm token is valid ASCII graphic text other than `blake3` [...]

Section 3.2 subsequently specifies only:

> For a carrying commit:

and:

> For a plain or stale commit: read its tree object to report legacy gitlink submodule coverage, and unless stopped at a permitted shallow graft, enqueue all `parent` commits [...]

### Concrete failure mode

1. An implementation encounters a structurally valid commit containing only a future algorithm's overlay headers.
2. Under §3.1, the commit is classified as `unsupported`.
3. It is not `plain`, because it contains overlay headers.
4. It is not `stale`, because it has no recognized `blake3` tree commitment.
5. It is not a recognized carrying commit.
6. Neither traversal branch in §3.2 applies.

An independent implementation following the specification therefore lacks a complete definition of the chain-verification operation for a recognized status.

This is a normative completeness problem, independent of how the current Rust implementation handles the case.

### Minimal defensive fix

Explicitly include unsupported-only commits in the non-carrying traversal rule, assuming that is the intended compatibility behavior:

> For a plain, stale, or unsupported-only commit: read its tree object to report legacy gitlink submodule coverage, and unless stopped at a permitted shallow graft, enqueue all `parent` commits to check whether any carrying commits exist deeper in history. Unsupported-only commits retain `status: unsupported`; their unrecognized overlay claims are not interpreted as supported commitments.

Specify separately whether strict policy accepts or rejects the resulting `unsupported` status.

---

## P3-03 — SHA-1 remote fixture depends on ambient Git object-format configuration

**Severity:** Low  
**Location:** `tests/index.rs`, `index_fetch_untagged_commit_from_remote_and_rejects_poisoned_index()`

### Offending code

```rust
init_repo(&src, "sha1");
```

```rust
let init_bare = git_raw(
    dir.path(),
    &["init", "--bare", "-q", bare.to_str().unwrap()],
    &[],
);
```

Later:

```rust
init_repo(&client, "sha1");
```

The corresponding SHA-256 test explicitly specifies the bare repository format:

```rust
let init_b = git_raw(
    dir.path(),
    &["init", "--bare", "-q", "--object-format=sha256",
      bare256.to_str().unwrap()],
    &[],
);
```

### Concrete failure mode

1. The test runs in an environment configured to initialize SHA-256 repositories by default, for example through Git's `GIT_DEFAULT_HASH` environment variable.
2. The source repository is explicitly initialized as SHA-1.
3. The bare repository is initialized using the ambient default.
4. The test attempts to push between repositories of different native object formats.
5. Fixture setup fails before the intended index-fetch behavior is exercised.

The helper disables system and global Git configuration, but it does not remove this environment variable.

### Minimal defensive fix

Specify the object format consistently:

```rust
let init_bare = git_raw(
    dir.path(),
    &[
        "init",
        "--bare",
        "-q",
        "--object-format=sha1",
        bare.to_str().unwrap(),
    ],
    &[],
);
```

This makes the test independent of the user's default Git object format and symmetrical with the SHA-256 fixture.

---

## P3-04 — Numeric JSON assertions accept incorrect larger values

**Severity:** Low  
**Location:** `tests/index.rs`, `index_update_incremental_noop_and_lookup_in_sha1_and_sha256()` and `index_rule2_regressions_rewind_oracle_sha256_fetch_relative_remote_shallow_and_missing_local()`

### Offending code

```rust
assert!(j1.contains("\"total_h1\":4"), "{j1}");
assert!(j1.contains("\"total_h3\":4"), "{j1}");
```

```rust
assert!(j3.contains("\"new_commits\":1"), "{j3}");
assert!(j3.contains("\"shards_written\":2"), "{j3}");
assert!(j3.contains("\"total_h1\":5"), "{j3}");
```

```rust
assert!(
    j_shrink.contains("\"total_h1\":1"),
    "stale commits must be pruned: {j_shrink}"
);
```

### Concrete failure mode

Substring matching does not establish numeric equality.

For example:

| Expected value | Actual JSON | Assertion result |
|---|---|---|
| `4` | `"total_h1":40` | Pass |
| `1` | `"new_commits":12` | Pass |
| `2` | `"shards_written":20` | Pass |
| `1` | `"total_h1":100` | Pass |

The assertions are also unnecessarily sensitive to harmless JSON whitespace differences.

These tests therefore do not establish the exact counter values claimed in their descriptions.

### Minimal defensive fix

Parse the JSON using a test-only JSON parser and compare typed values:

```rust
let j3: serde_json::Value =
    serde_json::from_slice(&out3.stdout).unwrap();

assert_eq!(j3["updated"], true);
assert_eq!(j3["incremental"], true);
assert_eq!(j3["new_commits"], 1);
assert_eq!(j3["shards_written"], 2);
assert_eq!(j3["total_h1"], 5);
```

A development dependency does not change the stated sole-direct-runtime-dependency property.

Apply the same correction to the initial-build, no-op, and history-shrink counter assertions.

---

## P3-05 — Incremental-update oracle does not establish the complete expected shard map

**Severity:** Low  
**Location:** `tests/index.rs`, `index_update_incremental_noop_and_lookup_in_sha1_and_sha256()`

### Offending code

```rust
let blobs_after = ls_tree_blobs(repo, DEFAULT_INDEX_REF);
for (path, old_blob) in &blobs_before {
    if path != &h1_shard_c5 && path != &h3_shard_c5 {
        assert_eq!(
            blobs_after.get(path),
            Some(old_blob),
            "untouched shard {path} must keep identical Git blob OID"
        );
    }
}
```

The test describes its intended property as:

```rust
// 3. Add 1 new commit -> incremental update touches ONLY
// the 1 dirty h1 shard + 1 dirty h3 shard.
```

### Concrete failure mode

The loop establishes that previously existing, non-dirty paths retain their Git blob OIDs.

It does not establish:

- That the expected H1 shard was created or changed.
- That the expected H3 shard was created or changed.
- That no unexpected new shard path appeared.
- That the complete incremental shard map matches a clean rebuild of the same history.

The subsequent successful lookups establish some additional functional behavior, but do not compare the complete resulting index.

The history-shrink test already contains a stronger rebuild-equivalence oracle. The ordinary history-growth test does not.

### Minimal defensive fix

Compare the complete set of changed paths, including newly introduced and removed paths:

```rust
let changed: std::collections::BTreeSet<_> = blobs_before
    .keys()
    .chain(blobs_after.keys())
    .filter(|path| {
        blobs_before.get(*path) != blobs_after.get(*path)
    })
    .cloned()
    .collect();

let expected = std::collections::BTreeSet::from([
    h1_shard_c5.clone(),
    h3_shard_c5.clone(),
]);

assert_eq!(changed, expected);
```

Additionally, use the existing clean-rebuild oracle for ordinary history growth, not just history shrinkage:

```rust
let incremental_tree =
    git(repo, &["rev-parse", "refs/bolt/index^{tree}"])
        .trim()
        .to_owned();

let rebuilt =
    run_bolt(repo, &["index", "update", "--rebuild"]);

assert!(rebuilt.status.success());

let rebuilt_tree =
    git(repo, &["rev-parse", "refs/bolt/index^{tree}"])
        .trim()
        .to_owned();

assert_eq!(incremental_tree, rebuilt_tree);
```

This directly tests the incremental consistency property stated in §6.4.

---

## P3-06 — Index-reference exception is absent from the general hook algorithm

**Severity:** Low  
**Location:** `SPEC.md`, §3.3 “`reference-transaction` hook and `bolt.missing` policy” and §6.4 rule 5

### Offending text

Section 3.3 states:

> For each update whose target changes to a non-zero object ID:

It subsequently requires:

> Run chain verification (§3.2) with `allow_shallow = true`.

Its local-reference classification also states:

> No other refs are local/operational.

Section 6.4 rule 5 states:

> `refs/bolt/index` (and `refs/remotes/*/bolt/index`) is skipped by `reference-transaction`, `fsck`, `coverage`, and `scan` so maintaining or fetching an index never breaks user branch policies.

### Concrete failure mode

An implementation applying the §3.3 algorithm literally processes every non-zero object-ID update, including updates to the index reference.

An implementation applying §6.4 rule 5 omits those references from ordinary hook processing.

The two sections therefore prescribe different processing for the same class of reference updates without explicitly stating the precedence relationship.

The supplied integration test indicates the intended behavior:

```rust
assert!(
    upd.status.success(),
    "index update under bolt.missing=error failed: {}",
    String::from_utf8_lossy(&upd.stderr)
);
```

### Minimal defensive fix

Amend the introductory sentence of §3.3:

> For each update whose target changes to a non-zero object ID, except index references explicitly excluded by §6.4 rule 5:

Also cross-reference the exception from the local/operational-reference classification:

> Index references excluded under §6.4 rule 5 are outside this classification rather than members of the local/operational class.

This resolves the normative inconsistency without changing the stated intended behavior.

---

## Review coverage and limitations

| Supplied file | Review performed |
|---|---|
| `SPEC.md` | Normative consistency, status definitions, traversal completeness, compatibility descriptions, and index-reference rules |
| `tests/index.rs` | Fixture determinism, assertion correctness, JSON comparisons, incremental-build oracles, and SHA-1/SHA-256 test consistency |
| `tools/controls.py` | Mutation-runner control flow, witness attribution, baseline handling, and result classification |

The production implementation files, Lean sources, `SPEC-v3.md`, installer, and release workflow were not supplied in this partition. Their runtime correctness and conformance cannot be established from the specification, integration tests, or mutation-pattern strings alone.

**Disposition:** Six specification or test-harness findings: two Medium and four Low. No production-verifier security conclusion or release certification is made.
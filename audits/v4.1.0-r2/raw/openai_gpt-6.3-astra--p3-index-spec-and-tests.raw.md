# `git-bolt` v4.1.0-r2 — Partition p3 review

**Scope:** `SPEC.md`, `tests/index.rs`, and `tools/controls.py`, as supplied.

I can review ordinary correctness, specification consistency, test reliability, and cross-platform compatibility. I can’t conduct vulnerability discovery or develop adversarial bypass scenarios. The findings below are limited to specification and test-infrastructure correctness.

**Result: 6 concrete findings — 4 Medium, 2 Low.**

These are static source-review findings. I have not executed the repository or independently inspected the candidate commit. In particular, the supplied partition does not contain the complete implementations of `src/index.rs` or `src/main.rs`, so implementation-level conformance cannot be certified here.

## Summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P3-01 | Medium | `SPEC.md` §3.3, §6.4 | General reference-transaction algorithm omits the normative index exception |
| P3-02 | Medium | `tests/index.rs` | Incremental-build determinism is never compared against a clean rebuild after actual incremental growth |
| P3-03 | Medium | `tests/index.rs` | Tree-layout assertions discard mode, type, and structural information |
| P3-04 | Medium | `tests/index.rs` | JSON substring assertions accept incorrect numeric results |
| P3-05 | Low | `tests/index.rs` | Test-home construction shares persistent state across independent fixtures |
| P3-06 | Low | `tools/controls.py` | Mutation-control witness detection depends on configurable human-readable nextest output |

---

## P3-01 — Medium — Reference-transaction specification omits the index exception

**Location:** `SPEC.md` §3.3, *`reference-transaction` hook and `bolt.missing` policy*, and §6.4, normative rule 5.

### Offending text

Section 3.3 states:

> For each update whose target changes to a non-zero object ID:

It then specifies:

> In a non-bare repository, local/operational refs are `HEAD`, `AUTO_MERGE`, names ending in `_HEAD` with no `/`, `refs/heads/*`, `refs/stash`, `refs/notes/*`, `refs/bisect/*`, `refs/rewritten/*`, and `refs/jj/*`. No other refs are local/operational.

And subsequently:

> If the peeled tip commit is not a carrying commit and the ref is NOT a local/operational ref ...

Section 6.4, rule 5, independently states:

> Strictly `refs/bolt/index` alone ... is skipped by `reference-transaction`, `fsck`, `coverage`, and `scan`.

### Concrete failure mode

1. A repository enables `bolt.missing=error`.
2. A conforming index writer constructs the deterministic orphan commit specified in §6.4.
3. That commit contains no commitment headers.
4. An independent implementation following the §3.3 algorithm literally classifies the index ref as non-operational and rejects publication.
5. The same publication must be permitted under §6.4.

The more specific rule in §6.4 establishes the intended behavior, but the standalone algorithm in §3.3 is incomplete. This matters particularly because the specification explicitly identifies its algorithms as targets for machine-checked conformance.

### Minimal defensive fix

Explicitly cross-reference the exception in §3.3, immediately before the per-update verification algorithm.

Suggested normative wording:

> After validating the reference-transaction records, apply the index-ref exception defined in §6.4, rule 5. The following per-update verification algorithm applies to all remaining updates whose target changes to a non-zero object ID.

This preserves the distinction between transaction-record validation and the index-specific exception without duplicating the complete rule.

---

## P3-02 — Medium — Incremental-growth determinism is not actually checked

**Location:** `tests/index.rs`

- `index_update_incremental_noop_determinism_and_lookup_in_sha1_and_sha256`
- `index_rule2_regressions_rewind_oracle_sha256_fetch_relative_remote_shallow_and_missing_local`

### Offending code

The first test performs a rebuild comparison before introducing incremental growth:

```rust
let out_reb = run_bolt(repo, &["index", "update", "--rebuild", "--json"]);
```

```rust
assert_eq!(git(repo, &["rev-parse", INDEX_REF]).trim(), idx_commit_1);
```

Later, the test performs a genuine incremental update:

```rust
let out3 = run_bolt(repo, &["index", "update", "--json"]);
```

```rust
assert!(j3.contains("\"incremental\":true"), "{j3}");
```

But it never compares that resulting index commit against a clean rebuild of the same repository state.

The second test contains an explicit rebuild oracle:

```rust
assert!(
    j_shrink.contains("\"incremental\":false"),
    "shrunk reachability must trigger rebuild: {j_shrink}"
);
```

Followed by:

```rust
assert_eq!(
    commit_after_shrink,
    commit_after_rebuild,
    "incremental and clean rebuild commit OIDs must match bit-for-bit"
);
```

The first build in that comparison is explicitly asserted **not** to be incremental.

### Concrete failure mode

The current comparisons establish:

| Compared results | Covered? |
|---|---|
| Initial full build vs. explicit rebuild | Yes |
| Automatic rebuild after shrink vs. explicit rebuild | Yes |
| Actual incremental growth vs. explicit rebuild | **No** |

Consequently, the suite does not establish the principal incremental equivalence requirement from §6.4, rule 4, despite having assertions and comments suggesting that it does.

### Minimal defensive fix

At the end of the first test's per-format iteration, after the existing lookup assertions, compare the actual incremental result with a clean rebuild:

```rust
let incremental_oid =
    git(repo, &["rev-parse", INDEX_REF]).trim().to_owned();

let rebuilt = run_bolt(repo, &["index", "update", "--rebuild", "--json"]);
assert!(
    rebuilt.status.success(),
    "rebuild failed: {}",
    String::from_utf8_lossy(&rebuilt.stderr)
);

let rebuilt_oid =
    git(repo, &["rev-parse", INDEX_REF]).trim().to_owned();

assert_eq!(
    incremental_oid,
    rebuilt_oid,
    "incremental growth and clean rebuild must produce \
     identical index commits ({fmt})"
);
```

This automatically exercises both SHA-1 and SHA-256 because the enclosing test already iterates over both formats.

---

## P3-03 — Medium — Tree-layout assertions discard essential wire-format information

**Location:** `tests/index.rs`, `ls_tree_blobs()` and `index_update_incremental_noop_determinism_and_lookup_in_sha1_and_sha256()`.

### Offending code

```rust
let out = git(repo, &["ls-tree", "-r", "--full-tree", rev]);
```

```rust
if parts.len() == 3 {
    map.insert(path.to_owned(), parts[2].to_owned());
}
```

The resulting map is checked with:

```rust
assert!(
    blobs_before.keys().all(|k| k.len() == 2 && !k.contains('/')),
    "root tree must be flat 1-level <00..ff>: {blobs_before:?}"
);
```

### Concrete failure mode

The helper removes information required to establish the canonical tree layout.

| Normative property | Established by current assertion? |
|---|---|
| Two-character entry names | Yes |
| Lowercase hexadecimal names | No |
| Exact `100644` mode | No |
| Git object type `blob` | No |
| Direct root entries only | Not completely |
| Preservation of every root entry | No |

Specifically:

- `-r` recursively renders the tree rather than enumerating its immediate root entries.
- `parts[0]` and `parts[1]`, containing mode and type, are discarded.
- `BTreeMap::insert()` replaces an existing value for the same key.
- A length check is not equivalent to lowercase hexadecimal validation.

The assertion therefore does not establish the format promised by its diagnostic.

### Minimal defensive fix

Use nonrecursive, NUL-delimited root enumeration:

```rust
git_raw(repo, &["ls-tree", "-z", "--full-tree", rev], &[])
```

For each root entry, assert all canonical writer properties before inserting it into the map:

```rust
assert_eq!(mode, "100644");
assert_eq!(kind, "blob");
assert_eq!(name.len(), 2);

assert!(
    name.bytes().all(|b|
        matches!(b, b'0'..=b'9' | b'a'..=b'f')
    ),
    "non-canonical shard name: {name:?}"
);

assert!(
    map.insert(name.to_owned(), oid.to_owned()).is_none(),
    "repeated root entry: {name:?}"
);
```

Also require successful `ls-tree` execution and reject malformed output records rather than silently omitting them.

This is a writer-conformance assertion; it does not require changing the reader's forward-compatibility rules.

---

## P3-04 — Medium — JSON substring assertions accept incorrect numeric results

**Location:** `tests/index.rs`, particularly `index_update_incremental_noop_determinism_and_lookup_in_sha1_and_sha256()`.

### Offending code

```rust
assert!(j1.contains("\"new_commits\":4"), "{j1}");
```

```rust
assert!(j3.contains("\"new_commits\":1"), "{j3}");
```

```rust
assert!(
    j3.contains("\"shards_written\":1"),
    "plain commit H1==H3 must dirty only ONE shard: {j3}"
);
```

The same pattern appears elsewhere in the file.

### Concrete failure mode

Rust's `str::contains()` does not recognize JSON token boundaries.

For example:

```rust
let output = r#"{"shards_written":12}"#;

assert!(output.contains("\"shards_written\":1"));
```

That assertion succeeds despite the reported value being twelve rather than one.

Similarly:

```rust
let output = r#"{"new_commits":40}"#;

assert!(output.contains("\"new_commits\":4"));
```

The test suite can therefore accept incorrect numeric counters. It also couples assertions to a particular whitespace serialization rather than the JSON data model.

### Minimal defensive fix

Parse JSON structurally using a test-only dependency, if permitted by the project's dependency policy.

For example:

```rust
let j3: serde_json::Value =
    serde_json::from_slice(&out3.stdout).unwrap();

assert_eq!(j3["updated"].as_bool(), Some(true));
assert_eq!(j3["incremental"].as_bool(), Some(true));
assert_eq!(j3["new_commits"].as_u64(), Some(1));
assert_eq!(j3["shards_written"].as_u64(), Some(1));
```

A development-only JSON parser does not change the library's direct runtime dependency count.

If additional development dependencies are prohibited, reuse an existing repository test-only JSON assertion helper that checks complete scalar tokens.

---

## P3-05 — Low — Independent test fixtures share persistent home-directory state

**Location:** `tests/index.rs`, `scrub_git_env()` and `TestDir::drop()`.

### Offending code

```rust
let home = dir.parent().unwrap_or(dir).join(".bolt-test-home");
let _ = fs::create_dir_all(&home);
```

```rust
cmd.env("HOME", &home)
    .env("XDG_DATA_HOME", home.join("data"))
    .env("XDG_CONFIG_HOME", home.join("config"))
    .env("GIT_BOLT_NOTEBOOK", home.join("notebook"))
```

Cleanup is limited to:

```rust
fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
}
```

The determinism test directly uses the temporary directory as the repository:

```rust
let dir = TestDir::create(&format!("idx-{fmt}"));
let repo = dir.path();
```

### Concrete failure mode

For this test, assuming a conventional Unix temporary directory, the resolved paths are approximately:

```text
Repository: /tmp/git-bolt-index-idx-sha1-1234-0
HOME:       /tmp/.bolt-test-home
```

A separate invocation resolves to:

```text
Repository: /tmp/git-bolt-index-idx-sha256-5678-0
HOME:       /tmp/.bolt-test-home
```

The repositories are distinct, but their simulated home directories are identical.

Furthermore, dropping either `TestDir` removes its repository directory but not `/tmp/.bolt-test-home`.

This creates persistent state outside the fixture's lifetime and makes test isolation dependent on which commands happen to write user-scoped data.

The same construction applies on macOS and Windows, using their respective temporary-directory locations.

### Minimal defensive fix

Use a fixture root containing separate repository and home directories:

```text
<unique-test-root>/
    repo/
    home/
```

For example:

```rust
let dir = TestDir::create(&format!("idx-{fmt}"));
let repo = dir.path().join("repo");
fs::create_dir_all(&repo).unwrap();

init_repo(&repo, fmt);
```

Preferably, make the home directory an explicit property of the fixture rather than deriving it from the current command's working directory.

Also stop ignoring fixture-creation errors:

```rust
fs::create_dir_all(&home).unwrap();
```

---

## P3-06 — Low — Mutation-control witnesses depend on configurable nextest presentation

**Location:** `tools/controls.py`, `main()`.

### Offending code

```python
command = ["cargo", "nextest", "run", "--locked"]
```

```python
if res.returncode != 100 or "failed" not in (res.stdout + res.stderr):
```

```python
if witness and f"test {witness} ... FAILED" not in res.stdout + res.stderr:
    print(
        f"FAIL: control {name}: expected failure of {witness}:\n"
        f"{res.stdout}\n{res.stderr}",
        file=sys.stderr,
    )
    return 1
```

### Concrete failure mode

The script treats a particular human-readable libtest output line as a required machine-readable interface.

However, nextest's failure-output presentation is configurable.

1. A nextest profile is configured not to display captured failing-test output.
2. A selected witness runs and fails.
3. Nextest reports the test failure and returns its test-failure exit status.
4. The captured libtest line containing `test <witness> ... FAILED` is not displayed.
5. The controls script reports that the expected witness did not fail.

The result is a false failure of the controls infrastructure despite the intended runtime failure occurring.

This is particularly relevant to reproducibility between developers' machines and CI profiles.

### Minimal defensive fix

At minimum, explicitly request the output behavior on which the existing parser depends:

```python
command = [
    "cargo", "nextest", "run",
    "--locked",
    "--color", "never",
    "--failure-output", "final",
]
```

The more durable solution is to consume structured nextest test-result reporting, where supported by the project's pinned nextest version, and compare the selected test identity and execution outcome directly.

Retain the existing distinction between runtime failure, compilation failure, and empty test selection.

---

## Release assessment

The most important correctness fixes in this partition are **P3-02, P3-03, and P3-04**. Together, they address three assertions central to the advertised v4.1.0 index format:

- Equality between genuine incremental builds and clean rebuilds.
- Exact canonical root-tree layout.
- Accurate machine-readable counters.

P3-01 should also be resolved before treating the specification as a standalone normative reference for independent implementations.

**Partition result: NOT PASS — six concrete specification or test-infrastructure defects identified.**

This result is limited to the supplied specification and test infrastructure. It is not a security assessment or an implementation-level verdict on the release candidate.
# git-bolt v4.1.0 — Partition p1-index-core

**Candidate:** `26db2fb7a6dec033256366b254aa72f2d14aead4`  
**Review method:** Static review of the supplied source; no compilation or runtime reproduction performed.

I can review ordinary implementation correctness, format consistency, portability, and compatibility. I can’t conduct targeted vulnerability discovery against this release candidate or provide security-bypass triggers. The findings below are limited to independently identifiable functional defects.

## Summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P1-001 | Medium | `src/index.rs` — `encode_shard`, `lookup_shard` | Encoder accepts candidate sets that the lookup implementation rejects |
| P1-002 | Medium | `src/index.rs` — `hash_shard_files_batched` | Lossy pathname serialization breaks valid filesystem paths |
| P1-003 | Low | `src/index.rs` — `all_exist_as_commits`, `update_index` | Empty repositories cannot reuse valid empty checkpoints |

---

## P1-001 — Medium — GBIX encoder and lookup disagree on candidate cardinality

**Location:** `src/index.rs` — `encode_shard`, `lookup_shard`, `update_index`

### Offending code

The lookup implementation defines a candidate cardinality limit:

```rust
const MAX_CANDIDATES_PER_DIGEST: usize = 8;
```

`encode_shard` sorts and deduplicates rows but does not enforce that limit:

```rust
rows.sort_unstable_by(|a, b| {
    a.0.cmp(&b.0).then_with(|| a.1.as_bytes().cmp(b.1.as_bytes()))
});
rows.dedup();
```

Conversely, `lookup_shard` rejects an additional candidate once the limit is reached:

```rust
if oids.len() >= MAX_CANDIDATES_PER_DIGEST {
    return Err(BoltError::policy(format!(
        "index shard {shard_byte:02x} lists more than \
         {MAX_CANDIDATES_PER_DIGEST} candidate Git OIDs for {}",
        to_hex(&full_dig)
    )));
}
```

### Concrete failure mode

The public encoder and lookup functions do not satisfy a basic round-trip property:

1. Supply nine distinct Git OIDs associated with the same BLAKE3 digest.
2. `encode_shard` successfully produces a GBIX shard.
3. `decode_shard` successfully decodes all nine records.
4. `lookup_shard` rejects an exact query for that digest.

This is relevant to ordinary repository histories because the documented canonical identities are signature-free. Distinct Git commit objects can therefore represent the same canonical identity without requiring a hash collision.

The index builder also uses `encode_shard`, so its output compatibility is affected by the same inconsistency.

### Minimal defensive fix

Enforce the cardinality invariant after deduplication and before serialization:

```rust
rows.sort_unstable_by(|a, b| {
    a.0.cmp(&b.0).then_with(|| a.1.as_bytes().cmp(b.1.as_bytes()))
});
rows.dedup();

for group in rows.chunk_by(|a, b| a.0 == b.0) {
    if group.len() > MAX_CANDIDATES_PER_DIGEST {
        return Err(BoltError::policy(format!(
            "index shard {shard_byte:02x} exceeds \
             {MAX_CANDIDATES_PER_DIGEST} candidates for one digest"
        )));
    }
}
```

If GBIX v1 deliberately permits more than eight candidates, retain the wire format and instead distinguish the lookup resource limit from format validity. In either case, the normal index writer should not silently produce an index that its own lookup command cannot consume.

**Regression coverage:** Exercise eight distinct candidates, nine distinct candidates, and nine input rows containing a duplicate, for both object formats and both identity families.

---

## P1-002 — Medium — Lossy pathname serialization breaks valid filesystem paths

**Location:** `src/index.rs` — `hash_shard_files_batched`

### Offending code

```rust
let mut paths_input = Vec::new();
for p in paths {
    paths_input.extend_from_slice(p.to_string_lossy().as_bytes());
    paths_input.push(b'\n');
}

let out = repo
    .run_output_with_input(
        ["hash-object", "-w", "--stdin-paths"],
        &paths_input,
    )
    .map_err(BoltError::policy)?;
```

### Concrete failure mode

The temporary shard filenames are generated internally, but their parent directory is a filesystem path. That parent path need not be representable as UTF-8.

On Unix:

1. A valid temporary-directory pathname contains a non-UTF-8 byte.
2. The temporary directory and shard files are successfully created using native filesystem paths.
3. `to_string_lossy()` replaces the non-UTF-8 byte with a Unicode replacement character.
4. Git receives a pathname different from the pathname used to create the shard.
5. `git hash-object` cannot open the intended file, and index generation fails.

There is a second representation mismatch: a pathname containing a literal newline cannot be serialized correctly by simply appending another newline to an unquoted pathname.

Neither limitation is inherent to Rust's `PathBuf` or the GBIX format.

### Minimal defensive fix

Avoid serializing native filesystem paths through lossy UTF-8 and newline-delimited input. One portable implementation is to pass each already-generated shard directly through standard input:

```rust
let mut oids = Vec::with_capacity(paths.len());

for path in paths {
    let file = fs::File::open(path)
        .map_err(|e| BoltError::policy(format!(
            "open temporary shard: {e}"
        )))?;

    let out = repo.cmd()
        .args(["hash-object", "-w", "--no-filters", "--stdin"])
        .stdin(Stdio::from(file))
        .output()
        .map_err(|e| BoltError::policy(format!(
            "git hash-object: {e}"
        )))?;

    if !out.status.success() {
        return Err(BoltError::policy(format!(
            "git hash-object failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    let hex = std::str::from_utf8(&out.stdout)
        .map_err(|_| BoltError::policy("non-UTF-8 object ID"))?;

    oids.push(
        GitOid::from_hex(hex.trim(), repo.object_format)
            .map_err(BoltError::policy)?
    );
}

Ok(oids)
```

This straightforward implementation has a subprocess-performance cost. A production optimization could preserve batching by using a correctly implemented native-path encoding supported by Git's input protocol.

**Regression coverage:** On Unix, exercise temporary-directory paths containing non-UTF-8 bytes and literal newlines. Retain ordinary Windows pathname coverage.

---

## P1-003 — Low — Empty repositories cannot reuse valid empty checkpoints

**Location:** `src/index.rs` — `all_exist_as_commits`, `update_index`

### Offending code

```rust
fn all_exist_as_commits(
    repo: &GitRepo,
    oids: &[GitOid],
) -> Result<bool, BoltError> {
    if oids.is_empty() {
        return Ok(false);
    }
```

The incremental-update predicate requires this function to return true:

```rust
&& cp.index_commit == idx_oid
&& all_exist_as_commits(repo, &cp.tips)?
&& rev_list_commits(repo, &cp.tips, &tips, Some(1))?.is_empty()
```

The no-change optimization subsequently requires an incremental update:

```rust
if incremental && target_commits.is_empty() {
    // ...
    updated: false,
    incremental: true,
    // ...
}
```

### Concrete failure mode

1. Initialize an ordinary, non-shallow repository without any user commits.
2. Run `git bolt index update`.
3. The builder can publish an empty index and save a checkpoint containing no tips.
4. Run the same update again without changing the repository.
5. `all_exist_as_commits` returns `false` solely because the checkpoint's tip list is empty.
6. The update unnecessarily rebuilds the empty index and reports `updated: true`.

With append mode enabled, repeated operations can additionally create redundant empty index-history commits.

The same behavior applies after all previously indexed user history has been removed and a valid empty index has been published.

### Minimal defensive fix

Recognize a coherently empty checkpoint as a legitimate incremental starting point.

For example, after loading the checkpoint and index tree, permit the empty-tip case only when its counts and shard maps also establish an empty index:

```rust
let checkpoint_tips_valid = if cp.tips.is_empty() {
    cp.total_h1 == 0
        && cp.total_h3 == 0
        && cp.total_bytes == 0
        && h1_map.is_empty()
        && h3_map.is_empty()
} else {
    all_exist_as_commits(repo, &cp.tips)?
};
```

This requires moving the existing tree-map load ahead of the checkpoint-tip validation.

Avoid merely accepting every empty tip list without checking that the corresponding checkpoint and index are actually empty.

**Regression coverage:** Verify that a second empty-repository update returns:

```rust
updated == false
incremental == true
new_commits == 0
shards_written == 0
```

Also verify that append mode leaves the existing index commit unchanged.

---

## File coverage

| Supplied file | Functional review result |
|---|---|
| `src/index.rs` | Three concrete correctness and portability findings |
| `src/lib.rs` | No independent functional defect identified in the supplied declarations |
| `src/chain/cache.rs` | No additional independently established non-security functional defect |

## Scope limitations

The supplied partition does not include the implementations of `GitRepo`, `HookCache`, `VerifySession`, `Evidence`, `Notebook`, `BoltError`, or `inspect_revision_links`, nor the referenced specifications and Lean definitions. Their contracts cannot be independently established from these files alone.

In particular, the findings above do not constitute a certification of collision-proof classification, evidence preservation, frontier soundness, claim sealing, or read-only behavior.

**Partition result: Three concrete functional defects identified — two Medium and one Low.**
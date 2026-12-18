# `git-bolt` v4.0.0 — Partition p9-git-sign-lean-frontier

**Candidate:** `6c85a5099f9cab2e9dafd2b8fd2aa4f753214387`  
**Review method:** Static inspection of the four supplied source files.  
**Result:** Three concrete functional correctness defects and one interoperability limitation.

I can review ordinary software correctness, interoperability, and the mathematical scope of the supplied Lean proof. I cannot conduct targeted vulnerability discovery or provide security-bypass triggers against the release candidate. Accordingly, this is a partial correctness review, not a security certification.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P9-01 | Medium | `src/git.rs` | Long-lived repository handles retain obsolete shallow-clone state |
| P9-02 | Low | `src/git.rs` | Repository discovery rejects valid Unix paths containing line feeds |
| P9-03 | Low | `src/sign.rs` | SSH signing-key filenames are silently modified by whitespace trimming |
| P9-04 | Low | `src/git.rs` | Valid non-UTF-8 refnames prevent repository-wide ref enumeration |

---

## P9-01 — Medium — Long-lived repository handles retain obsolete shallow-clone state

**Location:** `src/git.rs` — `GitRepo::open_internal`, `GitRepo::reset_batch`, `GitRepo::has_shallow_grafts`, `GitRepo::refs_with_detached_head`

### Offending code

The shallow state is loaded when opening the repository:

```rust
let mut shallow = HashSet::new();
let shallow_file = common_dir.join("shallow");
```

It is then retained in the repository handle:

```rust
Ok(Self {
    real_git,
    git_dir,
    common_dir,
    is_bare,
    object_format,
    work_tree_path,
    shallow,
    batch: None,
    partial_clone: Cell::new(None),
})
```

The transaction-boundary reset refreshes only the batch reader:

```rust
pub(crate) fn reset_batch(&mut self) {
    self.batch = None;
}
```

Subsequent shallow-state queries consult the original snapshot:

```rust
pub(crate) fn has_shallow_grafts(&self) -> bool {
    !self.shallow.is_empty()
}
```

```rust
if !allow_shallow && self.has_shallow_grafts() {
    return Err("repository is a shallow clone (unshallow first)".into());
}
```

### Concrete failure mode

1. A library consumer opens a shallow clone and retains its `GitRepo`.
2. An ordinary `git fetch --unshallow` completes successfully.
3. The repository is now complete, and Git removes its shallow file.
4. The consumer begins another operation using the existing repository handle.
5. Even after `reset_batch()`, `has_shallow_grafts()` continues returning `true`.
6. `refs_with_detached_head(false)` rejects the now-complete repository.

Opening a new `GitRepo` produces a different result for the same current repository.

### Minimal defensive fix

Extract shallow-file loading into a reusable, fallible helper and refresh the snapshot at the beginning of each independent transaction.

For example:

```rust
pub(crate) fn reset_transaction(&mut self) -> Result<(), String> {
    self.batch = None;
    self.shallow = read_shallow_file(
        &self.common_dir,
        self.object_format,
    )?;
    self.partial_clone.set(None);
    Ok(())
}
```

Reuse the same helper in `open_internal`, preserving the existing file-type and OID validation.

Alternatively, explicitly establish a repository-handle lifetime contract requiring callers to reopen after repository state changes.

**Scope qualification:** The supplied files establish the stale-handle behavior. Whether a particular CLI command encounters it depends on transaction orchestration outside this partition.

---

## P9-02 — Low — Repository discovery rejects valid Unix paths containing line feeds

**Location:** `src/git.rs` — `GitRepo::open_internal`

### Offending code

```rust
cmd.args([
    "rev-parse",
    "--path-format=absolute",
    "--git-dir",
    "--git-common-dir",
    "--is-bare-repository",
    "--show-object-format",
]);
```

The output is parsed using line-feed delimiters:

```rust
let stdout = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);

#[cfg(unix)]
let raw_lines: Vec<&[u8]> =
    stdout.split(|&b| b == b'\n').collect();
```

```rust
if raw_lines.len() != 4 {
    return Err(format!(
        "unexpected git rev-parse output ({} lines)",
        raw_lines.len()
    ));
}
```

### Concrete failure mode

1. A user has a valid Unix repository whose absolute pathname contains a literal line-feed byte.
2. Git reports the absolute Git directory and common directory as pathname output.
3. The embedded line-feed bytes are indistinguishable from the separators chosen by `open_internal`.
4. The result contains more than four apparent lines.
5. Repository discovery fails with `unexpected git rev-parse output`.

This is inconsistent with the otherwise careful handling of raw Unix pathname bytes, including the dedicated `chomp_git_path_eol` helper.

### Minimal defensive fix

Request pathname-valued results independently:

- `git rev-parse --path-format=absolute --git-dir`
- `git rev-parse --path-format=absolute --git-common-dir`

For each result, remove only Git's final line terminator:

```rust
let raw_path = chomp_git_path_eol(&out.stdout);
let path = path_from_bytes(raw_path)?;
```

The scalar-valued `--is-bare-repository` and `--show-object-format` queries can remain combined.

This avoids treating pathname contents as record separators.

---

## P9-03 — Low — SSH signing-key filenames are silently modified by whitespace trimming

**Location:** `src/sign.rs` — `cfg_nonempty`, `resolve_ssh_key`

### Offending code

```rust
fn cfg_nonempty(
    repo: &GitRepo,
    key: &str,
) -> Result<Option<String>, String> {
    Ok(repo.config_get_checked(key)?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty()))
}
```

The resulting trimmed value is subsequently interpreted as a pathname:

```rust
if let Some(raw) = cfg_nonempty(repo, "user.signingkey")? {
    if let Some(pk) = literal_ssh_key(&raw) {
        return Ok(SshKey::Literal(pk.to_owned()));
    }
    let path = expand_cfg_path(repo, "user.signingkey", raw)?;
```

### Concrete failure mode

1. A Unix user has an SSH signing-key file whose filename ends in a space.
2. The user configures `user.signingkey` with the pathname, preserving its whitespace through Git configuration quoting.
3. `config_get_checked()` correctly retrieves the NUL-terminated configuration value without modifying the pathname.
4. `cfg_nonempty()` removes the trailing space.
5. `resolve_ssh_key()` passes a different filename to the signing backend.
6. Re-signing fails because the configured and requested filenames differ.

The same problem applies to literal leading whitespace in relative filenames and to non-ASCII whitespace recognized by Rust's `str::trim`.

### Minimal defensive fix

Separate empty-value checking from value normalization.

For pathname-bearing configuration:

```rust
fn cfg_nonempty_raw(
    repo: &GitRepo,
    key: &str,
) -> Result<Option<String>, String> {
    Ok(repo.config_get_checked(key)?
        .filter(|s| !s.is_empty()))
}
```

Use the raw-value helper when retrieving the SSH signing key:

```rust
if let Some(raw) = cfg_nonempty_raw(repo, "user.signingkey")? {
    // Preserve pathname bytes represented by the configured string.
}
```

Apply whitespace normalization only to configuration values whose grammar explicitly permits it, such as enumerated format names.

---

## P9-04 — Low — Valid non-UTF-8 refnames prevent repository-wide ref enumeration

**Location:** `src/git.rs` — `GitRepo::for_each_ref_oid_filtered`, `GitRepo::head_symref`, `GitRepo::decode_git_line`

**Classification:** Confirmed interoperability limitation; full specification nonconformance cannot be established without the normative specification text.

### Offending code

```rust
let refname = std::str::from_utf8(ref_b)
    .map_err(|_| "non-UTF-8 refname in for-each-ref".to_string())?;
```

The API requires UTF-8 refnames:

```rust
pub fn for_each_ref_oid(
    &self,
    pattern: Option<&str>,
) -> Result<Vec<(String, GitOid)>, String>
```

Symbolic `HEAD` resolution imposes the same restriction:

```rust
fn decode_git_line(bytes: &[u8], what: &str) -> Result<String, String> {
    std::str::from_utf8(chomp_eol(bytes))
        .map(str::to_owned)
        .map_err(|_| format!("non-UTF-8 {what}"))
}
```

### Concrete failure mode

1. A Unix repository contains otherwise valid Git refs, one of which uses a legacy non-UTF-8 filename encoding.
2. Git successfully enumerates the refs through `for-each-ref`.
3. The OIDs are valid ASCII hexadecimal strings.
4. Converting the legacy refname with `std::str::from_utf8()` fails.
5. The entire enumeration returns `Err`, discarding all previously collected results.
6. Operations depending on complete ref enumeration cannot process the repository.

Git's refname grammar does not universally require UTF-8.

### Minimal defensive fix

Introduce a byte-preserving internal enumeration interface:

```rust
pub(crate) fn for_each_ref_oid_raw(
    &self,
    pattern: Option<&OsStr>,
) -> Result<Vec<(Vec<u8>, GitOid)>, String>
```

Preserve the raw refname:

```rust
refs.push((ref_b.to_vec(), oid));
```

Keep UTF-8 conversion at interfaces that genuinely require text, such as human-readable reporting or text-specific refname grammar parsing.

On Unix, use `OsStrExt::from_bytes()` when passing a refname back through an OS-string argument interface.

Do not use lossy conversion as the internal refname identity representation.

---

## Formal verification review

**File:** `lean/GitBolt/Frontier.lean`

The supplied Lean model makes a useful distinction between:

- Pairwise claim consistency (`Consistent`).
- Agreement with a measurement function (`SoundOn`).
- Combined cold-verification acceptance (`ColdValid`).
- Previously established cut invariants (`ValidCut`).
- Conservative membership queries (`MayContainSound`).

The principal theorem is a conditional implication:

```lean
theorem warm_refines_cold
    ...
    (hValidCuts : ∀ c ∈ cuts, ValidCut measure c)
    (hMaySound : MayContainSound measure mayContain)
    ...
    (hWarmConsistent : Consistent (aboveClaims ++ PriorClaims cuts))
    (hWarmSound : SoundOn measure above (aboveClaims ++ PriorClaims cuts))
    ...
    :
    ColdValid measure (Reachable above cuts)
      (ColdClaims aboveClaims cuts)
```

Its conclusion concerns the abstract claim model under the supplied hypotheses.

**Proof-scope qualification:** The theorem does not independently establish that a particular Rust execution satisfies those hypotheses. In particular, implementation correspondence and the relationship between the runtime object store and the abstract `measure` function are separate verification obligations.

That distinction is consistent with the file's explicit-assumptions section. I would not classify the existence of these assumptions as a defect in the mathematical theorem.

I have not executed the Lean compiler or independently reproduced the machine-checked build.

## File coverage

| File | Ordinary correctness review result |
|---|---|
| `src/git.rs` | P9-01, P9-02, P9-04 |
| `src/git/temp.rs` | No additional ordinary functional defect established |
| `src/sign.rs` | P9-03 |
| `lean/GitBolt/Frontier.lean` | Conditional theorem scope reviewed; no mathematical defect established |

## Recommended regression coverage

| Test | Expected result |
|---|---|
| Reuse a repository handle after successfully unshallowing | Subsequent repository-state checks report a complete repository |
| Open a Unix repository whose pathname contains a line feed | Discovery preserves the complete pathname |
| Resolve an SSH signing-key filename ending in whitespace | Configured pathname is preserved exactly |
| Enumerate Unix refs containing non-UTF-8 bytes | Raw enumeration preserves every refname and OID |
| Compile the supplied Lean module using the pinned toolchain | All stated theorems elaborate without unresolved obligations |

**Overall correctness disposition:** Changes recommended, particularly for repository-handle freshness. The supplied partition does not support an unconditional `PASS — no concrete defects found.` conclusion.
# git-bolt v3.0.0-r2 — Partition `p6-git-sign-temp`

**Candidate:** `fbec95af8b2e3a573d178dbd7c453302f037f293`  
**Review method:** Static inspection of the three supplied source files.

I can review ordinary functional correctness, interoperability, and reliability defects, but not conduct vulnerability discovery or develop verification-bypass and exploitation scenarios. The findings below are limited accordingly.

The referenced specifications, surrounding implementation, and executable test environment were not supplied, so these are source-level findings rather than experimentally reproduced results or a complete release certification.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P6-01 | Medium | `src/git.rs` | Repository commands can operate with the wrong working tree |
| P6-02 | Medium | `src/git.rs` | Repository discovery rejects valid Unix paths containing newlines |
| P6-03 | Low | `src/git.rs` | Ambiguous revision diagnostics depend on Git's locale |
| P6-04 | Low | `src/sign.rs` | SSH signing-key filenames are modified by whitespace trimming |
| P6-05 | Low | `src/git.rs` | Executable discovery can select an unusable Git installation |

---

## P6-01 — Repository commands can operate with the wrong working tree

**Severity:** Medium  
**Location:** `src/git.rs` — `GitRepo::open_internal`, `GitRepo::cmd`

### Offending code

Repository discovery records the actual working-tree path:

```rust
wt_cmd.args(["rev-parse", "--show-toplevel"]);
```

However, subsequent commands use:

```rust
pub fn cmd(&self) -> Command {
    scrubbed_git_cmd(&self.real_git, Some(&self.git_dir))
}
```

The command builder supplies only the Git directory:

```rust
if let Some(gd) = git_dir {
    cmd.arg("--git-dir").arg(gd);
}
```

### Concrete failure mode

1. A library consumer runs from directory `/projects/A`.
2. It opens an ordinary, non-bare repository using `GitRepo::open(Some(Path::new("/projects/B")))`.
3. Discovery correctly records `/projects/B` as `work_tree_path`.
4. The consumer invokes `repo.run_output(["rev-parse", "--show-toplevel"])`.
5. The child receives an explicit `--git-dir` for repository B, but neither an explicit working tree nor a changed working directory.

For repositories without an explicit `core.worktree`, Git's explicit-`--git-dir` behavior can use the caller's current directory as the working-tree root.

Consequently, the public command API can disagree with `GitRepo::work_tree()` and produce incorrect results for working-tree-sensitive commands.

### Minimal defensive fix

Make the discovered working tree explicit when constructing repository-bound commands:

```rust
pub fn cmd(&self) -> Command {
    let mut cmd =
        scrubbed_git_cmd(&self.real_git, Some(&self.git_dir));

    if let Some(wt) = &self.work_tree_path {
        cmd.arg("--work-tree").arg(wt);
    }

    cmd
}
```

Separately decide whether relative path arguments should be interpreted relative to the caller or the opened repository. If repository-relative semantics are intended, also establish the corresponding child working directory.

Preserve existing behavior for bare repositories and explicit-Git-directory hook contexts where the working tree is intentionally unknown.

---

## P6-02 — Repository discovery rejects valid Unix paths containing newlines

**Severity:** Medium  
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

```rust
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

1. A Unix user creates or moves a valid Git repository into a directory whose filename contains a literal newline.
2. Git reports the absolute Git directory and common directory containing that filename.
3. The implementation interprets every newline as a field separator.
4. `raw_lines.len()` exceeds four.
5. Repository opening fails despite the repository and filesystem paths being valid.

The Unix-specific `OsStrExt::from_bytes` conversion correctly preserves non-UTF-8 bytes, but it occurs after the ambiguous line splitting.

The existing `chomp_git_path_eol()` helper already establishes the appropriate principle: remove only Git's final line terminator while preserving pathname bytes.

### Minimal defensive fix

Retrieve each unrestricted pathname using a separate invocation and apply `chomp_git_path_eol()` to its complete output.

For example:

```rust
let read_path = |flag: &str| -> Result<PathBuf, String> {
    let mut cmd = scrubbed_git_cmd(&real_git, explicit_git_dir);

    if let Some(d) = dir {
        cmd.arg("-C").arg(d);
    }

    let out = cmd
        .args(["rev-parse", "--path-format=absolute", flag])
        .output()
        .map_err(|e| format!("failed to run git rev-parse: {e}"))?;

    if !out.status.success() {
        return Err(git_failure("cannot resolve Git path", &out));
    }

    path_from_bytes(chomp_git_path_eol(&out.stdout))
};
```

Then obtain `--git-dir` and `--git-common-dir` independently. The fixed-domain boolean and object-format responses can remain combined.

Add Unix regression coverage for directory names containing:

- An embedded newline.
- A trailing carriage return.
- Non-UTF-8 bytes.
- Combinations of these characters.

---

## P6-03 — Ambiguous revision diagnostics depend on Git's locale

**Severity:** Low  
**Location:** `src/git.rs` — `GitRepo::resolve_full_refname`

### Offending code

```rust
if trimmed.is_empty() {
    if String::from_utf8_lossy(&out.stderr)
        .contains("is ambiguous")
    {
        return Err(format!(
            "revision {:?} is ambiguous (matches multiple refs)",
            sanitize_for_tty(rev)
        ));
    }
    return Ok(None);
}
```

### Concrete failure mode

1. A repository contains a branch and tag with the same short name.
2. A caller requests the full symbolic refname using that short name.
3. Git reports ambiguity through a translated diagnostic on a system with a non-English Git locale.
4. The English substring `"is ambiguous"` is absent.
5. In the successful-status, empty-stdout case handled by this code, the function returns `Ok(None)` rather than the explicit ambiguity error it returns under an English locale.

The same repository and revision can therefore produce different library-level classifications depending on the user's language settings.

### Minimal defensive fix

For this diagnostic-dependent invocation, explicitly select Git's C locale:

```rust
let out = self
    .cmd()
    .env("LC_ALL", "C")
    .args([
        "rev-parse",
        "--verify",
        "--symbolic-full-name",
        "--end-of-options",
        rev,
    ])
    .output()
    .map_err(|e| format!("run git: {e}"))?;
```

Longer term, prefer a structured ref-resolution implementation that does not depend on human-readable diagnostic text.

Keep the locale override local to the affected invocation rather than changing user-facing diagnostics throughout the application.

---

## P6-04 — SSH signing-key filenames are modified by whitespace trimming

**Severity:** Low  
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

The resulting string is used as a filesystem pathname:

```rust
if let Some(raw) = cfg_nonempty(repo, "user.signingkey")? {
    if let Some(pk) = literal_ssh_key(&raw) {
        return Ok(SshKey::Literal(pk.to_owned()));
    }
    let path = expand_cfg_path(repo, "user.signingkey", raw)?;
```

### Concrete failure mode

1. A Unix user has an SSH signing-key file whose name contains a trailing space.
2. Git configuration preserves that space through a quoted `user.signingkey` value.
3. Stock Git can use the configured filename.
4. `git-bolt` retrieves the value correctly using NUL-delimited Git configuration output.
5. `cfg_nonempty()` removes the terminal space before `resolve_ssh_key()` interprets it as a pathname.
6. Re-signing fails because the requested filename no longer matches the configured file.

Rust's `str::trim()` also strips Unicode whitespace, making this broader than ASCII-space handling.

### Minimal defensive fix

Preserve the configured value when it represents a filesystem path. Test emptiness independently of normalization:

```rust
fn cfg_nonempty(
    repo: &GitRepo,
    key: &str,
) -> Result<Option<String>, String> {
    Ok(repo.config_get_checked(key)?
        .filter(|s| !s.is_empty()))
}
```

If individual non-path settings require trimming, perform that normalization at their respective parsing sites.

In particular, avoid globally applying token-style whitespace normalization to pathname-bearing configuration values.

---

## P6-05 — Executable discovery can select an unusable Git installation

**Severity:** Low  
**Location:** `src/git.rs` — `is_executable_file`, `resolve_real_git_with`

### Offending code

```rust
#[cfg(unix)]
{
    use std::os::unix::fs::PermissionsExt;
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}
```

The result controls candidate selection:

```rust
.find(|p| is_executable_file(p) && !is_avoided(p))
```

### Concrete failure mode

1. A Unix system contains two Git installations in different absolute `PATH` directories.
2. The earlier installation is a regular file executable only by its owner, with permissions such as `0744`.
3. The current user is not the owner and cannot execute it.
4. A usable Git installation exists later in `PATH`.
5. The implementation sees the owner-execute bit on the earlier installation and selects it.
6. Repository discovery subsequently fails with a permission error instead of using the later installation.

Checking whether *any* execute permission bit exists is not equivalent to checking whether the current process can execute the file.

### Minimal defensive fix

Distinguish candidate discovery from executable usability.

Within the project's safe-Rust and dependency constraints, one option is to validate automatically discovered candidates using a bounded, ordinary Git version probe and continue to the next candidate when execution fails with `PermissionDenied`.

Keep explicit environment overrides strict: an explicitly selected but unusable executable should produce a clear error rather than silently selecting another installation.

Cache the successful selection where appropriate to avoid repeated probing overhead.

---

## File-level review status

| File | Ordinary correctness findings | Notes |
|---|---:|---|
| `src/git.rs` | 4 | Working-tree binding, pathname framing, localization, executable selection |
| `src/git/temp.rs` | 0 reported | No additional ordinary functional defect established from the supplied implementation |
| `src/sign.rs` | 1 | Configuration pathname preservation |

## Recommended regression coverage

| Test | Expected result |
|---|---|
| Open repository B while the process is inside repository A | Repository-bound working-tree queries report B |
| Open an ordinary Unix repository whose path contains LF | Discovery succeeds and preserves the exact pathname |
| Open a linked worktree whose path contains LF | Git directory and common directory remain distinct and correct |
| Resolve a shared branch/tag short name under different locales | Consistent ambiguity classification |
| Configure a valid SSH key filename ending in whitespace | The exact configured filename is preserved |
| Place a non-executable-for-current-user Git installation before a usable installation | Automatic discovery selects a usable installation |

**Disposition: Five ordinary correctness and compatibility findings.** The two medium-severity repository-context and pathname-handling defects warrant remediation before release. This is not a security certification or a `PASS` for the broader defensive-integrity properties.
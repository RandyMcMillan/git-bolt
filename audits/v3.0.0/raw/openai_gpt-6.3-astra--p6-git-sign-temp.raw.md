# git-bolt v3.0.0 — p6-git-sign-temp review

**Candidate:** `ba0bdf954c45822f3ceea865d827a54f192890e6`  
**Review method:** Static inspection of the three supplied source files.

I can review ordinary Rust correctness, Git interoperability, configuration compatibility, and operational reliability. I can’t perform the requested vulnerability-discovery audit or provide verification-bypass triggers. The findings below are limited to functional correctness and compatibility issues.

The referenced specifications, canonicalization implementation, and integration callers were not supplied, so I have not assumed their behavior or claimed end-to-end specification conformance.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P6-01 | Medium | `src/sign.rs` | OpenPGP program selection does not respect Git configuration precedence |
| P6-02 | Medium | `src/sign.rs` | Signature attachment changes the signed payload for bodyless commits without a terminal LF |
| P6-03 | Low | `src/git.rs` | Unix repository paths ending in a carriage return are decoded incorrectly |
| P6-04 | Low | `src/sign.rs` | Configuration trimming changes legitimate signing program and key paths |
| P6-05 | Low | `src/git/temp.rs` | Temporary-directory cleanup failures are unobservable |

---

## P6-01 — Medium — OpenPGP program selection disagrees with Git configuration precedence

**Location:** `src/sign.rs`, `SigFormat::program`

```rust
Self::OpenPgp => (&["gpg.openpgp.program", "gpg.program"], "gpg"),
```

```rust
for k in keys {
    if let Some(p) = cfg_path(repo, k)? {
        return Ok(p);
    }
}
```

**Concrete failure mode**

Git treats `gpg.program` and `gpg.openpgp.program` as aliases for the OpenPGP program setting. Their effective value is determined by configuration processing order.

The implementation instead establishes a fixed preference for `gpg.openpgp.program`, independently of configuration order.

For example:

1. A developer's global Git configuration specifies `gpg.openpgp.program` for their normal signing installation.
2. A repository's local configuration specifies `gpg.program` for a different, repository-specific installation.
3. Stock Git creates the signed commit using the local setting.
4. `git-bolt` selects the global `gpg.openpgp.program` because it queries that spelling first.
5. Re-signing can fail despite the original commit having been signed successfully using the developer's effective Git configuration.

The signer identity comparison does not correct this discrepancy. It may simply turn the incorrect program selection into a failed re-signing operation.

**Minimal defensive fix**

Resolve both OpenPGP configuration aliases in Git's configuration traversal order rather than querying them independently.

For example, obtain the records using:

```text
git config --null --get-regexp ^gpg\.(openpgp\.)?program$
```

Parse the NUL-terminated `key\nvalue` records in their emitted order and select the last applicable assignment. Preserve the existing distinction between an absent configuration value and a configuration-command failure.

Add regression coverage for both alias orderings across global and repository-local configuration.

---

## P6-02 — Medium — Signature attachment changes the signed payload for bodyless commits without a terminal LF

**Location:** `src/sign.rs`, `attach_gpgsig_header` and `resign_payload`

```rust
let (hdr, body_opt) = split_header_body(unsigned_carrying);
let hdr = if body_opt.is_none() {
    hdr.strip_suffix(b"\n").unwrap_or(hdr)
} else {
    hdr
};
```

```rust
out.extend_from_slice(hdr);
out.push(b'\n');
out.extend_from_slice(fmt.sig_header_prefix());
out.extend_from_slice(norm.replace('\n', "\n ").as_bytes());
out.extend_from_slice(&unsigned_carrying[hdr.len()..]);
```

The replacement signature is generated over the original supplied bytes:

```rust
SigFormat::Ssh =>
    ssh_sign_raw(repo, &program, &tmp_dir, unsigned_carrying)?,
SigFormat::OpenPgp | SigFormat::X509 =>
    gpg_sign_raw(repo, &program, unsigned_carrying)?,
```

**Concrete failure mode**

Consider the helper-level case of a bodyless commit whose final header has no terminating LF.

1. The unsigned payload ends with the last header's final byte.
2. The signing backend signs precisely that payload.
3. `attach_gpgsig_header` inserts an LF after that final byte so the signature can begin on a new header line.
4. When Git reconstructs the unsigned payload by removing the appended signature header, the preceding LF belongs to the preceding non-signature header.
5. The reconstructed payload differs from the originally signed payload by one byte.

The existing test covers the related but distinct terminal-LF case:

```rust
"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262\n",
```

It checks the extracted armor but does not assert exact equality of `stripped.unsigned_raw` and the original unsigned input.

This is a helper-level interoperability defect. Whether the release's production writer supplies the no-terminal-LF case cannot be established from this partition.

**Minimal defensive fix**

Make the payload representation used for signing identical to the representation Git will reconstruct.

If preserving a bodyless commit without its terminal LF is required, insert the signature at an existing header-block boundary that permits byte-exact removal, rather than appending it after an unterminated header. If that representation is unsupported, reject it explicitly before invoking the signer.

Do not silently normalize the commit if the frozen canonicalization rules require preserving those bytes.

Extend the tests to assert:

```rust
assert_eq!(stripped.unsigned_raw, unsigned.as_bytes());
```

Cover all three representations:

| Representation | Required property |
|---|---|
| Header section followed by `\n\n` and a body | Exact payload round trip |
| Bodyless, terminal LF | Exact payload round trip |
| Bodyless, no terminal LF | Exact payload round trip or explicit unsupported-input error |

Integration coverage should additionally verify the resulting commit using stock Git's signature verification, for both repository object formats.

---

## P6-03 — Low — Unix paths ending in a carriage return are decoded incorrectly

**Location:** `src/git.rs`, `GitRepo::open_internal`, `chomp_eol`

```rust
let raw_lines: Vec<&[u8]> = stdout
    .split(|&b| b == b'\n')
    .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
    .collect();
```

```rust
fn chomp_eol(b: &[u8]) -> &[u8] {
    let b = b.strip_suffix(b"\n").unwrap_or(b);
    b.strip_suffix(b"\r").unwrap_or(b)
}
```

The latter is used when decoding the worktree path:

```rust
let raw = chomp_eol(&o.stdout);
```

**Concrete failure mode**

On Unix, carriage return is a legal filename byte. Git's ordinary Unix command output is LF-terminated.

For a worktree path whose final component ends in a literal carriage return, the output consists of the pathname bytes followed by Git's LF terminator.

`chomp_eol` removes both bytes. Consequently:

- `git rev-parse --show-toplevel` reports the actual pathname.
- `GitRepo::work_tree()` returns a different pathname.
- A legitimate repository can be reported as having an incorrect or nonexistent worktree.

The same unconditional carriage-return handling also applies to the Git-directory and common-directory records.

The Unix `OsStrExt::from_bytes` conversion correctly preserves arbitrary pathname bytes, but this earlier transformation defeats that preservation for terminal carriage returns.

**Minimal defensive fix**

Separate pathname-output decoding from textual-output decoding.

For Unix pathname output, remove exactly the Git LF terminator:

```rust
#[cfg(unix)]
fn chomp_git_path_eol(bytes: &[u8]) -> &[u8] {
    bytes.strip_suffix(b"\n").unwrap_or(bytes)
}
```

Likewise, do not strip `\r` from Unix pathname records after splitting the `rev-parse` output.

Keep any platform-specific textual line-ending handling separate from raw pathname handling.

Add Unix-only tests for paths ending in a carriage return and verify byte-for-byte equality through `OsStrExt::as_bytes()`.

---

## P6-04 — Low — Configuration trimming changes legitimate signing program and key paths

**Location:** `src/sign.rs`, `cfg_nonempty`, `cfg_path`, `expand_cfg_path`

```rust
fn cfg_nonempty(repo: &GitRepo, key: &str) -> Result<Option<String>, String> {
    Ok(repo.config_get_checked(key)?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty()))
}
```

```rust
fn cfg_path(repo: &GitRepo, key: &str) -> Result<Option<String>, String> {
    cfg_nonempty(repo, key)?
        .map(|raw| expand_cfg_path(repo, key, raw))
        .transpose()
}
```

There is additional trimming after path expansion:

```rust
let expanded = String::from_utf8(out.stdout)
    .map_err(|_| format!("non-UTF-8 {key} path"))?
    .trim_end_matches(['\r', '\n'])
    .to_owned();
```

**Concrete failure mode**

Git configuration permits quoted values containing significant leading and trailing whitespace. Such whitespace is also legal in Unix filenames.

1. Git configuration contains a quoted signing-program pathname or SSH signing-key pathname ending in a space.
2. Git configuration parsing preserves that space.
3. `GitRepo::config_get_checked` correctly obtains the value through NUL-terminated output.
4. `cfg_nonempty` removes the significant trailing space.
5. Re-signing attempts to use a different pathname and can report a missing signing program or key.

The use of `str::trim()` is broader than ASCII-space removal: it also removes Unicode whitespace that may legitimately be part of a pathname.

The expanded-path branch similarly removes an arbitrary number of trailing CR and LF characters, rather than removing precisely the output terminator.

**Minimal defensive fix**

Distinguish configuration tokens from configuration pathnames.

For pathname-valued settings, retain the exact nonempty value:

```rust
fn cfg_path_value(
    repo: &GitRepo,
    key: &str,
) -> Result<Option<String>, String> {
    Ok(repo.config_get_checked(key)?
        .filter(|s| !s.is_empty()))
}
```

When requesting Git's path expansion, use NUL-terminated output:

```rust
repo.run_output([
    "config",
    "--null",
    "--type=path",
    "--get",
    "--",
    key,
])?
```

Remove exactly one terminating NUL, using the same approach already implemented in `GitRepo::config_get_checked`.

Retain token normalization only for settings whose documented grammar actually calls for it, such as enumerated configuration values.

---

## P6-05 — Low — Temporary-directory cleanup failures are unobservable

**Location:** `src/git/temp.rs`, `impl Drop for TempDirGuard`

```rust
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
```

**Concrete failure mode**

A routine filesystem cleanup failure can leave temporary directories behind without any observable indication.

For example, on Windows:

1. A signing operation creates its temporary directory.
2. A file in that directory remains temporarily open by another process without delete sharing.
3. The signing operation completes and the guard is dropped.
4. `remove_dir_all` returns a sharing-related error.
5. The error is discarded and the temporary directory remains on disk.

Once the guard has been dropped, the crate no longer retains the path for a later cleanup attempt. Repeated occurrences can accumulate stale scratch directories.

This is an operational reliability issue rather than evidence that the exclusive directory-creation logic is incorrect.

**Minimal defensive fix**

Keep `Drop` as best-effort fallback cleanup, but provide an explicit fallible cleanup operation:

```rust
pub(crate) fn close(mut self) -> Result<(), String> {
    match fs::remove_dir_all(&self.0) {
        Ok(()) => {
            self.0.clear();
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            self.0.clear();
            Ok(())
        }
        Err(e) => Err(format!(
            "remove temporary directory {}: {e}",
            self.0.display()
        )),
    }
}
```

Correspondingly, make the destructor skip an empty path:

```rust
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
```

Use explicit cleanup on normal completion paths where cleanup errors can be reported. Preserve the original operation error when cleanup also fails, rather than replacing the original diagnostic.

An `Option<PathBuf>` representation would be a cleaner alternative to the empty-path sentinel.

---

## Recommended regression matrix

| Test | Source file | Expected result |
|---|---|---|
| Global `gpg.openpgp.program`, local `gpg.program` | `src/sign.rs` | Same effective program as stock Git |
| Global `gpg.program`, local `gpg.openpgp.program` | `src/sign.rs` | Same effective program as stock Git |
| Bodyless signed commit with terminal LF | `src/sign.rs` | Byte-exact unsigned payload reconstruction |
| Bodyless signed commit without terminal LF | `src/sign.rs` | Byte-exact reconstruction or explicit rejection |
| SHA-1 and SHA-256 signed commit round trips | `src/sign.rs` | Successful stock Git signature verification |
| Unix worktree pathname ending in CR | `src/git.rs` | Exact pathname preservation |
| Quoted signing-key pathname ending in space | `src/sign.rs` | Exact configured pathname preservation |
| Temporary-directory removal failure | `src/git/temp.rs` | Observable cleanup diagnostic |

## Partition conclusion

**Functional review result: 2 Medium, 3 Low findings.**

P6-01 and P6-02 should receive priority before release because they concern interoperability between stock Git's signing behavior and `git-bolt`'s re-signing implementation.

This is not a security clearance or a complete v3 specification-conformance verdict. In particular, this partition does not contain the H1/H3 canonical digest implementations, link verifier, frontier catalog implementation, Notebook continuity implementation, or CLI exit-code mapping needed to establish those broader properties.
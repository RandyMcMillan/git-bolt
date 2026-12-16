# Audit of partition `p6-git-sign-temp` (`src/git.rs`, `src/git/temp.rs`, `src/sign.rs`) — `v3.0.0-r2` @ `fbec95af`

**Result: no Critical or High defects found; 2 Medium and 7 Low findings.**

This was a read-only review of the three files; nothing was compiled or run. `canonical.rs` helpers used here (`split_header_body`, `HeaderBlocks`, `join_header_body`, `canonicalize_mode`, `is_git_consistent_blob_mode`, `validate_tree_entry_name`) are outside the partition and were assumed correct. Claims about stock Git behaviour are from memory of Git's source and are marked where the version boundary is uncertain.

No concrete defect was found in the `cat-file --batch-command` framing, the 64 MiB pre-allocation bound, the commit/tag header parsers, the armor/base64/OpenPGP/CMS/SSHSIG wire parsers, the signer-identity equality check, or temp-directory creation.

---

## P6-01 — Medium — `GIT_BOLT_REAL_GIT` accepts a cwd-relative path, despite the "never execute `./git`" guarantee

**Location:** `src/git.rs`, `resolve_real_git_with`

```rust
let resolved = if p.is_absolute() {
    p
} else {
    fs::canonicalize(&p).map_err(|_| format!("{env_override}={} must be an absolute path to an executable file", p.display()))?
};
```

**Failure mode:**
1. The user or a CI image exports `GIT_BOLT_REAL_GIT=git` (or `bin/git`), expecting a PATH lookup. The error text says relative values are rejected, but that text only appears when `canonicalize` fails.
2. `git-bolt` runs, directly or via a hook, with cwd at the top of an untrusted checkout that tracks an executable file `git`.
3. `canonicalize("git")` resolves to `<worktree>/git`, `is_executable_file` passes, and every subsequent Git call executes attacker-controlled code.

The PATH branch explicitly skips relative entries for exactly this reason; the override branch reopens it.

**Fix:** reject relative values outright.

```rust
let p = PathBuf::from(explicit_raw);
if !p.is_absolute() {
    return Err(format!("{env_override}={} must be an absolute path to an executable file", p.display()));
}
```

---

## P6-02 — Medium — Shallow-graft set is snapshotted once at `open` and never refreshed or revalidated

**Location:** `src/git.rs`, `GitRepo::open_internal` and `GitRepo::reset_batch`

```rust
let raw = fs::read_to_string(&shallow_file)...            // only read site
...
pub(crate) fn reset_batch(&mut self) { self.batch = None; }   // objects refreshed, shallow not
```

`reset_batch` is documented for a `GitRepo` "kept open across a repack", so long-lived handles are an intended use. The object reader is renewed, but `shallow` / `shallow_sha256` stay frozen.

**Failure mode:**
1. Process A opens the repo while `X` is listed in `.git/shallow`.
2. A concurrent `git fetch --unshallow` or `--deepen` removes `X` from the file and adds its parents to the store.
3. Process A still answers `is_shallow_graft(X) == true`. A caller that elides parents at grafts stops the ancestry walk at `X`, while the new `cat-file` child can now read the real, unchecked parents.
4. Whether this becomes a stamp over unverified ancestry depends on the callers in other partitions; here the snapshot simply has no way to detect that it is stale.

The reverse direction (a new graft unknown to the snapshot) fails closed as `Missing`. There is also no size/mtime/inode fingerprint, so a racy rewrite between `symlink_metadata` and `read_to_string` goes undetected too.

**Fix:**
- Factor the shallow load into `fn load_shallow(&mut self)` that also records `(len, mtime, ino)` or a BLAKE3 of the file bytes.
- Call it from `reset_batch`.
- Expose `shallow_unchanged() -> Result<bool, String>` and require callers to check it before sealing a checkpoint or stamp; treat a change as a concurrent store edit (retry or exit 2).

---

## P6-03 — Low — "No lazy fetch" boundary depends on Git version, and nothing checks the version

**Location:** `src/git.rs`, `scrubbed_git_cmd`, `BatchProc::spawn`, `annotate_missing`

```rust
cmd.arg("--no-replace-objects").env("GIT_NO_REPLACE_OBJECTS", "1").env("GIT_NO_LAZY_FETCH", "1");
...
cmd.args(["cat-file", "--batch-command"])....stderr(Stdio::null());
```

**Failure mode:**
- `--batch-command` needs Git ≥ 2.36. I believe `GIT_NO_LAZY_FETCH` is only honoured from about Git 2.45 (the `--no-lazy-fetch` option arrived around 2.44); please confirm the exact boundary.
- On a Git in between, a `contents`/`info` query for an absent object in a promisor clone makes `cat-file` spawn `git fetch` against the promisor remote. That means network access, credential helpers, and a Missing-vs-present answer supplied by the untrusted remote at verify time.
- `annotate_missing` still tells the user that "git-bolt disables lazy network fetches".
- On Git < 2.36 the child exits with a usage error that `stderr(Stdio::null())` hides; the user sees only "unexpected EOF from git cat-file --batch-command".

**Fix:** in `open_internal`, run `git version` once and fail with a clear message below the minimum that honours `GIT_NO_LAZY_FETCH`. Alternatively, refuse promisor repositories (`is_partial_clone()`) on older Git.

---

## P6-04 — Low — OpenPGP v5 signatures are rejected although v5 issuer fingerprints are accepted

**Location:** `src/sign.rs`, `validate_openpgp_wire` and `scan_openpgp_subpackets`

```rust
4 | 6 => { let width = if body[0] == 4 { 2 } else { 4 }; ...
v => Err(format!("unsupported OpenPGP signature version {v}")),
...
matches!((data.first(), data.len()), (Some(4), 21) | (Some(5 | 6), 33))
```

**Failure mode:** GnuPG 2.3+/2.4 with a v5 (LibrePGP) key, which I believe is the default for Ed448 keys, emits version-5 signature packets. These use the v4 layout with 2-octet subpacket counts. The original-signature check fails with "unsupported OpenPGP signature version 5", so such users can never get a re-signed `bolt-links` commit. The `Some(5)` fingerprint arm is dead code, since v5 keys always produce v5 signatures.

**Fix:**

```rust
4 | 5 | 6 => { let width = if body[0] == 6 { 4 } else { 2 }; ...
```

---

## P6-05 — Low — Payload differs from Git's for headers that start with `gpgsig` but are not the two known spellings

**Location:** `src/sign.rs`, `extract_and_strip_gpgsig`

```rust
if first_line.starts_with(foreign_prefix) { return Err(...) }
if let Some(first_armor) = first_line.strip_prefix(expected_prefix) { ... }
kept.push(block.raw);
```

**Failure mode:**
1. Git's `parse_buffer_signed_by_header` drops every header whose line starts with `gpgsig` from the signed payload (for example `gpgsig-sha512 …` or `gpgsigX …`).
2. Here such a block is neither stripped nor rejected; it lands in `unsigned_raw` and in the re-signed payload.
3. A commit Git reports as validly signed then fails with "original … signature did not verify" — a false failure on an intact object.
4. If such a header is introduced between strip and re-sign, bolt's new signature covers bytes Git excludes, so Git reports a bad signature.

**Fix:** make the fail-closed check prefix-based.

```rust
if first_line.starts_with(b"gpgsig") && !first_line.starts_with(expected_prefix) {
    return Err(format!("commit carries unsupported signature header in {} repository (not re-signed)", fmt.as_str()));
}
```

---

## P6-06 — Low — One non-UTF-8 refname aborts every ref enumeration

**Location:** `src/git.rs`, `for_each_ref_oid_filtered` (and `decode_git_line` via `head_symref`)

```rust
let refname = std::str::from_utf8(ref_b).map_err(|_| "non-UTF-8 refname in for-each-ref".to_string())?;
```

**Failure mode:** Git refnames may contain arbitrary bytes ≥ 0x80. An untrusted remote publishes `refs/tags/v1\xe9`, and `git fetch --tags` stores it. From then on `refs_with_detached_head`, `for_each_ref_oid` and `for_each_direct_ref_oid` fail for the whole repository, which blocks every all-refs scan and any rollback that enumerates refs. The error names no ref, so the user cannot tell which one to delete. This fails closed, but it is a persistent denial of service controlled by the remote.

**Fix:** do not skip silently. Either carry refnames as bytes, or keep the hard error but include the escaped offending name (`sanitize_for_tty(&String::from_utf8_lossy(ref_b))`) and the OID. Give `head_symref` the same diagnostic.

---

## P6-07 — Low — Signer binaries are resolved through unfiltered `PATH`, with a hard-coded bare `ssh-keygen` fallback

**Location:** `src/sign.rs`, `scrubbed_signer_cmd`, `verify_ssh_sig`, `resolve_ssh_key`

```rust
let mut cmd = Command::new(program);          // "gpg" / "gpgsm" / "ssh-keygen" / defaultKeyCommand argv[0]
...
run_one(program).or_else(|err| if program == "ssh-keygen" { Err(err) } else { run_one("ssh-keygen").map_err(|_| err) })
```

**Failure mode:** `git.rs` drops relative `PATH` entries so a `./git` in an untrusted worktree is never run. The signer path has no such filter. With `PATH=.:…` or an empty PATH element, a tracked executable `./ssh-keygen`, `./gpg` or `./gpgsm` in the checkout runs during re-sign. The fallback applies even when `gpg.ssh.program` is an absolute path to a signing-only wrapper, so the verification step is delegated to whatever `ssh-keygen` comes first on PATH. Stock Git has the same exposure when signing, so this adds little beyond the fallback, but it is inconsistent with the hardening in `git.rs`.

**Fix:** add a `resolve_tool(name)` helper that returns names containing a path separator unchanged and otherwise searches only absolute `PATH` directories (reusing `is_executable_file`). Use it for the default programs, the fallback, and `defaultKeyCommand` argv[0].

---

## P6-08 — Low — Signing scratch directories can be orphaned inside `.git`

**Location:** `src/git/temp.rs`, `impl Drop for TempDirGuard`; `src/sign.rs`, `PrivateTempDir::new`

```rust
fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
...
TempDirGuard::create_in(git_dir, "resign")
```

**Failure mode:** re-signing blocks on pinentry or a hardware-key touch. Ctrl-C there, or any `SIGKILL`, `process::exit` or abort, skips `Drop`. `.git/git-bolt-resign-<hex>/` (payload, `key.pub`, `orig.sig`) then stays forever, because nothing sweeps it. Removal errors are also discarded, so a failed cleanup is silent as well.

**Fix:** at the start of `PrivateTempDir::new`, remove sibling `git-bolt-resign-*` directories older than a generous threshold (for example one hour), using `symlink_metadata` and acting only on real directories. Optionally surface `remove_dir_all` failures as a warning.

---

## P6-09 — Low (conditional) — Scrubbing `GIT_DIR` can make bolt verify a different repository than the one requested

**Location:** `src/git.rs`, `scrubbed_git_cmd` and `GitRepo::open`

```rust
for var in ["GIT_DIR", "GIT_WORK_TREE", ...] { cmd.env_remove(var); }
...
pub fn open(dir: Option<&Path>) -> Result<Self, String> { Self::open_internal(dir, None) }
```

**Failure mode:**
1. The user runs `git --git-dir=/srv/a.git bolt verify` (or `GIT_DIR=/srv/a.git git bolt …`) from inside the worktree of repository B.
2. Git exports `GIT_DIR` to the external command.
3. `open(None)` strips it and discovers B from cwd.
4. B is verified, and exit 0 is reported for a repository the user did not name.

This applies only if the CLI in another partition does not route a present `GIT_DIR` to `open_with_git_dir` or reject it; I could not confirm either from here.

**Fix:** in the CLI entry (or in `open` when `dir.is_none()`), if `GIT_DIR` is set and non-empty, either call `open_with_git_dir` or fail with "GIT_DIR/--git-dir is not honoured; use -C".

---

## Cross-partition items I could not confirm from here

- **Corrupt object reported as `Missing`:** `cat-file` prints `<oid> missing` for a loose object whose header cannot be unpacked, and stderr is discarded. Check that no consumer of `StoreErrorKind::Missing` treats it more leniently than `Failed` outside the shallow, gitlink and promisor cases.
- **`GitOid::from_hex_auto`:** it classifies any 64-hex string as SHA-256, and `Dig` and the SHA-256 payload are both bare `[u8; 32]`. Check that no pin, anchor or refname parser feeds a BLAKE3 hex through it in a SHA-256 repository.
- **`parse_git_tree_oid`:** it is documented as "strictly parse" but does not check entry ordering or duplicate names. Confirm this is enforced elsewhere before v3 path or `g=` gitlink maps are built from its output.
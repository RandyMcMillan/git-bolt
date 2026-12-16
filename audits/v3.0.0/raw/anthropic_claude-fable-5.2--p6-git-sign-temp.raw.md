# Audit of partition `p6-git-sign-temp` (`src/git.rs`, `src/git/temp.rs`, `src/sign.rs`)

**Result: 12 concrete findings (3 Medium, 9 Low). No Critical or High defects found.**

This is a source-only review; nothing was compiled or run. The helpers `split_header_body`, `HeaderBlocks`, `join_header_body`, `canonicalize_mode`, `validate_tree_entry_name` and `decode_lower_hex` live outside this partition, so I assumed they behave as their call sites imply. Claims about upstream Git and GnuPG behaviour are from memory and are flagged where they need confirming.

The `cat-file --batch-command` framing, the pre-allocation size limit, the `gpgsig` strip/attach logic, the signer-identity equality check, and the base64/OpenPGP/ASN.1 parsers held up; I found no desync, panic, or injection path in them.

---

## Medium

### P6-01 — Medium — Scrubbing `GIT_DIR` and rediscovering from cwd silently targets the wrong repository

**Location:** `src/git.rs`, `scrubbed_git_cmd` and `GitRepo::open_internal`

```rust
for var in ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", ...] { cmd.env_remove(var); }
...
let mut cmd = scrubbed_git_cmd(&real_git, explicit_git_dir);   // None for GitRepo::open
if let Some(d) = dir { cmd.arg("-C").arg(d); }
cmd.args(["rev-parse", "--path-format=absolute", "--git-dir", ...]);
```

**Failure mode:**
1. The user runs `git --git-dir=/srv/prod.git bolt verify` (or the common dotfiles alias `git --git-dir=$HOME/.cfg --work-tree=$HOME bolt …`) while cwd is inside an unrelated repository `~/src/foo`.
2. Git exports `GIT_DIR=/srv/prod.git` to the `git-bolt` external command.
3. `GitRepo::open(None)` drops `GIT_DIR` and discovers from cwd, so it opens `~/src/foo/.git`.
4. Every later read, verify, stamp or re-sign runs against `foo`. The user gets exit `0` for a repository they did not name, and any mutating command rewrites the wrong one.
5. If cwd is not in a repository, the result is a confusing "not a git repository" error instead.

The same applies to any hook that calls `open(None)` under a `--git-dir`/`--work-tree` split layout. Only the reference-transaction path uses `open_with_git_dir`. The scrub is deliberate (Audit I6), but the mismatch case is unhandled.

**Fix:** In `open_internal`, when `explicit_git_dir.is_none()` and `GIT_DIR` is set and non-empty, do one of:
- Route through `open_with_git_dir(GIT_DIR)`, which still scrubs the object, alternate, index and work-tree variables.
- Resolve both paths and return `Err("GIT_DIR=<x> names a different repository than the one discovered from cwd")` when the canonical paths differ.

Never proceed silently.

### P6-02 — Medium — `GIT_NO_LAZY_FETCH=1` is relied on without a Git version gate

**Location:** `src/git.rs`, `scrubbed_git_cmd` (and the module doc claim "lazy promisor fetches cannot hijack reads")

```rust
cmd.arg("--no-replace-objects").env("GIT_NO_REPLACE_OBJECTS", "1").env("GIT_NO_LAZY_FETCH", "1");
```

**Failure mode:** As far as I recall, `GIT_NO_LAZY_FETCH` only exists from Git 2.45 and the May 2024 maintenance releases; please confirm against your minimum supported Git. `cat-file --batch-command` exists from 2.36, so an unpatched 2.36–2.44 runs this code and ignores the variable.

1. On such a Git, in a partial clone, `info`/`contents` for an absent OID makes `cat-file` spawn `git fetch` against the promisor remote.
2. That means network I/O, credential helpers and transport commands inside a tool that promises none.
3. `BatchProc` uses `stderr(Stdio::null())` and has no timeout, so the read blocks indefinitely.
4. Inside a reference-transaction hook this is a fetch nested in a ref transaction.
5. An object that should be reported `Missing` can be fetched from the untrusted remote and then treated as locally present.

**Fix:** Probe `git version` once in `open_internal`. Then either refuse versions that lack the variable, or refuse when `is_partial_clone()` is true on such a version. Optionally add `GIT_TERMINAL_PROMPT=0` and an empty protocol allow-list on the batch process as defence in depth.

### P6-03 — Medium — One non-UTF-8 refname makes every ref enumeration fail

**Location:** `src/git.rs`, `for_each_ref_oid_filtered`, `decode_git_line`/`head_symref`, `refs_with_detached_head`

```rust
let refname = std::str::from_utf8(ref_b).map_err(|_| "non-UTF-8 refname in for-each-ref".to_string())?;
...
if self.head_symref()?.is_none() {          // decodes the branch name just to test "detached?"
```

**Failure mode:**
1. Git on Unix accepts refnames with arbitrary high bytes. An untrusted remote advertises `refs/tags/v1\xff`, and it is fetched.
2. Every call to `for_each_ref_oid`, `for_each_direct_ref_oid` or `refs_with_detached_head` now returns `Err` for the whole repository.
3. All whole-repo verification, frontier and rollback paths become errors until the user finds and deletes the ref by hand.
4. Being on a branch with a non-UTF-8 name breaks `refs_with_detached_head` on its own, even though only "symbolic or not" is needed.

This is a remotely triggerable, persistent denial of service. It is reported as a tool error, not as a verification result, and it conflicts with the stated non-UTF-8 refname support.

**Fix:**
- Carry refnames as bytes internally: add `for_each_ref_oid_bytes -> Vec<(Vec<u8>, GitOid)>` and use it for verification and enumeration.
- Keep the `String`-returning 1.x wrappers, and have them fail only for the offending entry.
- In `refs_with_detached_head`, decide "detached" from the `symbolic-ref -q` exit code alone, without decoding stdout.

---

## Low

### P6-04 — Low — Unix fallback paths are probed on Windows as drive-relative paths

**Location:** `src/git.rs`, `resolve_real_git_with`

```rust
let fallbacks = ["/opt/homebrew/bin/git", "/usr/local/bin/git", "/usr/bin/git"].into_iter().map(PathBuf::from);
```

**Failure mode:** On Windows these resolve against the current drive (`C:\usr\bin\git`), and `is_executable_file` only checks `is_file()`. If no `git.exe` is on an absolute `PATH` entry (a service or CI shell, say), any local user who can create `C:\usr\bin\git` gets their binary executed as "real git". The `PATH` loop filters with `is_absolute()`; the fallbacks do not.

**Fix:** Gate the fallback list with `#[cfg(unix)]`, and apply `.filter(|p| p.is_absolute())` to all candidates.

### P6-05 — Low — `GIT_BOLT_REAL_GIT` accepts a bare or relative name, so the validated file is not the one executed

**Location:** `src/git.rs`, `resolve_real_git_with`

```rust
let p = PathBuf::from(explicit_raw);
if !is_executable_file(&p) { ... }
if is_avoided(&p) { ... }
return Ok(p);
```

**Failure mode:** With `GIT_BOLT_REAL_GIT=git`, `fs::metadata("git")` and `canonicalize` look at `./git` in cwd. `Command::new("git")` then does a `PATH` search instead.
- If cwd contains an executable `git`, both checks pass against that file while the binary actually run is whatever is first on `PATH`. That can be the wrapper shim the `avoid_exe` check exists to prevent, giving unbounded recursion.
- If cwd has no `git`, a working `PATH` git is rejected as "not an executable file".

**Fix:** Require `p.is_absolute()` for the override, or canonicalize it and return the absolute path.

### P6-06 — Low — Object-format mismatch is not rejected before reaching `cat-file`

**Location:** `src/git.rs`, `begin_batch`, `object_info`, `read_object`

```rust
pub fn object_info(&mut self, oid: &Oid) -> ... { self.object_info_oid(&GitOid::Sha1(*oid)) }
pub fn read_object(&mut self, oid: &Oid) -> ... { self.read_object_oid(&GitOid::Sha1(*oid)) }
```

**Failure mode:** In a SHA-256 repository, a 40-hex string is not a full OID. Git treats it as an abbreviation or a refname (for example an attacker-pushed `refs/heads/<40hex>`).
- If it resolves, the `got_hex != hex` check catches it and returns `Failed`, at the cost of killing the batch process.
- If it does not resolve, the caller gets `StoreErrorKind::Missing`. Callers that treat `Missing` as benign (shallow boundaries, optional objects) then accept a wrong-format query as "absent".

The other 1.x wrappers (`hash_object_write`, `for_each_ref`) call `require_sha1`; these two do not.

**Fix:** At the top of `begin_batch`, add `if oid.format() != self.object_format { return Err(StoreError::failed("oid format does not match repository object format")); }`.

### P6-07 — Low — `annotate_missing` spawns up to two `git config` processes per missing object

**Location:** `src/git.rs`, `annotate_missing` / `is_partial_clone`

```rust
if e.kind == StoreErrorKind::Missing && self.is_partial_clone() {
```

**Failure mode:** Each `Missing` probe forks one or two subprocesses, uncached, and discards their errors with `.ok().flatten()` / `is_ok_and`. Walks that probe many absent objects (shallow boundaries, absent submodule commits, pin lookups) multiply process spawns. An untrusted history can drive that count.

**Fix:** Cache the result in a `OnceCell<bool>` on `GitRepo`, or compute it lazily only when formatting the final user-facing error.

### P6-08 — Low — `refs_with_detached_head` omits other worktrees' detached `HEAD`s

**Location:** `src/git.rs`, `refs_with_detached_head`

```rust
let mut refs = self.for_each_ref_oid(None)?;
if self.head_symref()?.is_none() { ... refs.push(("HEAD".to_owned(), head_oid)); }
```

**Failure mode:** `for-each-ref` lists only the current worktree's per-worktree refs. A commit checked out detached in a linked worktree is reachable to Git but absent from this list. A whole-repository verification run from the main worktree can therefore report success without having examined it.

**Fix:** Enumerate `<common_dir>/worktrees/*`, resolve `worktrees/<id>/HEAD` for each via `rev-parse --verify`, and append the detached ones. If the narrower scope is intended, document it.

### P6-09 — Low — Signer program resolution diverges from Git

**Location:** `src/sign.rs`, `SigFormat::program`

```rust
Self::OpenPgp => (&["gpg.openpgp.program", "gpg.program"], "gpg"),
Self::X509 => (&["gpg.x509.program", "gpgsm.program"], "gpgsm"),
```

**Failure mode:**
- To my knowledge Git has no `gpgsm.program` key and ignores it. `git-bolt` will execute whatever it names for both verification and signing.
- I recall Git treating `gpg.program` and `gpg.openpgp.program` as one variable where the last value in config order wins. Here `gpg.openpgp.program` always wins. A global `gpg.openpgp.program` plus a repo-local `gpg.program` therefore re-signs with a different binary from the one that made the original signature.

The result is spurious re-sign failures, or an unintended program being run.

**Fix:** Drop `gpgsm.program`. For OpenPGP, resolve with `git config --get-regexp '^gpg\.(openpgp\.)?program$'` and take the last entry.

### P6-10 — Low — OpenPGP v5 signatures are rejected although v5 fingerprints are accepted

**Location:** `src/sign.rs`, `validate_openpgp_wire` / `scan_openpgp_subpackets`

```rust
4 | 6 => { ... }
v => Err(format!("unsupported OpenPGP signature version {v}")),
...
matches!((data.first(), data.len()), (Some(4), 21) | (Some(5 | 6), 33))
```

**Failure mode:** GnuPG 2.3+/LibrePGP v5 keys emit version-5 signature packets, if I have the GnuPG behaviour right. For those users the original signature fails wire validation, and the error reads "original openpgp commit signature did not verify…", which is misleading. The `Some(5 | …)` fingerprint branch is unreachable for these signatures.

**Fix:** Either accept version 5 (same layout as v4 for this purpose, 2-octet subpacket counts), or remove the `5` fingerprint branch and return a specific "v5 signatures unsupported" error before the cryptographic-verification message.

### P6-11 — Low — `dearmor` and GnuPG disagree on what ends the armor header section

**Location:** `src/sign.rs`, `dearmor`

```rust
let blank = body.iter().position(|l| l.is_empty()).ok_or_else(malformed)?;
```

**Failure mode:** As I remember GnuPG's armor parser, a whitespace-only line ends the header section. This code requires a strictly empty line. Given an armor with a whitespace-only line, base64 block A, an empty line, then block B:
- `validate_openpgp_wire` inspects only B.
- gpg decodes A‖B.

The "exactly one signature packet with issuer" check therefore covers different bytes from the ones gpg verifies. The single-`VALIDSIG` rule and `ERRSIG`/`BADSIG` rejection currently contain it, so this is a parser differential in a security gate, not an exploit.

**Fix:** Use `l.trim().is_empty()` for the separator, and reject any blank or whitespace-only line inside the base64 body.

### P6-12 — Low — Signing scratch directory leaks inside `.git` on abnormal exit

**Location:** `src/git/temp.rs`, `impl Drop for TempDirGuard`; `src/sign.rs`, `PrivateTempDir::new`

```rust
impl Drop for TempDirGuard { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
...
TempDirGuard::create_in(git_dir, "resign")
```

**Failure mode:** The signer is typically blocked on pinentry, a passphrase prompt or a hardware-key touch. Ctrl-C, SIGTERM or a panic-abort there skips `Drop`. Each interrupted re-sign leaves `.git/git-bolt-resign-<hex>/` behind, holding the commit payload, `key.pub` and `*.sig`. Nothing ever sweeps them. On Windows, a `remove_dir_all` failure caused by a still-open handle is silently discarded as well.

**Fix:** At `PrivateTempDir::new`, best-effort remove stale `git-bolt-resign-*` siblings older than a few minutes, checking with `symlink_metadata` that each is a real directory. Alternatively, create under `$GIT_DIR/bolt-tmp/` and sweep that.

---

## Hardening notes (not counted as defects)

- **`resolve_full_refname`** returns `Ok(None)` for every non-zero `rev-parse` exit. A genuine Git failure is indistinguishable from "not a ref". Callers that gate `+blake3-` refname-pin checks on `Some(_)` should confirm they cannot skip a pin this way.
- **`scrubbed_git_cmd`** removes `GIT_GRAFT_FILE`, which re-enables the default `$GIT_DIR/info/grafts`. If any other partition walks history with `git rev-list` or `log` instead of raw parent headers, set `GIT_GRAFT_FILE` to an empty file.
- **`scrubbed_signer_cmd`** matches `GIT_` case-sensitively. Windows environment names are case-insensitive, so a mixed-case name survives the scrub.
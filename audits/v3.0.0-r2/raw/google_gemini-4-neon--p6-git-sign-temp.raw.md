### Findings — Partition `p6-git-sign-temp`

---

#### 1. `P6-1` — **Medium**: `resolve_full_refname` fails open on ambiguous refnames under non-English locales or `core.warnAmbiguousRefs=false`

- **Location:** `src/git.rs`, `GitRepo::resolve_full_refname` (lines 433–453)
  ```rust
  pub fn resolve_full_refname(&self, rev: &str) -> Result<Option<String>, String> {
      if rev.is_empty() {
          return Ok(None);
      }
      let out = self.run_output(["rev-parse", "--verify", "--symbolic-full-name", "--end-of-options", rev])?;
      if !out.status.success() {
          return Ok(None);
      }
      let trimmed = Self::decode_git_line(&out.stdout, "refname")?;
      if trimmed.is_empty() {
          if String::from_utf8_lossy(&out.stderr).contains("is ambiguous") {
              return Err(format!("revision {:?} is ambiguous (matches multiple refs)", sanitize_for_tty(rev)));
          }
          return Ok(None);
      }
  ```

- **Concrete Failure Mode:**
  When `rev` matches multiple refs (e.g., both `refs/heads/<name>` and `refs/tags/<name>`, including short `+blake3-` / `+blake3-v3-` pinned refnames), `git rev-parse --verify --symbolic-full-name` exits with status `0`, writes nothing to `stdout`, and relies on `stderr` to warn about ambiguity. `resolve_full_refname` only detects ambiguity by matching the English substring `"is ambiguous"` in `stderr`, which fails in two concrete scenarios:
  1. **Non-English locales (`LANG` / `LC_ALL` / `LANGUAGE`):** `scrubbed_git_cmd` does not force `LC_ALL=C`, and Git translates the ambiguity warning via gettext (e.g., `Warnung: Referenzname '...' ist mehrdeutig.` in `de_DE.UTF-8`, `le nom de référence '...' est ambigu.` in `fr_FR.UTF-8`, etc.). `stderr.contains("is ambiguous")` evaluates to `false`, so `resolve_full_refname` returns `Ok(None)` instead of `Err(...)`.
  2. **`core.warnAmbiguousRefs=false`:** If `core.warnAmbiguousRefs = false` is configured in the user's Git config or in an untrusted repository's `.git/config`, Git suppresses the stderr warning entirely even in the `C` locale. `resolve_full_refname` again returns `Ok(None)` instead of failing closed on ambiguity.

  In either case, callers treat an ambiguous refname as a non-ref revision (skipping refname-pin checks or silently resolving via `rev_parse_oid`'s fallback precedence) rather than rejecting the ambiguity.

- **Minimal Defensive Fix:**
  Force the `C` locale and `core.warnAmbiguousRefs=true` when running `rev-parse` in `resolve_full_refname`:
  ```rust
  let out = self
      .cmd()
      .env("LC_ALL", "C")
      .env_remove("LANGUAGE")
      .args(["-c", "core.warnAmbiguousRefs=true", "rev-parse", "--verify", "--symbolic-full-name", "--end-of-options", rev])
      .output()
      .map_err(|e| format!("run git: {e}"))?;
  ```

---

#### 2. `P6-2` — **Low**: `resolve_real_git_with` resolves relative `GIT_BOLT_REAL_GIT` values against CWD instead of rejecting them

- **Location:** `src/git.rs`, `resolve_real_git_with` (lines 183–197)
  ```rust
  if let Some(explicit_raw) = env::var_os(env_override).filter(|s| !s.is_empty()) {
      let p = PathBuf::from(explicit_raw);
      let resolved = if p.is_absolute() {
          p
      } else {
          fs::canonicalize(&p).map_err(|_| format!("{env_override}={} must be an absolute path to an executable file", p.display()))?
      };
      if !is_executable_file(&resolved) {
          return Err(format!("{env_override}={} is not an executable file", resolved.display()));
      }
  ```

- **Concrete Failure Mode:**
  Although the error message states `{env_override}=... must be an absolute path to an executable file` and the `PATH` scan immediately below explicitly skips relative entries so an unverified `./git` in the current working directory can never be executed, the `else` branch calls `fs::canonicalize(&p)` on relative paths. If a user sets `GIT_BOLT_REAL_GIT=git` (expecting `PATH` lookup) and runs `git-bolt` from inside an untrusted repository whose working tree contains an executable file named `git`, `fs::canonicalize("git")` succeeds, resolves to `<cwd>/git`, passes `is_executable_file`, and executes the untrusted file from CWD.

- **Minimal Defensive Fix:**
  Reject non-absolute override paths immediately without calling `fs::canonicalize`:
  ```rust
  if !p.is_absolute() {
      return Err(format!("{env_override}={} must be an absolute path to an executable file", p.display()));
  }
  let resolved = p;
  ```

---

### Files Without Concrete Defects
- `src/git/temp.rs`: No concrete defects found.
- `src/sign.rs`: No concrete defects found.
### Findings

#### P4-1 — Medium: Missing option-value validation in `PinCliArgs::take` and `cmd_tag` silently strips `--read-only`, `--check`, and `--verify-sig`
- **Location:** `src/main.rs` — `PinCliArgs::take` (lines 288–308), `cmd_verify_all` (lines 525–596), `cmd_lock` (lines 657–685), and `cmd_tag` (line 1012)
  ```rust
  impl PinCliArgs {
      fn take(&mut self, arg: &str, it: &mut std::slice::Iter<'_, String>, allow_personal: bool) -> Result<bool, String> {
          match arg {
              "--policy" => self.policy = Some(PathBuf::from(it.next().ok_or("--policy requires a path")?)),
              "--lockfile" => self.lockfile = Some(PathBuf::from(it.next().ok_or("--lockfile requires a path")?)),
              "--personal" if allow_personal => self.personal = true,
              "--full-history" => self.opts.full_history = true,
              "--allow-custom-remotes" => self.opts.allow_custom_remotes = true,
              "--github-base" => self.opts.github_base = it.next().ok_or("--github-base requires a URL")?.clone(),
  ```
  and in `cmd_tag`:
  ```rust
  "--verify" => set_mode(&mut mode, TagMode::VerifyOne(it.next().ok_or_else(|| BoltError::policy("--verify requires a tag name"))?.clone()))?,
  ```
- **Concrete Failure Mode:**
  `next_path_arg` (lines 244–253) was explicitly introduced for `--notebook` so that a missing path value fails closed instead of silently consuming a subsequent flag like `--read-only`. However, `--policy`, `--lockfile`, `--github-base`, and `tag --verify` do not apply this check:
  1. **Unintended Notebook/evidence writes under `--read-only` (`git bolt verify`):**
     Running `git bolt verify --policy --read-only` (or `--lockfile --read-only`, `--github-base --read-only`, e.g., when an unquoted shell variable `$POLICY` expands to empty) consumes `--read-only` as the option value and leaves `read_only = false`. Because `cmd_verify_all` calls `verify_tags_then_scan(&mut repo, &path, verify_sig, !no_shallow, read_only)` *before* calling `pin_args.load_policy` / `pin_args.load_lockfile`, git-bolt **writes new records to the Notebook and captures files into `evidence/` despite `--read-only` being passed** (and if an untrusted repository contains a file named `--read-only`, verification proceeds without even erroring on the missing path).
  2. **Unintended disk write under `--check` (`git bolt lock`):**
     Running `git bolt lock --lockfile --check` (e.g., `git bolt lock --lockfile $LOCKFILE --check` with an unset variable) consumes `--check` as `self.lockfile`, leaves `check_only = false`, and writes a lockfile literally named `--check` into the working directory instead of running a read-only check.
  3. **Dropped `--verify-sig` (`git bolt tag --verify`):**
     Running `git bolt tag --verify --verify-sig` consumes `--verify-sig` as the tag name and leaves `verify_sig = false`; if a tag literally named `--verify-sig` exists (a valid Git refname under `refs/tags/`), it is verified without signature checking.
- **Minimal Defensive Fix:**
  - Change `PinCliArgs::take` to use `next_path_arg` for `--policy` and `--lockfile`, and reject option-looking (`val.starts_with('-')`) values for `--github-base` (and for `--verify` in `cmd_tag`).
  - In `cmd_verify_all`, load/validate `pin_args.load_policy(&root)` and `pin_args.load_lockfile(&root)` (when `!skip_pins`) before calling `verify_tags_then_scan`, so invalid CLI pin/policy/lockfile paths fail closed before any Notebook mutation occurs.

---

#### P4-2 — Low: Public `BoltError::of` + `Copy` `FailureKind` allow overwriting witness-gated `CollisionProof` / `DetectorRefused` details
- **Location:** `src/error.rs` — `BoltError` (lines 95–116)
  ```rust
  /// Failure value carrying both its kind and its details.
  ///
  /// Fields are private so witness-gated findings (`CollisionProof`, `DetectorRefused`)
  /// cannot have their verified details overwritten after construction.
  #[derive(Clone, Debug, PartialEq, Eq)]
  pub struct BoltError {
      kind: FailureKind,
      message: String,
  }

  impl BoltError {
      pub fn of(kind: FailureKind, msg: impl Into<String>) -> Self {
          Self { kind, message: msg.into() }
      }

      pub const fn kind(&self) -> FailureKind {
          self.kind
      }
  ```
- **Concrete Failure Mode:**
  Although `ProofWitness` and `DetectorWitness` cannot be forged from scratch outside `src/evidence.rs`, `FailureKind` derives `Copy`, `BoltError::kind(&self)` returns `FailureKind` by value (exposing the witness), and `BoltError::of` is `pub`. Any library consumer that receives a `BoltError` with `FailureKind::CollisionProof(_)` or `FailureKind::DetectorRefused(_)` can execute `BoltError::of(err.kind(), "arbitrary unverified text")` to replace the verified Git proof paths/commands while retaining exit code `4` and the `PROOF OF A HASH COLLISION` banner — directly violating the documented invariant on `BoltError`.
- **Minimal Defensive Fix:**
  Change `BoltError::of` from `pub fn of` to `pub(crate) fn of` (every non-witness `FailureKind` already has its own public constructor: `policy`, `stated_digest`, `notebook_record`, `two_records`, `seen_twice`, `own_files`).

---

### Notes on Other Audited Files
- **`install.sh`:** Audited end-to-end (POSIX `sh`, `set -eu`, `main "$@"` truncation guard, HTTPS-only `curl --proto '=https' --tlsv1.2`, pre-execution SHA-256 and optional BLAKE3 verification, same-directory `mktemp -d` + atomic `mv -f`, `EXIT`/signal cleanup trap, `/dev/null` stdin isolation on `--version`). No concrete defects found.
- **`.github/workflows/release-artifacts.yml`:** Audited end-to-end (SHA-pinned actions, read-only permissions, no untrusted expression interpolation into `run:` blocks, independent multi-builder byte-for-byte parity checks, `SOURCE_SHA` and `EVENT_SHA` parity enforcement, symlink check on `tag-src/install.sh`, independent Python SHA-256 + BLAKE3 sidecar verification, `sh -n` validation of stamped `install.sh`). No concrete defects found.
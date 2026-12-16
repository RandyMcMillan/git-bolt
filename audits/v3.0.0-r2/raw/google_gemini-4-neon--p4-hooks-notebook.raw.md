### Partition Audit Report: `p4-hooks-notebook` (`src/hooks.rs`, `src/notebook.rs`)

4 concrete defects were identified in `src/hooks.rs`. No concrete defects were found in `src/notebook.rs`.

---

#### P4-1 — `High`: `inspect_revision_links_typed` silently ignores `Bolt-Commit:` and `Bolt-Tree:` anchor trailers on annotated tags

- **Location:** `src/hooks.rs`, `inspect_revision_links_typed` (lines 441–497)
  ```rust
  let ctx = ContextKeys::new();
  let full_ref = repo.resolve_full_refname(rev)?.unwrap_or_else(|| rev.to_owned());
  let oid = repo.rev_parse_oid(rev)?;
  let commit_oid = peel_to_commit_oid(repo, &oid)?;

  let pin_dig = extract_blake3_pin_from_refname(&full_ref)?;
  let want_dig = agree(pin_dig, expected_digest.copied(), |a, b| {
      format!("conflicting BLAKE3 expectations: refname pins {}, --expect requests {}", to_hex(a), to_hex(b))
  })?;
  ```
- **Concrete Failure Mode:**
  Unlike `verify_single_ref_inner` (`src/hooks.rs:244`) and `collect_repo_digests_in_session` (`src/notebook.rs:678`), which both call `crate::anchor::peel_ref_with_anchors` and verify `Bolt-Tree:` via `session.anchored_tree`, `inspect_revision_links_typed` peels tag objects with `peel_to_commit_oid` and only inspects the refname for `+blake3-`. Because `git bolt check`, `check_revision`, `inspect_revision*`, `verify_bolt_tag`, `create_bolt_tag`, and `verify_all_bolt_tags` all route through `inspect_revision_links_typed`:
  1. Given an annotated anchor tag `v1.0` carrying `Bolt-Commit: <H1_A>` and/or `Bolt-Tree: <T_A>`, if the target commit is replaced via a SHA-1 collision with a commit carrying internally self-consistent `bolt-links` (with `H1_B != H1_A` and `T_B != T_A`), `git bolt check v1.0` discards both tag trailers, verifies the substituted commit's internal headers, and reports `OK v1.0` with exit code `0`.
  2. For an anchor tag pointing to a plain commit whose tree or commit does not match `Bolt-Tree:` / `Bolt-Commit:`, `git bolt check v1.0` reports `UNVERIFIED (absent)` instead of a `DigestMismatch` collision alarm.
  3. For a digest-bound annotated tag `v1.0+blake3-<H1>` carrying a conflicting or tampered `Bolt-Tree:` or `Bolt-Commit:` trailer, `git bolt tag verify v1.0+blake3-<H1>` (`verify_bolt_tag`) and `git bolt check` pass while `git bolt fsck`, `git bolt scan`, and `reference-transaction` reject the same tag.
- **Minimal Defensive Fix:**
  Replace `peel_to_commit_oid` + `extract_blake3_pin_from_refname` in `inspect_revision_links_typed` with `crate::anchor::peel_ref_with_anchors`, and enforce `tree_pin`:
  ```rust
  let (kind, commit_oid, tree_pin, pin_dig) = crate::anchor::peel_ref_with_anchors(repo, &full_ref, &oid, true)?;
  if kind != ObjKind::Commit {
      return Err(BoltError::policy(format!(
          "revision {} expected commit or commit-pointing tag, got {}",
          sanitize_for_tty(rev),
          kind.as_str()
      )));
  }
  let want_dig = agree(pin_dig, expected_digest.copied(), |a, b| {
      format!("conflicting BLAKE3 expectations: ref/anchor pins {}, --expect requests {}", to_hex(a), to_hex(b))
  })?;
  ```
  And immediately after `inspect_commit_chain_in_session_oid`:
  ```rust
  if let Some(exp_tree) = tree_pin
      && !report.status.is_failure()
  {
      let actual_tree = session.anchored_tree(repo, &ctx, &commit_oid)?;
      if actual_tree != exp_tree {
          report.status = CommitmentStatus::DigestMismatch {
              message: format!(
                  "COLLISION / DIGEST MISMATCH on Bolt-Tree at {} (expected {}, got {})",
                  commit_oid.to_hex(),
                  to_hex(&exp_tree),
                  to_hex(&actual_tree)
              ),
          };
          report.tip_carries_lines = false;
      }
  }
  ```

---

#### P4-2 — `Medium`: `bolt_tag` verification/creation APIs erase `BoltError::collision` and `DigestMismatch` into untyped `String` (exit code `1` instead of `2`)

- **Location:** `src/hooks.rs`, `format_bolt_tag`, `verify_bolt_tag`, `create_bolt_tag`, and `verify_all_bolt_tags` (lines 702–766)
  ```rust
  pub fn format_bolt_tag(repo: &mut GitRepo, prefix: &str, rev: &str) -> Result<(String, GitOid, B3Digest), String> {
      validate_tag_prefix(prefix)?;
      let report = inspect_revision_oid(repo, rev, None, true, false)?;
      let dig = report.require_verified()?;
      let tag = format!("{prefix}+blake3-{}", to_hex(&dig));
      Ok((tag, report.commit_oid, dig))
  }

  pub fn verify_bolt_tag(repo: &mut GitRepo, tag: &str) -> Result<B3Digest, String> {
      let bare = tag.strip_prefix("refs/tags/").unwrap_or(tag);
      let (_, expected) = parse_digest_bound_tag_name(bare)?;
      let full_ref = format!("refs/tags/{bare}");
      let out = repo.run_output(["rev-parse", "--verify", "--quiet", &full_ref])?;
      if !out.status.success() {
          return Err(format!("tag {:?} does not exist", sanitize_for_tty(bare)));
      }
      let report = inspect_revision_oid(repo, &full_ref, Some(&expected), true, false)?;
      report.require_verified()
  }
  ```
- **Concrete Failure Mode:**
  Unlike every other verification entry point in `src/hooks.rs` and `src/notebook.rs` (`run_*_hook_typed`, `inspect_revision_links_typed`, `fsck_repo_with_options_typed`, `coverage_report_verbose_typed`, `scan_repo_to_path_typed`), the four digest-bound tag functions have no `BoltError`-returning (`*_typed`) counterparts and drop collision classification in two places:
  1. They call `inspect_revision_oid`, which collapses `BoltError::collision` into `String`.
  2. They call `report.require_verified()`, which collapses `CommitmentStatus::DigestMismatch` into `Err(String)`.

  When a digest-bound tag `<prefix>+blake3-<64-hex>` mismatches its target commit (or a commit in its ancestry has a colliding/contradictory BLAKE3 commitment), callers unified on `BoltError` (`From<String>` -> `BoltError::policy`) exit with code `1` (policy/operational error) instead of `2` (cryptographic collision / digest mismatch).
- **Minimal Defensive Fix:**
  Add `format_bolt_tag_typed`, `verify_bolt_tag_typed`, `create_bolt_tag_typed`, and `verify_all_bolt_tags_typed` returning `Result<_, BoltError>` (retaining the existing `Result<_, String>` wrappers for 1.x compatibility), route them through `inspect_revision_links_typed`, and map `CommitmentStatus::DigestMismatch` to `BoltError::collision`:
  ```rust
  fn require_verified_typed(report: &VerifyReportOid) -> Result<B3Digest, BoltError> {
      if let CommitmentStatus::DigestMismatch { message } = &report.status {
          return Err(BoltError::collision(message.clone()));
      }
      report.require_verified().map_err(BoltError::policy)
  }
  ```
  Have the CLI `tag` subcommands call the `*_typed` functions.

---

#### P4-3 — `Low`: `git bolt doctor` silently ignores `HeadState::Invalid` and reports `ok: true` on a corrupt `HEAD`

- **Location:** `src/hooks.rs`, `diagnose` (lines 959–966)
  ```rust
  if let HeadState::Commit { oid, carrying } = inspect_head_state(&mut repo) {
      let short = &oid.to_hex()[..7];
      if carrying {
          push("head.carrying", "PASS", format!("head: {short} carries BLAKE3 headers"));
      } else {
          push("head.plain", "INFO", format!("head: {short} is plain (no BLAKE3 headers yet)"));
      }
  }
  ```
- **Concrete Failure Mode:**
  When `HEAD` resolves to an unreadable/corrupt object, a non-commit, or a commit with malformed `bolt-links` / legacy `bolt-*` headers, `inspect_head_state` returns `HeadState::Invalid(reason)` (which `status` and `status --json` report as invalid). `diagnose` ignores `HeadState::Invalid`, emits no check entry for `HEAD`, and exits `0` with `ok: true` in both human and `--json` output, concealing the repository corruption during diagnostics.
- **Minimal Defensive Fix:**
  Match `HeadState::Invalid` explicitly in `diagnose`:
  ```rust
  match inspect_head_state(&mut repo) {
      HeadState::Commit { oid, carrying: true } => {
          push("head.carrying", "PASS", format!("head: {} carries BLAKE3 headers", &oid.to_hex()[..7]));
      }
      HeadState::Commit { oid, carrying: false } => {
          push("head.plain", "INFO", format!("head: {} is plain (no BLAKE3 headers yet)", &oid.to_hex()[..7]));
      }
      HeadState::Invalid(reason) => {
          push("head.invalid", "FAIL", format!("head: invalid ({})", sanitize_for_tty(&reason)));
      }
      HeadState::Unborn | HeadState::Unavailable => {}
  }
  ```

---

#### P4-4 — `Low`: `status_report` ignores `GIT_BOLT_NO_NOTEBOOK=1`, failing when `HOME` is unset and misreporting disabled notebook state

- **Location:** `src/hooks.rs`, `status_report` (lines 1138–1143)
  ```rust
  let nb_path = Notebook::default_path()?;
  let nb_line = match Notebook::count_entries_at(&nb_path) {
      Ok(n) => format!("{} ({n} entries)", nb_path.display()),
      Err(e) => format!("{} (invalid: {e})", nb_path.display()),
  };
  ```
- **Concrete Failure Mode:**
  1. In a minimal container or CI environment where `GIT_BOLT_NO_NOTEBOOK=1` is set and `HOME` / `XDG_DATA_HOME` / `GIT_BOLT_NOTEBOOK` are unset, `git bolt doctor` and `git bolt status --json` succeed, whereas `git bolt status` fails with `cannot determine home directory (set GIT_BOLT_NOTEBOOK or --notebook)`.
  2. When `HOME` is set alongside `GIT_BOLT_NO_NOTEBOOK=1`, `git bolt status` still inspects and reports the default notebook path (or an error if it is unreadable) instead of indicating that the notebook is disabled.
- **Minimal Defensive Fix:**
  Mirror `diagnose`'s `GIT_BOLT_NO_NOTEBOOK` check in `status_report`:
  ```rust
  let nb_line = if env_flag_enabled("GIT_BOLT_NO_NOTEBOOK") {
      "disabled (GIT_BOLT_NO_NOTEBOOK=1)".to_owned()
  } else {
      let nb_path = Notebook::default_path()?;
      match Notebook::count_entries_at(&nb_path) {
          Ok(n) => format!("{} ({n} entries)", nb_path.display()),
          Err(e) => format!("{} (invalid: {e})", nb_path.display()),
      }
  };
  ```
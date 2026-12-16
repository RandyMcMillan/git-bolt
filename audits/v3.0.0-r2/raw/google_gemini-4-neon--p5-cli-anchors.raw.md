### Partition `p5-cli-anchors` Audit Findings

---

#### P5-1 — `High`: `git bolt fetch` does not suppress `git-bolt`'s `reference-transaction` hook, violating `--verify-sig` anti-poisoning, `--read-only`, and `--notebook`

- **Location:** `src/main.rs`, `cmd_fetch`
  ```rust
  let status = scrubbed_git_cmd(&real_git, None)
      .current_dir(&cwd)
      .args(["fetch", "--no-recurse-submodules"])
      .args(&git_args)
      .status()
      .map_err(|e| format!("run git fetch: {e}"))?;
  ```
  (Contrast with `FetchSnapshot::restore` in the same file, which explicitly sets `.env("GIT_BOLT_SKIP_HOOK", "1")`, and `verify_tags_then_scan`'s invariant comment: *"Always verify anchor tags BEFORE recording new observations in the notebook so objects rejected by a signed anchor tag never poison the local notebook"*.)

- **Concrete Failure Mode:**
  When `git bolt enable` is active (installing the `hook.bolt-*` `reference-transaction` hook, the default recommended setup), running `git bolt fetch` spawns stock `git fetch` without `GIT_BOLT_SKIP_HOOK=1`. During `git fetch`, Git invokes `git-bolt`'s `reference-transaction` hook *before* `cmd_fetch` calls `verify_tags_then_scan`:
  1. **Notebook poisoning under `--verify-sig`:** The hook does not enforce `--verify-sig` and writes newly fetched objects into the user's default notebook. Immediately afterward, `verify_tags_then_scan(..., verify_sig = true, ...)` rejects an unsigned or unauthorized signed anchor tag and rolls back the refs — leaving the rejected objects already recorded in the local notebook.
  2. **Silent mutation under `--read-only`:** `git bolt fetch --read-only` still mutates the user's default notebook inside the `reference-transaction` hook.
  3. **Wrong notebook under `--notebook <path>`:** `git bolt fetch --notebook /custom/path` reads and writes the default/configured notebook during the hook phase rather than isolating verification to `/custom/path`.
  4. **Unintended hook policy failure / double verification:** Even on normal fetches, history is verified twice, and a configured `bolt.missing = error` hook policy aborts `git bolt fetch` before `cmd_fetch`'s own verification runs.

- **Minimal Defensive Fix:**
  Pass `.env("GIT_BOLT_SKIP_HOOK", "1")` on the `scrubbed_git_cmd` invocation in `cmd_fetch` (matching `FetchSnapshot::restore`). `cmd_fetch` unconditionally runs `verify_tags_then_scan` immediately after `git fetch` with the caller's exact `--notebook`, `--read-only`, and `--verify-sig` flags and restores `FetchSnapshot` on any error, while non-`git-bolt` Git hooks continue to run unaffected.

---

#### P5-2 — `Medium`: `git bolt tag --format --strict` and `git bolt tag --lightweight` downgrade collisions to exit code `1` instead of `2`

- **Location:** `src/main.rs`, `cmd_tag` (`TagMode::Format` and `TagMode::Create`)
  ```rust
  TagMode::Format => {
      ...
      let tag = if strict {
          format_bolt_tag(&mut repo, prefix, rev)?.0
      } else {
          validate_tag_prefix(prefix)?;
          let (report, _) = inspect_revision_links_typed(&mut repo, rev, None, None, true, false)?;
          check_commitment_status(&report.status)?;
          let dig = report.digest.ok_or("could not compute BLAKE3 commit digest (shallow history?)")?;
          format!("{prefix}+blake3-{}", to_hex(&dig))
      };
      println!("{tag}");
  }
  TagMode::Create => {
      ...
      let tag = if create.lightweight {
          create_bolt_tag(&mut repo, name, rev, None, true)?
      } else {
          let opts =
              AnchorTagOptions { sign: create.sign.unwrap_or(true), digest_name: create.digest_name, message: create.message, allow_shallow: false };
          create_anchor_tag_typed(&mut repo, name, rev, &opts)?
      };
      println!("{tag}");
  }
  ```

- **Concrete Failure Mode:**
  Both `format_bolt_tag` and `create_bolt_tag` return `Result<_, String>` rather than `Result<_, BoltError>`. Because `impl From<String> for BoltError` unconditionally maps `String` to `FailureKind::PolicyOrInvalid` (exit code `1`), any cryptographic collision or digest mismatch encountered while walking `rev`'s history exits with code **`1`** instead of **`2`**:
  - `git bolt tag v1.0 --format` exits `2` on a collision, while `git bolt tag v1.0 --format --strict` exits `1` on the exact same collision.
  - `git bolt tag v1.0 --unsigned` exits `2` on a collision, while `git bolt tag v1.0 --lightweight` exits `1` on the exact same collision.
  Automation relying on the documented exit-code contract (`1 = missing pin / policy / usage error, 2 = COLLISION / DIGEST MISMATCH`) will misclassify a collision as a policy/missing-stamp error.

- **Minimal Defensive Fix:**
  Add `format_bolt_tag_typed` and `create_bolt_tag_typed` returning `Result<_, BoltError>` in `git_bolt::hooks` (keeping `format_bolt_tag` and `create_bolt_tag` as `String`-returning wrappers for `1.x` library compatibility) and call the `*_typed` functions in `cmd_tag`.

---

#### P5-3 — `Low`: `verify_all_anchor_tags_in_session` silently ignores its `allow_shallow` parameter

- **Location:** `src/anchor.rs`, `verify_all_anchor_tags_in_session` and `verify_anchor_tag_oid`
  ```rust
  pub fn verify_all_anchor_tags_in_session(
      repo: &mut GitRepo,
      filter: TagFilter,
      verify_sig: bool,
      require_carrying: bool,
      allow_shallow: bool,
      session: &mut crate::chain::VerifySession,
  ) -> Result<usize, BoltError> {
      let tags = repo.for_each_ref_oid(Some("refs/tags"))?;
      let opts = VerifyTagOpts { verify_sig, mode: VerifyTagMode::Commit { require_carrying }, allow_shallow };
      ...
      let _ = verify_anchor_tag_oid(repo, &refname, &tag_oid, preloaded, opts, Some(session))?;
  ```
  ```rust
  VerifyTagMode::Commit { require_carrying } => {
      let report = match session {
          Some(s) => crate::chain::verify_commit_chain_in_session_oid(repo, &ctx, &commit_oid, anchors.commit.as_ref(), anchors.commit.is_some(), s)?,
          None => verify_commit_chain_oid(repo, &ctx, &commit_oid, anchors.commit.as_ref(), opts.allow_shallow, anchors.commit.is_some())?,
      };
  ```

- **Concrete Failure Mode:**
  When `session` is `Some(s)`, `verify_anchor_tag_oid` never inspects `opts.allow_shallow` and delegates solely to `s`'s internal `allow_shallow` setting. Because `verify_all_anchor_tags_in_session` is `pub`, a caller passing `allow_shallow = false` with a `VerifySession::new(true)` will silently allow verification across shallow grafts (for example, on `Bolt-Tree`-only anchor tags where `anchors.commit` is `None`).

- **Minimal Defensive Fix:**
  Either remove the redundant `allow_shallow` argument from `verify_all_anchor_tags_in_session` (documenting that shallow policy is governed by `session`), or fail closed when `!opts.allow_shallow && repo.has_shallow_grafts()` inside `verify_anchor_tag_oid` / `verify_all_anchor_tags_in_session`.

---

#### P5-4 — `Low`: Unsanitized remote tag names printed in `verify_signed_anchor_tag_for_commit_typed`

- **Location:** `src/anchor.rs`, `verify_signed_anchor_tag_for_commit_typed`
  ```rust
  let bare = bare_tag_name(&refname);
  ...
  if kind != ObjKind::Tag {
      candidate_errors.push(format!("{bare}: lightweight (unsigned)"));
      continue;
  }
  ...
  if cand.is_some_and(|d| d != expected.bytes()) {
      unsigned_conflicts.push(format!("{bare} (non-authoritative conflicting digest)"));
  }
  ...
  verified_label = Some(match signer_hint {
      Some(s) => format!("{bare} ({s})"),
      None => bare.to_owned(),
  });
  ...
  if !unsigned_conflicts.is_empty() {
      eprintln!("git-bolt: warning: ignored non-authoritative conflicting tag(s) on {}: {}", commit_oid.to_hex(), unsigned_conflicts.join(", "));
  }
  ```

- **Concrete Failure Mode:**
  Unlike every other tag-name diagnostic in `src/anchor.rs` (which applies `sanitize_for_tty`), `verify_signed_anchor_tag_for_commit_typed` — which specifically inspects tags fetched from untrusted remote repositories during `git bolt verify pins` — interpolates raw `bare` directly into `unsigned_conflicts` (printed directly to `stderr`), `candidate_errors`, and `verified_label` (printed to `stdout`). Because Git refnames allow UTF-8 sequences `>= 0x80` (such as 8-bit CSI `U+009B` or Unicode bidi overrides like `U+202E`), a malicious remote can spoof warning or verification output in terminal/CI logs.

- **Minimal Defensive Fix:**
  Compute `let safe_bare = sanitize_for_tty(bare);` once after extracting `bare` and use `safe_bare` in `candidate_errors`, `unsigned_conflicts`, and `verified_label`.
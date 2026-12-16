### Audit Summary — Partition `p4-hooks-notebook`

Reviewed `src/lib.rs`, `src/hooks.rs`, `src/notebook.rs`, and `src/error.rs`. Four concrete defects were identified (two `High`, one `Medium`, two `Low` — five total including a minor `doctor` config-error masking issue).

---

#### Finding P4-1 — `High`: Nested annotated tags silently wipe or overwrite `Bolt-Tree:` anchor verification in `verify_single_ref_inner`

- **Location:** `src/hooks.rs`, `verify_single_ref_inner` (lines 263–281)
  ```rust
    let mut b3_pin: Option<B3Digest> = extract_blake3_pin_from_refname(refname)?;
    let mut tree_pin: Option<B3Digest> = None;
    let is_local_ref = is_local_operational_ref(repo.is_bare, refname);

    let (kind, commit_oid) = peel_target_oid(repo, new_oid, |raw| {
        if let Some(bare) = refname.strip_prefix("refs/tags/") {
            let anchors = crate::anchor::TagAnchors::for_update(bare, b3_pin, raw)?;
            tree_pin = anchors.tree;
            b3_pin = anchors.commit;
        }
        Ok(())
    })
    .map_err(|e| BoltError::from(e).prefix(format_args!("ref {safe_ref}")))?;
  ```
- **Concrete Failure Mode:**
  `peel_target_oid` invokes the `on_tag` closure for every annotated tag object in a chained tag sequence (`refs/tags/<name> -> tag1 -> tag2 -> target`). Because `tree_pin` is neither passed into `TagAnchors::for_update` nor merged with its previous value, `tree_pin = anchors.tree` unconditionally clobbers any `Bolt-Tree:` pin parsed from an outer tag:
  1. **Complete bypass of `Bolt-Tree:` verification:** If an outer anchor tag `tag1` carries `Bolt-Tree: <expected_tree>` (without `Bolt-Commit:`) and points to an inner plain annotated tag `tag2` (lacking `Bolt-Tree:`) targeting a commit with a colliding/mismatched tree, `tag1` sets `tree_pin = Some(<expected_tree>)`, and `tag2` overwrites `tree_pin = None`. After peeling, `if let Some(exp_tree) = tree_pin` is skipped, so both the `reference-transaction` hook and `git bolt fsck` exit `0` on the mismatched tree.
  2. **Bypass of non-commit rejection for anchored tags:** If `tag1` carries `Bolt-Tree: <expected_tree>` (without `Bolt-Commit:`) and peels through plain `tag2` to a `blob` or `tree`, `tree_pin` is wiped to `None`, bypassing `if b3_pin.is_some() || tree_pin.is_some()` on line 278.
  3. **Silent suppression of contradictory `Bolt-Tree:` anchors:** If `tag1` carries `Bolt-Tree: <T1>` and `tag2` carries `Bolt-Tree: <T2>` (`T1 != T2`), `<T1>` is silently discarded and only `<T2>` is verified against the target commit's tree instead of failing with exit code `2`.
- **Minimal Defensive Fix:**
  Merge `tree_pin` (and defensively `b3_pin`) across peeled tags using conflict detection that fails closed with `ChainErrorKind::Mismatch` (exit code `2`):
  ```rust
    let (kind, commit_oid) = peel_target_oid(repo, new_oid, |raw| {
        if let Some(bare) = refname.strip_prefix("refs/tags/") {
            let anchors = crate::anchor::TagAnchors::for_update(bare, b3_pin, raw)?;
            if let Some(t) = anchors.tree {
                if let Some(prev) = tree_pin && prev != t {
                    return Err(crate::chain::ChainError::mismatch(format!(
                        "COLLISION / DIGEST MISMATCH: conflicting Bolt-Tree anchors across nested tags ({} vs {})",
                        to_hex(&prev),
                        to_hex(&t)
                    )));
                }
                tree_pin = Some(t);
            }
            if let Some(c) = anchors.commit {
                if let Some(prev) = b3_pin && prev != c {
                    return Err(crate::chain::ChainError::mismatch(format!(
                        "COLLISION / DIGEST MISMATCH: conflicting Bolt-Commit anchors across nested tags ({} vs {})",
                        to_hex(&prev),
                        to_hex(&c)
                    )));
                }
                b3_pin = Some(c);
            }
        }
        Ok(())
    })
  ```

---

#### Finding P4-2 — `High`: `git bolt scan` (`collect_repo_digests`) ignores `Bolt-Tree:` and `Bolt-Commit:` tag anchors and records colliding targets into the local Notebook

- **Location:** `src/notebook.rs`, `collect_repo_digests` (lines 667–686)
  ```rust
    for (refname, oid) in &refs {
        let safe_ref = sanitize_for_tty(refname);
        let pin = if refname == "FETCH_HEAD" { None } else { extract_blake3_pin_from_refname(refname)? };
        let (target_kind, target_oid) = peel_target_oid(repo, oid, |_| Ok(())).map_err(|e| BoltError::from(e).prefix(format_args!("scan ref {safe_ref}")))?;
        match target_kind {
            ObjKind::Commit => {
                let _ = verify_ref_commit_in_session(repo, &ctx, &safe_ref, &target_oid, pin.as_ref(), true, &mut session)?;
            }
            ObjKind::Tree | ObjKind::Blob => {
                if pin.is_some() {
                    return Err(BoltError::policy(format!("ref {safe_ref}: pins a BLAKE3 commit digest but points to a {}", target_kind.as_str())));
                }
                session.standalone(repo, &ctx, target_kind, &target_oid).map_err(|e| e.prefix(format_args!("scan {} ref {safe_ref}", target_kind.as_str())))?;
            }
            ObjKind::Tag => continue,
        }
        refs_checked += 1;
    }
  ```
- **Concrete Failure Mode:**
  `collect_repo_digests` (backing `scan_repo`, `scan_repo_to_path`, and `scan_repo_to_path_typed`, which are the recommended verification path for zero-hook and Git < 2.54 users) validates `+blake3-` refname pins and commit-header chains before recording digests into the Notebook, but passes `|_| Ok(())` to `peel_target_oid`, completely ignoring `Bolt-Tree:` and `Bolt-Commit:` anchor trailers on `refs/tags/*`.
  1. A repository contains an annotated anchor tag `refs/tags/v1.0` carrying `Bolt-Tree: <good_tree>` and/or `Bolt-Commit: <good_commit>`, while the target commit or tree has been substituted via a SHA-1 collision (e.g., a plain commit or a re-stamped colliding commit/tree).
  2. Unlike `git bolt fsck` and the `reference-transaction` hook (which enforce `TagAnchors::for_update` and `session.anchored_tree` in `verify_single_ref_inner` and fail with exit code `2`), `git bolt scan` ignores the tag anchors, exits `0`, and persists the colliding commit/tree/blob digests into the local Notebook as trusted baseline entries.
- **Minimal Defensive Fix:**
  Enforce `TagAnchors::for_update` (with non-clobbering nested-tag merging as in P4-1) and `session.anchored_tree` in `collect_repo_digests` for `refs/tags/*` refs, rejecting non-commit targets when `tree_pin.is_some()` and failing with `BoltError::collision` on any `Bolt-Tree:` or `Bolt-Commit:` mismatch before merging anything into the Notebook (ideally via a shared helper with `verify_single_ref_inner`).

---

#### Finding P4-3 — `Medium`: `check_notebook_writable` fails on non-existent relative notebook paths (false `FAIL` in `git bolt doctor`)

- **Location:** `src/notebook.rs`, `check_notebook_writable` (lines 94–109)
  ```rust
  pub(crate) fn check_notebook_writable(path: &Path) -> Result<(), String> {
      let probe_dir = if Notebook::is_single_file_path(path) { parent_or_dot(path) } else { path };
      refuse_symlink(path)?;
      // Walk up to the nearest existing ancestor if the notebook directory hasn't been created yet.
      let mut cur = probe_dir;
      while fs::symlink_metadata(cur).is_err() {
          match cur.parent().filter(|p| !p.as_os_str().is_empty()) {
              Some(p) => cur = p,
              None => break,
          }
      }
      let meta = fs::metadata(cur).map_err(|e| with_notebook_hint(format!("inspect {}: {e}", cur.display())))?;
  ```
- **Concrete Failure Mode:**
  When `GIT_BOLT_NOTEBOOK` is set to a non-existent relative directory path without a `./` prefix (e.g., `GIT_BOLT_NOTEBOOK=notebook` or `GIT_BOLT_NOTEBOOK=tmp/notebook` when `tmp` does not yet exist), `cur.parent()` returns `Some(Path::new(""))`. `.filter(|p| !p.as_os_str().is_empty())` turns that into `None`, breaking out of the loop while `cur` still refers to the non-existent top component rather than `"."`. `fs::metadata(cur)` then fails with `NotFound`, causing `git bolt doctor` and `git bolt doctor --json` to report `FAIL` (`ok: false`) even though `.` is writable and normal notebook creation succeeds.
- **Minimal Defensive Fix:**
  Fall back to `Path::new(".")` when `cur.parent()` yields an empty relative parent:
  ```rust
      let mut cur = probe_dir;
      while fs::symlink_metadata(cur).is_err() {
          match cur.parent() {
              Some(p) if !p.as_os_str().is_empty() => cur = p,
              Some(_) if cur != Path::new(".") => cur = Path::new("."),
              _ => break,
          }
      }
  ```

---

#### Finding P4-4 — `Low`: `Notebook::prepare_merge` can downgrade a detected collision (exit code `2`) to a policy error (exit code `1`) on a subsequent shard I/O or size error

- **Location:** `src/notebook.rs`, `Notebook::prepare_merge` (lines 584–618)
  ```rust
        for (target_path, items) in targets {
            let mut nb = Self::load(&target_path)?;
            let before = nb.len();
            match nb.merge_iter(items) {
                Ok((added, matched)) => {
                    total_added += added;
                    total_matched += matched;
                    total_persisted += if read_only { before } else { nb.len() };
                    if !read_only && added > 0 {
                        nb.validate_serializable()?;
                        dirty.push((target_path, nb));
                    }
                }
                Err(err) => {
                    saw_collision |= err.is_collision();
                    all_errors.push(err.message);
                }
            }
        }
        if !all_errors.is_empty() {
            let msg = all_errors.join("\n");
            return Err(if saw_collision { BoltError::collision(msg) } else { BoltError::policy(msg) });
        }
  ```
- **Concrete Failure Mode:**
  If shard `00.tsv` detects a cryptographic collision (`saw_collision = true`, recorded in `all_errors`), and a subsequent shard (e.g., `ff.tsv`) fails `Self::load(&target_path)?` (for example due to a concurrent atomic rename swap during a `read_only` scan, or a corrupt/oversized shard) or fails `nb.validate_serializable()?`, the `?` operator returns early with `BoltError::policy` (exit code `1`), discarding the already-detected collision and downgrading the exit code from `2` to `1`.
- **Minimal Defensive Fix:**
  Accumulate `Self::load` and `nb.validate_serializable` errors into `all_errors` instead of returning early with `?` (and skip staging `dirty` entries once `!all_errors.is_empty()`), ensuring `saw_collision` always produces `BoltError::collision` (exit code `2`) with all diagnostics preserved.

---

#### Finding P4-5 — `Low`: `doctor` masks `git config` failures on `bolt.missing` as a `PASS` default

- **Location:** `src/hooks.rs`, `diagnose` (lines 881–889)
  ```rust
    // Effective policy keys (works both inside and outside a repo).
    let missing_out = scrubbed_git_cmd(&real_git, None).args(["config", "--get", "--", "bolt.missing"]).output();
    match missing_out {
        Ok(o) if o.status.success() => match MissingPolicy::parse(String::from_utf8_lossy(&o.stdout).trim()) {
            Ok(p) => push("policy.missing", "PASS", format!("policy: bolt.missing = {}", p.as_str())),
            Err(e) => push("policy.missing", "FAIL", format!("policy: {e}")),
        },
        _ => push("policy.missing", "PASS", "policy: bolt.missing = ignore (default)".to_owned()),
    }
  ```
- **Concrete Failure Mode:**
  Unlike the `bolt.resign` check directly below it (which uses `parse_git_bool_output` to distinguish exit code `1` = unset from other non-zero exit codes), the `bolt.missing` check treats every non-zero exit code (such as `128` from a malformed `.git/config` or `~/.gitconfig`) and spawn failures identically to "unset", emitting `PASS policy: bolt.missing = ignore (default)`. Additionally, `.trim()` strips spaces/tabs in `doctor`, whereas `load_missing_policy` validates raw config values (so e.g. `" error "` passes `doctor` while failing hooks/CLI).
- **Minimal Defensive Fix:**
  Match explicitly on `o.status.code()`: treat only `Some(1)` as unset default, report `FAIL` on other non-zero exit codes or spawn errors, and trim only the trailing newline (`trim_end_matches(['\r', '\n'])`) so `doctor` matches `load_missing_policy`.
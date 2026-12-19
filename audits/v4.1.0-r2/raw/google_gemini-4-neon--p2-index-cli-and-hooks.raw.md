### Finding 1 — High: Symbolic ref targeting `refs/bolt/index` bypasses `reference-transaction`, `bolt.missing=error`, Notebook recording, and (via `HEAD`) `fsck`/`coverage`

- **Location:**
  - `src/hooks/events.rs` — `run_reference_transaction_hook` (lines 441–452):
    ```rust
    let needs_repo = updates
        .iter()
        .any(|u| matches!(u.target, RefTarget::Object(_)) || (matches!(u.target, RefTarget::Symbolic(_)) && u.refname.contains(crate::hex::BLAKE3_PREFIX)));
    if !needs_repo {
        ...
        return Ok(());
    }
    ```
  - `src/hooks/events.rs` — `check_updates` (lines 361–374):
    ```rust
    for u in updates {
        if u.old_target == u.target || crate::index::is_index_ref(&u.refname) {
            continue;
        }
        let new_oid = match &u.target {
            RefTarget::Delete => continue,
            RefTarget::Symbolic(_) => {
                if extract_blake3_pin_from_refname(&u.refname).map_err(|e| (BoltError::policy(e), Vec::new()))?.is_some() {
                    return Err((BoltError::policy(format!("pinned ref {} cannot target a symbolic ref", sanitize_for_tty(&u.refname))), Vec::new()));
                }
                continue;
            }
            RefTarget::Object(oid) => *oid,
        };
    ```
  - `src/hooks/inspect.rs` — `fsck_repo` (lines 235–248) and `coverage_report` (lines 260–274) for pre-existing `HEAD -> refs/bolt/index`.

- **Concrete Failure Mode:**
  The `reference-transaction` exemption for `RefTarget::Symbolic(_)` assumes that the target ref of a symbolic ref is itself verified whenever it is created or updated. That invariant does **not** hold for `refs/bolt/index`, which `check_updates` explicitly skips.
  1. In a repository with `git bolt enable --local --missing error` (and/or Notebook recording enabled), point any non-pinned ref symbolically to `refs/bolt/index`, e.g.:
     - `git symbolic-ref refs/remotes/origin/main refs/bolt/index` (or `refs/tags/v1`, `refs/heads/main`, or `HEAD`).
  2. Git invokes `reference-transaction prepared` with `0000... ref:refs/bolt/index <refname>`.
     - `run_reference_transaction_hook` computes `needs_repo = false` and immediately returns `Ok(())`.
     - Even if batched with an `Object` update so `verify_ref_batch` runs, `check_updates` sees `RefTarget::Symbolic(_)` and `continue`s without checking the target.
  3. Update `refs/bolt/index` to any plain or BLAKE3-tampered commit `C` (e.g., via `git fetch <remote> refs/bolt/index:refs/bolt/index` or `git update-ref refs/bolt/index <C>`). `check_updates` skips `refs/bolt/index` (`is_index_ref(&u.refname)` is `true`) and returns `Ok(())`.
  4. `<refname>` now resolves to `C` without `reference-transaction` ever verifying `C`, enforcing `bolt.missing=error`, or recording `C` in the Notebook.
  5. If `<refname>` is `HEAD` (`HEAD -> refs/bolt/index`), `HEAD` is symbolic (not detached), so `coverage_report` (which enumerates `for_each_ref_oid(None)` and skips `refs/bolt/index`) and `fsck_repo` (which enumerates `refs_with_detached_head` and skips `refs/bolt/index`) also do not verify `HEAD`.
  6. Additionally, because `check_updates` checks `is_index_ref(&u.refname)` before inspecting `u.target`, turning `refs/bolt/index` itself into a symbolic ref is also silently permitted.

- **Minimal Defensive Fix:**
  1. In `src/hooks/events.rs` (`run_reference_transaction_hook`), do not short-circuit when any symbolic update targets `refs/bolt/index` or modifies `refs/bolt/index`:
     ```rust
     let needs_repo = updates.iter().any(|u| {
         matches!(u.target, RefTarget::Object(_))
             || matches!(
                 &u.target,
                 RefTarget::Symbolic(sym)
                     if u.refname.contains(crate::hex::BLAKE3_PREFIX)
                         || sym == crate::index::INDEX_REF.as_bytes()
                         || crate::index::is_index_ref(&u.refname)
             )
     });
     ```
  2. In `src/hooks/events.rs` (`check_updates`), refuse `refs/bolt/index` as a symbolic ref and refuse any symbolic ref whose target is `refs/bolt/index` (and, as defense in depth against multi-hop symrefs, if `sym` resolves symbolically to `refs/bolt/index`):
     ```rust
     for u in updates {
         if u.old_target == u.target {
             continue;
         }
         if crate::index::is_index_ref(&u.refname) {
             if matches!(u.target, RefTarget::Symbolic(_)) {
                 return Err((BoltError::policy(format!("{} cannot be a symbolic ref", crate::index::INDEX_REF)), Vec::new()));
             }
             continue;
         }
         let new_oid = match &u.target {
             RefTarget::Delete => continue,
             RefTarget::Symbolic(sym) => {
                 if sym == crate::index::INDEX_REF.as_bytes()
                     || std::str::from_utf8(sym)
                         .ok()
                         .and_then(|s| repo.resolve_full_refname(s).ok().flatten())
                         .is_some_and(|r| crate::index::is_index_ref(&r))
                 {
                     return Err((
                         BoltError::policy(format!("ref {} cannot symbolically target {}", sanitize_for_tty(&u.refname), crate::index::INDEX_REF)),
                         Vec::new(),
                     ));
                 }
                 if extract_blake3_pin_from_refname(&u.refname).map_err(|e| (BoltError::policy(e), Vec::new()))?.is_some() {
                     return Err((BoltError::policy(format!("pinned ref {} cannot target a symbolic ref", sanitize_for_tty(&u.refname))), Vec::new()));
                 }
                 continue;
             }
             RefTarget::Object(oid) => *oid,
         };
     ```
  3. In `src/hooks/inspect.rs` (`fsck_repo`), also check `repo.head_symref()` and fail closed (or verify `HEAD`'s resolved OID) if `HEAD` symbolically targets `refs/bolt/index`.

---

### Finding 2 — Low: `verify_ref_batch` runs Notebook, watched-evidence, and `GBFR` frontier paths on `refs/bolt/index`-only transactions

- **Location:**
  - `src/hooks/events.rs` — `verify_ref_batch` (lines 281–288, 315–333):
    ```rust
    if !updates.iter().any(|u| u.target != u.old_target && matches!(u.target, RefTarget::Object(_))) {
        return check_updates(repo, updates, missing_policy, false, &mut VerifySession::new(true), print_warning).map_err(|(e, _)| e);
    }
    let nb_path = if record_notebook { Some(Notebook::default_path().map_err(BoltError::policy)?) } else { None };
    if let Some(path) = &nb_path {
        evidence::check_watched_in_repo(repo, path, false)?;
    }
    ```

- **Concrete Failure Mode:**
  When a `reference-transaction` updates only `refs/bolt/index` (e.g., `git fetch origin refs/bolt/index:refs/bolt/index` or `git update-ref refs/bolt/index <oid>`), the fast-path guard on line 281 does not exclude `crate::index::is_index_ref(&u.refname)`. Consequently:
  1. `verify_ref_batch` resolves `Notebook::default_path()`, runs `evidence::check_watched_in_repo()`, opens `VerifySession::hook()`, and calls `check_updates()` (which skips `refs/bolt/index` and verifies zero objects).
  2. With `record_notebook = false`, it calls `cache.publish(None, empty, empty)`, unnecessarily rewriting the `GBFR` frontier cache on disk and failing with `"object store changed during verification; retry the ref update"` if `!cache.current()`.
  3. With `record_notebook = true` and a prior frontier (`cache.prior().is_some()`), it acquires the global Notebook lock via `Notebook::merge_frontier_with_oids` and rewrites the frontier cache. If the Notebook path cannot be resolved, is read-only/damaged, or has unrelated watched evidence, a `refs/bolt/index`-only ref update fails even though `refs/bolt/index` is skipped by `reference-transaction`.

- **Minimal Defensive Fix:**
  Exclude `refs/bolt/index` from the object-update check on line 281 of `src/hooks/events.rs`:
  ```rust
  if !updates
      .iter()
      .any(|u| u.target != u.old_target && !crate::index::is_index_ref(&u.refname) && matches!(u.target, RefTarget::Object(_)))
  {
      return check_updates(repo, updates, missing_policy, false, &mut VerifySession::new(true), print_warning).map_err(|(e, _)| e);
  }
  ```
  (Because `check_updates` still runs on the fast path, any symbolic-ref or pinned-ref rejections from Finding 1 remain enforced.)
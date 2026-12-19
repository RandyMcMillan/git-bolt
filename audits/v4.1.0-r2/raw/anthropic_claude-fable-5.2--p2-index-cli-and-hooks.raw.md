# Audit of `git-bolt` v4.1.0-r2, partition p2-index-cli-and-hooks: 5 findings

**Verdict: not a PASS.** I found one High, one Medium and three Low defects in `src/main.rs`, `src/hooks/events.rs` and `src/hooks/inspect.rs`.

This is a source review only; nothing was built or run. `src/index.rs`, `src/git.rs` and `src/chain/cache.rs` are not in this partition, so two findings depend on behaviour there and say so.

---

### P2-01 — High — `fsck` does not skip `refs/bolt/index`

**Location:** `src/hooks/inspect.rs`, `fsck_repo`. It is also reached from `cmd_fsck` and `cmd_verify_history --all-refs` in `src/main.rs`.

```rust
let refs = repo.refs_with_detached_head(allow_shallow).map_err(BoltError::policy)?;
...
for (refname, oid) in &refs {
    let carries = match verify_single_ref_located(repo, &ctx, refname, oid, missing_policy, false, &mut session, print_warning) {
```

`coverage_report` and `check_updates` both filter with `crate::index::is_index_ref` at the call site; `fsck_repo` has no such filter. This holds unless `GitRepo::refs_with_detached_head` filters internally, which I could not check.

**Failure mode:**
1. Run `git config bolt.missing error`, then `git bolt index update`. This creates the canonical orphan commit, which by construction carries no `bolt-*` headers.
2. Run `git bolt fsck` or `git bolt verify history --all-refs`.
3. `verify_single_ref_located("refs/bolt/index", …)` runs. `is_local_operational_ref` is false for this name and `tip_carries_lines()` is false, so `enforce_missing_policy(Error, …)` returns an error.
4. `fsck` exits 1 on every repository that has an index. Under `bolt.missing=warn` it prints a spurious warning on every run instead.

A fetched, attacker-shaped `refs/bolt/index` is also fed through the generic verifier (`peel_ref_with_anchors`, `verify_ref_commit_in_session`, `session.standalone` for non-commit targets). A remote can therefore make the victim's `fsck` fail or do unbounded work, which the "untrusted hint, skipped by fsck" design is meant to prevent. `fsck`'s `checked` count also diverges from `coverage`.

**Fix:**
```rust
for (refname, oid) in &refs {
    if crate::index::is_index_ref(refname) {
        continue;
    }
    ...
```
Add a test in `tests/index.rs`: `index update`, then `fsck` under `bolt.missing=error` exits 0, and the ref count equals the pre-index count.

---

### P2-02 — Medium — Symbolic refs can launder the index exemption

**Location:** `src/hooks/events.rs`, `check_updates` and the `needs_repo` shortcut in `run_reference_transaction_hook`.

```rust
if u.old_target == u.target || crate::index::is_index_ref(&u.refname) {
    continue;
}
let new_oid = match &u.target {
    RefTarget::Delete => continue,
    RefTarget::Symbolic(_) => {
        if extract_blake3_pin_from_refname(&u.refname)...is_some() { return Err(..) }
        continue;
    }
```
```rust
let needs_repo = updates.iter().any(|u| matches!(u.target, RefTarget::Object(_))
    || (matches!(u.target, RefTarget::Symbolic(_)) && u.refname.contains(crate::hex::BLAKE3_PREFIX)));
if !needs_repo { ... return Ok(()); }
```

Before v4.1.0, accepting symbolic updates unverified was sound because every direct ref had itself passed the hook. `refs/bolt/index` is now a direct ref that never passes verification, so that reasoning no longer holds.

**Failure mode A (symref to the index):**
1. `refs/bolt/index` holds an arbitrary commit `X`, for example from `git fetch origin +refs/bolt/index:refs/bolt/index`. The hook skips it by design.
2. Run `git symbolic-ref refs/heads/release refs/bolt/index`, or point `HEAD` at it.
3. The target is `Symbolic` and the name has no `+blake3-` pin, so the hook returns at `!needs_repo` without opening the repository.
4. A branch now resolves to never-verified `X` with `bolt.missing=error` in force.
5. Git reports writes through a symref under the referent name. If it reports only the referent (I did not confirm whether the symref name is listed too), later writes via `refs/heads/release` arrive as `refs/bolt/index` and are skipped permanently.

**Failure mode B (index as a symref):**
1. Run `git symbolic-ref refs/bolt/index refs/heads/main`. It is skipped by name.
2. Any writer that does not use `--no-deref` (plain `git update-ref refs/bolt/index`, a fetch refspec, or `index update` if it dereferences) now rewrites `refs/heads/main`.

Both require local ref-write access, hence Medium rather than High. It is still a bypass via symbolic refnames, which the design assumptions rule out.

**Fix:** reject both shapes before the `needs_repo` shortcut; neither check needs the repository.
```rust
for u in &updates {
    if let RefTarget::Symbolic(sym) = &u.target {
        if crate::index::is_index_ref(&u.refname) || sym.as_slice() == crate::index::INDEX_REF.as_bytes() {
            return Err(BoltError::policy(
                "refs/bolt/index must be a direct ref and cannot be the target of a symbolic ref"));
        }
    }
}
```
Keep the by-name skip in `check_updates` only for `RefTarget::Object` and `RefTarget::Delete`.

---

### P2-03 — Low — Index-only transactions are not actually skipped by the hook

**Location:** `src/hooks/events.rs`, `verify_ref_batch`.

```rust
if !updates.iter().any(|u| u.target != u.old_target && matches!(u.target, RefTarget::Object(_))) {
    return check_updates(...);
}
let nb_path = if record_notebook { Some(Notebook::default_path().map_err(BoltError::policy)?) } else { None };
if let Some(path) = &nb_path {
    evidence::check_watched_in_repo(repo, path, false)?;
}
```

The index filter exists only inside `check_updates`. An update to `refs/bolt/index` therefore still counts as an object update and takes the heavyweight path.

**Failure mode:** run `git fetch origin +refs/bolt/index:refs/bolt/index`, or any index write not made under `GIT_BOLT_SKIP_HOOK`.
- It resolves the Notebook path and runs `check_watched_in_repo`.
- It builds a `VerifySession::hook`; when `cache.prior().is_some()` it calls `Notebook::merge_frontier_with_oids` with zero observations, and in either case can call `cache.publish`.
- The update can then abort on a missing Notebook path, on whatever `check_watched_in_repo` or `merge_frontier_with_oids` return for a damaged Notebook or a watched ID, or on `object store changed during verification; retry the ref update`.
- An untrusted-hint update should neither touch nor be blocked by the Notebook or `GBFR` state.

**Fix:** filter once at the top of `verify_ref_batch`, and exclude the index ref from `needs_repo`.
```rust
let updates: Vec<RefUpdate> = updates.iter().filter(|u| !crate::index::is_index_ref(&u.refname)).cloned().collect();
if updates.is_empty() { return Ok(()); }
```
Apply this after the P2-02 symbolic rejection.

---

### P2-04 — Low — `index lookup` accepts contradictory flags; `index fetch` accepts repeated `--into`

**Location:** `src/main.rs`, `cmd_index_lookup` and `cmd_index_fetch`.

```rust
"--hint-only" => opts.hint_only = true,
"--allow-shallow" => opts.allow_shallow = true,
"--strict" => opts.strict = true,
...
println!("{}", res.git_oid.to_hex());
```
```rust
"--into" => opts.into_ref = Some(next_value_arg(&mut it, "--into", "target refname")...to_owned()),
```

**Failure mode:**
1. `git bolt index lookup <digest> --strict --hint-only` is accepted. `cmd_verify_tag` rejects the analogous `--tree-only --strict`.
2. Unless `lookup_index` rejects the combination (not visible here), a caller that passed `--strict` gets an unverified index hint. The exit code is 0, which `USAGE` defines as "verified", and the plain-text stdout is byte-identical to a verified result. Only `--json` exposes `verified:false`.
3. `git bolt index fetch … --into A --into B` silently writes only `B`. `cmd_tag -m` rejects duplicates.

**Fix:**
- Reject `--hint-only` together with `--strict` or `--allow-shallow`, exit 1.
- When `!res.verified`, print `git-bolt: note: unverified index hint` to stderr.
- Reject a second `--into` with `--into specified more than once`.

---

### P2-05 — Low — `git bolt help index <sub>` fails, and the `--help` pre-scan masks usage errors

**Location:** `src/main.rs`, `subcommand_help` and `cmd_index`.

```rust
if matches!(args[0].as_str(), "update" | "lookup" | "fetch") && rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
```

**Failure mode:**
- `git bolt help index lookup`, `help index update` and `help index fetch` exit 1 with `unknown subcommand "index lookup"`. `USAGE_TAIL` advertises `git bolt help <command>`, and `verify history`, `verify pins` and `verify tag` have keys.
- `git bolt index fetch origin <hex> --into -h` prints help and exits 0, where `next_value_arg` would otherwise fail closed with exit 1. A wrapper script that interpolates an empty or odd variable sees success with no ref created.

**Fix:**
- Add `"index update" | "index lookup" | "index fetch"` keys to `subcommand_help`.
- Handle `-h`/`--help` inside each subcommand's argument loop, as the other commands do, so option values are consumed first.

---

### Could not confirm from this partition

These are not counted as findings; each is a property the files I reviewed rely on.

- **`stamp_head` replay guard:** it calls `DigestCache::for_hook(repo, Scope::Storage, true)` and then `cache.persist_stamp()` with no visible `needs_replay()` check or `reuse=false` retry. `verify_ref_batch` has both. Confirm that `persist_stamp` or `stamp_commit_in_cache` refuses to persist when a `BlobMemo::Cut` is outstanding.
- **Errors on the first replay pass:** `verify_ref_batch` returns errors from the `reuse=true` pass immediately, including the `bolt.missing=error` "incomplete coverage" policy error and evidence capture. Confirm that a pending `Cut` cannot produce a tentative `links` state that turns into a hard rejection.
- **Exact-digest enforcement for fetch:** `cmd_index_fetch` uses the same `IndexQuery::parse` as lookup, which accepts 8–64 hex. Confirm that `fetch_index` rejects non-exact queries before any network or ref activity.
- **`is_index_ref` exactness:** confirm it is a byte-exact comparison with `refs/bolt/index`, with no prefix, suffix or case folding. Every skip above assumes it.
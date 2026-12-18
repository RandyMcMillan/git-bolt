### Finding 1 — High: `--full-history` silently downgraded to shallow `tree` verification on lockfile entries under `unlisted = ignore`

- **Location:** `src/pins/mod.rs`, `verify_pins` (lines 560–570 and 576–589)

```rust
        if let Some(le) = lock_hit {
            if req_scope == PinScope::Commit && le.scope == PinScope::Tree && policy.needs_lock() {
                let msg = format!(
                    "MISSING PIN: policy requires full-history `commit` pin for `{}@{}` but `.bolt/pins.lock` only holds a `tree` pin (run `git bolt lock`)",
                    pin.repo,
                    oid.to_hex()
                );
                errors.push_pre(&pin.repo, oid.to_hex(), loc, msg);
                continue;
            }
        }
```

and identically for standalone lockfile entries:

```rust
        let policy = RepoPolicy::resolve(repo, layers, opts.full_history);
        let req_scope = policy.scope.max(entry.scope);
        if req_scope == PinScope::Commit && entry.scope == PinScope::Tree && policy.needs_lock() {
            let msg = format!(
                "MISSING PIN: policy/`--full-history` requires full-history `commit` pin for standalone `{repo}@{}` but `.bolt/pins.lock` only holds a `tree` pin",
                oid.to_hex()
            );
            errors.push_pre(repo, oid.to_hex(), DEFAULT_LOCKFILE_REL.to_owned(), msg);
            continue;
        }
```

- **Concrete Failure Mode:**
  1. A repository's `.bolt/policy` sets `unlisted = ignore` and has no explicit `pin` or `signed-tag` rule for `owner/repo` (or the caller also passes `--unlisted error --full-history`, since `RepoPolicy::resolve` ignores `opts.unlisted_override`).
  2. `.bolt/pins.lock` contains a `tree`-scoped entry for `owner/repo@<oid>` (either referenced by a workflow `uses:` line or as a standalone lockfile entry).
  3. The user runs `git bolt verify pins --full-history` (expecting full-history `b3_commit` verification back to root per `SPEC.md §6.3`).
  4. `RepoPolicy::resolve` sets `scope = PinScope::Commit`, `signed_layers = []`, and `needs_lock = false` (because `has_pin` is `None`, `has_signed` is `None`, and `layer.unlisted == UnlistedPolicy::Ignore`).
  5. Because `policy.needs_lock()` is `false`, the `req_scope == PinScope::Commit && le.scope == PinScope::Tree && policy.needs_lock()` check is skipped.
  6. During task execution (lines 621–669), `task.expected_lock` fetches at `lock_ent.scope` (`PinScope::Tree`, shallow `--depth=1`) and `task.signed_layers` is empty, so `verify_commit_chain_oid` is never called.
  7. `verify_pins` exits `0` without ever verifying commit ancestry, and misreports the `tree` digest as a `commit` digest (`OK owner/repo@... <- pins.lock (tree) [commit:blake3:<tree_digest>...]`).

- **Minimal Defensive Fix:**
  A `tree`-only lockfile entry is only acceptable when `req_scope == PinScope::Commit` if a `signed-tag` policy layer will independently verify `PinScope::Commit` (i.e., `policy.is_signed_only()`). Replace `policy.needs_lock()` with `!policy.is_signed_only()` in both checks in `verify_pins`:

```rust
        if let Some(le) = lock_hit {
            if req_scope == PinScope::Commit && le.scope == PinScope::Tree && !policy.is_signed_only() {
```

and for standalone lockfile entries:

```rust
        if req_scope == PinScope::Commit && entry.scope == PinScope::Tree && !policy.is_signed_only() {
```
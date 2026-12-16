### Finding P2-1 — `Low`

**Location:** `src/chain/verify.rs` — `verify_commit_v3_with_pin` (lines 500–511) and `verify_submodules_for_commit` (lines 555–562)

```rust
pub(super) fn verify_commit_v3_with_pin(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    oid: &GitOid,
    historical_pin: Option<&B3Digest>,
) -> Result<H3Digest, ChainError> {
    let mut session = VerifySession::new(true);
    verify_commit_chain_in_session_oid(repo, ctx, oid, historical_pin, true, &mut session)?;
    session
        .links(oid)
        .and_then(|v| v.digest)
        .ok_or_else(|| ChainError::incomplete(format!("H3 unavailable for {} (shallow history or ambiguous gitlink context)", oid.to_hex())))
}
```

```rust
            if is_v3 {
                let actual = verify_commit_v3_with_pin(&mut sub_repo, ctx, &gitlink_oid, legacy.get(&gitlink_oid))?;
                if *actual.as_bytes() != expected_bytes {
                    return Err(header_mismatch("bolt-links g", &gitlink_oid, &expected_bytes, actual.as_bytes()));
                }
            } else {
                verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, Some(&expected_bytes), allow_shallow, true)?;
            }
```

**Concrete Failure Mode:**
`verify_link_submodules_oid` accepts an `allow_shallow: bool` policy parameter and forwards it to `verify_submodules_for_commit`, but the `if is_v3` branch ignores `allow_shallow` and calls `verify_commit_v3_with_pin`, which unconditionally creates `VerifySession::new(true)` (`allow_shallow = true`):

1. **False rejection when `allow_shallow == false`:** If a checked-out submodule has a `.git/shallow` file listing a graft whose parent objects are actually present in the submodule's object store, calling `verify_link_submodules_oid(..., false)` is expected to ignore `.git/shallow` and walk the full ancestry (matching the `else` branch). Instead, `VerifySession::new(true)` stops at the shallow graft, leaves `links.digest == None`, and fails with `ChainErrorKind::Incomplete` (`H3 unavailable`).
2. **Shallow-graft check inconsistency on root grafts:** If `.git/shallow` lists a 0-parent root commit, `VerifySession::new(true)` marks `report.shallow_boundary_hit = true` while still computing `links.digest = Some(h3)`, and `verify_commit_v3_with_pin` returns `Ok(h3)` without checking `!report.shallow_boundary_hit` (in contrast to `resolve_local_gitlinks_oid` in `src/chain/hash.rs:199`, which explicitly filters out `r.shallow_boundary_hit`).

**Minimal Defensive Fix:**
Thread `allow_shallow: bool` into `verify_commit_v3_with_pin` and reject `report.shallow_boundary_hit` when resolving a verified H3 measurement:

```rust
pub(super) fn verify_commit_v3_with_pin(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    oid: &GitOid,
    historical_pin: Option<&B3Digest>,
    allow_shallow: bool,
) -> Result<H3Digest, ChainError> {
    let mut session = VerifySession::new(allow_shallow);
    let report = verify_commit_chain_in_session_oid(repo, ctx, oid, historical_pin, true, &mut session)?;
    if report.shallow_boundary_hit {
        return Err(ChainError::shallow_boundary(format!("shallow boundary hit while computing H3 for {}", oid.to_hex())));
    }
    session
        .links(oid)
        .and_then(|v| v.digest)
        .ok_or_else(|| ChainError::incomplete(format!("H3 unavailable for {} (shallow history or ambiguous gitlink context)", oid.to_hex())))
}
```

Then pass `allow_shallow` from `verify_submodules_for_commit` (and `true` from `verify_commit_v3_oid` and `resolve_v3_gitlinks_cached`).

---

### Partition Summary
All other invariants reviewed in `SPEC-v3.md`, `src/chain/hash.rs`, `src/chain/verify.rs`, `src/chain/verify/walk.rs`, `src/chain/cache.rs`, and `src/error.rs`—including H1/H3 profile isolation, post-order DAG walk and `Coverage`→`Full` upgrades, bounded `Body::Saved`/`Body::Reload` memory with keyed BLAKE3 reload checks, `walk_tree` cycle/depth/overlay-cache isolation and unmatched-gitlink rejection, submodule containment validation, order-independent `pending` observation reconciliation and `needs_replay` frontier guards, and typed `BoltError` exit codes—checked out with no additional concrete defects.
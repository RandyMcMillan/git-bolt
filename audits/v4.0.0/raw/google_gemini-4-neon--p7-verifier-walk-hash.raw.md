### Findings

#### [P7-1] Medium — Shallow plain submodules fail with `Incomplete` under `allow_shallow = true` for legacy `bolt-gitlink` and mixed v3+legacy commits

- **Location:**
  - `src/chain/verify.rs`, `verify_commit_v3_with_pin` (lines 460–477):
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
        if report.shallow_boundary_hit() {
            return Err(ChainError::shallow_boundary(format!("shallow boundary hit while computing H3 for {}", oid.to_hex())));
        }
    ```
  - `src/chain/verify.rs`, `verify_submodules_for_commit` (lines 523–540):
    ```rust
                if is_v3 {
                    match verify_commit_v3_with_pin(&mut sub_repo, ctx, &gitlink_oid, legacy.get(&gitlink_oid), allow_shallow) {
                        Ok(actual) => {
                            if *actual.as_bytes() != expected_bytes {
                                return Err(header_mismatch("bolt-links g", &gitlink_oid, &expected_bytes, actual.as_bytes()));
                            }
                            verified_now = checked_add_cov(verified_now, 1)?;
                        }
                        Err(e) if allow_shallow && e.kind == ChainErrorKind::ShallowBoundary => {
                            // Partial coverage under allow_shallow: stays asserted, not independently verified.
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    let sub_rep = verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, Some(&expected_bytes), allow_shallow, true)?;
                    if !sub_rep.shallow_boundary_hit() {
                        verified_now = checked_add_cov(verified_now, 1)?;
                    }
                }
    ```

- **Concrete Failure Mode:**
  When `allow_shallow == true` (the default for verification without `--no-shallow`) and a checked-out submodule is a shallow clone (`--depth=1`) whose pinned commit is **plain** (unstamped, with parents cut off by `.git/shallow`), `walk()` produces `Value::Shallow(_)` and `tip_digest = None`.
  1. **Legacy `bolt-gitlink` (`is_v3 == false`):** `verify_submodules_for_commit` passes `expected_digest = Some(&expected_bytes)` to `verify_commit_chain_oid`. Inside `finalize_tip_report` (line 356), `expected_digest.is_some() && tip_digest.is_none()` returns `Err(StoreError::missing_msg("cannot verify a pinned digest across a shallow boundary"))`, which `verify_tip` maps to `ChainErrorKind::Incomplete`. The `?` on line 536 aborts verification with an error instead of leaving the submodule as `asserted_blake3_gitlinks` (unlike both a shallow v3 submodule and a shallow carrying legacy submodule, which both stay asserted under `allow_shallow = true`).
  2. **Mixed v3 + legacy `bolt-gitlink` (`is_v3 == true` with `legacy.get(&gitlink_oid)` = `Some(_)`):** `verify_commit_v3_with_pin` passes `historical_pin = Some(_)` to `verify_commit_chain_in_session_oid`, hitting the exact same `finalize_tip_report` error (`ChainErrorKind::Incomplete`) before reaching `if report.shallow_boundary_hit()`. As a result, `Err(e) if allow_shallow && e.kind == ChainErrorKind::ShallowBoundary` on line 531 is bypassed and verification fails with `Incomplete` instead of reporting partial (asserted) submodule coverage.

- **Minimal Defensive Fix:**
  1. In `verify_commit_v3_with_pin`, pass `None` as `expected_digest` to `verify_commit_chain_in_session_oid`, check `report.shallow_boundary_hit()` first so shallow boundaries always classify as `ChainErrorKind::ShallowBoundary`, and then check `historical_pin` against `report.digest`:
     ```rust
     let report = verify_commit_chain_in_session_oid(repo, ctx, oid, None, true, &mut session)?;
     if report.shallow_boundary_hit() {
         return Err(ChainError::shallow_boundary(format!("shallow boundary hit while computing H3 for {}", oid.to_hex())));
     }
     if let Some(expected) = historical_pin {
         let actual = report.digest.ok_or_else(|| ChainError::incomplete(format!("H1 unavailable for {}", oid.to_hex())))?;
         if actual != *expected {
             return Err(header_mismatch("bolt-gitlink", oid, expected, &actual));
         }
     }
     ```
  2. In the `else` branch of `verify_submodules_for_commit`, pass `None` as `expected_digest` to `verify_commit_chain_oid`, still reject any computed digest mismatch (including on shallow carrying commits), and leave shallow submodules as asserted when `allow_shallow` is true:
     ```rust
     } else {
         let sub_rep = verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, None, allow_shallow, true)?;
         if let Some(actual) = sub_rep.digest
             && actual != expected_bytes
         {
             return Err(header_mismatch("bolt-gitlink", &gitlink_oid, &expected_bytes, &actual));
         }
         if !sub_rep.shallow_boundary_hit() {
             verified_now = checked_add_cov(verified_now, 1)?;
         }
     }
     ```
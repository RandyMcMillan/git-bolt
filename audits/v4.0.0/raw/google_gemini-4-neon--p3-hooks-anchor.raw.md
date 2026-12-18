### Finding 1 — High: Nested tag objects silently drop or overwrite `Bolt-Tree:` anchors (and falsely reject valid outer anchors) in `peel_ref_with_anchors`

- **Location:** `src/anchor.rs`, `peel_ref_with_anchors` (lines 583–603)
  ```rust
  pub(crate) fn peel_ref_with_anchors(
      repo: &mut GitRepo,
      refname: &str,
      oid: &GitOid,
      allow_refname_pin: bool,
  ) -> Result<(ObjKind, GitOid, Option<B3Digest>, Option<B3Digest>), BoltError> {
      let safe_ref = sanitize_for_tty(refname);
      let mut b3_pin: Option<B3Digest> = if allow_refname_pin { extract_blake3_pin_from_refname(refname).map_err(BoltError::policy)? } else { None };
      let mut tree_pin: Option<B3Digest> = None;
      let (kind, target_oid) = crate::chain::peel_target_oid(repo, oid, |raw| {
          if let Some(bare) = refname.strip_prefix("refs/tags/") {
              let anchors = TagAnchors::for_update(bare, b3_pin, raw)?;
              tree_pin = anchors.tree;
              b3_pin = anchors.commit;
          }
          Ok(())
      })
      .map_err(|e| BoltError::from(e).prefix(format_args!("ref {safe_ref}")))?;
      Ok((kind, target_oid, tree_pin, b3_pin))
  }
  ```

- **Concrete Failure Mode:**
  `crate::chain::peel_target_oid` invokes its callback for **every** annotated tag layer when peeling a nested Git tag (a tag object whose `object` header points to another tag object, which Git natively supports). Because `peel_ref_with_anchors` runs `TagAnchors::for_update` and unconditionally reassigns `tree_pin = anchors.tree` on every layer instead of only the outer tag object:
  1. **Silent `Bolt-Tree:` verification bypass:** If an outer tag `refs/tags/v1` carries `Bolt-Tree: blake3:<T1>` (with or without `Bolt-Commit:`) and targets an inner tag object that carries no `Bolt-Tree:` trailer (or a different `Bolt-Tree: blake3:<T2>` matching a substituted tree), the second callback invocation overwrites `tree_pin` with `None` (or `Some(T2)`). Note that when the outer tag has only `Bolt-Tree:` (no `Bolt-Commit:` and no `+blake3-` refname pin), the inner plain tag does not even need to share the outer tag's `tag` header name, because `TagAnchors::for_update` short-circuits when `name_commit.is_none() && !tag_body_mentions_bolt_anchor(raw)` and returns `tree: None`. As a result, `reference-transaction` hooks (`verify_single_ref_located`), `fsck_repo`, `inspect_revision_links`, and `scan` silently skip verifying the outer tag's `Bolt-Tree:` anchor.
  2. **False rejection of valid nested tags:** If an outer anchored tag `refs/tags/v2` (`tag v2`, `Bolt-Commit: blake3:<C1>`) points to an ordinary inner plain tag (`tag v1`, no `Bolt-*` trailers), the second callback passes `b3_pin = Some(C1)` as `name_commit` to `TagAnchors::for_update("v2", Some(C1), raw_inner)`, causing a false `tag rename mismatch: ref is "v2" but signed tag header names "v1"` error—diverging from `verify_anchor_tag_oid`, which only inspects the outer tag object.

- **Minimal Defensive Fix:**
  Restrict anchor extraction in `peel_ref_with_anchors` to the outermost tag object (matching its documented contract and `verify_anchor_tag_oid`):
  ```rust
  let mut outer = true;
  let (kind, target_oid) = crate::chain::peel_target_oid(repo, oid, |raw| {
      if outer {
          outer = false;
          if let Some(bare) = refname.strip_prefix("refs/tags/") {
              let anchors = TagAnchors::for_update(bare, b3_pin, raw)?;
              tree_pin = anchors.tree;
              b3_pin = anchors.commit;
          }
      }
      Ok(())
  })
  .map_err(|e| BoltError::from(e).prefix(format_args!("ref {safe_ref}")))?;
  ```
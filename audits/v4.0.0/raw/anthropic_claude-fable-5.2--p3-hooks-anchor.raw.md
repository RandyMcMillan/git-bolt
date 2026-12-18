# Audit of `git-bolt` v4.0.0, partition p3-hooks-anchor: 10 findings, none Critical or High

Nothing in these files forges an exit-4 claim or silently accepts a contradicted pin or anchor. I found 4 Medium and 6 Low defects. Two of the Mediums (F3, F4) depend on code outside this partition and are marked as such. Nothing was compiled or run; this is a read of the supplied source only.

---

## F1 — Medium — Evidence capture always targets the ref tip, not the object that disagrees

**Location:** `src/hooks/events.rs`, `verify_single_ref_located` and `verify_ref_batch`. The same pattern is in `inspect.rs::coverage_report` and `anchor.rs::verify_all_anchor_tags_in_session`.

```rust
verify_ref_commit_in_session(repo, ctx, &safe_ref, &commit_oid, b3_pin.as_ref(), compute_plain_digest, session).map_err(|e| (e, commit_oid))?;
…
let expanded: Vec<GitOid> = oids.into_iter().flat_map(|o| evidence::commit_and_root_tree_oids(repo, o)).collect();
```

**Failure mode:**
1. A fetched branch has a clean tip T, but ancestor A states a digest that disagrees with A's tree, or the differing bytes are a nested subtree or blob.
2. The hook exits 2 and captures only T and T's root tree.
3. A, A's tree, and the differing blob are never written to `evidence/`.
4. The ref update is rejected, the objects stay unreachable, and `git gc` later prunes them.

For a `Bolt-Tree` mismatch the location is `commit_oid`, so the tag object that makes the statement is not captured either. This holds unless `evidence.rs` recovers more IDs from the error itself, which I cannot see.

**Fix:** Carry the failing object IDs out of the verifier (stating commit, its root tree, the anchoring tag object) and pass those to the capture call. Fall back to the tip only when no location is known.

---

## F2 — Medium — `bolt.missing=error` is bypassed by incoming commits that land directly on local refs

**Location:** `src/hooks/events.rs`, `is_local_operational_ref`.

```rust
|| refname.starts_with("refs/heads/")
```

The doc comment assumes these refs are updated "without incoming remote commits". That is false in three ordinary flows.

**Failure mode:**
- `git pull https://host/repo main` fetches to `FETCH_HEAD` (not a ref transaction), then fast-forwards `refs/heads/main` and `HEAD`. Both are exempt.
- `git fetch <url> x:x` writes `refs/heads/x` directly.
- A push into a non-bare repository updates a non-checked-out branch.

In each case plain foreign history is accepted with no error and no warning under `bolt.missing=error`. Carrying ancestors are still verified, so this is a policy bypass, not a verification bypass.

**Fix:** Apply the exemption only when the transaction is not fetch-, pull- or receive-driven (for example, by `GIT_REFLOG_ACTION` prefix or receive-pack environment). Alternatively, exempt only `HEAD`, `*_HEAD` and `refs/stash`, and enforce the policy on `refs/heads/*`.

---

## F3 — Medium (conditional) — A nested tag can silently clear an outer `Bolt-Tree` pin

**Location:** `src/anchor.rs`, `peel_ref_with_anchors`.

```rust
let anchors = TagAnchors::for_update(bare, b3_pin, raw)?;
tree_pin = anchors.tree;
b3_pin = anchors.commit;
```

This is a defect only if `chain::peel_target_oid` calls the closure once per tag level. I cannot see that function; the doc comment says "outer", which suggests it may be called once.

**Failure mode (if called per level):**
1. `refs/tags/v1` points to an outer tag carrying only `Bolt-Tree:`, which points to a plain inner tag, which points to the commit.
2. The second call has `b3_pin == None` and no body anchor, so `for_update` returns all `None`.
3. `tree_pin` is overwritten with `None`, and the hook and `fsck` accept the ref without checking the tree.

If the outer tag has a commit pin instead, the inner call fails with a false "tag rename mismatch".

**Fix:** Make the closure outermost-only regardless of callee behaviour: guard it with a `seen_outer` flag and return `Ok(())` on later calls.

---

## F4 — Medium (conditional) — No H3 pin channel exists on hook, `fsck` or tag paths

**Location:** `src/anchor.rs`, `peel_ref_with_anchors` returns `(ObjKind, GitOid, Option<B3Digest>, Option<B3Digest>)`. Also `events.rs::stamp_head`:

```rust
if let Some(pin) = extract_blake3_pin_from_refname(&target_ref)… && pin != b3_commit
```

Also `parse_digest_bound_tag_name` (`rsplit_once("+blake3-")`).

**Failure mode:** Every consumer in this partition types refname pins as H1. For a ref named `…+blake3-v3-<64hex>`, the outcome depends on `hex.rs`, which I cannot see:
- If the extractor returns `None`, the pin is never enforced by the reference-transaction hook, `fsck`, or `stamp_head`.
- If it returns an error, every update to that ref is blocked.
- If it returns a digest, an H3 value is compared against H1.

`stamp_head` has `h3` in hand and never compares it to a name pin.

**Fix:** Have the extractor return a typed enum (`Pin::H1(B3Digest)` or `Pin::H3(H3Digest)`). Thread the H3 arm through `peel_ref_with_anchors` to `session.links(&commit_oid).digest`, and fail closed when that digest is unavailable.

---

## F5 — Low — Refs with a verified pin are still subjected to `bolt.missing`

**Location:** `src/hooks/events.rs`, `verify_single_ref_located`.

```rust
if !report.tip_carries_lines() && !is_local_ref {
```

There is no `b3_pin` or `tree_pin` guard. The doc on `enforce_missing_policy` says it applies to "an unpinned ref".

**Failure mode:** A signed anchor tag on a plain commit has its `Bolt-Commit` verified against full history. Under `error` it is then rejected with "has no BLAKE3 bolt headers"; under `warn` it produces a misleading warning. This is a false rejection of the zero-mutation anchor workflow.

**Fix:** Skip the missing-policy block when `b3_pin.is_some()`. Decide `tree_pin`-only refs explicitly against SPEC §6.1.

---

## F6 — Low — A `--expect` versus pin conflict exits 1 without measuring the bytes

**Location:** `src/hooks/inspect.rs`, `inspect_revision_links`.

```rust
agree(pin_dig, expected_digest.copied(), …).map_err(BoltError::policy)?;
```

**Failure mode:** The tag pins X and the user passes `--expect Y`. The run exits 1 before any measurement, although at least one stated digest must disagree with the commit. The identical name-versus-body case in `TagAnchors::combine` is `stated_digest` (exit 2). Automation keyed on exit 2 misses the disagreement.

**Fix:** Return `BoltError::stated_digest` here. Better, verify against the pin and compare `--expect` to the computed digest afterwards.

---

## F7 — Low — The exit-4 and `DetectorRefused` witnesses are copyable and their text is mutable

**Location:** `src/error.rs`.

```rust
#[derive(Clone, Copy, …)] pub enum FailureKind { … CollisionProof(ProofWitness) … }
pub fn of(kind: FailureKind, msg: impl Into<String>) -> Self
pub const fn kind(&self) -> FailureKind
```

**Failure mode:**
- Any holder of one genuine proof error, including external library callers, can write `BoltError::of(e.kind(), "any text about any Git ID")`. The result reports as "PROOF OF A HASH COLLISION" with exit 4.
- `prefix` and `with_note` also rewrite witness-gated messages. This contradicts the struct comment that the details "cannot have their verified details overwritten after construction".
- `join` indexes `found[0]` and panics on an empty vector, which exits 101, outside the 0–4 contract.

**Fix:**
- Make both witnesses non-`Copy` and non-`Clone`, consumed by a `pub(crate)` constructor used only from `evidence.rs`.
- Have `kind()` return a witness-free mirror enum.
- Have `of` reject witness kinds.
- Have `join` return a policy error on empty input.

---

## F8 — Low — Post-merge reflog probe fails silently when a file named `HEAD` exists

**Location:** `src/hooks/events.rs`, `run_post_merge_hook`.

```rust
repo.run_output(["log", "-g", "-1", "--format=%gs", "HEAD"])
```

**Failure mode:** With a file named `HEAD` in the hook's working directory, Git dies with "ambiguous argument 'HEAD': both revision and filename". The `!reflog.status.success()` branch returns `Ok(())` and prints nothing, so local merges are never stamped and the user is not told.

**Fix:** Use `["log", "-g", "-1", "--no-show-signature", "--format=%H %gs", "HEAD", "--"]`. Require the `%H` field to equal `head_oid`, and print the skip notice on command failure too.

---

## F9 — Low — Hook command pins the canonicalized binary path

**Location:** `src/hooks/mod.rs`, `current_exe_str`.

```rust
let canon = fs::canonicalize(&exe).unwrap_or(exe);
```

**Failure mode:** If the binary is installed behind a symlink into a versioned directory, the hook config records the versioned path. After an upgrade removes that directory, `[ -x … ]` fails. With `--global`, every ref update in every repository is then blocked until `enable` is re-run.

**Fix:** Store the non-canonical `current_exe()` path. On Windows, strip only the `\\?\` prefix.

---

## F10 — Low — Lossy refname decoding weakens the anchored-tag rename check

**Location:** `src/hooks/events.rs`, `parse_ref_transaction_lines`.

```rust
let refname = String::from_utf8_lossy(refname_b).into_owned();
```

This string feeds `TagAnchors::combine` (`inner_name != bare`).

**Failure mode:** The ref `refs/tags/a\xffb` and a signed tag header literally named `a\u{FFFD}b` compare equal after lossy decoding. An anchored tag is accepted under a ref whose bytes differ from the signed name.

**Fix:** Keep the raw refname bytes in `RefUpdate`. Fail the rename check for any anchored tag whose refname is not valid UTF-8.

Two smaller items in the same area:
- `VerifiedAnchorTag::format_ok_line` prints `self.tag` without `sanitize_for_tty`.
- `create_anchor_tag` cleans up with `git tag -d -- <name>`, which is not compare-and-swap. The lightweight path already uses `update-ref -d <ref> <old>`; use the same with the read-back OID.

---

## Checked with no defect found

- **Transaction parsing:** strict splitting on spaces, OID format detection, and the `old == new` skip, which is safe because Git checks the old value before `prepared`.
- **Phase handling:** unknown or missing phases fail closed.
- **Signed tag body:** `signed_tag_body` cuts at the first `-----BEGIN ` line, while Git signs up to the last signature block, so the parsed region is always inside the signed payload.
- **Rename check:** `combine` checks the rename before name/body agreement, so an unsigned alias ref cannot inject a `+blake3-` pin.
- **Signature ordering:** `verify_signed_anchor_tag_for_commit` checks signatures first.
- **Subprocess arguments:** `--` separators are present on `tag`, `verify-tag` and `for-each-ref`.
- **Hook command:** quoting in `hook_command` and its `printf` is sound.
- **Retry loop:** `verify_ref_batch` never retries a real error, only a tentative success.
- **Terminology test:** `rank`, the exit codes and the terminology test agree with the files in this partition.
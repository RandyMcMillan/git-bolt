**Verdict: not a PASS.** I found 13 concrete defects in `src/evidence.rs` and `src/error.rs` (1 High, 4 Medium, 8 Low). This is from reading the two files only; nothing was compiled or run, and `fsutil.rs`, `git.rs`, `notebook.rs`, `chain.rs` and `hooks/doctor.rs` were not in the partition.

I found no path that reaches exit 4 from two byte strings Git did not hash to one ID. `prove_files_with` binds the stream Git hashed to the bytes inspected before and after, and the distinctness check is sound. The defects are in the other direction: evidence that is not captured, proofs that are dropped, and findings that are silently swallowed.

---

### F1 — High: stated-digest capture saves only commit + root tree, then tells the user the disagreeing bytes are saved

**Location:** `src/evidence.rs`, `commit_and_root_tree_oids`, `EvidenceSink::capture_stated_oid`, `capture_disagreeing_objects_in_dir`

```rust
let mut out = vec![oid];
if let Ok((ObjKind::Commit, raw)) = repo.read_object_oid(&oid) ... { out.push(parsed.tree); }
...
if !any_unsaved && any_saved {
    lines.push("The disagreeing bytes are saved above; see SECURITY.md before clearing unreachable objects from this clone.".to_owned());
```

**Failure mode:**
1. An attacker supplies a blob (or nested subtree) that collides under SHA-1 with the honest one; adding a common suffix to a chosen-prefix pair preserves the collision.
2. Commit bytes and root-tree bytes are identical to the honest ones. Only the recursive BLAKE3 tree digest differs, so the result is a `StatedDigest` disagreement.
3. Capture saves the commit and root tree, which are the non-disagreeing bytes, and prints "The disagreeing bytes are saved above".
4. The colliding blob is neither saved nor watched. `check_watched_in_repo` and `evidence find` can never reach exit 4 for it, and the user is steered toward pruning the only copy.

**Fix:**
- Say exactly what was saved ("commit and root tree saved; nested trees/blobs are NOT saved — do NOT prune") unless the full set is captured.
- Preferably walk the tree with a bounded count/size and at least `save_watch_note` every reachable tree/blob ID, so a later honest clone triggers comparison.
- Use `object_info_oid` before `read_object_oid` so a non-commit target is not read whole into memory.

---

### F2 — Medium: strict comparison discards an already-established exit-4 proof on a later error

**Location:** `src/evidence.rs`, `compare_against_saved_inner`, `compare_preexisting_pairs`, `find_in_repos`

```rust
Err(e) => {
    if strict_errors {
        return Err(BoltError::policy(format!("compare saved evidence for {}: {e}", oid.to_hex())));
    }
...
if let Some(f) = compare_against_saved_strict(hasher, &objs[i + 1..], objs[i].as_saved_candidate(), oid)? {
...
if let Some(f) = compare_preexisting_pairs(&sys_hasher, &index)? {
```

**Failure mode:**
1. `evidence/` holds a proved pair for ID A (pushed to `findings`).
2. A later pair fails with EACCES, an I/O error, a full temp dir for the bare-repo init, or "changed while hashing".
3. The early `return Err` / `?` drops the local `findings` holding the `CollisionProof`.
4. `evidence find` exits 1 instead of 4 and never searches the named repos.

Separately, unreadable or damaged evidence files are classed `policy` (exit 1) here, though they are git-bolt's own files (exit 3).

**Fix:** in strict mode push the error into `findings` and `continue`; let `BoltError::join` rank at the end. Use `BoltError::own_files` for errors reading evidence files, and `policy` only for Git/tool failures.

---

### F3 — Medium: `DifferentIds` is swallowed and evidence content is never checked against its filename or watched ID

**Location:** `src/evidence.rs`, `compare_against_saved_inner`

```rust
Ok(ProveOutcome::Identical | ProveOutcome::DifferentIds { .. }) => {}
```

`oid` is used only for `format` and messages. `prev.raw_blake3` (from the filename) is never compared to the digest `inspect_pair` computes.

**Failure mode:**
1. Saved evidence `sha1-X-blob-<b3>` suffers bit rot or an edit (files are `0600`).
2. A repo later presents the other half of a real collision under X.
3. Git hashes the damaged file to Y ≠ X, giving `DifferentIds`, which is ignored.
4. `evidence find` prints "no hash collision proved" and exits 0, even though its doc says comparison "fails closed".

The same arm hides a repo store that returned bytes under X that do not hash to X.

**Fix:** in `prove_files_with` callers, require both Git-computed IDs to equal the expected `oid` and require `side.raw_blake3` to equal the filename digest for saved files. Report a mismatch on a saved file as `OwnFiles` (exit 3). Report a mismatch on the repo side as an explicit finding (strict) or a warning (best-effort). Never return a silent `None`.

---

### F4 — Medium: one unreadable evidence entry aborts all capture, including ephemeral bytes

**Location:** `src/evidence.rs`, `capture_disagreeing_objects_in_dir`, `capture_raw_object_bytes`

```rust
Err(load_err) => { return err.with_note(format!("evidence NOT saved ({load_err})...")); }
...
Err(e) => return Ok(format!("evidence NOT saved for {} ({e})", oid.to_hex())),
```

**Failure mode:**
1. `EvidenceIndex::load` fails for a single recognized-name entry that is a symlink or directory, or for a transient `read_dir` error.
2. Nothing is saved and no watch note is written, although saving is content-addressed and non-overwriting and does not need the index.
3. In `capture_raw_object_bytes` the source is an ephemeral fetch repo about to be deleted, so the bytes are lost permanently.

**Fix:** refuse only at directory level (symlinked or non-directory `evidence/`). For entry-level load errors, still run `save_*` / `save_watch_note`, skip or strictly fail the comparison, and add the load error as a note.

---

### F5 — Medium: an upgraded finding replaces the original error instead of joining it

**Location:** `src/evidence.rs`, `capture_disagreeing_objects_in_dir`

```rust
if !upgraded.is_empty() {
    let mut best = BoltError::join(upgraded);
    ...
    return best;
}
```

**Failure mode:** `err` and `lines` are dropped. The user loses which stated digest, Notebook record or ref disagreed, and loses the `saved evidence: … -> path` lines for objects not part of the proved pair. A `DetectorRefused` upgrade (still exit 2) wipes a concrete `NotebookRecord` or `StatedDigest` report entirely.

**Fix:** build `upgraded.push(err.with_note(lines.join("\n")))` and then `BoltError::join(upgraded)`. Rank already puts the proof or refusal first.

---

### F6 — Low: `DetectorRefused` is classified by an unanchored substring on any failed `hash-object`

**Location:** `src/evidence.rs`, `is_detector_refusal`, `GitHasher::hash_file`

```rust
lower.contains("sha1 collision found") || lower.contains("collision attack")
...
if format == ObjectFormat::Sha1 && is_detector_refusal(&stderr) { return Ok(HashOutcome::DetectorRefused {..}) }
```

**Failure mode:** any non-zero exit whose stderr echoes a path or config text containing the phrase is typed as a detector refusal with a `DetectorWitness`. Example: `fatal: bad config line 3 in file /home/u/collision attack/repo/.git/config`. The headline "GIT'S COLLISION DETECTOR REFUSED THESE BYTES" is then false.

**Fix:** require a line that matches exactly `fatal: SHA-1 appears to be part of a collision attack: <40 lowercase hex>` (plus the exact legacy form if supported), and require exit status 128. Everything else stays `Err`.

---

### F7 — Low: witnesses are `Copy` and replayable; "verified details cannot be overwritten" does not hold

**Location:** `src/error.rs`, `BoltError::{of, kind, prefix, with_note}`; `src/evidence.rs`, `ProofWitness`, `DetectorWitness`

```rust
pub fn of(kind: FailureKind, msg: impl Into<String>) -> Self
pub const fn kind(&self) -> FailureKind
```

**Failure mode:** any code holding one genuine proof can call `BoltError::of(proof.kind(), "arbitrary text")`. That yields exit 4 and `PROOF OF A HASH COLLISION` over unverified details. `prefix` and `with_note` also rewrite a proof's message. The doc comments on `BoltError` and in the `evidence.rs` module header claim neither is possible.

**Fix:** make `of` reject witness kinds for external callers (add a `pub(crate) fn from_witnessed` used only by `into_error`). Have `kind()` return a witness-free discriminant, or drop `Copy`/`Clone` from the witnesses. Keep witnessed details in a separate immutable field so notes append to a different one.

---

### F8 — Low: watch-note handling is lossy and inconsistent

**Location:** `src/evidence.rs`, `capture_disagreeing_objects_in_dir`, `capture_raw_object_bytes`

```rust
let _ = save_watch_note(ev_dir, oid, &format!("disagreement (object not saved: {reason})\n"));
```

**Failure mode:**
- The result is ignored, so a failed note leaves the ID unwatched and the user is not told.
- `reason` is unbounded text. If it exceeds 64 KiB the note is rejected.
- Reasons that embed a unique temp path produce a new content-addressed watch file on every failing run.
- `capture_raw_object_bytes` writes no watch note at all on save failure, although its source is ephemeral.

**Fix:** write a fixed, bounded note with a truncated and sanitized reason. Surface a note failure in the returned text ("ID is NOT being watched"). Add the same watch-note fallback to `capture_raw_object_bytes`.

---

### F9 — Low: evidence directory location depends on what exists on disk at call time

**Location:** `src/evidence.rs`, `evidence_dir_for_notebook`

```rust
if Notebook::is_single_file_path(notebook_path) { ...push(".evidence") } else { notebook_path.join("evidence") }
```

This is inferred from the in-file test, where an extension-less path maps to `X.evidence` only while a regular file exists there.

**Failure mode:**
1. A single-file Notebook `X` has watched IDs in `X.evidence/`.
2. `X` is deleted, moved or set aside.
3. Every later run looks at `X/evidence`, finds nothing ("one stat"), and silently stops checking all watched IDs.
4. The next capture creates directory `X/`, which turns the Notebook path into a sharded directory.

**Fix:** if `<path>.evidence` exists, always load it (union with `<path>/evidence`). Fail with `OwnFiles` when both exist ambiguously. Do not derive the layout from a transient stat.

---

### F10 — Low: tag capture can save the wrong object and skips the tag object that carries the statement

**Location:** `src/evidence.rs`, `EvidenceSink::capture_stated_tag`

```rust
repo.rev_parse_oid(&full).or_else(|_| repo.rev_parse_oid(tag))
let target = crate::chain::peel_to_commit_oid(repo, &raw_oid).unwrap_or(raw_oid);
```

**Failure mode:**
- If `refs/tags/<tag>` does not resolve, the bare name is resolved as any rev, such as a same-named branch. An unrelated commit is then saved and reported as the disagreeing evidence, followed by the "saved above" note.
- For annotated tags, the tag object holding `Bolt-Tree` / `Bolt-Commit` is never captured.

**Fix:** remove the bare-name fallback and return the "evidence NOT saved" note instead. Capture `raw_oid` in addition to the peeled commit and tree when they differ.

---

### F11 — Low: publication needs hard links and ignores directory-sync failure

**Location:** `src/evidence.rs`, `place_without_overwrite`

```rust
match fs::hard_link(tmp_path, dest) {
    Ok(()) => { let _ = sync_dir(evidence_dir); Ok(true) }
```

**Failure mode:**
- On filesystems without hard links (exFAT/FAT, some network or Android mounts, e.g. `--notebook` on removable media), every evidence save fails. So does every watch note, silently per F8.
- A failed directory fsync is ignored while the caller reports "saved evidence", so the link may not survive power loss.

**Fix:** on `Unsupported`/`PermissionDenied` from `hard_link`, fall back to `OpenOptions::create_new(true)`, copy, `sync_all`, then verify. That is still non-overwriting. Propagate or note a `sync_dir` failure.

---

### F12 — Low: watched-ID check restages whole objects every run, misreports read-only, and fails open

**Location:** `src/evidence.rs`, `check_watched_in_repo`

```rust
if read_only {
    eprintln!("git-bolt: warning: could not save watched object {} to {} (read-only mode)", ...);
    if let Some(f) = prove_repo_object_via_scratch(...)
...
Err(e) => { eprintln!("...could not inspect watched object..."); continue; }
```

**Failure mode:**
- Once any evidence exists, every command streams each present watched object (up to 256 MiB) to a temp file with fsync, even when it is byte-identical to the saved copy.
- Under `--read-only` the same data goes to a scratch directory and a "could not save" warning prints every run.
- Non-`Missing` inspect errors and all comparison errors are warnings only, so the run exits 0.

**Fix:** stream-hash the repo object first with no file write. Stage only if kind and digest differ from every saved copy. Print the read-only notice only in that case. Return inspect and comparison errors as a finding (at least exit 1) instead of continuing.

---

### F13 — Low: the terminology-hygiene test can be bypassed

**Location:** `src/error.rs`, `nothing_in_src_outside_comments_says_collision`

```rust
for (n, line) in text.split("#[cfg(test)]").next().unwrap().lines().enumerate() {
    ...
    let checked = if is_doc { trimmed } else { line.split("//").next().unwrap() };
```

**Failure mode:**
- Everything after the first `#[cfg(test)]` in a file is unchecked, including production code that follows a cfg-test helper or import.
- Any string literal containing `//` (a URL) hides the rest of its line.
- Nothing enforces the "exit 4 mentioned only here" claim attached to `EXIT_4_USAGE_LINE`.

**Fix:** strip only a trailing `mod tests { … }` block. Treat `//` as a comment start only outside string literals, or scan whole lines and allow-list.

---

### Cross-file assumptions to confirm

- **`GitRepo::stream_any_object_oid`:** `stage_object_from_reader` returns early without consuming the payload (declared size over limit, write error). The same `repo` handle is reused immediately by `prove_repo_object_via_scratch`. The `--batch-command` stream must be drained or restarted on closure error, or the next read is desynchronized.
- **`object_info_oid` on partial clones:** probing every watched ID can trigger promisor lazy fetches, which means network access and writes to `.git/objects` even under `--read-only`. `scrubbed_git_cmd` needs `GIT_NO_LAZY_FETCH=1` or equivalent.
- **`From<StoreError> for BoltError`:** it maps every store error kind to exit 1. Confirm no `StoreErrorKind` represents a disagreement or an own-file fault.
- **`ensure_private_dir` / `refuse_symlink`:** only the final path component is checked here. Confirm parent components of a user-supplied `--notebook` path are handled where intended.
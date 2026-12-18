# Audit of partition p9-git-sign-lean-frontier (`git-bolt` v4.0.0)

**Result: no Critical or High defects found; 1 Medium and 5 Low findings below.** This is not a PASS.

The findings come from reading the four files only; nothing was compiled or run. Helpers from `canonical.rs`/`hex.rs` and all callers are outside this partition, so findings that depend on caller behaviour say so.

---

## P9-01 — Medium — Lazy-fetch lockout is a silent no-op on older Git

**Location:** `src/git.rs`, `scrubbed_git_cmd` (and the module header claim that "lazy promisor fetches cannot hijack reads").

```rust
cmd.arg("--no-replace-objects").env("GIT_NO_REPLACE_OBJECTS", "1").env("GIT_NO_LAZY_FETCH", "1");
```

**Failure mode:**
1. `GIT_NO_LAZY_FETCH` is only honoured by recent Git (2.45+ as far as I recall; please confirm against release notes). `cat-file --batch-command` exists since 2.36, and `open_internal` has no version gate.
2. Debian 12 (2.39) and Ubuntu 24.04 (2.43) therefore run the crate with the variable ignored.
3. In a partial/promisor clone, every `info <oid>` or `contents <oid>` for a locally absent object makes `cat-file` spawn `git fetch` against the promisor remote. This includes deliberate absence probes such as gitlink targets and detached-claim OIDs.
4. Consequences:
   - The untrusted remote learns which OIDs are being probed and can hand back an object of its choosing for exactly that OID in the middle of the walk.
   - The object store changes during the verification transaction, breaking the "immutable store within a transaction" assumption in `Frontier.lean`. An OID that was absent when `may_contain_oid` ran can exist moments later.
   - `annotate_missing` tells the user that git-bolt "disables lazy network fetches", which is false on these versions.
   - The fetch can block on a credential prompt, since `GIT_TERMINAL_PROMPT` is not set.

**Fix:**
- In `open_internal`, probe `git version` once and fail closed below the first version that honours `GIT_NO_LAZY_FETCH`. At minimum, fail closed when `is_partial_clone()` is true on such a version.
- Also set `GIT_TERMINAL_PROMPT=0` in `scrubbed_git_cmd`.

---

## P9-02 — Low — Unreadable or corrupt objects are classified as `Missing`

**Location:** `src/git.rs`, `parse_batch_header` and `BatchProc::spawn`.

```rust
if rest == "missing" || rest == "ambiguous" {
    return Err(StoreError::missing_oid(oid));
}
...
cmd.args(["cat-file", "--batch-command"])....stderr(Stdio::null());
```

**Failure mode:**
1. `cat-file` batch mode prints `<oid> missing` whenever its object lookup fails, not only when the object is absent. A corrupt loose-object header, `EACCES`, or `EMFILE`/`ENFILE` during lookup all produce the same reply.
2. The only distinguishing signal is on stderr, which is discarded.
3. A damaged or transiently unreadable object therefore surfaces as `StoreErrorKind::Missing`, the same kind that means "legitimately absent". The session is even re-parked as healthy.
4. Any caller that treats `Missing` as benign (external gitlink target, detached claim, "not in this repo") will skip a check on an object that is actually present. I could not see those callers, so the downstream effect is unconfirmed.
5. The user also gets the partial-clone hint instead of a damage report.

**Fix:** Do not trust a bare `missing` reply. Confirm with a one-shot `git cat-file -e <oid>` with stderr captured: exit 1 with empty stderr means `Missing`; anything else means `Failed`. Alternatively, pipe the batch child's stderr and downgrade to `Failed` if anything was written. Remove the `"ambiguous"` arm, since full-length OIDs can never be ambiguous and it should be a framing error.

---

## P9-03 — Low — "Every ref" enumeration misses other worktrees

**Location:** `src/git.rs`, `GitRepo::refs_with_detached_head`.

```rust
let mut refs = self.for_each_ref_oid(None)?;
if self.head_symref()?.is_none() {
    let head_oid = self.rev_parse_oid("HEAD")?;
    refs.push(("HEAD".to_owned(), head_oid));
}
```

**Failure mode:**
1. Run `git worktree add --detach ../wt <commit>`, or start a bisect or rebase in a linked worktree.
2. Run a whole-repository verification from the main worktree.
3. `for-each-ref` lists only shared refs plus the current worktree's per-worktree refs. `worktrees/<id>/HEAD` and other worktrees' `refs/bisect/*`, `refs/worktree/*` and `refs/rewritten/*` are not listed.
4. Commits reachable only from those tips are never walked, and the run still reports success. Run from a linked worktree, the main worktree's detached `HEAD` is missed the same way.

**Fix:** Also enumerate `git worktree list --porcelain -z` and resolve `worktrees/<id>/HEAD` and the per-worktree ref namespaces for each entry (and `main-worktree/HEAD` when in a linked worktree). Otherwise, document the scope and stop describing it as every ref.

---

## P9-04 — Low — Shallow-graft set is a one-shot snapshot

**Location:** `src/git.rs`, `open_internal` and `reset_batch`.

```rust
let raw = fs::read_to_string(&shallow_file)...   // once, at open
...
pub(crate) fn reset_batch(&mut self) { self.batch = None; }
```

**Failure mode:**
1. `reset_batch` exists because a `GitRepo` may be "kept open across a repack", but it refreshes only the object reader.
2. If a fetch with `--depth`, `--deepen` or `--unshallow` happens during that lifetime, `is_shallow_graft` and `has_shallow_grafts` answer from the old file.
3. A commit that now has real, present parents is still treated as a graft boundary, so its ancestry is not walked. Conversely, `refs_with_detached_head(false)` passes on a repository that has since become shallow.
4. Whether any caller actually holds a `GitRepo` across such an operation is outside this partition.
5. Separately, the read is unbounded (the rest of the module caps inputs at 64 MiB) and happens after a separate `symlink_metadata` check.

**Fix:** Move the shallow parsing into a `reload_shallow()` function called from both `open_internal` and `reset_batch`. Read through a single opened handle with a size cap, checking the handle's metadata rather than the path's.

---

## P9-05 — Low — Re-sign scratch directory is left in `.git` on interruption

**Location:** `src/sign.rs`, `resign_payload`; `src/git/temp.rs`, `Drop for TempDirGuard`.

```rust
let tmp_dir = TempDirGuard::create_in(&repo.git_dir, "resign")?;
```

**Failure mode:**
1. Cleanup happens only in `Drop`.
2. The re-sign step blocks on pinentry or an `ssh-keygen` passphrase prompt, which is exactly where users press Ctrl-C.
3. SIGINT, SIGTERM, a hook timeout or a crash ends the process without unwinding.
4. `.git/git-bolt-resign-<hex>/` (containing `payload`, `key.pub`, `orig.sig`, `payload.sig`) stays forever. Nothing in this partition sweeps stale directories; they accumulate, and no secrets are exposed.

**Fix:** At the start of `resign_payload`, or in `doctor`, remove stale `git-bolt-resign-*` directories under `git_dir` that are older than a safe threshold. Alternatively use `TempDirGuard::create` so the OS temp cleaner handles them.

---

## P9-06 — Low — `Frontier.lean` assumes more than its header states

**Location:** `lean/GitBolt/Frontier.lean`, the header's "Explicit assumptions" paragraph versus `ValidCut`, `MayContainSound` and `warm_refines_cold`.

```lean
structure ValidCut (measure : S → Option D) (c : Cut S D) : Prop where
  sound : SoundOn measure c.sub c.all
  in_store : ∀ s, c.sub s → ∃ d, measure s = some d
```

**Failure mode:**
1. `warm_refines_cold` takes every hit cut as valid against the current `measure`. The header only states store immutability "within a transaction".
2. A cut sealed in an earlier transaction stops satisfying `ValidCut.sound` if a subject's bytes change under the same OID. A loose object shadowing a packed SHA-1 collision twin written after sealing is the case this tool exists for. `in_store` breaks the same way if an object in a cut is pruned.
3. In either case the theorem says nothing, yet the header presents warm/cold equivalence as proven. Protection then rests entirely on a load-time seal check in `frontier.rs` that is neither modelled nor listed as an obligation.
4. `MayContainSound` is likewise discharged only in prose. It must also hold for alternates, and for objects that appear mid-walk (see P9-01).
5. "Exact mirror of `DigestCache::needs_replay` (`src/chain/cache.rs:149–161`)" is pinned to line numbers with no visible mechanical check, even though #193 just moved code around.

The proof itself looks internally sound to me: the hypotheses are satisfiable and the necessity examples are meaningful.

**Fix:**
- State the cross-transaction obligation explicitly: every hit cut must be re-validated against the current store seal before use (loose and pack inventory, alternates, shallow file).
- Add a counterexample theorem showing `ColdValid` fails for a stale cut, in the style of the existing necessity lemmas.
- Replace the line-number reference with a test that checks the Rust `needs_replay` against the Lean truth table.

---

## Areas reviewed with no defect found

- **`cat-file` framing:** child is killed and reaped on every early exit; size is checked before allocation; header length is bounded; echoed OID is checked; unread stream bytes are detected.
- **Subprocess arguments:** `--end-of-options`, `--`, absolute-only PATH entries, wrapper self-avoidance.
- **`resolve_full_refname`:** ambiguity detection works as written under `LC_ALL=C`.
- **Commit and tag header parsing:** strictness is fail-closed.
- **`TempDirGuard`:** unpredictable name, exclusive `mkdir` at 0700, `create_new` files at 0600.
- **Signature strip and attach:** header injection through armor is prevented by continuation-space folding; bodyless commits are handled.
- **Re-sign identity check:** verify original, sign, verify new, compare signer identity, for SSH, OpenPGP and X.509.
- **Signature wire parsers:** OpenPGP packet and subpacket lengths, BER indefinite-length recursion bound, base64 padding.
- **`defaultKeyCommand`:** split into argv without a shell, matching Git.
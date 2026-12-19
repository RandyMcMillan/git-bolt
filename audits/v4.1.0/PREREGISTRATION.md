# Pre-Registration: v4.1.0 Security & Correctness Audit

Committed and published **before** running any audit model so the target commit, model choices, prompt template, and exact assembled context are immutable and byte-reproducible.

## Target & Pre-Registration Artifacts
- **Repository:** https://github.com/servil-software-factory/git-bolt
- **Release:** `v4.1.0`
- **Base ref:** [`v4.0.0+blake3-fbe780fa1040bc7bee333c4faf8864e51cc048f017c16a5495d1aaefb47bec67`](https://github.com/servil-software-factory/git-bolt/releases/tag/v4.0.0%2Bblake3-fbe780fa1040bc7bee333c4faf8864e51cc048f017c16a5495d1aaefb47bec67)
- **Candidate commit:** [`26db2fb7a6dec033256366b254aa72f2d14aead4`](https://github.com/servil-software-factory/git-bolt/tree/26db2fb7a6dec033256366b254aa72f2d14aead4)
- **Canonical `git-bolt` BLAKE3 ID:** `24ff549396582a72797a6d5174aa8c8880c9026ba617529c864f2a07ea04ffa6`
- **Machine-readable manifest:** [`manifest.json`](manifest.json)
- **Locked prompt digests:** [`prompts.json`](prompts.json)

## Pre-Registered Models & Parameters
| Model ID | Max Tokens | Reasoning Budget / Effort | Reserved Output | Temperature |
|---|---:|---|---:|---|
| `anthropic/claude-fable-5.2` | `128,000` | `max_tokens=64,000` | `32,000` | `0.2` |
| `google/gemini-4-neon` | `256,000` | `effort=high` | `32,000` | `0.2` |
| `openai/gpt-6.3-astra` | `128,000` | `effort=high` | `32,000` | `0.2` |

## Deterministic Prompt Partitions
| Partition | Mode | Template | Bytes | SHA-256 | BLAKE3 |
|---|---|---|---:|---|---|
| `p1-index-core` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 89955 | `aa40000838a46c2735f2d4690b1d034392ed344801aab4ff458cf759a899d0de` | `f8facb44f86c769fbfeb624f1020918e980cf02e83d444f56c2d9624a77cd4b9` |
| `p2-index-cli-and-hooks` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 116051 | `47e8fe8beda353cfe8981f76f7694066dde712ce14502f3511fd12133cc46e20` | `bef9a3089c6012ae01e61fa9a2fb276496bd6d4a3de73d697911562d318aeb43` |
| `p3-index-spec-and-tests` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 104987 | `a1c1832fa67d9b90093c060b82274cd75342096e5df084afe6ae01b2e16ab379` | `b4b8c0c4db1e352427c6fa30233df8a5d6807371c1469195bde69d96a7ecc3bf` |

## Exact Context Files per Partition
- **`p1-index-core`** (`git-files`):
  - [`src/index.rs`](https://github.com/servil-software-factory/git-bolt/blob/26db2fb7a6dec033256366b254aa72f2d14aead4/src/index.rs)
  - [`src/lib.rs`](https://github.com/servil-software-factory/git-bolt/blob/26db2fb7a6dec033256366b254aa72f2d14aead4/src/lib.rs)
  - [`src/chain/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/26db2fb7a6dec033256366b254aa72f2d14aead4/src/chain/cache.rs)
- **`p2-index-cli-and-hooks`** (`git-files`):
  - [`src/main.rs`](https://github.com/servil-software-factory/git-bolt/blob/26db2fb7a6dec033256366b254aa72f2d14aead4/src/main.rs)
  - [`src/hooks/events.rs`](https://github.com/servil-software-factory/git-bolt/blob/26db2fb7a6dec033256366b254aa72f2d14aead4/src/hooks/events.rs)
  - [`src/hooks/inspect.rs`](https://github.com/servil-software-factory/git-bolt/blob/26db2fb7a6dec033256366b254aa72f2d14aead4/src/hooks/inspect.rs)
- **`p3-index-spec-and-tests`** (`git-files`):
  - [`SPEC.md`](https://github.com/servil-software-factory/git-bolt/blob/26db2fb7a6dec033256366b254aa72f2d14aead4/SPEC.md)
  - [`tests/index.rs`](https://github.com/servil-software-factory/git-bolt/blob/26db2fb7a6dec033256366b254aa72f2d14aead4/tests/index.rs)
  - [`tools/controls.py`](https://github.com/servil-software-factory/git-bolt/blob/26db2fb7a6dec033256366b254aa72f2d14aead4/tools/controls.py)

## Prompt Template(s) Verbatim
### [`prompt-template.txt`](prompt-template.txt)
```text
You are conducting a defensive pre-release security, correctness, and specification-conformance audit of `git-bolt` (`{{RELEASE}}`), an open-source Rust CLI and library (`#![forbid(unsafe_code)]`, sole direct runtime dependency `blake3-servil-core`) that adds 256-bit BLAKE3 collision resistance to ordinary SHA-1 and native SHA-256 Git repositories.

`v4.0.0` is 100% wire-, tag-, `GBFR` v4 cache-, and Notebook-compatible with `v3.0.x`, while introducing:
- Typed failure classification (`src/error.rs`: exit `0` ok, `1` policy/usage, `2` disagreement [`StatedDigest`, `NotebookRecord`, `TwoRecords`, `SeenTwice`, `DetectorRefused`], `3` damaged/unreadable own file [`OwnFiles`], `4` proved collision [`CollisionProof` via private `ProofWitness`]) and strict terminology hygiene (never calling unproved disagreements "collisions").
- Automatic raw conflicting-object evidence capture (`src/evidence.rs`, `<notebook>/evidence/`), watched Git IDs, `git bolt evidence list|find`, and Git-backed exit-4 collision proof verification without ever deleting evidence.
- Non-destructive Notebook recovery (`git bolt doctor --repair` and `--repair --set-aside-conflicts`, `src/notebook.rs`, `src/hooks/doctor.rs`) backed by `evidence/` snapshots and watch notes, plus `doctor` Notebook integrity checks.
- Hash-pinned release installer (`install.sh`) and reproducible release artifact staging (`.github/workflows/release-artifacts.yml`).
- The pre-`v4.0.0` simplicity & consistency pass (`#193`, `6c85a509`): shared `src/fsutil.rs`, retired 1.x SHA-1-only and `String`-error compatibility wrappers, unified `BoltError`/`EvidenceSink`/`GitRepo::shallow`/`Catalog::MAX_ENCODED_BYTES`/`HookInventory`.

Target under review:
- Repository: {{REPOSITORY}}
- Release candidate: {{RELEASE}}
- Previous release tag: {{BASE_REF}}
- Candidate commit: {{CANDIDATE_COMMIT}}
- Canonical `git-bolt` BLAKE3 ID (H1): {{CANDIDATE_BOLT_ID}}
- Partition: {{PARTITION_NAME}}

### Defensive Design Assumptions & Properties to Review
`git-bolt` is designed so that colliding SHA-1 Git objects (including collisions that evade SHA1DC), malformed or unexpected commit/tree/tag/pack/loose/shallow/submodule objects, copied/reordered/duplicated `bolt-links` or legacy `bolt-*` headers, untrusted remote Git repositories or tags, damaged or conflicting local Notebook/evidence files, untrusted release download environments, and concurrent local Git operations or filesystem timestamp ticks cannot cause silent verification bypasses, false exit-4 collision claims, evidence loss, wrong exit codes, unintended writes under `--read-only`, or state corruption.

Audit EVERY file in this partition carefully with fresh eyes — looking for concrete defects across:

1. **Evidence capture, collision proofs, and exit-code honesty (`src/evidence.rs`, `src/error.rs`, `src/notebook.rs`, `src/hooks/doctor.rs`):** Any path that can forge or misclassify an exit-4 `CollisionProof` or exit-2 `DetectorRefused`, lose or overwrite evidence on disagreements, misclassify exit `0`/`1`/`2`/`3`/`4`, write to `evidence/` or the Notebook under `--read-only`, corrupt or lose valid records during `doctor --repair [--set-aside-conflicts]`, follow symlinks, or fail to verify/watch conflicting IDs.
2. **v3 `bolt-links` soundness, `ClaimSet` sealing & H1/H3 isolation (`SPEC-v3.md`, `lean/GitBolt/Links.lean`):** Any path where H1 and H3 digests can be confused or substituted across profiles, where a contradictory or detached `bolt-links` observation escapes checking (including across `GBFR` v4 checkpoints or cross-branch cache reuse), where an intact copy/move/duplication falsely triggers a contradiction, where ambiguous gitlink contexts (`g=`) silently pick the wrong map, or where a shallow graft or unverified claim is promoted to a verified stamp.
3. **Fail-closed verification, checkpoints & Notebook continuity (`GBFR` v4, `lean/GitBolt/Frontier.lean`):** Any path where a frontier checkpoint, blob fallback, or Notebook continuity trail can skip a real contradiction, hide a detached observation behind a cut, miss a loose/packed shadow or concurrent store edit, survive a racy timestamp (on Unix or Windows), leak unverified facts across repos/Notebooks, or reject a valid maximal catalog.
4. **One-way v1/v2/v3 backward compatibility & spec conformance (`SPEC.md`, `SPEC-v3.md`):** Any discrepancy between canonical encoding/parsing/verification rules and code across SHA-1 and SHA-256 repos (tree modes, mixed v1/v2/v3/plain histories, non-UTF-8 paths/headers/refnames, bodyless commits, submodules/gitlinks, shallow grafts, `+blake3-` / `+blake3-v3-` refname pins, `Bolt-Tree` / `Bolt-Commit` anchor tags, and workflow YAML parsing).
5. **Subprocess, filesystem, installer/release pipeline, concurrency, and OS boundaries (Linux, macOS, Windows):** Safe argv/flag/config passing, `GIT_*` environment isolation, symlink/path-containment validation, lock ordering/contention/partial writes, bounded memory/CPU on oversized or malformed inputs, signing/re-signing (`gpgsig`/`gpgsig-sha256`), shell injection/hash verification/atomic install safety in `install.sh` and `release-artifacts.yml`, and CLI flag parsing edge cases.

### Output Format
- Focus strictly on **concrete, high-signal correctness, security, and defensive-integrity defects** (skip purely cosmetic style nits and ignore intentional `v4.0.0` Rust library API removals).
- For each finding, provide:
  - **ID & Severity** (`Critical` / `High` / `Medium` / `Low`)
  - **Location** (exact file path, function/symbol, and quoting the offending code)
  - **Concrete Failure Mode** (step-by-step trigger or edge case)
  - **Minimal Defensive Fix** (exact recommended change)
- If you find zero concrete defects in this partition, state `PASS — no concrete defects found.` clearly.

=== SOURCE FILES FOR PARTITION {{PARTITION_NAME}} ===
{{CONTEXT}}
```

## Reproduce Exact Prompts
Using [`servil-software-factory/.github/tools/audit_run.py`](https://github.com/servil-software-factory/.github/blob/main/tools/audit_run.py):
```sh
python3 audit_run.py build --manifest audits/v4.1.0/manifest.json --repo . --out-dir audits/v4.1.0
```

## Disposition Rules (Stated Upfront)
- Every finding is verified at primary source and classified `FIXED`, `REFUTED-AT-SOURCE`, or `ACCEPTED-LIMIT`.
- Explicit completion budgets (`max_tokens` + provider-verified reasoning controls) are enforced automatically (`256,000` + `reasoning.effort` for high-ceiling effort models like `google/*`; `128,000` + `reasoning.max_tokens <= 64,000` for `anthropic/*`; `128,000` + `reasoning.effort` for `openai/*`). If a run still finishes with `finish_reason=length` (or non-filter 0-byte text), a pre-registered 2-step recovery ladder steps reasoning down (`high -> medium -> low` or `64k -> 32k -> 16k`, raising `max_tokens` where provider headroom exists) while archiving and accounting for **all** attempts verbatim in `runs.json` and `REPORT.md`. `content_filter` outcomes are archived verbatim without wasteful identical retries.
- Complete unedited raw reports, wall-clock duration, token counts, and USD cost are published in `REPORT.md` after remediation of any serious issue affecting current users.

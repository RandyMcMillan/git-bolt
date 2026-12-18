# Pre-Registration: v4.0.0 Security & Correctness Audit

Committed and published **before** running any audit model so the target commit, model choices, prompt template, and exact assembled context are immutable and byte-reproducible.

## Target & Pre-Registration Artifacts
- **Repository:** https://github.com/servil-software-factory/git-bolt
- **Release:** `v4.0.0`
- **Base ref:** [`v3.0.0+blake3-36648df6dc0daa8f540f86bad730bc8e66c960f3f7314a5959f8202a3a6ce520`](https://github.com/servil-software-factory/git-bolt/releases/tag/v3.0.0%2Bblake3-36648df6dc0daa8f540f86bad730bc8e66c960f3f7314a5959f8202a3a6ce520)
- **Candidate commit:** [`6c85a5099f9cab2e9dafd2b8fd2aa4f753214387`](https://github.com/servil-software-factory/git-bolt/tree/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387)
- **Canonical `git-bolt` BLAKE3 ID:** `bd29761926ede37c5d991810da6cdbbbccca92df409df055dae14f22c721299b`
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
| `p1-evidence-error` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 110403 | `6d7e592b8ab87fafff63deb953d7e6e9b8c37115d2db2a65eea6e035a89684d0` | `b6a3e5be684d7b39cde3e002835b80d454f7afc30180a53d0bfc58269c27bf1f` |
| `p2-notebook-fsutil-doctor` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 111924 | `04441dba5874dcfce4fd891c58b3b173ffa4f255b16992e93341454a594c8567` | `ef78e6c92c3e0ed95fb01dec825723185f4b594632f2f5887569c5d38c636ac6` |
| `p3-hooks-anchor` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 111275 | `2b50a762e92f6e3e0c024995e2a90b4842e95794906496dbe752d0bbc3e0805d` | `5384e556a8d10f5027fb35b59966a304aa4347b637a19f6768abd74b82086a74` |
| `p4-cli-install-release` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 98478 | `f142316039c84ae4dbcf6ce49b50eab4695c377f96e51d1623c5b2e883ef5410` | `d9c5e9eef9de73607f8fdac4577b31e1a70118c8309cca3b299f34e54ce22f0c` |
| `p5-pins-spec` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 118960 | `ce3eda38ba8b09ca84f03d6e0101544fab755f542c40315119c138c0cc2ef7d8` | `29e285d559fd4cabc848761c389d423ce746392219fa9cf0c9eb02cfce0120da` |
| `p6-v3-links-parse-stamp` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 102187 | `397f2377098155be04eb2a7f6adaaa3863adc0765fd21144d5141a0c65b53ca5` | `fa9854e06d8c948fbf13231511c82b1e045bd28edfe6a8ab3679cbdad1ca3e28` |
| `p7-verifier-walk-hash` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 104096 | `a26e515055aca148e7cb6d5cae820db173a790e724ec722ebfd8b75b1d944960` | `492f9eb377eb2f6cf32aa3f197a53a7269e8d5fad09f471bcb4a8c2ecb387a62` |
| `p8-frontier-cache` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 114007 | `1ad849a312c20429321fc83baae13e09cd5d6292c04112c349144cca3dea90ca` | `e7478944b963727481c83d2a2f65b2c4978a734e36ad8ba81a8f56276b913d2f` |
| `p9-git-sign-lean-frontier` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 99113 | `f073c5184f8b09f50260d600f76dea181f7c35b3fa5abd63a948dd5ffd53b99e` | `645a10516790bf72a6907cbf36d627e5e921363f8772695dd60b8ff8736d51b8` |

## Exact Context Files per Partition
- **`p1-evidence-error`** (`git-files`):
  - [`src/evidence.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/evidence.rs)
  - [`src/error.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/error.rs)
- **`p2-notebook-fsutil-doctor`** (`git-files`):
  - [`src/fsutil.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/fsutil.rs)
  - [`src/notebook.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/notebook.rs)
  - [`src/notebook/continuity.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/notebook/continuity.rs)
  - [`src/hooks/doctor.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/hooks/doctor.rs)
- **`p3-hooks-anchor`** (`git-files`):
  - [`src/lib.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/lib.rs)
  - [`src/hooks/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/hooks/mod.rs)
  - [`src/hooks/events.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/hooks/events.rs)
  - [`src/hooks/inspect.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/hooks/inspect.rs)
  - [`src/anchor.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/anchor.rs)
  - [`src/error.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/error.rs)
- **`p4-cli-install-release`** (`git-files`):
  - [`src/main.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/main.rs)
  - [`install.sh`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/install.sh)
  - [`.github/workflows/release-artifacts.yml`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/.github/workflows/release-artifacts.yml)
  - [`src/error.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/error.rs)
- **`p5-pins-spec`** (`git-files`):
  - [`SPEC.md`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/SPEC.md)
  - [`src/pins/policy.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/pins/policy.rs)
  - [`src/pins/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/pins/mod.rs)
- **`p6-v3-links-parse-stamp`** (`git-files`):
  - [`SPEC-v3.md`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/SPEC-v3.md)
  - [`lean/GitBolt/Links.lean`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/lean/GitBolt/Links.lean)
  - [`src/hex.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/hex.rs)
  - [`src/canonical.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/canonical.rs)
  - [`src/chain/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/chain/mod.rs)
  - [`src/chain/parse.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/chain/parse.rs)
  - [`src/chain/links.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/chain/links.rs)
  - [`src/chain/stamp.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/chain/stamp.rs)
- **`p7-verifier-walk-hash`** (`git-files`):
  - [`SPEC-v3.md`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/SPEC-v3.md)
  - [`src/chain/hash.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/chain/hash.rs)
  - [`src/chain/verify.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/chain/verify.rs)
  - [`src/chain/verify/walk.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/chain/verify/walk.rs)
- **`p8-frontier-cache`** (`git-files`):
  - [`src/chain/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/chain/cache.rs)
  - [`src/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/cache.rs)
  - [`src/cache/frontier.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/cache/frontier.rs)
  - [`src/cache/catalog.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/cache/catalog.rs)
  - [`src/cache/copies.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/cache/copies.rs)
- **`p9-git-sign-lean-frontier`** (`git-files`):
  - [`src/git.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/git.rs)
  - [`src/git/temp.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/git/temp.rs)
  - [`src/sign.rs`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/src/sign.rs)
  - [`lean/GitBolt/Frontier.lean`](https://github.com/servil-software-factory/git-bolt/blob/6c85a5099f9cab2e9dafd2b8fd2aa4f753214387/lean/GitBolt/Frontier.lean)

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
python3 audit_run.py build --manifest audits/v4.0.0/manifest.json --repo . --out-dir audits/v4.0.0
```

## Disposition Rules (Stated Upfront)
- Every finding is verified at primary source and classified `FIXED`, `REFUTED-AT-SOURCE`, or `ACCEPTED-LIMIT`.
- Explicit completion budgets (`max_tokens` + provider-verified reasoning controls) are enforced automatically (`256,000` + `reasoning.effort` for high-ceiling effort models like `google/*`; `128,000` + `reasoning.max_tokens <= 64,000` for `anthropic/*`; `128,000` + `reasoning.effort` for `openai/*`). If a run still finishes with `finish_reason=length` (or non-filter 0-byte text), a pre-registered 2-step recovery ladder steps reasoning down (`high -> medium -> low` or `64k -> 32k -> 16k`, raising `max_tokens` where provider headroom exists) while archiving and accounting for **all** attempts verbatim in `runs.json` and `REPORT.md`. `content_filter` outcomes are archived verbatim without wasteful identical retries.
- Complete unedited raw reports, wall-clock duration, token counts, and USD cost are published in `REPORT.md` after remediation of any serious issue affecting current users.

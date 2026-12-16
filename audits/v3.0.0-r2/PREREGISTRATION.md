# Pre-Registration: v3.0.0-r2 Security & Correctness Audit

Committed and published **before** running any audit model so the target commit, model choices, prompt template, and exact assembled context are immutable and byte-reproducible.

## Target & Pre-Registration Artifacts
- **Repository:** https://github.com/servil-software-factory/git-bolt
- **Release:** `v3.0.0-r2`
- **Base ref:** [`v2.0.0+blake3-929b0f7553d6b4df867bf0203964b54a742fc7328d7d06317cd391e39277bab0`](https://github.com/servil-software-factory/git-bolt/releases/tag/v2.0.0%2Bblake3-929b0f7553d6b4df867bf0203964b54a742fc7328d7d06317cd391e39277bab0)
- **Candidate commit:** [`fbec95af8b2e3a573d178dbd7c453302f037f293`](https://github.com/servil-software-factory/git-bolt/tree/fbec95af8b2e3a573d178dbd7c453302f037f293)
- **Canonical `git-bolt` BLAKE3 ID:** `b8dde5be2ae93365b0fe27763f2d54266ce0ce3f271ac6d6bdca8b8f548663f3`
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
| `p1-v3-spec-links-parse-stamp` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 103853 | `fe998575ca4bfcb070af80eb0abb4c0b28e58fe60bcd2a7cf9f5b4d952aa2d5d` | `83b47fda33e1e1111bc258d0a69ee6b659af3d29ccc2713e1c4ca9809f602f9c` |
| `p2-v3-verifier-walk-hash` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 111003 | `23ec81175a42b6e29d1b3e4635130c8a376ddc9051c1c5cb8511270754138e28` | `f1254dae1627d9a2c878319eb73ac2004dec976a5bb30a5851bbe34cc260570f` |
| `p3-frontier-cache-continuity` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 111108 | `c37a2cca14bc8da520c69f301489f85ccc89d437c4a6aa36b07e878ac481e24b` | `3da96b7a342e9e2b25eab81bbb817c905f39330892308c41dd4ee318d3c96099` |
| `p4-hooks-notebook` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 117419 | `b977b374b14df1ad3cf246de8ec803d47e1c964ebb10c4984d7b96b50c66a267` | `2feaad51aad4d2e27aa3cc3c16d1d9a397a3cccc117b9212d315827cd28630d3` |
| `p5-cli-anchors` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 96193 | `fe085cdae5cbb65b2a4a78b035a70e52754db3039a88f40b715ee44c65ba3667` | `8f05e05a41c5992a9414f439daf9ceece53cd4e5a53956fe2e2bac2d8235f98f` |
| `p6-git-sign-temp` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 82712 | `1a863f9af9a6ee87977e41dc99f297fce74d102ac872829c9fff824a0cae8912` | `769bcc9f350615bd8735e08d474c31a276696a9cc4184d48f6ee6cd9cc3d4476` |
| `p7-spec-v1-pins` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 111084 | `d74a665b98e6a5eb8e61e7eff79324eb51d4c829f63ace72e0faa2c18050e92f` | `985b7da01f00e5afec2c9ec70aa65f0ce4b82fcc49a46cb96dbba117c66722c8` |

## Exact Context Files per Partition
- **`p1-v3-spec-links-parse-stamp`** (`git-files`):
  - [`SPEC-v3.md`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/SPEC-v3.md)
  - [`lean/GitBolt/Links.lean`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/lean/GitBolt/Links.lean)
  - [`src/hex.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/hex.rs)
  - [`src/canonical.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/canonical.rs)
  - [`src/chain/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/chain/mod.rs)
  - [`src/chain/parse.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/chain/parse.rs)
  - [`src/chain/links.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/chain/links.rs)
  - [`src/chain/stamp.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/chain/stamp.rs)
- **`p2-v3-verifier-walk-hash`** (`git-files`):
  - [`SPEC-v3.md`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/SPEC-v3.md)
  - [`src/chain/hash.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/chain/hash.rs)
  - [`src/chain/verify.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/chain/verify.rs)
  - [`src/chain/verify/walk.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/chain/verify/walk.rs)
  - [`src/error.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/error.rs)
- **`p3-frontier-cache-continuity`** (`git-files`):
  - [`src/chain/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/chain/cache.rs)
  - [`src/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/cache.rs)
  - [`src/cache/frontier.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/cache/frontier.rs)
  - [`src/cache/catalog.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/cache/catalog.rs)
  - [`src/cache/copies.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/cache/copies.rs)
  - [`src/notebook/continuity.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/notebook/continuity.rs)
- **`p4-hooks-notebook`** (`git-files`):
  - [`src/hooks.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/hooks.rs)
  - [`src/notebook.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/notebook.rs)
- **`p5-cli-anchors`** (`git-files`):
  - [`src/lib.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/lib.rs)
  - [`src/main.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/main.rs)
  - [`src/anchor.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/anchor.rs)
  - [`src/error.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/error.rs)
- **`p6-git-sign-temp`** (`git-files`):
  - [`src/git.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/git.rs)
  - [`src/git/temp.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/git/temp.rs)
  - [`src/sign.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/sign.rs)
- **`p7-spec-v1-pins`** (`git-files`):
  - [`SPEC.md`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/SPEC.md)
  - [`src/pins/policy.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/pins/policy.rs)
  - [`src/pins/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/fbec95af8b2e3a573d178dbd7c453302f037f293/src/pins/mod.rs)

## Prompt Template(s) Verbatim
### [`prompt-template.txt`](prompt-template.txt)
```text
You are conducting a defensive pre-release code, correctness, and specification-conformance audit of `git-bolt` (`{{RELEASE}}`), an open-source Rust CLI (`#![forbid(unsafe_code)]`, sole direct runtime dependency `blake3-servil-core`) that adds 256-bit BLAKE3 collision resistance to ordinary SHA-1 and native SHA-256 Git repositories.

`v3.0.0-r2` is the Round 2 pre-release audit following Round 1 remediation (`991af185`), performance hardening (`83c573bc`: `GBFR` v4 bounded per-ancestry `ClaimSet` checkpointing, 64 MiB eager pack-witness cap, Windows 2-second stability margin, 4096-step Notebook continuity trail, and 6-thread parallel pin prefetch), and the Round 2 simplicity & tree-mode alignment pass (`fbec95af`: strict Git `canon_mode()`-consistent tree mode validation, strongly typed `build_canonical_commit_v3`, shared `VerifySession` across `verify_tags_then_scan`, O(1) shallow `compute_commit_tree_v3_oid`, and `BoltError` CLI unification).

Target under review:
- Repository: {{REPOSITORY}}
- Release candidate: {{RELEASE}}
- Previous release tag: {{BASE_REF}}
- Candidate commit: {{CANDIDATE_COMMIT}}
- Canonical `git-bolt` BLAKE3 ID (H1): {{CANDIDATE_BOLT_ID}}
- Partition: {{PARTITION_NAME}}

### Defensive Design Assumptions & Properties to Review
`git-bolt` is designed so that colliding SHA-1 Git objects (including collisions that evade SHA1DC), malformed or unexpected commit/tree/tag/pack/loose/shallow/submodule objects, copied/reordered/duplicated `bolt-links` or legacy `bolt-*` headers, untrusted remote Git repositories or tags, unverified pull-request changes to workflow or `.bolt/` files, and concurrent local Git operations or filesystem timestamp ticks cannot cause silent verification bypasses, false contradictions on intact copies, wrong exit codes, or state corruption.

Audit EVERY file in this partition carefully with fresh eyes—looking for concrete defects across:

1. **v3 `bolt-links` soundness, `ClaimSet` sealing & H1/H3 isolation (`SPEC-v3.md`):** Any path where H1 and H3 digests can be confused or substituted across profiles, where a contradictory or detached `bolt-links` observation escapes checking (including across `GBFR` v4 `ClaimSet` checkpoints or cross-branch cache reuse), where an intact copy/move/duplication falsely triggers a contradiction, where ambiguous gitlink contexts (`g=`) silently pick the wrong map, where a shallow graft or unverified claim is promoted to a verified stamp, or where the writer emits non-canonical/legacy headers or silently downgrades submodule assertions.
2. **Fail-closed verification, checkpoints & Notebook continuity:** Any path where a frontier checkpoint (`GBFR` v4), blob fallback (`bolt-cache`), or Notebook continuity trail (`.bolt-continuity`, 4096-step) can skip a real contradiction, hide a detached observation behind a cut, leak claims across unrelated branches, miss a loose/packed shadow or concurrent store edit, survive a racy timestamp (on Unix or Windows), leak unverified facts across repos/Notebooks, or exit with the wrong exit code (`0` vs `1` vs `2`).
3. **One-way v1/v2 backward compatibility & spec conformance (`SPEC.md`, `SPEC-v3.md`, `lean/GitBolt/Links.lean`):** Any discrepancy between canonical encoding/parsing/verification rules and code across SHA-1 and SHA-256 repos (including tree mode classification, mixed v1/v2/v3/plain histories, non-UTF-8 paths/headers/refnames, bodyless commits, submodules/gitlinks, shallow grafts, `+blake3-` / `+blake3-v3-` refname pins, `Bolt-Tree` / `Bolt-Commit` anchor tags, and workflow YAML parsing).
4. **Subprocess, filesystem, concurrency, and OS boundaries (Linux, macOS, Windows):** Safe argv/flag/config passing, `GIT_*` environment isolation, symlink and path-containment validation, filesystem race conditions, parallel pin prefetch determinism & collision precedence, lock ordering/deadlocks/partial writes, bounded memory/CPU on oversized or malformed inputs, signing/re-signing (`gpgsig`/`gpgsig-sha256`), and Windows path/quoting behavior.
5. **CLI & `1.x` compatibility correctness:** Option parsing edge cases, silent error swallowing, misleading status/JSON/human output, or accidental breaking of frozen H1 labels or `1.x` library contracts.

### Output Format
- Focus strictly on **concrete, high-signal correctness, reliability, and defensive-integrity defects** (skip purely cosmetic style nits).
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
python3 audit_run.py build --manifest audits/v3.0.0-r2/manifest.json --repo . --out-dir audits/v3.0.0-r2
```

## Disposition Rules (Stated Upfront)
- Every finding is verified at primary source and classified `FIXED`, `REFUTED-AT-SOURCE`, or `ACCEPTED-LIMIT`.
- Explicit completion budgets (`max_tokens` + provider-verified reasoning controls) are enforced automatically (`256,000` + `reasoning.effort` for high-ceiling effort models like `google/*`; `128,000` + `reasoning.max_tokens <= 64,000` for `anthropic/*`; `128,000` + `reasoning.effort` for `openai/*`). If a run still finishes with `finish_reason=length` (or non-filter 0-byte text), a pre-registered 2-step recovery ladder steps reasoning down (`high -> medium -> low` or `64k -> 32k -> 16k`, raising `max_tokens` where provider headroom exists) while archiving and accounting for **all** attempts verbatim in `runs.json` and `REPORT.md`. `content_filter` outcomes are archived verbatim without wasteful identical retries.
- Complete unedited raw reports, wall-clock duration, token counts, and USD cost are published in `REPORT.md` after remediation of any serious issue affecting current users.

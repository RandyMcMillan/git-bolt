# Pre-Registration: v3.0.0 Security & Correctness Audit

Committed and published **before** running any audit model so the target commit, model choices, prompt template, and exact assembled context are immutable and byte-reproducible.

## Target & Pre-Registration Artifacts
- **Repository:** https://github.com/servil-software-factory/git-bolt
- **Release:** `v3.0.0`
- **Base ref:** [`v2.0.0+blake3-929b0f7553d6b4df867bf0203964b54a742fc7328d7d06317cd391e39277bab0`](https://github.com/servil-software-factory/git-bolt/releases/tag/v2.0.0%2Bblake3-929b0f7553d6b4df867bf0203964b54a742fc7328d7d06317cd391e39277bab0)
- **Candidate commit:** [`ba0bdf954c45822f3ceea865d827a54f192890e6`](https://github.com/servil-software-factory/git-bolt/tree/ba0bdf954c45822f3ceea865d827a54f192890e6)
- **Canonical `git-bolt` BLAKE3 ID:** `8fdc3bc7fbb754a490fb43960fc8f5bbe7151493aea68039134c3d00dce5bdf1`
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
| `p1-v3-spec-links-parse-stamp` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 96539 | `1b7d9328bd4ce259e027a9ac79144ca082dc33256a1a03d443ebc363700d18e5` | `647d26908ff76a0f01b35d3a9df1e1574ca5e486013b7103b2b2443959e4debf` |
| `p2-v3-verifier-walk-hash` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 113194 | `d3c8389483ded77ad94d76b880694adb1a20d4e7c3f1176c141131aef04a93c3` | `c391d0136f48df3c450acac7cad10e1700c5c493faf5b093188bb891a6af0e4a` |
| `p3-frontier-cache-continuity` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 90130 | `b90e2cee62049c55b053039c42ecb9548123465db6b336e093b6097cb51d1a55` | `192ed353900b52032f02371cfb26e13958305ed387a86d0967e4bc853fe48582` |
| `p4-hooks-notebook` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 117716 | `b8f12a27aa318cb2dc6e906c01a3ce58f0c09d97b6e9aa8b147b95d3a7b5a3dd` | `50968dfafd0820ea1d6cfff2183004e35f966058178673b17b990e25c257308e` |
| `p5-cli-anchors` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 88695 | `c9ddb437777416b89ad12fdfb933e6bd9b881dc00e3d3a538e9f803f57d63992` | `d07bdbc1f5c576a55d22e569616e6194317bd281769981acb2dfb4b9d7181aec` |
| `p6-git-sign-temp` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 78795 | `2d31e4d57050eaa51a738f12620fe898ba9410fef706e6d3180b02374c993216` | `dde74a7e1c0d7665e2a45f4579ba26c5bc8a3eaf199f620dd6503a5b14ad93f6` |
| `p7-spec-v1-pins` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 104412 | `3f6c4627ba7c56593a7f4203a0b7ce66eb8fab4582e3916ecb2d598588070444` | `be54f4d6d6d4d25aba77213d416e4c29fcb4adc62d6593f673a9f8f7b8fcfe32` |

## Exact Context Files per Partition
- **`p1-v3-spec-links-parse-stamp`** (`git-files`):
  - [`SPEC-v3.md`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/SPEC-v3.md)
  - [`lean/GitBolt/Links.lean`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/lean/GitBolt/Links.lean)
  - [`src/hex.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/hex.rs)
  - [`src/canonical.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/canonical.rs)
  - [`src/chain/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/chain/mod.rs)
  - [`src/chain/parse.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/chain/parse.rs)
  - [`src/chain/links.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/chain/links.rs)
  - [`src/chain/stamp.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/chain/stamp.rs)
- **`p2-v3-verifier-walk-hash`** (`git-files`):
  - [`SPEC-v3.md`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/SPEC-v3.md)
  - [`src/chain/hash.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/chain/hash.rs)
  - [`src/chain/verify.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/chain/verify.rs)
  - [`src/chain/verify/walk.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/chain/verify/walk.rs)
  - [`src/chain/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/chain/cache.rs)
  - [`src/error.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/error.rs)
- **`p3-frontier-cache-continuity`** (`git-files`):
  - [`src/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/cache.rs)
  - [`src/cache/frontier.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/cache/frontier.rs)
  - [`src/cache/catalog.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/cache/catalog.rs)
  - [`src/cache/copies.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/cache/copies.rs)
  - [`src/notebook/continuity.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/notebook/continuity.rs)
- **`p4-hooks-notebook`** (`git-files`):
  - [`src/lib.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/lib.rs)
  - [`src/hooks.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/hooks.rs)
  - [`src/notebook.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/notebook.rs)
  - [`src/error.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/error.rs)
- **`p5-cli-anchors`** (`git-files`):
  - [`src/main.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/main.rs)
  - [`src/anchor.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/anchor.rs)
  - [`src/error.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/error.rs)
- **`p6-git-sign-temp`** (`git-files`):
  - [`src/git.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/git.rs)
  - [`src/git/temp.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/git/temp.rs)
  - [`src/sign.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/sign.rs)
- **`p7-spec-v1-pins`** (`git-files`):
  - [`SPEC.md`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/SPEC.md)
  - [`src/pins/policy.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/pins/policy.rs)
  - [`src/pins/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/ba0bdf954c45822f3ceea865d827a54f192890e6/src/pins/mod.rs)

## Prompt Template(s) Verbatim
### [`prompt-template.txt`](prompt-template.txt)
```text
You are conducting a defensive pre-release code, correctness, and specification-conformance audit of `git-bolt` (`{{RELEASE}}`), an open-source Rust CLI (`#![forbid(unsafe_code)]`, sole direct runtime dependency `blake3-servil-core`) that adds 256-bit BLAKE3 collision resistance to ordinary SHA-1 and native SHA-256 Git repositories.

`v3.0.0` introduces copy-safe `bolt-links blake3-v3` commit headers (`SPEC-v3.md`, profile `git-bolt-blake3-v3`, digest H3) with one-way backward compatibility over all historical v1/v2 `bolt-tree`/`bolt-parent`/`bolt-gitlink` artifacts, `+blake3-` refname pins, `Bolt-Tree:`/`Bolt-Commit:` signed anchor tags, `.bolt/pins.lock`, and local Notebook rows under frozen `git-bolt-blake3-v1` (digest H1), plus a link-closed verified frontier checkpoint catalog (`GBFR` v3) and Notebook continuity trail for fast hooks.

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

1. **v3 `bolt-links` soundness & H1/H3 isolation (`SPEC-v3.md`):** Any path where H1 and H3 digests can be confused or substituted across profiles, where a contradictory or detached `bolt-links` observation escapes checking, where an intact copy/move/duplication falsely triggers a contradiction, where ambiguous gitlink contexts (`g=`) silently pick the wrong map, where a shallow graft or unverified claim is promoted to a verified stamp, or where the writer emits non-canonical/legacy headers or silently downgrades submodule assertions.
2. **Fail-closed verification, checkpoints & Notebook continuity:** Any path where a frontier checkpoint (`GBFR` v3), blob fallback (`bolt-cache`), or Notebook continuity trail (`.bolt-continuity`) can skip a real contradiction, hide a detached observation behind a cut, miss a loose/packed shadow or concurrent store edit, survive a racy timestamp, leak unverified facts across repos/Notebooks, or exit with the wrong exit code (`0` vs `1` vs `2`).
3. **One-way v1/v2 backward compatibility & spec conformance (`SPEC.md`, `SPEC-v3.md`, `lean/GitBolt/Links.lean`):** Any discrepancy between canonical encoding/parsing/verification rules and code across SHA-1 and SHA-256 repos, mixed v1/v2/v3/plain histories, non-UTF-8 paths/headers/refnames, bodyless commits, submodules/gitlinks, shallow grafts, `+blake3-` / `+blake3-v3-` refname pins, and `Bolt-Tree` / `Bolt-Commit` anchor tags.
4. **Subprocess, filesystem, concurrency, and OS boundaries (Linux, macOS, Windows):** Safe argv/flag/config passing, `GIT_*` environment isolation, symlink and path-containment validation, filesystem race conditions, lock ordering/deadlocks/partial writes, bounded memory/CPU on oversized or malformed inputs, signing/re-signing (`gpgsig`/`gpgsig-sha256`), and Windows path/quoting behavior.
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
python3 audit_run.py build --manifest audits/v3.0.0/manifest.json --repo . --out-dir audits/v3.0.0
```

## Disposition Rules (Stated Upfront)
- Every finding is verified at primary source and classified `FIXED`, `REFUTED-AT-SOURCE`, or `ACCEPTED-LIMIT`.
- Explicit completion budgets (`max_tokens` + provider-verified reasoning controls) are enforced automatically (`256,000` + `reasoning.effort` for high-ceiling effort models like `google/*`; `128,000` + `reasoning.max_tokens <= 64,000` for `anthropic/*`; `128,000` + `reasoning.effort` for `openai/*`). If a run still finishes with `finish_reason=length` (or non-filter 0-byte text), a pre-registered 2-step recovery ladder steps reasoning down (`high -> medium -> low` or `64k -> 32k -> 16k`, raising `max_tokens` where provider headroom exists) while archiving and accounting for **all** attempts verbatim in `runs.json` and `REPORT.md`. `content_filter` outcomes are archived verbatim without wasteful identical retries.
- Complete unedited raw reports, wall-clock duration, token counts, and USD cost are published in `REPORT.md` after remediation of any serious issue affecting current users.

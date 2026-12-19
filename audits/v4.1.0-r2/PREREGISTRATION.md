# Pre-Registration: v4.1.0-r2 Security & Correctness Audit

Committed and published **before** running any audit model so the target commit, model choices, prompt template, and exact assembled context are immutable and byte-reproducible.

## Target & Pre-Registration Artifacts
- **Repository:** https://github.com/servil-software-factory/git-bolt
- **Release:** `v4.1.0-r2`
- **Base ref:** [`v4.0.0+blake3-fbe780fa1040bc7bee333c4faf8864e51cc048f017c16a5495d1aaefb47bec67`](https://github.com/servil-software-factory/git-bolt/releases/tag/v4.0.0%2Bblake3-fbe780fa1040bc7bee333c4faf8864e51cc048f017c16a5495d1aaefb47bec67)
- **Candidate commit:** [`1b2671e7fed63aef6607991fdbefef31a22d7ab3`](https://github.com/servil-software-factory/git-bolt/tree/1b2671e7fed63aef6607991fdbefef31a22d7ab3)
- **Canonical `git-bolt` BLAKE3 ID:** `c3caf3747d7ec267757e94c6addb618b8d2b2a97071fc8a96eb2ae00956ec456`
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
| `p1-index-core` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 84012 | `809bcc6f9195cb0742602236b9c68c6a77e1939267b5458421dba846fa6f4e02` | `08db44a13b2a92eb20614aff013ac04fb7e50e09fe47214123ac27f28b2ba299` |
| `p2-index-cli-and-hooks` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 113442 | `95fd806d8e0180192e901a659976998624aecbce49090b0d1e6084cd7419d798` | `14ceb3b6e5103cd3627ab7020e9acda0648cba72038f0ff6faf8c6597213ac40` |
| `p3-index-spec-and-tests` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 113753 | `c15532105ad332f8fe5acbe5b5212557df4a8c038a9155660a2739e30f658de3` | `6d8923eb698fc5561f3bba90e89e739844b1785042bfc3cd16612bc0c5fbacf6` |

## Exact Context Files per Partition
- **`p1-index-core`** (`git-files`):
  - [`src/index.rs`](https://github.com/servil-software-factory/git-bolt/blob/1b2671e7fed63aef6607991fdbefef31a22d7ab3/src/index.rs)
  - [`src/lib.rs`](https://github.com/servil-software-factory/git-bolt/blob/1b2671e7fed63aef6607991fdbefef31a22d7ab3/src/lib.rs)
  - [`src/chain/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/1b2671e7fed63aef6607991fdbefef31a22d7ab3/src/chain/cache.rs)
- **`p2-index-cli-and-hooks`** (`git-files`):
  - [`src/main.rs`](https://github.com/servil-software-factory/git-bolt/blob/1b2671e7fed63aef6607991fdbefef31a22d7ab3/src/main.rs)
  - [`src/hooks/events.rs`](https://github.com/servil-software-factory/git-bolt/blob/1b2671e7fed63aef6607991fdbefef31a22d7ab3/src/hooks/events.rs)
  - [`src/hooks/inspect.rs`](https://github.com/servil-software-factory/git-bolt/blob/1b2671e7fed63aef6607991fdbefef31a22d7ab3/src/hooks/inspect.rs)
- **`p3-index-spec-and-tests`** (`git-files`):
  - [`SPEC.md`](https://github.com/servil-software-factory/git-bolt/blob/1b2671e7fed63aef6607991fdbefef31a22d7ab3/SPEC.md)
  - [`tests/index.rs`](https://github.com/servil-software-factory/git-bolt/blob/1b2671e7fed63aef6607991fdbefef31a22d7ab3/tests/index.rs)
  - [`tools/controls.py`](https://github.com/servil-software-factory/git-bolt/blob/1b2671e7fed63aef6607991fdbefef31a22d7ab3/tools/controls.py)

## Prompt Template(s) Verbatim
### [`prompt-template.txt`](prompt-template.txt)
```text
You are conducting a defensive pre-release security, correctness, and specification-conformance audit of `git-bolt` (`{{RELEASE}}`), an open-source Rust CLI and library (`#![forbid(unsafe_code)]`, sole direct runtime dependency `blake3-servil-core`) that adds 256-bit BLAKE3 collision resistance to ordinary SHA-1 and native SHA-256 Git repositories.

`v4.1.0` is 100% backwards-compatible with `v4.0.0` and introduces the unobtrusive, deterministic `BLAKE3 -> native Git OID` commit lookup index (`refs/bolt/index`, `GBIX` v1) plus `GBFR` v4 `BlobMemo::{Computed,Cut}` replay hardening from `audits/v4.1.0/`:
- **Unified 8-byte-header `GBIX` v1 wire & tree format (`SPEC.md §6.4`, `src/index.rs`):**
  - 1-level flat `<00..ff>` root tree (`100644 blob` only; empty shards omitted; non-`<00..ff>` entries ignored by v1 readers for forward compatibility).
  - Canonical deterministic orphan commit (`0 +0000` timestamps, fixed `git-bolt index v1` message, strictly `refs/heads/*` + `refs/tags/*`).
  - 8-byte endianless shard header (`"GBIX"`, `version = 1`, `oid_len ∈ {20, 32}`, `shard_byte`, `flags = 0x00`), capped at `16 MiB`, `count = (len - 8) / stride >= 1`.
  - Fixed-width rows (`52 B` SHA-1 / `64 B` SHA-256): `[blake3[1..32] (31 B)][git_oid (oid_len B)][kinds (1 B)]`, strictly ascending and unique on `(blake3[1..32], git_oid)`. `kinds` bitmask: `0x01`=H1, `0x02`=H3, `0x03`=both; v1 writers strictly emit `{1,2,3}`; v1 readers reject `0`, tolerate `0x04..0x80`, and filter by `(kinds & want_bit) != 0` before ambiguity detection and candidate capping (`MAX_CANDIDATES_PER_DIGEST = 8`).
- **CLI & library surface (`src/index.rs`, `src/main.rs`):**
  - `git bolt index update [--rebuild] [--json]`
  - `git bolt index lookup <8..=64-hex|blake3:hex|blake3-v3:hex> [--hint-only] [--allow-shallow] [--strict] [--json]` (with Notebook fallback on `NotFound` for H1)
  - `git bolt index fetch <remote-or-url> <64-hex|blake3:64-hex|blake3-v3:64-hex> [--into <ref>] [--strict] [--json]` (isolated hook-disabled scratch partial-clone fetch + offline `--into` fast-path)
- **Hook, audit, and `GBFR` v4 frontier isolation (`src/hooks/events.rs`, `src/hooks/inspect.rs`, `src/chain/cache.rs`):**
  - Strictly `refs/bolt/index` alone (never `refs/remotes/*/bolt/index` or any branch/tag) is skipped by `reference-transaction`, `fsck`, `coverage`, and `scan`.
  - `BlobMemo::{Computed,Cut}` and `VerifySession::needs_replay()` guard before persisting frontier facts.

Target under review:
- Repository: {{REPOSITORY}}
- Release candidate: {{RELEASE}}
- Previous release tag: {{BASE_REF}}
- Candidate commit: {{CANDIDATE_COMMIT}}
- Canonical `git-bolt` BLAKE3 ID (H1): {{CANDIDATE_BOLT_ID}}
- Partition: {{PARTITION_NAME}}

### Defensive Design Assumptions & Properties to Review
`refs/bolt/index` is strictly an **untrusted** lookup hint. A malicious or corrupted local or remote `refs/bolt/index` (poisoned OIDs, oversized/malformed/non-blob/symlink/duplicate tree entries, crafted `GBIX` shard bytes, reserved `kinds` bits, ambiguous prefixes, non-UTF-8 or control-character stderr/refnames, malicious remote Git hooks/submodules/ext-protocol/promisor config, `.gitattributes` filters, shallow clones, concurrent ref updates, or stale local checkpoints) MUST NEVER cause:
1. Acceptance of an unverified or wrong-digest commit (or masking/downgrading exit `2`/`3`/`4` to exit `1`),
2. Unbounded memory allocation, CPU DoS, subprocess hangs, or leaked zombie processes,
3. Creation or modification of `--into` refs, `.git/FETCH_HEAD`, or target repo `promisor`/`partialclonefilter` config on failure,
4. Bypass of `reference-transaction` hooks, `bolt.missing=error`, `fsck`, `coverage`, or `scan` via crafted branch/remote-tracking/symbolic refnames,
5. Persistence of unverified `GBFR` v4 frontier facts or cross-cut replay bypasses,
6. Divergence between `SPEC.md §6.4`, `src/index.rs`, `src/main.rs`, `tests/index.rs`, and `tools/controls.py`, or cross-platform failures across Linux, macOS, and Windows.

### Output Format
- Focus strictly on **concrete, high-signal correctness, security, and specification-conformance defects** (skip cosmetic style nits).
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
python3 audit_run.py build --manifest audits/v4.1.0-r2/manifest.json --repo . --out-dir audits/v4.1.0-r2
```

## Disposition Rules (Stated Upfront)
- Every finding is verified at primary source and classified `FIXED`, `REFUTED-AT-SOURCE`, or `ACCEPTED-LIMIT`.
- Explicit completion budgets (`max_tokens` + provider-verified reasoning controls) are enforced automatically (`256,000` + `reasoning.effort` for high-ceiling effort models like `google/*`; `128,000` + `reasoning.max_tokens <= 64,000` for `anthropic/*`; `128,000` + `reasoning.effort` for `openai/*`). If a run still finishes with `finish_reason=length` (or non-filter 0-byte text), a pre-registered 2-step recovery ladder steps reasoning down (`high -> medium -> low` or `64k -> 32k -> 16k`, raising `max_tokens` where provider headroom exists) while archiving and accounting for **all** attempts verbatim in `runs.json` and `REPORT.md`. `content_filter` outcomes are archived verbatim without wasteful identical retries.
- Complete unedited raw reports, wall-clock duration, token counts, and USD cost are published in `REPORT.md` after remediation of any serious issue affecting current users.

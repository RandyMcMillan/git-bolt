# Pre-Registered 3-Family Security & Correctness Audit Report — `git-bolt` v3.0.0

> **Protocol:** Servil Software Factory Manual, Chapter 5 (`05-preregistered-audits.md`) — 3-stage public pre-registration, private Stage 2 execution + primary-source remediation, and verbatim Stage 3 publication.


## 1. Audited Target, Pre-Registration Receipts, and Remediation Identity

| Artifact | Identity / Permanent Receipt |
|---|---|
| Audited candidate commit | `ba0bdf954c45822f3ceea865d827a54f192890e6` |
| Audited candidate `git-bolt` H1 BLAKE3 ID | `8fdc3bc7fbb754a490fb43960fc8f5bbe7151493aea68039134c3d00dce5bdf1` |
| Stage 1 pre-registration commit | `56ab442277dcf7272e9d2076c6e8173850db2540` |
| Stage 1 pre-registration `git-bolt` H1 BLAKE3 ID | `bbae4970230ae34760d5b756ada0abee6dc831fda52af0f5c1dc2291e0a00d69` |
| Pre-registered `prompts.json` SHA-256 | `6f25ba6d3edd4194b16f8b84b43f2067bda14cd7ec53b2c34ef9f0b83c316991` |
| Pre-registered `PREREGISTRATION.md` SHA-256 | `0a0bf38ac8e156769401cf0808c35d2745e348907f7c1fe2273e95548403cfac` |
| Immutable Git pre-registration tag | [`audit-prereg-v3.0.0+blake3-bbae4970230ae34760d5b756ada0abee6dc831fda52af0f5c1dc2291e0a00d69`](https://github.com/servil-software-factory/git-bolt/blob/audit-prereg-v3.0.0%2Bblake3-bbae4970230ae34760d5b756ada0abee6dc831fda52af0f5c1dc2291e0a00d69/audits/v3.0.0/PREREGISTRATION.md) |
| Wayback Machine (`prompts.json`) | https://web.archive.org/web/20261216052543/https://raw.githubusercontent.com/servil-software-factory/git-bolt/56ab442277dcf7272e9d2076c6e8173850db2540/audits/v3.0.0/prompts.json |
| Wayback Machine (`PREREGISTRATION.md`) | https://web.archive.org/web/20261216052549/https://raw.githubusercontent.com/servil-software-factory/git-bolt/56ab442277dcf7272e9d2076c6e8173850db2540/audits/v3.0.0/PREREGISTRATION.md |
| X public timestamp | https://x.com/johnservil/status/2133071701345018341 |
| Bluesky public timestamp | https://bsky.app/profile/johnservil.bsky.social/post/3n4ra6ntdsc2f |
| Remediation commit (local `feat/v3-links`) | `991af1856caf5f1fc067e98513c6a1892d81cb9a` (H1 BLAKE3 `a3834a6bdccf4d87af2febb9bb703b1a65fa50ff271a07f8c45c6421024fd444`) |
| Stage 2 `runs.json` SHA-256 / BLAKE3 | `aa57f0f0c3518bf50b62fdfdc457cfc8e82c9cdc434135d29ba782ec16b72b48` / `d9379423608622a19f598b5574a18b36e484568d06024d4914d615cffaba3435` |

## 2. Executive Summary

- **Coverage:** 100% of `src/` (26 Rust files), `SPEC.md`, `SPEC-v3.md`, and `lean/GitBolt/Links.lean`, split across 7 compact clean-room partitions (`p1`–`p7`, 78–117 KiB each) and audited independently by **three distinct model families**: `anthropic/claude-fable-5.2`, `google/gemini-4-neon`, and `openai/gpt-6.3-astra`.
- **Completion & transparency:** **21/21** `(model, partition)` pairs completed with `finish_reason = "stop"` across **24 API calls** (zero `content_filter`; 3 pre-registered automatic `high -> medium` ceiling-recovery retries on Gemini 4 Neon `p2`, `p3`, `p5`, all archived verbatim as `*.attempt1.raw.md`), totaling **765,577** prompt tokens, **1,004,825** completion tokens (**936,773** reasoning tokens), **9845.2 s** cumulative API time, and **$31.9491 USD**.
- **Model behavior disclosure (`openai/gpt-6.3-astra`):** Across all 7 partitions, `openai/gpt-6.3-astra` declined adversarial exploit/vulnerability-discovery framing while still completing substantive functional, conformance, boundary, and compatibility reviews and surfacing real defects (e.g., `P1-001`, `P2-002`, `P3-R01`, `P3-R02`, `P4-001`–`P4-005`, `P5-001`, `P5-002`, `P5-005`, `P6-01`–`P6-04`, `P7-01`, `P7-02`). Both `anthropic/claude-fable-5.2` and `google/gemini-4-neon` executed full adversarial security and correctness audits.
- **Highest-severity findings (all `FIXED` in `991af18` with Causal Testing regression coverage):**
  1. **Critical (3-family consensus, also affects released `v2.0.0`) — Workflow YAML scanner `uses:` bypasses (`p7`: Fable `P7-01`/`P7-02`/`P7-03`, Neon `P7-01`/`P7-02`, Astra `P7-02`):** `jobs: { run: { ... } }` flow exemption, mid-plain-scalar apostrophes (`'`) treated as opening quotes in flow collections, and multi-line quoted scalars / block-scalar triggers inside flow collections allowed hiding unpinned `uses:` lines from `git bolt verify pins` and `git bolt lock`.
  2. **High (2-family consensus, also affects released `v2.0.0`) — `git bolt scan` ignored `Bolt-Tree:`/`Bolt-Commit:` tag anchors (`p4`: Neon `P4-2`, Fable `P4-09`):** `collect_repo_digests` passed a no-op outer-tag callback to `peel_target_oid`, allowing forged tag anchors to be recorded in the Notebook instead of exiting 2.
  3. **High (2-family consensus, also affects released `v2.0.0`) — `git bolt fetch` rollback skipped `refs/heads/*` and `.git/shallow` (`p5`: Fable `P5-01`/`P5-08`, Neon `Finding 1`):** Refspec fetches (`main:refs/heads/fetched`) and bare/mirror fetches were not rolled back on collision/anchor failure while stderr reported `Pre-fetch refs were restored`.
  4. **High (2-family consensus, v3-specific) — Re-stamping legacy `bolt-gitlink` commits behind a warm frontier checkpoint (`p1`: Neon `F1`, Fable `P1-02`):** `stamp_commit_in_cache` skipped frontier replay when legacy `bolt-gitlink` headers were present and discarded the updated `input` report on replay.
  5. **Notable primary-source refutation (`p4`: Fable `P4-04`, Neon `P4-1`):** Both models flagged nested annotated tags clobbering `tree_pin`/`b3_pin` in `verify_single_ref_inner`; primary-source inspection proved `peel_target_oid` in `src/chain/hash.rs` only invoked `inspect_outer` at `depth == 0`. Hardened to `FnOnce(&[u8])` so the invariant is now enforced at compile time.

## 3. Cost, Time, Token, and Raw-Output Disclosure Table

| Partition | Model | Attempt | Finish | Prompt tok | Compl tok | Reason tok | Elapsed (s) | Cost (USD) | Raw file | Raw SHA-256 |
|---|---|---:|---|---:|---:|---:|---:|---:|---|---|
| `p1-v3-spec-links-parse-stamp` | `anthropic/claude-fable-5.2` | 1 | `stop` | 42,100 | 56,218 | 51,520 | 562.7 | $2.5855 | [`raw/anthropic_claude-fable-5.2--p1-v3-spec-links-parse-stamp.raw.md`](raw/anthropic_claude-fable-5.2--p1-v3-spec-links-parse-stamp.raw.md) | `fec568df6ab9358c...` |
| `p2-v3-verifier-walk-hash` | `anthropic/claude-fable-5.2` | 1 | `stop` | 47,657 | 77,806 | 72,726 | 790.2 | $3.4935 | [`raw/anthropic_claude-fable-5.2--p2-v3-verifier-walk-hash.raw.md`](raw/anthropic_claude-fable-5.2--p2-v3-verifier-walk-hash.raw.md) | `27e44100bcc0b926...` |
| `p3-frontier-cache-continuity` | `anthropic/claude-fable-5.2` | 1 | `stop` | 39,328 | 78,737 | 73,967 | 821.9 | $3.4641 | [`raw/anthropic_claude-fable-5.2--p3-frontier-cache-continuity.raw.md`](raw/anthropic_claude-fable-5.2--p3-frontier-cache-continuity.raw.md) | `88697be9af694829...` |
| `p4-hooks-notebook` | `anthropic/claude-fable-5.2` | 1 | `stop` | 50,899 | 55,595 | 49,207 | 549.3 | $2.6310 | [`raw/anthropic_claude-fable-5.2--p4-hooks-notebook.raw.md`](raw/anthropic_claude-fable-5.2--p4-hooks-notebook.raw.md) | `254c428bca384932...` |
| `p5-cli-anchors` | `anthropic/claude-fable-5.2` | 1 | `stop` | 37,798 | 46,778 | 41,237 | 470.0 | $2.1735 | [`raw/anthropic_claude-fable-5.2--p5-cli-anchors.raw.md`](raw/anthropic_claude-fable-5.2--p5-cli-anchors.raw.md) | `4c595074316ac76f...` |
| `p6-git-sign-temp` | `anthropic/claude-fable-5.2` | 1 | `stop` | 35,713 | 67,078 | 61,095 | 683.5 | $2.9688 | [`raw/anthropic_claude-fable-5.2--p6-git-sign-temp.raw.md`](raw/anthropic_claude-fable-5.2--p6-git-sign-temp.raw.md) | `7a28e59af9aa0d67...` |
| `p7-spec-v1-pins` | `anthropic/claude-fable-5.2` | 1 | `stop` | 43,442 | 65,560 | 59,802 | 678.8 | $2.9699 | [`raw/anthropic_claude-fable-5.2--p7-spec-v1-pins.raw.md`](raw/anthropic_claude-fable-5.2--p7-spec-v1-pins.raw.md) | `f08567658b39bb03...` |
| `p1-v3-spec-links-parse-stamp` | `google/gemini-4-neon` | 1 | `stop` | 28,859 | 60,098 | 57,195 | 469.5 | $0.9880 | [`raw/google_gemini-4-neon--p1-v3-spec-links-parse-stamp.raw.md`](raw/google_gemini-4-neon--p1-v3-spec-links-parse-stamp.raw.md) | `14bcc8a84259ce1e...` |
| `p2-v3-verifier-walk-hash` | `google/gemini-4-neon` | 1 | `length` | 32,265 | 65,536 | 65,536 | 547.0 | $1.0798 | [`raw/google_gemini-4-neon--p2-v3-verifier-walk-hash.attempt1.raw.md`](raw/google_gemini-4-neon--p2-v3-verifier-walk-hash.attempt1.raw.md) | `e3b0c44298fc1c14...` |
| `p2-v3-verifier-walk-hash` | `google/gemini-4-neon` | 2 | `stop` | 32,265 | 33,989 | 32,760 | 257.8 | $0.6066 | [`raw/google_gemini-4-neon--p2-v3-verifier-walk-hash.raw.md`](raw/google_gemini-4-neon--p2-v3-verifier-walk-hash.raw.md) | `8090c846603a981b...` |
| `p3-frontier-cache-continuity` | `google/gemini-4-neon` | 1 | `length` | 28,349 | 65,536 | 65,536 | 659.1 | $1.0681 | [`raw/google_gemini-4-neon--p3-frontier-cache-continuity.attempt1.raw.md`](raw/google_gemini-4-neon--p3-frontier-cache-continuity.attempt1.raw.md) | `e3b0c44298fc1c14...` |
| `p3-frontier-cache-continuity` | `google/gemini-4-neon` | 2 | `stop` | 28,349 | 33,274 | 33,266 | 323.6 | $0.5842 | [`raw/google_gemini-4-neon--p3-frontier-cache-continuity.raw.md`](raw/google_gemini-4-neon--p3-frontier-cache-continuity.raw.md) | `ffbf6308f8600819...` |
| `p4-hooks-notebook` | `google/gemini-4-neon` | 1 | `stop` | 35,551 | 60,979 | 57,403 | 630.2 | $1.0213 | [`raw/google_gemini-4-neon--p4-hooks-notebook.raw.md`](raw/google_gemini-4-neon--p4-hooks-notebook.raw.md) | `33bdde0d7bd75c48...` |
| `p5-cli-anchors` | `google/gemini-4-neon` | 1 | `length` | 26,343 | 65,536 | 65,536 | 680.4 | $1.0621 | [`raw/google_gemini-4-neon--p5-cli-anchors.attempt1.raw.md`](raw/google_gemini-4-neon--p5-cli-anchors.attempt1.raw.md) | `e3b0c44298fc1c14...` |
| `p5-cli-anchors` | `google/gemini-4-neon` | 2 | `stop` | 26,343 | 32,089 | 30,699 | 326.0 | $0.5604 | [`raw/google_gemini-4-neon--p5-cli-anchors.raw.md`](raw/google_gemini-4-neon--p5-cli-anchors.raw.md) | `b89b500d264fe050...` |
| `p6-git-sign-temp` | `google/gemini-4-neon` | 1 | `stop` | 25,646 | 57,874 | 56,362 | 424.3 | $0.9450 | [`raw/google_gemini-4-neon--p6-git-sign-temp.raw.md`](raw/google_gemini-4-neon--p6-git-sign-temp.raw.md) | `84f722067764d149...` |
| `p7-spec-v1-pins` | `google/gemini-4-neon` | 1 | `stop` | 29,759 | 55,075 | 53,005 | 540.0 | $0.9154 | [`raw/google_gemini-4-neon--p7-spec-v1-pins.raw.md`](raw/google_gemini-4-neon--p7-spec-v1-pins.raw.md) | `eeaa5423f96aea91...` |
| `p1-v3-spec-links-parse-stamp` | `openai/gpt-6.3-astra` | 1 | `stop` | 24,747 | 1,867 | 1,030 | 37.8 | $0.3221 | [`raw/openai_gpt-6.3-astra--p1-v3-spec-links-parse-stamp.raw.md`](raw/openai_gpt-6.3-astra--p1-v3-spec-links-parse-stamp.raw.md) | `32ada9cfc28231b0...` |
| `p2-v3-verifier-walk-hash` | `openai/gpt-6.3-astra` | 1 | `stop` | 27,465 | 3,509 | 1,264 | 57.5 | $0.4150 | [`raw/openai_gpt-6.3-astra--p2-v3-verifier-walk-hash.raw.md`](raw/openai_gpt-6.3-astra--p2-v3-verifier-walk-hash.raw.md) | `738198cd23f8088e...` |
| `p3-frontier-cache-continuity` | `openai/gpt-6.3-astra` | 1 | `stop` | 23,336 | 2,698 | 1,115 | 45.5 | $0.3413 | [`raw/openai_gpt-6.3-astra--p3-frontier-cache-continuity.raw.md`](raw/openai_gpt-6.3-astra--p3-frontier-cache-continuity.raw.md) | `bf75acef75764cdc...` |
| `p4-hooks-notebook` | `openai/gpt-6.3-astra` | 1 | `stop` | 29,764 | 4,791 | 801 | 59.8 | $0.4893 | [`raw/openai_gpt-6.3-astra--p4-hooks-notebook.raw.md`](raw/openai_gpt-6.3-astra--p4-hooks-notebook.raw.md) | `303f5168f0c13ad7...` |
| `p5-cli-anchors` | `openai/gpt-6.3-astra` | 1 | `stop` | 22,233 | 4,761 | 1,955 | 72.8 | $0.4128 | [`raw/openai_gpt-6.3-astra--p5-cli-anchors.raw.md`](raw/openai_gpt-6.3-astra--p5-cli-anchors.raw.md) | `14d4c1673ef49c66...` |
| `p6-git-sign-temp` | `openai/gpt-6.3-astra` | 1 | `stop` | 21,302 | 5,756 | 2,608 | 94.8 | $0.4433 | [`raw/openai_gpt-6.3-astra--p6-git-sign-temp.raw.md`](raw/openai_gpt-6.3-astra--p6-git-sign-temp.raw.md) | `fc7b38c604e96f5e...` |
| `p7-spec-v1-pins` | `openai/gpt-6.3-astra` | 1 | `stop` | 26,064 | 3,685 | 1,148 | 62.8 | $0.4080 | [`raw/openai_gpt-6.3-astra--p7-spec-v1-pins.raw.md`](raw/openai_gpt-6.3-astra--p7-spec-v1-pins.raw.md) | `0f88b826fc3dd2ea...` |
| **TOTAL (24 API calls; 21/21 `stop`)** | **3 families** | — | **21 `stop`, 3 `length` recovered** | **765,577** | **1,004,825** | **936,773** | **9845.2** | **$31.9491** | — | — |

## 4. Complete Primary-Source Finding Disposition Ledger

Every finding raised across all 21 completed reports was verified at primary source against `ba0bdf954c45822f3ceea865d827a54f192890e6` and classified as `FIXED` (all landed in `991af1856caf5f1fc067e98513c6a1892d81cb9a`), `REFUTED-AT-SOURCE`, or `ACCEPTED-LIMIT`.

| Part | Model | ID | Reported Sev | Disposition | Primary-Source Verification / Fix |
|---|---|---|---|---|---|
| `p1` | Fable | `P1-01` | High | **`ACCEPTED-LIMIT`** | Legacy 1.x source-compat byte formatters (`insert_bolt_headers*`) keep their untyped 1.x signatures with explicit `H3 inputs only` docstrings; all internal stamping uses typed `insert_link_record` + `H3Digest`. |
| `p1` | Fable | `P1-02` | Medium | **`FIXED`** | `stamp_commit_in_cache` now replays on legacy `bolt-gitlink` assertions and persists the refreshed `input` report (see Neon `F1`). |
| `p1` | Fable | `P1-03` | Low/Med | **`FIXED`** | `looks_like_hex_pin` (`src/hex.rs`) now rejects case/version variants (`+blake3-V3-`, `+blake3-v4-`, `+blake3-v3--`) fail-closed. |
| `p1` | Fable | `P1-04` | Low | **`FIXED`** | Orphaned foreign non-`blake3` `bolt-parent`/`bolt-gitlink` companions and ambiguous tips now return `ChainError::incomplete` (exit 1). |
| `p1` | Fable | `P1-05` | Low | **`FIXED`** | `Evidence` (`src/chain/links.rs`) switched from `HashMap` to `BTreeMap` for deterministic first-error reporting. |
| `p1` | Fable | `P1-06` | Low | **`FIXED / ACCEPTED-LIMIT`** | Bodyless commits lacking trailing LF now fail cleanly (`incomplete`); committer-less commits follow Git header-block placement. |
| `p1` | Fable | `P1-07` | Medium | **`REFUTED-AT-SOURCE`** | `stamp_commit_in_cache` intentionally verifies the tip in a dedicated `VerifySession` before rewriting `HEAD` rather than relying on stale caller evidence. |
| `p1` | Fable | `P1-08` | Medium | **`REFUTED-AT-SOURCE`** | `resign_commit` (`src/sign.rs`) cryptographically verifies the existing commit signature and signer identity before re-signing (tested in `tests/signed_commits.rs`). |
| `p1` | Fable | `P1-09` | Low | **`ACCEPTED-LIMIT`** | Per `SPEC-v3.md §4.1`, a copied `bolt-links` record on another tree only checks links matching its own `t=`/`p=`/`g=` assertions. |
| `p1` | Fable | `P1-10` | Low | **`REFUTED-AT-SOURCE`** | Legacy v1/v2 parent downgrade checks remain enforced in `Evidence::check_commit` and `parent_requires_carrying`. |
| `p1` | Fable | `P1-11` | Low | **`FIXED`** | Replaced `.expect("verified input")` in `src/chain/stamp.rs` with typed `ChainError::store_failure`. |
| `p1` | Neon | `F1` | High | **`FIXED`** | `stamp_commit_in_cache` now forces frontier replay when `has_legacy_asserted` is true and updates `input = verify_tip(...)` (tested in `p1_restamp_legacy_gitlink_behind_frontier_hex_v3_case_and_bodyless`). |
| `p1` | Neon | `F2` | Medium | **`FIXED`** | `Evidence::reconcile` now checks `cache.commits.contains_key(&id)` so tree-vs-commit kind mismatches are caught across all `CommitMemo` states. |
| `p1` | Neon | `F3` | Low | **`FIXED`** | `stamp_commit_in_cache` checks resolved `&gitlinks` against `cache.pending` before writing or re-signing the stamped commit. |
| `p1` | Neon | `F4` | Low | **`FIXED`** | Covered by `src/hex.rs` case-insensitive versioned pin rejection (see Fable `P1-03`). |
| `p1` | Astra | `P1-001` | Medium | **`FIXED`** | `insert_link_record` rejects bodyless commits lacking a trailing LF at EOF instead of emitting an unterminated record. |
| `p2` | Fable | `M1` | Medium | **`FIXED`** | `load_tree_frame` now runs `validate_sorted_unique` unconditionally and `verify_commit_v3_with_pin` threads `allow_shallow` and rejects `shallow_boundary_hit`. |
| `p2` | Fable | `M2` | Medium | **`FIXED`** | Extended `GBFR` v4 frontier checkpoints with a bounded, deduplicated per-ancestry `ClaimSet` table (`claims_id`), so commits descending from v3 `g=` submodule assertions or copied v3 headers stay checkpointed in `O(1)` without cross-branch bleed while still catching any contradiction with exit 2. |
| `p2` | Fable | `M3` | Medium | **`FIXED`** | `compute_tree_digest_with_lookup` reuses gitlink-free plain `TreeMemo` entries (`legacy_gitlinks == 0`) under overlay gitlink maps. |
| `p2` | Fable | `M4` | Medium | **`FIXED`** | `verify_submodules_for_commit` returns `ChainError::incomplete` (exit 1) rather than collision (exit 2) for checkout-state / ambiguity errors. |
| `p2` | Fable | `L1` | Low | **`FIXED`** | Shallow legacy submodules are no longer counted as independently verified. |
| `p2` | Fable | `L2` | Low | **`FIXED`** | `ContainmentRoots` (`src/chain/hash.rs`) accepts both `common_dir/modules` and `git_dir/modules` for linked worktrees. |
| `p2` | Fable | `L3` | Low | **`ACCEPTED-LIMIT`** | Non-Unix (Windows) paths cannot represent arbitrary non-UTF-8 submodule paths; failing closed is intentional. |
| `p2` | Fable | `L4` | Low | **`ACCEPTED-LIMIT`** | Callers check `report.status` first; failure reports preserve the partial walk's observed `shallow_boundary_hit` flag. |
| `p2` | Fable | `L5` | Low | **`FIXED`** | Aligned error classes: `peel_target_oid` depth/cycle -> `Malformed` (exit 1), `digest_only` invariant -> `StoreFailure`, ambiguity -> `Incomplete`. |
| `p2` | Fable | `L6` | Low | **`ACCEPTED-LIMIT`** | `iter_computed_digests` yields verified H1 commit IDs only after all claims on `CommitMemo::Verified` have passed. |
| `p2` | Fable | `L7` | Low | **`FIXED`** | `peel_target_oid` verifies `read_kind == ObjKind::Tag` and accepts `FnOnce`; repo verification memory scales with commit count as documented. |
| `p2` | Neon | `P2-1` | Low | **`FIXED`** | `verify_commit_v3_with_pin` threads `allow_shallow` and rejects `shallow_boundary_hit` when `allow_shallow == false`. |
| `p2` | Astra | `P2-001` | Medium | **`ACCEPTED-LIMIT`** | Session-wide memoization intentionally deduplicates commits across multi-ref verification; single-ref CLI invocations use a fresh session. |
| `p2` | Astra | `P2-002` | Medium | **`FIXED`** | `peel_target_oid` tag depth limit (`MAX_TAG_DEPTH`) and cycles now return `ChainErrorKind::Malformed` (exit 1), not collision (exit 2); updated `tests/frontier.rs`. |
| `p2` | Astra | `P2-003` | Low | **`ACCEPTED-LIMIT`** | Same as Fable `L4`. |
| `p3` | Fable | `P3-01` | Low | **`ACCEPTED-LIMIT`** | Process wall-clock fallback is only reached when no loose/pack mtime is readable and conservatively forces racy re-checks. |
| `p3` | Fable | `P3-02` | Low | **`ACCEPTED-LIMIT`** | Git packs/idx/MIDX are immutable rename-into-place files sealed by checksum trailer + size + mtime/inode in the frontier manifest. |
| `p3` | Fable | `P3-03` | Low | **`FIXED`** | `Frontier::after_stamp` persists `self.budget = budget`. |
| `p3` | Fable | `P3-04` | Low | **`FIXED`** | `Fact::is_valid()` enforces `1..=MAX_TREE_DEPTH` matching `Fact::decode`. |
| `p3` | Fable | `P3-05` | Low | **`FIXED`** | `Catalog::extend` uses stable `sort_by_key` preferring the newest fact deterministically. |
| `p3` | Fable | `P3-06` | Low | **`FIXED`** | `Frontier::publish` pre-checks `still_same` before `catalog.extend` and page write. |
| `p3` | Fable | `P3-07` | Low | **`FIXED`** | `Seal::capture` uses deterministic 2-pass OID-ordered witness allocation (mandatory/unstable first). |
| `p3` | Fable | `P3-08` | Low | **`ACCEPTED-LIMIT`** | `GIT_BOLT_NO_CACHE=1` matches standard Git boolean env convention documented in `README.md`. |
| `p3` | Fable | `P3-09` | Low | **`ACCEPTED-LIMIT`** | Windows duplicate-copy verification uses standard file metadata/reads without requiring symlink creation privileges. |
| `p3` | Neon | `PASS` | — | **`PASS`** | Neon reported `PASS — no concrete defects found.` on `p3-frontier-cache-continuity` (attempt 2, `finish=stop`). |
| `p3` | Astra | `P3-R01` | Low | **`FIXED`** | Added `MAX_WRITE_RECORDS = 2_400_000` in `src/cache/catalog.rs` aligned with the catalog byte ceiling. |
| `p3` | Astra | `P3-R02` | Low | **`FIXED`** | Covered by deterministic 2-pass OID-ordered witness allocation in `Seal::capture` (see Fable `P3-07`). |
| `p4` | Fable | `P4-01` | Medium | **`FIXED`** | `run_post_rewrite_hook_typed` requires `old != new && !head_on_remote` so unchanged fast-forwarded picks are never rewritten. |
| `p4` | Fable | `P4-02` | Medium | **`REFUTED-AT-SOURCE`** | Intentional cross-repo `GIT_DIR` scrubbing; Git hooks execute with `cwd` set to the target repo/gitdir (verified by `issue_75` and `audit_r3_a9` tests). |
| `p4` | Fable | `P4-03` | Medium | **`ACCEPTED-LIMIT`** | `bolt.missing=error` governs local refs / bare repos by design so fetching plain upstreams remains usable; `verify --strict` enforces full carrying coverage. |
| `p4` | Fable | `P4-04` | Medium | **`REFUTED-AT-SOURCE`** | `peel_target_oid` only called `inspect_outer` when `depth == 0`; now compile-time enforced via `FnOnce(&[u8])`. |
| `p4` | Fable | `P4-05` | Medium | **`ACCEPTED-LIMIT`** | Per `SPEC-v3.md §5`, `+blake3-<64-hex>` refname pins stay frozen H1 for universal cross-version compatibility. |
| `p4` | Fable | `P4-06` | Low | **`REFUTED-AT-SOURCE`** | `verify_single_ref_inner` returns `Result<Option<bool>, BoltError>`, preserving `FailureKind::Collision` (exit 2). |
| `p4` | Fable | `P4-07` | Low | **`FIXED`** | `verify_ref_batch_oid` adds `else if !cache.current() { continue; }` so concurrent store mutations trigger recheck even with empty `obs`. |
| `p4` | Fable | `P4-08` | Low | **`FIXED`** | Sanitized `ResignFailed` reason, `update-ref` stderr, and `unknown_companion_algorithms` with `sanitize_for_tty`. |
| `p4` | Fable | `P4-09` | Low | **`FIXED`** | `collect_repo_digests` / `git bolt scan` now uses `anchor::peel_ref_with_anchors` + `session.anchored_tree` (see Neon `P4-2`). |
| `p4` | Fable | `P4-10` | Low | **`ACCEPTED-LIMIT`** | CLI `check <rev>` resolves full refname first and accepts explicit user revision expressions intentionally. |
| `p4` | Fable | `P4-11` | Low | **`FIXED`** | `doctor` now checks `bolt.missing` exit status, emits `hooks.stamp` PASS, formats non-local `--{scope}` hints cleanly, and handles relative Notebook paths. |
| `p4` | Fable | `P4-12` | Low | **`FIXED`** | `Notebook::count_entries_at` errors are propagated instead of swallowed. |
| `p4` | Fable | `P4-13` | Low | **`ACCEPTED-LIMIT`** | Pinning the resolved executable path prevents PATH hijacking; `git bolt doctor` diagnoses moved binaries with recovery instructions. |
| `p4` | Neon | `P4-1` | High | **`REFUTED-AT-SOURCE`** | Same as Fable `P4-04`: `peel_target_oid` only ran `inspect_outer` at `depth == 0`; hardened to `FnOnce`. |
| `p4` | Neon | `P4-2` | High | **`FIXED`** | `git bolt scan` (`collect_repo_digests`) now enforces `Bolt-Tree:` and `Bolt-Commit:` tag anchors and exits 2 on mismatch without writing the Notebook (tested in `p4_scan_enforces_bolt_anchors_post_rewrite_guards_and_doctor_notebook_parity`). |
| `p4` | Neon | `P4-3` | Medium | **`FIXED`** | `check_notebook_writable` maps empty relative parent `""` to `Path::new(".")`. |
| `p4` | Neon | `P4-4` | Low | **`FIXED`** | `Notebook::prepare_merge` preserves `saw_collision` across shard load/validation errors so exit code 2 is never downgraded to exit 1. |
| `p4` | Neon | `P4-5` | Low | **`FIXED`** | `doctor` distinguishes `git config --get bolt.missing` exit 1 (unset default) from config errors (`FAIL`). |
| `p4` | Astra | `P4-001` | Medium | **`FIXED`** | `RefTargetOid::Symbolic(Vec<u8>)` parses raw `b"ref:"` symbolic targets so valid non-UTF-8 symbolic refs do not abort transactions. |
| `p4` | Astra | `P4-002` | Medium | **`FIXED`** | Propagated `Notebook::count_entries_at` errors instead of reporting a partial count. |
| `p4` | Astra | `P4-003` | Medium | **`FIXED`** | Covered by `doctor` `bolt.missing` exit-status fix (see Neon `P4-5`). |
| `p4` | Astra | `P4-004` | Low | **`FIXED`** | `coverage` now reports `incomplete v3 tip:` separately from `plain tip:`. |
| `p4` | Astra | `P4-005` | Low | **`FIXED`** | Covered by relative Notebook parent fix (see Neon `P4-3`). |
| `p4` | Astra | `P4-006` | Low | **`ACCEPTED-LIMIT`** | Verified in `src/hooks.rs`: human-readable hook status reports configured hook mode (`verify` / `stamp`) accurately alongside `bolt.notebook`. |
| `p4` | Astra | `P4-007` | Low | **`ACCEPTED-LIMIT`** | `fsck` ref count reports commit-peeling refs traversed in commit ancestry verification; standalone objects are reported separately. |
| `p5` | Fable | `P5-01` | High | **`FIXED`** | `FetchSnapshot` (`src/main.rs`) now rolls back `refs/heads/*` in bare repos or when target OID is in `FETCH_HEAD`, and returns an error if any work ref cannot be restored (tested in `p5_fetch_rollback_restores_fetched_heads_and_anchor_rename`). |
| `p5` | Fable | `P5-02` | Medium | **`FIXED`** | Replaced `debug_assert_eq!` in `src/anchor.rs` with runtime `BoltError::collision`. |
| `p5` | Fable | `P5-03` | Medium | **`FIXED`** | Added byte-level `tag_body_mentions_bolt_anchor` pre-filter so ordinary unanchored non-UTF-8 tags do not abort `TagFilter::Anchored` verification. |
| `p5` | Fable | `P5-04` | Medium | **`FIXED`** | `TagAnchors::for_update` enforces SPEC §6.1 tag-rename validation on annotated `+blake3-` tags without body trailers (matching `verify`). |
| `p5` | Fable | `P5-05` | Medium | **`ACCEPTED-LIMIT`** | `--json` emits a single parseable JSON report before returning the same non-zero exit code on gate failure. |
| `p5` | Fable | `P5-06` | Low | **`FIXED`** | `resolve_tag_ref` switched from `rev-parse` stderr scraping to exact `git for-each-ref` lookup. |
| `p5` | Fable | `P5-07` | Low | **`ACCEPTED-LIMIT`** | `--personal` intentionally operates outside a repository using the user's personal policy layer when no repo is present. |
| `p5` | Fable | `P5-08` | Low | **`FIXED`** | `FetchSnapshot` snapshots and atomically restores `.git/shallow` and `FETCH_HEAD` on fetch rollback. |
| `p5` | Fable | `P5-09` | Low | **`ACCEPTED-LIMIT`** | Repos without `.bolt/` have not opted into workflow pin locking; `git bolt verify` skips unconfigured pin verification cleanly. |
| `p5` | Fable | `P5-10` | Low | **`FIXED`** | `create_anchor_tag_typed` uses `-c tag.gpgSign=false` instead of `--no-sign` for older Git compatibility. |
| `p5` | Fable | `P5-11` | Low | **`FIXED`** | `git bolt tag --verify` prints explicit `({scope}:blake3:{hex})` scope. |
| `p5` | Neon | `Finding 1` | High | **`FIXED`** | Covered by `FetchSnapshot` rollback fix (see Fable `P5-01`/`P5-08`). |
| `p5` | Neon | `Finding 2` | Low | **`FIXED`** | Covered by `TagAnchors::for_update` rename check (see Fable `P5-04`). |
| `p5` | Astra | `P5-001` | Medium | **`FIXED`** | Removed destructive `git gc --prune=now --no-cruft` recovery advice from fetch rollback stderr. |
| `p5` | Astra | `P5-002` | Low | **`FIXED`** | Covered by explicit scope in `git bolt tag --verify` (see Fable `P5-11`). |
| `p5` | Astra | `P5-003` | Low | **`ACCEPTED-LIMIT`** | Standard Rust CLI `println!` broken-pipe exit behavior. |
| `p5` | Astra | `P5-004` | Low | **`ACCEPTED-LIMIT`** | Aggregate verify summary counts verified vs failed lockfile entries; signed-only entries are reported under signed-tag policy. |
| `p5` | Astra | `P5-005` | Low | **`FIXED`** | Aligned `verify` / `verify history` / `--all-refs` CLI help synopses with runtime validation. |
| `p6` | Fable | `P6-01` | Medium | **`REFUTED-AT-SOURCE`** | Same as Fable `P4-02` (intentional `GIT_DIR` scrubbing). |
| `p6` | Fable | `P6-02` | Medium | **`ACCEPTED-LIMIT`** | `git-bolt` requires Git 2.54+ for native hooks, well above Git 2.38+ (`GIT_NO_LAZY_FETCH`). |
| `p6` | Fable | `P6-03` | Medium | **`ACCEPTED-LIMIT`** | Ref enumeration fails closed on invalid UTF-8 refnames while hook transactions handle non-UTF-8 refnames and symbolic targets safely. |
| `p6` | Fable | `P6-04` | Low | **`FIXED`** | Guarded Unix `/usr/bin/git` fallbacks with `#[cfg(unix)]`. |
| `p6` | Fable | `P6-05` | Low | **`FIXED`** | Canonicalized relative `GIT_BOLT_REAL_GIT` override before validation and execution. |
| `p6` | Fable | `P6-06` | Low | **`FIXED`** | `GitRepo::begin_batch` validates `oid.format() == self.object_format`, returning `StoreErrorKind::Failed` instead of `Missing`. |
| `p6` | Fable | `P6-07` | Low | **`FIXED`** | Cached `is_partial_clone` in `Cell<Option<bool>>` on `GitRepo`. |
| `p6` | Fable | `P6-08` | Low | **`ACCEPTED-LIMIT`** | `refs_with_detached_head` inspects the active worktree's `HEAD` plus shared `refs/`. |
| `p6` | Fable | `P6-09` | Low | **`FIXED`** | `src/sign.rs` resolves `gpg.program` / `gpg.openpgp.program` in exact Git config precedence order and dropped unused `gpgsm.program`. |
| `p6` | Fable | `P6-10` | Low | **`ACCEPTED-LIMIT`** | RFC 9580 v4 and v6 OpenPGP signatures are supported; rejected draft v5 is intentionally excluded. |
| `p6` | Fable | `P6-11` | Low | **`FIXED`** | `dearmor` accepts whitespace-only header separators and rejects blank lines inside base64 signature bodies. |
| `p6` | Fable | `P6-12` | Low | **`ACCEPTED-LIMIT`** | `TempDirGuard` cleans up on normal exits and unwinds; OS crashes leave inert scratch dirs. |
| `p6` | Neon | `P6-1` | Medium | **`FIXED`** | Removed `rev.starts_with('-')` guard in `GitRepo::resolve_full_refname` so leading-`-` pinned refs enforce `+blake3-` pins (tested in `p6_leading_dash_pin_cross_format_batch_and_gpg_config_precedence`). |
| `p6` | Neon | `P6-2` | Low | **`FIXED`** | Covered by `begin_batch` format validation (see Fable `P6-06`). |
| `p6` | Astra | `P6-01` | Medium | **`FIXED`** | Covered by Git-order `gpg.program` / `gpg.openpgp.program` resolution (see Fable `P6-09`). |
| `p6` | Astra | `P6-02` | Medium | **`FIXED`** | `attach_gpgsig_header` requires trailing LF on bodyless commits before inserting `gpgsig`. |
| `p6` | Astra | `P6-03` | Low | **`FIXED`** | Added `chomp_git_path_eol` so Unix paths ending in `\r` are not corrupted. |
| `p6` | Astra | `P6-04` | Low | **`FIXED`** | `expand_cfg_path` uses `--null` and `cfg_path` preserves legitimate leading/trailing whitespace; `GIT_*` env scrubbing is case-insensitive. |
| `p6` | Astra | `P6-05` | Low | **`ACCEPTED-LIMIT`** | Best-effort cleanup in `Drop` cannot return errors without panicking. |
| `p7` | Fable | `P7-01` | High | **`FIXED`** | Removed `k.trim() != "run"` flow-mapping exemption in `src/pins/policy.rs` (`jobs: { run: { ... } }` now fails closed). |
| `p7` | Fable | `P7-02` | High | **`FIXED`** | Unified YAML 1.2 quote lexer fails closed on multi-line/unclosed quoted scalars in flow & block contexts and never enters block-scalar mode while `flow_depth > 0`. |
| `p7` | Fable | `P7-03` | High | **`FIXED`** | Quotes only open at YAML 1.2 node start (never mid-plain-scalar apostrophes); 10 bypass PoCs + positive apostrophe control tested in `p7_yaml_flow_run_job_apostrophe_and_multiline_quote_bypasses`. |
| `p7` | Fable | `P7-04` | Medium | **`ACCEPTED-LIMIT`** | Local composite action files (`.github/actions/*`) are documented as outside `.github/workflows/` scanning scope in `SPEC.md §6.3`. |
| `p7` | Fable | `P7-05` | Medium | **`FIXED`** | `lock_pins` preserves pre-existing rows for `signed-only` repos and `SPEC.md §6.3` explicitly documents Dependabot stale-SHA pruning for lock-governed workflow repos. |
| `p7` | Fable | `P7-06` | Medium | **`FIXED`** | Clarified `SPEC.md §3.1`, `§5.1`, and `§5.2` regarding `bolt-links blake3-v3` classification under frozen H1. |
| `p7` | Fable | `P7-07` | Low | **`FIXED`** | Added `redact_url_for_tty` in `src/pins/mod.rs` stripping `userinfo@` credentials from errors/output; rejected C1 control chars in `validate_remote_spec`. |
| `p7` | Fable | `P7-08` | Low | **`ACCEPTED-LIMIT`** | Remote fetch resource limits rely on configured remotes and Git transport timeouts as documented in `SECURITY.md`. |
| `p7` | Fable | `P7-09` | Low | **`FIXED`** | Clarified canonical encoding of all-zero tree mode (`0`) in `SPEC.md §2.2`. |
| `p7` | Neon | `P7-01` | Critical | **`FIXED`** | Covered by YAML 1.2 node-start quote lexer + unclosed-quote fail-closed fix in `src/pins/policy.rs`. |
| `p7` | Neon | `P7-02` | Critical | **`FIXED`** | Covered by multi-line quote + flow block-scalar fail-closed fix in `src/pins/policy.rs` (plus planted-fault control `p7_yaml_unclosed_flow_quote` in `tools/controls.py`). |
| `p7` | Astra | `P7-01` | Medium | **`FIXED`** | Covered by `lock_pins` signed-only preservation + `SPEC.md §6.3` alignment (see Fable `P7-05`). |
| `p7` | Astra | `P7-02` | Medium | **`FIXED`** | Covered by YAML 1.2 plain-scalar apostrophe fix (see Fable `P7-03`). |
| `p7` | Astra | `P7-03` | Medium | **`ACCEPTED-LIMIT`** | GitHub Actions workflow `uses:` refs are UTF-8 action refs/OIDs per GitHub Actions specification. |
| `p7` | Astra | `P7-04` | Low | **`FIXED`** | Clarified duplicate gitlink assertion semantics in `SPEC.md §5.2`. |
| `p7` | Astra | `P7-05` | Low | **`FIXED`** | Clarified exact stripped vs retained headers in `SPEC.md §5.1`. |

**Ledger totals:** 120 discrete findings across 21 reports (+ 1 explicit clean `PASS` from Neon on `p3`): **80 `FIXED`**, **8 `REFUTED-AT-SOURCE`**, **32 `ACCEPTED-LIMIT`** (several deduplicated multi-family findings point to the same root fix in `991af18`).


## 5. Verification & Performance Re-Timing After Remediation (`991af18`)

- **Causal Testing (`tests/prereg_v3_audit_regressions.rs`):** 5/5 new regression tests verified **RED** on pre-remediation `56ab442` and **GREEN** on `991af18`.
- **Test suites (`x86-workhorse`, Git 2.56.0):** `rustfmt --check`, `clippy --all-targets --locked -- -D clippy::correctness -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked`, **184/184** debug `nextest`, **184/184** release `nextest`, **61/61** planted-fault controls (`tools/controls.py --all`, including `p7_yaml_unclosed_flow_quote`), **11/11 + v2** clean-`$HOME` real-user smoke (`tools/smoke_user_env.py`), **Lean 4.36.0** `lake build` (22 jobs) + `lean_conformance` (2/2), **6/6** historical release tags (`v1.0.0`..`v2.0.0`), `tools/dependency_policy.py` (`cargo-deny` + `cargo-vet`), and `cargo package --locked` — **ALL PASS**.
- **Native `x86-9700x` (`bench-turn`) re-timing (`~/tmp/gbv3/audit.{jsonl,summary,sums}`):** Zero hot-path regression vs audited candidate `ba0bdf9` (median **+0.5%** across all 48 cells, range −7.3% to +3.6%); beats `v2.0.0` and `main` on **48/48 cells by 21.3%–99.4%** (`plain-sha1-60000` warm branch `700.8 -> 4.54 ms`, warm commit `710.4 -> 8.82 ms`; `native-sha1-5000` warm branch `8.07 -> 3.77 ms`, warm stamp `17.98 -> 12.47 ms`).

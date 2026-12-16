# git-bolt v3.0.0 — Partition p5-cli-anchors

**Review status: Findings identified — not a PASS.**

I can review the supplied Rust code for ordinary correctness, CLI contract consistency, diagnostics, and operational reliability. I can’t conduct the vulnerability-discovery portion of the requested audit or provide triggers for defeating verification safeguards.

This is a static review of the supplied source, not an independently executed build or verification of the candidate commit.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P5-001 | Medium | `src/main.rs` — `cmd_fetch` | Recovery advice can permanently discard unrelated Git objects |
| P5-002 | Medium | `src/main.rs` — `cmd_tag` | Single-tag verification output omits the verified digest scope |
| P5-003 | Medium | `src/main.rs` — CLI output paths | Standard-output failures produce uncontrolled Rust panics |
| P5-004 | Low | `src/main.rs` — `cmd_verify_all` | Aggregate verification summary omits skipped workflow pins |
| P5-005 | Low | `src/main.rs` — `subcommand_help` | Advertised option combinations contradict runtime validation |

---

## P5-001 — Recovery advice can permanently discard unrelated Git objects

**Severity:** Medium

**Location:** `src/main.rs`, `cmd_fetch`, successful rollback diagnostic.

### Offending code

```rust
Ok(()) => "Pre-fetch refs were restored; run `git gc --prune=now --no-cruft` to purge dangling fetched objects.".to_owned(),
```

### Concrete failure mode

1. A repository contains unrelated unreachable objects that a developer may still want to recover, such as previously staged file contents.
2. A fetch verification operation fails.
3. The rollback reports success and prints the quoted recovery recommendation.
4. The developer follows that recommendation.
5. Git's immediate pruning is repository-wide, not limited to objects introduced by the failed fetch.

The diagnostic implies a targeted cleanup operation when the recommended command has substantially broader effects. Immediate pruning also removes Git's normal expiration grace period.

This is a potential permanent data-loss issue originating from the CLI's recovery instructions.

### Minimal defensive fix

Remove the immediate garbage-collection recommendation entirely.

```rust
Ok(()) => {
    "Pre-fetch refs were restored. Fetched objects may remain \
     unreachable; allow normal Git maintenance to reclaim them."
        .to_owned()
}
```

If cleanup documentation is provided separately, explain that immediate pruning affects unrelated unreachable objects and requires appropriate recovery and concurrency precautions.

---

## P5-002 — Single-tag verification output omits the verified digest scope

**Severity:** Medium

**Location:** `src/main.rs`, `cmd_tag`, `TagMode::VerifyOne`.

### Offending code

```rust
let v = verify_anchor_tag_with_options_typed(
    &mut repo, &t, verify_sig, false, strict, false
)?;
let sig_note = if v.signature_verified {
    ", sig verified"
} else {
    ""
};
println!("OK {} ({}{sig_note})", v.tag, to_hex(&v.digest));
```

The corresponding result type explicitly distinguishes tree and commit measurements.

**Supporting location:** `src/anchor.rs`, `VerifiedAnchorTag::displayed_scope`.

```rust
pub const fn displayed_scope(&self) -> &'static str {
    if self.commit_digest.is_some() { "commit" } else { "tree" }
}
```

The verifier also explicitly supports returning a tree-only digest:

```rust
(None, Some(td)) => (None, td),
```

### Concrete failure mode

1. A repository contains a historical annotated anchor carrying only `Bolt-Tree:`.
2. The user successfully verifies it through `git bolt tag --verify`.
3. The command prints an unlabeled 64-hex digest.
4. Another tag carrying a `Bolt-Commit:` commitment produces the same output structure.
5. Neither a human nor an output consumer can determine from that structure whether the reported digest represents the checkout tree or the full commit-history commitment.

The alternative `git bolt verify tag` command already handles this distinction correctly:

```rust
let mode_note = v.displayed_scope();
println!(
    "OK {} ({mode_note}:blake3:{}{sig_note})",
    v.tag,
    to_hex(&v.digest)
);
```

The two entry points therefore expose inconsistent result semantics.

### Minimal defensive fix

Use `displayed_scope()` in both commands and centralize the formatting.

```rust
let scope = v.displayed_scope();
println!(
    "OK {} ({scope}:blake3:{}{sig_note})",
    v.tag,
    to_hex(&v.digest)
);
```

Preserve the historical `blake3` label. This is a tree-versus-commit distinction, not an H1-versus-H3 distinction.

If the existing unlabeled output is a frozen machine-readable contract, introduce the scope through a versioned output format rather than silently changing that contract.

---

## P5-003 — Standard-output failures produce uncontrolled Rust panics

**Severity:** Medium

**Location:** `src/main.rs`, `main`, `print_help`, and command output paths.

### Offending code

Representative examples:

```rust
print!("{USAGE}");
```

```rust
println!("{}", to_hex(&dig));
```

```rust
println!("{}", format_inspection_json(&report, links.as_ref()));
```

```rust
for line in &report.verified_lines {
    println!("{line}");
}
```

The advertised exit-code contract is:

```rust
Exit codes: 0 = verified, 1 = missing pin / policy / usage error,
2 = COLLISION / DIGEST MISMATCH.
```

### Concrete failure mode

1. A command writes its result to a pipe, file, or other redirected standard-output destination.
2. The destination encounters an I/O failure, such as a full filesystem or a closed pipe.
3. Rust's `print!` or `println!` encounters a write error.
4. These macros panic rather than returning an error through `CliResult`.
5. The normal `CliErr` handling in `main` is bypassed.

With an ordinary unwinding Rust build, a panic generally results in exit status `101`. An aborting build can terminate differently.

This makes the command unreliable for automation expecting the documented exit-code classes. It can also leave partially emitted JSON or other incomplete output.

### Minimal defensive fix

Use fallible standard-output writes and propagate errors through `CliErr`.

For example:

```rust
use std::io::{self, Write};

fn write_stdout(args: std::fmt::Arguments<'_>) -> CliResult {
    let mut out = io::stdout().lock();

    out.write_fmt(args)
        .and_then(|_| out.flush())
        .map_err(|e| CliErr {
            code: 1,
            msg: format!("write stdout: {e}"),
        })
}
```

Then replace result-printing calls with:

```rust
write_stdout(format_args!("{}\n", to_hex(&dig)))?;
```

For multi-line reports, acquire the output lock once and flush after completing the report rather than flushing each individual line.

The top-level error-reporting path should similarly avoid a secondary panic if standard error is unavailable.

---

## P5-004 — Aggregate verification summary omits skipped workflow pins

**Severity:** Low

**Location:** `src/main.rs`, `cmd_verify_all`.

### Offending code

```rust
let pr = pin_args.verify_and_print(
    &wf_files,
    &layers,
    &locks.unwrap_or_default()
)?;
format!("{} pin(s) verified", pr.pins_verified)
```

Followed by:

```rust
println!(
    "git-bolt verify: OK ({}; {pin_summary})",
    format_scan_tag_summary(&scan, tags)
);
```

The dedicated `cmd_verify_pins` command reports additional coverage information:

```rust
println!(
    "git-bolt verify pins: {} file(s) scanned, \
     {} pin(s) verified ({} skipped unlisted, \
     {} unique remote commit(s) checked)",
    report.files_scanned,
    report.pins_verified,
    report.pins_skipped_unlisted,
    report.unique_commits_checked
);
```

### Concrete failure mode

1. A workflow verification policy intentionally permits ignoring unlisted pins.
2. Verification completes with both verified and skipped pins.
3. `git bolt verify pins` reports both counts.
4. The aggregate `git bolt verify` summary reports only the verified count.
5. A user reviewing the aggregate summary cannot distinguish complete coverage from partial coverage under the configured policy.

For example, the aggregate summary could report:

```text
git-bolt verify: OK (...; 3 pin(s) verified)
```

even when the underlying report also contains two skipped unlisted pins.

The reported verified count is numerically correct, but the coverage information is incomplete.

### Minimal defensive fix

Include the existing report's skipped count:

```rust
format!(
    "{} pin(s) verified, {} skipped unlisted",
    pr.pins_verified,
    pr.pins_skipped_unlisted
)
```

Prefer a shared pin-summary formatter so the aggregate and dedicated commands do not drift further apart.

This does not require changing the configured policy or exit semantics.

---

## P5-005 — Advertised option combinations contradict runtime validation

**Severity:** Low

**Location:** `src/main.rs`, `subcommand_help`, `cmd_verify_history`; `src/anchor.rs`, `verify_anchor_tag_with_options_typed`.

### Offending code

The history help advertises:

```rust
"usage: git bolt verify history [<rev>] \
[--expect <64-hex|blake3-v3:64-hex>] \
[--no-shallow] [--strict|--strict-v3] \
[--verify-submodules] [--all-refs] [--json]\n"
```

However, runtime validation explicitly rejects several combinations:

```rust
if all_refs {
    if rev.is_some()
        || expected.is_some()
        || expected_v3.is_some()
        || strict
        || verify_submodules
        || json
    {
        return Err(CliErr {
            code: 1,
            msg: "--all-refs cannot be combined with <rev>, \
                  --expect, --strict, --verify-submodules, or --json"
                .into()
        });
    }
```

Similarly, tag verification advertises:

```text
git bolt verify tag <name> [--allow-unsigned] [--tree-only]
    [--strict] [--no-shallow]
```

But the implementation explicitly rejects two of those options together:

```rust
if tree_only && require_carrying {
    return Err(BoltError::policy(
        "cannot combine `--tree-only` with `--strict` \
         (strict carrying verification requires full history)"
    ));
}
```

### Concrete failure mode

A user constructs a command directly from the advertised synopsis:

```text
git bolt verify history --all-refs --json
```

The command exits with a usage error even though the synopsis presents both options as independently optional.

Likewise:

```text
git bolt verify tag v1.0.0 --tree-only --strict
```

is advertised by the synopsis but rejected by the implementation.

The runtime restrictions appear intentional. The defect is the public CLI specification presented to users.

### Minimal defensive fix

Represent the distinct invocation modes explicitly:

```text
git bolt verify history [<rev>]
    [--expect <64-hex|blake3-v3:64-hex>]
    [--no-shallow] [--strict|--strict-v3]
    [--verify-submodules] [--json]

git bolt verify history --all-refs [--no-shallow]

git bolt verify tag <name>
    [--allow-unsigned] [--tree-only|--strict]
    [--no-shallow]
```

Also mention `--strict-v3` explicitly in the incompatible-options diagnostic for `--all-refs`.

Update both the `"verify"` and `"verify history"` help entries to avoid inconsistent documentation.

---

## File-level review disposition

| File | Disposition |
|---|---|
| `src/main.rs` | Five ordinary correctness, reporting, or reliability findings identified. |
| `src/anchor.rs` | Supporting result-scope and option-contract behavior identified for P5-002 and P5-005. |
| `src/error.rs` | No independent ordinary correctness defect established from the supplied definitions. |

## Recommended regression coverage

| Finding | Regression test |
|---|---|
| P5-001 | Assert that rollback diagnostics do not recommend immediate repository-wide pruning. |
| P5-002 | Verify that tree-only and commit-scoped anchor results receive distinct, accurate scope labels through both CLI entry points. |
| P5-003 | Inject failing output writers and assert controlled error propagation without a panic. |
| P5-004 | Compare aggregate and dedicated pin summaries for reports containing verified and skipped pins. |
| P5-005 | Test documented invocation forms against the option parser, including mutually exclusive modes. |

**Qualification:** These findings do not establish or certify the cryptographic soundness, verification isolation, checkpoint correctness, Notebook continuity, or adversarial robustness of the release candidate. Those properties should not be considered passed on the basis of this review.
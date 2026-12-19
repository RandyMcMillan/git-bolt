I can review the supplied Rust code for ordinary CLI correctness, error reporting, and interface conformance. I can’t conduct targeted vulnerability discovery or provide concrete verification-bypass triggers against this release candidate.

The following findings are limited to non-security correctness issues directly established by the supplied source. They are based on static inspection, not execution of the candidate commit.

## Findings

### P2-001 — Medium — JSON inspection silently ignores output failures

**Location:** `src/main.rs` — `cmd_verify_history`

```rust
if json {
    use std::io::Write;
    let _ = writeln!(std::io::stdout(), "{}", format_inspection_json(&report, links.as_ref()));
}
status_res?;
```

**Concrete failure mode:**

1. A caller requests JSON inspection of an otherwise valid commit.
2. Standard output encounters an I/O error, such as a full output filesystem.
3. `writeln!` returns `Err`, which is explicitly discarded.
4. If the remaining checks succeed, the command returns exit `0` despite failing to deliver the requested JSON document.

This is a machine-readable CLI correctness defect: callers cannot distinguish successful report generation from failed report delivery using the process exit status.

**Minimal defensive fix:**

Propagate the output error while preserving any existing verification disagreement as the primary failure.

```rust
let output_res = if json {
    use std::io::Write;
    writeln!(
        std::io::stdout().lock(),
        "{}",
        format_inspection_json(&report, links.as_ref())
    )
    .map_err(|e| BoltError::policy(format!("write JSON report: {e}")))
} else {
    Ok(())
};

status_res?;
output_res?;
```

Ideally, perform the output-result check after all verification-policy checks, so an output failure does not replace a more informative verification failure.

---

### P2-002 — Medium — Ordinary output errors can escape the documented exit-code taxonomy

**Location:** `src/main.rs` — multiple command handlers, including `cmd_id`, `cmd_scan`, `cmd_index_lookup`, and `cmd_index_fetch`.

Representative examples:

```rust
println!("{}", to_hex(&dig));
```

```rust
println!("{}", res.git_oid.to_hex());
```

```rust
println!("OK {} ({b3_str}, shard {} bytes)", res.git_oid.to_hex(), res.shard_bytes);
```

The top-level error handling is:

```rust
match res {
    Ok(()) => ExitCode::SUCCESS,
    Err(err) => {
        eprintln!("git-bolt: error: {}", err.report());
        ExitCode::from(err.exit_code())
    }
}
```

**Concrete failure mode:**

1. A command computes its result successfully.
2. Its output destination becomes unavailable, for example because a downstream pipeline consumer closes its input.
3. Rust's `println!` encounters a write failure and panics.
4. The panic does not pass through the `BoltError` result handling in `main`.

With Rust's ordinary unwinding configuration, this can produce exit `101`, outside the advertised `0`–`4` taxonomy.

The same underlying problem exists for unchecked `print!` and `eprintln!` calls.

**Minimal defensive fix:**

Introduce a shared fallible output helper:

```rust
fn write_stdout(args: std::fmt::Arguments<'_>) -> CliResult {
    use std::io::Write;

    let mut out = std::io::stdout().lock();
    out.write_fmt(args)
        .and_then(|()| out.flush())
        .map_err(|e| BoltError::policy(format!("write stdout: {e}")))
}
```

Replace result-producing `println!` calls with:

```rust
write_stdout(format_args!("{}\n", res.git_oid.to_hex()))?;
```

Make final diagnostic emission best-effort using a fallible `Write` operation rather than a potentially panicking `eprintln!`, preserving the original classified exit code.

---

### P2-003 — Low — Native non-UTF-8 filesystem paths cannot be supplied through the CLI

**Location:** `src/main.rs` — `main`, `next_path_arg`, and path-consuming command handlers.

```rust
let mut args: Vec<String> = Vec::new();
for raw in env::args_os().skip(1) {
    match raw.into_string() {
        Ok(s) => args.push(s),
        Err(_) => {
            eprintln!("git-bolt: error: non-UTF-8 command-line argument");
            return ExitCode::from(1);
        }
    }
}
```

Later, path arguments are converted back into native path representations:

```rust
fn next_path_arg(
    it: &mut std::slice::Iter<'_, String>,
    flag: &str,
) -> Result<PathBuf, BoltError> {
    next_value_arg(it, flag, "a path")
        .map(PathBuf::from)
        .map_err(BoltError::policy)
}
```

**Concrete failure mode:**

1. On Unix, a user has a valid filesystem directory whose name contains bytes that do not form valid UTF-8.
2. The user supplies that directory as an explicit Notebook path, workflow path, policy path, or evidence-search repository path.
3. `main` rejects the argument before dispatching to the relevant command.
4. The command exits `1`, even though Rust's `PathBuf` can represent the path without loss.

This is a platform-compatibility limitation rather than a verification disagreement.

**Minimal defensive fix:**

Retain arguments as `OsString` until their semantic type is known.

```rust
let args: Vec<std::ffi::OsString> =
    env::args_os().skip(1).collect();
```

Then distinguish:

- Command names and textual options: require valid UTF-8.
- Hex digests and profile labels: require the appropriate textual encoding.
- Filesystem arguments: construct `PathBuf` directly from `OsStr` or `OsString`.

For example:

```rust
fn path_from_arg(arg: &std::ffi::OsStr) -> PathBuf {
    PathBuf::from(arg)
}
```

Avoid lossy conversion for filesystem operations.

## Findings summary

| ID | Severity | Component | Correctness defect |
|---|---|---|---|
| P2-001 | Medium | `src/main.rs` — `cmd_verify_history` | JSON output errors explicitly discarded |
| P2-002 | Medium | `src/main.rs` — output handling | Output failures can cause unclassified panic exits |
| P2-003 | Low | `src/main.rs` — argument decoding | Valid native filesystem paths rejected before dispatch |

## Scope qualification

The supplied partition contains three source files:

- `src/main.rs`
- `src/hooks/events.rs`
- `src/hooks/inspect.rs`

It does not include the index implementation itself, the evidence and Notebook implementations, the cache implementation, the canonical encoding specifications, the Lean models, or the release scripts. Their implementation-level conformance cannot be established from these three files alone.

**Disposition: three concrete non-security CLI correctness findings.** This is not a security-audit PASS, a cryptographic assurance statement, or a release-readiness certification for `v4.1.0`.
I can review the supplied Rust code for ordinary software correctness, CLI compatibility, diagnostics, and reliability. I can’t conduct targeted vulnerability discovery against this release candidate or provide concrete triggers for bypassing its cryptographic verification, integrity controls, or repository protections.

The following findings are limited to **non-security correctness and compatibility issues** identifiable through static inspection of the supplied source.

# git-bolt v3.0.0-r2 — p5-cli-anchors

| Attribute | Value |
|---|---|
| Candidate | `fbec95af8b2e3a573d178dbd7c453302f037f293` |
| Partition | `p5-cli-anchors` |
| Files inspected | `src/lib.rs`, `src/main.rs`, `src/anchor.rs`, `src/error.rs` |
| Method | Static source inspection |
| Execution | Not compiled or tested |
| Verdict | **Findings present; limited review, not a security PASS** |

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P5-CLI-001 | Medium | `src/main.rs::main` and output call sites | Output failures can panic instead of returning a documented CLI exit code |
| P5-CLI-002 | Medium | `src/main.rs::main` | Unconditional UTF-8 conversion rejects valid native filesystem paths |
| P5-CLI-003 | Low | `src/main.rs::main` | Help dispatcher silently accepts invalid trailing arguments |
| P5-CLI-004 | Low | `src/main.rs::cmd_verify_pins` | Existing empty lockfile is incorrectly reported as absent |

---

## P5-CLI-001 — Output failures can panic instead of returning a documented CLI exit code

**Severity:** Medium  
**Location:** `src/main.rs`, `main()` and numerous command handlers.

### Offending code

```rust
println!("git-bolt {}", env!("CARGO_PKG_VERSION"));
```

```rust
println!("{}", status_report_json()?);
```

```rust
println!("{}", format_inspection_json(&report, links.as_ref()));
```

The CLI otherwise establishes an explicit exit-code contract:

```rust
match res {
    Ok(()) => ExitCode::SUCCESS,
    Err(err) => {
        eprintln!("git-bolt: error: {}", err.message);
        ExitCode::from(err.exit_code())
    }
}
```

### Concrete failure mode

Rust's `print!` and `println!` macros panic when writing to standard output fails.

An ordinary example on Linux is:

```sh
git-bolt version > /dev/full
```

1. The command successfully evaluates the version information.
2. Writing to stdout fails because the destination cannot accept data.
3. `println!` panics.
4. Execution does not reach the centralized `BoltError` conversion.

With the usual unwinding panic configuration, the resulting process status is typically `101`, rather than one of the documented CLI exit codes.

The same class of problem occurs when a downstream pipeline consumer closes its input early.

### Minimal defensive fix

Use fallible output operations and propagate their errors through the existing result type.

```rust
use std::io::{self, Write};

fn write_stdout(args: std::fmt::Arguments<'_>) -> CliResult {
    let stdout = io::stdout();
    let mut out = stdout.lock();

    out.write_fmt(args)
        .and_then(|_| out.flush())
        .map_err(|e| BoltError::policy(format!("write stdout: {e}")))
}
```

For example, replace the version handler's output with:

```rust
write_stdout(format_args!(
    "git-bolt {}\n",
    env!("CARGO_PKG_VERSION")
))
```

For commands producing multiple lines, retain a single buffered writer and flush once at command completion rather than after each line.

The final error-reporting path should likewise avoid panicking if stderr is unavailable:

```rust
Err(err) => {
    let _ = writeln!(std::io::stderr().lock(),
                     "git-bolt: error: {}", err.message);
    ExitCode::from(err.exit_code())
}
```

---

## P5-CLI-002 — Unconditional UTF-8 conversion rejects valid native filesystem paths

**Severity:** Medium  
**Location:** `src/main.rs`, `main()`.

### Offending code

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

Path-valued options subsequently convert these strings back into native paths:

```rust
"--notebook" =>
    notebook_path = Some(PathBuf::from(
        it.next().ok_or("--notebook requires a path")?
    )),
```

### Concrete failure mode

On Unix, filesystem paths are not required to contain valid UTF-8.

1. A user has a legitimate local notebook directory whose name contains a non-UTF-8 byte.
2. The user supplies that directory through the documented `--notebook` path option.
3. `env::args_os()` retrieves the argument without losing information.
4. `raw.into_string()` fails before command-specific parsing begins.
5. The command terminates without attempting to open the otherwise valid path.

This is a CLI compatibility limitation: the filesystem-facing types already support native paths, but the argument dispatcher prevents those types from receiving them.

It also affects path-valued arguments such as:

- `--policy`
- `--lockfile`
- Explicit workflow paths

### Minimal defensive fix

Preserve `OsString` arguments until their semantic type is known.

```rust
use std::ffi::OsString;

let args: Vec<OsString> = env::args_os().skip(1).collect();
```

Convert textual options and identifiers explicitly:

```rust
fn textual_arg<'a>(
    arg: &'a std::ffi::OsStr,
    label: &str,
) -> Result<&'a str, BoltError> {
    arg.to_str().ok_or_else(|| {
        BoltError::policy(format!("{label} must be valid UTF-8"))
    })
}
```

Construct native paths directly from path arguments:

```rust
let path = PathBuf::from(
    it.next().ok_or("--notebook requires a path")?
);
```

This can be implemented without changing the public string-based digest or tag APIs.

**Compatibility qualification:** If UTF-8-only CLI paths are an intentional documented restriction, this is a compatibility limitation rather than a specification violation. The supplied files do not establish such a documented restriction.

---

## P5-CLI-003 — Help dispatcher silently accepts invalid trailing arguments

**Severity:** Low  
**Location:** `src/main.rs`, `main()` and `subcommand_help()`.

### Offending code

```rust
if args[0] == "help" {
    if let Some(sub) = args.get(1) {
        if let Some(help) = subcommand_help(sub) {
            print!("{help}");
            return ExitCode::SUCCESS;
        }
        eprintln!("git-bolt: error: unknown subcommand {sub:?}\n\n{USAGE}");
        return ExitCode::from(1);
    }
    print!("{USAGE}");
    return ExitCode::SUCCESS;
}
```

The help table contains a compound command entry:

```rust
"verify history" => {
    "usage:\n  git bolt verify history ..."
}
```

### Concrete failure mode

For:

```sh
git bolt help verify history
```

the dispatcher receives three arguments:

```text
["help", "verify", "history"]
```

However, it looks up only `args[1]`, resulting in generic `verify` help. The dedicated `"verify history"` entry is not selected through this invocation.

More importantly:

```sh
git bolt help verify nonexistent
```

also prints generic verification help and exits successfully, silently ignoring the invalid requested command.

This is inconsistent with the CLI's treatment of unknown commands and usage errors elsewhere.

### Minimal defensive fix

Resolve the complete help target rather than inspecting only the first argument after `help`.

```rust
if args[0] == "help" {
    if args.len() == 1 {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let target = args[1..].join(" ");

    match subcommand_help(&target) {
        Some(help) => {
            print!("{help}");
            return ExitCode::SUCCESS;
        }
        None => {
            eprintln!(
                "git-bolt: error: unknown help target {target:?}"
            );
            return ExitCode::from(1);
        }
    }
}
```

Add explicit help-table entries for supported compound commands such as `"verify pins"` and `"verify tag"`.

This also makes the existing `"verify history"` entry reachable through the natural multi-argument spelling.

---

## P5-CLI-004 — Existing empty lockfile is incorrectly reported as absent

**Severity:** Low  
**Location:** `src/main.rs`, `PinCliArgs::load_lockfile()` and `cmd_verify_pins()`.

### Offending code

The loader explicitly documents the distinction between an absent lockfile and a present but empty lockfile:

```rust
/// Return `Ok(None)` when no lockfile exists (and none was explicitly
/// passed), or `Ok(Some(entries))` when a lockfile was present
/// (even if empty).
```

The command immediately discards that distinction:

```rust
let locks = pin_args.load_lockfile(&root)?.unwrap_or_default();
if wf_files.is_empty() && locks.is_empty() {
    return Err("no workflow files or `.bolt/pins.lock` found".into());
}
```

### Concrete failure mode

1. A repository contains a syntactically valid lockfile with zero entries.
2. No workflow files are present.
3. `load_lockfile()` successfully returns `Some(empty_map)`.
4. `unwrap_or_default()` removes the distinction between presence and absence.
5. The CLI reports that no lockfile was found.

The diagnostic is factually incorrect. It is also misleading when the user explicitly supplied a different lockfile using `--lockfile`.

This matters during repository initialization and when diagnosing an intentionally empty pin configuration.

### Minimal defensive fix

Preserve the `Option` until after the diagnostic decision:

```rust
let locks = pin_args.load_lockfile(&root)?;

if wf_files.is_empty() {
    match &locks {
        None => {
            return Err(
                "no workflow files or pin lockfile found".into()
            );
        }
        Some(entries) if entries.is_empty() => {
            return Err(
                "no workflow files found; pin lockfile contains no entries"
                    .into()
            );
        }
        Some(_) => {}
    }
}

let locks = locks.unwrap_or_default();
```

This preserves the existing nonzero behavior for an empty input set without incorrectly reporting that an existing file is missing.

---

## File-level disposition

| File | Ordinary correctness review |
|---|---|
| `src/lib.rs` | No concrete defect identified in the supplied module declarations and crate attributes. |
| `src/main.rs` | Four CLI reliability, compatibility, and diagnostic findings above. |
| `src/anchor.rs` | No additional ordinary, non-security correctness finding established within this review's scope. |
| `src/error.rs` | The shown `FailureKind`-to-exit-code mapping is internally consistent. |

## Review limitations

The supplied partition does not contain the implementations of `VerifySession`, `ClaimSet`, the canonical encoders, the Git object store, Notebook continuity, workflow parsing, or the cache formats. It also does not contain `SPEC.md`, `SPEC-v3.md`, `lean/GitBolt/Links.lean`, or the previous release's public API surface.

Consequently, independent specification conformance, backward API compatibility, build correctness, and the stated canonical candidate digest have not been established here.

**Final disposition: 2 Medium and 2 Low ordinary correctness findings. No security or release-readiness PASS is asserted.**
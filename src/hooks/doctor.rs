//! Read-only environment diagnostics (`git bolt doctor`) and repository onboarding status (`git bolt status`).

use super::inspect::json_escape;
use super::{
    HOOK_EVENTS, HookMode, MissingPolicy, bolt_notebook_enabled, current_exe_str, env_flag_enabled, hook_command, parse_git_bool_output,
    supports_native_config_hooks,
};
use crate::canonical::sanitize_for_tty;
use crate::chain::{is_carrying_commit, peel_to_commit_oid};
use crate::git::{GitOid, GitRepo, ObjKind, is_executable_file, resolve_real_git, scrubbed_git_cmd};
use crate::notebook::Notebook;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

/// Read-only environment and hook diagnostics for `git bolt doctor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoctorReport {
    pub lines: Vec<String>,
    pub ok: bool,
}

fn unquote_posix_single_quoted(s: &str) -> Option<(String, &str)> {
    let rest = s.strip_prefix('\'')?;
    let mut out = String::new();
    let mut cur = rest;
    while let Some(idx) = cur.find('\'') {
        out.push_str(&cur[..idx]);
        cur = &cur[idx + 1..];
        if let Some(after) = cur.strip_prefix("\\''") {
            out.push('\'');
            cur = after;
        } else {
            return Some((out, cur));
        }
    }
    None
}

/// Extract the configured `git-bolt` executable path from a `hook.bolt-*.command` value.
pub(crate) fn extract_hook_exe_path(cmd: &str) -> Option<String> {
    if let Some(rest) = cmd.trim().strip_prefix("[ -x ") {
        if let Some((path, tail)) = unquote_posix_single_quoted(rest) {
            if tail.starts_with(" ] ||") {
                return Some(path);
            }
        }
    }
    let tail = cmd.rsplit_once("; exec ").map_or(cmd.trim(), |(_, rhs)| rhs.trim());
    let tail = tail.strip_prefix("exec ").map_or(tail, str::trim_start);
    if tail.starts_with('\'') {
        let (path, _) = unquote_posix_single_quoted(tail)?;
        return Some(path);
    }
    let tok = tail.split_whitespace().next()?;
    (!tok.is_empty()).then(|| tok.to_owned())
}

fn git_version_line(git_bin: &Path) -> Option<String> {
    let out = scrubbed_git_cmd(git_bin, None).arg("--version").output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

impl DoctorReport {
    fn push(&mut self, level: &str, msg: impl std::fmt::Display) {
        if level == "FAIL" {
            self.ok = false;
        }
        self.lines.push(format!("{level} {msg}"));
    }
}

/// `git bolt doctor --repair`: repair each Notebook file that does not load, and report
/// each. `ok` is false where a file was left as it was (unreadable, or holding a Git ID
/// under two records) or the Notebook could not be looked at.
pub fn doctor_repair() -> DoctorReport {
    doctor_repair_options(false)
}

/// `git bolt doctor --repair [--set-aside-conflicts]`: repair damaged Notebook files, and
/// when `set_aside_conflicts` is true, move conflicting shards' snapshots and watch notes into
/// `evidence/` before rewriting active shards with only the non-conflicting records.
pub fn doctor_repair_options(set_aside_conflicts: bool) -> DoctorReport {
    use crate::notebook::Repair;
    let mut rep = DoctorReport { lines: Vec::new(), ok: true };
    let path = match Notebook::default_path() {
        Ok(p) => p,
        Err(e) => {
            rep.push("FAIL", format!("notebook: {e}"));
            return rep;
        }
    };
    match Notebook::repair_at_options(&path, set_aside_conflicts) {
        Err(e) => rep.push("FAIL", format!("notebook: {e}")),
        Ok(done) if done.is_empty() => rep.push("PASS", format!("notebook: {} (every file loads; nothing to repair)", path.display())),
        Ok(done) => {
            for (file, repair) in done {
                match repair {
                    Repair::Repaired { kept, dropped, cause, backup } => rep.push(
                        "REPAIRED",
                        format!(
                            "notebook: {}: kept {kept} record(s), dropped {dropped} line(s) ({cause}); the damaged file is unchanged at {}",
                            file.display(),
                            backup.display()
                        ),
                    ),
                    Repair::ConflictsSetAside { kept, dropped, set_aside, cause, evidence_snapshot, evidence_dir } => rep.push(
                        "REPAIRED",
                        format!(
                            "notebook: {}: kept {kept} record(s), dropped {dropped} line(s), set aside {set_aside} conflicting ID(s) ({cause}); unchanged file and watch note(s) saved in {} (snapshot: {})",
                            file.display(),
                            evidence_dir.display(),
                            evidence_snapshot.display()
                        ),
                    ),
                    Repair::RefusedConflict(why) => {
                        rep.push("FAIL", format!("notebook: {why}; nothing in it was changed"));
                        rep.push(
                            "HINT",
                            "notebook: run `git bolt doctor --repair --set-aside-conflicts` to copy this file into evidence/, keep watching the conflicting Git ID(s), and resume with all other records",
                        );
                    }
                    Repair::Refused(why) => rep.push("FAIL", format!("notebook: {why}; nothing in it was changed")),
                }
            }
        }
    }
    rep
}

/// Run read-only onboarding and configuration diagnostics (`git bolt doctor`).
pub fn doctor_report() -> DoctorReport {
    diagnose(None)
}

/// Emit stable categories from the same checks without exposing local paths,
/// arbitrary configuration values or executable names in machine output.
pub fn doctor_report_json() -> (bool, String) {
    let mut checks = Vec::new();
    let report = diagnose(Some(&mut checks));
    let version = json_escape(env!("CARGO_PKG_VERSION"));
    let json = format!(r#"{{"schema_version":1,"command":"doctor","version":{version},"ok":{},"checks":[{}]}}"#, report.ok, checks.join(","));
    (report.ok, json)
}

fn diagnose(mut checks: Option<&mut Vec<String>>) -> DoctorReport {
    let mut rep = DoctorReport { lines: Vec::new(), ok: true };
    let mut push = |code: &'static str, level: &'static str, msg: String| {
        if let Some(checks) = &mut checks {
            checks.push(format!(r#"{{"code":"{code}","level":"{level}"}}"#));
        }
        rep.push(level, msg);
    };

    let real_git = match resolve_real_git() {
        Ok(p) => p,
        Err(e) => {
            push("git.resolve", "FAIL", format!("git: {e}"));
            return rep;
        }
    };
    let ver = git_version_line(&real_git).unwrap_or_else(|| "unknown version".into());
    let native = supports_native_config_hooks(&real_git);
    if native {
        push("git.native_hooks", "PASS", format!("git: {} ({ver}; native config hooks supported)", real_git.display()));
    } else {
        push(
            "git.native_hooks",
            "FAIL",
            format!(
                "git: {} ({ver}; requires Git 2.54+ native config hooks — upgrade Git for automatic hooks, or use zero-hook `git bolt scan`, `git bolt verify`, or `git bolt fetch`)",
                real_git.display()
            ),
        );
    }

    #[cfg(unix)]
    {
        let sys_git = Path::new("/usr/bin/git");
        if is_executable_file(sys_git) {
            let sys_canon = fs::canonicalize(sys_git).unwrap_or_else(|_| sys_git.to_path_buf());
            if sys_canon != real_git && !supports_native_config_hooks(sys_git) {
                let sys_ver = git_version_line(sys_git).unwrap_or_else(|| "unknown version".into());
                push(
                    "git.ide",
                    "WARN",
                    format!(
                        "ide-git: /usr/bin/git ({sys_ver}) lacks Git 2.54+ hooks; IDEs hardcoding /usr/bin/git will bypass git-bolt (set git.path to {})",
                        real_git.display()
                    ),
                );
            }
        }
    }

    match HookInventory::read(&real_git, native) {
        Err(e) => push("hooks.review", "FAIL", format!("hooks: {e}")),
        Ok(inv) => {
            let mut configured = Vec::new();
            let mut missing_events = Vec::new();
            for event in HOOK_EVENTS {
                if let Some(entries) = inv.commands.get(event) {
                    configured.push(event);
                    for (scope, cmd_str) in entries {
                        match extract_hook_exe_path(cmd_str) {
                            Some(exe) if is_executable_file(Path::new(&exe)) => push("hook.binary", "PASS", format!("hook.{event} ({scope}): {exe}")),
                            Some(exe) => {
                                let hint = if matches!(scope.as_str(), "local" | "global") {
                                    format!("reinstall git-bolt or run `git config --{scope} --remove-section hook.bolt-{event}`")
                                } else {
                                    format!("reinstall git-bolt or remove `hook.bolt-{event}` from {scope} Git config")
                                };
                                push("hook.binary", "FAIL", format!("hook.{event} ({scope}): binary missing or not executable: {exe} ({hint})"));
                            }
                            None => push("hook.binary", "FAIL", format!("hook.{event} ({scope}): could not parse executable path from command")),
                        }
                    }
                } else {
                    missing_events.push(event);
                }
            }
            match inv.onboarding.0 {
                "off" => {
                    push(
                        "hooks.off",
                        "INFO",
                        "hooks: no `hook.bolt-*` entries configured (zero-hook mode; run `git bolt enable` for automatic read-only fetch verification + local notebook)".to_owned(),
                    );
                }
                "verify" => {
                    push(
                        "hooks.verify",
                        "PASS",
                        "hooks: read-only verification mode (`reference-transaction` + local notebook; commits are never rewritten)".to_owned(),
                    );
                }
                "stamp" => push("hooks.stamp", "PASS", "hooks: per-commit stamping mode (all 4 hooks active)".to_owned()),
                _ if HookMode::classify(&configured).is_none() => push(
                    "hooks.partial",
                    "WARN",
                    format!(
                        "hooks: incomplete hook config (missing: {}); run `git bolt enable` or `git bolt enable --stamp-commits` to repair",
                        missing_events.join(", ")
                    ),
                ),
                _ => push(
                    "hooks.review",
                    "WARN",
                    "hooks: could not confirm configured hook mode (missing event binding, mixed scope, or edited command; run `git bolt enable` to repair)"
                        .to_owned(),
                ),
            }
        }
    }

    // Effective policy keys (works both inside and outside a repo).
    let missing_out = scrubbed_git_cmd(&real_git, None).args(["config", "--get", "--", "bolt.missing"]).output();
    match missing_out {
        Ok(o) if o.status.success() => {
            let raw = String::from_utf8_lossy(&o.stdout);
            let val = raw.trim_end_matches(['\r', '\n']);
            match MissingPolicy::parse(val) {
                Ok(p) => push("policy.missing", "PASS", format!("policy: bolt.missing = {}", p.as_str())),
                Err(e) => push("policy.missing", "FAIL", format!("policy: {e}")),
            }
        }
        Ok(o) if o.status.code() == Some(1) => push("policy.missing", "PASS", "policy: bolt.missing = ignore (default)".to_owned()),
        Ok(o) => {
            push("policy.missing", "FAIL", format!("policy: could not read bolt.missing: {}", sanitize_for_tty(String::from_utf8_lossy(&o.stderr).trim())))
        }
        Err(e) => push("policy.missing", "FAIL", format!("policy: could not read bolt.missing ({e})")),
    }

    match scrubbed_git_cmd(&real_git, None).args(["config", "--type=bool", "--get", "--", "bolt.resign"]).output() {
        Ok(o) => match parse_git_bool_output("bolt.resign", &o) {
            Ok(Some(b)) => push("policy.resign", "PASS", format!("policy: bolt.resign = {b}")),
            Ok(None) => push("policy.resign", "PASS", "policy: bolt.resign = true (default)".to_owned()),
            Err(e) => push("policy.resign", "FAIL", format!("policy: {e}")),
        },
        Err(e) => push("policy.resign", "WARN", format!("policy: could not read bolt.resign ({e})")),
    }

    // Warn explicitly if GIT_BOLT_SKIP_HOOK is active in the environment.
    if env_flag_enabled("GIT_BOLT_SKIP_HOOK") {
        push("hooks.skipped", "WARN", "hooks: GIT_BOLT_SKIP_HOOK is set — git-bolt hooks are currently bypassed".to_owned());
    }

    // Notebook writability check (issue #141): catch read-only $HOME / sandboxed data dirs upfront.
    if env_flag_enabled("GIT_BOLT_NO_NOTEBOOK") {
        push("notebook.disabled", "INFO", "notebook: disabled via GIT_BOLT_NO_NOTEBOOK=1".to_owned());
    } else {
        match Notebook::default_path().and_then(|p| crate::notebook::check_notebook_writable(&p).map(|()| p)) {
            Ok(nb_path) => push("notebook.writable", "PASS", format!("notebook: {} (writable)", nb_path.display())),
            Err(e) => push("notebook.writable", "FAIL", format!("notebook: {e}")),
        }
    }

    // Repository-specific checks (only when run inside a Git repository).
    if let Ok(mut repo) = GitRepo::open(None) {
        let fmt = repo.object_format.as_str();
        let shallow = repo.has_shallow_grafts();
        push("repository.format", "PASS", format!("repo: objectFormat={fmt}, shallow={shallow}"));
        if shallow {
            push("repository.shallow", "WARN", "repo: shallow clone cannot verify plain ancestry past `.git/shallow`".to_owned());
        }
        if let Ok(po) = repo.run_output(["config", "--get-regexp", r"^remote\..*\.partialclonefilter$"]) {
            if po.status.success() && !po.stdout.is_empty() {
                push("repository.partial", "WARN", "repo: partial clone (`partialclonefilter`) is incompatible with git-bolt".to_owned());
            }
        }
        match inspect_head_state(&mut repo) {
            HeadState::Commit { oid, carrying: true } => {
                push("head.carrying", "PASS", format!("head: {} carries BLAKE3 headers", &oid.to_hex()[..7]));
            }
            HeadState::Commit { oid, carrying: false } => {
                push("head.plain", "INFO", format!("head: {} is plain (no BLAKE3 headers yet)", &oid.to_hex()[..7]));
            }
            HeadState::Invalid(reason) => {
                push("head.invalid", "FAIL", format!("head: invalid ({})", sanitize_for_tty(&reason)));
            }
            HeadState::Unborn | HeadState::Unavailable => {}
        }
    } else {
        push("repository.unavailable", "INFO", "repo: not inside a Git repository (skipped repo checks)".to_owned());
    }

    rep
}

enum HeadState {
    Unborn,
    Unavailable,
    Commit { oid: GitOid, carrying: bool },
    Invalid(String),
}

fn inspect_head_state(repo: &mut GitRepo) -> HeadState {
    let head_oid = match repo.rev_parse_oid("HEAD") {
        Ok(o) => o,
        Err(_) => {
            return if repo.head_symref().ok().flatten().is_some() { HeadState::Unborn } else { HeadState::Unavailable };
        }
    };
    let commit_oid = match peel_to_commit_oid(repo, &head_oid) {
        Ok(c) => c,
        Err(e) => return HeadState::Invalid(e.message),
    };
    match repo.read_object_oid(&commit_oid) {
        Ok((ObjKind::Commit, raw)) => match crate::chain::parse_commit_links_oid(raw, repo.object_format) {
            Ok((p, records)) => HeadState::Commit { oid: commit_oid, carrying: is_carrying_commit(&p, &records) },
            Err(e) => HeadState::Invalid(format!("{} (unreadable: {})", &commit_oid.to_hex()[..7], e.message)),
        },
        Ok((kind, _)) => HeadState::Invalid(format!("{} (expected commit, got {})", &commit_oid.to_hex()[..7], kind.as_str())),
        Err(e) => HeadState::Invalid(format!("{} (unreadable: {})", &commit_oid.to_hex()[..7], e.message)),
    }
}

fn format_optional_file<T>(path: &Path, parse: impl FnOnce(&Path) -> Result<T, String>, fmt_ok: impl FnOnce(T) -> String) -> String {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => "none".to_owned(),
        Err(e) => format!("{} (invalid: {e})", path.display()),
        Ok(_) => match parse(path) {
            Ok(v) => format!("{} ({})", path.display(), fmt_ok(v)),
            Err(e) => format!("{} (invalid: {e})", path.display()),
        },
    }
}

/// Single parsed snapshot of `hook.bolt-*` config shared by `status`, `status --json`,
/// `doctor`, and `doctor --json` so text and machine reports can never disagree.
struct HookInventory {
    commands: BTreeMap<&'static str, Vec<(String, String)>>,
    onboarding: (&'static str, Option<&'static str>),
}

impl HookInventory {
    fn read(git: &Path, native: bool) -> Result<Self, String> {
        let output = scrubbed_git_cmd(git, None)
            .args(["config", "--null", "--show-scope", "--get-regexp", r"^hook\.bolt-"])
            .output()
            .map_err(|e| format!("read hook configuration: {e}"))?;
        if output.status.code() == Some(1) && output.stdout.is_empty() {
            return Ok(Self { commands: BTreeMap::new(), onboarding: ("off", None) });
        }
        if !output.status.success() {
            return Err("could not read Git hook configuration".into());
        }
        let mut commands: BTreeMap<&'static str, Vec<(String, String)>> = BTreeMap::new();
        let Ok(raw) = std::str::from_utf8(&output.stdout) else {
            return Ok(Self { commands, onboarding: ("review", None) });
        };
        if raw.ends_with('\0') {
            let mut fields = raw.split_terminator('\0');
            while let Some(scope) = fields.next() {
                if let Some((key, value)) = fields.next().and_then(|pair| pair.split_once('\n')) {
                    if let Some(&event) = HOOK_EVENTS.iter().find(|&&e| key == format!("hook.bolt-{e}.command")) {
                        commands.entry(event).or_default().push((scope.to_owned(), value.to_owned()));
                    }
                }
            }
        }
        let onboarding = if native { classify_onboarding_config(raw, &current_exe_str()?) } else { ("review", None) };
        Ok(Self { commands, onboarding })
    }
}

fn classify_onboarding_config(raw: &str, exe: &str) -> (&'static str, Option<&'static str>) {
    let review = ("review", None);
    if !raw.ends_with('\0') {
        return review;
    }
    let mut fields = raw.split_terminator('\0');
    let mut scope = None;
    let mut config = BTreeMap::new();
    while let Some(s) = fields.next() {
        let current = match s {
            "global" => "global",
            "local" => "local",
            _ => return review,
        };
        if scope.is_some_and(|previous| previous != current) {
            return review;
        }
        scope = Some(current);
        let Some((key, value)) = fields.next().and_then(|raw| raw.split_once('\n')) else { return review };
        if config.insert(key, value).is_some() {
            return review;
        }
    }
    let mut events = vec![];
    for event in HOOK_EVENTS {
        let command = config.remove(format!("hook.bolt-{event}.command").as_str());
        let binding = config.remove(format!("hook.bolt-{event}.event").as_str());
        if command.is_none() && binding.is_none() {
            continue;
        }
        let expected = hook_command(exe, event, scope == Some("global"));
        if binding != Some(event) || command != Some(expected.as_str()) {
            return review;
        }
        events.push(event);
    }
    if !config.is_empty() {
        return review;
    }
    match HookMode::classify(&events) {
        Some(HookMode::ReadOnly) => ("verify", scope),
        Some(HookMode::StampCommits) => ("stamp", scope),
        _ => review,
    }
}

/// Machine-readable onboarding status. No hook commands, paths, OIDs or URLs.
/// A carrying HEAD describes header presence only, never an integrity verdict.
pub fn status_report_json() -> Result<String, String> {
    let git = resolve_real_git()?;
    let native = supports_native_config_hooks(&git);
    let (mode, scope) = HookInventory::read(&git, native)?.onboarding;
    let scope = scope.map_or_else(|| "null".to_owned(), json_escape);
    let repository = if let Ok(mut repo) = GitRepo::open(None) {
        let head = match inspect_head_state(&mut repo) {
            HeadState::Unborn => "unborn",
            HeadState::Unavailable => "unavailable",
            HeadState::Invalid(_) => "invalid",
            HeadState::Commit { carrying: true, .. } => "carrying",
            HeadState::Commit { carrying: false, .. } => "plain",
        };
        let notebook = bolt_notebook_enabled(&repo)?;
        let shallow = repo.has_shallow_grafts();
        let format = json_escape(repo.object_format.as_str());
        format!(r#"{{"head":"{head}","object_format":{format},"shallow":{shallow},"notebook":{notebook}}}"#)
    } else {
        "null".into()
    };
    let version = json_escape(env!("CARGO_PKG_VERSION"));
    Ok(format!(
        r#"{{"schema_version":1,"command":"status","version":{version},"native_hooks":{native},"hook_mode":"{mode}","scope":{scope},"repository":{repository}}}"#
    ))
}

/// Concise 5-line status summary for `git bolt status`.
pub fn status_report() -> Result<String, String> {
    let real_git = resolve_real_git()?;
    let native = supports_native_config_hooks(&real_git);
    let inv = HookInventory::read(&real_git, native)?;
    let configured: Vec<&str> = HOOK_EVENTS.iter().copied().filter(|e| inv.commands.contains_key(e)).collect();
    let mut opened_repo = GitRepo::open(None).ok();
    let nb_enabled = opened_repo.as_ref().and_then(|r| bolt_notebook_enabled(r).ok());
    let hooks_line = match inv.onboarding.0 {
        "off" => "none (zero-hook mode; run `git bolt enable` for automatic fetch verification)".to_owned(),
        "verify" => match nb_enabled {
            Some(false) => "read-only (reference-transaction; local notebook disabled; commits untouched)".to_owned(),
            _ => "read-only (reference-transaction + local notebook; commits untouched)".to_owned(),
        },
        "stamp" => "stamp-commits (all 4 hooks active)".to_owned(),
        _ if HookMode::classify(&configured).is_none() => format!("partial ({}; run `git bolt doctor`)", configured.join(", ")),
        _ => "review (incomplete bindings, mixed scope, or edited hook commands; run `git bolt doctor`)".to_owned(),
    };

    let nb_line = if env_flag_enabled("GIT_BOLT_NO_NOTEBOOK") {
        "disabled (GIT_BOLT_NO_NOTEBOOK=1)".to_owned()
    } else {
        let nb_path = Notebook::default_path()?;
        match Notebook::count_entries_at(&nb_path) {
            Ok(n) => format!("{} ({n} entries)", nb_path.display()),
            Err(e) => format!("{} (invalid: {e})", nb_path.display()),
        }
    };

    let root = opened_repo.as_ref().and_then(|r| r.work_tree()).unwrap_or_else(|| Path::new(".").to_path_buf());
    let policy_line = format_optional_file(
        &root.join(crate::pins::DEFAULT_POLICY_REL),
        |p| crate::pins::parse_policy_file(p, "repo"),
        |p| {
            format!(
                "{} signed-tag, {} pin; unlisted={}",
                p.signed_tags.len(),
                p.required_pins.len(),
                match p.unlisted {
                    crate::pins::UnlistedPolicy::Error => "error",
                    crate::pins::UnlistedPolicy::Ignore => "ignore",
                }
            )
        },
    );
    let lock_line = format_optional_file(&root.join(crate::pins::DEFAULT_LOCKFILE_REL), crate::pins::parse_lockfile, |m| format!("{} entries", m.len()));

    let repo_line = if let Some(ref mut repo) = opened_repo {
        let fmt = repo.object_format.as_str();
        let head_desc = match inspect_head_state(repo) {
            HeadState::Unborn => "unborn HEAD".to_owned(),
            HeadState::Unavailable => "HEAD unavailable".to_owned(),
            HeadState::Commit { oid, carrying } => {
                format!("HEAD {} ({})", &oid.to_hex()[..7], if carrying { "carrying" } else { "plain" })
            }
            HeadState::Invalid(e) => format!("HEAD invalid ({e})"),
        };
        format!("{fmt}, {head_desc}")
    } else {
        "not inside a Git repository".to_owned()
    };

    Ok(format!("hooks:    {hooks_line}\nnotebook: {nb_line}\npolicy:   {policy_line}\npins:     {lock_line}\nrepo:     {repo_line}"))
}

#[cfg(test)]
mod onboarding_tests {
    use super::*;

    #[test]
    fn classify_hook_records_requires_complete_pairs_in_one_scope() {
        let exe = "/opt/Example Tools/git-bolt";
        let event = "reference-transaction";
        let binding = format!("local\0hook.bolt-{event}.event\n{event}\0");
        let command = format!("local\0hook.bolt-{event}.command\n{}\0", hook_command(exe, event, false));
        let valid = format!("{binding}{command}");
        let review = ("review", None);
        assert_eq!(classify_onboarding_config(&valid, exe), ("verify", Some("local")));
        assert_eq!(classify_onboarding_config(valid.trim_end_matches('\0'), exe), review);
        assert_eq!(classify_onboarding_config(&binding, exe), review);
        assert_eq!(classify_onboarding_config(&command, exe), review);
        assert_eq!(classify_onboarding_config(&format!("{valid}{binding}"), exe), review);
        let mixed = format!("{}{command}", binding.replacen("local", "global", 1));
        assert_eq!(classify_onboarding_config(&mixed, exe), review);
        assert_eq!(classify_onboarding_config(&valid, "/another/git-bolt"), review);
    }
}

#[cfg(test)]
mod audit_harden_tests {
    use super::*;

    #[test]
    fn extract_hook_exe_path_parses_quoted_and_legacy_commands() {
        let cmd = hook_command("/opt/my 'dir'/git-bolt", "post-commit", true);
        assert_eq!(extract_hook_exe_path(&cmd).as_deref(), Some("/opt/my 'dir'/git-bolt"));
        assert_eq!(extract_hook_exe_path("'/usr/local/bin/git-bolt' __hook-post-commit").as_deref(), Some("/usr/local/bin/git-bolt"));
        assert_eq!(extract_hook_exe_path("exec /usr/local/bin/git-bolt __hook-post-commit").as_deref(), Some("/usr/local/bin/git-bolt"));
    }
}

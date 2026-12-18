//! Read-only GitHub Actions & `.bolt/pins.lock` BLAKE3 pin verification
//! (`git bolt verify pins` & `git bolt lock`).
//!
//! - Workflow YAML files are strictly read-only (zero inline `# blake3:` comments,
//!   keeping Dependabot bumps clean).
//! - Default verification uses `--depth=1` `Bolt-Tree` (`b3_tree`) with `git ls-remote --tags`
//!   tag discovery in ephemeral temp repos (zero 281 MB clones, zero `--cache-dir` surface).
//! - Supports clean `.bolt/policy` (human) + `.bolt/pins.lock` (machine) separation and
//!   additive `--personal` policy overlays (`.git/bolt/policy` + `~/.config/git-bolt/policy`).

pub mod policy;

use crate::anchor::{AnchorDigestMode, verify_signed_anchor_tag_for_commit_typed};
use crate::canonical::{B3Digest, ContextKeys, sanitize_for_tty, sanitize_multiline_stderr};
use crate::chain::{ChainError, ChainErrorKind, compute_commit_tree_digest_oid, parse_commit_oid, peel_to_commit_oid, verify_commit_chain_oid};
use crate::error::BoltError;
use crate::evidence;
use crate::git::{GitOid, GitRepo, ObjKind, ObjectFormat, TempDirGuard, resolve_real_git, scrubbed_git_cmd};
use crate::hex::to_hex;
use crate::notebook::{FileLock, atomic_write_new_file, refuse_symlink};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Output;

pub use policy::{
    DEFAULT_LOCKFILE_REL, DEFAULT_POLICY_REL, LOCKFILE_HEADER, LockEntry, POLICY_HEADER, PinScope, PolicyLayer, UnlistedPolicy, WorkflowPin,
    collect_workflow_files, default_user_policy_path, is_valid_repo_segment, normalize_repo_key, parse_lockfile, parse_policy_file, parse_workflow_file,
    parse_workflow_uses_line, validate_remote_spec,
};

/// Default GitHub base URL used to turn `owner/repo` slugs into clone URLs.
pub const DEFAULT_GITHUB_BASE: &str = "https://github.com";

/// Distinct error classification so CI/users immediately separate routine Dependabot
/// bumps (`PolicyOrMissing`, exit code 1) from cryptographic attacks (`Collision`, exit code 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinFailureKind {
    PolicyOrMissing,
    StatedDigest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinError {
    pub kind: PinFailureKind,
    pub message: String,
}

impl PinError {
    pub fn policy(msg: impl Into<String>) -> Self {
        Self { kind: PinFailureKind::PolicyOrMissing, message: msg.into() }
    }

    pub fn stated_digest(msg: impl Into<String>) -> Self {
        Self { kind: PinFailureKind::StatedDigest, message: msg.into() }
    }
}

impl std::fmt::Display for PinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Runtime options for [`verify_pins`] and [`lock_pins`].
#[derive(Clone, Debug)]
pub struct PinOptions {
    pub github_base: String,
    pub remote_map: BTreeMap<String, String>,
    pub allow_custom_remotes: bool,
    /// Force full-history `Bolt-Commit` verification on every pin (overrides `tree` scope).
    pub full_history: bool,
    /// Explicit CLI override for `unlisted` policy (`None` = use additive policy layers).
    pub unlisted_override: Option<UnlistedPolicy>,
}

impl Default for PinOptions {
    fn default() -> Self {
        Self {
            github_base: DEFAULT_GITHUB_BASE.to_owned(),
            remote_map: BTreeMap::new(),
            allow_custom_remotes: false,
            full_history: false,
            unlisted_override: None,
        }
    }
}

impl PinOptions {
    fn effective_unlisted(&self, layers: &[PolicyLayer]) -> UnlistedPolicy {
        self.unlisted_override.unwrap_or_else(|| {
            if layers.is_empty() || layers.iter().any(|l| l.unlisted == UnlistedPolicy::Error) { UnlistedPolicy::Error } else { UnlistedPolicy::Ignore }
        })
    }
}

/// Summary returned by a clean [`verify_pins`] run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinVerifyReport {
    pub files_scanned: usize,
    pub pins_verified: usize,
    pub pins_skipped_unlisted: usize,
    pub unique_commits_checked: usize,
    pub verified_lines: Vec<String>,
}

#[derive(Clone, Debug)]
struct FetchedPin {
    commit_oid: GitOid,
    digest: B3Digest,
    commit_raw: Option<Vec<u8>>,
    tree_raw: Option<(GitOid, Vec<u8>)>,
    /// `Some(Ok(tag_label))` / `Some(Err(pin_err))` when signed-tag verification ran.
    tag_status: Option<Result<String, PinError>>,
}

struct PinFetchCache {
    map: HashMap<(String, GitOid, PinScope), Result<FetchedPin, PinError>>,
    capture_raw: bool,
}

const MAX_PIN_FETCH_THREADS: usize = 6;

impl PinFetchCache {
    fn new(capture_raw: bool) -> Self {
        Self { map: HashMap::new(), capture_raw }
    }

    /// Prefetch distinct `(url, oid, scope)` targets in parallel (bounded to 6 worker threads)
    /// while preserving 100% deterministic per-task evaluation and collision precedence.
    fn prefetch(&mut self, requests: Vec<(String, GitOid, PinScope, bool)>) {
        let mut merged: BTreeMap<(String, GitOid, PinScope), bool> = BTreeMap::new();
        for (url, oid, scope, need_signed_tag) in requests {
            let entry = merged.entry((url, oid, scope)).or_insert(false);
            *entry |= need_signed_tag;
        }
        let queue: Vec<((String, GitOid, PinScope), bool)> = merged
            .into_iter()
            .filter(|(k, need_signed)| match self.map.get(k) {
                Some(Ok(hit)) => *need_signed && hit.tag_status.is_none(),
                Some(Err(_)) => false,
                None => true,
            })
            .collect();
        if queue.len() <= 1 {
            return;
        }
        let capture_raw = self.capture_raw;
        let workers = queue.len().min(MAX_PIN_FETCH_THREADS);
        let work = std::sync::Mutex::new(std::collections::VecDeque::from(queue));
        let results: std::sync::Mutex<Vec<((String, GitOid, PinScope), Result<FetchedPin, PinError>)>> = std::sync::Mutex::new(Vec::new());
        std::thread::scope(|s| {
            for _ in 0..workers {
                let work = &work;
                let results = &results;
                s.spawn(move || {
                    loop {
                        let next = work.lock().ok().and_then(|mut q| q.pop_front());
                        let Some(((url, oid, scope), need_signed)) = next else {
                            break;
                        };
                        let res = fetch_and_compute(&url, oid, scope, need_signed, capture_raw);
                        if let Ok(mut out) = results.lock() {
                            out.push(((url, oid, scope), res));
                        }
                    }
                });
            }
        });
        if let Ok(done) = results.into_inner() {
            for (k, v) in done {
                self.map.insert(k, v);
            }
        }
    }

    fn get_or_fetch(&mut self, url: &str, oid: GitOid, scope: PinScope, need_signed_tag: bool) -> Result<&FetchedPin, PinError> {
        let key = (url.to_owned(), oid, scope);
        let need_fetch = match self.map.get(&key) {
            Some(Ok(hit)) => need_signed_tag && hit.tag_status.is_none(),
            Some(Err(_)) => false,
            None => true,
        };
        if need_fetch {
            let fetched = fetch_and_compute(url, oid, scope, need_signed_tag, self.capture_raw);
            self.map.insert(key.clone(), fetched);
        }
        match self.map.get(&key).expect("just inserted or verified present") {
            Ok(hit) => Ok(hit),
            Err(e) => Err(e.clone()),
        }
    }

    fn unique_commits(&self) -> usize {
        self.map.iter().filter_map(|((u, _, _), v)| v.as_ref().ok().map(|hit| (u.as_str(), hit.commit_oid))).collect::<BTreeSet<_>>().len()
    }
}

fn resolve_remote_url(repo: &str, opts: &PinOptions) -> Result<String, String> {
    let norm = normalize_repo_key(repo);
    if let Some((_, mapped)) = opts.remote_map.iter().find(|(k, _)| normalize_repo_key(k) == norm) {
        return Ok(mapped.clone());
    }
    validate_remote_spec(repo, opts.allow_custom_remotes)?;
    if repo.contains("://") {
        return Ok(repo.to_owned());
    }
    let base = opts.github_base.trim_end_matches('/');
    Ok(format!("{base}/{norm}.git"))
}

fn run_temp_git<I, S>(real_git: &Path, dir: &Path, args: I, ctx: &str) -> Result<Output, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    scrubbed_git_cmd(real_git, None).current_dir(dir).env("GIT_TERMINAL_PROMPT", "0").args(args).output().map_err(|e| format!("{ctx}: {e}"))
}

fn ensure_git_ok(out: &Output, ctx: &str) -> Result<(), String> {
    if !out.status.success() {
        return Err(format!("{ctx} failed: {}", sanitize_multiline_stderr(&String::from_utf8_lossy(&out.stderr))));
    }
    Ok(())
}

fn init_bare_temp(real_git: &Path, dir: &Path, fmt: ObjectFormat) -> Result<(), String> {
    let args: &[&str] = match fmt {
        ObjectFormat::Sha1 => &["init", "--bare", "--object-format=sha1", "--quiet"],
        ObjectFormat::Sha256 => &["init", "--bare", "--object-format=sha256", "--quiet"],
    };
    let out = run_temp_git(real_git, dir, args, "git init --bare")?;
    ensure_git_ok(&out, "git init --bare")
}

fn is_safe_remote_refname(refname: &str) -> bool {
    !refname.is_empty()
        && !refname.starts_with('-')
        && !refname.contains("..")
        && !refname.contains('*')
        && !refname.contains(':')
        && !refname.contains("@{")
        && !refname.ends_with('/')
        && !refname.ends_with('.')
        && !refname.ends_with(".lock")
        && !refname.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b'?' | b'[' | b'\\'))
}

/// Redact any embedded `userinfo@` credentials from a remote URL before printing in logs/errors.
fn redact_url_for_tty(url: &str) -> String {
    let redacted = if let Some(scheme_end) = url.find("://") {
        let rest = &url[scheme_end + 3..];
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if let Some(at_pos) = rest[..auth_end].rfind('@') { format!("{}***@{}", &url[..scheme_end + 3], &rest[at_pos + 1..]) } else { url.to_owned() }
    } else {
        url.to_owned()
    };
    sanitize_for_tty(&redacted)
}

/// Query `git ls-remote [--tags]` to find safe remote ref(s) pointing to `oid_hex`.
fn ls_remote_matching_refs(real_git: &Path, dir: &Path, remote_url: &str, oid_hex: &str, tags_only: bool) -> Result<Vec<String>, String> {
    let mut args = vec!["ls-remote"];
    if tags_only {
        args.push("--tags");
    }
    args.extend(["--", remote_url]);
    let ctx = format!("git ls-remote {}", redact_url_for_tty(remote_url));
    let out = run_temp_git(real_git, dir, &args, &ctx)?;
    ensure_git_ok(&out, &ctx)?;
    let mut refs = BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some((sha, refname)) = line.split_once('\t') else {
            continue;
        };
        if sha != oid_hex {
            continue;
        }
        let clean = refname.strip_suffix("^{}").unwrap_or(refname);
        let allowed = clean.starts_with("refs/tags/") || (!tags_only && clean.starts_with("refs/heads/"));
        if allowed && is_safe_remote_refname(clean) {
            refs.insert(clean.to_owned());
        }
    }
    Ok(refs.into_iter().collect())
}

fn run_temp_fetch(real_git: &Path, dir: &Path, remote_url: &str, shallow: bool, force: bool, refspecs: &[String]) -> Result<Output, String> {
    let mut args: Vec<&str> = vec!["fetch", "--no-tags", "--quiet"];
    if force {
        args.push("--force");
    }
    if shallow {
        args.push("--depth=1");
    }
    args.extend(["--", remote_url]);
    args.extend(refspecs.iter().map(String::as_str));
    run_temp_git(real_git, dir, &args, &format!("git fetch {}", redact_url_for_tty(remote_url)))
}

fn map_chain_err(safe_url: &str, oid_hex: &str, e: ChainError) -> PinError {
    let msg = format!("remote {safe_url}@{oid_hex}: {}", e.message);
    if e.kind == ChainErrorKind::Mismatch { PinError::stated_digest(msg) } else { PinError::policy(msg) }
}

fn fetch_and_compute(remote_url: &str, oid: GitOid, scope: PinScope, need_signed_tag: bool, capture_commit_raw: bool) -> Result<FetchedPin, PinError> {
    let real_git = resolve_real_git().map_err(PinError::policy)?;
    let tmp = TempDirGuard::create("pins-fetch").map_err(PinError::policy)?;
    init_bare_temp(&real_git, tmp.path(), oid.format()).map_err(PinError::policy)?;
    let oid_hex = oid.to_hex();
    let safe_url = redact_url_for_tty(remote_url);
    let shallow = scope == PinScope::Tree;

    if need_signed_tag {
        let tag_refs = ls_remote_matching_refs(&real_git, tmp.path(), remote_url, &oid_hex, true).map_err(PinError::policy)?;
        if !tag_refs.is_empty() {
            let specs: Vec<String> = tag_refs.iter().map(|tr| format!("+{tr}:{tr}")).collect();
            let out = run_temp_fetch(&real_git, tmp.path(), remote_url, shallow, false, &specs).map_err(PinError::policy)?;
            ensure_git_ok(&out, &format!("git fetch tags {safe_url} ({oid_hex})")).map_err(PinError::policy)?;
        }
    }

    let has_oid = run_temp_git(&real_git, tmp.path(), ["cat-file", "-e", &format!("{oid_hex}^{{commit}}")], "git cat-file").is_ok_and(|o| o.status.success());
    if !has_oid {
        let direct = run_temp_fetch(&real_git, tmp.path(), remote_url, shallow, false, std::slice::from_ref(&oid_hex)).map_err(PinError::policy)?;
        if !direct.status.success() {
            let fb_specs =
                if let Some(matched) = ls_remote_matching_refs(&real_git, tmp.path(), remote_url, &oid_hex, false).ok().and_then(|v| v.into_iter().next()) {
                    vec![format!("+{matched}:refs/bolt-tmp/target")]
                } else {
                    vec!["refs/heads/*:refs/bolt-tmp/heads/*".into(), "refs/tags/*:refs/bolt-tmp/tags/*".into()]
                };
            let fb = run_temp_fetch(&real_git, tmp.path(), remote_url, shallow, true, &fb_specs).map_err(PinError::policy)?;
            ensure_git_ok(&fb, &format!("git fetch {safe_url} ({oid_hex})")).map_err(PinError::policy)?;
        }
    }

    let mut repo = GitRepo::open(Some(tmp.path())).map_err(PinError::policy)?;
    let commit_oid = peel_to_commit_oid(&mut repo, &oid).map_err(|e| map_chain_err(&safe_url, &oid_hex, e))?;
    let ctx = ContextKeys::new();

    let (digest, anchor_mode) = match scope {
        PinScope::Tree => {
            let td = compute_commit_tree_digest_oid(&mut repo, &ctx, &commit_oid).map_err(|e| map_chain_err(&safe_url, &oid_hex, e))?;
            (td, AnchorDigestMode::Tree(td))
        }
        PinScope::Commit => {
            let rep = verify_commit_chain_oid(&mut repo, &ctx, &commit_oid, None, false, true).map_err(|e| map_chain_err(&safe_url, &oid_hex, e))?;
            let cd = rep.digest.ok_or_else(|| PinError::policy(format!("remote {safe_url}@{oid_hex}: missing computed BLAKE3 commit digest")))?;
            (cd, AnchorDigestMode::Commit(cd))
        }
    };

    let commit_raw = if capture_commit_raw { repo.read_object_oid(&commit_oid).ok().map(|(_, raw)| raw) } else { None };
    let tree_raw = if capture_commit_raw && scope == PinScope::Tree {
        commit_raw
            .as_ref()
            .and_then(|raw| parse_commit_oid(raw.clone(), repo.object_format).ok())
            .and_then(|parsed| repo.read_object_oid(&parsed.tree).ok().map(|(_, raw)| (parsed.tree, raw)))
    } else {
        None
    };
    let tag_status = need_signed_tag.then(|| {
        verify_signed_anchor_tag_for_commit_typed(&mut repo, &commit_oid, anchor_mode)
            .map_err(|err| if err.is_disagreement() { PinError::stated_digest(err.message) } else { PinError::policy(err.message) })
    });
    Ok(FetchedPin { commit_oid, digest, commit_raw, tree_raw, tag_status })
}

fn capture_pin_evidence(evidence_ctx: Option<(&Path, bool)>, hit: &FetchedPin, upgraded: &mut Vec<BoltError>) -> Option<String> {
    let (ev_dir, read_only) = evidence_ctx?;
    let real_git = match resolve_real_git() {
        Ok(g) => g,
        Err(e) => return Some(format!("evidence NOT saved for {}: {e}", hit.commit_oid.to_hex())),
    };
    let mut notes = Vec::new();
    match hit.commit_raw.as_deref() {
        Some(raw) => match evidence::capture_raw_object_bytes(ev_dir, &real_git, hit.commit_oid, ObjKind::Commit, raw, read_only) {
            Ok(note) => notes.push(note),
            Err(b) => upgraded.push(b),
        },
        None => notes.push(format!("evidence NOT saved for {}: raw commit bytes unavailable", hit.commit_oid.to_hex())),
    }
    if let Some((tree_oid, tree_bytes)) = hit.tree_raw.as_ref() {
        match evidence::capture_raw_object_bytes(ev_dir, &real_git, *tree_oid, ObjKind::Tree, tree_bytes, read_only) {
            Ok(note) => notes.push(note),
            Err(b) => upgraded.push(b),
        }
    }
    if notes.is_empty() { None } else { Some(notes.join("\n")) }
}

enum PinRunErr {
    Pin(PinError),
    Upgraded(BoltError),
}

impl From<PinError> for PinRunErr {
    fn from(e: PinError) -> Self {
        Self::Pin(e)
    }
}

impl PinRunErr {
    fn into_pin_without_evidence(self) -> PinError {
        match self {
            Self::Pin(e) => e,
            Self::Upgraded(_) => unreachable!("evidence_ctx is None in legacy verify_pins/lock_pins"),
        }
    }

    fn into_bolt(self) -> BoltError {
        match self {
            Self::Pin(e) => BoltError::from(e),
            Self::Upgraded(b) => b,
        }
    }
}

/// Single-pass resolved policy summary shared identically by `verify_pins` and `lock_pins`.
/// Each layer is evaluated independently and combined by conjunction (AND), so an additive
/// `--personal` layer declaring `signed-tag` can only tighten requirements and can never waive
/// a repo layer's lockfile requirement (`SPEC.md §6.3`).
struct RepoPolicy {
    signed_layers: Vec<String>,
    has_required_pin: bool,
    needs_lock: bool,
    scope: PinScope,
}

impl RepoPolicy {
    fn resolve(repo: &str, layers: &[PolicyLayer], full_history: bool) -> Self {
        let mut signed_layers = Vec::new();
        let mut has_required_pin = false;
        let mut needs_lock = layers.is_empty();
        let mut scope = if full_history { PinScope::Commit } else { PinScope::Tree };
        for layer in layers {
            let has_signed = layer.signed_tags.get(repo).copied();
            let has_pin = layer.required_pins.get(repo).copied();
            if let Some(sc) = has_signed {
                signed_layers.push(layer.label.clone());
                scope = scope.max(sc);
            }
            if let Some(sc) = has_pin {
                has_required_pin = true;
                scope = scope.max(sc);
            }
            let layer_requires_lock = has_pin.is_some() || (has_signed.is_none() && layer.unlisted == UnlistedPolicy::Error);
            needs_lock |= layer_requires_lock;
        }
        Self { signed_layers, has_required_pin, needs_lock, scope }
    }

    fn is_governed(&self) -> bool {
        !self.signed_layers.is_empty() || self.has_required_pin
    }

    fn is_signed_only(&self) -> bool {
        !self.signed_layers.is_empty() && !self.needs_lock
    }

    fn needs_lock(&self) -> bool {
        self.needs_lock
    }
}

#[derive(Default)]
struct ErrorCollector {
    stated: BTreeMap<(String, GitOid), (Vec<String>, String)>,
    other: BTreeMap<(String, GitOid), (Vec<String>, String)>,
    pre: BTreeMap<(String, String), (Vec<String>, String)>,
}

impl ErrorCollector {
    fn push_pre(&mut self, repo: &str, ref_key: String, loc: String, msg: String) {
        self.pre.entry((repo.to_owned(), ref_key)).or_insert_with(|| (Vec::new(), msg)).0.push(loc);
    }

    fn push_verify(&mut self, repo: &str, oid: GitOid, loc: String, err: PinError) {
        let map = if err.kind == PinFailureKind::StatedDigest { &mut self.stated } else { &mut self.other };
        map.entry((repo.to_owned(), oid)).or_insert_with(|| (Vec::new(), err.message)).0.push(loc);
    }

    /// One error for the run. Where a stated digest disagrees with the bytes, those lines
    /// come first and every policy or missing-pin line is marked `also: `, as
    /// `BoltError::join` does: no line stands under a first line that is not its own.
    fn finish(self) -> Result<(), PinError> {
        let line = |(locs, msg): (Vec<String>, String)| format!("{}: {msg}", locs.join(", "));
        let mut stated: Vec<String> = self.stated.into_values().map(line).collect();
        let other: Vec<String> = self.other.into_values().chain(self.pre.into_values()).map(line).collect();
        if stated.is_empty() {
            return if other.is_empty() { Ok(()) } else { Err(PinError::policy(other.join("\n"))) };
        }
        stated.extend(other.into_iter().map(|l| format!("also: {l}")));
        Err(PinError::stated_digest(stated.join("\n")))
    }
}

/// Evaluate all workflow `uses:` pins and standalone lockfile entries against one or more
/// additive [`PolicyLayer`]s (repo `.bolt/policy`, plus optional `.git/bolt/policy` and
/// `~/.config/git-bolt/policy` when `--personal` is enabled).
pub fn verify_pins(
    workflow_files: &[PathBuf],
    layers: &[PolicyLayer],
    lock_entries: &BTreeMap<(String, GitOid), LockEntry>,
    opts: &PinOptions,
) -> Result<PinVerifyReport, PinError> {
    verify_pins_inner(workflow_files, layers, lock_entries, opts, None).map_err(PinRunErr::into_pin_without_evidence)
}

/// CLI-facing [`verify_pins`] taking an optional `(evidence_dir, read_only)` context and
/// returning [`BoltError`] so a proved collision exits 4 directly without ever downgrading.
pub fn verify_pins_bolt(
    workflow_files: &[PathBuf],
    layers: &[PolicyLayer],
    lock_entries: &BTreeMap<(String, GitOid), LockEntry>,
    opts: &PinOptions,
    evidence_ctx: Option<(&Path, bool)>,
) -> Result<PinVerifyReport, BoltError> {
    verify_pins_inner(workflow_files, layers, lock_entries, opts, evidence_ctx).map_err(PinRunErr::into_bolt)
}

fn verify_pins_inner(
    workflow_files: &[PathBuf],
    layers: &[PolicyLayer],
    lock_entries: &BTreeMap<(String, GitOid), LockEntry>,
    opts: &PinOptions,
    evidence_ctx: Option<(&Path, bool)>,
) -> Result<PinVerifyReport, PinRunErr> {
    let mut wf_pins = Vec::new();
    for wf in workflow_files {
        wf_pins.extend(parse_workflow_file(wf).map_err(PinError::policy)?);
    }

    let effective_unlisted = opts.effective_unlisted(layers);

    let mut errors = ErrorCollector::default();
    let mut skipped_unlisted = 0usize;

    struct CheckTask {
        loc: String,
        repo: String,
        url: String,
        oid: GitOid,
        scope: PinScope,
        expected_lock: Option<LockEntry>,
        signed_layers: Vec<String>,
    }
    let mut tasks: Vec<CheckTask> = Vec::new();
    let mut seen_lock_keys: BTreeSet<(String, GitOid)> = BTreeSet::new();

    for pin in &wf_pins {
        let loc = format!("{}:{}", pin.source.display(), pin.line_no);
        let policy = RepoPolicy::resolve(&pin.repo, layers, opts.full_history);

        let Some(oid) = pin.git_oid else {
            if policy.is_governed() || effective_unlisted == UnlistedPolicy::Error {
                let msg = format!("UNPINNED REF: `{}@{}` must pin a full 40/64-hex commit SHA", pin.repo, sanitize_for_tty(&pin.git_ref));
                errors.push_pre(&pin.repo, pin.git_ref.clone(), loc, msg);
            } else {
                skipped_unlisted += 1;
            }
            continue;
        };

        let lock_hit = lock_entries.get(&(pin.repo.clone(), oid)).copied();
        let req_scope = lock_hit.map_or(policy.scope, |le| {
            seen_lock_keys.insert((pin.repo.clone(), oid));
            policy.scope.max(le.scope)
        });

        if !policy.is_governed() && lock_hit.is_none() {
            if effective_unlisted == UnlistedPolicy::Ignore {
                skipped_unlisted += 1;
                continue;
            }
            let msg = format!(
                "UNLISTED / MISSING PIN: no `.bolt/policy` signed-tag rule or `.bolt/pins.lock` entry for `{}@{}` (run `git bolt lock` to pin, or add a `signed-tag` rule)",
                pin.repo,
                oid.to_hex()
            );
            errors.push_pre(&pin.repo, oid.to_hex(), loc, msg);
            continue;
        }

        if policy.needs_lock() && lock_hit.is_none() {
            let msg = format!(
                "MISSING PIN: no recorded digest in `.bolt/pins.lock` for `{}@{}` (if this is a routine Dependabot bump, inspect the commit and run `git bolt lock`)",
                pin.repo,
                oid.to_hex()
            );
            errors.push_pre(&pin.repo, oid.to_hex(), loc, msg);
            continue;
        }
        if let Some(le) = lock_hit {
            if req_scope == PinScope::Commit && le.scope == PinScope::Tree && policy.needs_lock() {
                let msg = format!(
                    "MISSING PIN: policy requires full-history `commit` pin for `{}@{}` but `.bolt/pins.lock` only holds a `tree` pin (run `git bolt lock`)",
                    pin.repo,
                    oid.to_hex()
                );
                errors.push_pre(&pin.repo, oid.to_hex(), loc, msg);
                continue;
            }
        }

        let url = resolve_remote_url(&pin.repo, opts).map_err(PinError::policy)?;
        tasks.push(CheckTask { loc, repo: pin.repo.clone(), url, oid, scope: req_scope, expected_lock: lock_hit, signed_layers: policy.signed_layers });
    }

    // Standalone `.bolt/pins.lock` entries follow the exact same `RepoPolicy::resolve` rules.
    for ((repo, oid), entry) in lock_entries {
        if seen_lock_keys.contains(&(repo.clone(), *oid)) {
            continue;
        }
        let policy = RepoPolicy::resolve(repo, layers, opts.full_history);
        let req_scope = policy.scope.max(entry.scope);
        if req_scope == PinScope::Commit && entry.scope == PinScope::Tree && policy.needs_lock() {
            let msg = format!(
                "MISSING PIN: policy/`--full-history` requires full-history `commit` pin for standalone `{repo}@{}` but `.bolt/pins.lock` only holds a `tree` pin",
                oid.to_hex()
            );
            errors.push_pre(repo, oid.to_hex(), DEFAULT_LOCKFILE_REL.to_owned(), msg);
            continue;
        }
        let url = resolve_remote_url(repo, opts).map_err(PinError::policy)?;
        tasks.push(CheckTask {
            loc: DEFAULT_LOCKFILE_REL.to_owned(),
            repo: repo.clone(),
            url,
            oid: *oid,
            scope: req_scope,
            expected_lock: Some(*entry),
            signed_layers: policy.signed_layers,
        });
    }

    let mut computed = PinFetchCache::new(evidence_ctx.is_some());
    let prefetch_reqs: Vec<_> = tasks
        .iter()
        .flat_map(|t| {
            let need_signed = !t.signed_layers.is_empty();
            let mut v = Vec::new();
            if let Some(le) = t.expected_lock {
                v.push((t.url.clone(), t.oid, le.scope, need_signed && le.scope == t.scope));
            }
            if need_signed {
                v.push((t.url.clone(), t.oid, t.scope, true));
            }
            v
        })
        .collect();
    computed.prefetch(prefetch_reqs);
    let mut verified_lines: Vec<String> = Vec::new();
    let mut verified_logged: BTreeSet<(String, GitOid)> = BTreeSet::new();
    let mut verified = 0usize;
    let mut upgraded: Vec<BoltError> = Vec::new();

    for task in tasks {
        let res: Result<(Option<B3Digest>, Vec<String>), PinError> = (|| {
            let mut last_observed: Option<B3Digest> = None;
            let mut verified_via: Vec<String> = Vec::new();
            let need_signed = !task.signed_layers.is_empty();

            if let Some(lock_ent) = task.expected_lock {
                let lock_fetch = computed.get_or_fetch(&task.url, task.oid, lock_ent.scope, need_signed && lock_ent.scope == task.scope)?;
                last_observed = Some(lock_fetch.digest);
                if lock_fetch.digest != lock_ent.digest {
                    let mut msg = format!(
                        "`{}@{}` ({}): locked blake3:{}, fetched blake3:{}",
                        task.repo,
                        task.oid.to_hex(),
                        lock_ent.scope.as_str(),
                        to_hex(&lock_ent.digest),
                        to_hex(&lock_fetch.digest),
                    );
                    if let Some(note) = capture_pin_evidence(evidence_ctx, lock_fetch, &mut upgraded) {
                        msg = format!("{msg}\n{note}");
                    }
                    return Err(PinError::stated_digest(msg));
                }
                verified_via.push(format!("pins.lock ({})", lock_ent.scope.as_str()));
            }

            if !task.signed_layers.is_empty() {
                let fetched = computed.get_or_fetch(&task.url, task.oid, task.scope, true)?;
                last_observed = Some(fetched.digest);
                match fetched.tag_status.as_ref() {
                    Some(Ok(lbl)) => verified_via.push(format!("tag {lbl} [{}]", task.signed_layers.join("+"))),
                    Some(Err(e)) => {
                        let mut msg = format!(
                            "[{}] SIGNED TAG VERIFICATION FAILED on `{}@{}`: {}",
                            task.signed_layers.join("+"),
                            task.repo,
                            task.oid.to_hex(),
                            e.message
                        );
                        if e.kind == PinFailureKind::StatedDigest
                            && let Some(note) = capture_pin_evidence(evidence_ctx, fetched, &mut upgraded)
                        {
                            msg = format!("{msg}\n{note}");
                        }
                        return Err(PinError { kind: e.kind, message: msg });
                    }
                    None => {
                        return Err(PinError::policy(format!(
                            "[{}] SIGNED TAG VERIFICATION FAILED on `{}@{}`: no verified signed BLAKE3 anchor tag found",
                            task.signed_layers.join("+"),
                            task.repo,
                            task.oid.to_hex(),
                        )));
                    }
                }
            }
            Ok((last_observed, verified_via))
        })();

        match res {
            Err(err) => errors.push_verify(&task.repo, task.oid, task.loc, err),
            Ok((last_observed, verified_via)) => {
                verified += 1;
                if verified_logged.insert((task.repo.clone(), task.oid)) {
                    if let Some(obs) = last_observed {
                        let oid_hex = task.oid.to_hex();
                        let b3_hex = to_hex(&obs);
                        verified_lines.push(format!(
                            "  OK {}@{} <- {} [{}:blake3:{}...]",
                            task.repo,
                            &oid_hex[..12],
                            verified_via.join(" + "),
                            task.scope.as_str(),
                            &b3_hex[..12]
                        ));
                    }
                }
            }
        }
    }

    if !upgraded.is_empty() {
        if let Err(pin_err) = errors.finish() {
            upgraded.push(BoltError::from(pin_err));
        }
        return Err(PinRunErr::Upgraded(BoltError::join(upgraded)));
    }
    errors.finish()?;

    Ok(PinVerifyReport {
        files_scanned: workflow_files.len(),
        pins_verified: verified,
        pins_skipped_unlisted: skipped_unlisted,
        unique_commits_checked: computed.unique_commits(),
        verified_lines,
    })
}

/// Compute and atomically update `.bolt/pins.lock` for all non-signed-tag SHA-pinned
/// workflow `uses:` lines (never touching `.github/workflows/*.yml`).
///
/// - Preserves standalone lockfile entries for repositories not referenced by any scanned
///   workflow (and signed-only repos), adds newly referenced workflow SHAs, and prunes stale
///   SHAs of lock-governed workflow repos (Dependabot upgrades).
/// - Acquires an exclusive lock when writing, refuses symlinked `.bolt/` parent dirs, and
///   verifies existing entries at their recorded scope **even when scope changes** — refusing
///   to overwrite a differing digest (exit code `2`) or silently downgrade `commit` to `tree`.
pub fn lock_pins(
    workflow_files: &[PathBuf],
    layers: &[PolicyLayer],
    lockfile_path: &Path,
    check_only: bool,
    opts: &PinOptions,
) -> Result<(usize, usize, usize), PinError> {
    lock_pins_inner(workflow_files, layers, lockfile_path, check_only, opts, None).map_err(PinRunErr::into_pin_without_evidence)
}

/// CLI-facing [`lock_pins`] taking an optional `(evidence_dir, read_only)` context and
/// returning [`BoltError`] so a proved collision exits 4 directly without ever downgrading.
pub fn lock_pins_bolt(
    workflow_files: &[PathBuf],
    layers: &[PolicyLayer],
    lockfile_path: &Path,
    check_only: bool,
    opts: &PinOptions,
    evidence_ctx: Option<(&Path, bool)>,
) -> Result<(usize, usize, usize), BoltError> {
    lock_pins_inner(workflow_files, layers, lockfile_path, check_only, opts, evidence_ctx).map_err(PinRunErr::into_bolt)
}

fn lock_pins_inner(
    workflow_files: &[PathBuf],
    layers: &[PolicyLayer],
    lockfile_path: &Path,
    check_only: bool,
    opts: &PinOptions,
    evidence_ctx: Option<(&Path, bool)>,
) -> Result<(usize, usize, usize), PinRunErr> {
    let parent = lockfile_path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        refuse_symlink(dir).map_err(PinError::policy)?;
    }
    // Place the advisory lock inside `.git/` (when inside a repo) rather than in the tracked
    // `.bolt/` worktree directory so `git bolt lock` never leaves an untracked `.pins.lock.lock`.
    let _lock = if check_only {
        None
    } else {
        let lock_target = parent
            .and_then(|d| GitRepo::open(Some(d)).ok())
            .or_else(|| GitRepo::open(None).ok())
            .map_or_else(|| lockfile_path.to_path_buf(), |r| r.git_dir.join("bolt-pins-lock"));
        Some(FileLock::acquire(&lock_target).map_err(PinError::policy)?)
    };
    let existing = match fs::symlink_metadata(lockfile_path) {
        Ok(_) => parse_lockfile(lockfile_path).map_err(PinError::policy)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
        Err(e) => return Err(PinError::policy(format!("stat {}: {e}", lockfile_path.display())).into()),
    };

    let mut desired: BTreeMap<(String, GitOid), LockEntry> = BTreeMap::new();
    let mut workflow_repos: BTreeSet<String> = BTreeSet::new();
    let mut computed = PinFetchCache::new(evidence_ctx.is_some());
    let mut checked = 0usize;

    let effective_unlisted = opts.effective_unlisted(layers);
    let mut unpinned_errors = ErrorCollector::default();

    let mut lock_plan: Vec<(String, GitOid, PinScope, String)> = Vec::new();
    for wf in workflow_files {
        for pin in parse_workflow_file(wf).map_err(PinError::policy)? {
            let policy = RepoPolicy::resolve(&pin.repo, layers, opts.full_history);
            let Some(oid) = pin.git_oid else {
                if policy.is_governed() || effective_unlisted == UnlistedPolicy::Error {
                    let loc = format!("{}:{}", pin.source.display(), pin.line_no);
                    unpinned_errors.push_pre(
                        &pin.repo,
                        pin.git_ref.clone(),
                        loc,
                        format!(
                            "UNPINNED REF: `{}@{}` must pin a full 40/64-hex commit SHA before running `git bolt lock`",
                            pin.repo,
                            sanitize_for_tty(&pin.git_ref)
                        ),
                    );
                }
                continue;
            };
            if policy.is_signed_only() {
                // Keep any pre-existing lockfile rows for signed-only repos intact rather than
                // dropping them without verification.
                continue;
            }
            workflow_repos.insert(pin.repo.clone());
            let url = resolve_remote_url(&pin.repo, opts).map_err(PinError::policy)?;
            lock_plan.push((pin.repo, oid, policy.scope, url));
        }
    }
    unpinned_errors.finish()?;

    let lock_prefetch: Vec<_> = lock_plan
        .iter()
        .flat_map(|(repo, oid, scope, url)| {
            let mut v = vec![(url.clone(), *oid, *scope, false)];
            if let Some(&prev) = existing.get(&(repo.clone(), *oid))
                && prev.scope != *scope
            {
                v.push((url.clone(), *oid, prev.scope, false));
            }
            v
        })
        .collect();
    computed.prefetch(lock_prefetch);

    let mut lock_errors = ErrorCollector::default();
    let mut upgraded: Vec<BoltError> = Vec::new();
    let lock_loc = lockfile_path.display().to_string();
    for (repo, oid, scope, url) in lock_plan {
        let key = (repo.clone(), oid);
        let fetched_digest = match computed.get_or_fetch(&url, oid, scope, false) {
            Ok(hit) => hit.digest,
            Err(err) => {
                lock_errors.push_verify(&repo, oid, lock_loc.clone(), err);
                continue;
            }
        };
        checked += 1;

        let entry = LockEntry { scope, digest: fetched_digest };
        if let Some(&prev) = existing.get(&key) {
            // Always verify against the previously recorded scope even when upgrading scope!
            let (observed_prev, hit_for_ev) = if prev.scope == entry.scope {
                (entry.digest, computed.get_or_fetch(&url, oid, scope, false).ok())
            } else {
                match computed.get_or_fetch(&url, oid, prev.scope, false) {
                    Ok(hit) => (hit.digest, Some(hit)),
                    Err(err) => {
                        lock_errors.push_verify(&repo, oid, lock_loc.clone(), err);
                        continue;
                    }
                }
            };
            if observed_prev != prev.digest {
                let mut msg = format!(
                    "refusing to overwrite `{}` entry for `{}@{}` ({}:blake3:{} != {}:blake3:{})",
                    lockfile_path.display(),
                    repo,
                    oid.to_hex(),
                    prev.scope.as_str(),
                    to_hex(&prev.digest),
                    prev.scope.as_str(),
                    to_hex(&observed_prev),
                );
                if let Some(hit) = hit_for_ev
                    && let Some(note) = capture_pin_evidence(evidence_ctx, hit, &mut upgraded)
                {
                    msg = format!("{msg}\n{note}");
                }
                lock_errors.push_verify(&repo, oid, lock_loc.clone(), PinError::stated_digest(msg));
                continue;
            }
            if prev.scope == PinScope::Commit && entry.scope == PinScope::Tree {
                lock_errors.push_verify(
                    &repo,
                    oid,
                    lock_loc.clone(),
                    PinError::policy(format!(
                        "refusing to downgrade `{}` entry for `{}@{}` from `commit` to `tree` (pass `--full-history` or set `pin {} commit`)",
                        lockfile_path.display(),
                        repo,
                        oid.to_hex(),
                        repo
                    )),
                );
                continue;
            }
        }
        desired.insert(key, entry);
    }
    if !upgraded.is_empty() {
        if let Err(pin_err) = lock_errors.finish() {
            upgraded.push(BoltError::from(pin_err));
        }
        return Err(PinRunErr::Upgraded(BoltError::join(upgraded)));
    }
    lock_errors.finish()?;

    // Preserve standalone lockfile entries for repositories not rewritten by scanned workflows.
    for (k, &v) in &existing {
        if !workflow_repos.contains(&k.0) {
            desired.entry(k.clone()).or_insert(v);
        }
    }

    let added = desired.iter().filter(|(k, v)| existing.get(*k) != Some(*v)).count();
    let pruned = existing.keys().filter(|k| !desired.contains_key(*k)).count();
    if !check_only && (added > 0 || pruned > 0 || fs::symlink_metadata(lockfile_path).is_err()) {
        if let Some(parent) = lockfile_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| PinError::policy(format!("create lockfile dir {}: {e}", parent.display())))?;
        }
        atomic_write_new_file(lockfile_path, false, |w| {
            writeln!(w, "{LOCKFILE_HEADER}").map_err(|e| format!("write lockfile header: {e}"))?;
            for ((repo, oid), entry) in &desired {
                writeln!(w, "{repo}\t{}\t{}:blake3:{}", oid.to_hex(), entry.scope.as_str(), to_hex(&entry.digest))
                    .map_err(|e| format!("write lockfile entry: {e}"))?;
            }
            Ok(())
        })
        .map_err(PinError::policy)?;
    }

    Ok((checked, added, pruned))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_uses_parser_handles_pinned_floating_subpath_quoted_and_rejects_malformed() {
        let p = Path::new(".github/workflows/ci.yml");
        let sha = "a".repeat(40);

        let pin = parse_workflow_uses_line(p, 10, &format!("      - uses: Actions/Checkout@{sha} # v4.2.2")).unwrap().unwrap();
        assert_eq!(pin.repo, "actions/checkout");
        assert_eq!(pin.subpath, None);
        assert_eq!(pin.git_oid, Some(GitOid::Sha1([0xaa; 20])));

        let rw = parse_workflow_uses_line(p, 11, &format!("    uses: 'my-org/shared/.github/workflows/ci.yml@{sha}'")).unwrap().unwrap();
        assert_eq!(rw.repo, "my-org/shared");
        assert_eq!(rw.subpath.as_deref(), Some(".github/workflows/ci.yml"));

        let floating = parse_workflow_uses_line(p, 12, "      - uses: actions/checkout@v4").unwrap().unwrap();
        assert_eq!(floating.git_oid, None);

        assert!(parse_workflow_uses_line(p, 13, "      - uses: ./local-action").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 14, "      - uses: docker://alpine:3.20").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 15, "      # uses: actions/checkout@v4").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 16, "      - run: echo \"uses\"").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 17, &format!("      - uses: -evil/repo@{sha}")).is_err());
    }

    /// A run with a stated digest that disagrees and a policy error: the disagreement
    /// leads, whatever the repositories' names sort to, and the policy lines say `also:`.
    #[test]
    fn a_mixed_run_reports_the_stated_digest_first_and_marks_the_rest() {
        let mut errors = ErrorCollector::default();
        errors.push_verify("a/repo", GitOid::Sha1([1; 20]), "ci.yml:3".into(), PinError::policy("not locked"));
        errors.push_verify("z/repo", GitOid::Sha1([2; 20]), "ci.yml:9".into(), PinError::stated_digest("locked blake3:aa, fetched blake3:bb"));
        errors.push_pre("m/repo", "v1".into(), "ci.yml:5".into(), "not a full SHA".into());
        let err = errors.finish().unwrap_err();
        assert_eq!(err.kind, PinFailureKind::StatedDigest);
        assert_eq!(err.message, "ci.yml:9: locked blake3:aa, fetched blake3:bb\nalso: ci.yml:3: not locked\nalso: ci.yml:5: not a full SHA");
        // Policy errors alone keep exit 1 and carry no mark; none at all is no error.
        let mut errors = ErrorCollector::default();
        errors.push_verify("a/repo", GitOid::Sha1([1; 20]), "ci.yml:3".into(), PinError::policy("not locked"));
        let err = errors.finish().unwrap_err();
        assert_eq!((err.kind, err.message.as_str()), (PinFailureKind::PolicyOrMissing, "ci.yml:3: not locked"));
        assert!(ErrorCollector::default().finish().is_ok());
    }
}

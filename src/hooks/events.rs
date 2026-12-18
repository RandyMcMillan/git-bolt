//! Git hook handlers (`post-commit`, `post-merge`, `post-rewrite`, `reference-transaction`)
//! and batched reference-transaction verification.

use super::{
    MAX_HOOK_STDIN_BYTES, MissingPolicy, bolt_notebook_enabled, enforce_missing_policy, hook_disabled, load_missing_policy, load_resign_enabled,
    open_repo_for_hook, read_bounded_stdin,
};
use crate::cache::Scope;
use crate::canonical::{ContextKeys, sanitize_for_tty};
use crate::chain::{DigestCache, StampOutcome, VerifySession, parse_commit_oid, stamp_commit_in_cache, verify_ref_commit_in_session};
use crate::error::{BoltError, FailureKind};
use crate::evidence;
use crate::git::{GitOid, GitRepo, ObjKind, ObjectFormat, Oid};
use crate::hex::{extract_blake3_pin_from_refname, to_hex};
use crate::notebook::{HookMerge, Notebook};
use std::env;

fn stamp_head(repo: &mut GitRepo, head_oid: GitOid) -> Result<(), BoltError> {
    let resign_enabled = load_resign_enabled(repo)?;
    let mut cache = DigestCache::for_hook(repo, Scope::Storage, true);
    let outcome = stamp_commit_in_cache(repo, &head_oid, &mut cache, resign_enabled)?;
    let (new_oid, b3_commit, h3, resigned) = match outcome {
        StampOutcome::Unchanged => return Ok(()),
        StampOutcome::SkippedSigned => {
            let oid_hex = head_oid.to_hex();
            eprintln!("git-bolt: skipped signed commit {} (bolt.resign=false; existing signature preserved)", &oid_hex[..7]);
            return Ok(());
        }
        StampOutcome::ResignFailed(reason) => {
            let oid_hex = head_oid.to_hex();
            eprintln!(
                "git-bolt: warning: could not re-sign commit {} ({}); kept original signed commit and its headers (set `git config bolt.resign false` to disable)",
                &oid_hex[..7],
                sanitize_for_tty(&reason)
            );
            return Ok(());
        }
        StampOutcome::Stamped { new_oid, b3_commit, h3, resigned } => (new_oid, b3_commit, h3, resigned),
    };
    let target_ref = repo.head_symref()?.unwrap_or_else(|| "HEAD".to_owned());
    if let Some(pin) = extract_blake3_pin_from_refname(&target_ref)?
        && pin != b3_commit
    {
        return Err(BoltError::stated_digest(format!(
            "ref {} pins BLAKE3 digest {} but stamped commit has {} (refusing to overwrite pinned ref)",
            sanitize_for_tty(&target_ref),
            to_hex(&pin),
            to_hex(&b3_commit)
        )));
    }
    let out = repo
        .cmd()
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .args(["update-ref", "--no-deref", "-m", "git-bolt: add BLAKE3 v3 commit links", &target_ref, &new_oid.to_hex(), &head_oid.to_hex()])
        .output()
        .map_err(|e| format!("git update-ref: {e}"))?;
    if !out.status.success() {
        return Err(BoltError::policy(format!(
            "update-ref after adding BLAKE3 links failed: {}",
            sanitize_for_tty(String::from_utf8_lossy(&out.stderr).trim())
        )));
    }
    cache.persist_stamp();
    let oid_hex = new_oid.to_hex();
    let suffix = if resigned { ", re-signed" } else { "" };
    eprintln!("git-bolt: blake3-v3:{} ({} {}{suffix})", h3.to_hex(), repo.object_format.as_str(), &oid_hex[..7]);
    Ok(())
}

fn head_on_remote(repo: &GitRepo, head_hex: &str) -> Result<bool, String> {
    let on_remote = repo.run_output(["for-each-ref", "--contains", head_hex, "refs/remotes/"])?;
    if !on_remote.status.success() {
        return Err(format!("git for-each-ref --contains failed: {}", String::from_utf8_lossy(&on_remote.stderr).trim()));
    }
    Ok(!on_remote.stdout.is_empty())
}

pub fn run_post_commit_hook_typed() -> Result<(), BoltError> {
    if hook_disabled() {
        return Ok(());
    }
    // Honor Git's `GIT_DIR` in hook context (matching `reference-transaction`) so commits in
    // detached `--git-dir`/`--work-tree` repositories (e.g., bare dotfiles repos) stamp the
    // target repository and never rewrite an unrelated enclosing checkout.
    let mut repo = open_repo_for_hook()?;
    let head_oid = repo.rev_parse_oid("HEAD")?;
    stamp_head(&mut repo, head_oid)
}

pub fn run_post_commit_hook() -> Result<(), String> {
    run_post_commit_hook_typed().map_err(String::from)
}

pub fn run_post_merge_hook_typed() -> Result<(), BoltError> {
    if hook_disabled() || env::args().nth(2).as_deref() == Some("1") {
        return Ok(());
    }
    let mut repo = open_repo_for_hook()?;
    let head_oid = repo.rev_parse_oid("HEAD")?;
    let (kind, raw) = repo.read_object_oid(&head_oid).map_err(|e| BoltError::policy(e.message))?;
    if kind != ObjKind::Commit {
        return Ok(());
    }
    let parsed = parse_commit_oid(raw, repo.object_format)?;
    if parsed.parents.len() < 2 {
        return Ok(());
    }
    let reflog = repo.run_output(["log", "-g", "-1", "--format=%gs", "HEAD"])?;
    // Require positive reflog evidence of a freshly created local merge commit so disabled
    // reflogs cannot fail open and rewrite (or re-sign) a fast-forwarded foreign merge commit.
    let reflog_subj = String::from_utf8_lossy(&reflog.stdout);
    let head_hex = head_oid.to_hex();
    if !reflog.status.success() || !reflog_subj.contains(": Merge made by ") {
        if reflog.status.success() && reflog_subj.trim().is_empty() && !head_on_remote(&repo, &head_hex)? {
            eprintln!("git-bolt: skipped merge commit {} (reflog unavailable; enable core.logAllRefUpdates to stamp merges automatically)", &head_hex[..7]);
        }
        return Ok(());
    }
    if head_on_remote(&repo, &head_hex)? {
        return Ok(());
    }
    stamp_head(&mut repo, head_oid)
}

pub fn run_post_merge_hook() -> Result<(), String> {
    run_post_merge_hook_typed().map_err(String::from)
}

pub fn run_post_rewrite_hook_typed() -> Result<(), BoltError> {
    if hook_disabled() {
        return Ok(());
    }
    let stdin_bytes = read_bounded_stdin(MAX_HOOK_STDIN_BYTES)?;
    let text = std::str::from_utf8(&stdin_bytes).map_err(|_| BoltError::policy("post-rewrite stdin is not valid UTF-8"))?;
    let mut repo = open_repo_for_hook()?;
    let head_oid = repo.rev_parse_oid("HEAD")?;
    let head_hex = head_oid.to_hex();
    // Require old != new so unchanged fast-forwarded picks (`git rebase -x` / `-r`)
    // are never rewritten, and skip commits already published on a remote.
    let rewritten = text.lines().any(|line| {
        let mut parts = line.split(' ');
        matches!((parts.next(), parts.next()), (Some(old), Some(new)) if new == head_hex && old != new)
    });
    if !rewritten || head_on_remote(&repo, &head_hex)? {
        return Ok(());
    }
    stamp_head(&mut repo, head_oid)
}

pub fn run_post_rewrite_hook() -> Result<(), String> {
    run_post_rewrite_hook_typed().map_err(String::from)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefTarget {
    Delete,
    Object(Oid),
    Symbolic(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefUpdate {
    pub refname: String,
    pub target: RefTarget,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RefTargetOid {
    Delete,
    Object(GitOid),
    Symbolic(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RefUpdateOid {
    refname: String,
    old_target: RefTargetOid,
    target: RefTargetOid,
}

fn is_local_operational_ref(is_bare: bool, refname: &str) -> bool {
    if is_bare {
        return false;
    }
    matches!(refname, "HEAD" | "AUTO_MERGE" | "refs/stash")
        || (refname.ends_with("_HEAD") && !refname.contains('/'))
        || refname.starts_with("refs/heads/")
        || refname.starts_with("refs/notes/")
        || refname.starts_with("refs/bisect/")
        || refname.starts_with("refs/rewritten/")
        || refname.starts_with("refs/jj/")
}

pub(super) fn verify_single_ref_inner(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    refname: &str,
    new_oid: &GitOid,
    missing_policy: MissingPolicy,
    compute_plain_digest: bool,
    session: &mut VerifySession,
    warn: impl FnOnce(String),
) -> Result<Option<bool>, BoltError> {
    verify_single_ref_with_target(repo, ctx, refname, new_oid, missing_policy, compute_plain_digest, session, warn, None)
}

#[allow(clippy::too_many_arguments)]
fn verify_single_ref_with_target(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    refname: &str,
    new_oid: &GitOid,
    missing_policy: MissingPolicy,
    compute_plain_digest: bool,
    session: &mut VerifySession,
    warn: impl FnOnce(String),
    target_oid: Option<&mut GitOid>,
) -> Result<Option<bool>, BoltError> {
    let safe_ref = sanitize_for_tty(refname);
    let is_local_ref = is_local_operational_ref(repo.is_bare, refname);

    let (kind, commit_oid, tree_pin, b3_pin) = crate::anchor::peel_ref_with_anchors(repo, refname, new_oid, true)?;
    if let Some(slot) = target_oid {
        *slot = commit_oid;
    }
    if kind != ObjKind::Commit {
        if b3_pin.is_some() || tree_pin.is_some() {
            return Err(BoltError::policy(format!("ref {safe_ref} pins a BLAKE3 commit digest but expected commit or tag, got {}", kind.as_str())));
        }
        session.standalone(repo, ctx, kind, &commit_oid).map_err(|e| e.prefix(format_args!("ref {safe_ref}")))?;
        return Ok(None);
    }

    if let Some(exp_tree) = tree_pin {
        let actual_tree = session.anchored_tree(repo, ctx, &commit_oid).map_err(|e| BoltError::from(e).prefix(format_args!("ref {safe_ref}")))?;
        if actual_tree != exp_tree {
            return Err(BoltError::stated_digest(format!("ref {safe_ref}: Bolt-Tree expected {}, got {}", to_hex(&exp_tree), to_hex(&actual_tree))));
        }
    }

    // Always verify reachable carrying ancestors even when a local ref's tip is plain
    // under `bolt.missing=ignore`. A Notebook record is not a stopping point for the walk.
    let report = verify_ref_commit_in_session(repo, ctx, &safe_ref, &commit_oid, b3_pin.as_ref(), compute_plain_digest, session)?;

    if !report.tip_carries_lines && !is_local_ref {
        if let Some(links) = session.links(&commit_oid)
            && links.records > 0
        {
            let why = if links.current { "current v3 record has incomplete coverage" } else { "copied v3 observations do not fully cover this tip" };
            match missing_policy {
                MissingPolicy::Ignore => {}
                MissingPolicy::Warn => warn(format!("ref {safe_ref}: {why}")),
                MissingPolicy::Error => return Err(BoltError::policy(format!("ref {safe_ref}: {why} (bolt.missing=error)"))),
            }
        } else if let Some(warning) = enforce_missing_policy(missing_policy, refname)? {
            warn(warning);
        }
    }
    Ok(Some(report.tip_carries_lines))
}

/// Verify a single ref pointing to `new_oid`, enforcing optional `+blake3-` / `Bolt-Tree:` /
/// `Bolt-Commit:` pins and `missing_policy`.
/// Returns `Ok(Some(tip_carries_lines))` for commit/commit-tag targets, or `Ok(None)` for unpinned non-commits.
pub fn verify_single_ref(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    refname: &str,
    new_oid: &GitOid,
    missing_policy: MissingPolicy,
    _skip_local_when_ignore: bool,
    session: &mut VerifySession,
) -> Result<Option<bool>, String> {
    verify_single_ref_inner(repo, ctx, refname, new_oid, missing_policy, false, session, print_warning).map_err(String::from)
}

pub(super) fn print_warning(warning: String) {
    eprintln!("git-bolt: warning: {warning}");
}

fn verify_ref_batch_oid(repo: &mut GitRepo, updates: &[RefUpdateOid]) -> Result<(), BoltError> {
    if updates.is_empty() {
        return Ok(());
    }
    let missing_policy = load_missing_policy(repo)?;
    let record_notebook = bolt_notebook_enabled(repo)?;
    if !updates.iter().any(|u| u.target != u.old_target && matches!(u.target, RefTargetOid::Object(_))) {
        return check_updates(repo, updates, missing_policy, false, &mut VerifySession::new(true), print_warning).map_err(|(e, _)| e);
    }
    let nb_path = if record_notebook { Some(Notebook::default_path()?) } else { None };
    if let Some(path) = &nb_path {
        evidence::check_watched_in_repo(repo, path, false)?;
    }
    let scope = if record_notebook { Scope::Notebook } else { Scope::Storage };
    for reuse in [true, false] {
        repo.reset_batch();
        let mut session = VerifySession::hook(repo, scope, reuse);
        let mut warnings = Vec::new();
        if let Err((err, oids)) = check_updates(repo, updates, missing_policy, record_notebook, &mut session, |w| warnings.push(w)) {
            if let Some(path) = &nb_path
                && err.kind == FailureKind::StatedDigest
            {
                let expanded: Vec<GitOid> = oids.into_iter().flat_map(|o| evidence::commit_and_root_tree_oids(repo, o)).collect();
                return Err(evidence::capture_disagreeing_objects(repo, path, err, &expanded, false));
            }
            return Err(err);
        }
        let memo = session.into_cache();
        // Do not omit an object that could resolve a detached observation.
        // Retry only a tentative success, never an actual verification error.
        if memo.needs_replay() {
            continue;
        }
        let obs: Vec<_> = if record_notebook { memo.iter_computed_digests().collect() } else { Vec::new() };
        if let Some((cache, facts, claim_sets)) = memo.into_hook() {
            if !record_notebook {
                if !cache.current() {
                    continue;
                }
                cache.publish(None, facts.into_iter(), claim_sets);
            } else if cache.prior().is_some() || !obs.is_empty() {
                let path = nb_path.as_deref().expect("notebook path resolved above");
                let receipt = match Notebook::merge_frontier_with_oids(path, &obs, cache.prior(), || cache.current()) {
                    Ok(r) => r,
                    Err(f) => {
                        let oids: Vec<GitOid> = f.oids.into_iter().collect();
                        return Err(evidence::capture_disagreeing_objects(repo, path, f.err, &oids, false));
                    }
                };
                drop(obs);
                match receipt {
                    HookMerge::Recheck => continue,
                    HookMerge::Accepted(mark) => cache.publish(mark, facts.into_iter(), claim_sets),
                }
            } else if !cache.current() {
                continue;
            }
        } else if !obs.is_empty() {
            let path = nb_path.as_deref().expect("notebook path resolved above");
            if let Err(f) = Notebook::merge_and_save_locked_with_oids(path, &obs, false) {
                let oids: Vec<GitOid> = f.oids.into_iter().collect();
                return Err(evidence::capture_disagreeing_objects(repo, path, f.err, &oids, false));
            }
        }
        warnings.into_iter().for_each(print_warning);
        return Ok(());
    }
    Err(BoltError::policy("object store changed during verification; retry the ref update"))
}

fn check_updates(
    repo: &mut GitRepo,
    updates: &[RefUpdateOid],
    missing_policy: MissingPolicy,
    record_notebook: bool,
    session: &mut VerifySession,
    mut warn: impl FnMut(String),
) -> Result<(), (BoltError, Vec<GitOid>)> {
    let ctx = ContextKeys::new();

    for u in updates {
        if u.old_target == u.target {
            continue;
        }
        let new_oid = match &u.target {
            RefTargetOid::Delete => continue,
            RefTargetOid::Symbolic(_) => {
                if extract_blake3_pin_from_refname(&u.refname).map_err(|e| (BoltError::from(e), Vec::new()))?.is_some() {
                    return Err((BoltError::policy(format!("pinned ref {} cannot target a symbolic ref", sanitize_for_tty(&u.refname))), Vec::new()));
                }
                continue;
            }
            RefTargetOid::Object(oid) => *oid,
        };
        let mut target = new_oid;
        if let Err(err) =
            verify_single_ref_with_target(repo, &ctx, &u.refname, &new_oid, missing_policy, record_notebook, session, &mut warn, Some(&mut target))
        {
            return Err((err, vec![target]));
        }
    }
    Ok(())
}

/// Verify a batch of incoming ref updates under BLAKE3 chain integrity, `bolt.missing` policy,
/// and optional `+blake3-<64>` refname pins (SHA-1 1.x compatibility API).
pub fn verify_ref_batch(repo: &mut GitRepo, updates: &[RefUpdate]) -> Result<(), String> {
    let converted: Vec<RefUpdateOid> = updates
        .iter()
        .map(|u| RefUpdateOid {
            refname: u.refname.clone(),
            old_target: RefTargetOid::Delete,
            target: match &u.target {
                RefTarget::Delete => RefTargetOid::Delete,
                RefTarget::Object(o) => RefTargetOid::Object(GitOid::Sha1(*o)),
                RefTarget::Symbolic(s) => RefTargetOid::Symbolic(s.as_bytes().to_vec()),
            },
        })
        .collect();
    verify_ref_batch_oid(repo, &converted).map_err(String::from)
}

fn parse_ref_tx_token(tok_b: &[u8], label: &str, detected: &mut Option<ObjectFormat>) -> Result<RefTargetOid, String> {
    if let Some(sym) = tok_b.strip_prefix(b"ref:") {
        if sym.is_empty() {
            return Err(format!("malformed reference-transaction {label}: empty symbolic target"));
        }
        return Ok(RefTargetOid::Symbolic(sym.to_vec()));
    }
    let tok = std::str::from_utf8(tok_b).map_err(|_| format!("malformed reference-transaction {label}: non-UTF-8"))?;
    let oid = GitOid::from_hex_auto(tok).map_err(|e| format!("malformed reference-transaction {label} {tok:?}: {e}"))?;
    let fmt = oid.format();
    if let Some(exp) = *detected
        && fmt != exp
    {
        return Err(format!("malformed reference-transaction {label} {tok:?}: expected {} ({} hex chars), got {}", exp.as_str(), exp.hex_len(), fmt.as_str()));
    }
    if detected.is_none() {
        *detected = Some(fmt);
    }
    Ok(if oid.is_zero() { RefTargetOid::Delete } else { RefTargetOid::Object(oid) })
}

fn parse_ref_tx_lines(stdin_bytes: &[u8], expected: Option<ObjectFormat>) -> Result<(Vec<RefUpdateOid>, Option<ObjectFormat>), String> {
    if stdin_bytes.is_empty() {
        return Ok((Vec::new(), None));
    }
    let trimmed = stdin_bytes.strip_suffix(b"\n").unwrap_or(stdin_bytes);
    let mut updates = Vec::new();
    let mut detected_fmt = expected;
    for line in trimmed.split(|&b| b == b'\n') {
        if line.is_empty() {
            return Err("malformed reference-transaction record: empty line".into());
        }
        let Some(first_sp) = line.iter().position(|&b| b == b' ') else {
            return Err("malformed reference-transaction record: missing first ASCII space".into());
        };
        let old_b = &line[..first_sp];
        let rest = &line[first_sp + 1..];
        let Some(second_sp) = rest.iter().position(|&b| b == b' ') else {
            return Err("malformed reference-transaction record: missing second ASCII space".into());
        };
        let new_b = &rest[..second_sp];
        let refname_b = &rest[second_sp + 1..];
        if refname_b.is_empty() || refname_b.contains(&b' ') {
            return Err("malformed reference-transaction record: invalid refname".into());
        }
        let old_target = parse_ref_tx_token(old_b, "old ID", &mut detected_fmt)?;
        let target = parse_ref_tx_token(new_b, "new ID", &mut detected_fmt)?;
        // Git refnames are byte strings; decode lossily if non-UTF-8 so valid
        // non-UTF-8 refnames cannot abort transactions while ASCII hex OIDs
        // remain strictly validated.
        let refname = String::from_utf8_lossy(refname_b).into_owned();
        updates.push(RefUpdateOid { refname, old_target, target });
    }
    Ok((updates, detected_fmt))
}

/// Strictly parse Git `reference-transaction` stdin lines on exact ASCII spaces (`0x20`) (SHA-1 1.x compatibility API).
pub fn parse_ref_transaction_lines(stdin_bytes: &[u8]) -> Result<Vec<RefUpdate>, String> {
    let (updates, _) = parse_ref_tx_lines(stdin_bytes, Some(ObjectFormat::Sha1))?;
    updates
        .into_iter()
        .map(|u| {
            let target = match u.target {
                RefTargetOid::Delete => RefTarget::Delete,
                RefTargetOid::Object(o) => RefTarget::Object(o.as_sha1()?),
                RefTargetOid::Symbolic(s) => RefTarget::Symbolic(String::from_utf8_lossy(&s).into_owned()),
            };
            Ok(RefUpdate { refname: u.refname, target })
        })
        .collect()
}

fn check_tx_format(detected_fmt: Option<ObjectFormat>, repo: &GitRepo) -> Result<(), String> {
    if let Some(fmt) = detected_fmt
        && fmt != repo.object_format
    {
        return Err(format!("reference-transaction OID format {} does not match repository object format {}", fmt.as_str(), repo.object_format.as_str()));
    }
    Ok(())
}

pub fn run_reference_transaction_hook_typed(phase: &str) -> Result<(), BoltError> {
    if hook_disabled() {
        return Ok(());
    }
    // Audit I3: Fail closed on missing or unrecognized phase arguments so miswired hooks do not
    // silently bypass verification. Git 2.54+ also passes `preparing` before `prepared`.
    match phase {
        "prepared" => {}
        "preparing" | "committed" | "aborted" => return Ok(()),
        other => {
            return Err(BoltError::policy(format!(
                "reference-transaction hook requires phase argument ('preparing', 'prepared', 'committed', or 'aborted'), got {other:?}"
            )));
        }
    }
    let stdin_bytes = read_bounded_stdin(MAX_HOOK_STDIN_BYTES)?;
    let (updates, detected_fmt) = parse_ref_tx_lines(&stdin_bytes, None)?;
    let needs_repo = updates.iter().any(|u| {
        matches!(u.target, RefTargetOid::Object(_)) || (matches!(u.target, RefTargetOid::Symbolic(_)) && u.refname.contains(crate::hex::BLAKE3_PREFIX))
    });
    if !needs_repo {
        if detected_fmt.is_some()
            && let Ok(repo) = open_repo_for_hook()
        {
            check_tx_format(detected_fmt, &repo)?;
        }
        return Ok(());
    }
    let mut repo = open_repo_for_hook()?;
    check_tx_format(detected_fmt, &repo)?;
    verify_ref_batch_oid(&mut repo, &updates)
}

pub fn run_reference_transaction_hook(phase: &str) -> Result<(), String> {
    run_reference_transaction_hook_typed(phase).map_err(String::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ref_tx_lines_accepts_non_utf8_refname() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"0000000000000000000000000000000000000000 ");
        raw.extend_from_slice(b"1111111111111111111111111111111111111111 ");
        raw.extend_from_slice(b"refs/heads/bad-\xff-utf8\n");
        let (updates, fmt) = parse_ref_tx_lines(&raw, None).expect("non-UTF-8 refname must parse");
        assert_eq!(fmt, Some(ObjectFormat::Sha1));
        assert_eq!(updates.len(), 1);
        assert!(updates[0].refname.starts_with("refs/heads/bad-"));
    }
}

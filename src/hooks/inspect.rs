//! Read-only inspection, `check`, `fsck`, `coverage`, and digest-bound tag helpers.

use super::events::{print_warning, verify_single_ref_inner};
use super::load_missing_policy;
use crate::anchor::validate_tag_prefix;
use crate::canonical::{B3Digest, CANONICAL_PROFILE_ID, ContextKeys, H3Digest, LINKS_PROFILE_ID, sanitize_for_tty};
use crate::chain::{
    AncestryCoverageOid, ChainErrorKind, CommitmentStatus, LinkReport, LinkStatus, TreeCoverage, VerifyReport, VerifyReportOid, VerifySession,
    inspect_commit_chain_in_session_oid, peel_to_commit_oid, verify_checked_out_submodules_oid_with_options, verify_ref_commit_in_session,
};
use crate::error::BoltError;
use crate::git::{GitOid, GitRepo, ObjKind};
use crate::hex::{agree, to_hex};

/// Inspect a single revision (`Sha1` or `Sha256`) and return its full structured [`VerifyReportOid`].
pub fn inspect_revision_oid(
    repo: &mut GitRepo,
    rev: &str,
    expected_digest: Option<&B3Digest>,
    no_shallow: bool,
    verify_submodules: bool,
) -> Result<VerifyReportOid, String> {
    inspect_revision_links(repo, rev, expected_digest, None, no_shallow, verify_submodules).map(|(report, _)| report)
}

/// Check the two profiles independently, preserving structured collision classification.
pub fn inspect_revision_links_typed(
    repo: &mut GitRepo,
    rev: &str,
    expected_digest: Option<&B3Digest>,
    expected_v3: Option<&H3Digest>,
    no_shallow: bool,
    verify_submodules: bool,
) -> Result<(VerifyReportOid, Option<LinkReport>), BoltError> {
    let ctx = ContextKeys::new();
    let full_ref = repo.resolve_full_refname(rev)?.unwrap_or_else(|| rev.to_owned());
    let oid = repo.rev_parse_oid(rev)?;
    let (kind, commit_oid, tree_pin, pin_dig) = crate::anchor::peel_ref_with_anchors(repo, &full_ref, &oid, true)?;
    if kind != ObjKind::Commit {
        return Err(BoltError::policy(format!("revision {} expected commit or commit-pointing tag, got {}", sanitize_for_tty(rev), kind.as_str())));
    }

    let want_dig = agree(pin_dig, expected_digest.copied(), |a, b| {
        format!("conflicting BLAKE3 expectations: ref/anchor pins {}, --expect requests {}", to_hex(a), to_hex(b))
    })?;

    let mut session = VerifySession::new(!no_shallow);
    let mut report = inspect_commit_chain_in_session_oid(repo, &ctx, &commit_oid, want_dig.as_ref(), true, &mut session)?;
    if let Some(exp_tree) = tree_pin
        && !report.status.is_failure()
    {
        let actual_tree = session.anchored_tree(repo, &ctx, &commit_oid)?;
        if actual_tree != exp_tree {
            report.status = CommitmentStatus::DigestMismatch {
                message: format!(
                    "COLLISION / DIGEST MISMATCH on Bolt-Tree at {} (expected {}, got {})",
                    commit_oid.to_hex(),
                    to_hex(&exp_tree),
                    to_hex(&actual_tree)
                ),
            };
            report.tip_carries_lines = false;
        }
    }
    let mut links = session.links(&commit_oid).cloned();
    if let Some(expected) = expected_v3
        && !report.status.is_failure()
    {
        let actual = links.as_ref().and_then(|l| l.digest).ok_or("cannot verify blake3-v3 expectation: incomplete or ambiguous history")?;
        if &actual != expected {
            report.status = CommitmentStatus::DigestMismatch {
                message: format!("blake3-v3 digest mismatch at {}: expected {}, computed {}", commit_oid.to_hex(), expected.to_hex(), actual.to_hex()),
            };
            report.tip_carries_lines = false;
        }
    }
    if let Some(expected) = want_dig
        && report.status.failure_message().is_none()
        && report.digest != Some(expected)
    {
        return Err(BoltError::policy(format!("pinned BLAKE3 digest {} could not be verified (shallow boundary?)", to_hex(&expected))));
    }
    if verify_submodules && !report.status.is_failure() {
        verify_checked_out_submodules_oid_with_options(repo, &ctx, &mut report, !no_shallow)?;
        if let Some(links) = links.as_mut() {
            match &mut links.tree {
                TreeCoverage::Verified { .. } => {
                    crate::chain::verify_link_submodules_oid(repo, &ctx, &commit_oid, links, !no_shallow)?;
                }
                TreeCoverage::Uncovered { submodules, .. } => {
                    // H3 used the legacy map; no second checkout walk is necessary.
                    *submodules = report.submodules;
                }
                TreeCoverage::NotMeasured | TreeCoverage::Ambiguous => {}
            }
        }
    }
    Ok((report, links))
}

/// Check the two profiles independently. A legacy ref pin is always an H1 obligation.
pub fn inspect_revision_links(
    repo: &mut GitRepo,
    rev: &str,
    expected_digest: Option<&B3Digest>,
    expected_v3: Option<&H3Digest>,
    no_shallow: bool,
    verify_submodules: bool,
) -> Result<(VerifyReportOid, Option<LinkReport>), String> {
    inspect_revision_links_typed(repo, rev, expected_digest, expected_v3, no_shallow, verify_submodules).map_err(String::from)
}

/// Inspect a single revision (SHA-1 1.x compatibility API; fails closed on SHA-256 repositories).
pub fn inspect_revision(
    repo: &mut GitRepo,
    rev: &str,
    expected_digest: Option<&B3Digest>,
    no_shallow: bool,
    verify_submodules: bool,
) -> Result<VerifyReport, String> {
    let rep = inspect_revision_oid(repo, rev, expected_digest, no_shallow, verify_submodules)?;
    VerifyReport::try_from(rep)
}

pub(super) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Format a [`VerifyReportOid`] (`Sha1` or `Sha256`) as deterministic JSON.
pub fn format_verify_report_oid_json(report: &VerifyReportOid) -> String {
    format_inspection_json(report, None)
}

/// Preserve the historical top-level digest and add a separately labeled v3 measurement.
pub fn format_inspection_json(report: &VerifyReportOid, links: Option<&LinkReport>) -> String {
    let extra = links.map_or_else(String::new, |l| {
        let h3 = |d: Option<H3Digest>| d.map_or_else(|| "null".into(), |h| json_escape(&h.to_hex()));
        let parents = l.parents.iter().map(|p| json_escape(p.as_str())).collect::<Vec<_>>().join(", ");
        let subs = l.submodules().map_or_else(|| "null".into(), |cov| {
            format!(
                "{{\"native_gitlinks\": {}, \"asserted_blake3_gitlinks\": {}, \"verified_submodules\": {}}}",
                cov.legacy_gitlinks(),
                cov.asserted_blake3_gitlinks,
                cov.verified_submodules
            )
        });
        format!(
            ",\n  \"v3\": {{\n    \"profile\": \"{LINKS_PROFILE_ID}\", \"status\": {}, \"digest\": {}, \"tree_digest\": {},\n    \"records\": {}, \"current\": {}, \"verified\": {}, \"legacy_verified\": {},\n    \"tree\": {}, \"tree_checked\": {}, \"parents\": [{parents}], \"ambiguous\": {},\n    \"submodules\": {subs}\n  }}",
            json_escape(l.status().as_str()),
            h3(l.digest),
            h3(l.tree_digest()),
            l.records,
            l.current,
            l.verified(),
            l.legacy_verified,
            json_escape(l.tree_label()),
            l.tree_checked(),
            l.is_ambiguous()
        )
    });
    let digest_json = match &report.digest {
        Some(d) => json_escape(&to_hex(d)),
        None => "null".to_owned(),
    };
    let status_detail = match &report.status {
        CommitmentStatus::Stale if links.is_some_and(|l| l.status() == LinkStatus::Partial) => json_escape("current v3 record has incomplete coverage"),
        CommitmentStatus::Verified | CommitmentStatus::Absent | CommitmentStatus::Stale => "null".to_owned(),
        CommitmentStatus::Unsupported { algorithms } => {
            let items: Vec<String> = algorithms.iter().map(|a| json_escape(a)).collect();
            format!("[{}]", items.join(", "))
        }
        CommitmentStatus::Malformed { message } | CommitmentStatus::DigestMismatch { message } => json_escape(message),
    };
    let unknown_json: Vec<String> = report.unknown_companion_algorithms.iter().map(|a| json_escape(a)).collect();
    let (ancestry_kind, grafts_json) = match &report.ancestry {
        AncestryCoverageOid::CompleteToRoots => ("complete_to_roots", String::new()),
        AncestryCoverageOid::ShallowBoundary { grafts } => {
            let items: Vec<String> = grafts.iter().map(|g| json_escape(&g.to_hex())).collect();
            ("shallow_boundary", items.join(", "))
        }
    };
    let fmt_str = report.commit_oid.format().as_str();
    format!(
        "{{\n  \"profile\": {},\n  \"commit_{fmt_str}\": {},\n  \"blake3\": {digest_json},\n  \"status\": {},\n  \"status_detail\": {status_detail},\n  \"unknown_companion_algorithms\": [{}],\n  \"ancestry\": {{\n    \"kind\": {},\n    \"shallow_grafts\": [{grafts_json}]\n  }},\n  \"submodules\": {{\n    \"legacy_{fmt_str}_gitlinks\": {},\n    \"asserted_blake3_gitlinks\": {},\n    \"verified_submodules\": {}\n  }},\n  \"commits\": {{\n    \"carrying\": {},\n    \"plain\": {}\n  }}{extra}\n}}",
        json_escape(CANONICAL_PROFILE_ID),
        json_escape(&report.commit_oid.to_hex()),
        json_escape(report.status.kind_name()),
        unknown_json.join(", "),
        json_escape(ancestry_kind),
        report.submodules.legacy_sha1_gitlinks,
        report.submodules.asserted_blake3_gitlinks,
        report.submodules.verified_submodules,
        report.carrying_commits,
        report.plain_commits,
    )
}

/// Format a [`VerifyReport`] as deterministic JSON (SHA-1 1.x compatibility API).
pub fn format_verify_report_json(report: &VerifyReport) -> String {
    format_verify_report_oid_json(&VerifyReportOid::from(report))
}

/// Format a non-failing [`VerifyReportOid`] with optional v3 [`LinkReport`] for human output.
/// Distinguishes genuinely stale legacy commits (`"stale"`) from current v3 tips whose
/// coverage is incomplete due to a shallow boundary or ambiguity (`"partial"`).
pub fn format_inspection_human(rev: &str, report: &VerifyReportOid, links: Option<&LinkReport>) -> Result<String, String> {
    let status = if report.status == CommitmentStatus::Stale && links.is_some_and(|l| l.status() == LinkStatus::Partial) {
        "partial"
    } else {
        report.status.kind_name()
    };
    let header_line = if report.status == CommitmentStatus::Verified {
        format!("OK {}", sanitize_for_tty(rev))
    } else {
        format!("UNVERIFIED ({status}) {}", sanitize_for_tty(rev))
    };
    let digest_str = match &report.digest {
        Some(d) => to_hex(d),
        None => "<unavailable: shallow boundary>".to_owned(),
    };
    let shallow_note = if report.shallow_boundary_hit { " (shallow boundary reached)" } else { "" };
    let ancestry_desc = match &report.ancestry {
        AncestryCoverageOid::CompleteToRoots => "complete_to_roots".to_owned(),
        AncestryCoverageOid::ShallowBoundary { grafts } => format!("shallow_boundary ({} graft(s))", grafts.len()),
    };
    let fmt_str = report.commit_oid.format().as_str();
    let sub_line = if report.submodules.legacy_sha1_gitlinks > 0 || report.submodules.asserted_blake3_gitlinks > 0 || report.submodules.verified_submodules > 0
    {
        format!(
            "\n  submodules: {} legacy-{fmt_str}, {} asserted-blake3, {} verified",
            report.submodules.legacy_sha1_gitlinks, report.submodules.asserted_blake3_gitlinks, report.submodules.verified_submodules
        )
    } else {
        String::new()
    };
    let companion_line = if report.unknown_companion_algorithms.is_empty() {
        String::new()
    } else {
        let safe: Vec<String> = report.unknown_companion_algorithms.iter().map(|a| sanitize_for_tty(a)).collect();
        format!("\n  unknown companion algorithms: {}", safe.join(", "))
    };
    Ok(format!(
        "{}\n  blake3:  {}\n  status:  {}\n  ancestry: {}\n  commits: {} carrying, {} plain{}{}{}",
        header_line, digest_str, status, ancestry_desc, report.carrying_commits, report.plain_commits, shallow_note, sub_line, companion_line
    ))
}

/// Format a non-failing [`VerifyReportOid`] for human-readable `git bolt check` output.
pub fn format_verify_report_oid_human(rev: &str, report: &VerifyReportOid) -> Result<String, String> {
    format_inspection_human(rev, report, None)
}

/// Describe agreement with the tip's actual links separately from its historical digest.
pub fn format_links_human(links: &LinkReport) -> String {
    let digest = links.digest.map_or_else(|| "<unavailable>".into(), |d| d.to_hex());
    let parents = links.parents.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(", ");
    let tree = links.tree_label();
    let subs = links.submodules().filter(|s| *s != Default::default()).map_or_else(String::new, |s| {
        format!("\n  v3 submodules: {} native, {} asserted-blake3, {} verified", s.legacy_gitlinks(), s.asserted_blake3_gitlinks, s.verified_submodules)
    });
    format!("  blake3-v3: {digest}\n  v3 links: {} record(s), current: {}, tree: {tree}, parents: [{parents}]{subs}", links.records, links.current)
}

/// Format a non-failing [`VerifyReport`] for human-readable `git bolt check` output (SHA-1 1.x compatibility API).
pub fn format_verify_report_human(rev: &str, report: &VerifyReport) -> Result<String, String> {
    format_verify_report_oid_human(rev, &VerifyReportOid::from(report))
}

/// Check a single revision's BLAKE3 chain plus optional `--expect` / `+blake3-` digest pins.
pub fn check_revision(repo: &mut GitRepo, rev: &str, expected_digest: Option<&B3Digest>, no_shallow: bool) -> Result<String, String> {
    let (report, links) = inspect_revision_links(repo, rev, expected_digest, None, no_shallow, false)?;
    if let Some(msg) = report.status.failure_message() {
        return Err(msg.to_owned());
    }
    format_inspection_human(rev, &report, links.as_ref())
}

/// Verify all refs in a repository in one pass (run alongside `git fsck`),
/// reusing one `VerifySession` across refs so shared history is verified once.
pub fn fsck_repo(repo: &mut GitRepo) -> Result<String, String> {
    fsck_repo_with_options(repo, true)
}

/// Verify all refs in a repository with explicit `allow_shallow` control,
/// preserving typed collision vs. policy error classification.
pub fn fsck_repo_with_options_typed(repo: &mut GitRepo, allow_shallow: bool) -> Result<String, BoltError> {
    let refs = repo.refs_with_detached_head(allow_shallow)?;
    let ctx = ContextKeys::new();
    let missing_policy = load_missing_policy(repo)?;
    let mut session = VerifySession::new(allow_shallow);
    let mut checked = 0usize;
    let mut carrying_tips = 0usize;
    for (refname, oid) in &refs {
        let carries = verify_single_ref_inner(repo, &ctx, refname, oid, missing_policy, false, &mut session, print_warning)?;
        checked += 1;
        if carries == Some(true) {
            carrying_tips += 1;
        }
    }
    let carrying_commits = session.verified_carrying_commits();
    if carrying_commits == 0 {
        Ok(format!("git-bolt fsck: {checked} ref(s) checked (0 carrying tips, 0 carrying commits — no BLAKE3 commitments verified)."))
    } else if carrying_tips == 0 {
        Ok(format!("git-bolt fsck: {checked} ref(s) checked (0 carrying tips; {carrying_commits} carrying commit(s) verified in history)."))
    } else {
        Ok(format!("git-bolt fsck: {checked} ref(s) checked ({carrying_tips} carrying tip(s); {carrying_commits} carrying commit(s) verified)."))
    }
}

/// Verify all refs in a repository with explicit `allow_shallow` control.
pub fn fsck_repo_with_options(repo: &mut GitRepo, allow_shallow: bool) -> Result<String, String> {
    fsck_repo_with_options_typed(repo, allow_shallow).map_err(String::from)
}

const DEFAULT_COVERAGE_PLAIN_LIMIT: usize = 10;

/// Report how many ref tips in the repository currently carry BLAKE3 headers
/// (truncating plain tips to 10 lines by default; see [`coverage_report_verbose`]).
pub fn coverage_report(repo: &mut GitRepo) -> Result<String, String> {
    coverage_report_verbose(repo, false)
}

/// Report how many ref tips carry BLAKE3 headers, printing all plain tips when `verbose` is true.
pub fn coverage_report_verbose_typed(repo: &mut GitRepo, verbose: bool) -> Result<String, BoltError> {
    let ctx = ContextKeys::new();
    let refs = repo.for_each_ref_oid(None)?;
    let missing_policy = load_missing_policy(repo)?;
    let mut session = VerifySession::new(true);
    let mut total_refs = 0usize;
    let mut carrying_refs = 0usize;
    let mut incomplete_refs: Vec<String> = Vec::new();
    let mut plain_refs: Vec<String> = Vec::new();
    for (refname, oid) in &refs {
        let commit_oid = match peel_to_commit_oid(repo, oid) {
            Ok(c) => c,
            Err(e) if e.kind == ChainErrorKind::NotACommit => continue,
            Err(e) => return Err(BoltError::from(e).prefix(format_args!("ref {}", sanitize_for_tty(refname)))),
        };
        total_refs += 1;
        let rep = verify_ref_commit_in_session(repo, &ctx, &sanitize_for_tty(refname), &commit_oid, None, false, &mut session)?;
        if rep.tip_carries_lines {
            carrying_refs += 1;
        } else if session.links(&commit_oid).is_some_and(|l| l.records > 0) {
            incomplete_refs.push(refname.clone());
        } else {
            plain_refs.push(refname.clone());
        }
    }
    let mut out = format!("git-bolt coverage (policy: bolt.missing={}): {carrying_refs}/{total_refs} ref tips carry BLAKE3 headers.", missing_policy.as_str());
    let inc_limit = if verbose { incomplete_refs.len() } else { incomplete_refs.len().min(DEFAULT_COVERAGE_PLAIN_LIMIT) };
    for r in &incomplete_refs[..inc_limit] {
        out.push_str(&format!("\n  incomplete v3 tip: {}", sanitize_for_tty(r)));
    }
    if incomplete_refs.len() > inc_limit {
        out.push_str(&format!("\n  ... and {} more incomplete v3 tip(s) (pass --verbose to list all)", incomplete_refs.len() - inc_limit));
    }
    let limit = if verbose { plain_refs.len() } else { plain_refs.len().min(DEFAULT_COVERAGE_PLAIN_LIMIT) };
    for r in &plain_refs[..limit] {
        out.push_str(&format!("\n  plain tip: {}", sanitize_for_tty(r)));
    }
    if plain_refs.len() > limit {
        out.push_str(&format!("\n  ... and {} more (pass --verbose to list all)", plain_refs.len() - limit));
    }
    Ok(out)
}

/// Report how many ref tips carry BLAKE3 headers, printing all plain tips when `verbose` is true.
pub fn coverage_report_verbose(repo: &mut GitRepo, verbose: bool) -> Result<String, String> {
    coverage_report_verbose_typed(repo, verbose).map_err(String::from)
}

/// Parse a digest-bound tag name `<prefix>+blake3-<64-lower-hex>` strictly.
pub fn parse_digest_bound_tag_name(tag: &str) -> Result<(&str, B3Digest), String> {
    let bare = tag.strip_prefix("refs/tags/").unwrap_or(tag);
    let Some((prefix, hex_part)) = bare.rsplit_once("+blake3-") else {
        return Err(format!("tag {:?} is not digest-bound (expected <prefix>+blake3-<64-hex>)", sanitize_for_tty(bare)));
    };
    validate_tag_prefix(prefix)?;
    let dig = crate::hex::decode_lower_hex::<32>(hex_part).map_err(|e| format!("invalid BLAKE3 digest in tag {:?}: {e}", sanitize_for_tty(bare)))?;
    Ok((prefix, dig))
}

fn require_verified_typed(report: &VerifyReportOid) -> Result<B3Digest, BoltError> {
    if let CommitmentStatus::DigestMismatch { message } = &report.status {
        return Err(BoltError::collision(message.clone()));
    }
    report.require_verified().map_err(BoltError::policy)
}

/// Strictly verify `rev` (`--strict --no-shallow`) and format `<prefix>+blake3-<64-hex>`,
/// preserving typed collision vs. policy classification.
pub fn format_bolt_tag_typed(repo: &mut GitRepo, prefix: &str, rev: &str) -> Result<(String, GitOid, B3Digest), BoltError> {
    validate_tag_prefix(prefix)?;
    let (report, _) = inspect_revision_links_typed(repo, rev, None, None, true, false)?;
    let dig = require_verified_typed(&report)?;
    let tag = format!("{prefix}+blake3-{}", to_hex(&dig));
    Ok((tag, report.commit_oid, dig))
}

/// Strictly verify `rev` (`--strict --no-shallow`) and format `<prefix>+blake3-<64-hex>`.
pub fn format_bolt_tag(repo: &mut GitRepo, prefix: &str, rev: &str) -> Result<(String, GitOid, B3Digest), String> {
    format_bolt_tag_typed(repo, prefix, rev).map_err(String::from)
}

/// Verify `refs/tags/<tag>` strictly (`--strict --no-shallow`), preserving collision classification.
pub fn verify_bolt_tag_typed(repo: &mut GitRepo, tag: &str) -> Result<B3Digest, BoltError> {
    let bare = tag.strip_prefix("refs/tags/").unwrap_or(tag);
    let (_, expected) = parse_digest_bound_tag_name(bare)?;
    let full_ref = format!("refs/tags/{bare}");
    let out = repo.run_output(["rev-parse", "--verify", "--quiet", &full_ref])?;
    if !out.status.success() {
        return Err(BoltError::policy(format!("tag {:?} does not exist", sanitize_for_tty(bare))));
    }
    let (report, _) = inspect_revision_links_typed(repo, &full_ref, Some(&expected), None, true, false)?;
    require_verified_typed(&report)
}

/// Verify that `refs/tags/<tag>` exists, carries a strictly formatted
/// `<prefix>+blake3-<64-hex>` suffix, and resolves to a commit whose strictly
/// verified (`--strict --no-shallow`) canonical BLAKE3 ID equals `<64-hex>`.
pub fn verify_bolt_tag(repo: &mut GitRepo, tag: &str) -> Result<B3Digest, String> {
    verify_bolt_tag_typed(repo, tag).map_err(String::from)
}

/// Create (or verify if already pointing to the exact same commit) a digest-bound Git tag
/// `<prefix>+blake3-<64-hex>` on `rev`, preserving typed collision vs. policy classification.
pub fn create_bolt_tag_typed(repo: &mut GitRepo, prefix: &str, rev: &str, message: Option<&str>, lightweight: bool) -> Result<String, BoltError> {
    let (tag, commit_oid, dig) = format_bolt_tag_typed(repo, prefix, rev)?;
    let full_ref = format!("refs/tags/{tag}");
    let existing = repo.run_output(["rev-parse", "--verify", "--quiet", &full_ref])?;
    if existing.status.success() {
        let existing_oid = repo.rev_parse_oid(&full_ref)?;
        let existing_commit = peel_to_commit_oid(repo, &existing_oid)?;
        if existing_commit != commit_oid {
            return Err(BoltError::policy(format!(
                "tag {:?} already exists on commit {} (requested {})",
                sanitize_for_tty(&tag),
                existing_commit.to_hex(),
                commit_oid.to_hex()
            )));
        }
        let _ = verify_bolt_tag_typed(repo, &tag)?;
        return Ok(tag);
    }

    let commit_hex = commit_oid.to_hex();
    let out = if lightweight {
        repo.run_output(["-c", "tag.gpgSign=false", "tag", "--", &tag, &commit_hex])?
    } else {
        let default_msg = format!("{prefix} (blake3:{})", to_hex(&dig));
        let msg = message.unwrap_or(&default_msg);
        repo.run_output(["-c", "tag.gpgSign=false", "tag", "-a", "-m", msg, "--", &tag, &commit_hex])?
    };
    if !out.status.success() {
        return Err(BoltError::policy(format!("git tag failed for {:?}: {}", sanitize_for_tty(&tag), String::from_utf8_lossy(&out.stderr).trim())));
    }
    if let Err(err) = verify_bolt_tag_typed(repo, &tag) {
        let _ = repo.run_output(["tag", "-d", "--", &tag]);
        return Err(err);
    }
    Ok(tag)
}

/// Create (or verify if already pointing to the exact same commit) a digest-bound
/// Git tag `<prefix>+blake3-<64-hex>` on `rev`, after strictly verifying `rev`.
/// Creates an annotated tag by default (with message `message` or
/// `"<prefix> (blake3:<64-hex>)"`), or a lightweight tag when `lightweight` is true.
pub fn create_bolt_tag(repo: &mut GitRepo, prefix: &str, rev: &str, message: Option<&str>, lightweight: bool) -> Result<String, String> {
    create_bolt_tag_typed(repo, prefix, rev, message, lightweight).map_err(String::from)
}

/// Verify every tag under `refs/tags/` (or only `+blake3-` tags when `only_digest_bound` is true),
/// preserving typed collision vs. policy classification.
pub fn verify_all_bolt_tags_typed(repo: &mut GitRepo, only_digest_bound: bool) -> Result<usize, BoltError> {
    let tags = repo.for_each_ref_oid(Some("refs/tags"))?;
    let mut verified = 0usize;
    for (refname, _) in tags {
        let bare = refname.strip_prefix("refs/tags/").unwrap_or(&refname);
        if only_digest_bound && !bare.contains("+blake3-") {
            continue;
        }
        let _ = verify_bolt_tag_typed(repo, bare)?;
        verified += 1;
    }
    Ok(verified)
}

/// Verify every tag under `refs/tags/` (or only `+blake3-` tags when
/// `only_digest_bound` is true), returning the number of tags verified.
pub fn verify_all_bolt_tags(repo: &mut GitRepo, only_digest_bound: bool) -> Result<usize, String> {
    verify_all_bolt_tags_typed(repo, only_digest_bound).map_err(String::from)
}

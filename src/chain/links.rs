//! Copyable observations (`SPEC-v3.md`). A role tells us where a measurement was made,
//! not what to measure after the enclosing commit has been rewritten.

use super::cache::CommitMemo;
use super::hash::compute_tree_digest_oid;
use super::{ChainError, CommitClassOid, DigestCache, GitlinkOidMap, ParsedCommitOid};
use crate::canonical::{B3Digest, ContextKeys, LINKS_TOKEN};
use crate::git::{GitOid, GitRepo, ObjectFormat};
use crate::hex::{decode_lower_hex, to_hex};
use std::collections::{BTreeSet, HashMap, HashSet};

type Pair = (GitOid, B3Digest);

/// A syntactically valid observation, independent of the carrier's object format and links.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkRecord {
    pub(super) tree: Pair,
    pub(super) parents: Vec<Pair>,
    pub(super) gitlinks: GitlinkOidMap,
}

impl LinkRecord {
    pub fn tree(&self) -> Pair {
        self.tree
    }
    pub fn parents(&self) -> &[Pair] {
        &self.parents
    }
    pub fn gitlinks(&self) -> &GitlinkOidMap {
        &self.gitlinks
    }

    /// Exact structural agreement, including parent order and multiplicity. Not verification.
    pub fn matches(&self, parsed: &ParsedCommitOid) -> bool {
        self.tree.0 == parsed.tree && self.parents.iter().map(|p| p.0).eq(parsed.parents.iter().copied())
    }
}

fn malformed(reason: &str) -> ChainError {
    ChainError::malformed(format!("malformed bolt-links: {reason}"))
}

fn pair(field: &str, fmt: ObjectFormat) -> Result<Pair, ChainError> {
    let (id, digest) = field.split_once(':').ok_or_else(|| malformed("expected oid:digest"))?;
    let id = GitOid::from_hex(id, fmt).map_err(|_| malformed("invalid native object ID"))?;
    let digest = decode_lower_hex::<32>(digest).map_err(|_| malformed("invalid BLAKE3 digest"))?;
    Ok((id, digest))
}

pub(super) fn parse_line(line: &[u8], continued: bool, records: &mut Vec<LinkRecord>, unknown: &mut BTreeSet<String>) -> Result<(), ChainError> {
    if line == b"bolt-links" || line.starts_with(b"bolt-links\t") || line.starts_with(b"bolt-links\r") {
        return Err(malformed("missing algorithm"));
    }
    let Some(rest) = line.strip_prefix(b"bolt-links ") else { return Ok(()) };
    let token = rest.split(|&b| b == b' ').next().unwrap_or_default();
    if token.is_empty() || !token.iter().all(u8::is_ascii_graphic) {
        return Err(malformed("invalid algorithm"));
    }
    if token != LINKS_TOKEN.as_bytes() {
        unknown.insert(String::from_utf8_lossy(token).into_owned());
        return Ok(());
    }
    if continued {
        return Err(malformed("continuations are not allowed"));
    }
    let mut fields = std::str::from_utf8(rest).map_err(|_| malformed("non-ASCII record"))?.split(' ').skip(1);
    let fmt = match fields.next() {
        Some("sha1") => ObjectFormat::Sha1,
        Some("sha256") => ObjectFormat::Sha256,
        _ => return Err(malformed("expected sha1 or sha256")),
    };
    let tree = pair(fields.next().and_then(|s| s.strip_prefix("t=")).ok_or_else(|| malformed("missing tree"))?, fmt)?;
    let mut parents = Vec::new();
    let mut gitlinks = GitlinkOidMap::new();
    for field in fields {
        if let Some(value) = field.strip_prefix("p=")
            && gitlinks.is_empty()
        {
            parents.push(pair(value, fmt)?);
        } else if let Some(value) = field.strip_prefix("g=") {
            let (sub, digest) = pair(value, fmt)?;
            if gitlinks.last_key_value().is_some_and(|(&prev, _)| prev >= sub) {
                return Err(malformed("gitlink IDs must be strictly increasing"));
            }
            gitlinks.insert(sub, digest);
        } else {
            return Err(malformed("unexpected field or field order"));
        }
    }
    records.push(LinkRecord { tree, parents, gitlinks });
    Ok(())
}

/// Select context by the *named tree*, never by a digest that happens to pass.
/// `None` means that several different maps apply. Empty is a real map.
pub(super) fn tree_map<'a>(records: &'a [LinkRecord], tree: GitOid, fallback: &'a GitlinkOidMap) -> Option<&'a GitlinkOidMap> {
    let mut maps = records.iter().filter(|r| r.tree.0 == tree).map(|r| &r.gitlinks);
    let first = maps.next().unwrap_or(fallback);
    maps.all(|map| map == first).then_some(first)
}

/// Evidence for one of the actual parents, in the carrier's order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParentCoverage {
    Uncovered,
    Unchecked,
    Verified,
}

impl ParentCoverage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uncovered => "uncovered",
            Self::Unchecked => "unchecked",
            Self::Verified => "verified",
        }
    }
}

/// Results for the new profile only. `VerifyReportOid::digest` continues to mean H1.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkReport {
    /// Recomputed H3, even on plain or stale commits, when the full inputs exist.
    pub digest: Option<B3Digest>,
    pub tree_digest: Option<B3Digest>,
    pub records: usize,
    pub current: bool,
    pub legacy_verified: bool,
    pub tree_checked: bool,
    pub ambiguous: bool,
    /// Coverage under H3 only, or None when no single tree context applies.
    pub submodules: Option<super::SubmoduleCoverage>,
    pub parents: Vec<ParentCoverage>,
}

impl LinkReport {
    /// Exactly one writer-form stamp, with every required direct link checked.
    pub fn verified(&self) -> bool {
        self.current && self.digest.is_some() && self.tree_checked && self.parents.iter().all(|p| *p == ParentCoverage::Verified)
    }

    pub(super) fn plan(parsed: &ParsedCommitOid, records: &[LinkRecord], tree_digest: Option<B3Digest>, submodules: Option<super::SubmoduleCoverage>) -> Self {
        let aligned = matches!(records, [r] if r.matches(parsed));
        let parents = if aligned {
            vec![ParentCoverage::Unchecked; parsed.parents.len()]
        } else if records.is_empty() {
            vec![ParentCoverage::Uncovered; parsed.parents.len()]
        } else {
            let named: HashSet<_> = records.iter().flat_map(|r| r.parents.iter().map(|p| p.0)).collect();
            parsed.parents.iter().map(|id| if named.contains(id) { ParentCoverage::Unchecked } else { ParentCoverage::Uncovered }).collect()
        };
        Self {
            digest: None,
            tree_digest,
            records: records.len(),
            current: aligned && !matches!(parsed.class, CommitClassOid::Carrying { .. } | CommitClassOid::Stale),
            legacy_verified: matches!(parsed.class, CommitClassOid::Carrying { .. }),
            tree_checked: records.iter().any(|r| r.tree.0 == parsed.tree),
            ambiguous: submodules.is_none(),
            submodules,
            parents,
        }
    }
}

#[derive(Clone, Copy)]
struct Claim {
    carrier: GitOid,
    role: &'static str,
    digest: B3Digest,
}

impl Claim {
    fn check(self, id: GitOid, measured: B3Digest) -> Result<(), ChainError> {
        if measured != self.digest {
            return Err(ChainError::mismatch(format!(
                "bolt-links {} mismatch for {} {}: header {} on {}, computed {} (headers disagree with content: forged header, tool/rebase bug, or collision)",
                self.role,
                id.format().as_str(),
                id.to_hex(),
                to_hex(&self.digest),
                self.carrier.to_hex(),
                to_hex(&measured)
            )));
        }
        Ok(())
    }
}

// The profile is always H3; GitOid carries the format. p and g measure the same
// kind of subject. Trees additionally require the complete, original g map.
#[derive(Clone, Default)]
pub(super) struct Evidence {
    commits: HashMap<GitOid, Claim>,
    trees: HashMap<(GitOid, GitlinkOidMap), Claim>,
}

fn record<K: Eq + std::hash::Hash>(map: &mut HashMap<K, Claim>, key: K, id: GitOid, claim: Claim) -> Result<(), ChainError> {
    let prior = map.entry(key).or_insert(claim);
    if prior.digest != claim.digest {
        return Err(ChainError::mismatch(format!(
            "conflicting bolt-links observations for {} {}: {} on {} vs {} on {}",
            id.format().as_str(),
            id.to_hex(),
            to_hex(&prior.digest),
            prior.carrier.to_hex(),
            to_hex(&claim.digest),
            claim.carrier.to_hex()
        )));
    }
    Ok(())
}

impl Evidence {
    pub(super) fn is_empty(&self) -> bool {
        self.commits.is_empty() && self.trees.is_empty()
    }

    pub(super) fn add(&mut self, carrier: GitOid, links: LinkRecord) -> Result<(), ChainError> {
        for (id, digest) in links.parents {
            record(&mut self.commits, id, id, Claim { carrier, role: "p", digest })?;
        }
        for (&id, &digest) in &links.gitlinks {
            record(&mut self.commits, id, id, Claim { carrier, role: "g", digest })?;
        }
        let (id, digest) = links.tree;
        record(&mut self.trees, (id, links.gitlinks), id, Claim { carrier, role: "t", digest })
    }

    /// Join only against objects in the checked graph. A detached name never
    /// expands that graph. Retain unresolved claims for subsequent roots in
    /// the same session; discharge matched claims against the measured memo.
    pub(super) fn reconcile(
        self,
        repo: &mut GitRepo,
        ctx: &ContextKeys,
        cache: &mut DigestCache,
        done: &HashMap<GitOid, CommitMemo>,
    ) -> Result<Self, ChainError> {
        let mut pending = Self::default();
        let wrong_kind = |id: GitOid| ChainError::malformed(format!("bolt-links object kind mismatch for {}", id.to_hex()));
        for (id, claim) in self.commits {
            if cache.saw_tree(&id) || cache.saw_blob(&id) {
                return Err(wrong_kind(id));
            }
            if let Some(measured) = done.get(&id).or_else(|| cache.commits.get(&id)).and_then(CommitMemo::verified).and_then(|v| v.links.digest) {
                claim.check(id, measured)?;
            } else {
                pending.commits.insert(id, claim);
            }
        }
        for ((id, map), claim) in self.trees {
            if done.contains_key(&id) || cache.get_verified(&id).is_some() || cache.saw_blob(&id) || pending.commits.contains_key(&id) {
                return Err(wrong_kind(id));
            }
            if cache.saw_tree(&id) {
                let measured = compute_tree_digest_oid(repo, ctx, &id, &map, cache)?;
                claim.check(id, measured)?;
            } else {
                pending.trees.insert((id, map), claim);
            }
        }
        Ok(pending)
    }
}

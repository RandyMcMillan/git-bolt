//! Per-operation memoization. A raw audit has no persistent backing. A hook
//! can consult the sealed catalog or reuse individual blobs, never both.

use super::links::Evidence;
use super::verify::{ClosedStamp, VerifiedCommitInfo};
use crate::cache::{Fact, HookCache, Scope};
use crate::canonical::B3Digest;
use crate::git::{GitOid, GitRepo, ObjKind, Oid};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug)]
pub(super) struct PlainTreeMemo {
    pub(super) height: usize,
    pub(super) legacy_gitlinks: usize,
    pub(super) digest: Option<B3Digest>,
}

/// A coverage-only visit can be upgraded. A truncated plain history cannot
/// produce a digest, even if requested again in the same session.
#[derive(Clone, Copy)]
pub(super) enum Value {
    CoverageOnly,
    Shallow(GitOid),
    Known(B3Digest),
}

pub(super) enum CommitMemo {
    // The public digest operation may use a carrying commit's claims as
    // inputs. It does not establish verification of those claims.
    DigestOnly(Value),
    Checked(Value, VerifiedCommitInfo),
    Cut(B3Digest, VerifiedCommitInfo),
}

impl CommitMemo {
    pub(super) fn value(&self) -> Value {
        match self {
            Self::DigestOnly(value) | Self::Checked(value, _) => *value,
            Self::Cut(d, _) => Value::Known(*d),
        }
    }

    pub(super) fn verified(&self) -> Option<&VerifiedCommitInfo> {
        match self {
            Self::DigestOnly(_) => None,
            Self::Checked(_, info) | Self::Cut(_, info) => Some(info),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum TreeMemo {
    Computed(PlainTreeMemo),
    Cut(PlainTreeMemo),
}

impl TreeMemo {
    fn memo(self) -> PlainTreeMemo {
        match self {
            Self::Computed(m) | Self::Cut(m) => m,
        }
    }
}

/// Scratch values belong to one operation. Audit commands and public
/// digest callers always start with `memory_only()`.
pub struct DigestCache {
    blobs: HashMap<GitOid, B3Digest>,
    trees: HashMap<GitOid, TreeMemo>,
    pub(super) commits: HashMap<GitOid, CommitMemo>,
    backing: Option<HookCache>,
    pub(super) pending: Evidence,
    pub(super) coverage_trial: bool,
    pub(super) preloaded: Option<(GitOid, Vec<u8>)>,
}

impl DigestCache {
    pub fn memory_only() -> Self {
        Self {
            blobs: HashMap::new(),
            trees: HashMap::new(),
            commits: HashMap::new(),
            backing: None,
            pending: Evidence::default(),
            coverage_trial: false,
            preloaded: None,
        }
    }

    pub(crate) fn for_hook(repo: &GitRepo, scope: Scope, reuse: bool) -> Self {
        Self { backing: HookCache::open(repo, scope, reuse), ..Self::memory_only() }
    }

    fn lookup(&mut self, oid: &GitOid) -> Option<Fact> {
        if let Some(HookCache::Frontier(f)) = &mut self.backing { f.lookup(oid) } else { None }
    }

    pub(super) fn record_input(&mut self, oid: &GitOid) {
        if let Some(HookCache::Frontier(f)) = &mut self.backing {
            f.record_input(oid);
        }
    }

    pub(super) fn load_cut(&mut self, oid: &GitOid) {
        let (d, h3, legacy, stamp) = match self.lookup(oid) {
            Some(Fact::Carrying(d, h3, n)) => (d, h3, n, ClosedStamp::Legacy),
            Some(Fact::Named(d, h3, n)) => (d, h3, n, ClosedStamp::Named),
            Some(Fact::Plain(d, h3, n)) => (d, h3, n, ClosedStamp::Plain),
            _ => return,
        };
        self.commits.insert(*oid, CommitMemo::Cut(d, VerifiedCommitInfo::complete(legacy, stamp, h3)));
    }

    pub(super) fn get_verified(&self, oid: &GitOid) -> Option<&VerifiedCommitInfo> {
        self.commits.get(oid)?.verified()
    }

    pub(super) fn saw_tree(&self, oid: &GitOid) -> bool {
        self.trees.contains_key(oid)
    }

    pub(super) fn saw_blob(&self, oid: &GitOid) -> bool {
        self.blobs.contains_key(oid)
    }

    /// A detached claim could be about a subject behind a cut. Recheck the
    /// *whole* transaction without cuts before accepting any such result.
    pub(crate) fn needs_replay(&self) -> bool {
        !self.pending.is_empty() && (self.coverage_trial || self.used_frontier())
    }

    pub(super) fn used_frontier(&self) -> bool {
        matches!(&self.backing, Some(HookCache::Frontier(f)) if f.used)
    }

    /// Consume this operation, prioritizing cuts over trees and blobs when
    /// a run fills up. Digest-only, incomplete and restored entries stay out.
    pub(crate) fn into_hook(self) -> Option<(HookCache, impl Iterator<Item = (GitOid, Fact)>)> {
        let commits = self.commits.into_iter().filter_map(|(oid, m)| match m {
            CommitMemo::Checked(Value::Known(d), info) => Some((oid, info.fact(d)?)),
            _ => None,
        });
        let trees = self.trees.into_iter().filter_map(|(oid, m)| match m {
            TreeMemo::Computed(m) => Some((oid, Fact::Tree(m.digest?, m.height, m.legacy_gitlinks))),
            TreeMemo::Cut(_) => None,
        });
        let blobs = self.blobs.into_iter().map(|(oid, d)| (oid, Fact::Blob(d)));
        Some((self.backing?, commits.chain(trees).chain(blobs)))
    }

    pub(super) fn write_stamp(&mut self, repo: &GitRepo, bytes: &[u8]) -> Result<GitOid, super::ChainError> {
        use super::ChainError;
        let changed = || ChainError::store_failure("object store changed during stamping; retry");
        // The blob fallback compares exact fingerprints. Check immediately
        // before writing: Git can freshen an existing copy of the output.
        if let Some(cache @ HookCache::Blobs { .. }) = &self.backing
            && !cache.current()
        {
            return Err(changed());
        }
        let oid = repo.hash_object_write_oid(ObjKind::Commit, bytes).map_err(ChainError::store_failure)?;
        // A frontier can also validate the newly written loose commit.
        if let Some(HookCache::Frontier(f)) = &mut self.backing
            && !f.after_stamp()
            && f.used
        {
            return Err(changed());
        }
        Ok(oid)
    }

    pub(crate) fn persist_stamp(self) {
        if let Some((cache, facts)) = self.into_hook() {
            cache.publish(None, facts);
        }
    }

    pub fn get_blob_oid(&self, oid: &GitOid) -> Option<B3Digest> {
        self.blobs.get(oid).copied()
    }

    pub fn get_blob(&self, oid: &Oid) -> Option<B3Digest> {
        self.get_blob_oid(&GitOid::Sha1(*oid))
    }

    pub(super) fn blob(&mut self, oid: &GitOid) -> Option<B3Digest> {
        if let Some(d) = self.get_blob_oid(oid) {
            return Some(d);
        }
        if let Some(Fact::Blob(d)) = self.lookup(oid) {
            return Some(d);
        }
        let HookCache::Blobs { disk, used } = self.backing.as_mut()? else {
            return None;
        };
        let d = disk.get_blob(oid)?;
        *used = true;
        // Unlike a frontier hit, this row must go to the Notebook.
        self.blobs.insert(*oid, d);
        Some(d)
    }

    pub(super) fn put_blob(&mut self, oid: GitOid, dig: B3Digest) {
        self.record_input(&oid);
        if let Some(HookCache::Blobs { disk, .. }) = &mut self.backing {
            disk.put_blob(oid, dig);
        }
        self.blobs.insert(oid, dig);
    }

    pub fn get_tree_plain_oid(&self, oid: &GitOid) -> Option<(B3Digest, usize)> {
        let m = self.trees.get(oid)?.memo();
        Some((m.digest?, m.height))
    }

    pub fn get_tree_plain(&self, oid: &Oid) -> Option<(B3Digest, usize)> {
        self.get_tree_plain_oid(&GitOid::Sha1(*oid))
    }

    pub(super) fn get_plain_tree_memo(&mut self, oid: &GitOid) -> Option<PlainTreeMemo> {
        if let Some(hit) = self.trees.get(oid) {
            return Some(hit.memo());
        }
        let Fact::Tree(d, height, legacy_gitlinks) = self.lookup(oid)? else { return None };
        let memo = PlainTreeMemo { height, legacy_gitlinks, digest: Some(d) };
        self.trees.insert(*oid, TreeMemo::Cut(memo));
        Some(memo)
    }

    pub(super) fn put_tree_plain(&mut self, oid: GitOid, memo: PlainTreeMemo) {
        if memo.digest.is_some() || !self.trees.contains_key(&oid) {
            self.trees.insert(oid, TreeMemo::Computed(memo));
        }
    }

    pub fn get_commit_oid(&self, oid: &GitOid) -> Option<B3Digest> {
        match self.commits.get(oid)?.value() {
            Value::Known(d) => Some(d),
            _ => None,
        }
    }

    pub fn get_commit(&self, oid: &Oid) -> Option<B3Digest> {
        self.get_commit_oid(&GitOid::Sha1(*oid))
    }

    pub(super) fn verified_count(&self) -> usize {
        self.commits.values().filter(|m| m.verified().is_some_and(|info| info.status == super::verify::CommitmentStatus::Verified)).count()
    }

    /// Computed blob, plain tree and commit digests. Excludes already
    /// covered cuts and operation-local trees with gitlink assertions.
    pub fn iter_computed_digests(&self) -> impl Iterator<Item = (ObjKind, GitOid, B3Digest)> + '_ {
        let blobs = self.blobs.iter().map(|(&oid, &d)| (ObjKind::Blob, oid, d));
        let trees = self.trees.iter().filter_map(|(&oid, &m)| match m {
            TreeMemo::Computed(m) => Some((ObjKind::Tree, oid, m.digest?)),
            TreeMemo::Cut(_) => None,
        });
        let commits = self.commits.iter().filter_map(|(&oid, m)| match m {
            CommitMemo::Checked(Value::Known(d), _) | CommitMemo::DigestOnly(Value::Known(d)) => Some((ObjKind::Commit, oid, *d)),
            _ => None,
        });
        blobs.chain(trees).chain(commits)
    }
}

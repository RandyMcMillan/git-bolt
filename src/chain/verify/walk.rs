//! One post-order verification walk. H1 and H3 see the same raw graph;
//! expectations are comparisons, never a shortcut for measuring H3.

use super::{CommitmentStatus, VerifiedCommitInfo, WalkScratch, header_mismatch};
use crate::cache::merge_pack_deps;
use crate::canonical::{B3Digest, ContextKeys, build_canonical_commit, build_canonical_commit_v3, hash_with_context_key};
use crate::chain::hash::{compute_tree_digest_with_coverage, ensure_oid_matches_repo, staged_lookup};
use crate::chain::links::tree_map;
use crate::chain::parse::parse_commit_detailed;
use crate::chain::{ChainError, CommitClassOid, DigestCache, GitlinkOidMap, LinkReport, ParentCoverage};
use crate::git::{GitOid, GitRepo, MAX_METADATA_OBJECT_BYTES, ObjKind};
use std::collections::{BTreeSet, HashSet};

// Bound retained bodies across *all* pending frames. Re-read and compare the
// exact object on the way back up if a deep history would exceed the budget.
enum Body {
    Saved(Vec<u8>),
    Reload(B3Digest),
}

impl Body {
    const CONTEXT: &'static str = "git-bolt pending commit v1";

    fn save(raw: Vec<u8>, room: &mut usize) -> Self {
        if let Some(left) = room.checked_sub(raw.capacity()) {
            *room = left;
            Self::Saved(raw)
        } else {
            Self::Reload(hash_with_context_key(Self::CONTEXT, &raw))
        }
    }

    fn read(self, repo: &mut GitRepo, oid: GitOid, room: &mut usize) -> Result<Vec<u8>, ChainError> {
        match self {
            Self::Saved(raw) => {
                *room += raw.capacity();
                Ok(raw)
            }
            Self::Reload(expected) => {
                let (kind, raw) = repo.read_object_oid(&oid).map_err(ChainError::store)?;
                if kind != ObjKind::Commit || hash_with_context_key(Self::CONTEXT, &raw) != expected {
                    return Err(ChainError::store_failure(format!("commit {} changed during verification", oid.to_hex())));
                }
                Ok(raw)
            }
        }
    }
}

struct Pending {
    body: Body,
    parents: Vec<GitOid>,
    tree_h1: B3Digest,
    expected_h1: Option<Vec<B3Digest>>,
    info: VerifiedCommitInfo,
    graft: bool,
}

impl Pending {
    fn finish(
        self,
        oid: GitOid,
        repo: &mut GitRepo,
        ctx: &ContextKeys,
        cache: &DigestCache,
        scratch: &mut WalkScratch,
        room: &mut usize,
    ) -> Result<(), ChainError> {
        let Self { body, parents, tree_h1, expected_h1, mut info, graft } = self;
        let mut h1 = Vec::with_capacity(parents.len());
        let mut h3 = Vec::with_capacity(parents.len());
        if graft {
            info.reachable_grafts.insert(oid);
        } else {
            for (idx, p) in parents.iter().enumerate() {
                let parent = scratch.get_verified(cache, p).ok_or_else(|| ChainError::malformed("missing verified parent"))?;
                info.reachable_grafts.extend(&parent.reachable_grafts);
                info.pack_deps = merge_pack_deps(info.pack_deps.take(), parent.pack_deps.as_ref());
                if let Some((actual_p, _)) = staged_lookup(&scratch.digests, cache, p) {
                    if let Some(exp_p) = expected_h1.as_ref().and_then(|ps| ps.get(idx)) {
                        if actual_p != *exp_p {
                            return Err(header_mismatch(format_args!("bolt-parent #{idx}"), &oid, exp_p, &actual_p));
                        }
                    }
                    h1.push(actual_p);
                }
                if let Some(d) = parent.links.digest {
                    h3.push(d);
                    if info.links.parents[idx] == ParentCoverage::Unchecked {
                        // Provisional until every named observation passes reconciliation.
                        info.links.parents[idx] = ParentCoverage::Verified;
                    }
                }
            }
        }
        let raw = body.read(repo, oid, room)?;
        // A historical carrying commit can supply its own H1 at a permitted
        // shallow boundary. Do not extend this legacy exception to H3.
        let h1 = expected_h1.as_deref().unwrap_or(&h1);
        let historical = if h1.len() == parents.len() {
            let cached = if info.can_cache_verified { cache.historical_digest(&oid) } else { None };
            let digest = cached.unwrap_or_else(|| ctx.hash_commit(&build_canonical_commit(&tree_h1, h1, &raw)));
            scratch.digests.insert(oid, (digest, info.pack_deps.clone()));
            Some(digest)
        } else {
            None
        };
        info.links.digest = match info.links.tree_digest {
            Some(tree) if h3.len() == parents.len() => {
                if info.links.records == 0 && tree == tree_h1 && h1 == h3 && historical.is_some() {
                    historical
                } else {
                    Some(ctx.hash_commit(&build_canonical_commit_v3(&tree, &h3, &raw)))
                }
            }
            _ => None,
        };
        if info.links.verified() {
            info.status = CommitmentStatus::Verified;
        }
        if info.status == CommitmentStatus::Verified {
            scratch.carrying_commits += 1;
        } else {
            info.can_cache_verified = false;
            scratch.plain_commits += 1;
        }
        scratch.verified.insert(oid, info);
        Ok(())
    }
}

pub(super) fn walk_unverified_chain(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    cache: &mut DigestCache,
    allow_shallow: bool,
    scratch: &mut WalkScratch,
) -> Result<(), ChainError> {
    ensure_oid_matches_repo(repo, tip)?;
    let mut stack: Vec<(GitOid, Option<Pending>)> = vec![(*tip, None)];
    let mut room = MAX_METADATA_OBJECT_BYTES;
    let mut active = HashSet::new();
    let mut observations = cache.pending.clone();
    let empty = GitlinkOidMap::new();
    while let Some((oid, pending)) = stack.pop() {
        if let Some(pending) = pending {
            active.remove(&oid);
            pending.finish(oid, repo, ctx, cache, scratch, &mut room)?;
            continue;
        }
        if scratch.is_verified(cache, &oid) {
            continue;
        }
        if !active.insert(oid) {
            return Err(ChainError::mismatch(format!("commit graph cycle at {}", oid.to_hex())));
        }
        let (kind, raw) = repo.read_object_oid(&oid).map_err(ChainError::store)?;
        if kind != ObjKind::Commit {
            return Err(ChainError::malformed(format!("expected commit for {}, got {}", oid.to_hex(), kind.as_str())));
        }
        let mut records = Vec::new();
        let parsed = parse_commit_detailed(raw, repo.object_format, Some(&mut records)).map_err(|(err, unknown)| {
            if oid == *tip {
                scratch.tip_unknown = unknown;
            }
            err
        })?;
        if oid == *tip {
            scratch.tip_unknown = parsed.unknown_algorithms.clone();
        }
        let is_graft = allow_shallow && repo.is_shallow_graft(&oid);
        // Always establish the context-free measurement too. Only that tree
        // digest belongs in the historical Notebook, never an overlay.
        let bare = compute_tree_digest_with_coverage(repo, ctx, &parsed.tree, &empty, cache)?;
        let legacy_map = match &parsed.class {
            CommitClassOid::Carrying { gitlinks, .. } => gitlinks,
            _ => &empty,
        };
        let (actual_tree, legacy_cov, tree_deps) =
            if legacy_map.is_empty() { bare } else { compute_tree_digest_with_coverage(repo, ctx, &parsed.tree, legacy_map, cache)? };
        let (tree_h3, tip_submodules) = match tree_map(&records, parsed.tree, legacy_map) {
            Some(map) if map == legacy_map => (Some(actual_tree), legacy_cov),
            Some(map) => {
                let (d, cov, _) = compute_tree_digest_with_coverage(repo, ctx, &parsed.tree, map, cache)?;
                (Some(d), cov)
            }
            None => (None, legacy_cov),
        };
        let links = LinkReport::plan(&parsed, &records, tree_h3);
        for record in records {
            observations.add(oid, record)?;
        }
        let mut unknown = parsed.unknown_algorithms;
        let (status, expected_h1) = match parsed.class {
            CommitClassOid::Carrying { expected_tree, expected_parents, .. } => {
                if actual_tree != expected_tree {
                    return Err(header_mismatch("bolt-tree", &oid, &expected_tree, &actual_tree));
                }
                (CommitmentStatus::Verified, Some(expected_parents))
            }
            _ if links.records > 0 => (CommitmentStatus::Stale, None),
            CommitClassOid::Stale => (CommitmentStatus::Stale, None),
            CommitClassOid::Plain => (CommitmentStatus::Absent, None),
            CommitClassOid::Unsupported => (CommitmentStatus::Unsupported { algorithms: std::mem::take(&mut unknown) }, None),
        };
        let pack_deps = if repo.has_shallow_grafts() { None } else { merge_pack_deps(cache.object_pack_deps(&oid), tree_deps.as_ref()) };
        let info = VerifiedCommitInfo {
            links,
            status,
            reachable_grafts: BTreeSet::new(),
            tip_submodules,
            can_cache_verified: pack_deps.is_some() && tip_submodules.asserted_blake3_gitlinks == 0 && unknown.is_empty(),
            unknown_companion_algorithms: unknown,
            pack_deps,
        };
        let pos = stack.len();
        stack.push((oid, None));
        if !is_graft {
            for &p in parsed.parents.iter().rev() {
                if !scratch.is_verified(cache, &p) {
                    stack.push((p, None));
                }
            }
        }
        stack[pos].1 =
            Some(Pending { body: Body::save(parsed.raw, &mut room), parents: parsed.parents, tree_h1: actual_tree, expected_h1, info, graft: is_graft });
    }
    scratch.pending = Some(observations.reconcile(repo, ctx, cache, &scratch.verified)?);
    Ok(())
}

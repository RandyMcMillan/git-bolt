//! Read-only local SHA-1/SHA-256 -> BLAKE3 collision notebook (`git bolt scan`).
//!
//! Purely read-only toward Git: never modifies `.git/objects`, `.git/config`,
//! commits, or signing keys. Records `(kind, git_oid) -> b3_digest` in an
//! append-only local TSV file (`# git-bolt-notebook-v1`) and fails closed with
//! an explicit collision report if any already-recorded Git object ID ever
//! appears with a different canonical 256-bit BLAKE3 digest.

mod continuity;
pub(crate) use continuity::HookMerge;

use crate::anchor::peel_ref_with_anchors;
use crate::canonical::{B3Digest, ContextKeys, sanitize_for_tty};
use crate::chain::{VerifySession, verify_ref_commit_in_session};
use crate::error::{BoltError, FailureKind};
use crate::evidence;
use crate::git::{GitOid, GitRepo, MAX_METADATA_OBJECT_BYTES, ObjKind, StoreErrorKind};
use crate::hex::{decode_lower_hex, to_hex};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const HEADER: &str = "# git-bolt-notebook-v1";
const MAX_NOTEBOOK_BYTES: u64 = 256 * 1024 * 1024;
const NOTEBOOK_RECOVERY_HINT: &str = " (hint: set GIT_BOLT_NOTEBOOK=<writable-dir>, set GIT_BOLT_NO_NOTEBOOK=1, or run `git bolt disable`)";
static SAVE_SEQ: AtomicU64 = AtomicU64::new(0);

fn parent_or_dot(path: &Path) -> &Path {
    path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."))
}

fn with_notebook_hint(err: String) -> String {
    if err.contains("GIT_BOLT_NOTEBOOK") { err } else { format!("{err}{NOTEBOOK_RECOVERY_HINT}") }
}

fn private_open_options(private_mode: bool) -> OpenOptions {
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    if private_mode {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private_mode;
    opts
}

pub(crate) fn create_unique_temp_file(dir: &Path, stem: &str, private_mode: bool) -> Result<(PathBuf, File), String> {
    let mut opts = private_open_options(private_mode);
    opts.create_new(true);
    let mut last_err = None;
    for _ in 0..8 {
        let seq = SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let cand = dir.join(format!(".{stem}.bolt.tmp.{}.{nanos}.{seq}", std::process::id()));
        match opts.open(&cand) {
            Ok(f) => return Ok((cand, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_err = Some(e),
            Err(e) => return Err(format!("open temp file {}: {e}", cand.display())),
        }
    }
    Err(format!("open temp file in {}: {}", dir.display(), last_err.unwrap()))
}

pub(crate) struct TempFileGuard(pub(crate) Option<PathBuf>);
impl TempFileGuard {
    pub(crate) fn disarm(&mut self) {
        self.0 = None;
    }
}
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Create `dir` (and parents). Only sets `0700` on Unix when `dir` did not already exist
/// so passing `--notebook ./notebook.tsv` or `--alert-log /tmp/alerts.log` never alters
/// permissions of an existing unrelated parent directory.
pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    let existed = fs::symlink_metadata(dir).is_ok();
    fs::create_dir_all(dir).map_err(|e| format!("create dir {}: {e}", dir.display()))?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Probe whether the notebook path (directory or flat `.tsv` file) can be written to
/// without modifying any existing notebook data (used by `git bolt doctor`).
pub(crate) fn check_notebook_writable(path: &Path) -> Result<(), String> {
    let probe_dir = if Notebook::is_single_file_path(path) { parent_or_dot(path) } else { path };
    refuse_symlink(path)?;
    // Walk up to the nearest existing ancestor if the notebook directory hasn't been created yet.
    let mut cur = probe_dir;
    while fs::symlink_metadata(cur).is_err() {
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            Some(_) if cur != Path::new(".") => cur = Path::new("."),
            _ => break,
        }
    }
    let meta = fs::metadata(cur).map_err(|e| with_notebook_hint(format!("inspect {}: {e}", cur.display())))?;
    if !meta.is_dir() {
        return Err(with_notebook_hint(format!("{} is not a directory", cur.display())));
    }
    let (probe, f) =
        create_unique_temp_file(cur, "git-bolt-doctor-probe", true).map_err(|e| with_notebook_hint(format!("{} is not writable ({e})", path.display())))?;
    drop(f);
    let _ = fs::remove_file(&probe);
    Ok(())
}

/// Refuse to read or overwrite a symlinked path.
pub(crate) fn refuse_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to read or overwrite symlinked path {}", path.display()));
        }
    }
    Ok(())
}

/// Open a regular (non-symlink) file bounded by `max_bytes`, returning `Ok(None)` only on `NotFound`.
pub(crate) fn open_bounded_regular_file_opt(path: &Path, max_bytes: u64, label: &str) -> Result<Option<File>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat {label} {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to read symlinked {label} {}", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("refusing to read non-regular {label} {}", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!("{label} {} exceeds {max_bytes}-byte safety limit", path.display()));
    }
    let file = File::open(path).map_err(|e| format!("open {label} {}: {e}", path.display()))?;
    let fmeta = file.metadata().map_err(|e| format!("fstat {label} {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!("refusing to read non-regular {label} {}", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() {
            return Err(format!("refusing to read swapped {label} {}", path.display()));
        }
    }
    Ok(Some(file))
}

/// Read raw bytes of a regular (non-symlink) file bounded by `max_bytes`, returning `Ok(None)` on `NotFound`.
pub(crate) fn read_bounded_regular_bytes_opt(path: &Path, max_bytes: u64, label: &str) -> Result<Option<Vec<u8>>, String> {
    let Some(file) = open_bounded_regular_file_opt(path, max_bytes, label)? else {
        return Ok(None);
    };
    let mut raw = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut raw).map_err(|e| format!("read {label} {}: {e}", path.display()))?;
    if raw.len() as u64 > max_bytes {
        return Err(format!("{label} {} exceeds {max_bytes}-byte safety limit", path.display()));
    }
    Ok(Some(raw))
}

/// Read a regular (non-symlink) UTF-8 file bounded by `MAX_METADATA_OBJECT_BYTES`.
pub(crate) fn read_bounded_regular_file(path: &Path) -> Result<String, String> {
    let raw =
        read_bounded_regular_bytes_opt(path, MAX_METADATA_OBJECT_BYTES as u64, "file")?.ok_or_else(|| format!("stat {}: file not found", path.display()))?;
    String::from_utf8(raw).map_err(|_| format!("file {} is not valid UTF-8", path.display()))
}

/// Atomically write `path` via a unique `create_new` sibling temp file + `sync_all` + rename,
/// refusing symlink targets. When `private_mode` is true, creates the parent dir as `0700`
/// and the file as `0600` on Unix.
pub(crate) fn atomic_write_new_file<F>(path: &Path, private_mode: bool, write_fn: F) -> Result<(), String>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<(), String>,
{
    refuse_symlink(path)?;
    let parent = parent_or_dot(path);
    if private_mode {
        ensure_private_dir(parent)?;
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let (tmp_path, file) = create_unique_temp_file(parent, file_name, private_mode)?;
    let mut guard = TempFileGuard(Some(tmp_path.clone()));
    let mut w = BufWriter::new(file);
    write_fn(&mut w)?;
    let file = w.into_inner().map_err(|e| format!("flush temp file {}: {}", tmp_path.display(), e.error()))?;
    file.sync_all().map_err(|e| format!("sync temp file {}: {e}", tmp_path.display()))?;
    drop(file);
    fs::rename(&tmp_path, path).map_err(|e| format!("rename {} -> {}: {e}", tmp_path.display(), path.display()))?;
    guard.disarm();
    Ok(())
}

/// The Notebook's files: the one flat file, or the `<00..ff>.tsv` shards present in the
/// directory, in name order. None where the path does not exist; a symlink is refused.
fn notebook_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("inspect notebook {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to read symlinked notebook {}", path.display()));
    }
    if meta.file_type().is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(path).map_err(|e| format!("read notebook dir {}: {e}", path.display()))? {
        let p = entry.map_err(|e| format!("read notebook dir entry: {e}"))?.path();
        let is_shard =
            p.file_name().and_then(|n| n.to_str()).and_then(|s| s.strip_suffix(".tsv")).is_some_and(|stem| stem.len() == 2 && crate::hex::is_lower_hex(stem));
        if is_shard {
            files.push(p);
        }
    }
    files.sort();
    Ok(files)
}

/// A damaged Notebook file's bytes, safe in a backup beside it. Only `backup_unchanged`
/// makes one and the rewrite takes one, so the rewrite cannot come first.
struct BackedUp(PathBuf);

/// A conflicting Notebook file's exact bytes AND watch notes for every conflicting Git ID,
/// durably saved in `evidence/`. Only `save_conflict_evidence` makes one and
/// `rewrite_without_conflicts` takes one, so the rewrite cannot happen before evidence is saved.
struct ConflictEvidenceSaved {
    snapshot: PathBuf,
    evidence_dir: PathBuf,
}

fn format_conflict_watch_notes(shard_name: &str, snap_label: &str, oid: GitOid, pairs: &BTreeSet<(ObjKind, B3Digest)>) -> Vec<String> {
    let oid_hex = oid.to_hex();
    let limit = crate::evidence::MAX_WATCH_NOTE_BYTES as usize;
    let base_header = format!("set aside conflicting Notebook records\nsource: {shard_name}\nsnapshot: {snap_label}\n");
    let lines: Vec<String> = pairs.iter().map(|(kind, b3)| format!("record: {} {oid_hex} blake3:{}\n", kind.as_str(), to_hex(b3))).collect();
    let part_reserve = 32usize;
    let mut chunks: Vec<Vec<String>> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut cur_len = base_header.len() + part_reserve;
    for line in lines {
        if !cur.is_empty() && cur_len + line.len() > limit {
            chunks.push(cur);
            cur = Vec::new();
            cur_len = base_header.len() + part_reserve;
        }
        cur_len += line.len();
        cur.push(line);
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    let total = chunks.len();
    chunks
        .into_iter()
        .enumerate()
        .map(|(idx, body)| {
            let mut note = base_header.clone();
            if total > 1 {
                note.push_str(&format!("part: {}/{total}\n", idx + 1));
            }
            for line in body {
                note.push_str(&line);
            }
            note
        })
        .collect()
}

fn save_conflict_evidence(
    notebook_root: &Path,
    file: &Path,
    raw: &[u8],
    conflicts: &BTreeMap<GitOid, BTreeSet<(ObjKind, B3Digest)>>,
) -> Result<ConflictEvidenceSaved, String> {
    let ev_dir = crate::evidence::evidence_dir_for_notebook(notebook_root);
    let shard_name = file.file_name().and_then(|n| n.to_str()).unwrap_or("notebook");
    let snapshot = crate::evidence::save_notebook_snapshot(&ev_dir, shard_name, raw)?.into_inner();
    let snap_label = snapshot.file_name().and_then(|n| n.to_str()).unwrap_or("snapshot");
    for (&oid, pairs) in conflicts {
        for note in format_conflict_watch_notes(shard_name, snap_label, oid, pairs) {
            crate::evidence::save_watch_note(&ev_dir, oid, &note)?;
        }
    }
    Ok(ConflictEvidenceSaved { snapshot, evidence_dir: ev_dir })
}

/// Make a new name in `dir` durable. Windows has no way to sync a directory.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    if cfg!(unix) { File::open(dir)?.sync_all() } else { Ok(()) }
}

/// Copy a damaged Notebook file's bytes, unchanged, to a new file beside it: the first
/// `<name>.damaged-N` that no earlier backup has. The copy and its name are synced before
/// the caller rewrites the original, so a crash between the two leaves the damaged file in
/// place and still refused. A copy that could not be completed is removed.
fn backup_unchanged(file: &Path, raw: &[u8]) -> Result<BackedUp, String> {
    let name = file.file_name().ok_or_else(|| format!("notebook {} has no file name", file.display()))?;
    let mut opts = private_open_options(true);
    opts.create_new(true);
    for n in 1..=9999u32 {
        let mut backup_name = name.to_os_string();
        backup_name.push(format!(".damaged-{n}"));
        let backup = file.with_file_name(backup_name);
        match opts.open(&backup) {
            Ok(mut f) => {
                let written = f.write_all(raw).and_then(|()| f.sync_all()).and_then(|()| sync_dir(parent_or_dot(file)));
                return written.map(|()| BackedUp(backup.clone())).map_err(|e| {
                    let _ = fs::remove_file(&backup);
                    format!("write backup {}: {e}", backup.display())
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("create backup {}: {e}", backup.display())),
        }
    }
    Err(format!("{} has 9999 backups already; remove some", file.display()))
}

/// A file's owner and mode as the OS reports them, for a file that cannot be read.
fn owner_and_mode(file: &Path) -> String {
    #[cfg(unix)]
    if let Ok(m) = fs::symlink_metadata(file) {
        use std::os::unix::fs::MetadataExt;
        return format!(" (owner uid {}, mode {:04o})", m.uid(), m.mode() & 0o7777);
    }
    let _ = file;
    String::new()
}

/// What `git bolt doctor --repair` did with one Notebook file that does not load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Repair {
    /// Every record that parses is kept in the rewritten file; the damaged file is,
    /// unchanged, at `backup`.
    Repaired { kept: usize, dropped: usize, cause: String, backup: PathBuf },
    /// `--set-aside-conflicts`: unchanged conflicting file and watch notes for every
    /// conflicting Git ID were saved into `evidence_dir` first, then the active file was
    /// rewritten with every non-conflicting parseable record (never guessing a winner).
    ConflictsSetAside { kept: usize, dropped: usize, set_aside: usize, cause: String, evidence_snapshot: PathBuf, evidence_dir: PathBuf },
    /// Left exactly as it was because it holds a Git ID under two records (recoverable with
    /// `--set-aside-conflicts`).
    RefusedConflict(String),
    /// Left exactly as it was for another reason (e.g. unreadable file or failed backup).
    Refused(String),
}

/// Cross-platform OS advisory file lock (kernel-released automatically on process exit,
/// SIGINT, or SIGKILL — zero stale lockfiles).
pub(crate) struct FileLock(File);

impl FileLock {
    pub(crate) fn acquire(target_path: &Path) -> Result<Self, String> {
        let parent = parent_or_dot(target_path);
        ensure_private_dir(parent)?;
        let fname = target_path.file_name().and_then(|n| n.to_str()).unwrap_or("lock");
        let lock_path = parent.join(format!(".{fname}.lock"));
        refuse_symlink(&lock_path)?;
        let mut opts = private_open_options(true);
        opts.read(true).create(true);
        let file = opts.open(&lock_path).map_err(|e| format!("open lock {}: {e}", lock_path.display()))?;
        let fmeta = file.metadata().map_err(|e| format!("fstat lock {}: {e}", lock_path.display()))?;
        if !fmeta.file_type().is_file() {
            return Err(format!("refusing non-regular lock file {}", lock_path.display()));
        }
        refuse_symlink(&lock_path)?;
        for _ in 0..200 {
            match file.try_lock() {
                Ok(()) => return Ok(Self(file)),
                Err(fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(50)),
                Err(fs::TryLockError::Error(e)) => return Err(format!("acquire lock {}: {e}", lock_path.display())),
            }
        }
        Err(format!("timed out waiting for lock {}", lock_path.display()))
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Outcome of recording a single `(ObjKind, GitOid) -> B3Digest` observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordOutcome {
    Added,
    Matched,
}

/// Cryptographic collision alarm: the same Git object ID produced two distinct
/// canonical 256-bit BLAKE3 digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordMismatch {
    pub kind: ObjKind,
    pub oid: GitOid,
    pub recorded: B3Digest,
    pub observed: B3Digest,
}

impl std::fmt::Display for RecordMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} ({}): the Notebook recorded blake3:{}, these bytes have blake3:{}",
            self.kind.as_str(),
            self.oid.to_hex(),
            self.oid.format().as_str(),
            to_hex(&self.recorded),
            to_hex(&self.observed),
        )
    }
}

/// Summary of a clean `scan_repo` pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanReport {
    pub refs_checked: usize,
    pub commits_checked: usize,
    pub trees_checked: usize,
    pub blobs_checked: usize,
    pub added: usize,
    pub matched: usize,
    pub total_entries: usize,
}

/// Append-only local `GitOid -> (ObjKind, B3Digest)` collision notebook.
/// Keyed by `GitOid` alone so cross-type OID reuse is unrepresentable by construction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Notebook {
    entries: BTreeMap<GitOid, (ObjKind, B3Digest)>,
}

/// Compared under the writer lock, but not written yet. A hook can still
/// discard this merge and repeat a cold walk when the storage check misses.
struct PreparedMerge {
    counts: (usize, usize, usize),
    dirty: Vec<(PathBuf, Notebook)>,
}

impl PreparedMerge {
    fn save(self) -> Result<(usize, usize, usize), String> {
        for (target, nb) in self.dirty {
            nb.write_validated(&target)?;
        }
        Ok(self.counts)
    }
}

impl Notebook {
    /// Resolve the default sharded notebook directory:
    /// `$GIT_BOLT_NOTEBOOK`, else `$XDG_DATA_HOME/git-bolt/notebook`,
    /// else `$HOME/.local/share/git-bolt/notebook` (on Windows:
    /// `%LOCALAPPDATA%\git-bolt\notebook` or `%USERPROFILE%\.local\share\git-bolt\notebook`).
    ///
    /// Supports a 256-way sharded directory (`<dir>/<00..ff>.tsv`) or a single `.tsv` file.
    /// A merge loads each shard touched by the observations, even if every entry matches.
    pub fn default_path() -> Result<PathBuf, String> {
        if let Some(p) = env::var_os("GIT_BOLT_NOTEBOOK").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(p));
        }
        if let Some(xdg) = env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join("git-bolt").join("notebook"));
        }
        #[cfg(windows)]
        if let Some(local) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(local).join("git-bolt").join("notebook"));
        }
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .or_else(|| env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
            .ok_or_else(|| "cannot determine home directory (set GIT_BOLT_NOTEBOOK or --notebook)".to_string())?;
        Ok(PathBuf::from(home).join(".local").join("share").join("git-bolt").join("notebook"))
    }

    /// True if `path` should be treated as a single flat `.tsv` file rather than
    /// a 256-way sharded `<dir>/<00..ff>.tsv` directory.
    pub fn is_single_file_path(path: &Path) -> bool {
        if let Ok(meta) = fs::symlink_metadata(path) {
            return meta.file_type().is_file();
        }
        path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("tsv"))
    }

    /// Count total entries across a single-file notebook or a 256-way sharded directory.
    /// Returns `Ok(0)` only when the path genuinely does not exist; permission, symlink, or parse errors fail closed.
    pub fn count_entries_at(path: &Path) -> Result<usize, String> {
        let mut total = 0usize;
        for file in notebook_files(path)? {
            total += Self::load(&file)?.len();
        }
        Ok(total)
    }

    /// `git bolt doctor --repair`: under the writer lock, repair each Notebook file that
    /// does not load, and say what was done with each. A file that loads is not touched.
    pub fn repair_at(path: &Path) -> Result<Vec<(PathBuf, Repair)>, String> {
        Self::repair_at_options(path, false)
    }

    /// `git bolt doctor --repair [--set-aside-conflicts]`: under the writer lock, repair each
    /// Notebook file that does not load.
    ///
    /// With `set_aside_conflicts == false`, a file holding one Git ID under two records is
    /// refused unchanged (`Repair::RefusedConflict`). With `set_aside_conflicts == true`, the
    /// unchanged shard and watch notes for every conflicting Git ID are first written into
    /// `evidence/` (enforced in types by `ConflictEvidenceSaved`), and then the active file is
    /// rewritten with only the non-conflicting parseable records. Unreadable files are always
    /// refused unchanged.
    pub fn repair_at_options(path: &Path, set_aside_conflicts: bool) -> Result<Vec<(PathBuf, Repair)>, String> {
        if notebook_files(path)?.is_empty() {
            return Ok(Vec::new());
        }
        let _lock = Self::write_lock(path, Self::is_single_file_path(path))?;
        Ok(notebook_files(path)?.into_iter().filter_map(|file| Self::repair_file(path, &file, set_aside_conflicts).map(|repair| (file, repair))).collect())
    }

    /// `None` for a file that loads. The file is read once, and that one snapshot is
    /// judged, backed up/saved, and salvaged: no file is rewritten on the word of an earlier read.
    fn repair_file(notebook_root: &Path, file: &Path, set_aside_conflicts: bool) -> Option<Repair> {
        let read = read_bounded_regular_bytes_opt(file, MAX_NOTEBOOK_BYTES, "notebook")
            .and_then(|raw| raw.ok_or_else(|| format!("notebook {} is gone", file.display())));
        let raw = match read {
            Ok(raw) => raw,
            Err(e) => return Some(Repair::Refused(format!("{e}{}", owner_and_mode(file)))),
        };
        if Self::parse_reader_bounded(Cursor::new(&raw), MAX_NOTEBOOK_BYTES).is_ok() {
            return None;
        }
        if !set_aside_conflicts {
            let (kept, dropped, cause) = match Self::salvage(&raw) {
                Ok(found) => found,
                Err(conflict) => return Some(Repair::RefusedConflict(format!("notebook {}: {conflict}", file.display()))),
            };
            return Some(match backup_unchanged(file, &raw).and_then(|backup| kept.rewrite(file, backup)) {
                Ok(backup) => Repair::Repaired { kept: kept.len(), dropped, cause, backup },
                Err(e) => Repair::Refused(e),
            });
        }
        let (kept, dropped, conflicts, cause) = Self::salvage_setting_aside(&raw);
        if conflicts.is_empty() {
            return Some(match backup_unchanged(file, &raw).and_then(|backup| kept.rewrite(file, backup)) {
                Ok(backup) => Repair::Repaired { kept: kept.len(), dropped, cause, backup },
                Err(e) => Repair::Refused(e),
            });
        }
        let set_aside = conflicts.len();
        Some(match save_conflict_evidence(notebook_root, file, &raw, &conflicts).and_then(|saved| kept.rewrite_without_conflicts(file, saved)) {
            Ok((evidence_snapshot, evidence_dir)) => Repair::ConflictsSetAside { kept: kept.len(), dropped, set_aside, cause, evidence_snapshot, evidence_dir },
            Err(e) => Repair::Refused(e),
        })
    }

    /// Replace a damaged file with these records. It takes that file's backup, which only
    /// `backup_unchanged` makes, and gives back where the backup is.
    fn rewrite(&self, file: &Path, backup: BackedUp) -> Result<PathBuf, String> {
        self.save(file).map(|()| backup.0)
    }

    /// Replace a conflicting file with the non-conflicting records. Requires the
    /// `ConflictEvidenceSaved` witness that only `save_conflict_evidence` constructs.
    fn rewrite_without_conflicts(&self, file: &Path, saved: ConflictEvidenceSaved) -> Result<(PathBuf, PathBuf), String> {
        self.save(file).map(|()| (saved.snapshot, saved.evidence_dir))
    }

    /// The two records one Git ID has in a file: the one kept so far and the one at `lineno`.
    fn two_records(&self, lineno: usize, kind: ObjKind, oid: GitOid, b3: B3Digest) -> String {
        let (first_kind, first_b3) = self.entries[&oid];
        let id = oid.to_hex();
        format!(
            "line {lineno}: one Git ID under two records: {} {id} blake3:{} and {} {id} blake3:{}",
            first_kind.as_str(),
            to_hex(&first_b3),
            kind.as_str(),
            to_hex(&b3)
        )
    }

    /// Every record of a damaged file that parses, the number of lines that are no record,
    /// and the damage as seen. `Err`, naming both records, where two share a Git ID.
    fn salvage(raw: &[u8]) -> Result<(Self, usize, String), String> {
        let mut nb = Self::default();
        let (mut dropped, mut header, mut last_dropped) = (0usize, false, false);
        for (i, bytes) in raw.split(|&b| b == b'\n').enumerate() {
            let lineno = i + 1;
            let line = std::str::from_utf8(bytes).map(|l| l.strip_suffix('\r').unwrap_or(l));
            if lineno == 1 && line == Ok(HEADER) {
                header = true;
                continue;
            }
            last_dropped = false;
            match line.map_err(|_| String::new()).and_then(|l| Self::parse_record(lineno, l)) {
                Ok(None) => {}
                Ok(Some((kind, oid, b3))) => nb.check_and_record(kind, oid, b3).map(drop).map_err(|_| nb.two_records(lineno, kind, oid, b3))?,
                Err(_) => {
                    dropped += 1;
                    last_dropped = true;
                }
            }
        }
        let mut seen = Vec::new();
        if raw.is_empty() {
            seen.push("an empty file");
        } else if !header {
            seen.push("no header line");
        }
        if last_dropped {
            seen.push("its last line cut short");
        }
        if dropped > usize::from(last_dropped) {
            seen.push("lines that are no record");
        }
        Ok((nb, dropped, seen.join(", ")))
    }

    /// Like `salvage`, but sets aside every Git ID that appears under two or more distinct
    /// `(kind, blake3)` records: removes that ID completely from the kept Notebook (never
    /// guessing a winner) and returns all distinct records for each conflicting ID.
    fn salvage_setting_aside(raw: &[u8]) -> (Self, usize, BTreeMap<GitOid, BTreeSet<(ObjKind, B3Digest)>>, String) {
        let mut nb = Self::default();
        let mut conflicts: BTreeMap<GitOid, BTreeSet<(ObjKind, B3Digest)>> = BTreeMap::new();
        let (mut dropped, mut header, mut last_dropped) = (0usize, false, false);
        for (i, bytes) in raw.split(|&b| b == b'\n').enumerate() {
            let lineno = i + 1;
            let line = std::str::from_utf8(bytes).map(|l| l.strip_suffix('\r').unwrap_or(l));
            if lineno == 1 && line == Ok(HEADER) {
                header = true;
                continue;
            }
            last_dropped = false;
            match line.map_err(|_| String::new()).and_then(|l| Self::parse_record(lineno, l)) {
                Ok(None) => {}
                Ok(Some((kind, oid, b3))) => {
                    if let Some(pairs) = conflicts.get_mut(&oid) {
                        pairs.insert((kind, b3));
                    } else if let Some(&(prev_kind, prev_b3)) = nb.entries.get(&oid) {
                        if (prev_kind, prev_b3) != (kind, b3) {
                            nb.entries.remove(&oid);
                            let mut set = BTreeSet::new();
                            set.insert((prev_kind, prev_b3));
                            set.insert((kind, b3));
                            conflicts.insert(oid, set);
                        }
                    } else {
                        nb.entries.insert(oid, (kind, b3));
                    }
                }
                Err(_) => {
                    dropped += 1;
                    last_dropped = true;
                }
            }
        }
        let mut seen = Vec::new();
        if raw.is_empty() {
            seen.push("an empty file");
        } else if !header {
            seen.push("no header line");
        }
        if last_dropped {
            seen.push("its last line cut short");
        }
        if dropped > usize::from(last_dropped) {
            seen.push("lines that are no record");
        }
        if conflicts.len() == 1 {
            seen.push("conflicting records for one Git ID");
        } else if conflicts.len() > 1 {
            seen.push("conflicting records for multiple Git IDs");
        }
        (nb, dropped, conflicts, seen.join(", "))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, kind: ObjKind, oid: &GitOid) -> Option<B3Digest> {
        self.entries.get(oid).and_then(|&(k, d)| (k == kind).then_some(d))
    }

    /// Load a notebook from disk using a streaming line reader (capped at 256 MiB).
    /// A non-existent file yields an empty notebook; any symlink, non-regular file, truncated
    /// 0-byte file, malformed line, or conflicting duplicate/cross-type entry fails closed.
    pub fn load(path: &Path) -> Result<Self, String> {
        Self::load_typed(path).map_err(|e| e.message)
    }

    /// `load`, with the kind of each failure: a file that cannot be read or does not
    /// parse is one of git-bolt's own files damaged; one Git ID under two records is
    /// a finding of its own.
    pub(crate) fn load_typed(path: &Path) -> Result<Self, BoltError> {
        let Some(file) = open_bounded_regular_file_opt(path, MAX_NOTEBOOK_BYTES, "notebook").map_err(BoltError::own_files)? else {
            return Ok(Self::default());
        };
        Self::parse_reader_bounded(BufReader::new(file.take(MAX_NOTEBOOK_BYTES + 1)), MAX_NOTEBOOK_BYTES)
            .map_err(|e| e.prefix(format_args!("notebook {}", path.display())))
    }

    fn parse_reader_bounded<R: BufRead>(mut reader: R, max_bytes: u64) -> Result<Self, BoltError> {
        let mut line = String::new();
        let mut nb = Self::default();
        let mut lineno = 0usize;
        let mut total_bytes = 0u64;
        loop {
            line.clear();
            let n = reader.read_line(&mut line).map_err(|e| BoltError::own_files(format!("read: {e}")))?;
            if n == 0 {
                break;
            }
            total_bytes = total_bytes.saturating_add(n as u64);
            if total_bytes > max_bytes {
                return Err(BoltError::own_files(format!("exceeds {max_bytes}-byte safety limit")));
            }
            lineno += 1;
            let trimmed = line.strip_suffix('\n').unwrap_or(&line);
            let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
            if lineno == 1 {
                if trimmed != HEADER {
                    return Err(BoltError::own_files(format!("line 1: expected header {HEADER:?}")));
                }
                continue;
            }
            let Some((kind, oid, b3)) = Self::parse_record(lineno, trimmed).map_err(BoltError::own_files)? else {
                continue;
            };
            nb.check_and_record(kind, oid, b3).map(drop).map_err(|_| BoltError::two_records(nb.two_records(lineno, kind, oid, b3)))?;
        }
        if lineno == 0 {
            return Err(BoltError::own_files(format!("line 1: expected header {HEADER:?} (empty notebook file)")));
        }
        Ok(nb)
    }

    /// The record a line holds: `Ok(None)` for an empty line or a comment.
    fn parse_record(lineno: usize, line: &str) -> Result<Option<(ObjKind, GitOid, B3Digest)>, String> {
        if line.is_empty() || line.starts_with('#') {
            return Ok(None);
        }
        let mut parts = line.split('\t');
        let kind_s = parts.next().ok_or_else(|| format!("line {lineno}: missing object kind"))?;
        let oid_s = parts.next().ok_or_else(|| format!("line {lineno}: missing git oid"))?;
        let b3_s = parts.next().ok_or_else(|| format!("line {lineno}: missing blake3 digest"))?;
        if parts.next().is_some() {
            return Err(format!("line {lineno}: unexpected extra tab-separated column"));
        }
        let kind = match kind_s {
            "blob" => ObjKind::Blob,
            "tree" => ObjKind::Tree,
            "commit" => ObjKind::Commit,
            other => return Err(format!("line {lineno}: unsupported object kind {other:?}")),
        };
        let oid = GitOid::from_hex_auto(oid_s).map_err(|e| format!("line {lineno}: {e}"))?;
        let b3 = decode_lower_hex::<32>(b3_s).map_err(|e| format!("line {lineno}: invalid blake3 digest: {e}"))?;
        Ok(Some((kind, oid, b3)))
    }

    /// Parse strict `# git-bolt-notebook-v1` TSV text.
    /// Rejects truncated 0-byte files (`Notebook::load` handles `NotFound` separately).
    pub fn parse(raw: &str) -> Result<Self, String> {
        Self::parse_reader_bounded(Cursor::new(raw.as_bytes()), MAX_NOTEBOOK_BYTES).map_err(|e| e.message)
    }

    /// Check an observation against the notebook and record it if unseen.
    /// Never overwrites an existing entry; returns `Err(Collision)` on same-kind digest
    /// mismatch OR cross-type Git OID reuse (`blob`/`tree`/`commit` sharing one OID).
    pub fn check_and_record(&mut self, kind: ObjKind, oid: GitOid, observed: B3Digest) -> Result<RecordOutcome, RecordMismatch> {
        match self.entries.get(&oid) {
            Some(&(k, recorded)) if k == kind && recorded == observed => Ok(RecordOutcome::Matched),
            Some(&(_, recorded)) => Err(RecordMismatch { kind, oid, recorded, observed }),
            None => {
                self.entries.insert(oid, (kind, observed));
                Ok(RecordOutcome::Added)
            }
        }
    }

    fn validate_serializable(&self) -> Result<(), String> {
        let mut size = HEADER.len() as u64 + 1;
        for (oid, &(kind, _)) in &self.entries {
            if kind == ObjKind::Tag {
                return Err("notebook v1 does not support tag entries".into());
            }
            let row = kind.as_str().len() as u64 + 1 + oid.format().hex_len() as u64 + 1 + 64 + 1;
            size = size.checked_add(row).ok_or_else(|| "notebook serialized size overflow".to_string())?;
            if size > MAX_NOTEBOOK_BYTES {
                return Err(format!("notebook exceeds {MAX_NOTEBOOK_BYTES}-byte limit; use a sharded notebook directory"));
            }
        }
        Ok(())
    }

    fn write_validated(&self, path: &Path) -> Result<(), String> {
        atomic_write_new_file(path, true, |w| {
            writeln!(w, "{HEADER}").map_err(|e| format!("write notebook header: {e}"))?;
            for (&oid, &(kind, b3)) in &self.entries {
                writeln!(w, "{}\t{}\t{}", kind.as_str(), oid.to_hex(), to_hex(&b3)).map_err(|e| format!("write notebook entry: {e}"))?;
            }
            Ok(())
        })
        .map_err(with_notebook_hint)
    }

    /// Atomically persist the notebook to `path` (`0600` on Unix), refusing symlinks.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        self.validate_serializable()?;
        self.write_validated(path)
    }

    fn merge_iter(&mut self, observed: impl IntoIterator<Item = (ObjKind, GitOid, B3Digest)>) -> Result<(usize, usize), BoltError> {
        self.merge_iter_with_oids(observed).map_err(|f| f.err)
    }

    fn merge_iter_with_oids(&mut self, observed: impl IntoIterator<Item = (ObjKind, GitOid, B3Digest)>) -> Result<(usize, usize), MergeFailure> {
        let mut found: Vec<BoltError> = Vec::new();
        let mut oids: BTreeSet<GitOid> = BTreeSet::new();
        let mut staged: BTreeMap<GitOid, (ObjKind, B3Digest)> = BTreeMap::new();
        let mut matched = 0usize;
        for (kind, oid, dig) in observed {
            if kind == ObjKind::Tag {
                continue;
            }
            // What the Notebook recorded for this ID, or else what this run already read under it.
            let recorded = self.entries.get(&oid);
            match recorded.or_else(|| staged.get(&oid)) {
                Some(&(prev_kind, prev_dig)) if prev_kind == kind && prev_dig == dig => matched += 1,
                Some(&(prev_kind, prev_dig)) => {
                    oids.insert(oid);
                    found.push(if recorded.is_none() {
                        BoltError::seen_twice(format!(
                            "Git ID {}: read as a {} with blake3:{} and as a {} with blake3:{}",
                            oid.to_hex(),
                            prev_kind.as_str(),
                            to_hex(&prev_dig),
                            kind.as_str(),
                            to_hex(&dig)
                        ))
                    } else if prev_kind != kind {
                        BoltError::notebook_record(format!(
                            "Git ID {}: the Notebook recorded a {}, these bytes are a {}",
                            oid.to_hex(),
                            prev_kind.as_str(),
                            kind.as_str()
                        ))
                    } else {
                        BoltError::notebook_record(RecordMismatch { kind, oid, recorded: prev_dig, observed: dig }.to_string())
                    });
                }
                None => {
                    staged.insert(oid, (kind, dig));
                }
            }
        }
        if !found.is_empty() {
            return Err(MergeFailure { err: BoltError::join(found), oids });
        }
        let added = staged.len();
        self.entries.extend(staged);
        Ok((added, matched))
    }

    /// Verify every entry in `observed` atomically against `self` (including intra-batch
    /// conflicts and cross-type Git OID collisions); on any collision return `Err` without
    /// mutating `self`. Returns `(added, matched)` on success.
    pub fn merge_observations(&mut self, observed: &[(ObjKind, GitOid, B3Digest)]) -> Result<(usize, usize), String> {
        self.merge_iter(observed.iter().copied()).map_err(String::from)
    }

    /// Reload the latest on-disk notebook (single `.tsv` file OR 256-way sharded
    /// `<dir>/<00..ff>.tsv` directory), re-verify every observation in `observed`
    /// (failing atomically BEFORE writing any shard if any collision exists!), and
    /// persist any newly seen entries atomically if `!read_only`.
    /// When `!read_only`, acquires a single kernel-released advisory lock (per file for flat
    /// `.tsv`, or `<dir>/.notebook.lock` for sharded directories — 1 FD max); when `read_only`
    /// is true, creates no lockfiles so verification works on read-only mounts.
    pub fn merge_and_save_locked(path: &Path, observed: &[(ObjKind, GitOid, B3Digest)], read_only: bool) -> Result<(usize, usize, usize), String> {
        Self::merge_and_save_locked_typed(path, observed, read_only).map_err(String::from)
    }

    pub(crate) fn merge_and_save_locked_typed(
        path: &Path,
        observed: &[(ObjKind, GitOid, B3Digest)],
        read_only: bool,
    ) -> Result<(usize, usize, usize), BoltError> {
        Self::merge_and_save_locked_with_oids(path, observed, read_only).map_err(|f| f.err)
    }

    pub(crate) fn merge_and_save_locked_with_oids(
        path: &Path,
        observed: &[(ObjKind, GitOid, B3Digest)],
        read_only: bool,
    ) -> Result<(usize, usize, usize), MergeFailure> {
        let single_file = Self::is_single_file_path(path);
        let _lock = if read_only { None } else { Some(Self::write_lock(path, single_file).map_err(|e| MergeFailure::from_err(e.into()))?) };
        let prepared = Self::prepare_merge_with_oids(path, single_file, observed, read_only)?;
        if read_only { Ok(prepared.counts) } else { continuity::append(path, single_file, prepared).map_err(|e| MergeFailure::from_err(BoltError::policy(e))) }
    }

    fn write_lock(path: &Path, single_file: bool) -> Result<FileLock, String> {
        refuse_symlink(path)?;
        if single_file { FileLock::acquire(path).map_err(with_notebook_hint) } else { FileLock::acquire(&path.join("notebook")).map_err(with_notebook_hint) }
    }

    fn prepare_merge_with_oids(
        path: &Path,
        single_file: bool,
        observed: &[(ObjKind, GitOid, B3Digest)],
        read_only: bool,
    ) -> Result<PreparedMerge, MergeFailure> {
        let targets: Vec<(PathBuf, Vec<(ObjKind, GitOid, B3Digest)>)> = if single_file {
            vec![(path.to_path_buf(), observed.to_vec())]
        } else {
            refuse_symlink(path).map_err(|e| MergeFailure::from_err(e.into()))?;
            let mut by_shard: BTreeMap<u8, Vec<(ObjKind, GitOid, B3Digest)>> = BTreeMap::new();
            for &(kind, oid, dig) in observed {
                if kind != ObjKind::Tag {
                    by_shard.entry(oid.as_bytes()[0]).or_default().push((kind, oid, dig));
                }
            }
            by_shard.into_iter().map(|(b, items)| (path.join(format!("{b:02x}.tsv")), items)).collect()
        };

        let mut dirty: Vec<(PathBuf, Notebook)> = Vec::new();
        let (mut total_added, mut total_matched, mut total_persisted) = (0usize, 0usize, 0usize);
        let mut all_errors: Vec<BoltError> = Vec::new();
        let mut all_oids: BTreeSet<GitOid> = BTreeSet::new();

        for (target_path, items) in targets {
            let mut nb = match Self::load_typed(&target_path) {
                Ok(n) => n,
                Err(e) => {
                    all_errors.push(e);
                    continue;
                }
            };
            let before = nb.len();
            match nb.merge_iter_with_oids(items) {
                Ok((added, matched)) => {
                    total_added += added;
                    total_matched += matched;
                    total_persisted += if read_only { before } else { nb.len() };
                    if !read_only && added > 0 && all_errors.is_empty() {
                        match nb.validate_serializable() {
                            Ok(()) => dirty.push((target_path, nb)),
                            Err(e) => all_errors.push(BoltError::policy(e)),
                        }
                    }
                }
                Err(fail) => {
                    all_errors.push(fail.err);
                    all_oids.extend(fail.oids);
                }
            }
        }
        if !all_errors.is_empty() {
            return Err(MergeFailure { err: BoltError::join(all_errors), oids: all_oids });
        }
        Ok(PreparedMerge { counts: (total_added, total_matched, total_persisted), dirty })
    }
}

pub(crate) struct MergeFailure {
    pub(crate) err: BoltError,
    pub(crate) oids: BTreeSet<GitOid>,
}

impl MergeFailure {
    pub(crate) fn from_err(err: BoltError) -> Self {
        Self { err, oids: BTreeSet::new() }
    }

    fn with_oid_if_stated(err: BoltError, oid: GitOid) -> Self {
        let mut oids = BTreeSet::new();
        if err.kind == FailureKind::StatedDigest {
            oids.insert(oid);
        }
        Self { err, oids }
    }
}

pub fn parse_fetch_head_oids(raw: &[u8], fmt: crate::git::ObjectFormat) -> Vec<GitOid> {
    let want_len = fmt.hex_len();
    raw.split(|&b| b == b'\n')
        .filter_map(|line| {
            let tok = line.split(|&b| b == b'\t' || b == b' ' || b == b'\r').next()?;
            (tok.len() == want_len).then(|| std::str::from_utf8(tok).ok().and_then(|s| GitOid::from_hex(s, fmt).ok()))?
        })
        .collect()
}

fn read_fetch_head_oids(repo: &GitRepo) -> Result<Vec<GitOid>, String> {
    let fh = repo.git_dir.join("FETCH_HEAD");
    let Some(raw) = read_bounded_regular_bytes_opt(&fh, MAX_METADATA_OBJECT_BYTES as u64, "FETCH_HEAD")? else {
        return Ok(Vec::new());
    };
    Ok(parse_fetch_head_oids(&raw, repo.object_format))
}

fn collect_repo_digests_in_session(
    repo: &mut GitRepo,
    allow_shallow: bool,
    mut session: VerifySession,
) -> Result<(ScanReport, Vec<(ObjKind, GitOid, B3Digest)>), MergeFailure> {
    let mut refs = repo.refs_with_detached_head(allow_shallow).map_err(|e| MergeFailure::from_err(e.into()))?;
    for oid in read_fetch_head_oids(repo).map_err(|e| MergeFailure::from_err(e.into()))? {
        match repo.object_info_oid(&oid) {
            Ok(_) => refs.push(("FETCH_HEAD".to_owned(), oid)),
            Err(e) if e.kind == StoreErrorKind::Missing => continue,
            Err(e) => return Err(MergeFailure::from_err(BoltError::policy(format!("inspect FETCH_HEAD object {}: {}", oid.to_hex(), e.message)))),
        }
    }

    let ctx = ContextKeys::new();
    let mut refs_checked = 0usize;

    for (refname, oid) in &refs {
        let safe_ref = sanitize_for_tty(refname);
        let (target_kind, target_oid, tree_pin, pin) =
            peel_ref_with_anchors(repo, refname, oid, refname != "FETCH_HEAD").map_err(|e| MergeFailure::with_oid_if_stated(e, *oid))?;
        match target_kind {
            ObjKind::Commit => {
                if let Some(exp_tree) = tree_pin {
                    let actual_tree = session
                        .anchored_tree(repo, &ctx, &target_oid)
                        .map_err(|e| MergeFailure::with_oid_if_stated(BoltError::from(e).prefix(format_args!("scan ref {safe_ref}")), target_oid))?;
                    if actual_tree != exp_tree {
                        return Err(MergeFailure::with_oid_if_stated(
                            BoltError::stated_digest(format!(
                                "scan ref {safe_ref}: Bolt-Tree states {}, the tree hashes to {}",
                                to_hex(&exp_tree),
                                to_hex(&actual_tree)
                            )),
                            target_oid,
                        ));
                    }
                }
                let _ = verify_ref_commit_in_session(repo, &ctx, &safe_ref, &target_oid, pin.as_ref(), true, &mut session)
                    .map_err(|e| MergeFailure::with_oid_if_stated(e, target_oid))?;
            }
            ObjKind::Tree | ObjKind::Blob => {
                if pin.is_some() || tree_pin.is_some() {
                    return Err(MergeFailure::from_err(BoltError::policy(format!(
                        "ref {safe_ref}: pins a BLAKE3 commit digest but points to a {}",
                        target_kind.as_str()
                    ))));
                }
                session
                    .standalone(repo, &ctx, target_kind, &target_oid)
                    .map_err(|e| MergeFailure::with_oid_if_stated(e.prefix(format_args!("scan {} ref {safe_ref}", target_kind.as_str())), target_oid))?;
            }
            ObjKind::Tag => {
                return Err(MergeFailure::from_err(BoltError::policy(format!("scan ref {safe_ref}: unresolved tag object {}", target_oid.to_hex()))));
            }
        }
        refs_checked += 1;
    }

    let mut dedup = Notebook::default();
    dedup.merge_iter_with_oids(session.into_cache().iter_computed_digests())?;
    let count_kind = |k| dedup.entries.values().filter(|&&(ek, _)| ek == k).count();
    let report = ScanReport {
        refs_checked,
        commits_checked: count_kind(ObjKind::Commit),
        trees_checked: count_kind(ObjKind::Tree),
        blobs_checked: count_kind(ObjKind::Blob),
        added: 0,
        matched: 0,
        total_entries: 0,
    };
    let observed = dedup.entries.into_iter().map(|(o, (k, d))| (k, o, d)).collect();
    Ok((report, observed))
}

fn collect_repo_digests(repo: &mut GitRepo, allow_shallow: bool) -> Result<(ScanReport, Vec<(ObjKind, GitOid, B3Digest)>), BoltError> {
    collect_repo_digests_in_session(repo, allow_shallow, VerifySession::new(allow_shallow)).map_err(|f| f.err)
}

/// Scan every reachable commit, tree, and blob in `repo` (including `FETCH_HEAD` and
/// non-commit blob/tree refs; 100% read-only toward Git) and verify every computed
/// canonical BLAKE3 digest against `notebook`.
///
/// On any collision, returns `Err` listing all colliding objects and leaves
/// `notebook` untouched (no conflicting or partial entries are added).
pub fn scan_repo(repo: &mut GitRepo, notebook: &mut Notebook, allow_shallow: bool) -> Result<ScanReport, String> {
    let (report, observed) = collect_repo_digests(repo, allow_shallow)?;
    let (added, matched) = notebook.merge_observations(&observed)?;
    Ok(ScanReport { added, matched, total_entries: notebook.len(), ..report })
}

/// Concurrency-safe scan + locked merge-and-persist against `notebook_path`,
/// reusing an existing memory-only `VerifySession` (e.g. after verifying anchored tags).
pub fn scan_repo_to_path_in_session(
    repo: &mut GitRepo,
    notebook_path: &Path,
    allow_shallow: bool,
    read_only: bool,
    session: VerifySession,
) -> Result<ScanReport, BoltError> {
    evidence::check_watched_in_repo(repo, notebook_path, read_only)?;
    let capture = |repo: &mut GitRepo, f: MergeFailure| {
        let oids: Vec<GitOid> = f.oids.into_iter().collect();
        evidence::capture_disagreeing_objects(repo, notebook_path, f.err, &oids, read_only)
    };
    let (report, observed) = match collect_repo_digests_in_session(repo, allow_shallow, session) {
        Ok(ok) => ok,
        Err(mut f) => {
            if f.err.kind == FailureKind::StatedDigest {
                let extra: Vec<GitOid> = f.oids.iter().copied().flat_map(|o| evidence::commit_and_root_tree_oids(repo, o)).collect();
                f.oids.extend(extra);
            }
            return Err(capture(repo, f));
        }
    };
    let (added, matched, merged_total) = match Notebook::merge_and_save_locked_with_oids(notebook_path, &observed, read_only) {
        Ok(ok) => ok,
        Err(f) => return Err(capture(repo, f)),
    };
    let total_entries = if Notebook::is_single_file_path(notebook_path) { merged_total } else { Notebook::count_entries_at(notebook_path)? };
    Ok(ScanReport { added, matched, total_entries, ..report })
}

/// Concurrency-safe scan + locked merge-and-persist against `notebook_path`,
/// returning typed [`BoltError`] so callers distinguish collisions without string scraping.
pub fn scan_repo_to_path_typed(repo: &mut GitRepo, notebook_path: &Path, allow_shallow: bool, read_only: bool) -> Result<ScanReport, BoltError> {
    scan_repo_to_path_in_session(repo, notebook_path, allow_shallow, read_only, VerifySession::new(allow_shallow))
}

/// Concurrency-safe scan + locked merge-and-persist against `notebook_path`.
/// Reloads the latest on-disk notebook under an exclusive lock before saving so
/// concurrent `git bolt watch` / `fetch` / `scan` processes can never lose updates
/// or miss a collision race.
pub fn scan_repo_to_path(repo: &mut GitRepo, notebook_path: &Path, allow_shallow: bool, read_only: bool) -> Result<ScanReport, String> {
    scan_repo_to_path_typed(repo, notebook_path, allow_shallow, read_only).map_err(String::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `doctor --repair` keeps every record that parses, counts the lines that are none,
    /// names the damage as seen, and refuses a file that holds a Git ID under two records.
    #[test]
    fn salvage_keeps_what_parses_and_refuses_a_conflicting_pair() {
        let (one, two) = ("1".repeat(40), "2".repeat(40));
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let found = |raw: &[u8]| Notebook::salvage(raw).map(|(nb, dropped, cause)| (nb.len(), dropped, cause));
        let whole = format!("{HEADER}\ncommit\t{one}\t{a}\nblob\t{two}\t{b}\n");
        assert_eq!(found(whole.as_bytes()), Ok((2, 0, String::new())), "a sound file loses nothing");
        assert_eq!(found(b""), Ok((0, 0, "an empty file".into())));
        // Cut inside the last record: the record before it is kept.
        assert_eq!(found(&whole.as_bytes()[..whole.len() - 20]), Ok((1, 1, "its last line cut short".into())));
        // Cut at the end of a complete record that only lost its newline: still a record.
        assert_eq!(found(&whole.as_bytes()[..whole.len() - 1]), Ok((2, 0, String::new())));
        let headless = &whole[HEADER.len() + 1..];
        assert_eq!(found(headless.as_bytes()), Ok((2, 0, "no header line".into())));
        let mut garbled = format!("{HEADER}\ncommit\t{one}\t{a}\nnot a record\n").into_bytes();
        garbled.extend_from_slice(b"\xff\xfe\n");
        garbled.extend_from_slice(format!("blob\t{two}\t{b}\n").as_bytes());
        assert_eq!(found(&garbled), Ok((2, 2, "lines that are no record".into())));
        // One Git ID under two digests, or under two kinds: both records named, nothing kept.
        for (second, named) in [
            (format!("commit\t{one}\t{b}"), format!("commit {one} blake3:{a} and commit {one} blake3:{b}")),
            (format!("blob\t{one}\t{a}"), format!("commit {one} blake3:{a} and blob {one} blake3:{a}")),
        ] {
            // A line that is no record, before the pair, does not turn the pair into damage.
            let err = Notebook::salvage(format!("{HEADER}\ncommit\t{one}\t{a}\nnot a record\n{second}\n").as_bytes()).unwrap_err();
            assert_eq!(err, format!("line 4: one Git ID under two records: {named}"));
        }
    }

    /// The state a crash between the backup and the rewrite leaves: the damaged file in
    /// place, unchanged and still refused. (`rewrite` takes the `BackedUp` that only the
    /// backup makes, so the other order does not compile.) A later run backs the file up
    /// again under a new name, overwrites no earlier backup, and touches no file that loads.
    #[test]
    fn a_backup_alone_leaves_the_damaged_file_refused_and_no_backup_is_overwritten() {
        let dir = env::temp_dir().join(format!("git-bolt-repair-order-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("04.tsv");
        let damaged = format!("{HEADER}\ncommit\t{}\t{}", "1".repeat(40), "a".repeat(45));
        fs::write(&file, &damaged).unwrap();
        let first = backup_unchanged(&file, damaged.as_bytes()).unwrap().0;
        assert_eq!(first, dir.join("04.tsv.damaged-1"));
        assert_eq!(fs::read(&first).unwrap(), damaged.as_bytes());
        assert_eq!(fs::read(&file).unwrap(), damaged.as_bytes(), "the damaged file is as it was");
        assert!(Notebook::load(&file).is_err(), "and still refused");
        // The whole repair, run after that crash: a second backup, and the file loads.
        let done = Notebook::repair_at(&dir).unwrap();
        let second = dir.join("04.tsv.damaged-2");
        assert_eq!(done, [(file.clone(), Repair::Repaired { kept: 0, dropped: 1, cause: "its last line cut short".into(), backup: second.clone() })]);
        assert_eq!(fs::read(&first).unwrap(), damaged.as_bytes());
        assert_eq!(fs::read(&second).unwrap(), damaged.as_bytes());
        assert_eq!(Notebook::load(&file).unwrap().len(), 0);
        assert!(Notebook::repair_at(&dir).unwrap().is_empty(), "a Notebook that loads is not touched");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn salvage_setting_aside_drops_all_conflicting_records_and_fails_closed_when_evidence_unwritable() {
        let (one, two, three) = ("1".repeat(40), "2".repeat(40), "3".repeat(40));
        let (a, b, c) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        // `one` has THREE conflicting records (two digests + second kind); `two` has identical duplicate (not a conflict);
        // `three` is normal; plus one malformed line.
        let raw = format!(
            "{HEADER}\ncommit\t{one}\t{a}\nblob\t{two}\t{b}\nblob\t{two}\t{b}\ncommit\t{one}\t{b}\nblob\t{one}\t{c}\nnot a record\nblob\t{three}\t{c}\n"
        );
        let (kept, dropped, conflicts, cause) = Notebook::salvage_setting_aside(raw.as_bytes());
        assert_eq!(kept.len(), 2, "only non-conflicting IDs two and three stay kept");
        assert_eq!(dropped, 1);
        assert!(cause.contains("conflicting records for one Git ID"), "{cause}");
        let oid_one = GitOid::from_hex(&one, crate::git::ObjectFormat::Sha1).unwrap();
        assert!(!kept.entries.contains_key(&oid_one), "conflicting ID must never stay in kept");
        assert_eq!(conflicts[&oid_one].len(), 3, "all three distinct records captured");

        // Fail closed when `evidence/` is a regular file (unwritable evidence dir): shard MUST stay untouched.
        let dir = env::temp_dir().join(format!("git-bolt-setaside-failclosed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let shard = dir.join("11.tsv");
        fs::write(&shard, &raw).unwrap();
        fs::write(dir.join("evidence"), b"blocking file").unwrap();
        let done = Notebook::repair_at_options(&dir, true).unwrap();
        assert_eq!(done.len(), 1);
        assert!(matches!(&done[0].1, Repair::Refused(msg) if msg.contains("not a directory")), "{done:?}");
        assert_eq!(fs::read_to_string(&shard).unwrap(), raw, "shard must remain unchanged when evidence save fails");
        let _ = fs::remove_dir_all(&dir);

        // Multi-ID + 3-way conflict persistence, partial-failure retry idempotency, and oversized watch-note chunking.
        let dir2 = env::temp_dir().join(format!("git-bolt-setaside-multi-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir2);
        fs::create_dir_all(&dir2).unwrap();
        let four = "4".repeat(40);
        let oid_four = GitOid::from_hex(&four, crate::git::ObjectFormat::Sha1).unwrap();
        let multi = format!("{HEADER}\ncommit\t{one}\t{a}\ncommit\t{one}\t{b}\nblob\t{one}\t{c}\nblob\t{four}\t{a}\nblob\t{four}\t{b}\nblob\t{two}\t{b}\n");
        let shard2 = dir2.join("11.tsv");
        fs::write(&shard2, &multi).unwrap();

        let ev2 = crate::evidence::evidence_dir_for_notebook(&dir2);
        let (_, _, multi_conflicts, multi_cause) = Notebook::salvage_setting_aside(multi.as_bytes());
        assert!(multi_cause.contains("multiple Git IDs"), "{multi_cause}");
        let snap = crate::evidence::save_notebook_snapshot(&ev2, "11.tsv", multi.as_bytes()).unwrap().into_inner();
        let snap_lbl = snap.file_name().unwrap().to_str().unwrap();
        let four_notes = format_conflict_watch_notes("11.tsv", snap_lbl, oid_four, &multi_conflicts[&oid_four]);
        let bad_note = crate::evidence::save_watch_note(&ev2, oid_four, &four_notes[0]).unwrap().into_inner();
        fs::write(&bad_note, b"corrupted partial watch note").unwrap();

        let first_try = Notebook::repair_at_options(&dir2, true).unwrap();
        assert!(matches!(&first_try[0].1, Repair::Refused(m) if m.contains("does not match expected digest")), "{first_try:?}");
        assert_eq!(fs::read_to_string(&shard2).unwrap(), multi, "partial evidence failure must leave active shard untouched");

        fs::remove_file(&bad_note).unwrap();
        let retry = Notebook::repair_at_options(&dir2, true).unwrap();
        assert!(matches!(&retry[0].1, Repair::ConflictsSetAside { kept: 1, dropped: 0, set_aside: 2, .. }), "{retry:?}");
        let watch_txt: String = fs::read_dir(&ev2)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().and_then(|s| s.to_str()).is_some_and(|n| n.contains("-watch-")))
            .map(|p| fs::read_to_string(p).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        for needle in [
            format!("commit {one} blake3:{a}"),
            format!("commit {one} blake3:{b}"),
            format!("blob {one} blake3:{c}"),
            format!("blob {four} blake3:{a}"),
            format!("blob {four} blake3:{b}"),
        ] {
            assert!(watch_txt.contains(&needle), "missing {needle} in persisted watch notes:\n{watch_txt}");
        }

        // Oversized watch-note chunking: 650 distinct digests (> 64 KiB single note) split cleanly into multiple chunks.
        let mut huge_pairs = BTreeSet::new();
        for i in 0..650u16 {
            let mut b3 = [0u8; 32];
            b3[0..2].copy_from_slice(&i.to_be_bytes());
            huge_pairs.insert((ObjKind::Blob, b3));
        }
        let chunks = format_conflict_watch_notes("11.tsv", "snap", oid_one, &huge_pairs);
        assert!(chunks.len() >= 2, "expected multiple chunks, got {}", chunks.len());
        for ch in &chunks {
            assert!(ch.len() as u64 <= crate::evidence::MAX_WATCH_NOTE_BYTES);
            crate::evidence::save_watch_note(&ev2, oid_one, ch).unwrap();
        }
        assert_eq!(chunks.iter().flat_map(|c| c.lines().filter(|l| l.starts_with("record: "))).count(), 650);
        let _ = fs::remove_dir_all(&dir2);
    }

    /// Whose word a disagreement is against decides its kind: the Notebook's record, or
    /// an earlier read of the same Git ID in the same run, which is no record at all.
    #[test]
    fn a_merge_tells_the_notebooks_record_from_a_second_read_in_one_run() {
        use crate::error::FailureKind;
        let (one, two) = (GitOid::Sha1([1; 20]), GitOid::Sha1([2; 20]));
        let mut nb = Notebook::default();
        nb.merge_iter([(ObjKind::Commit, one, [0xaa; 32])]).unwrap();
        let recorded = nb.merge_iter([(ObjKind::Commit, one, [0xbb; 32])]).unwrap_err();
        assert_eq!(recorded.kind, FailureKind::NotebookRecord);
        assert!(recorded.message.contains("the Notebook recorded blake3:aaaa"), "{recorded}");
        let kind = nb.merge_iter([(ObjKind::Blob, one, [0xaa; 32])]).unwrap_err();
        assert_eq!((kind.kind, kind.message.contains("the Notebook recorded a commit, these bytes are a blob")), (FailureKind::NotebookRecord, true), "{kind}");
        // The same ID twice in one batch, never recorded: by digest, and by kind.
        for second in [(ObjKind::Tree, two, [0xdd; 32]), (ObjKind::Blob, two, [0xcc; 32])] {
            let twice = nb.merge_iter([(ObjKind::Tree, two, [0xcc; 32]), second]).unwrap_err();
            assert_eq!(twice.kind, FailureKind::SeenTwice, "{twice}");
            assert!(
                twice.message.starts_with(&format!("Git ID {}: read as a tree with blake3:cccc", two.to_hex())) && !twice.message.contains("Notebook"),
                "{twice}"
            );
        }
        // Both in one batch: the second read leads, and the record's finding keeps its own line.
        let both = nb.merge_iter([(ObjKind::Commit, one, [0xbb; 32]), (ObjKind::Tree, two, [0xcc; 32]), (ObjKind::Tree, two, [0xdd; 32])]).unwrap_err();
        assert_eq!(both.kind, FailureKind::SeenTwice);
        assert!(both.message.contains("\nalso, YOUR NOTEBOOK AND THESE BYTES DISAGREE: commit "), "{both}");
        assert_eq!(nb.len(), 1, "a refused batch records nothing");
    }

    #[test]
    fn parse_rejects_malformed_and_conflicting_lines() {
        assert!(Notebook::parse("bad header\n").is_err());
        let sha1 = "1".repeat(40);
        let b1 = "a".repeat(64);
        let b2 = "b".repeat(64);
        let valid = format!("{HEADER}\ncommit\t{sha1}\t{b1}\n");
        let nb = Notebook::parse(&valid).expect("valid notebook");
        assert_eq!(nb.len(), 1);

        let conflict = format!("{HEADER}\ncommit\t{sha1}\t{b1}\ncommit\t{sha1}\t{b2}\n");
        let err = Notebook::parse(&conflict).unwrap_err();
        assert!(err.contains("line 3: one Git ID under two records: commit "), "err={err}");

        let bad_kind = format!("{HEADER}\ntag\t{sha1}\t{b1}\n");
        assert!(Notebook::parse(&bad_kind).is_err());

        let bad_len = format!("{HEADER}\nblob\tabcd\t{b1}\n");
        assert!(Notebook::parse(&bad_len).is_err());
    }

    #[test]
    fn merge_and_save_locked_catches_conflicting_concurrent_observations() {
        let dir = env::temp_dir().join(format!("git-bolt-nb-lock-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let nb = dir.join("notebook.tsv");
        let oid = GitOid::Sha1([0x42; 20]);
        Notebook::merge_and_save_locked(&nb, &[(ObjKind::Commit, oid, [0xaa; 32])], false).unwrap();
        let err = Notebook::merge_and_save_locked(&nb, &[(ObjKind::Commit, oid, [0xbb; 32])], false).unwrap_err();
        assert!(err.contains("the Notebook recorded blake3:") && err.contains(", these bytes have blake3:"), "err={err}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let existing = dir.join("shared-existing");
            fs::create_dir_all(&existing).unwrap();
            fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
            let nb2 = existing.join("nb.tsv");
            Notebook::merge_and_save_locked(&nb2, &[(ObjKind::Commit, oid, [0xaa; 32])], false).unwrap();
            let mode = fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "ensure_private_dir must not chmod an already-existing parent dir");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

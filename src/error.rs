//! Typed failure classification: what kind of finding an error is decides its exit code
//! and the first line it is printed under, never its message text.
//!
//! Disagreements where git-bolt holds one byte string against one record or statement exit 2
//! and never claim proof. Only [`crate::evidence::prove_files`] / [`crate::evidence::prove_saved`]
//! backed by stock Git can construct `FailureKind::CollisionProof` (exit 4) via its private
//! [`ProofWitness`] token.

use crate::chain::{ChainError, ChainErrorKind};
use crate::evidence::{DetectorWitness, ProofWitness};
use crate::git::StoreError;
use std::fmt;

/// What kind of finding a failure is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    /// A usage error, a policy not met, or a defense that is missing. Exit 1.
    PolicyOrInvalid,
    /// A digest stated in a commit header, a tag or a pin, against the bytes. Exit 2.
    StatedDigest,
    /// The digest or kind the Notebook recorded for a Git ID, against the bytes. Exit 2.
    NotebookRecord,
    /// One Git ID under two records in a Notebook file, with no bytes in hand. Exit 2.
    TwoRecords,
    /// One Git ID read in one run as two different objects, neither kept. Exit 2.
    SeenTwice,
    /// Git's own collision detector refused to hash an object. Exit 2.
    DetectorRefused(DetectorWitness),
    /// Two distinct objects hashed by Git in this run to one Git ID. Exit 4.
    CollisionProof(ProofWitness),
    /// One of git-bolt's own files is damaged or cannot be read. Exit 3.
    OwnFiles,
}

impl FailureKind {
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::PolicyOrInvalid => 1,
            Self::StatedDigest | Self::NotebookRecord | Self::TwoRecords | Self::SeenTwice | Self::DetectorRefused(_) => 2,
            Self::OwnFiles => 3,
            Self::CollisionProof(_) => 4,
        }
    }

    /// The line a finding of this kind is printed under, and the sentence after its
    /// details: what could explain it, and that this alone does not show which.
    pub const fn words(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::PolicyOrInvalid => None,
            Self::StatedDigest => Some((
                "A STATED DIGEST AND THESE BYTES DISAGREE",
                "A mistaken or forged statement, a tool or rebase bug, damaged bytes, or different bytes under the same Git ID could explain it. This alone does not show which.",
            )),
            Self::NotebookRecord => Some((
                "YOUR NOTEBOOK AND THESE BYTES DISAGREE",
                "A damaged or altered Notebook file, or different bytes under the same Git ID, could explain it. This alone does not show which.",
            )),
            Self::TwoRecords => Some((
                "YOUR NOTEBOOK HOLDS TWO RECORDS FOR ONE GIT ID",
                "git-bolt never writes two: an edit, two Notebooks merged by another tool, or damage could explain it. This alone does not show which, and no bytes are in hand.",
            )),
            Self::SeenTwice => Some((
                "ONE GIT ID WAS READ AS TWO DIFFERENT OBJECTS IN THIS RUN",
                "Both were read in this run and neither was kept. Two object stores with different bytes under one Git ID, or a store that changed while it was read, could explain it. This alone does not show which.",
            )),
            Self::DetectorRefused(_) => Some((
                "GIT'S COLLISION DETECTOR REFUSED THESE BYTES",
                "Git refused to hash at least one object with its built-in detector. Run the standalone commands above outside Git: if they print one ID, you hold proof.",
            )),
            Self::CollisionProof(_) => Some((
                "PROOF OF A HASH COLLISION",
                "Git hashed two distinct objects to the same Git ID in this run. Verify independently with the commands above.",
            )),
            Self::OwnFiles => Some((
                "ONE OF GIT-BOLT'S OWN FILES IS DAMAGED OR CANNOT BE READ",
                "This says nothing about your repository. `git bolt doctor` reports the state of git-bolt's files, and `git bolt doctor --repair` repairs a damaged Notebook file. To get past it meanwhile, set `GIT_BOLT_NO_NOTEBOOK=1` for one command or run `git bolt disable` (`--local` if you enabled git-bolt for one repository).",
            )),
        }
    }

    /// Of two findings in one run, the one to report first: proved collision, then Git's
    /// detector refusing bytes, then one ID read as two objects, the Notebook's record
    /// against the bytes, a stated digest against the bytes, two records, a damaged file,
    /// and last a policy error.
    const fn rank(self) -> u8 {
        match self {
            Self::PolicyOrInvalid => 0,
            Self::OwnFiles => 1,
            Self::TwoRecords => 2,
            Self::StatedDigest => 3,
            Self::NotebookRecord => 4,
            Self::SeenTwice => 5,
            Self::DetectorRefused(_) => 6,
            Self::CollisionProof(_) => 7,
        }
    }
}

/// Failure value carrying both its kind and its details.
///
/// Fields are private so witness-gated findings (`CollisionProof`, `DetectorRefused`)
/// cannot have their verified details overwritten after construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoltError {
    kind: FailureKind,
    message: String,
}

impl BoltError {
    pub(crate) fn of(kind: FailureKind, msg: impl Into<String>) -> Self {
        Self { kind, message: msg.into() }
    }

    pub const fn kind(&self) -> FailureKind {
        self.kind
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn policy(msg: impl Into<String>) -> Self {
        Self::of(FailureKind::PolicyOrInvalid, msg)
    }

    pub fn stated_digest(msg: impl Into<String>) -> Self {
        Self::of(FailureKind::StatedDigest, msg)
    }

    pub fn notebook_record(msg: impl Into<String>) -> Self {
        Self::of(FailureKind::NotebookRecord, msg)
    }

    pub fn two_records(msg: impl Into<String>) -> Self {
        Self::of(FailureKind::TwoRecords, msg)
    }

    pub fn seen_twice(msg: impl Into<String>) -> Self {
        Self::of(FailureKind::SeenTwice, msg)
    }

    /// Several findings of one run as one: the gravest kind, its details first, then each
    /// other finding on a line that names its own kind, so that no detail stands under a
    /// first line that is not its own.
    pub fn join(mut found: Vec<Self>) -> Self {
        if found.is_empty() {
            return Self::policy("no failure details recorded");
        }
        found.sort_by(|a, b| b.kind.rank().cmp(&a.kind.rank()).then_with(|| a.message.cmp(&b.message)));
        found.dedup();
        let kind = found[0].kind;
        let lines: Vec<String> = found
            .into_iter()
            .map(|e| match e.kind.words() {
                _ if e.kind == kind => e.message,
                Some((first, _)) => format!("also, {first}: {}", e.message),
                None => format!("also: {}", e.message),
            })
            .collect();
        Self::of(kind, lines.join("\n"))
    }

    pub fn own_files(msg: impl Into<String>) -> Self {
        Self::of(FailureKind::OwnFiles, msg)
    }

    /// A record or a stated digest disagrees (exit 2), as against policy and damage.
    pub const fn is_disagreement(&self) -> bool {
        self.kind.exit_code() == 2
    }

    /// True only when `evidence::prove` verified two distinct objects hashing to one Git ID (exit 4).
    pub const fn is_proof(&self) -> bool {
        matches!(self.kind, FailureKind::CollisionProof(_))
    }

    pub fn prefix(mut self, label: impl fmt::Display) -> Self {
        self.message = format!("{label}: {}", self.message);
        self
    }

    pub fn with_note(mut self, note: impl fmt::Display) -> Self {
        if !self.message.is_empty() {
            self.message.push('\n');
        }
        self.message.push_str(&note.to_string());
        self
    }

    pub const fn exit_code(&self) -> u8 {
        self.kind.exit_code()
    }

    /// The whole report: the kind's first line, the details, then its sentence.
    pub fn report(&self) -> String {
        match self.kind.words() {
            None => self.message.clone(),
            Some((first, why)) => format!("{first}\n{}\n{why}", self.message),
        }
    }
}

impl fmt::Display for BoltError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<ChainError> for BoltError {
    fn from(e: ChainError) -> Self {
        match e.kind {
            ChainErrorKind::Mismatch => Self::stated_digest(e.message),
            _ => Self::policy(e.message),
        }
    }
}

impl From<StoreError> for BoltError {
    fn from(e: StoreError) -> Self {
        Self::policy(e.message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each kind has its exit code and its first line, and the kinds that share exit 2
    /// are told apart by their first lines. No kind here is proof of a hash collision, so
    /// none uses exit 4 or that word.
    #[test]
    fn each_kind_has_its_exit_code_and_first_line() {
        use FailureKind::*;
        let table = [
            (PolicyOrInvalid, 1, None),
            (StatedDigest, 2, Some("A STATED DIGEST AND THESE BYTES DISAGREE")),
            (NotebookRecord, 2, Some("YOUR NOTEBOOK AND THESE BYTES DISAGREE")),
            (TwoRecords, 2, Some("YOUR NOTEBOOK HOLDS TWO RECORDS FOR ONE GIT ID")),
            (SeenTwice, 2, Some("ONE GIT ID WAS READ AS TWO DIFFERENT OBJECTS IN THIS RUN")),
            (OwnFiles, 3, Some("ONE OF GIT-BOLT'S OWN FILES IS DAMAGED OR CANNOT BE READ")),
        ];
        let mut firsts = std::collections::BTreeSet::new();
        for (kind, code, first) in table {
            assert_eq!(kind.exit_code(), code, "{kind:?}");
            assert_eq!(kind.words().map(|w| w.0), first, "{kind:?}");
            let report = BoltError::of(kind, "the details").report();
            match kind.words() {
                None => assert_eq!(report, "the details"),
                Some((first, why)) => {
                    assert_eq!(report, format!("{first}\nthe details\n{why}"));
                    assert!(firsts.insert(first), "{first} names two kinds");
                    assert!(why.contains("could explain it. This alone does not show which") || kind == OwnFiles, "{kind:?}: {why}");
                    assert!(!format!("{first} {why}").to_lowercase().contains("collision"), "{kind:?}");
                }
            }
        }
        // Of two findings in one run the graver is reported, whichever came first: the
        // kinds stand in one order, and every pair of them is tried both ways round.
        let order = [PolicyOrInvalid, OwnFiles, TwoRecords, StatedDigest, NotebookRecord, SeenTwice];
        for (i, lesser) in order.into_iter().enumerate() {
            for graver in &order[i..] {
                let joined = |x: FailureKind, y: FailureKind| BoltError::join(vec![BoltError::of(x, "x"), BoltError::of(y, "y")]).kind;
                assert_eq!((joined(lesser, *graver), joined(*graver, lesser)), (*graver, *graver), "{lesser:?} and {graver:?}");
            }
        }
        // Joined, each detail stands under its own kind's line: the gravest kind's first.
        let joined = BoltError::join(vec![
            BoltError::policy("p"),
            BoltError::own_files("o"),
            BoltError::notebook_record("n2"),
            BoltError::notebook_record("n1"),
            BoltError::notebook_record("n1"),
        ]);
        assert_eq!(joined.kind(), NotebookRecord);
        assert_eq!(joined.message(), "n1\nn2\nalso, ONE OF GIT-BOLT'S OWN FILES IS DAMAGED OR CANNOT BE READ: o\nalso: p");
    }

    /// Only the proof module (`src/evidence.rs`) and the two witness-gated variants in
    /// `src/error.rs` (plus `src/lib.rs`'s module summary of `evidence`) may say "collision"
    /// in code or published rustdoc (`///`, `//!`). No other file in `src/` can name, document,
    /// or print the word for unproved disagreements.
    #[test]
    fn nothing_in_src_outside_comments_says_collision() {
        fn visit(root: &std::path::Path, dir: &std::path::Path, found: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    visit(root, &path, found);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let rel = path.strip_prefix(root).unwrap();
                    if rel == std::path::Path::new("evidence.rs") {
                        continue;
                    }
                    let text = std::fs::read_to_string(&path).unwrap();
                    for (n, line) in text.split("#[cfg(test)]").next().unwrap().lines().enumerate() {
                        let trimmed = line.trim();
                        let is_doc = trimmed.starts_with("///") || trimmed.starts_with("//!");
                        let checked = if is_doc { trimmed } else { line.split("//").next().unwrap() };
                        if checked.to_lowercase().contains("collision") {
                            let allowed_in_error = rel == std::path::Path::new("error.rs")
                                && (is_doc
                                    || checked.contains("CollisionProof")
                                    || checked.contains("PROOF OF A HASH COLLISION")
                                    || checked.contains("GIT'S COLLISION DETECTOR REFUSED THESE BYTES"));
                            let allowed_in_lib = rel == std::path::Path::new("lib.rs") && is_doc && trimmed.contains("[`evidence`]");
                            if !allowed_in_error && !allowed_in_lib {
                                found.push(format!("{}:{}: {}", rel.display(), n + 1, trimmed));
                            }
                        }
                    }
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = Vec::new();
        visit(&root, &root, &mut found);
        assert!(found.is_empty(), "{}", found.join("\n"));
    }
}

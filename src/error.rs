//! Typed failure classification so exit code `2` (cryptographic contradiction /
//! collision) never depends on scraping error message text.

use crate::chain::{ChainError, ChainErrorKind};
use crate::git::StoreError;
use crate::pins::{PinError, PinFailureKind};
use std::fmt;

/// Exit-code class for `git-bolt` operations (`PolicyOrInvalid` -> 1, `Collision` -> 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    PolicyOrInvalid,
    Collision,
}

/// Failure value carrying both its cryptographic/policy class and human message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoltError {
    pub kind: FailureKind,
    pub message: String,
}

impl BoltError {
    pub fn policy(msg: impl Into<String>) -> Self {
        Self { kind: FailureKind::PolicyOrInvalid, message: msg.into() }
    }

    pub fn collision(msg: impl Into<String>) -> Self {
        Self { kind: FailureKind::Collision, message: msg.into() }
    }

    pub const fn is_collision(&self) -> bool {
        matches!(self.kind, FailureKind::Collision)
    }

    pub fn prefix(mut self, label: impl fmt::Display) -> Self {
        self.message = format!("{label}: {}", self.message);
        self
    }

    pub const fn exit_code(&self) -> u8 {
        match self.kind {
            FailureKind::PolicyOrInvalid => 1,
            FailureKind::Collision => 2,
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
            ChainErrorKind::Mismatch => Self::collision(e.message),
            _ => Self::policy(e.message),
        }
    }
}

impl From<PinError> for BoltError {
    fn from(e: PinError) -> Self {
        match e.kind {
            PinFailureKind::Collision => Self::collision(e.message),
            PinFailureKind::PolicyOrMissing => Self::policy(e.message),
        }
    }
}

impl From<StoreError> for BoltError {
    fn from(e: StoreError) -> Self {
        Self::policy(e.message)
    }
}

impl From<String> for BoltError {
    fn from(message: String) -> Self {
        Self::policy(message)
    }
}

impl From<&str> for BoltError {
    fn from(message: &str) -> Self {
        Self::policy(message)
    }
}

impl From<BoltError> for String {
    fn from(e: BoltError) -> Self {
        e.message
    }
}

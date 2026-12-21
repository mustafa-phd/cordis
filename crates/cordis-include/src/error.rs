use std::fmt;

use cordis_spec::HostError;

use crate::engine::LoadReconcileError;
use cordis_core::integrity::IntegrityError;
use cordis_core::{AggregateError, CoreError};
use cordis_fs::FsError;

/// Errors produced by [`crate::Include`] operations.
#[derive(Debug)]
pub enum IncludeError {
    UnsupportedExtension(String),
    Fs(FsError),
    LoadReconcile(LoadReconcileError),
    Host(HostError),
    Core(CoreError),
    Aggregate(AggregateError),
    NotFound(String),
    StaleWrite,
    InvalidConfig(String),
    Integrity(IntegrityError),
}

impl fmt::Display for IncludeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedExtension(p) => write!(f, "unsupported config file extension: {p}"),
            Self::Fs(err) => write!(f, "fs error: {err}"),
            Self::LoadReconcile(err) => write!(f, "config load/reconcile error: {err}"),
            Self::Host(err) => write!(f, "host error: {err}"),
            Self::Core(err) => write!(f, "core error: {err}"),
            Self::Aggregate(err) => write!(f, "{err}"),
            Self::NotFound(p) => write!(f, "config file not found: {p}"),
            Self::StaleWrite => write!(f, "config file changed before atomic rename"),
            Self::InvalidConfig(msg) => write!(f, "invalid config: {msg}"),
            Self::Integrity(err) => write!(f, "integrity error: {err}"),
        }
    }
}

impl std::error::Error for IncludeError {}

impl From<FsError> for IncludeError {
    fn from(err: FsError) -> Self {
        Self::Fs(err)
    }
}

impl From<LoadReconcileError> for IncludeError {
    fn from(err: LoadReconcileError) -> Self {
        Self::LoadReconcile(err)
    }
}

impl From<HostError> for IncludeError {
    fn from(err: HostError) -> Self {
        Self::Host(err)
    }
}

impl From<CoreError> for IncludeError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

impl From<AggregateError> for IncludeError {
    fn from(err: AggregateError) -> Self {
        Self::Aggregate(err)
    }
}

impl From<IntegrityError> for IncludeError {
    fn from(err: IntegrityError) -> Self {
        Self::Integrity(err)
    }
}

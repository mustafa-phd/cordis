use std::fmt;

use cordis_core::integrity::IntegrityError;
use cordis_core::{AggregateError, CoreError};
use cordis_fs::FsError;
use cordis_spec::HostError;
use serde::{Deserialize, Serialize};

use crate::engine::LoadReconcileError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IncludeErrorKind {
    UnsupportedExtension,
    Fs,
    LoadReconcile,
    Host,
    Core,
    Aggregate,
    NotFound,
    StaleWrite,
    InvalidConfig,
    Integrity,
}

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

impl IncludeError {
    #[must_use]
    pub const fn kind(&self) -> IncludeErrorKind {
        match self {
            Self::UnsupportedExtension(_) => IncludeErrorKind::UnsupportedExtension,
            Self::Fs(_) => IncludeErrorKind::Fs,
            Self::LoadReconcile(_) => IncludeErrorKind::LoadReconcile,
            Self::Host(_) => IncludeErrorKind::Host,
            Self::Core(_) => IncludeErrorKind::Core,
            Self::Aggregate(_) => IncludeErrorKind::Aggregate,
            Self::NotFound(_) => IncludeErrorKind::NotFound,
            Self::StaleWrite => IncludeErrorKind::StaleWrite,
            Self::InvalidConfig(_) => IncludeErrorKind::InvalidConfig,
            Self::Integrity(_) => IncludeErrorKind::Integrity,
        }
    }
}

impl fmt::Display for IncludeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedExtension(p) => write!(f, "unsupported config file extension: {p}"),
            Self::Fs(e) => write!(f, "fs error: {e}"),
            Self::LoadReconcile(e) => write!(f, "config load/reconcile error: {e}"),
            Self::Host(e) => write!(f, "host error: {e}"),
            Self::Core(e) => write!(f, "core error: {e}"),
            Self::Aggregate(e) => write!(f, "{e}"),
            Self::NotFound(p) => write!(f, "config file not found: {p}"),
            Self::StaleWrite => write!(f, "config file changed before atomic rename"),
            Self::InvalidConfig(m) => write!(f, "invalid config: {m}"),
            Self::Integrity(e) => write!(f, "integrity error: {e}"),
        }
    }
}

impl std::error::Error for IncludeError {}

macro_rules! impl_from_err {
    ($($ty:ty => $var:ident),* $(,)?) => {
        $(impl From<$ty> for IncludeError {
            fn from(err: $ty) -> Self { Self::$var(err) }
        })*
    };
}

impl_from_err!(
    FsError => Fs,
    LoadReconcileError => LoadReconcile,
    HostError => Host,
    CoreError => Core,
    AggregateError => Aggregate,
    IntegrityError => Integrity,
);

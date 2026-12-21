use std::fmt;
use std::path::PathBuf;

use crate::agent::AgentError;
use crate::audit::AuditParseError;
use crate::manifest::ManifestError;
use crate::outdated::OutdatedParseError;
use crate::process::RunError;
use crate::readers::ReaderError;

/// Error returned by [`PackageManager`](super::PackageManager) operations.
#[derive(Debug)]
pub enum PackageManagerError {
    RootNotFound(PathBuf),
    InvalidChanges(String),
    MissingLockfile {
        root: PathBuf,
        expected: Vec<String>,
    },
    LockfileModified(PathBuf),
    UnsupportedOutdated(String),
    InvalidOutdatedOutput(String),
    UnsupportedAudit(String),
    InvalidAuditOutput(String),
    Cancelled(String),
    Io(std::io::Error),
    Manifest(ManifestError),
    Agent(AgentError),
    Reader(ReaderError),
    Run(RunError),
    RecoveryFailed {
        install_error: Box<PackageManagerError>,
        recovery_error: String,
    },
}

impl fmt::Display for PackageManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootNotFound(start) => {
                write!(f, "no package.json is found from {}", start.display())
            }
            Self::InvalidChanges(msg) => f.write_str(msg),
            Self::MissingLockfile { root, expected } => write!(
                f,
                "{} has no lockfile, expected {}",
                root.display(),
                expected.join(" or ")
            ),
            Self::LockfileModified(path) => write!(
                f,
                "lockfile {} was modified during frozen install",
                path.display()
            ),
            Self::UnsupportedOutdated(msg)
            | Self::InvalidOutdatedOutput(msg)
            | Self::UnsupportedAudit(msg)
            | Self::InvalidAuditOutput(msg) => f.write_str(msg),
            Self::Cancelled(reason) => f.write_str(reason),
            Self::Io(err) => err.fmt(f),
            Self::Manifest(err) => err.fmt(f),
            Self::Agent(err) => err.fmt(f),
            Self::Reader(err) => err.fmt(f),
            Self::Run(err) => err.fmt(f),
            Self::RecoveryFailed {
                install_error,
                recovery_error,
            } => write!(
                f,
                "installation failed ({install_error}), and node_modules could not be restored from the lockfile ({recovery_error})"
            ),
        }
    }
}

impl std::error::Error for PackageManagerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Manifest(err) => Some(err),
            Self::Agent(err) => Some(err),
            Self::Reader(err) => Some(err),
            Self::Run(err) => Some(err),
            Self::RecoveryFailed { install_error, .. } => Some(install_error.as_ref()),
            _ => None,
        }
    }
}

impl From<std::io::Error> for PackageManagerError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<ManifestError> for PackageManagerError {
    fn from(err: ManifestError) -> Self {
        Self::Manifest(err)
    }
}

impl From<AgentError> for PackageManagerError {
    fn from(err: AgentError) -> Self {
        Self::Agent(err)
    }
}

impl From<ReaderError> for PackageManagerError {
    fn from(err: ReaderError) -> Self {
        Self::Reader(err)
    }
}

impl From<RunError> for PackageManagerError {
    fn from(err: RunError) -> Self {
        Self::Run(err)
    }
}

impl From<OutdatedParseError> for PackageManagerError {
    fn from(err: OutdatedParseError) -> Self {
        Self::InvalidOutdatedOutput(err.message)
    }
}

impl From<AuditParseError> for PackageManagerError {
    fn from(err: AuditParseError) -> Self {
        Self::InvalidAuditOutput(err.message)
    }
}

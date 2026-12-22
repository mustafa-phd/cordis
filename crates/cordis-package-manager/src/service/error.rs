use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

/// Error returned by [`PackageManager`](super::PackageManager) operations.
#[derive(Debug)]
pub enum PackageManagerError {
    /// The configured workspace root does not exist or is not a directory.
    InvalidRoot(PathBuf),
    /// A `Cargo.lock` path resolved outside the canonical workspace root or is not a regular file.
    InvalidLockfilePath(PathBuf),
    /// A `Cargo.lock` file exceeded the configured maximum byte size.
    LockfileTooLarge {
        path: PathBuf,
        size: u64,
        limit: u64,
    },
    /// Failed to parse a `Cargo.lock` file.
    LockfileParse { path: PathBuf, message: String },
    /// A `Cargo.toml` or workspace member path is invalid, escapes the canonical workspace root,
    /// or is not of the expected file type.
    InvalidManifestPath(PathBuf),
    /// A `Cargo.toml` manifest file exceeded the configured maximum byte size.
    ManifestTooLarge {
        path: PathBuf,
        size: u64,
        limit: u64,
    },
    /// Failed to parse a `Cargo.toml` manifest file.
    ManifestParse { path: PathBuf, message: String },
    /// Operation exceeded the configured timeout.
    Timeout(Duration),
    /// Filesystem I/O error.
    Io(std::io::Error),
}

impl fmt::Display for PackageManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRoot(path) => {
                write!(f, "workspace root is not a directory: {}", path.display())
            }
            Self::InvalidLockfilePath(path) => {
                write!(
                    f,
                    "lockfile path is invalid or escapes workspace root: {}",
                    path.display()
                )
            }
            Self::LockfileTooLarge { path, size, limit } => {
                write!(
                    f,
                    "lockfile {} exceeds maximum size ({} bytes > {} bytes)",
                    path.display(),
                    size,
                    limit
                )
            }
            Self::LockfileParse { path, message } => {
                write!(f, "failed to parse lockfile {}: {message}", path.display())
            }
            Self::InvalidManifestPath(path) => {
                write!(
                    f,
                    "manifest path is invalid or escapes workspace root: {}",
                    path.display()
                )
            }
            Self::ManifestTooLarge { path, size, limit } => {
                write!(
                    f,
                    "manifest {} exceeds maximum size ({} bytes > {} bytes)",
                    path.display(),
                    size,
                    limit
                )
            }
            Self::ManifestParse { path, message } => {
                write!(f, "failed to parse manifest {}: {message}", path.display())
            }
            Self::Timeout(duration) => {
                write!(f, "package manager operation timed out after {duration:?}")
            }
            Self::Io(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for PackageManagerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidRoot(_)
            | Self::InvalidLockfilePath(_)
            | Self::LockfileTooLarge { .. }
            | Self::LockfileParse { .. }
            | Self::InvalidManifestPath(_)
            | Self::ManifestTooLarge { .. }
            | Self::ManifestParse { .. }
            | Self::Timeout(_) => None,
            Self::Io(err) => Some(err),
        }
    }
}

impl From<std::io::Error> for PackageManagerError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

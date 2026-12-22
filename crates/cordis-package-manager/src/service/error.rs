use std::fmt;
use std::path::PathBuf;

/// Error returned by [`PackageManager`](super::PackageManager) operations.
#[derive(Debug)]
pub enum PackageManagerError {
    /// The configured workspace root does not exist or is not a directory.
    InvalidRoot(PathBuf),
    /// Filesystem I/O error.
    Io(std::io::Error),
}

impl fmt::Display for PackageManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRoot(path) => {
                write!(f, "workspace root is not a directory: {}", path.display())
            }
            Self::Io(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for PackageManagerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidRoot(_) => None,
            Self::Io(err) => Some(err),
        }
    }
}

impl From<std::io::Error> for PackageManagerError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

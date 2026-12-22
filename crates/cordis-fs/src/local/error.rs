use std::io;

use crate::{FsError, FsErrorCode};
use url::Url;

/// Filesystem operation category used to disambiguate OS errno mappings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Read,
    Write,
    Access,
    Rename,
    Remove,
    Stat,
    Readdir,
    Mkdir,
    Copy,
    Symlink,
    Readlink,
    Realpath,
    SetPermissions,
    SetTimes,
    SetLen,
}

impl Operation {
    fn is_mutating_existing(self) -> bool {
        matches!(
            self,
            Self::Write
                | Self::Rename
                | Self::Remove
                | Self::Copy
                | Self::SetPermissions
                | Self::SetTimes
                | Self::SetLen
        )
    }
}

/// Map a raw OS errno (or `io::ErrorKind`) to an [`FsErrorCode`] without extra I/O.
///
/// Mirrors `packages/fs/node/src/error.ts:L15-L71`.
pub fn classify_io_error(err: &io::Error, operation: Operation) -> FsErrorCode {
    #[cfg(unix)]
    if let Some(errno) = err.raw_os_error() {
        return match errno {
            libc::ENOENT => FsErrorCode::NotFound,
            libc::EEXIST => {
                if matches!(operation, Operation::Remove | Operation::Rename) {
                    FsErrorCode::DirectoryNotEmpty
                } else {
                    FsErrorCode::AlreadyExists
                }
            }
            libc::ENOTDIR => FsErrorCode::NotADirectory,
            libc::EISDIR => FsErrorCode::IsADirectory,
            libc::EINVAL => {
                if operation == Operation::Readlink {
                    FsErrorCode::NotALink
                } else {
                    FsErrorCode::Unknown
                }
            }
            libc::ENOTEMPTY => FsErrorCode::DirectoryNotEmpty,
            libc::EPERM | libc::EACCES | libc::EROFS => FsErrorCode::PermissionDenied,
            libc::EBUSY => FsErrorCode::Busy,
            libc::EXDEV => FsErrorCode::CrossesDevices,
            libc::ENAMETOOLONG | libc::ELOOP => FsErrorCode::InvalidPath,
            other if other == libc::ENOTSUP || other == libc::EOPNOTSUPP => {
                FsErrorCode::NotSupported
            }
            _ => classify_kind(err.kind(), operation),
        };
    }

    #[cfg(windows)]
    if let Some(code) = err.raw_os_error() {
        // Windows ERROR_ACCESS_DENIED (5) -> EPERM in libuv; mapped to Busy for mutating ops.
        if code == 5 && operation.is_mutating_existing() {
            return FsErrorCode::Busy;
        }
        // ERROR_SHARING_VIOLATION (32) / ERROR_LOCK_VIOLATION (33)
        if code == 32 || code == 33 {
            return FsErrorCode::Busy;
        }
        // ERROR_NOT_SAME_DEVICE (17)
        if code == 17 {
            return FsErrorCode::CrossesDevices;
        }
        // ERROR_DIR_NOT_EMPTY (145)
        if code == 145 {
            return FsErrorCode::DirectoryNotEmpty;
        }
        // ERROR_CANT_RESOLVE_FILENAME (1921) / loop
        if code == 1921 || code == 206 {
            return FsErrorCode::InvalidPath;
        }
    }

    let _ = operation.is_mutating_existing();
    classify_kind(err.kind(), operation)
}

fn classify_kind(kind: io::ErrorKind, operation: Operation) -> FsErrorCode {
    match kind {
        io::ErrorKind::NotFound => FsErrorCode::NotFound,
        io::ErrorKind::AlreadyExists => {
            if matches!(operation, Operation::Remove | Operation::Rename) {
                FsErrorCode::DirectoryNotEmpty
            } else {
                FsErrorCode::AlreadyExists
            }
        }
        io::ErrorKind::NotADirectory => FsErrorCode::NotADirectory,
        io::ErrorKind::IsADirectory => FsErrorCode::IsADirectory,
        io::ErrorKind::DirectoryNotEmpty => FsErrorCode::DirectoryNotEmpty,
        io::ErrorKind::PermissionDenied => {
            if cfg!(windows) && operation.is_mutating_existing() {
                FsErrorCode::Busy
            } else {
                FsErrorCode::PermissionDenied
            }
        }
        io::ErrorKind::ResourceBusy => FsErrorCode::Busy,
        io::ErrorKind::CrossesDevices => FsErrorCode::CrossesDevices,
        io::ErrorKind::Unsupported => FsErrorCode::NotSupported,
        io::ErrorKind::InvalidInput => {
            if operation == Operation::Readlink {
                FsErrorCode::NotALink
            } else {
                FsErrorCode::Unknown
            }
        }
        _ => FsErrorCode::Unknown,
    }
}

/// Convert a [`std::io::Error`] into an [`FsError`] preserving the original error as cause.
pub fn to_fs_error(err: io::Error, url: &Url, operation: Operation) -> FsError {
    let code = classify_io_error(&err, operation);
    let message = err.to_string();
    FsError::new(code, Some(url.clone()), message).with_cause(err)
}

use std::io;
use std::path::Path;

use url::Url;

use crate::{
    CompiledWatchFilter, FsError, FsErrorCode, FsPermissionSet, FsPolicy, FsResult,
    is_temporary_file,
};

use super::super::error::{Operation, classify_io_error};

/// Default capacity of the bounded watch event channel between `notify` and the worker thread.
pub(super) const WATCH_CHANNEL_CAPACITY: usize = 4096;

/// Map a [`notify::ErrorKind`] to an [`FsErrorCode`].
pub fn classify_notify_error(kind: &notify::ErrorKind) -> FsErrorCode {
    match kind {
        notify::ErrorKind::PathNotFound => FsErrorCode::NotFound,
        notify::ErrorKind::MaxFilesWatch => FsErrorCode::Busy,
        notify::ErrorKind::Io(io_err) => classify_io_error(io_err, Operation::Stat),
        notify::ErrorKind::WatchNotFound
        | notify::ErrorKind::InvalidConfig(_)
        | notify::ErrorKind::Generic(_) => FsErrorCode::Unknown,
    }
}

/// Convert a [`notify::Error`] into an [`FsError`] preserving the original error as cause.
pub fn notify_error_to_fs_error(err: notify::Error, url: &Url) -> FsError {
    let code = classify_notify_error(&err.kind);
    let message = err.to_string();
    FsError::new(code, Some(url.clone()), message).with_cause(err)
}

pub(super) fn path_to_dir_url(path: &Path, fallback: &Url) -> Url {
    Url::from_directory_path(path)
        .or_else(|_| Url::from_file_path(path))
        .unwrap_or_else(|_| fallback.clone())
}

/// Returns `true` if `policy` permits watching `canonical`, failing closed if `canonical`
/// cannot be converted to a `file://` URL while a policy is active.
pub(super) fn policy_permits_path(
    policy: Option<&FsPolicy>,
    canonical: &Path,
    is_dir: bool,
) -> bool {
    let Some(policy) = policy else {
        return true;
    };
    let url = if is_dir {
        Url::from_directory_path(canonical)
    } else {
        Url::from_file_path(canonical)
    };
    let Ok(url) = url else {
        return false;
    };
    policy.permits(&url, FsPermissionSet::WATCH)
}

pub(super) fn is_non_regular_special(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let ft = meta.file_type();
    !ft.is_file() && !ft.is_dir() && !ft.is_symlink()
}

pub(super) fn is_temporary_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(is_temporary_file)
}

pub(super) fn is_transient_not_found(err: &notify::Error) -> bool {
    match &err.kind {
        notify::ErrorKind::PathNotFound | notify::ErrorKind::WatchNotFound => true,
        notify::ErrorKind::Io(io_err) => io_err.kind() == io::ErrorKind::NotFound,
        _ => false,
    }
}

pub(super) fn is_symlink_loop_or_not_found(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound
        || classify_io_error(err, Operation::Stat) == FsErrorCode::InvalidPath
}

pub(super) fn relative_posix(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        let s = comp.as_os_str().to_str()?;
        parts.push(s);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

pub(super) type CompiledFilter = CompiledWatchFilter;

pub(super) fn compile_filter(filter: &crate::WatchFilter) -> FsResult<CompiledFilter> {
    CompiledWatchFilter::compile(filter)
}

pub(super) fn passes_filter(filter: &CompiledFilter, rel: &str, is_dir: bool) -> bool {
    filter.matches(rel, is_dir)
}

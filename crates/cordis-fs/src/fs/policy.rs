use url::Url;

use crate::error::{FsError, FsErrorCode, FsResult};
use crate::intercept::FsPermissionSet;
#[cfg(not(target_arch = "wasm32"))]
use crate::intercept::FsPolicy;
use crate::path::{is_hierarchical, resolve_path};
use crate::provider::FsProvider;

use super::mount::Mount;
use super::service::Fs;

/// Confinement root paths propagated from [`FsPolicy`] into [`crate::LocalFs`] operations.
#[derive(Clone, Debug, Default)]
pub(crate) struct LocalConfinement {
    /// Confinement root for single-path operations (`read`, `write`, `set_times`, `set_len`)
    /// or `copy` destination.
    pub(crate) primary: Option<std::path::PathBuf>,
    /// Confinement root for `copy` source.
    pub(crate) copy_src: Option<std::path::PathBuf>,
}

#[cfg(not(target_arch = "wasm32"))]
tokio::task_local! {
    static LOCAL_CONFINEMENT: LocalConfinement;
}

/// Run `fut` with `confinement` active for [`crate::LocalFs`] opens.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn with_local_confinement<F, T>(confinement: LocalConfinement, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    if confinement.primary.is_none() && confinement.copy_src.is_none() {
        fut.await
    } else {
        LOCAL_CONFINEMENT.scope(confinement, fut).await
    }
}

/// Zero-cost passthrough on `wasm32` where `LocalFs` is a stub.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn with_local_confinement<F, T>(confinement: LocalConfinement, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    let _ = (confinement.primary, confinement.copy_src);
    fut.await
}

/// Read the active [`LocalConfinement`] for the current task, if any.
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub(crate) fn current_local_confinement() -> LocalConfinement {
    LOCAL_CONFINEMENT.try_with(Clone::clone).unwrap_or_default()
}

/// Resolve the local filesystem confinement root path from `policy` for `url` and `required`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn policy_confinement_root(
    policy: Option<&FsPolicy>,
    url: &Url,
    required: FsPermissionSet,
) -> Option<std::path::PathBuf> {
    let root_url = policy?.confinement_root(url, required)?;
    root_url.to_file_path().ok()
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn policy_confinement_root(
    _policy: Option<&crate::intercept::FsPolicy>,
    _url: &Url,
    _required: FsPermissionSet,
) -> Option<std::path::PathBuf> {
    None
}

/// Maximum number of symbolic link hops followed when canonicalizing missing paths for policy checks.
const MAX_POLICY_SYMLINK_DEPTH: usize = 40;

pub(crate) fn is_root_path(url: &Url) -> bool {
    let path = url.path();
    if path.is_empty() || path == "/" {
        return true;
    }
    // Windows drive root in file URLs, e.g. `/C:/` or `/C:`.
    let bytes = path.as_bytes();
    url.scheme() == "file"
        && bytes[0] == b'/'
        && bytes.len() >= 3
        && bytes[1].is_ascii_alphabetic()
        && bytes[2] == b':'
        && (bytes.len() == 3 || (bytes.len() == 4 && bytes[3] == b'/'))
}

/// Split a hierarchical URL into `(parent_dir_url, raw_percent_encoded_leaf, trailing_slash)`.
/// Returns `None` for non-hierarchical URLs or root paths.
pub fn split_parent_leaf(url: &Url) -> Option<(Url, String, bool)> {
    if !is_hierarchical(url) || is_root_path(url) {
        return None;
    }
    let path = url.path();
    let trailing_slash = path.ends_with('/');
    let trimmed = if trailing_slash {
        &path[..path.len() - 1]
    } else {
        path
    };
    let slash_pos = trimmed.rfind('/')?;
    let leaf = &trimmed[slash_pos + 1..];
    if leaf.is_empty() {
        return None;
    }
    let mut parent = url.clone();
    parent.set_path(&trimmed[..=slash_pos]);
    Some((parent, leaf.to_owned(), trailing_slash))
}

/// Re-append raw percent-encoded path segments onto a canonical base URL.
pub(crate) fn append_encoded_segments(
    base: &Url,
    segments: &[String],
    trailing_slash: bool,
) -> Url {
    let mut out = base.clone();
    let mut path = out.path().trim_end_matches('/').to_owned();
    for seg in segments {
        path.push('/');
        path.push_str(seg);
    }
    if trailing_slash && !path.ends_with('/') {
        path.push('/');
    }
    if path.is_empty() {
        path.push('/');
    }
    out.set_path(&path);
    out
}

/// Preserve trailing slash on `canonical` if `original` had one (excluding root).
fn preserve_trailing_slash(mut canonical: Url, original: &Url) -> Url {
    if is_hierarchical(original)
        && is_hierarchical(&canonical)
        && !is_root_path(original)
        && original.path().ends_with('/')
        && !canonical.path().ends_with('/')
    {
        let mut path = canonical.path().to_owned();
        path.push('/');
        canonical.set_path(&path);
    }
    canonical
}

/// Resolve `url` canonically through `provider.realpath`, falling back to the deepest
/// existing ancestor (and following dangling symlinks via `readlink` when supported)
/// so missing paths and dangling symlinks cannot bypass `FsPolicy`.
pub(crate) async fn canonicalize_for_policy(provider: &dyn FsProvider, url: &Url) -> FsResult<Url> {
    let ops = provider.supported_ops();
    if !ops.realpath {
        return Ok(url.clone());
    }
    let orig_trailing = is_hierarchical(url) && !is_root_path(url) && url.path().ends_with('/');
    let mut current = url.clone();
    let mut suffix: Vec<String> = Vec::new();
    let mut symlink_hops = 0usize;

    loop {
        match provider.realpath(current.clone()).await {
            Ok(res) => {
                if suffix.is_empty() {
                    return Ok(preserve_trailing_slash(res.url, url));
                }
                suffix.reverse();
                return Ok(append_encoded_segments(&res.url, &suffix, orig_trailing));
            }
            Err(err) if matches!(err.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => {
                // If `current` itself is a dangling symlink whose target parent does not exist,
                // follow it via `readlink` so we canonicalize the symlink's target rather than
                // treating `current` as a plain missing segment inside an allowed parent.
                if ops.readlink
                    && let Ok(link) = provider.readlink(current.clone()).await
                {
                    if symlink_hops >= MAX_POLICY_SYMLINK_DEPTH {
                        return Err(FsError::new(
                            FsErrorCode::InvalidPath,
                            Some(url.clone()),
                            format!("too many symbolic links while resolving {url}"),
                        ));
                    }
                    symlink_hops += 1;
                    let parent = match split_parent_leaf(&current) {
                        Some((p, _, _)) => p,
                        None => return Err(err),
                    };
                    let resolved_target = resolve_path(link.target, Some(&parent))?;
                    let mut next = resolved_target;
                    if !suffix.is_empty() {
                        suffix.reverse();
                        next = append_encoded_segments(&next, &suffix, orig_trailing);
                        suffix.clear();
                    }
                    current = next;
                    continue;
                }
                let Some((parent, leaf, _)) = split_parent_leaf(&current) else {
                    if suffix.is_empty() {
                        return Ok(current);
                    }
                    suffix.reverse();
                    return Ok(append_encoded_segments(&current, &suffix, orig_trailing));
                };
                suffix.push(leaf);
                current = parent;
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn map_local_watch_io_error(err: std::io::Error, url: &Url) -> FsError {
    use std::io::ErrorKind;

    let code = match err.kind() {
        ErrorKind::NotFound => FsErrorCode::NotFound,
        ErrorKind::AlreadyExists => FsErrorCode::AlreadyExists,
        ErrorKind::NotADirectory => FsErrorCode::NotADirectory,
        ErrorKind::IsADirectory => FsErrorCode::IsADirectory,
        ErrorKind::DirectoryNotEmpty => FsErrorCode::DirectoryNotEmpty,
        ErrorKind::PermissionDenied => FsErrorCode::PermissionDenied,
        ErrorKind::ResourceBusy => FsErrorCode::Busy,
        ErrorKind::CrossesDevices => FsErrorCode::CrossesDevices,
        ErrorKind::Unsupported => FsErrorCode::NotSupported,
        ErrorKind::InvalidInput => FsErrorCode::InvalidPath,
        _ => FsErrorCode::Unknown,
    };
    let message = err.to_string();
    FsError::new(code, Some(url.clone()), message).with_cause(err)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn canonicalize_local_watch_url(url: &Url) -> FsResult<Url> {
    use std::ffi::OsString;
    use std::path::PathBuf;

    let Ok(initial_path) = url.to_file_path() else {
        return Err(FsError::invalid_path(
            Some(url.clone()),
            format!("failed to convert watch URL to local path: {url}"),
        ));
    };
    let trailing_slash = is_hierarchical(url) && !is_root_path(url) && url.path().ends_with('/');
    let mut current = initial_path;
    let mut suffix: Vec<OsString> = Vec::new();
    let mut symlink_hops = 0usize;

    let canonical_path = loop {
        match std::fs::canonicalize(&current) {
            Ok(mut canon) => {
                for seg in suffix.iter().rev() {
                    canon.push(seg);
                }
                break canon;
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                if let Ok(target) = std::fs::read_link(&current) {
                    if symlink_hops >= MAX_POLICY_SYMLINK_DEPTH {
                        return Err(FsError::new(
                            FsErrorCode::InvalidPath,
                            Some(url.clone()),
                            format!("too many symbolic links while resolving {url}"),
                        ));
                    }
                    symlink_hops += 1;
                    let mut next = if target.is_absolute() {
                        target
                    } else if let Some(parent) = current.parent() {
                        parent.join(target)
                    } else {
                        target
                    };
                    for seg in suffix.drain(..).rev() {
                        next.push(seg);
                    }
                    current = next;
                    continue;
                }
                let Some(leaf) = current.file_name().map(OsString::from) else {
                    let mut fallback = current;
                    for seg in suffix.iter().rev() {
                        fallback.push(seg);
                    }
                    break fallback;
                };
                let Some(parent) = current.parent() else {
                    break current;
                };
                suffix.push(leaf);
                current = PathBuf::from(parent);
            }
            Err(err) => return Err(map_local_watch_io_error(err, url)),
        }
    };

    let canonical_url = if trailing_slash {
        Url::from_directory_path(&canonical_path)
    } else {
        Url::from_file_path(&canonical_path)
    }
    .map_err(|()| {
        FsError::new(
            FsErrorCode::InvalidPath,
            Some(url.clone()),
            format!("failed to convert canonical path for {url}"),
        )
    })?;
    Ok(preserve_trailing_slash(canonical_url, url))
}

impl Fs {
    #[inline]
    pub(crate) fn check_policy(
        &self,
        url: &Url,
        required: FsPermissionSet,
        op: &str,
    ) -> FsResult<()> {
        let Some(ref policy) = self.policy else {
            return Ok(());
        };
        if policy.permits(url, required) {
            return Ok(());
        }
        Err(FsError::intercept_denied(
            Some(url.clone()),
            format!("intercept policy denied {op}() for {url}"),
        ))
    }

    /// Resolve `url` canonically and verify `self.policy` permits `required` for `op`.
    ///
    /// Returns `Ok(url.clone())` immediately with zero extra provider calls when `self.policy`
    /// is `None` or the provider does not support `realpath`.
    pub(crate) async fn resolve_policy_url(
        &self,
        mount: &Mount,
        url: &Url,
        required: FsPermissionSet,
        op: &str,
        follow_leaf: bool,
    ) -> FsResult<Url> {
        if self.policy.is_none() || !mount.provider.supported_ops().realpath {
            return Ok(url.clone());
        }
        let provider = mount.provider.as_ref();
        let canonical = if follow_leaf {
            canonicalize_for_policy(provider, url).await?
        } else if let Some((parent, leaf, trailing_slash)) = split_parent_leaf(url) {
            let canon_parent = canonicalize_for_policy(provider, &parent).await?;
            append_encoded_segments(&canon_parent, &[leaf], trailing_slash)
        } else {
            canonicalize_for_policy(provider, url).await?
        };
        self.check_policy(&canonical, required, op)?;
        Ok(canonical)
    }

    /// Validate that a symlink `target` resolved relative to the canonical parent directory of
    /// `canonical_link_url` stays within `self.policy`.
    pub(super) async fn validate_symlink_target(
        &self,
        mount: &Mount,
        canonical_link_url: &Url,
        target: &str,
        op: &str,
    ) -> FsResult<()> {
        let Some(ref policy) = self.policy else {
            return Ok(());
        };
        let parent_dir = match split_parent_leaf(canonical_link_url) {
            Some((parent, _, _)) => parent,
            None => canonical_link_url.clone(),
        };
        let resolved_target = resolve_path(target, Some(&parent_dir)).map_err(|_| {
            FsError::intercept_denied(
                Some(canonical_link_url.clone()),
                format!(
                    "intercept policy denied {op}() target {target:?} for {canonical_link_url}"
                ),
            )
        })?;
        let canonical_target = if mount.provider.supported_ops().realpath {
            canonicalize_for_policy(mount.provider.as_ref(), &resolved_target).await?
        } else {
            resolved_target
        };
        if policy.permits(&canonical_target, FsPermissionSet::READ)
            || policy.permits(&canonical_target, FsPermissionSet::WRITE)
        {
            return Ok(());
        }
        Err(FsError::intercept_denied(
            Some(canonical_target),
            format!("intercept policy denied {op}() target {target:?} for {canonical_link_url}"),
        ))
    }
}

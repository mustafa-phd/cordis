use crate::error::WasmHostError;
use cordis_fs::{Fs, assert_location, resolve_path};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use tokio::sync::OnceCell;
use url::Url;

/// Maximum number of symbolic link hops followed when validating `file://` sub-scopes.
const MAX_SYMLINK_HOPS: usize = 40;

#[derive(Debug)]
enum OwnedComponent {
    Prefix(OsString),
    RootDir,
    CurDir,
    ParentDir,
    Normal(OsString),
}

impl From<Component<'_>> for OwnedComponent {
    fn from(component: Component<'_>) -> Self {
        match component {
            Component::Prefix(prefix) => Self::Prefix(prefix.as_os_str().to_os_string()),
            Component::RootDir => Self::RootDir,
            Component::CurDir => Self::CurDir,
            Component::ParentDir => Self::ParentDir,
            Component::Normal(segment) => Self::Normal(segment.to_os_string()),
        }
    }
}

/// Returns `true` if `target` is equal to `boundary` or is a descendant path under `boundary`,
/// using O(1) byte-prefix comparison with segment-boundary verification.
fn url_is_within_boundary(boundary: &Url, target: &Url) -> bool {
    let root_str = boundary.as_str();
    let target_str = target.as_str();
    if root_str.ends_with('/') {
        let root_without_slash = root_str.trim_end_matches('/');
        target_str == root_without_slash || target_str.starts_with(root_str)
    } else {
        target_str == root_str
            || (target_str.starts_with(root_str)
                && target_str.as_bytes().get(root_str.len()) == Some(&b'/'))
    }
}

/// Walks `rel_child` under `canon_parent`, following intermediate and dangling symlinks up to
/// [`MAX_SYMLINK_HOPS`], and rejects any target resolving outside `canon_parent`.
fn validate_file_sub_scope_path(
    canon_parent: &Path,
    rel_child: &Path,
    sub_root: &str,
) -> Result<(), WasmHostError> {
    let mut current = canon_parent.to_path_buf();
    let mut pending: VecDeque<OwnedComponent> =
        rel_child.components().map(OwnedComponent::from).collect();
    let mut hops = 0usize;

    while let Some(component) = pending.pop_front() {
        match component {
            OwnedComponent::CurDir => {}
            OwnedComponent::ParentDir => {
                current.pop();
            }
            OwnedComponent::RootDir => {
                current.clear();
                current.push(Path::new(std::path::MAIN_SEPARATOR_STR));
            }
            OwnedComponent::Prefix(prefix) => {
                current = PathBuf::from(prefix);
            }
            OwnedComponent::Normal(segment) => {
                current.push(segment);
                match std::fs::symlink_metadata(&current) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(WasmHostError::CapabilityDenied(format!(
                                "access denied: fs_root {sub_root:?} exceeded maximum symlink depth"
                            )));
                        }
                        let target = std::fs::read_link(&current).map_err(|err| {
                            WasmHostError::CapabilityDenied(format!(
                                "access denied: failed to inspect symlink for fs_root {sub_root:?}: {err}"
                            ))
                        })?;
                        if target.is_absolute() {
                            current.clear();
                        } else {
                            current.pop();
                        }
                        for next in target.components().rev() {
                            pending.push_front(OwnedComponent::from(next));
                        }
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(WasmHostError::CapabilityDenied(format!(
                            "access denied: failed to validate fs_root {sub_root:?}: {err}"
                        )));
                    }
                }
            }
        }
    }

    if !current.starts_with(canon_parent) {
        return Err(WasmHostError::CapabilityDenied(format!(
            "access denied: fs_root {sub_root:?} symlink escapes workspace root"
        )));
    }

    Ok(())
}

/// Capability-scoped virtual filesystem view backed by [`cordis_fs::Fs`].
///
/// Guests can only access virtual paths within `root_url` mediated through
/// `cordis-fs`, never directly through `std::fs`.
#[derive(Clone)]
pub struct WasmFsScope {
    fs: Fs,
    root_url: Url,
    canonical_root: Arc<OnceCell<Url>>,
    parent_boundary: Option<Arc<Url>>,
}

impl WasmFsScope {
    /// Creates a new [`WasmFsScope`] restricting guest access to paths under `root_url`.
    pub fn new(fs: Fs, root_url: Url) -> Result<Self, WasmHostError> {
        Self::new_with_boundary(fs, root_url, None)
    }

    fn new_with_boundary(
        fs: Fs,
        root_url: Url,
        parent_boundary: Option<Arc<Url>>,
    ) -> Result<Self, WasmHostError> {
        assert_location(&root_url)
            .map_err(|err| WasmHostError::CapabilityDenied(err.to_string()))?;
        let mut normalized = root_url.as_str().to_owned();
        if !normalized.ends_with('/') {
            normalized.push('/');
        }
        let root_url = Url::parse(&normalized)
            .map_err(|err| WasmHostError::CapabilityDenied(err.to_string()))?;
        Ok(Self {
            fs,
            root_url,
            canonical_root: Arc::new(OnceCell::new()),
            parent_boundary,
        })
    }

    /// Resolves a guest-supplied virtual path against `root_url` and rejects escapes.
    pub fn resolve_sandboxed(&self, virtual_path: &str) -> Result<Url, String> {
        let trimmed = virtual_path.trim_start_matches('/');
        let resolved = resolve_path(trimmed, Some(&self.root_url))
            .map_err(|err| format!("invalid virtual path {virtual_path:?}: {err}"))?;
        assert_location(&resolved)
            .map_err(|err| format!("invalid virtual location {virtual_path:?}: {err}"))?;
        if !resolved.as_str().starts_with(self.root_url.as_str()) {
            return Err(format!(
                "access denied: virtual path {virtual_path:?} escapes sandbox root"
            ));
        }
        Ok(resolved)
    }

    /// Resolves a guest-supplied virtual path lexically and then canonicalizes both
    /// `root_url` and the target via [`Fs::realpath`], rejecting any symlink escape
    /// outside the canonical sandbox root or retained parent workspace boundary.
    pub async fn resolve_canonical(&self, virtual_path: &str) -> Result<Url, String> {
        let lexical_target = self.resolve_sandboxed(virtual_path)?;
        let canonical_root = self.canonical_root_url().await.map_err(|_| {
            format!("access denied: virtual path {virtual_path:?} escapes sandbox root")
        })?;
        let canonical_target = self.fs.realpath(lexical_target).await.map_err(|err| {
            format!(
                "access denied: failed to resolve virtual path {virtual_path:?}: {}",
                err.code
            )
        })?;

        if !url_is_within_boundary(canonical_root, &canonical_target) {
            return Err(format!(
                "access denied: virtual path {virtual_path:?} escapes sandbox root"
            ));
        }
        if let Some(boundary) = &self.parent_boundary
            && !url_is_within_boundary(boundary, &canonical_target)
        {
            return Err(format!(
                "access denied: virtual path {virtual_path:?} escapes sandbox root"
            ));
        }

        Ok(canonical_target)
    }

    /// Returns the cached canonical sandbox root URL, resolving it lazily on first use.
    pub async fn canonical_root_url(&self) -> Result<&Url, String> {
        self.canonical_root
            .get_or_try_init(|| async {
                let resolved = self
                    .fs
                    .realpath(self.root_url.clone())
                    .await
                    .map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?;
                if let Some(boundary) = &self.parent_boundary
                    && !url_is_within_boundary(boundary, &resolved)
                {
                    return Err(
                        "access denied: sandbox root escapes parent workspace boundary".to_owned(),
                    );
                }
                Ok(resolved)
            })
            .await
    }

    /// Returns `true` if `url` refers to the canonical sandbox root itself.
    pub async fn is_canonical_root(&self, url: &Url) -> Result<bool, String> {
        let root = self.canonical_root_url().await?;
        Ok(url.as_str().trim_end_matches('/') == root.as_str().trim_end_matches('/'))
    }

    /// Strips the canonical sandbox root prefix from `url`, returning a sandbox-relative
    /// virtual path without exposing internal host filesystem paths.
    pub fn to_virtual_path(canonical_root: &Url, url: &Url) -> String {
        let root_trimmed = canonical_root.as_str().trim_end_matches('/');
        let target = url.as_str();
        if let Some(rest) = target.strip_prefix(root_trimmed) {
            rest.trim_start_matches('/').to_owned()
        } else {
            String::new()
        }
    }

    /// Returns the underlying [`Fs`] instance.
    pub fn fs(&self) -> &Fs {
        &self.fs
    }

    /// Returns the sandbox root URL.
    pub fn root_url(&self) -> &Url {
        &self.root_url
    }

    /// Derives a child [`WasmFsScope`] confined strictly inside `self.root_url`.
    ///
    /// Rejects absolute host paths, URL schemes, `..` traversal escapes, and (on `file://`
    /// mounts) intermediate or dangling symlink escapes outside the canonical workspace root.
    pub fn sub_scope(&self, sub_root: &str) -> Result<Self, WasmHostError> {
        let trimmed = sub_root.trim();
        if trimmed.is_empty() {
            return Err(WasmHostError::InvalidManifest(
                "manifest fs_root cannot be empty".to_owned(),
            ));
        }
        if trimmed == "." || trimmed == "./" {
            return Ok(self.clone());
        }
        if trimmed.contains("://") {
            return Err(WasmHostError::CapabilityDenied(format!(
                "fs_root {sub_root:?} cannot specify a URL scheme; must be relative to workspace root"
            )));
        }
        if trimmed.starts_with('/') || trimmed.starts_with('\\') {
            return Err(WasmHostError::CapabilityDenied(format!(
                "fs_root {sub_root:?} cannot be an absolute path; must be relative to workspace root"
            )));
        }
        // Reject Windows drive-letter prefixes (e.g., `C:...`), NUL bytes, and any `..` segment
        // before URL resolution (RFC 3986 clamps `..` at `/` for root URLs like `memory:///`).
        if trimmed.contains('\0')
            || trimmed.split(['/', '\\']).any(|seg| seg == "..")
            || (trimmed.len() >= 2
                && trimmed.as_bytes()[0].is_ascii_alphabetic()
                && trimmed.as_bytes()[1] == b':')
        {
            return Err(WasmHostError::CapabilityDenied(format!(
                "fs_root {sub_root:?} contains forbidden path traversal, prefix, or NUL byte"
            )));
        }
        let resolved = resolve_path(trimmed, Some(&self.root_url)).map_err(|err| {
            WasmHostError::CapabilityDenied(format!("invalid fs_root {sub_root:?}: {err}"))
        })?;
        assert_location(&resolved).map_err(|err| {
            WasmHostError::CapabilityDenied(format!("invalid fs_root {sub_root:?}: {err}"))
        })?;
        if !resolved.as_str().starts_with(self.root_url.as_str()) {
            return Err(WasmHostError::CapabilityDenied(format!(
                "access denied: fs_root {sub_root:?} escapes workspace root"
            )));
        }

        // On `file://` mounts, canonicalize the parent root (fail closed), walk ancestors and
        // inspect intermediate/dangling symlinks with a bounded hop limit, and retain the
        // outermost canonical workspace boundary on the derived child scope.
        let parent_boundary = if self.root_url.scheme() == "file" {
            let parent_path = self.root_url.to_file_path().map_err(|()| {
                WasmHostError::CapabilityDenied(format!(
                    "access denied: invalid workspace file path for fs_root {sub_root:?}"
                ))
            })?;
            let child_path = resolved.to_file_path().map_err(|()| {
                WasmHostError::CapabilityDenied(format!(
                    "access denied: invalid target file path for fs_root {sub_root:?}"
                ))
            })?;
            let canon_parent = std::fs::canonicalize(&parent_path).map_err(|err| {
                WasmHostError::CapabilityDenied(format!(
                    "access denied: failed to canonicalize workspace root for fs_root {sub_root:?}: {err}"
                ))
            })?;
            let canon_parent_url = Url::from_directory_path(&canon_parent).map_err(|()| {
                WasmHostError::CapabilityDenied(format!(
                    "access denied: failed to encode canonical workspace root for fs_root {sub_root:?}"
                ))
            })?;
            if let Some(outer_boundary) = &self.parent_boundary
                && !url_is_within_boundary(outer_boundary, &canon_parent_url)
            {
                return Err(WasmHostError::CapabilityDenied(format!(
                    "access denied: workspace root escapes parent boundary for fs_root {sub_root:?}"
                )));
            }
            let rel_child = child_path.strip_prefix(&parent_path).map_err(|_| {
                WasmHostError::CapabilityDenied(format!(
                    "access denied: fs_root {sub_root:?} escapes workspace root"
                ))
            })?;
            validate_file_sub_scope_path(&canon_parent, rel_child, sub_root)?;
            Some(
                self.parent_boundary
                    .clone()
                    .unwrap_or_else(|| Arc::new(canon_parent_url)),
            )
        } else {
            self.parent_boundary.clone()
        };

        Self::new_with_boundary(self.fs.clone(), resolved, parent_boundary)
    }
}

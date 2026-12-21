use crate::error::WasmHostError;
use cordis_fs::{Fs, assert_location, resolve_path};
use std::sync::Arc;
use tokio::sync::OnceCell;
use url::Url;

/// Capability-scoped virtual filesystem view backed by [`cordis_fs::Fs`].
///
/// Guests can only access virtual paths within `root_url` mediated through
/// `cordis-fs`, never directly through `std::fs`.
#[derive(Clone)]
pub struct WasmFsScope {
    fs: Fs,
    root_url: Url,
    canonical_root: Arc<OnceCell<Url>>,
}

impl WasmFsScope {
    /// Creates a new [`WasmFsScope`] restricting guest access to paths under `root_url`.
    pub fn new(fs: Fs, root_url: Url) -> Result<Self, WasmHostError> {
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
    /// outside the canonical sandbox root.
    pub async fn resolve_canonical(&self, virtual_path: &str) -> Result<Url, String> {
        let lexical_target = self.resolve_sandboxed(virtual_path)?;
        let canonical_root = self
            .canonical_root
            .get_or_try_init(|| async {
                self.fs.realpath(self.root_url.clone()).await.map_err(|_| {
                    format!("access denied: virtual path {virtual_path:?} escapes sandbox root")
                })
            })
            .await?;
        let canonical_target = self.fs.realpath(lexical_target).await.map_err(|err| {
            format!(
                "access denied: failed to resolve virtual path {virtual_path:?}: {}",
                err.code
            )
        })?;

        let root_str = canonical_root.as_str();
        let target_str = canonical_target.as_str();
        let is_contained = if root_str.ends_with('/') {
            let root_without_slash = root_str.trim_end_matches('/');
            target_str == root_without_slash || target_str.starts_with(root_str)
        } else {
            target_str == root_str
                || (target_str.starts_with(root_str)
                    && target_str.as_bytes().get(root_str.len()) == Some(&b'/'))
        };

        if !is_contained {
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
                self.fs
                    .realpath(self.root_url.clone())
                    .await
                    .map_err(|_| "access denied: failed to resolve sandbox root".to_owned())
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
    /// Rejects absolute host paths, URL schemes, `..` traversal escapes, and (when both
    /// directories exist on a `file://` mount) symlink escapes outside the workspace root.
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

        // If backed by local `file://` URLs and the target already exists, verify canonical
        // containment immediately to reject symlinked `fs_root` escapes.
        if self.root_url.scheme() == "file"
            && let (Ok(parent_path), Ok(child_path)) =
                (self.root_url.to_file_path(), resolved.to_file_path())
            && let (Ok(canon_parent), Ok(canon_child)) = (
                std::fs::canonicalize(&parent_path),
                std::fs::canonicalize(&child_path),
            )
            && !canon_child.starts_with(&canon_parent)
        {
            return Err(WasmHostError::CapabilityDenied(format!(
                "access denied: fs_root {sub_root:?} symlink escapes workspace root"
            )));
        }

        Self::new(self.fs.clone(), resolved)
    }
}

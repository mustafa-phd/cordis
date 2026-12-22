use std::collections::HashMap;
use std::sync::Arc;

use url::Url;

use crate::error::{FsError, FsErrorCode, FsResult};
use crate::path::{assert_location, is_scheme_only as is_scheme_prefix};
use crate::provider::{FsProvider, SupportedOps};

use super::service::Fs;

pub(super) fn normalize_prefix(prefix: &str) -> FsResult<String> {
    if prefix.is_empty() {
        return Ok(String::new());
    }
    if is_scheme_prefix(prefix) {
        return Ok(prefix.to_ascii_lowercase());
    }
    let url = Url::parse(prefix).map_err(|err| {
        FsError::new(
            FsErrorCode::InvalidPath,
            None,
            format!("invalid mount prefix {prefix:?}"),
        )
        .with_cause(err)
    })?;
    assert_location(&url)?;
    let href = url.as_str();
    if href.ends_with('/') {
        Ok(href.to_owned())
    } else {
        Ok(format!("{href}/"))
    }
}

#[derive(Clone, Copy)]
pub(crate) enum FsOp {
    Read,
    Write,
    Access,
    Rename,
    Remove,
    Stat,
    Readdir,
    Mkdir,
    Symlink,
    Readlink,
    Watch,
    SetPermissions,
    SetTimes,
    SetLen,
}

impl FsOp {
    fn is_supported(self, ops: SupportedOps) -> bool {
        match self {
            Self::Read => ops.read,
            Self::Write => ops.write,
            Self::Access => ops.access,
            Self::Rename => ops.rename,
            Self::Remove => ops.remove,
            Self::Stat => ops.stat,
            Self::Readdir => ops.readdir,
            Self::Mkdir => ops.mkdir,
            Self::Symlink => ops.symlink,
            Self::Readlink => ops.readlink,
            Self::Watch => ops.watch,
            Self::SetPermissions => ops.set_permissions,
            Self::SetTimes => ops.set_times,
            Self::SetLen => ops.set_len,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Access => "access",
            Self::Rename => "rename",
            Self::Remove => "remove",
            Self::Stat => "stat",
            Self::Readdir => "readdir",
            Self::Mkdir => "mkdir",
            Self::Symlink => "symlink",
            Self::Readlink => "readlink",
            Self::Watch => "watch",
            Self::SetPermissions => "set_permissions",
            Self::SetTimes => "set_times",
            Self::SetLen => "set_len",
        }
    }
}

#[derive(Clone)]
pub(crate) struct Mount {
    pub(crate) id: u64,
    pub(crate) prefix: String,
    pub(crate) provider: Arc<dyn FsProvider>,
}

impl Mount {
    pub(crate) fn require_op(&self, op: FsOp, url: &Url) -> FsResult<()> {
        if op.is_supported(self.provider.supported_ops()) {
            return Ok(());
        }
        Err(FsError::new(
            FsErrorCode::NotSupported,
            Some(url.clone()),
            format!(
                "the provider mounted at {} does not support {}()",
                self.prefix,
                op.name()
            ),
        ))
    }
}

#[derive(Default)]
struct PrefixTrieNode {
    mount: Option<Mount>,
    children: HashMap<String, PrefixTrieNode>,
}

impl PrefixTrieNode {
    fn first_mount(&self) -> Option<&Mount> {
        if let Some(ref mount) = self.mount {
            return Some(mount);
        }
        for child in self.children.values() {
            if let Some(mount) = child.first_mount() {
                return Some(mount);
            }
        }
        None
    }

    fn is_empty(&self) -> bool {
        self.mount.is_none() && self.children.is_empty()
    }

    fn remove_segments<'a>(&mut self, mut segments: impl Iterator<Item = &'a str>) {
        if let Some(seg) = segments.next() {
            if let Some(child) = self.children.get_mut(seg) {
                child.remove_segments(segments);
                if child.is_empty() {
                    self.children.remove(seg);
                }
            }
        } else {
            self.mount = None;
        }
    }
}

#[derive(Default)]
pub(super) struct MountTable {
    catch_all: Option<Mount>,
    schemes: HashMap<String, Mount>,
    url_tries: HashMap<String, PrefixTrieNode>,
}

impl MountTable {
    fn any_mount(&self) -> Option<&Mount> {
        if let Some(ref mount) = self.catch_all {
            return Some(mount);
        }
        if let Some(mount) = self.schemes.values().next() {
            return Some(mount);
        }
        for trie in self.url_tries.values() {
            if let Some(mount) = trie.first_mount() {
                return Some(mount);
            }
        }
        None
    }

    pub(super) fn insert(&mut self, mount: Mount) -> Result<(), String> {
        if mount.prefix.is_empty() {
            if let Some(existing) = self.any_mount() {
                return Err(existing.prefix.clone());
            }
            self.catch_all = Some(mount);
            return Ok(());
        }

        if let Some(scheme) = mount.prefix.strip_suffix(':') {
            if let Some(ref existing) = self.catch_all {
                return Err(existing.prefix.clone());
            }
            if let Some(existing) = self.schemes.get(scheme) {
                return Err(existing.prefix.clone());
            }
            if let Some(existing) = self.url_tries.get(scheme).and_then(|t| t.first_mount()) {
                return Err(existing.prefix.clone());
            }
            self.schemes.insert(scheme.to_owned(), mount);
            return Ok(());
        }

        let scheme = mount.prefix.split(':').next().unwrap_or("");
        if let Some(ref existing) = self.catch_all {
            return Err(existing.prefix.clone());
        }
        if let Some(existing) = self.schemes.get(scheme) {
            return Err(existing.prefix.clone());
        }

        let body = mount.prefix.strip_suffix('/').unwrap_or(&mount.prefix);
        if let Some(mut node) = self.url_tries.get(scheme) {
            let mut reached = true;
            for seg in body.split('/') {
                if let Some(ref existing) = node.mount {
                    return Err(existing.prefix.clone());
                }
                if let Some(child) = node.children.get(seg) {
                    node = child;
                } else {
                    reached = false;
                    break;
                }
            }
            if reached && let Some(existing) = node.first_mount() {
                return Err(existing.prefix.clone());
            }
        }

        let mut node = self.url_tries.entry(scheme.to_owned()).or_default();
        for seg in body.split('/') {
            node = node.children.entry(seg.to_owned()).or_default();
        }
        node.mount = Some(mount);
        Ok(())
    }

    pub(super) fn remove(&mut self, prefix: &str) {
        if prefix.is_empty() {
            self.catch_all = None;
            return;
        }
        if let Some(scheme) = prefix.strip_suffix(':') {
            self.schemes.remove(scheme);
            return;
        }
        let scheme = prefix.split(':').next().unwrap_or("");
        let body = prefix.strip_suffix('/').unwrap_or(prefix);
        if let Some(root) = self.url_tries.get_mut(scheme) {
            root.remove_segments(body.split('/'));
            if root.is_empty() {
                self.url_tries.remove(scheme);
            }
        }
    }

    pub(super) fn match_url(&self, url: &Url) -> Option<Mount> {
        if let Some(ref mount) = self.catch_all {
            return Some(mount.clone());
        }
        let scheme = url.scheme();
        if let Some(mount) = self.schemes.get(scheme) {
            return Some(mount.clone());
        }
        let mut node = self.url_tries.get(scheme)?;
        for seg in url.as_str().split('/') {
            node = node.children.get(seg)?;
            if let Some(ref mount) = node.mount {
                return Some(mount.clone());
            }
        }
        None
    }
}

/// RAII guard returned by [`Fs::mount`]. Dropping it unmounts the provider unless [`MountGuard::detach`] is called.
pub struct MountGuard {
    fs: Option<Fs>,
    prefix: String,
}

impl MountGuard {
    pub(super) fn new(fs: Fs, prefix: String) -> Self {
        Self {
            fs: Some(fs),
            prefix,
        }
    }

    /// Keep the provider mounted for the lifetime of the [`Fs`] instance.
    pub fn detach(mut self) {
        self.fs = None;
    }

    /// Explicitly unmount the provider now.
    pub fn unmount(mut self) {
        if let Some(fs) = self.fs.take() {
            fs.unmount_prefix(&self.prefix);
        }
    }
}

impl Drop for MountGuard {
    fn drop(&mut self) {
        if let Some(fs) = self.fs.take() {
            fs.unmount_prefix(&self.prefix);
        }
    }
}

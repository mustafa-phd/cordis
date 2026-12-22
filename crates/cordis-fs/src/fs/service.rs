use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, RwLock, Weak};

use cordis_core::{Scoped, Service};
use url::Url;

use crate::error::{FsError, FsErrorCode, FsResult};
use crate::intercept::{FsIntercept, FsPolicy};
use crate::path::{PathInput, assert_location, is_hierarchical, resolve_path};
use crate::provider::FsProvider;
use crate::ref_::{DirRef, EntryRef, FileRef};
use crate::walk::{GlobOptions, WalkOptions, WalkStream, start_glob, start_walk};
use crate::watcher::Watcher;

use super::mount::{Mount, MountGuard, MountTable, normalize_prefix};

pub(super) struct WatchEntry {
    pub(super) watcher: Weak<Watcher>,
    pub(super) mount_id: Option<u64>,
}

pub(super) struct FsState {
    pub(super) next_mount_id: u64,
    pub(super) next_watcher_id: u64,
    pub(super) mounts: MountTable,
    pub(super) watchers: HashMap<u64, WatchEntry>,
}

pub(super) struct FsInner {
    pub(super) base_url: Option<Url>,
    pub(super) state: RwLock<FsState>,
}

/// The virtual file system service, routing operations by location prefix and composing
/// range slicing, staged atomic writes, conditional versioning, and cross-mount copies.
#[derive(Clone)]
pub struct Fs {
    pub(super) inner: Arc<FsInner>,
    pub(super) base_url: Option<Url>,
    pub(super) policy: Option<Arc<FsPolicy>>,
}

impl Default for Fs {
    fn default() -> Self {
        Self::new()
    }
}

impl Service for Fs {
    const NAME: &'static str = "std:fs";
    type Metadata = FsIntercept;

    fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
        let mut merged = FsIntercept::default();
        for layer in values {
            merged = merged.intersect(layer);
        }
        merged
    }
}

fn normalize_base_url(mut url: Url) -> FsResult<Url> {
    if !is_hierarchical(&url) {
        return Err(FsError::new(
            FsErrorCode::InvalidPath,
            Some(url.clone()),
            format!("invalid base URL {url}"),
        ));
    }
    url.set_query(None);
    url.set_fragment(None);
    if !url.path().ends_with('/') {
        let mut path = url.path().to_owned();
        path.push('/');
        url.set_path(&path);
    }
    assert_location(&url)?;
    Ok(url)
}

impl Fs {
    /// Create a new [`Fs`] service with no base URL (only absolute URLs can be resolved unless a base is given).
    pub fn new() -> Self {
        Self {
            inner: Arc::new(FsInner {
                base_url: None,
                state: RwLock::new(FsState {
                    next_mount_id: 1,
                    next_watcher_id: 1,
                    mounts: MountTable::default(),
                    watchers: HashMap::new(),
                }),
            }),
            base_url: None,
            policy: None,
        }
    }

    /// Create a new [`Fs`] service with a default directory base URL.
    pub fn with_base_url(base: impl Into<PathInput>) -> FsResult<Self> {
        let url = normalize_base_url(resolve_path(base, None)?)?;
        Ok(Self {
            inner: Arc::new(FsInner {
                base_url: Some(url),
                state: RwLock::new(FsState {
                    next_mount_id: 1,
                    next_watcher_id: 1,
                    mounts: MountTable::default(),
                    watchers: HashMap::new(),
                }),
            }),
            base_url: None,
            policy: None,
        })
    }

    /// Return the configured base URL, if any.
    pub fn base_url(&self) -> Option<&Url> {
        self.base_url.as_ref().or(self.inner.base_url.as_ref())
    }

    /// Return the active compiled intercept policy for this view, if restricted.
    pub fn policy(&self) -> Option<&FsPolicy> {
        self.policy.as_deref()
    }

    /// Derive a narrowed [`Fs`] view sharing mounts and watchers with `self` while intersecting
    /// `intercept` with any existing policy on `self`.
    pub fn with_intercept(&self, intercept: FsIntercept) -> FsResult<Fs> {
        let base_url = match intercept.base_url() {
            Some(url) => Some(normalize_base_url(url.clone())?),
            None => self.base_url.clone(),
        };
        let merged = match &self.policy {
            Some(existing) => existing.intercept().intersect(&intercept),
            None => intercept,
        };
        let policy = if merged.is_unrestricted() {
            None
        } else {
            Some(Arc::new(FsPolicy::compile(merged)?))
        };
        Ok(Self {
            inner: Arc::clone(&self.inner),
            base_url,
            policy,
        })
    }

    /// Derive a scoped [`Fs`] view from a [`Scoped<Fs>`] handle by resolving its merged
    /// `ctx.intercept::<Fs>(...)` metadata.
    pub fn from_scoped(scoped: &Scoped<Fs>) -> FsResult<Fs> {
        let intercept = scoped.resolve_intercept();
        scoped.inner().with_intercept(intercept)
    }

    /// Mount `provider` at `prefix` (a scheme like `"memory:"`, a URL like `"file:///"`, or `""`).
    ///
    /// Mount prefixes must be disjoint; overlapping mounts return [`FsErrorCode::AlreadyExists`].
    pub fn mount(&self, prefix: &str, provider: Arc<dyn FsProvider>) -> FsResult<MountGuard> {
        if self.policy.is_some() {
            return Err(FsError::intercept_denied(
                None,
                format!("intercept policy denied mount() for {prefix}"),
            ));
        }
        let key = normalize_prefix(prefix)?;
        {
            let mut state = self.inner.state.write().unwrap_or_else(|e| e.into_inner());
            let id = state.next_mount_id;
            if let Err(other) = state.mounts.insert(Mount {
                id,
                prefix: key.clone(),
                provider,
            }) {
                return Err(FsError::new(
                    FsErrorCode::AlreadyExists,
                    None,
                    format!("cannot mount at {key}, which overlaps the mount at {other}"),
                ));
            }
            state.next_mount_id += 1;
        }
        self.reroute_watchers();
        Ok(MountGuard::new(self.clone(), key))
    }

    pub(super) fn unmount_prefix(&self, prefix: &str) {
        {
            let mut state = self.inner.state.write().unwrap_or_else(|e| e.into_inner());
            state.mounts.remove(prefix);
        }
        self.reroute_watchers();
    }

    pub(crate) fn match_mount(&self, url: &Url) -> Option<Mount> {
        let state = self.inner.state.read().unwrap_or_else(|e| e.into_inner());
        state.mounts.match_url(url)
    }

    pub(crate) fn route(&self, url: &Url) -> FsResult<Mount> {
        self.match_mount(url).ok_or_else(|| {
            FsError::new(
                FsErrorCode::NoProvider,
                Some(url.clone()),
                format!("no provider is mounted for {url}"),
            )
        })
    }

    /// Resolve a [`PathInput`] against this service's `base_url`.
    pub fn resolve(&self, path: impl Into<PathInput>) -> FsResult<Url> {
        self.resolve_from(path, self.base_url())
    }

    /// Resolve a [`PathInput`] against an explicit optional directory `base`.
    pub fn resolve_from(&self, path: impl Into<PathInput>, base: Option<&Url>) -> FsResult<Url> {
        let url = resolve_path(path, base)?;
        assert_location(&url)?;
        Ok(url)
    }

    /// Create an [`EntryRef`] for `path`.
    pub fn entry(&self, path: impl Into<PathInput>) -> FsResult<EntryRef> {
        let url = self.resolve(path)?;
        Ok(EntryRef {
            fs: self.clone(),
            url,
        })
    }

    /// Create a [`FileRef`] for `path`.
    pub fn file(&self, path: impl Into<PathInput>) -> FsResult<FileRef> {
        let url = self.resolve(path)?;
        Ok(FileRef::new(self.clone(), url, None))
    }

    /// Create a [`DirRef`] for `path`.
    pub fn dir(&self, path: impl Into<PathInput>) -> FsResult<DirRef> {
        let url = self.resolve(path)?;
        DirRef::new(self.clone(), url)
    }

    /// Lazily stream nested entries below `path`.
    pub fn walk(&self, path: impl Into<PathInput>, options: WalkOptions) -> FsResult<WalkStream> {
        let dir = self.dir(path)?;
        self.walk_dir(dir.url, options)
    }

    /// Lazily stream entries matching glob patterns below `path`.
    pub fn glob(&self, path: impl Into<PathInput>, options: GlobOptions) -> FsResult<WalkStream> {
        let dir = self.dir(path)?;
        self.glob_dir(dir.url, options)
    }

    pub(crate) fn walk_dir(&self, root_url: Url, options: WalkOptions) -> FsResult<WalkStream> {
        start_walk(self, root_url, options)
    }

    pub(crate) fn glob_dir(&self, root_url: Url, options: GlobOptions) -> FsResult<WalkStream> {
        start_glob(self, root_url, options)
    }

    /// Helper for executing an async closure with `Fs`.
    pub async fn scope<F, Fut, T>(&self, f: F) -> T
    where
        F: FnOnce(Fs) -> Fut,
        Fut: Future<Output = T>,
    {
        f(self.clone()).await
    }
}

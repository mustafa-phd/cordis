use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context as TaskContext, Poll, Waker};

use futures_util::{StreamExt, stream};
use url::Url;

use crate::entry::{
    AccessMode, CopyOptions, EntryType, MkdirOptions, ReadOptions, RemoveOptions, StatOptions,
    Stats, TransferOptions, WriteOptions, WriteResult,
};
use crate::error::{FsError, FsErrorCode, FsResult};
use crate::intercept::{FsIntercept, FsPermissionSet, FsPolicy};
use crate::path::{PathInput, assert_location, is_hierarchical, resolve_path};
use crate::provider::{
    BoxFuture, ByteStream, FsProvider, RangeCapability, SupportedOps, bytes_stream, empty_stream,
};
use crate::ref_::{DirEntryRef, DirRef, EntryRef, FileRef, WriteSource};
use crate::slice::{SliceRange, resolve_slices, slice_stream};
use crate::version::match_version;
use crate::walk::{GlobOptions, WalkOptions, WalkStream, start_glob, start_walk};
use crate::watcher::{WatchOptions, Watcher};
use crate::write::{Attempts, create_temporary, file_target, reserve_file};

/// Number of retries of an atomic rename that fails with `Busy`.
const RENAME_RETRIES: usize = 10;
/// Base linear backoff delay (ms) between rename retries.
const RENAME_BACKOFF_MS: u64 = 20;
/// Maximum number of concurrent child operations during a recursive directory copy.
const COPY_DIRECTORY_CONCURRENCY: usize = 16;
/// Maximum number of symbolic link hops followed when canonicalizing missing paths for policy checks.
const MAX_POLICY_SYMLINK_DEPTH: usize = 40;

fn is_root_path(url: &Url) -> bool {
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
fn split_parent_leaf(url: &Url) -> Option<(Url, String, bool)> {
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
fn append_encoded_segments(base: &Url, segments: &[String], trailing_slash: bool) -> Url {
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
fn canonicalize_local_watch_url(url: &Url) -> FsResult<Url> {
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

struct CopyLimiterState {
    available: usize,
    next_id: u64,
    waiters: VecDeque<(u64, Waker)>,
}

struct CopyLimiter {
    state: Mutex<CopyLimiterState>,
}

impl CopyLimiter {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(CopyLimiterState {
                available: limit,
                next_id: 0,
                waiters: VecDeque::new(),
            }),
        })
    }

    fn acquire(self: &Arc<Self>) -> CopyAcquireFuture {
        CopyAcquireFuture {
            limiter: Arc::clone(self),
            id: None,
            acquired: false,
        }
    }
}

struct CopyPermit {
    limiter: Arc<CopyLimiter>,
}

impl Drop for CopyPermit {
    fn drop(&mut self) {
        let waker = {
            let mut state = self.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
            state.available += 1;
            state.waiters.pop_front().map(|(_, w)| w)
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct CopyAcquireFuture {
    limiter: Arc<CopyLimiter>,
    id: Option<u64>,
    acquired: bool,
}

impl Future for CopyAcquireFuture {
    type Output = CopyPermit;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut state = this.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.available > 0 {
            if let Some(my_id) = this.id.take()
                && let Some(pos) = state.waiters.iter().position(|(id, _)| *id == my_id)
            {
                state.waiters.remove(pos);
            }
            state.available -= 1;
            this.acquired = true;
            return Poll::Ready(CopyPermit {
                limiter: Arc::clone(&this.limiter),
            });
        }
        match this.id {
            Some(my_id) => {
                if let Some((_, waker)) = state.waiters.iter_mut().find(|(id, _)| *id == my_id) {
                    waker.clone_from(cx.waker());
                } else {
                    state.waiters.push_back((my_id, cx.waker().clone()));
                }
            }
            None => {
                let id = state.next_id;
                state.next_id += 1;
                this.id = Some(id);
                state.waiters.push_back((id, cx.waker().clone()));
            }
        }
        Poll::Pending
    }
}

impl Drop for CopyAcquireFuture {
    fn drop(&mut self) {
        if self.acquired {
            return;
        }
        let Some(my_id) = self.id.take() else {
            return;
        };
        let waker = {
            let mut state = self.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pos) = state.waiters.iter().position(|(id, _)| *id == my_id) {
                state.waiters.remove(pos);
                None
            } else if state.available > 0 {
                state.waiters.pop_front().map(|(_, w)| w)
            } else {
                None
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

use cordis_core::{Scoped, Service, is_scheme_only as is_scheme_prefix, sleep_ms};

fn normalize_prefix(prefix: &str) -> FsResult<String> {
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

fn to_key(url: &Url) -> &str {
    let mut s = url.as_str();
    if let Some(pos) = s.find('#') {
        s = &s[..pos];
    }
    if let Some(pos) = s.find('?') {
        s = &s[..pos];
    }
    s.trim_end_matches('/')
}

fn contains(base: &Url, url: &Url) -> bool {
    if !is_hierarchical(base) || !is_hierarchical(url) {
        return base.as_str() == url.as_str();
    }
    let prefix = to_key(base);
    let key = to_key(url);
    key == prefix
        || (key.len() > prefix.len()
            && key.starts_with(prefix)
            && key.as_bytes()[prefix.len()] == b'/')
}

fn has_versioned_stat(provider: &dyn FsProvider) -> bool {
    provider.capabilities().conditional.stat && provider.supported_ops().stat
}

fn file_size(stats: &Stats) -> Option<u64> {
    if stats.entry_type == EntryType::File {
        Some(stats.size)
    } else {
        None
    }
}

/// Pulls the first chunk from `source` so an open/initial read error surfaces before destination I/O.
async fn primed(mut source: ByteStream) -> FsResult<ByteStream> {
    match source.next().await {
        None => Ok(empty_stream()),
        Some(Err(err)) => Err(err),
        Some(Ok(first)) => {
            let head = stream::once(async move { Ok(first) });
            Ok(Box::pin(head.chain(source)))
        }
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
struct MountTable {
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

    fn insert(&mut self, mount: Mount) -> Result<(), String> {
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

    fn remove(&mut self, prefix: &str) {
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

    fn match_url(&self, url: &Url) -> Option<Mount> {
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

struct WatchEntry {
    watcher: Weak<Watcher>,
    mount_id: Option<u64>,
}

struct FsState {
    next_mount_id: u64,
    mounts: MountTable,
    watchers: Vec<WatchEntry>,
}

struct FsInner {
    base_url: Option<Url>,
    state: RwLock<FsState>,
}

/// RAII guard returned by [`Fs::mount`]. Dropping it unmounts the provider unless [`MountGuard::detach`] is called.
pub struct MountGuard {
    fs: Option<Fs>,
    prefix: String,
}

impl MountGuard {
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

/// The virtual file system service, routing operations by location prefix and composing
/// range slicing, staged atomic writes, conditional versioning, and cross-mount copies.
#[derive(Clone)]
pub struct Fs {
    inner: Arc<FsInner>,
    base_url: Option<Url>,
    policy: Option<Arc<FsPolicy>>,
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
                    mounts: MountTable::default(),
                    watchers: Vec::new(),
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
                    mounts: MountTable::default(),
                    watchers: Vec::new(),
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
    async fn validate_symlink_target(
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
        Ok(MountGuard {
            fs: Some(self.clone()),
            prefix: key,
        })
    }

    fn unmount_prefix(&self, prefix: &str) {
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

    fn reroute_watchers(&self) {
        let mut to_dispose = Vec::new();
        let mut to_connect: Vec<(Arc<Watcher>, Mount)> = Vec::new();
        {
            let mut state = self.inner.state.write().unwrap_or_else(|e| e.into_inner());
            let FsState {
                mounts, watchers, ..
            } = &mut *state;
            watchers.retain_mut(|entry| {
                let Some(watcher) = entry.watcher.upgrade() else {
                    return false;
                };
                if watcher.is_closed() {
                    return false;
                }
                let matched = mounts.match_url(watcher.url());
                let new_id = matched.as_ref().map(|m| m.id);
                if new_id == entry.mount_id {
                    return true;
                }
                if let Some(old_disposer) = watcher.set_disposer(None) {
                    to_dispose.push(old_disposer);
                }
                entry.mount_id = new_id;
                if let Some(mount) = matched {
                    to_connect.push((watcher, mount));
                }
                true
            });
        }
        for dispose in to_dispose {
            dispose();
        }
        for (watcher, mount) in to_connect {
            if let Err(err) = mount.require_op(FsOp::Watch, watcher.url()) {
                watcher.emit_error(err);
                continue;
            }
            match mount.provider.watch(Arc::clone(&watcher)) {
                Ok(disposer) => {
                    let old = watcher.set_disposer(Some(disposer));
                    if let Some(d) = old {
                        d();
                    }
                }
                Err(err) => watcher.emit_error(err),
            }
        }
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

    /// Append data to the end of a file, creating it if it does not exist.
    pub async fn append_file(
        &self,
        path: impl Into<PathInput>,
        data: impl Into<WriteSource>,
        options: WriteOptions,
    ) -> FsResult<WriteResult> {
        self.file(path)?.append(data, options).await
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

    /// Internal read pipeline implementing range resolution, stream slicing, and conditional read fallbacks.
    pub(crate) fn read_stream(
        &self,
        url: &Url,
        slices: &[SliceRange],
        if_match: Option<String>,
    ) -> FsResult<ByteStream> {
        self.check_policy(url, FsPermissionSet::READ, "read")?;
        let mount = self.route(url)?;
        mount.require_op(FsOp::Read, url)?;
        let ops = mount.provider.supported_ops();
        let caps = mount.provider.capabilities();
        let versioned = has_versioned_stat(mount.provider.as_ref());
        let native = if_match.is_some() && caps.conditional.read;
        if if_match.is_some() && !native && !versioned {
            return Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url.clone()),
                format!(
                    "the provider mounted at {} cannot read {} conditionally",
                    mount.prefix, url
                ),
            ));
        }

        let url = url.clone();
        let slices = slices.to_vec();
        let policy = self.policy.clone();
        let open_fut = async move {
            let provider = mount.provider.as_ref();
            let prefix = mount.prefix.as_str();

            let url = if let Some(ref policy) = policy {
                if ops.realpath {
                    let canonical = canonicalize_for_policy(provider, &url).await?;
                    if !policy.permits(&canonical, FsPermissionSet::READ) {
                        return Err(FsError::intercept_denied(
                            Some(canonical.clone()),
                            format!("intercept policy denied read() for {canonical}"),
                        ));
                    }
                    canonical
                } else {
                    url
                }
            } else {
                url
            };

            let check_stat = || async {
                let stats = provider.stat(url.clone(), true).await?;
                if let Some(ref expected) = if_match {
                    match_version(&url, Some(&stats), expected, prefix)?;
                }
                Ok::<Stats, FsError>(stats)
            };

            let do_read = |mut options: ReadOptions, rest: Vec<SliceRange>| {
                let url = url.clone();
                let if_match = if_match.clone();
                async move {
                    if native {
                        options.if_match = if_match;
                    }
                    let result = provider.read(url, options).await?;
                    let mut stream = result.stream;
                    for slice in rest {
                        stream = slice_stream(stream, slice);
                    }
                    Ok::<ByteStream, FsError>(stream)
                }
            };

            let precheck = if_match.is_some() && !native;
            if caps.range.is_none() || slices.is_empty() {
                if precheck {
                    check_stat().await?;
                }
                return do_read(ReadOptions::default(), slices).await;
            }

            let first = slices[0];
            let rest = slices[1..].to_vec();
            let can_read_first = caps.range == Some(RangeCapability::Signed)
                || (first.start.unwrap_or(0) >= 0 && first.end.unwrap_or(0) >= 0);

            if can_read_first && rest.is_empty() {
                if precheck {
                    check_stat().await?;
                }
                return do_read(first.into_read_options(), Vec::new()).await;
            }

            let size = if if_match.is_some() {
                if versioned {
                    file_size(&check_stat().await?)
                } else {
                    None
                }
            } else if ops.stat {
                check_stat().await.ok().and_then(|s| file_size(&s))
            } else {
                None
            };

            if let Some(size) = size {
                let resolved = resolve_slices(&slices, size);
                return do_read(resolved.into_read_options(), Vec::new()).await;
            }

            if can_read_first {
                do_read(first.into_read_options(), rest).await
            } else {
                do_read(ReadOptions::default(), slices).await
            }
        };

        // Defer opening into a stream so routing/capability errors are synchronous while I/O errors surface on stream poll.
        let deferred = stream::once(open_fut).flat_map(|res| match res {
            Ok(s) => s,
            Err(err) => Box::pin(stream::once(async move { Err(err) })),
        });
        Ok(Box::pin(deferred))
    }

    pub(crate) async fn write_source(
        &self,
        url: &Url,
        source: WriteSource,
        options: WriteOptions,
    ) -> FsResult<WriteResult> {
        self.check_policy(url, FsPermissionSet::WRITE, "write")?;
        if options.exclusive && options.if_match.is_some() {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(url.clone()),
                "cannot combine `exclusive` with `ifMatch`",
            ));
        }
        if options.atomic && options.append {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(url.clone()),
                "cannot combine `atomic` with `append`",
            ));
        }
        let mount = self.route(url)?;
        mount.require_op(FsOp::Write, url)?;

        match source {
            WriteSource::Bytes(bytes) => {
                let staged = options.atomic && !mount.provider.capabilities().atomic;
                if staged {
                    let bytes = Arc::new(bytes);
                    self.write_file(
                        mount,
                        url,
                        &options,
                        true,
                        move |dest_mount, dest, transfer_opts| {
                            let bytes = Arc::clone(&bytes);
                            Box::pin(async move {
                                dest_mount.require_op(FsOp::Write, &dest)?;
                                let body = bytes_stream((*bytes).clone());
                                dest_mount.provider.write(dest, body, transfer_opts).await
                            })
                        },
                    )
                    .await
                } else {
                    let bytes_cell = Arc::new(Mutex::new(Some(bytes)));
                    self.write_file(
                        mount,
                        url,
                        &options,
                        false,
                        move |dest_mount, dest, transfer_opts| {
                            let bytes_cell = Arc::clone(&bytes_cell);
                            Box::pin(async move {
                                dest_mount.require_op(FsOp::Write, &dest)?;
                                let body = bytes_cell
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .take()
                                    .map(bytes_stream)
                                    .unwrap_or_else(empty_stream);
                                dest_mount.provider.write(dest, body, transfer_opts).await
                            })
                        },
                    )
                    .await
                }
            }
            WriteSource::Stream(body) => {
                let body_cell = Arc::new(Mutex::new(Some(body)));
                self.write_file(
                    mount,
                    url,
                    &options,
                    false,
                    move |dest_mount, dest, transfer_opts| {
                        let body_cell = Arc::clone(&body_cell);
                        Box::pin(async move {
                            dest_mount.require_op(FsOp::Write, &dest)?;
                            let stream = body_cell
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .take()
                                .unwrap_or_else(empty_stream);
                            dest_mount.provider.write(dest, stream, transfer_opts).await
                        })
                    },
                )
                .await
            }
        }
    }

    async fn write_file<F>(
        &self,
        mount: Mount,
        url: &Url,
        options: &WriteOptions,
        retryable: bool,
        transfer: F,
    ) -> FsResult<WriteResult>
    where
        F: Fn(Mount, Url, TransferOptions) -> BoxFuture<'static, FsResult<WriteResult>>
            + Send
            + Sync,
    {
        let provider = mount.provider.as_ref();
        let caps = provider.capabilities();
        let ops = provider.supported_ops();

        if options.append && !caps.append {
            return Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url.clone()),
                format!(
                    "the provider mounted at {} does not support appending to a file",
                    mount.prefix
                ),
            ));
        }

        if options.exclusive && !caps.exclusive {
            return Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url.clone()),
                format!(
                    "the provider mounted at {} does not create a file exclusively",
                    mount.prefix
                ),
            ));
        }

        let staged = options.atomic && !caps.atomic;
        if staged && (options.exclusive || !caps.exclusive || !ops.rename || !ops.remove) {
            return Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url.clone()),
                format!(
                    "cannot atomically {} a file at {url}",
                    if options.exclusive {
                        "create"
                    } else {
                        "replace"
                    }
                ),
            ));
        }

        let native = options.if_match.is_some() && !staged && caps.conditional.write;
        if options.if_match.is_some() && !native && !has_versioned_stat(provider) {
            return Err(FsError::new(
                FsErrorCode::NotSupported,
                Some(url.clone()),
                format!(
                    "the provider mounted at {} cannot write {} conditionally",
                    mount.prefix, url
                ),
            ));
        }

        let check_version_at = |dest: Url, follow: bool| {
            let provider = Arc::clone(&mount.provider);
            let prefix = mount.prefix.clone();
            let expected = options.if_match.clone();
            async move {
                let Some(expected) = expected else {
                    return Ok(());
                };
                let stats = match provider.stat(dest.clone(), follow).await {
                    Ok(s) => Some(s),
                    Err(err) if err.code == FsErrorCode::NotFound => None,
                    Err(err) => return Err(err),
                };
                match_version(&dest, stats.as_ref(), &expected, &prefix)
            }
        };

        let mut forwarded = TransferOptions {
            exclusive: options.exclusive,
            atomic: options.atomic && !staged,
            mode: options.mode,
            if_match: if native {
                options.if_match.clone()
            } else {
                None
            },
            append: options.append,
        };

        let canonical_url = self
            .resolve_policy_url(&mount, url, FsPermissionSet::WRITE, "write", true)
            .await?;

        if !staged && !(options.exclusive && ops.realpath) {
            if options.if_match.is_some() && !native {
                if is_hierarchical(&canonical_url) && canonical_url.path().ends_with('/') {
                    return Err(FsError::new(
                        FsErrorCode::IsADirectory,
                        Some(url.clone()),
                        format!("expected a file at {url}"),
                    ));
                }
                check_version_at(canonical_url.clone(), true).await?;
            }
            return transfer(mount.clone(), canonical_url, forwarded).await;
        }

        let owns = |location: &Url| self.match_mount(location).is_some_and(|m| m.id == mount.id);
        let target = match file_target(&canonical_url, &mount.prefix, provider, &owns, staged).await
        {
            Ok(t) => t,
            Err(err) => {
                if let Some(ref expected) = options.if_match
                    && err.code == FsErrorCode::NotFound
                {
                    match_version(url, None, expected, &mount.prefix)?;
                }
                return Err(err);
            }
        };

        let dest = target.url;
        let stats = target.stats;
        self.check_policy(&dest, FsPermissionSet::WRITE, "write")?;

        if is_hierarchical(&dest) && dest.path().ends_with('/') {
            return Err(FsError::new(
                FsErrorCode::IsADirectory,
                Some(url.clone()),
                format!("expected a file at {dest}"),
            ));
        }

        if let Some(ref expected) = options.if_match {
            match_version(&dest, stats.as_ref(), expected, &mount.prefix)?;
        }

        if stats.as_ref().map(|s| s.entry_type) == Some(EntryType::Directory) {
            return Err(FsError::new(
                FsErrorCode::IsADirectory,
                Some(url.clone()),
                format!("expected a file at {dest}"),
            ));
        }

        if options.exclusive && stats.is_some() {
            return Err(FsError::new(
                FsErrorCode::AlreadyExists,
                Some(dest.clone()),
                format!("file already exists: {dest}"),
            ));
        }

        if !staged {
            return transfer(mount.clone(), dest, forwarded).await;
        }

        if let Some(ref s) = stats {
            if s.entry_type != EntryType::File {
                return Err(FsError::new(
                    FsErrorCode::NotSupported,
                    Some(url.clone()),
                    format!("cannot replace a {:?} at {dest}", s.entry_type),
                ));
            }
            if ops.access {
                provider.access(dest.clone(), AccessMode::Write).await?;
            }
        }

        let temporary = if retryable {
            let final_mode = options.mode.or_else(|| stats.as_ref().and_then(|s| s.mode));
            let mut attempts = Attempts::default();
            create_temporary(
                &dest,
                &owns,
                |candidate| {
                    let opts = TransferOptions {
                        exclusive: true,
                        atomic: false,
                        mode: final_mode,
                        if_match: None,
                        append: false,
                    };
                    let fut = transfer(mount.clone(), candidate, opts);
                    async move {
                        fut.await?;
                        Ok(())
                    }
                },
                &mut attempts,
            )
            .await?
        } else {
            mount.require_op(FsOp::Write, &dest)?;
            let reservation = reserve_file(
                &dest,
                provider,
                &owns,
                options.mode.or_else(|| stats.as_ref().and_then(|s| s.mode)),
            )
            .await?;
            if let Some(mode) = reservation.mode {
                forwarded.mode = Some(mode);
            }
            reservation.url
        };

        let commit_result: FsResult<WriteResult> = async {
            if !retryable {
                transfer(mount.clone(), temporary.clone(), forwarded).await?;
            }
            for retries in 0.. {
                if options.if_match.is_some() {
                    check_version_at(dest.clone(), false).await?;
                }
                match provider.rename(temporary.clone(), dest.clone()).await {
                    Ok(()) => return Ok(WriteResult::default()),
                    Err(err) => {
                        if retries >= RENAME_RETRIES || err.code != FsErrorCode::Busy {
                            return Err(err);
                        }
                    }
                }
                sleep_ms(RENAME_BACKOFF_MS * (retries as u64 + 1)).await;
            }
            unreachable!()
        }
        .await;

        if commit_result.is_err() {
            let _ = provider.remove(temporary, false).await;
        }
        commit_result
    }

    /// Check whether `mode` access is permitted on `path`.
    pub async fn access(&self, path: impl Into<PathInput>, mode: AccessMode) -> FsResult<()> {
        let url = self.resolve(path)?;
        let required = match mode {
            AccessMode::Write => FsPermissionSet::WRITE,
        };
        self.check_policy(&url, required, "access")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Access, &url)?;
        let canonical = self
            .resolve_policy_url(&mount, &url, required, "access", true)
            .await?;
        mount.provider.access(canonical, mode).await
    }

    /// Rename an entry within the same mount.
    pub async fn rename(
        &self,
        src: impl Into<PathInput>,
        dest: impl Into<PathInput>,
    ) -> FsResult<()> {
        let from = self.resolve(src)?;
        let to = self.resolve(dest)?;
        self.check_policy(&from, FsPermissionSet::WRITE, "rename")?;
        self.check_policy(&to, FsPermissionSet::WRITE, "rename")?;
        let mount = self.route(&from)?;
        if self.route(&to)?.id != mount.id {
            return Err(FsError::new(
                FsErrorCode::CrossesDevices,
                Some(from.clone()),
                format!("cannot rename {from} to {to} of another mount"),
            ));
        }
        mount.require_op(FsOp::Rename, &from)?;
        let canonical_from = self
            .resolve_policy_url(&mount, &from, FsPermissionSet::WRITE, "rename", false)
            .await?;
        let canonical_to = self
            .resolve_policy_url(&mount, &to, FsPermissionSet::WRITE, "rename", false)
            .await?;
        mount.provider.rename(canonical_from, canonical_to).await
    }

    /// Remove a file, empty directory, or recursively a directory tree.
    pub async fn remove(&self, path: impl Into<PathInput>, options: RemoveOptions) -> FsResult<()> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::WRITE, "remove")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Remove, &url)?;
        let canonical = self
            .resolve_policy_url(&mount, &url, FsPermissionSet::WRITE, "remove", false)
            .await?;
        match mount.provider.remove(canonical, options.recursive).await {
            Ok(()) => Ok(()),
            Err(err) if options.force && err.code == FsErrorCode::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Report metadata for an entry.
    pub async fn stat(&self, path: impl Into<PathInput>, options: StatOptions) -> FsResult<Stats> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::READ, "stat")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Stat, &url)?;
        let follow_leaf = options.follow
            || (is_hierarchical(&url) && !is_root_path(&url) && url.path().ends_with('/'));
        let canonical = self
            .resolve_policy_url(&mount, &url, FsPermissionSet::READ, "stat", follow_leaf)
            .await?;
        mount.provider.stat(canonical, options.follow).await
    }

    /// Returns `true` if `stat()` succeeds, `false` on `NotFound` or `NotADirectory`, and propagates other errors.
    pub async fn exists(&self, path: impl Into<PathInput>) -> FsResult<bool> {
        match self.stat(path, StatOptions::default()).await {
            Ok(_) => Ok(true),
            Err(err) if matches!(err.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }

    /// List entries of a directory.
    pub async fn readdir(&self, path: impl Into<PathInput>) -> FsResult<Vec<DirEntryRef>> {
        self.dir(path)?.list().await
    }

    pub(crate) async fn list_dir(&self, url: &Url) -> FsResult<Vec<DirEntryRef>> {
        self.check_policy(url, FsPermissionSet::READ, "readdir")?;
        let mount = self.route(url)?;
        mount.require_op(FsOp::Readdir, url)?;
        let canonical = self
            .resolve_policy_url(&mount, url, FsPermissionSet::READ, "readdir", true)
            .await?;
        let mut stream = mount.provider.readdir(canonical).await?;
        let mut out = Vec::new();
        while let Some(item) = stream.next().await {
            let entry = item?;
            let location = resolve_path(vec![entry.name], Some(url))?;
            let entry_ref = match entry.entry_type {
                EntryType::File => DirEntryRef::File(FileRef::new(self.clone(), location, None)),
                EntryType::Directory => {
                    DirEntryRef::Directory(DirRef::new(self.clone(), location)?)
                }
                other => DirEntryRef::Other {
                    entry: EntryRef {
                        fs: self.clone(),
                        url: location,
                    },
                    entry_type: other,
                },
            };
            out.push(entry_ref);
        }
        Ok(out)
    }

    /// Create a directory (and optionally missing parents with `recursive: true`).
    pub async fn mkdir(&self, path: impl Into<PathInput>, options: MkdirOptions) -> FsResult<()> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::WRITE, "mkdir")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Mkdir, &url)?;
        let canonical = self
            .resolve_policy_url(&mount, &url, FsPermissionSet::WRITE, "mkdir", true)
            .await?;
        mount.provider.mkdir(canonical, options.recursive).await
    }

    /// Create a symbolic link at `path` storing `target` as given.
    pub async fn symlink(
        &self,
        target: impl Into<String>,
        path: impl Into<PathInput>,
    ) -> FsResult<()> {
        let target = target.into();
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::WRITE, "symlink")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Symlink, &url)?;
        let canonical = self
            .resolve_policy_url(&mount, &url, FsPermissionSet::WRITE, "symlink", false)
            .await?;
        self.validate_symlink_target(&mount, &canonical, &target, "symlink")
            .await?;
        mount.provider.symlink(target, canonical).await
    }

    /// Read the stored target of a symbolic link.
    pub async fn readlink(&self, path: impl Into<PathInput>) -> FsResult<String> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::READ, "readlink")?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Readlink, &url)?;
        let canonical = self
            .resolve_policy_url(&mount, &url, FsPermissionSet::READ, "readlink", false)
            .await?;
        Ok(mount.provider.readlink(canonical).await?.target)
    }

    /// Resolve all symbolic links in `path`, or return the resolved URL as-is if the provider has no `realpath`.
    pub async fn realpath(&self, path: impl Into<PathInput>) -> FsResult<Url> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::READ, "realpath")?;
        let mount = self.route(&url)?;
        if !mount.provider.supported_ops().realpath {
            return Ok(url);
        }
        let canonical = self
            .resolve_policy_url(&mount, &url, FsPermissionSet::READ, "realpath", true)
            .await?;
        let resolved = mount.provider.realpath(canonical).await?.url;
        self.check_policy(&resolved, FsPermissionSet::READ, "realpath")?;
        Ok(resolved)
    }

    /// Copy a file, symlink, or (with `recursive`) directory, including across mounts.
    pub async fn copy(
        &self,
        src: impl Into<PathInput>,
        dest: impl Into<PathInput>,
        options: CopyOptions,
    ) -> FsResult<()> {
        let from = self.resolve(src)?;
        let to = self.resolve(dest)?;
        self.check_policy(&from, FsPermissionSet::READ, "copy")?;
        self.check_policy(&to, FsPermissionSet::WRITE, "copy")?;
        if contains(&from, &to) {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(to.clone()),
                format!("cannot copy {from} to {to} at or below itself"),
            ));
        }
        let stats = self
            .stat(
                from.clone(),
                StatOptions {
                    follow: options.dereference,
                },
            )
            .await?;
        self.copy_entry(from, to, stats.entry_type, options, Some(stats), None)
            .await
    }

    fn copy_entry<'a>(
        &'a self,
        from: Url,
        to: Url,
        entry_type: EntryType,
        options: CopyOptions,
        stats: Option<Stats>,
        limiter: Option<Arc<CopyLimiter>>,
    ) -> BoxFuture<'a, FsResult<()>> {
        Box::pin(async move {
            if options.atomic && entry_type != EntryType::File {
                return Err(FsError::new(
                    FsErrorCode::NotSupported,
                    Some(from.clone()),
                    format!("cannot atomically copy a {entry_type:?} at {from}"),
                ));
            }
            match entry_type {
                EntryType::Symlink => self.copy_link(from, to, options).await,
                EntryType::Directory => {
                    let limiter =
                        limiter.unwrap_or_else(|| CopyLimiter::new(COPY_DIRECTORY_CONCURRENCY));
                    self.copy_directory(from, to, options, limiter).await
                }
                EntryType::Other => Err(FsError::new(
                    FsErrorCode::NotSupported,
                    Some(from.clone()),
                    format!("cannot copy {from}, which is neither a file, a directory nor a link"),
                )),
                EntryType::File => self.copy_file(from, to, options, stats).await,
            }
        })
    }

    async fn copy_file(
        &self,
        from: Url,
        to: Url,
        options: CopyOptions,
        stats: Option<Stats>,
    ) -> FsResult<()> {
        let source = self.route(&from)?;
        let from = self
            .resolve_policy_url(
                &source,
                &from,
                FsPermissionSet::READ,
                "copy",
                options.dereference,
            )
            .await?;
        let dest_mount = self.route(&to)?;
        let retryable = dest_mount.id == source.id && source.provider.supported_ops().copy;
        if !retryable {
            source.require_op(FsOp::Read, &from)?;
            dest_mount.require_op(FsOp::Write, &to)?;
        }

        let write_opts = WriteOptions {
            exclusive: options.exclusive,
            atomic: options.atomic,
            mode: stats.as_ref().and_then(|s| s.mode),
            if_match: None,
            append: false,
        };

        let fs = self.clone();
        let src_mode = stats.as_ref().and_then(|s| s.mode);
        self.write_file(
            dest_mount,
            &to,
            &write_opts,
            retryable,
            move |mount, dest, transfer| {
                let source = source.clone();
                let from = from.clone();
                let fs = fs.clone();
                Box::pin(async move {
                    if mount.id == source.id && mount.provider.supported_ops().copy {
                        mount
                            .provider
                            .copy(from, dest, transfer.exclusive, transfer.atomic)
                            .await?;
                        return Ok(WriteResult::default());
                    }
                    mount.require_op(FsOp::Write, &dest)?;
                    let effective_mode = match src_mode {
                        Some(m) => Some(m),
                        None => fs
                            .stat(from.clone(), StatOptions::default())
                            .await
                            .ok()
                            .and_then(|s| s.mode)
                            .or(transfer.mode),
                    };
                    let read_res = source.provider.read(from, ReadOptions::default()).await?;
                    let body = primed(read_res.stream).await?;
                    let mut opts = transfer;
                    opts.mode = effective_mode;
                    mount.provider.write(dest, body, opts).await
                })
            },
        )
        .await?;
        Ok(())
    }

    async fn copy_directory(
        &self,
        from: Url,
        to: Url,
        options: CopyOptions,
        limiter: Arc<CopyLimiter>,
    ) -> FsResult<()> {
        if !options.recursive {
            return Err(FsError::new(
                FsErrorCode::IsADirectory,
                Some(from.clone()),
                format!("cannot copy the directory {from} without `recursive`"),
            ));
        }
        let entries = {
            let _permit = limiter.acquire().await;
            let entries = self.list_dir(&from).await?;
            let existing = self.stat_if_exists(&to, true).await?;
            match existing {
                None => self.mkdir(to.clone(), MkdirOptions::default()).await?,
                Some(s) if s.entry_type != EntryType::Directory => {
                    return Err(FsError::new(
                        FsErrorCode::NotADirectory,
                        Some(to.clone()),
                        format!("cannot copy the directory {from} onto the non-directory {to}"),
                    ));
                }
                Some(_) => {}
            }
            entries
        };

        let mut copies = stream::iter(entries)
            .map(|entry| {
                let to = to.clone();
                let limiter = Arc::clone(&limiter);
                async move {
                    let child_name = entry.name();
                    let child_url = entry.url().clone();
                    let child_type = entry.entry_type();
                    let dest_child = resolve_path(vec![child_name], Some(&to))?;
                    let (target_type, target_stats) = if child_type == EntryType::Symlink
                        && options.dereference
                    {
                        let _permit = limiter.acquire().await;
                        let stats = self.stat(child_url.clone(), StatOptions::default()).await?;
                        (stats.entry_type, Some(stats))
                    } else {
                        (child_type, None)
                    };
                    if target_type == EntryType::Directory {
                        self.copy_entry(
                            child_url,
                            dest_child,
                            target_type,
                            options,
                            target_stats,
                            Some(limiter),
                        )
                        .await
                    } else {
                        let _permit = limiter.acquire().await;
                        self.copy_entry(
                            child_url,
                            dest_child,
                            target_type,
                            options,
                            target_stats,
                            None,
                        )
                        .await
                    }
                }
            })
            .buffer_unordered(COPY_DIRECTORY_CONCURRENCY);

        while let Some(res) = copies.next().await {
            res?;
        }
        Ok(())
    }

    async fn copy_link(&self, from: Url, to: Url, options: CopyOptions) -> FsResult<()> {
        let dest_mount = self.route(&to)?;
        dest_mount.require_op(FsOp::Symlink, &to)?;
        let target = self.readlink(from.clone()).await?;
        let canonical_to = self
            .resolve_policy_url(&dest_mount, &to, FsPermissionSet::WRITE, "copy", false)
            .await?;
        self.validate_symlink_target(&dest_mount, &canonical_to, &target, "copy")
            .await?;
        let existing = self.stat_if_exists(&to, false).await?;
        if let Some(ref s) = existing {
            if s.entry_type == EntryType::Directory {
                return Err(FsError::new(
                    FsErrorCode::IsADirectory,
                    Some(to.clone()),
                    format!("cannot copy the link {from} onto the directory {to}"),
                ));
            }
            if options.exclusive {
                return Err(FsError::new(
                    FsErrorCode::AlreadyExists,
                    Some(to.clone()),
                    format!("cannot copy {from} onto the existing {to}"),
                ));
            }
            self.remove(to.clone(), RemoveOptions::default()).await?;
        }
        dest_mount.provider.symlink(target, canonical_to).await
    }

    async fn stat_if_exists(&self, url: &Url, follow: bool) -> FsResult<Option<Stats>> {
        match self.stat(url.clone(), StatOptions { follow }).await {
            Ok(stats) => Ok(Some(stats)),
            Err(err) if err.code == FsErrorCode::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Start watching `path` with `options`.
    pub fn watch(
        &self,
        path: impl Into<PathInput>,
        options: WatchOptions,
    ) -> FsResult<Arc<Watcher>> {
        let url = self.resolve(path)?;
        self.check_policy(&url, FsPermissionSet::WATCH, "watch")?;
        #[cfg(not(target_arch = "wasm32"))]
        let (url, canonicalized_native_file) = if self.policy.is_some() && url.scheme() == "file" {
            let canonical = canonicalize_local_watch_url(&url)?;
            self.check_policy(&canonical, FsPermissionSet::WATCH, "watch")?;
            (canonical, true)
        } else {
            (url, false)
        };
        #[cfg(target_arch = "wasm32")]
        let canonicalized_native_file = false;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Watch, &url)?;
        let url = if self.policy.is_some() && !canonicalized_native_file {
            let ops = mount.provider.supported_ops();
            if ops.realpath || ops.symlink {
                let Some(resolved) = mount.provider.resolve_watch_url(&url) else {
                    return Err(FsError::intercept_denied(
                        Some(url.clone()),
                        format!(
                            "intercept policy denied watch() for {url}: provider supports symlinks without resolve_watch_url()"
                        ),
                    ));
                };
                let canonical = resolved?;
                self.check_policy(&canonical, FsPermissionSet::WATCH, "watch")?;
                canonical
            } else {
                url
            }
        } else {
            url
        };
        let watcher = Arc::new(Watcher::new(url, options));
        let disposer = mount.provider.watch(Arc::clone(&watcher))?;
        watcher.set_disposer(Some(disposer));
        let mut state = self.inner.state.write().unwrap_or_else(|e| e.into_inner());
        state.watchers.push(WatchEntry {
            watcher: Arc::downgrade(&watcher),
            mount_id: Some(mount.id),
        });
        Ok(watcher)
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

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::watcher::WatchDisposer;
    use cordis_core::lock::lock;

    struct MockProvider {
        ops: SupportedOps,
        stat_type: EntryType,
    }

    impl MockProvider {
        fn with_ops(ops: SupportedOps) -> Arc<Self> {
            Arc::new(Self {
                ops,
                stat_type: EntryType::File,
            })
        }

        fn with_stat_type(ops: SupportedOps, stat_type: EntryType) -> Arc<Self> {
            Arc::new(Self { ops, stat_type })
        }
    }

    impl FsProvider for MockProvider {
        fn supported_ops(&self) -> SupportedOps {
            self.ops
        }

        fn stat(&self, _url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            let entry_type = self.stat_type;
            Box::pin(async move {
                Ok(Stats {
                    entry_type,
                    size: 0,
                    mtime_ms: 0,
                    mode: None,
                    ino: None,
                    dev: None,
                    version: None,
                })
            })
        }

        fn copy(
            &self,
            _src: Url,
            _dest: Url,
            _exclusive: bool,
            _atomic: bool,
        ) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async { Ok(()) })
        }

        fn watch(&self, _watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
            Ok(Box::new(|| {}))
        }
    }

    fn assert_not_supported(err: FsError, expected_url: &str, prefix: &str, op: &str) {
        assert_eq!(err.code, FsErrorCode::NotSupported);
        assert_eq!(err.url().map(Url::as_str), Some(expected_url));
        assert_eq!(
            err.message,
            format!("the provider mounted at {prefix} does not support {op}()")
        );
    }

    #[tokio::test]
    async fn unsupported_returning_ops_report_exact_error() {
        let fs = Fs::new();
        let _guard = fs
            .mount("mock:", MockProvider::with_ops(SupportedOps::default()))
            .unwrap();

        let err = fs.file("mock:///a").unwrap().stream(None).err().unwrap();
        assert_not_supported(err, "mock:///a", "mock:", "read");

        let err = fs
            .file("mock:///a")
            .unwrap()
            .write(b"hello".to_vec(), WriteOptions::default())
            .await
            .unwrap_err();
        assert_not_supported(err, "mock:///a", "mock:", "write");

        let err = fs.access("mock:///a", AccessMode::Write).await.unwrap_err();
        assert_not_supported(err, "mock:///a", "mock:", "access");

        let err = fs.rename("mock:///from", "mock:///to").await.unwrap_err();
        assert_not_supported(err, "mock:///from", "mock:", "rename");

        let err = fs
            .remove("mock:///a", RemoveOptions::default())
            .await
            .unwrap_err();
        assert_not_supported(err, "mock:///a", "mock:", "remove");

        let err = fs
            .stat("mock:///a", StatOptions::default())
            .await
            .unwrap_err();
        assert_not_supported(err, "mock:///a", "mock:", "stat");

        let err = fs.readdir("mock:///dir").await.unwrap_err();
        assert_not_supported(err, "mock:///dir/", "mock:", "readdir");

        let err = fs
            .mkdir("mock:///dir", MkdirOptions::default())
            .await
            .unwrap_err();
        assert_not_supported(err, "mock:///dir", "mock:", "mkdir");

        let err = fs.symlink("target", "mock:///link").await.unwrap_err();
        assert_not_supported(err, "mock:///link", "mock:", "symlink");

        let err = fs.readlink("mock:///link").await.unwrap_err();
        assert_not_supported(err, "mock:///link", "mock:", "readlink");

        let err = fs
            .watch("mock:///a", WatchOptions::default())
            .err()
            .unwrap();
        assert_not_supported(err, "mock:///a", "mock:", "watch");
    }

    #[tokio::test]
    async fn copy_file_and_copy_link_capability_guards() {
        let fs = Fs::new();
        let src_no_read = MockProvider::with_ops(SupportedOps {
            stat: true,
            ..SupportedOps::default()
        });
        let dst_with_write = MockProvider::with_ops(SupportedOps {
            write: true,
            ..SupportedOps::default()
        });
        let _g1 = fs.mount("src1:", src_no_read).unwrap();
        let _g2 = fs.mount("dst1:", dst_with_write).unwrap();

        let err = fs
            .copy("src1:///file", "dst1:///file", CopyOptions::default())
            .await
            .unwrap_err();
        assert_not_supported(err, "src1:///file", "src1:", "read");

        let src_with_read = MockProvider::with_ops(SupportedOps {
            stat: true,
            read: true,
            ..SupportedOps::default()
        });
        let dst_no_write = MockProvider::with_ops(SupportedOps::default());
        let _g3 = fs.mount("src2:", src_with_read).unwrap();
        let _g4 = fs.mount("dst2:", dst_no_write).unwrap();

        let err = fs
            .copy("src2:///file", "dst2:///file", CopyOptions::default())
            .await
            .unwrap_err();
        assert_not_supported(err, "dst2:///file", "dst2:", "write");

        // Native same-mount copy must work without requiring ops.write or ops.read.
        let native_copy = MockProvider::with_ops(SupportedOps {
            stat: true,
            copy: true,
            ..SupportedOps::default()
        });
        let _g5 = fs.mount("same:", native_copy).unwrap();
        fs.copy("same:///a", "same:///b", CopyOptions::default())
            .await
            .unwrap();

        // copy_link guards destination symlink() and attaches `to`.
        let src_symlink = MockProvider::with_stat_type(
            SupportedOps {
                stat: true,
                ..SupportedOps::default()
            },
            EntryType::Symlink,
        );
        let dst_no_symlink = MockProvider::with_ops(SupportedOps::default());
        let _g6 = fs.mount("lsrc:", src_symlink).unwrap();
        let _g7 = fs.mount("ldst:", dst_no_symlink).unwrap();

        let err = fs
            .copy("lsrc:///link", "ldst:///link", CopyOptions::default())
            .await
            .unwrap_err();
        assert_not_supported(err, "ldst:///link", "ldst:", "symlink");
    }

    #[test]
    fn reroute_watchers_emits_not_supported_error() {
        let fs = Fs::new();
        let watch_provider = MockProvider::with_ops(SupportedOps {
            watch: true,
            ..SupportedOps::default()
        });
        let first_guard = fs.mount("mock:", watch_provider).unwrap();

        let watcher = fs
            .watch("mock:///watched", WatchOptions::default())
            .unwrap();
        let errors = Arc::new(Mutex::new(Vec::new()));
        let errors_clone = Arc::clone(&errors);
        let _unsub = watcher.on_error(move |err| {
            lock(&errors_clone).push(err);
        });

        first_guard.unmount();

        let no_watch_provider = MockProvider::with_ops(SupportedOps::default());
        let _second_guard = fs.mount("mock:", no_watch_provider).unwrap();

        let captured = lock(&errors);
        assert_eq!(captured.len(), 1);
        assert_not_supported(captured[0].clone(), "mock:///watched", "mock:", "watch");
    }

    struct ConcurrentCopyProvider {
        state: Mutex<ConcurrentCopyState>,
        delay_ms: u64,
        fail_on: Option<String>,
        in_flight: std::sync::atomic::AtomicUsize,
        peak_in_flight: std::sync::atomic::AtomicUsize,
        started_copies: std::sync::atomic::AtomicUsize,
    }

    struct ConcurrentCopyState {
        entries: HashMap<String, Option<String>>, // None = dir, Some(content) = file
        links: HashMap<String, String>,
    }

    impl ConcurrentCopyProvider {
        fn new(
            entries: HashMap<String, Option<String>>,
            links: HashMap<String, String>,
            delay_ms: u64,
            fail_on: Option<String>,
        ) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(ConcurrentCopyState { entries, links }),
                delay_ms,
                fail_on,
                in_flight: std::sync::atomic::AtomicUsize::new(0),
                peak_in_flight: std::sync::atomic::AtomicUsize::new(0),
                started_copies: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        fn norm(url: &Url) -> String {
            let p = url.path().trim_end_matches('/');
            if p.is_empty() {
                "/".to_owned()
            } else {
                p.to_owned()
            }
        }

        fn resolve_link_path(state: &ConcurrentCopyState, path: &str) -> String {
            if let Some(target) = state.links.get(path) {
                return target.clone();
            }
            for (link, target) in &state.links {
                if let Some(rest) = path.strip_prefix(&format!("{link}/")) {
                    return format!("{target}/{rest}");
                }
            }
            path.to_owned()
        }

        fn peak(&self) -> usize {
            self.peak_in_flight
                .load(std::sync::atomic::Ordering::SeqCst)
        }

        fn started(&self) -> usize {
            self.started_copies
                .load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl FsProvider for ConcurrentCopyProvider {
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                stat: true,
                readdir: true,
                mkdir: true,
                copy: true,
                readlink: true,
                symlink: true,
                remove: true,
                ..SupportedOps::default()
            }
        }

        fn capabilities(&self) -> crate::provider::Capabilities {
            crate::provider::Capabilities {
                exclusive: true,
                ..crate::provider::Capabilities::default()
            }
        }

        fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            Box::pin(async move {
                let mut key = Self::norm(&url);
                let state = lock(&self.state);
                if let Some(target) = state.links.get(&key) {
                    if !follow {
                        return Ok(Stats {
                            entry_type: EntryType::Symlink,
                            size: 0,
                            mtime_ms: 0,
                            mode: None,
                            ino: None,
                            dev: None,
                            version: None,
                        });
                    }
                    key = target.clone();
                }
                match state.entries.get(&key) {
                    Some(None) => Ok(Stats {
                        entry_type: EntryType::Directory,
                        size: 0,
                        mtime_ms: 0,
                        mode: None,
                        ino: None,
                        dev: None,
                        version: None,
                    }),
                    Some(Some(content)) => Ok(Stats {
                        entry_type: EntryType::File,
                        size: content.len() as u64,
                        mtime_ms: 0,
                        mode: None,
                        ino: None,
                        dev: None,
                        version: None,
                    }),
                    None => Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found")),
                }
            })
        }

        fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<crate::provider::DirEntryStream>> {
            Box::pin(async move {
                let raw = Self::norm(&url);
                let state = lock(&self.state);
                let resolved = Self::resolve_link_path(&state, &raw);
                let prefix = format!("{}/", resolved.trim_end_matches('/'));
                let mut items = Vec::new();
                for (k, v) in &state.entries {
                    if let Some(rest) = k.strip_prefix(&prefix)
                        && !rest.is_empty()
                        && !rest.contains('/')
                    {
                        items.push(Ok(crate::entry::DirEntry {
                            name: rest.to_owned(),
                            entry_type: if v.is_none() {
                                EntryType::Directory
                            } else {
                                EntryType::File
                            },
                        }));
                    }
                }
                for k in state.links.keys() {
                    if let Some(rest) = k.strip_prefix(&prefix)
                        && !rest.is_empty()
                        && !rest.contains('/')
                    {
                        items.push(Ok(crate::entry::DirEntry {
                            name: rest.to_owned(),
                            entry_type: EntryType::Symlink,
                        }));
                    }
                }
                items.sort_by(|a, b| a.as_ref().unwrap().name.cmp(&b.as_ref().unwrap().name));
                Ok(Box::pin(stream::iter(items)) as crate::provider::DirEntryStream)
            })
        }

        fn mkdir(&self, url: Url, _recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let key = Self::norm(&url);
                lock(&self.state).entries.insert(key, None);
                Ok(())
            })
        }

        fn copy(
            &self,
            src: Url,
            dest: Url,
            exclusive: bool,
            _atomic: bool,
        ) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                self.started_copies
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let current = self
                    .in_flight
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    + 1;
                self.peak_in_flight
                    .fetch_max(current, std::sync::atomic::Ordering::SeqCst);

                struct InFlightGuard<'a>(&'a std::sync::atomic::AtomicUsize);
                impl Drop for InFlightGuard<'_> {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                let _guard = InFlightGuard(&self.in_flight);

                if self.delay_ms > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(self.delay_ms)).await;
                }

                let src_key = Self::norm(&src);
                let dest_key = Self::norm(&dest);
                if self.fail_on.as_deref() == Some(src_key.as_str()) {
                    return Err(FsError::new(
                        FsErrorCode::PermissionDenied,
                        Some(src),
                        "injected copy failure",
                    ));
                }

                let mut state = lock(&self.state);
                if exclusive && state.entries.contains_key(&dest_key) {
                    return Err(FsError::new(
                        FsErrorCode::AlreadyExists,
                        Some(dest),
                        "destination already exists",
                    ));
                }
                let resolved_src = Self::resolve_link_path(&state, &src_key);
                let content = state
                    .entries
                    .get(&resolved_src)
                    .and_then(|v| v.clone())
                    .ok_or_else(|| FsError::new(FsErrorCode::NotFound, Some(src), "missing src"))?;
                state.entries.insert(dest_key, Some(content));
                Ok(())
            })
        }

        fn readlink(&self, url: Url) -> BoxFuture<'_, FsResult<crate::entry::ReadlinkResult>> {
            Box::pin(async move {
                let key = Self::norm(&url);
                let target = lock(&self.state).links.get(&key).cloned().ok_or_else(|| {
                    FsError::new(FsErrorCode::NotFound, Some(url), "missing link")
                })?;
                Ok(crate::entry::ReadlinkResult { target })
            })
        }

        fn symlink(&self, target: String, url: Url) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let key = Self::norm(&url);
                lock(&self.state).links.insert(key, target);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn copy_directory_runs_concurrently_within_bound_for_flat_and_nested_trees() {
        // Flat directory with 40 files (> COPY_DIRECTORY_CONCURRENCY)
        let mut entries = HashMap::new();
        entries.insert("/src".to_owned(), None);
        for i in 0..40 {
            entries.insert(format!("/src/f{i:02}.txt"), Some(format!("data-{i}")));
        }
        let provider = ConcurrentCopyProvider::new(entries, HashMap::new(), 15, None);
        let fs = Fs::new();
        let _guard = fs
            .mount("conc:", Arc::clone(&provider) as Arc<dyn FsProvider>)
            .unwrap();

        fs.copy(
            "conc:///src",
            "conc:///dest",
            CopyOptions {
                recursive: true,
                ..CopyOptions::default()
            },
        )
        .await
        .unwrap();

        assert!(
            provider.peak() > 1,
            "expected concurrent execution, got peak={}",
            provider.peak()
        );
        assert!(
            provider.peak() <= COPY_DIRECTORY_CONCURRENCY,
            "expected peak <= {COPY_DIRECTORY_CONCURRENCY}, got {}",
            provider.peak()
        );
        {
            let state = lock(&provider.state);
            for i in 0..40 {
                assert_eq!(
                    state.entries.get(&format!("/dest/f{i:02}.txt")),
                    Some(&Some(format!("data-{i}")))
                );
            }
        }

        // Nested directory tree: 20 subdirectories x 3 files = 60 files
        let mut nested = HashMap::new();
        nested.insert("/root".to_owned(), None);
        for d in 0..20 {
            nested.insert(format!("/root/d{d:02}"), None);
            for f in 0..3 {
                nested.insert(
                    format!("/root/d{d:02}/f{f}.txt"),
                    Some(format!("nested-{d}-{f}")),
                );
            }
        }
        let nested_provider = ConcurrentCopyProvider::new(nested, HashMap::new(), 10, None);
        let fs_nested = Fs::new();
        let _guard2 = fs_nested
            .mount(
                "nested:",
                Arc::clone(&nested_provider) as Arc<dyn FsProvider>,
            )
            .unwrap();

        fs_nested
            .copy(
                "nested:///root",
                "nested:///out",
                CopyOptions {
                    recursive: true,
                    ..CopyOptions::default()
                },
            )
            .await
            .unwrap();

        assert!(nested_provider.peak() > 1);
        assert!(
            nested_provider.peak() <= COPY_DIRECTORY_CONCURRENCY,
            "nested peak {} exceeded {COPY_DIRECTORY_CONCURRENCY}",
            nested_provider.peak()
        );
        let nested_state = lock(&nested_provider.state);
        for d in 0..20 {
            for f in 0..3 {
                assert_eq!(
                    nested_state.entries.get(&format!("/out/d{d:02}/f{f}.txt")),
                    Some(&Some(format!("nested-{d}-{f}")))
                );
            }
        }
    }

    #[tokio::test]
    async fn copy_directory_dereference_symlinks_and_exclusive_conflicts() {
        let mut entries = HashMap::new();
        entries.insert(
            "/target_file.txt".to_owned(),
            Some("resolved-file".to_owned()),
        );
        entries.insert("/target_dir".to_owned(), None);
        entries.insert(
            "/target_dir/inner.txt".to_owned(),
            Some("resolved-inner".to_owned()),
        );
        entries.insert("/src".to_owned(), None);
        entries.insert("/src/plain.txt".to_owned(), Some("plain".to_owned()));

        let mut links = HashMap::new();
        links.insert("/src/file_link".to_owned(), "/target_file.txt".to_owned());
        links.insert("/src/dir_link".to_owned(), "/target_dir".to_owned());

        let provider = ConcurrentCopyProvider::new(entries, links, 2, None);
        let fs = Fs::new();
        let _guard = fs
            .mount("sym:", Arc::clone(&provider) as Arc<dyn FsProvider>)
            .unwrap();

        fs.copy(
            "sym:///src",
            "sym:///dest",
            CopyOptions {
                recursive: true,
                dereference: true,
                ..CopyOptions::default()
            },
        )
        .await
        .unwrap();

        {
            let state = lock(&provider.state);
            assert_eq!(
                state.entries.get("/dest/plain.txt"),
                Some(&Some("plain".to_owned()))
            );
            assert_eq!(
                state.entries.get("/dest/file_link"),
                Some(&Some("resolved-file".to_owned()))
            );
            assert_eq!(
                state.entries.get("/dest/dir_link/inner.txt"),
                Some(&Some("resolved-inner".to_owned()))
            );
            assert!(!state.links.contains_key("/dest/file_link"));
            assert!(!state.links.contains_key("/dest/dir_link"));
        }

        // Exclusive copy into the already-populated destination fails with AlreadyExists
        let err = fs
            .copy(
                "sym:///src",
                "sym:///dest",
                CopyOptions {
                    recursive: true,
                    dereference: true,
                    exclusive: true,
                    ..CopyOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, FsErrorCode::AlreadyExists);
    }

    #[tokio::test]
    async fn copy_directory_fails_fast_and_stops_starting_remaining_entries() {
        let mut entries = HashMap::new();
        entries.insert("/src".to_owned(), None);
        for i in 0..40 {
            entries.insert(format!("/src/f{i:02}.txt"), Some(format!("v{i}")));
        }
        let provider = ConcurrentCopyProvider::new(
            entries,
            HashMap::new(),
            10,
            Some("/src/f00.txt".to_owned()),
        );
        let fs = Fs::new();
        let _guard = fs
            .mount("fail:", Arc::clone(&provider) as Arc<dyn FsProvider>)
            .unwrap();

        let err = fs
            .copy(
                "fail:///src",
                "fail:///dest",
                CopyOptions {
                    recursive: true,
                    ..CopyOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, FsErrorCode::PermissionDenied);
        assert!(
            provider.started() < 40,
            "expected fail-fast to stop before starting all 40 entries, started={}",
            provider.started()
        );
        assert_eq!(
            provider.in_flight.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "in-flight count must return to 0 after fail-fast drop"
        );
    }

    struct TaggedProvider {
        tag: &'static str,
    }

    impl TaggedProvider {
        fn new(tag: &'static str) -> Arc<Self> {
            Arc::new(Self { tag })
        }
    }

    impl FsProvider for TaggedProvider {
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                stat: true,
                ..SupportedOps::default()
            }
        }

        fn stat(&self, _url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            let tag = self.tag;
            Box::pin(async move {
                Ok(Stats {
                    entry_type: EntryType::File,
                    size: tag.len() as u64,
                    mtime_ms: 0,
                    mode: None,
                    ino: None,
                    dev: None,
                    version: Some(tag.to_owned()),
                })
            })
        }
    }

    #[tokio::test]
    async fn mount_table_routes_catch_all_scheme_and_nested_url_prefixes_with_boundaries() {
        let fs = Fs::new();

        // Catch-all matches everything and blocks any overlapping mount.
        let catch_all = fs.mount("", TaggedProvider::new("catch-all")).unwrap();
        assert_eq!(
            fs.stat("alpha:///x", StatOptions::default())
                .await
                .unwrap()
                .version
                .as_deref(),
            Some("catch-all")
        );
        assert_eq!(
            fs.mount("alpha:", TaggedProvider::new("a"))
                .err()
                .unwrap()
                .code,
            FsErrorCode::AlreadyExists
        );
        assert_eq!(
            fs.mount("alpha://host/a/", TaggedProvider::new("a"))
                .err()
                .unwrap()
                .code,
            FsErrorCode::AlreadyExists
        );
        catch_all.unmount();

        // Scheme mount + disjoint URL mounts on another scheme.
        let scheme_guard = fs.mount("mem:", TaggedProvider::new("mem-scheme")).unwrap();
        let url_a = fs.mount("app://host/a", TaggedProvider::new("a")).unwrap();
        let url_a2 = fs
            .mount("app://host/a2/", TaggedProvider::new("a2"))
            .unwrap();
        let url_sub = fs
            .mount("app://host/b/sub/", TaggedProvider::new("b-sub"))
            .unwrap();
        let opaque = fs.mount("urn:ns", TaggedProvider::new("urn-ns")).unwrap();

        // Routing checks
        assert_eq!(
            fs.stat("mem:///anything", StatOptions::default())
                .await
                .unwrap()
                .version
                .as_deref(),
            Some("mem-scheme")
        );
        // Trailing-slash boundary: "app://host/a/" matches "app://host/a", "app://host/a/", and descendants.
        for target in ["app://host/a", "app://host/a/", "app://host/a/nested/file"] {
            assert_eq!(
                fs.stat(target, StatOptions::default())
                    .await
                    .unwrap()
                    .version
                    .as_deref(),
                Some("a"),
                "failed for {target}"
            );
        }
        assert_eq!(
            fs.stat("app://host/a2", StatOptions::default())
                .await
                .unwrap()
                .version
                .as_deref(),
            Some("a2")
        );
        assert_eq!(
            fs.stat("app://host/b/sub/file", StatOptions::default())
                .await
                .unwrap()
                .version
                .as_deref(),
            Some("b-sub")
        );
        assert_eq!(
            fs.stat("app://host/b/other", StatOptions::default())
                .await
                .unwrap_err()
                .code,
            FsErrorCode::NoProvider
        );
        assert_eq!(
            fs.stat("urn:ns", StatOptions::default())
                .await
                .unwrap()
                .version
                .as_deref(),
            Some("urn-ns")
        );
        assert_eq!(
            fs.stat("urn:ns/item", StatOptions::default())
                .await
                .unwrap()
                .version
                .as_deref(),
            Some("urn-ns")
        );
        assert_eq!(
            fs.stat("urn:ns2", StatOptions::default())
                .await
                .unwrap_err()
                .code,
            FsErrorCode::NoProvider
        );

        // Overlap rejections: catch-all, scheme, ancestor, descendant, exact duplicate.
        for overlapping in [
            "",
            "mem:",
            "mem://host/x/",
            "app:",
            "app://host/",
            "app://host/a/",
            "app://host/a/child/",
            "app://host/b/",
            "urn:",
            "urn:ns/child/",
        ] {
            assert_eq!(
                fs.mount(overlapping, TaggedProvider::new("dup"))
                    .err()
                    .unwrap_or_else(|| panic!("expected overlap for {overlapping}"))
                    .code,
                FsErrorCode::AlreadyExists,
                "expected AlreadyExists for {overlapping}"
            );
        }

        // Unmounting all `app:` URL prefixes prunes the trie so `app:` can be mounted.
        url_a.unmount();
        url_a2.unmount();
        url_sub.unmount();
        let app_scheme = fs.mount("app:", TaggedProvider::new("app-all")).unwrap();
        assert_eq!(
            fs.stat("app://host/b/other", StatOptions::default())
                .await
                .unwrap()
                .version
                .as_deref(),
            Some("app-all")
        );
        app_scheme.unmount();
        scheme_guard.unmount();
        opaque.unmount();

        // Catch-all can be mounted again once all mounts are removed.
        let _catch_all_again = fs.mount("", TaggedProvider::new("again")).unwrap();
    }

    struct StagingWriteProvider {
        atomic: bool,
        collisions_left: std::sync::atomic::AtomicUsize,
        files: Mutex<HashMap<String, Vec<u8>>>,
        write_calls: std::sync::atomic::AtomicUsize,
    }

    impl StagingWriteProvider {
        fn new(atomic: bool, collisions: usize) -> Arc<Self> {
            Arc::new(Self {
                atomic,
                collisions_left: std::sync::atomic::AtomicUsize::new(collisions),
                files: Mutex::new(HashMap::new()),
                write_calls: std::sync::atomic::AtomicUsize::new(0),
            })
        }
    }

    impl FsProvider for StagingWriteProvider {
        fn capabilities(&self) -> crate::provider::Capabilities {
            crate::provider::Capabilities {
                atomic: self.atomic,
                exclusive: true,
                ..crate::provider::Capabilities::default()
            }
        }

        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                write: true,
                rename: true,
                remove: true,
                stat: true,
                ..SupportedOps::default()
            }
        }

        fn stat(&self, url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            Box::pin(async move {
                let files = lock(&self.files);
                match files.get(url.path()) {
                    Some(bytes) => Ok(Stats {
                        entry_type: EntryType::File,
                        size: bytes.len() as u64,
                        mtime_ms: 0,
                        mode: None,
                        ino: None,
                        dev: None,
                        version: None,
                    }),
                    None => Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found")),
                }
            })
        }

        fn write(
            &self,
            url: Url,
            body: ByteStream,
            options: TransferOptions,
        ) -> BoxFuture<'_, FsResult<WriteResult>> {
            Box::pin(async move {
                self.write_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if options.exclusive {
                    let prev = self.collisions_left.try_update(
                        std::sync::atomic::Ordering::SeqCst,
                        std::sync::atomic::Ordering::SeqCst,
                        |n| n.checked_sub(1),
                    );
                    if prev.is_ok() {
                        return Err(FsError::new(
                            FsErrorCode::AlreadyExists,
                            Some(url),
                            "simulated temp collision",
                        ));
                    }
                }
                let data = crate::provider::collect_stream(body).await?;
                lock(&self.files).insert(url.path().to_owned(), data);
                Ok(WriteResult::default())
            })
        }

        fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                let mut files = lock(&self.files);
                let data = files
                    .remove(src.path())
                    .ok_or_else(|| FsError::new(FsErrorCode::NotFound, Some(src), "missing"))?;
                files.insert(dest.path().to_owned(), data);
                Ok(())
            })
        }

        fn remove(&self, url: Url, _recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            Box::pin(async move {
                lock(&self.files).remove(url.path());
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn write_source_bytes_non_staged_and_staged_atomic_fallback() {
        let payload = b"direct-and-staged-bytes-payload".to_vec();

        // 1. Non-staged direct write (atomic: false) moves Vec<u8> directly.
        let direct = StagingWriteProvider::new(false, 0);
        let fs = Fs::new();
        let _g1 = fs
            .mount("direct:", Arc::clone(&direct) as Arc<dyn FsProvider>)
            .unwrap();
        fs.file("direct:///out.bin")
            .unwrap()
            .write(payload.clone(), WriteOptions::default())
            .await
            .unwrap();
        assert_eq!(
            direct.write_calls.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(lock(&direct.files).get("/out.bin"), Some(&payload));

        // 2. Native atomic write (caps.atomic == true) is also non-staged.
        let native_atomic = StagingWriteProvider::new(true, 0);
        let _g2 = fs
            .mount("native:", Arc::clone(&native_atomic) as Arc<dyn FsProvider>)
            .unwrap();
        fs.file("native:///out.bin")
            .unwrap()
            .write(
                payload.clone(),
                WriteOptions {
                    atomic: true,
                    ..WriteOptions::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            native_atomic
                .write_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(lock(&native_atomic.files).get("/out.bin"), Some(&payload));

        // 3. Staged atomic fallback (options.atomic && !caps.atomic) retries a collision and preserves payload.
        let staged = StagingWriteProvider::new(false, 1);
        let _g3 = fs
            .mount("staged:", Arc::clone(&staged) as Arc<dyn FsProvider>)
            .unwrap();
        fs.file("staged:///out.bin")
            .unwrap()
            .write(
                payload.clone(),
                WriteOptions {
                    atomic: true,
                    ..WriteOptions::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            staged.write_calls.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "expected 1 simulated collision + 1 successful staged write"
        );
        assert_eq!(lock(&staged.files).get("/out.bin"), Some(&payload));
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn intercept_denies_every_fs_and_ref_method_fail_fast() {
        use crate::memory::MemoryFs;

        let fs = Fs::new();
        let mem = Arc::new(MemoryFs::new());
        let _guard = fs.mount("memory:", mem).unwrap();

        fs.mkdir("memory:///allowed/sub", MkdirOptions { recursive: true })
            .await
            .unwrap();
        fs.mkdir("memory:///secret", MkdirOptions { recursive: true })
            .await
            .unwrap();
        fs.file("memory:///allowed/hello.txt")
            .unwrap()
            .write("hello", WriteOptions::default())
            .await
            .unwrap();
        fs.file("memory:///secret/data.txt")
            .unwrap()
            .write("top-secret", WriteOptions::default())
            .await
            .unwrap();

        let deny_all = fs.with_intercept(FsIntercept::deny_all()).unwrap();

        // FileRef methods
        let file_ref = deny_all.file("memory:///allowed/hello.txt").unwrap();
        assert_eq!(
            file_ref.stream(None).err().unwrap().code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            file_ref.bytes(None).await.unwrap_err().code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            file_ref.text(None).await.unwrap_err().code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            file_ref
                .write("nope", WriteOptions::default())
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );

        // DirRef methods
        let dir_ref = deny_all.dir("memory:///allowed").unwrap();
        assert_eq!(
            dir_ref.list().await.unwrap_err().code,
            FsErrorCode::InterceptDenied
        );

        // Every Fs entry point
        assert_eq!(
            deny_all
                .access("memory:///allowed/hello.txt", AccessMode::Write)
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            deny_all
                .rename("memory:///allowed/hello.txt", "memory:///allowed/moved.txt")
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            deny_all
                .remove("memory:///allowed/hello.txt", RemoveOptions::default())
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            deny_all
                .stat("memory:///allowed/hello.txt", StatOptions::default())
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            deny_all
                .exists("memory:///allowed/hello.txt")
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            deny_all
                .readdir("memory:///allowed")
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            deny_all
                .mkdir("memory:///allowed/newdir", MkdirOptions::default())
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            deny_all
                .symlink("hello.txt", "memory:///allowed/link")
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            deny_all
                .readlink("memory:///secret/link")
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            deny_all
                .realpath("memory:///secret/link")
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            deny_all
                .copy(
                    "memory:///allowed/hello.txt",
                    "memory:///allowed/copy.txt",
                    CopyOptions::default(),
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            deny_all
                .watch("memory:///allowed", WatchOptions::default())
                .err()
                .unwrap()
                .code,
            FsErrorCode::InterceptDenied
        );

        // Read-only view allows read/stat/readdir/watch(if granted) and propagates policy to DirEntryRef children.
        let ro = fs
            .with_intercept(
                FsIntercept::allow("memory:///allowed/", FsPermissionSet::READ_WATCH)
                    .with_base_url(Url::parse("memory:///allowed").unwrap()),
            )
            .unwrap();
        assert_eq!(ro.base_url().map(Url::as_str), Some("memory:///allowed/"));
        assert_eq!(
            ro.file("hello.txt").unwrap().text(None).await.unwrap(),
            "hello"
        );
        assert!(ro.stat("hello.txt", StatOptions::default()).await.is_ok());
        assert!(ro.watch(".", WatchOptions::default()).is_ok());

        let entries = ro.readdir(".").await.unwrap();
        let file_entry = entries
            .iter()
            .find_map(|e| e.as_file())
            .expect("hello.txt in listing");
        assert_eq!(file_entry.text(None).await.unwrap(), "hello");
        assert_eq!(
            file_entry
                .write("mutated", WriteOptions::default())
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn nested_scoped_intercept_intersection_never_widens() {
        use crate::memory::MemoryFs;
        use cordis_core::Context;

        let ctx = Context::new();
        let fs = Fs::new();
        let mem = Arc::new(MemoryFs::new());
        let _guard = fs.mount("memory:", mem).unwrap();

        fs.mkdir("memory:///workspace/docs", MkdirOptions { recursive: true })
            .await
            .unwrap();
        fs.file("memory:///workspace/docs/guide.md")
            .unwrap()
            .write("guide", WriteOptions::default())
            .await
            .unwrap();
        fs.file("memory:///workspace/root.txt")
            .unwrap()
            .write("root", WriteOptions::default())
            .await
            .unwrap();

        ctx.provide::<Fs>(Arc::new(fs)).unwrap();

        // Unrestricted context -> zero-overhead policy: None
        let unrestricted_scoped = ctx.service::<Fs>().unwrap();
        let unrestricted_fs = Fs::from_scoped(&unrestricted_scoped).unwrap();
        assert!(unrestricted_fs.policy().is_none());

        // Outer context: READ | WRITE on memory:///workspace/
        let outer_ctx = ctx.intercept::<Fs>(FsIntercept::allow(
            "memory:///workspace/",
            FsPermissionSet::READ | FsPermissionSet::WRITE,
        ));
        // Inner context attempts to narrow to docs/ READ and widen to memory: ALL + file: ALL
        let inner_ctx = outer_ctx.intercept::<Fs>(
            FsIntercept::allow("memory:///workspace/docs/", FsPermissionSet::READ)
                .with_scheme("memory", FsPermissionSet::WATCH)
                .with_scheme("file", FsPermissionSet::ALL),
        );

        let scoped = inner_ctx.service::<Fs>().unwrap();
        let narrowed = Fs::from_scoped(&scoped).unwrap();

        // Allowed: READ under memory:///workspace/docs/
        assert_eq!(
            narrowed
                .file("memory:///workspace/docs/guide.md")
                .unwrap()
                .text(None)
                .await
                .unwrap(),
            "guide"
        );
        // Denied: WRITE under docs/ (inner narrowed out WRITE)
        assert_eq!(
            narrowed
                .file("memory:///workspace/docs/guide.md")
                .unwrap()
                .write("no", WriteOptions::default())
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        // Denied: WATCH (outer did not grant WATCH, inner cannot widen)
        assert_eq!(
            narrowed
                .watch("memory:///workspace/docs", WatchOptions::default())
                .err()
                .unwrap()
                .code,
            FsErrorCode::InterceptDenied
        );
        // Denied: READ outside docs/
        assert_eq!(
            narrowed
                .stat("memory:///workspace/root.txt", StatOptions::default())
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        // Denied: file: scheme (outer only allowed memory:///workspace/)
        assert_eq!(
            narrowed
                .stat("file:///etc/hosts", StatOptions::default())
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn rename_copy_dual_endpoints_and_symlink_escape_are_blocked() {
        use crate::memory::MemoryFs;

        let fs = Fs::new();
        let mem = Arc::new(MemoryFs::new());
        let _guard = fs.mount("memory:", mem).unwrap();

        fs.mkdir("memory:///src", MkdirOptions { recursive: true })
            .await
            .unwrap();
        fs.mkdir("memory:///dst", MkdirOptions { recursive: true })
            .await
            .unwrap();
        fs.mkdir("memory:///outside", MkdirOptions { recursive: true })
            .await
            .unwrap();

        fs.file("memory:///src/a.txt")
            .unwrap()
            .write("alpha", WriteOptions::default())
            .await
            .unwrap();
        fs.file("memory:///outside/target.txt")
            .unwrap()
            .write("protected", WriteOptions::default())
            .await
            .unwrap();

        // READ on /src/, WRITE on /dst/
        let scoped = fs
            .with_intercept(
                FsIntercept::allow("memory:///src/", FsPermissionSet::READ)
                    .with_rule("memory:///dst/", FsPermissionSet::WRITE),
            )
            .unwrap();

        // copy(src -> dst) succeeds because src has READ and dst has WRITE
        scoped
            .copy(
                "memory:///src/a.txt",
                "memory:///dst/a.txt",
                CopyOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            fs.file("memory:///dst/a.txt")
                .unwrap()
                .text(None)
                .await
                .unwrap(),
            "alpha"
        );

        // copy(dst -> dst) denied because dst lacks READ
        assert_eq!(
            scoped
                .copy(
                    "memory:///dst/a.txt",
                    "memory:///dst/b.txt",
                    CopyOptions::default(),
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        // copy(src -> src) denied because src lacks WRITE
        assert_eq!(
            scoped
                .copy(
                    "memory:///src/a.txt",
                    "memory:///src/b.txt",
                    CopyOptions::default(),
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );

        // rename(src -> dst) denied because src lacks WRITE
        assert_eq!(
            scoped
                .rename("memory:///src/a.txt", "memory:///dst/moved.txt")
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        // rename(dst -> src) denied because src lacks WRITE
        assert_eq!(
            scoped
                .rename("memory:///dst/a.txt", "memory:///src/moved.txt")
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );

        // Symlink-target write checks using a provider with realpath + symlink support
        // (both staged atomic via file_target and non-atomic direct write).
        struct SymlinkEscapeProvider {
            write_calls: std::sync::atomic::AtomicUsize,
            link_url: Url,
            outside_target: Url,
        }

        impl FsProvider for SymlinkEscapeProvider {
            fn supported_ops(&self) -> SupportedOps {
                SupportedOps {
                    write: true,
                    stat: true,
                    realpath: true,
                    rename: true,
                    remove: true,
                    ..SupportedOps::default()
                }
            }

            fn capabilities(&self) -> crate::provider::Capabilities {
                crate::provider::Capabilities {
                    exclusive: true,
                    atomic: false,
                    ..crate::provider::Capabilities::default()
                }
            }

            fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
                let is_link = url == self.link_url;
                Box::pin(async move {
                    let entry_type = if is_link && !follow {
                        EntryType::Symlink
                    } else {
                        EntryType::File
                    };
                    Ok(Stats {
                        entry_type,
                        size: 9,
                        mtime_ms: 0,
                        mode: Some(0o644),
                        ino: None,
                        dev: None,
                        version: None,
                    })
                })
            }

            fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<crate::entry::RealpathResult>> {
                let resolved = if url == self.link_url {
                    self.outside_target.clone()
                } else {
                    url
                };
                Box::pin(async move { Ok(crate::entry::RealpathResult { url: resolved }) })
            }

            fn write(
                &self,
                _url: Url,
                _body: ByteStream,
                _options: TransferOptions,
            ) -> BoxFuture<'_, FsResult<WriteResult>> {
                self.write_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::pin(async { Ok(WriteResult::default()) })
            }
        }

        let link_url = Url::parse("sym:///dst/escape_link").unwrap();
        let outside_target = Url::parse("sym:///outside/target.txt").unwrap();
        let sym_provider = Arc::new(SymlinkEscapeProvider {
            write_calls: std::sync::atomic::AtomicUsize::new(0),
            link_url: link_url.clone(),
            outside_target,
        });
        let _sym_guard = fs
            .mount("sym:", Arc::clone(&sym_provider) as Arc<dyn FsProvider>)
            .unwrap();
        let sym_scoped = fs
            .with_intercept(FsIntercept::allow("sym:///dst/", FsPermissionSet::WRITE))
            .unwrap();

        let atomic_err = sym_scoped
            .file(link_url.clone())
            .unwrap()
            .write(
                "pwned-atomic",
                WriteOptions {
                    atomic: true,
                    ..WriteOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(atomic_err.code, FsErrorCode::InterceptDenied);

        let direct_err = sym_scoped
            .file(link_url)
            .unwrap()
            .write("pwned-direct", WriteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(direct_err.code, FsErrorCode::InterceptDenied);

        assert_eq!(
            sym_provider
                .write_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "symlink-target intercept check must block before any provider write"
        );
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn mount_is_rejected_on_restricted_and_deny_all_views() {
        let fs = Fs::new();
        let mem = Arc::new(crate::MemoryFs::new());
        let _root_guard = fs
            .mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>)
            .expect("unrestricted mount succeeds");

        let unrestricted_view = fs.with_intercept(FsIntercept::unrestricted()).unwrap();
        let temp_guard = unrestricted_view
            .mount("mem2:", Arc::clone(&mem) as Arc<dyn FsProvider>)
            .expect("unrestricted derived view can mount");
        drop(temp_guard);

        let prefix_scoped = fs
            .with_intercept(FsIntercept::allow(
                "memory:///allowed/",
                FsPermissionSet::ALL,
            ))
            .unwrap();
        assert_eq!(
            prefix_scoped
                .mount("evil:", Arc::clone(&mem) as Arc<dyn FsProvider>)
                .err()
                .expect("prefix-restricted mount must fail")
                .code,
            FsErrorCode::InterceptDenied
        );

        let deny_all = fs.with_intercept(FsIntercept::deny_all()).unwrap();
        assert_eq!(
            deny_all
                .mount("evil:", Arc::clone(&mem) as Arc<dyn FsProvider>)
                .err()
                .expect("deny-all mount must fail")
                .code,
            FsErrorCode::InterceptDenied
        );
    }

    #[cfg(feature = "local")]
    #[tokio::test]
    async fn local_fs_symlink_policy_blocks_all_escape_vectors() {
        let unique = format!(
            "cordis-fs-symlink-policy-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let raw_root = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(raw_root.join("allowed")).unwrap();
        std::fs::create_dir_all(raw_root.join("secret")).unwrap();
        let root = std::fs::canonicalize(&raw_root).unwrap();

        let allowed_dir = root.join("allowed");
        let secret_dir = root.join("secret");
        std::fs::write(secret_dir.join("marker.txt"), "top-secret").unwrap();
        std::fs::write(secret_dir.join("removable.txt"), "keep-me").unwrap();
        std::fs::write(allowed_dir.join("inner.txt"), "inside-ok").unwrap();

        let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
        let secret_url = Url::from_directory_path(&secret_dir).unwrap();

        let fs = Fs::new();
        let _guard = fs.mount("file:", Arc::new(crate::LocalFs::new())).unwrap();

        // Plant pre-existing symlinks using the unrestricted host handle.
        fs.symlink(
            "../secret/marker.txt",
            allowed_url.join("escape_marker").unwrap(),
        )
        .await
        .unwrap();
        fs.symlink("../secret", allowed_url.join("dir_escape").unwrap())
            .await
            .unwrap();
        fs.symlink(
            "../secret/dangling_new.txt",
            allowed_url.join("dangling_escape").unwrap(),
        )
        .await
        .unwrap();
        fs.symlink(
            "../secret/missing_dir/deep.txt",
            allowed_url.join("dangling_deep").unwrap(),
        )
        .await
        .unwrap();
        fs.symlink("inner.txt", allowed_url.join("internal_link").unwrap())
            .await
            .unwrap();

        let scoped = fs
            .with_intercept(FsIntercept::allow(
                allowed_url.as_str(),
                FsPermissionSet::ALL,
            ))
            .unwrap();

        // 0. Baseline lexical escape fails.
        assert_eq!(
            scoped
                .file(secret_url.join("marker.txt").unwrap())
                .unwrap()
                .text(None)
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );

        // 1. read_stream through leaf and parent symlinks fails; internal symlink succeeds.
        assert_eq!(
            scoped
                .file(allowed_url.join("escape_marker").unwrap())
                .unwrap()
                .text(None)
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .file(allowed_url.join("dir_escape/marker.txt").unwrap())
                .unwrap()
                .text(None)
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .file(allowed_url.join("internal_link").unwrap())
                .unwrap()
                .text(None)
                .await
                .unwrap(),
            "inside-ok"
        );

        // 2. write_file (non-staged, staged atomic, exclusive) through leaf, parent, and dangling symlinks fails.
        for opts in [
            WriteOptions::default(),
            WriteOptions {
                atomic: true,
                ..WriteOptions::default()
            },
            WriteOptions {
                exclusive: true,
                ..WriteOptions::default()
            },
        ] {
            for target in [
                "escape_marker",
                "dir_escape/new.txt",
                "dangling_escape",
                "dangling_deep",
            ] {
                assert_eq!(
                    scoped
                        .file(allowed_url.join(target).unwrap())
                        .unwrap()
                        .write("inert", opts.clone())
                        .await
                        .unwrap_err()
                        .code,
                    FsErrorCode::InterceptDenied,
                    "write_file({target}, {opts:?}) must be denied"
                );
            }
        }
        assert_eq!(
            std::fs::read_to_string(secret_dir.join("marker.txt")).unwrap(),
            "top-secret"
        );
        assert!(!secret_dir.join("new.txt").exists());
        assert!(!secret_dir.join("dangling_new.txt").exists());

        // 3. access through leaf and parent symlinks fails.
        assert_eq!(
            scoped
                .access(
                    allowed_url.join("escape_marker").unwrap(),
                    AccessMode::Write
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .access(
                    allowed_url.join("dir_escape/marker.txt").unwrap(),
                    AccessMode::Write
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );

        // 4. stat: following leaf/parent fails; non-following through parent fails; non-following on link entry inside allowed succeeds.
        assert_eq!(
            scoped
                .stat(
                    allowed_url.join("escape_marker").unwrap(),
                    StatOptions { follow: true }
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .stat(
                    allowed_url.join("dir_escape/marker.txt").unwrap(),
                    StatOptions { follow: true }
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .stat(
                    allowed_url.join("dir_escape/marker.txt").unwrap(),
                    StatOptions { follow: false }
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .stat(
                    allowed_url.join("escape_marker").unwrap(),
                    StatOptions { follow: false }
                )
                .await
                .unwrap()
                .entry_type,
            EntryType::Symlink
        );

        // 5. readdir through parent symlink fails.
        assert_eq!(
            scoped
                .readdir(allowed_url.join("dir_escape/").unwrap())
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );

        // 6. mkdir (non-recursive and recursive) through parent symlink fails.
        assert_eq!(
            scoped
                .mkdir(
                    allowed_url.join("dir_escape/sub").unwrap(),
                    MkdirOptions::default()
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .mkdir(
                    allowed_url.join("dir_escape/a/b/c").unwrap(),
                    MkdirOptions { recursive: true }
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert!(!secret_dir.join("sub").exists());
        assert!(!secret_dir.join("a").exists());

        // 7. remove through parent symlink fails without touching secret/.
        assert_eq!(
            scoped
                .remove(
                    allowed_url.join("dir_escape/removable.txt").unwrap(),
                    RemoveOptions::default()
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert!(secret_dir.join("removable.txt").exists());

        // 8. rename source or destination through parent symlink fails.
        assert_eq!(
            scoped
                .rename(
                    allowed_url.join("dir_escape/removable.txt").unwrap(),
                    allowed_url.join("stolen.txt").unwrap(),
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .rename(
                    allowed_url.join("inner.txt").unwrap(),
                    allowed_url.join("dir_escape/planted.txt").unwrap(),
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );

        // 9. symlink creation rejects outside targets, chained outside targets, and parent-symlink destinations; allows internal targets.
        assert_eq!(
            scoped
                .symlink(
                    "../secret/marker.txt",
                    allowed_url.join("new_escape").unwrap()
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .symlink("escape_marker", allowed_url.join("chained_escape").unwrap())
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .symlink(
                    "inner.txt",
                    allowed_url.join("dir_escape/planted_link").unwrap()
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        scoped
            .symlink("inner.txt", allowed_url.join("new_internal").unwrap())
            .await
            .unwrap();

        // 10. readlink through parent symlink fails; inside allowed succeeds.
        assert_eq!(
            scoped
                .readlink(allowed_url.join("dir_escape/marker.txt").unwrap())
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .readlink(allowed_url.join("new_internal").unwrap())
                .await
                .unwrap(),
            "inner.txt"
        );

        // 11. realpath never discloses outside paths; internal symlink resolves.
        assert_eq!(
            scoped
                .realpath(allowed_url.join("escape_marker").unwrap())
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .realpath(allowed_url.join("dir_escape/marker.txt").unwrap())
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .realpath(allowed_url.join("new_internal").unwrap())
                .await
                .unwrap(),
            allowed_url.join("inner.txt").unwrap()
        );

        // 12. copy rejects dereferencing outside link, copying outside link as link, and writing through parent symlink; allows internal link copy.
        assert_eq!(
            scoped
                .copy(
                    allowed_url.join("escape_marker").unwrap(),
                    allowed_url.join("copied_deref.txt").unwrap(),
                    CopyOptions {
                        dereference: true,
                        ..CopyOptions::default()
                    },
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .copy(
                    allowed_url.join("escape_marker").unwrap(),
                    allowed_url.join("copied_link").unwrap(),
                    CopyOptions {
                        dereference: false,
                        ..CopyOptions::default()
                    },
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .copy(
                    allowed_url.join("inner.txt").unwrap(),
                    allowed_url.join("dir_escape/copied.txt").unwrap(),
                    CopyOptions::default(),
                )
                .await
                .unwrap_err()
                .code,
            FsErrorCode::InterceptDenied
        );
        scoped
            .copy(
                allowed_url.join("new_internal").unwrap(),
                allowed_url.join("copied_internal_link").unwrap(),
                CopyOptions {
                    dereference: false,
                    ..CopyOptions::default()
                },
            )
            .await
            .unwrap();

        // 13. watch rejects leaf, parent, and missing-under-parent symlink escapes; allows allowed_dir.
        assert_eq!(
            scoped
                .watch(
                    allowed_url.join("dir_escape").unwrap(),
                    WatchOptions::default()
                )
                .err()
                .expect("watch through dir_escape must fail")
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .watch(
                    allowed_url.join("dir_escape/missing_sub").unwrap(),
                    WatchOptions::default()
                )
                .err()
                .expect("watch through dir_escape/missing_sub must fail")
                .code,
            FsErrorCode::InterceptDenied
        );
        assert_eq!(
            scoped
                .watch(
                    allowed_url.join("escape_marker").unwrap(),
                    WatchOptions::default()
                )
                .err()
                .expect("watch through escape_marker must fail")
                .code,
            FsErrorCode::InterceptDenied
        );
        let ok_watcher = scoped
            .watch(allowed_url.clone(), WatchOptions::default())
            .expect("watch on allowed dir succeeds");
        ok_watcher.dispose();

        // 14. Removing a symlink entry located inside allowed dir is permitted.
        scoped
            .remove(
                allowed_url.join("internal_link").unwrap(),
                RemoveOptions::default(),
            )
            .await
            .unwrap();

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn validate_symlink_target_fails_closed_on_symlink_loop_and_permission_denied() {
        struct ErrorRealpathProvider {
            realpath_err: FsErrorCode,
        }

        impl FsProvider for ErrorRealpathProvider {
            fn supported_ops(&self) -> SupportedOps {
                SupportedOps {
                    symlink: true,
                    realpath: true,
                    readlink: true,
                    ..SupportedOps::default()
                }
            }

            fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<crate::entry::RealpathResult>> {
                let code = self.realpath_err;
                Box::pin(async move {
                    if url.path().ends_with("/allowed/") || url.path().ends_with("/allowed") {
                        return Ok(crate::entry::RealpathResult { url });
                    }
                    Err(FsError::new(
                        code,
                        Some(url),
                        format!("simulated {code} in realpath"),
                    ))
                })
            }

            fn symlink(&self, _target: String, _url: Url) -> BoxFuture<'_, FsResult<()>> {
                Box::pin(async { Ok(()) })
            }
        }

        for (code, label) in [
            (FsErrorCode::InvalidPath, "symlink loop"),
            (FsErrorCode::PermissionDenied, "permission denied"),
        ] {
            let fs = Fs::new();
            let _guard = fs
                .mount(
                    "custom:",
                    Arc::new(ErrorRealpathProvider { realpath_err: code }),
                )
                .unwrap();
            let scoped = fs
                .with_intercept(FsIntercept::allow(
                    "custom:///allowed/",
                    FsPermissionSet::ALL,
                ))
                .unwrap();

            let err = scoped
                .symlink("target_entry", "custom:///allowed/new_link")
                .await
                .unwrap_err();
            assert_eq!(
                err.code, code,
                "validate_symlink_target must fail closed on {label}"
            );
        }
    }

    #[cfg(feature = "local")]
    #[tokio::test]
    async fn local_validate_symlink_target_fails_closed_on_loop_and_permission_denied() {
        let unique = format!(
            "cordis-fs-symlink-fail-closed-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let raw_root = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(raw_root.join("allowed")).unwrap();
        let root = std::fs::canonicalize(&raw_root).unwrap();
        let allowed_dir = root.join("allowed");
        let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

        let fs = Fs::new();
        let _guard = fs.mount("file:", Arc::new(crate::LocalFs::new())).unwrap();

        // Create a symlink loop inside allowed/: loop_a -> loop_b -> loop_a.
        fs.symlink("loop_b", allowed_url.join("loop_a").unwrap())
            .await
            .unwrap();
        fs.symlink("loop_a", allowed_url.join("loop_b").unwrap())
            .await
            .unwrap();

        let scoped = fs
            .with_intercept(FsIntercept::allow(
                allowed_url.as_str(),
                FsPermissionSet::ALL,
            ))
            .unwrap();

        let loop_err = scoped
            .symlink("loop_a", allowed_url.join("link_to_loop").unwrap())
            .await
            .unwrap_err();
        assert_eq!(loop_err.code, FsErrorCode::InvalidPath);
        assert!(!allowed_dir.join("link_to_loop").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let locked_dir = allowed_dir.join("locked");
            std::fs::create_dir_all(&locked_dir).unwrap();
            std::fs::write(locked_dir.join("file.txt"), "secret").unwrap();
            std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

            let perm_err = scoped
                .symlink(
                    "locked/file.txt",
                    allowed_url.join("link_to_locked").unwrap(),
                )
                .await
                .unwrap_err();
            std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

            assert_eq!(perm_err.code, FsErrorCode::PermissionDenied);
            assert!(!allowed_dir.join("link_to_locked").exists());
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn canonicalize_local_watch_url_fails_closed_on_errors_and_handles_not_a_directory() {
        // A `file:` URL with a remote host cannot be converted via `to_file_path()` and must fail closed.
        let unconvertible_file = Url::parse("file://example.com/allowed/file.txt").unwrap();
        let err = canonicalize_local_watch_url(&unconvertible_file).unwrap_err();
        assert_eq!(err.code, FsErrorCode::InvalidPath);

        let unique = format!(
            "cordis-fs-watch-canon-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let raw_root = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(raw_root.join("allowed")).unwrap();
        std::fs::create_dir_all(raw_root.join("secret")).unwrap();
        let root = std::fs::canonicalize(&raw_root).unwrap();
        let allowed_dir = root.join("allowed");
        let secret_dir = root.join("secret");
        let secret_file = secret_dir.join("marker.txt");
        std::fs::write(&secret_file, "top-secret").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};

            // 1. NotADirectory through a symlink-to-file pointing outside allowed/:
            // `allowed/escape_file/child` must canonicalize to `secret/marker.txt/child`.
            symlink("../secret/marker.txt", allowed_dir.join("escape_file")).unwrap();
            let not_a_dir_url = Url::from_file_path(allowed_dir.join("escape_file/child")).unwrap();
            let resolved = canonicalize_local_watch_url(&not_a_dir_url).unwrap();
            let expected = Url::from_file_path(secret_dir.join("marker.txt/child")).unwrap();
            assert_eq!(resolved, expected);

            // 2. Symlink loop must fail closed with an error instead of returning the input URL.
            symlink("loop_b", allowed_dir.join("loop_a")).unwrap();
            symlink("loop_a", allowed_dir.join("loop_b")).unwrap();
            let loop_url = Url::from_file_path(allowed_dir.join("loop_a")).unwrap();
            assert!(
                canonicalize_local_watch_url(&loop_url).is_err(),
                "symlink loop must fail closed in canonicalize_local_watch_url"
            );

            // 3. PermissionDenied must fail closed with FsErrorCode::PermissionDenied.
            let locked_dir = allowed_dir.join("locked");
            std::fs::create_dir_all(&locked_dir).unwrap();
            std::fs::write(locked_dir.join("inner.txt"), "data").unwrap();
            std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

            let locked_url = Url::from_file_path(locked_dir.join("inner.txt")).unwrap();
            let perm_err = canonicalize_local_watch_url(&locked_url).unwrap_err();
            std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(perm_err.code, FsErrorCode::PermissionDenied);
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(feature = "memory")]
    #[test]
    fn restricted_watch_succeeds_on_memory_fs() {
        let fs = Fs::new();
        let _guard = fs
            .mount("memory:", Arc::new(crate::MemoryFs::new()))
            .unwrap();
        let scoped = fs
            .with_intercept(FsIntercept::allow(
                "memory:///allowed/",
                FsPermissionSet::ALL,
            ))
            .unwrap();

        let watcher = scoped
            .watch("memory:///allowed/file.txt", WatchOptions::default())
            .expect("watch on non-symlink MemoryFs succeeds");
        assert_eq!(watcher.url().as_str(), "memory:///allowed/file.txt");
        watcher.dispose();
    }

    #[test]
    fn restricted_watch_enforces_resolve_watch_url_for_symlink_capable_non_file_providers() {
        type WatchResolver = Box<dyn Fn(&Url) -> Option<FsResult<Url>> + Send + Sync>;

        struct CustomWatchProvider {
            ops: SupportedOps,
            resolver: Option<WatchResolver>,
        }

        impl FsProvider for CustomWatchProvider {
            fn supported_ops(&self) -> SupportedOps {
                self.ops
            }

            fn watch(&self, _watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
                Ok(Box::new(|| {}))
            }

            fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
                self.resolver.as_ref().and_then(|f| f(url))
            }
        }

        // 1. Custom provider with `realpath: true` and `resolve_watch_url` implemented.
        let fs = Fs::new();
        let _guard = fs
            .mount(
                "custom:",
                Arc::new(CustomWatchProvider {
                    ops: SupportedOps {
                        watch: true,
                        realpath: true,
                        symlink: true,
                        ..SupportedOps::default()
                    },
                    resolver: Some(Box::new(|url| match url.path() {
                        "/allowed/internal_link" => {
                            Some(Ok(Url::parse("custom:///allowed/real.txt").unwrap()))
                        }
                        "/allowed/escape_link" => {
                            Some(Ok(Url::parse("custom:///secret/marker.txt").unwrap()))
                        }
                        "/allowed/error_link" => Some(Err(FsError::new(
                            FsErrorCode::PermissionDenied,
                            Some(url.clone()),
                            "simulated watch resolution error",
                        ))),
                        _ => Some(Ok(url.clone())),
                    })),
                }),
            )
            .unwrap();

        let scoped = fs
            .with_intercept(FsIntercept::allow(
                "custom:///allowed/",
                FsPermissionSet::ALL,
            ))
            .unwrap();

        // Allowed canonical target succeeds and watcher uses the canonical URL.
        let ok_watcher = scoped
            .watch("custom:///allowed/internal_link", WatchOptions::default())
            .expect("allowed canonical watch succeeds");
        assert_eq!(ok_watcher.url().as_str(), "custom:///allowed/real.txt");
        ok_watcher.dispose();

        // Escaping canonical target is denied with InterceptDenied.
        let escape_err = scoped
            .watch("custom:///allowed/escape_link", WatchOptions::default())
            .err()
            .expect("escaping canonical watch must be denied");
        assert_eq!(escape_err.code, FsErrorCode::InterceptDenied);

        // Errors from resolve_watch_url are propagated.
        let resolve_err = scoped
            .watch("custom:///allowed/error_link", WatchOptions::default())
            .err()
            .expect("resolve_watch_url error must propagate");
        assert_eq!(resolve_err.code, FsErrorCode::PermissionDenied);

        // 2. Symlink-capable non-file providers without `resolve_watch_url` fail closed under policy,
        //    while unrestricted views continue to succeed.
        for (scheme, ops) in [
            (
                "realpath-only:",
                SupportedOps {
                    watch: true,
                    realpath: true,
                    ..SupportedOps::default()
                },
            ),
            (
                "symlink-only:",
                SupportedOps {
                    watch: true,
                    symlink: true,
                    ..SupportedOps::default()
                },
            ),
        ] {
            let fs = Fs::new();
            let _guard = fs
                .mount(
                    scheme,
                    Arc::new(CustomWatchProvider {
                        ops,
                        resolver: None,
                    }),
                )
                .unwrap();

            let target_url = format!("{scheme}///allowed/file.txt");
            let unrestricted_watcher = fs
                .watch(target_url.as_str(), WatchOptions::default())
                .expect("unrestricted watch succeeds without resolve_watch_url");
            unrestricted_watcher.dispose();

            let scoped = fs
                .with_intercept(FsIntercept::allow(
                    format!("{scheme}///allowed/"),
                    FsPermissionSet::ALL,
                ))
                .unwrap();
            let denied = scoped
                .watch(target_url.as_str(), WatchOptions::default())
                .err()
                .expect("restricted watch must fail closed when resolve_watch_url returns None");
            assert_eq!(denied.code, FsErrorCode::InterceptDenied);
        }
    }

    #[cfg(all(feature = "local", unix))]
    #[tokio::test]
    async fn append_file_fails_closed_on_symlink_outside_policy() {
        use std::os::unix::fs::symlink;

        let unique = format!(
            "cordis-fs-append-policy-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let raw_root = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(raw_root.join("allowed")).unwrap();
        std::fs::create_dir_all(raw_root.join("secret")).unwrap();
        let root = std::fs::canonicalize(&raw_root).unwrap();
        let allowed_dir = root.join("allowed");
        let secret_file = root.join("secret/marker.txt");
        std::fs::write(&secret_file, "secret").unwrap();
        symlink("../secret/marker.txt", allowed_dir.join("escape.txt")).unwrap();

        let fs = Fs::new();
        let _guard = fs.mount("file:", Arc::new(crate::LocalFs::new())).unwrap();
        let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
        let scoped = fs
            .with_intercept(FsIntercept::allow(
                allowed_url.as_str(),
                FsPermissionSet::ALL,
            ))
            .unwrap();

        let escape_url = Url::from_file_path(allowed_dir.join("escape.txt")).unwrap();
        let err = scoped
            .append_file(escape_url, "pwned", WriteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code, FsErrorCode::InterceptDenied);
        assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), "secret");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn append_file_rejects_provider_without_append_capability() {
        struct NoAppendProvider;

        impl FsProvider for NoAppendProvider {
            fn capabilities(&self) -> crate::provider::Capabilities {
                crate::provider::Capabilities::default()
            }

            fn supported_ops(&self) -> SupportedOps {
                SupportedOps {
                    write: true,
                    ..SupportedOps::default()
                }
            }

            fn write(
                &self,
                _url: Url,
                _body: ByteStream,
                _options: TransferOptions,
            ) -> BoxFuture<'_, FsResult<WriteResult>> {
                Box::pin(async { Ok(WriteResult::default()) })
            }
        }

        let fs = Fs::new();
        let _guard = fs.mount("noappend:", Arc::new(NoAppendProvider)).unwrap();
        let err = fs
            .append_file("noappend:///a.txt", "data", WriteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code, FsErrorCode::NotSupported);
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn glob_rejects_invalid_and_over_budget_patterns() {
        let fs = Fs::new();
        let _guard = fs
            .mount("memory:", Arc::new(crate::MemoryFs::new()))
            .unwrap();

        for bad in [
            "/abs/*.rs".to_owned(),
            "../escape/*.rs".to_owned(),
            "".to_owned(),
            "a".repeat(crate::glob::MAX_PATTERN_BYTES + 1),
            format!("{}a{}", "{".repeat(20), "}".repeat(20)),
        ] {
            let err = fs
                .glob("memory:///ws/", GlobOptions::pattern(bad))
                .err()
                .expect("expected InvalidPath");
            assert_eq!(err.code, FsErrorCode::InvalidPath);
        }
    }

    #[cfg(feature = "memory")]
    #[tokio::test]
    async fn walk_and_glob_lazy_drop_and_prefix_pruning_limit_readdir_calls() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingMemoryProvider {
            inner: crate::MemoryFs,
            readdir_urls: Mutex<Vec<String>>,
            readdir_count: AtomicUsize,
        }

        impl FsProvider for CountingMemoryProvider {
            fn capabilities(&self) -> crate::provider::Capabilities {
                self.inner.capabilities()
            }

            fn supported_ops(&self) -> SupportedOps {
                self.inner.supported_ops()
            }

            fn write(
                &self,
                url: Url,
                body: ByteStream,
                options: TransferOptions,
            ) -> BoxFuture<'_, FsResult<WriteResult>> {
                self.inner.write(url, body, options)
            }

            fn mkdir(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
                self.inner.mkdir(url, recursive)
            }

            fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
                self.inner.stat(url, follow)
            }

            fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<crate::DirEntryStream>> {
                self.readdir_count.fetch_add(1, Ordering::SeqCst);
                self.readdir_urls
                    .lock()
                    .unwrap()
                    .push(url.path().to_owned());
                self.inner.readdir(url)
            }
        }

        let provider = Arc::new(CountingMemoryProvider {
            inner: crate::MemoryFs::new(),
            readdir_urls: Mutex::new(Vec::new()),
            readdir_count: AtomicUsize::new(0),
        });
        let fs = Fs::new();
        let _guard = fs
            .mount("memory:", Arc::clone(&provider) as Arc<dyn FsProvider>)
            .unwrap();

        for path in [
            "memory:///ws/src/a.rs",
            "memory:///ws/src/sub/b.rs",
            "memory:///ws/src/target/out.rs",
            "memory:///ws/lib/c.rs",
            "memory:///ws/other/d/e/f.rs",
        ] {
            let url = Url::parse(path).unwrap();
            if let Some((parent, _, _)) = split_parent_leaf(&url) {
                fs.mkdir(parent, MkdirOptions { recursive: true })
                    .await
                    .unwrap();
            }
            fs.file(url)
                .unwrap()
                .write("x", WriteOptions::default())
                .await
                .unwrap();
        }

        // 1. Prefix pruning + exclude pruning: never lists /ws/, /ws/lib/, /ws/other/, or /ws/src/target/.
        let matched: Vec<String> = fs
            .glob(
                "memory:///ws/",
                GlobOptions::pattern("src/**/*.rs").with_exclude(["**/target/**"]),
            )
            .unwrap()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .map(|r| r.unwrap().relative_path)
            .collect();
        assert_eq!(matched.len(), 2);
        let listed = provider.readdir_urls.lock().unwrap().clone();
        assert!(!listed.iter().any(|p| p == "/ws/"));
        assert!(!listed.iter().any(|p| p.contains("/lib/")));
        assert!(!listed.iter().any(|p| p.contains("/other/")));
        assert!(!listed.iter().any(|p| p.contains("/target/")));

        // 2. Dropping WalkStream after 1 item stops further readdir calls immediately.
        provider.readdir_count.store(0, Ordering::SeqCst);
        {
            let mut stream = fs.walk("memory:///ws/", WalkOptions::default()).unwrap();
            let first = stream.next().await.expect("first item").unwrap();
            assert_eq!(first.depth, 1);
            // Drop stream here before descending into subdirectories.
        }
        assert_eq!(
            provider.readdir_count.load(Ordering::SeqCst),
            1,
            "dropping WalkStream after first root item must not readdir subdirectories"
        );
    }

    #[cfg(all(feature = "local", unix))]
    #[tokio::test]
    async fn walk_fails_closed_on_policy_denied_and_cross_mount_symlink() {
        use std::os::unix::fs::symlink;

        let unique = format!(
            "cordis-fs-walk-policy-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let raw_root = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(raw_root.join("allowed")).unwrap();
        std::fs::create_dir_all(raw_root.join("secret")).unwrap();
        let root = std::fs::canonicalize(&raw_root).unwrap();
        let allowed_dir = root.join("allowed");
        let secret_dir = root.join("secret");
        std::fs::write(secret_dir.join("data.txt"), "secret").unwrap();
        symlink("../secret", allowed_dir.join("escape_dir")).unwrap();

        let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

        // 1. Policy-denied symlink target fails closed with InterceptDenied when follow_symlinks=true.
        let fs = Fs::new();
        let _guard = fs.mount("file:", Arc::new(crate::LocalFs::new())).unwrap();
        let scoped = fs
            .with_intercept(FsIntercept::allow(
                allowed_url.as_str(),
                FsPermissionSet::ALL,
            ))
            .unwrap();
        let items: Vec<_> = scoped
            .walk(
                allowed_url.clone(),
                WalkOptions {
                    follow_symlinks: true,
                    ..WalkOptions::default()
                },
            )
            .unwrap()
            .collect::<Vec<_>>()
            .await;
        assert!(
            items
                .iter()
                .any(|r| matches!(r, Err(e) if e.code == FsErrorCode::InterceptDenied)),
            "expected InterceptDenied on policy-escaping symlink, got {items:?}"
        );

        // 2. Cross-mount symlink target fails closed with InvalidPath when follow_symlinks=true.
        let fs2 = Fs::new();
        let _guard2 = fs2
            .mount(allowed_url.as_str(), Arc::new(crate::LocalFs::new()))
            .unwrap();
        let items2: Vec<_> = fs2
            .walk(
                allowed_url.clone(),
                WalkOptions {
                    follow_symlinks: true,
                    ..WalkOptions::default()
                },
            )
            .unwrap()
            .collect::<Vec<_>>()
            .await;
        assert!(
            items2
                .iter()
                .any(|r| matches!(r, Err(e) if e.code == FsErrorCode::InvalidPath)),
            "expected InvalidPath on cross-mount symlink, got {items2:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(all(feature = "local", unix))]
    #[tokio::test]
    async fn glob_prefix_jump_enforces_symlink_and_mount_boundaries() {
        use std::os::unix::fs::symlink;

        let unique = format!(
            "cordis-fs-glob-prefix-jump-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let raw_root = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(raw_root.join("allowed/real_dir/sub")).unwrap();
        std::fs::create_dir_all(raw_root.join("secret/sub")).unwrap();
        let root = std::fs::canonicalize(&raw_root).unwrap();
        let allowed_dir = root.join("allowed");
        let secret_dir = root.join("secret");

        std::fs::write(allowed_dir.join("real_dir/sub/ok.txt"), "inside").unwrap();
        std::fs::write(secret_dir.join("top.txt"), "secret-top").unwrap();
        std::fs::write(secret_dir.join("sub/leak.txt"), "secret-sub").unwrap();

        symlink("../secret", allowed_dir.join("escape_link")).unwrap();
        symlink("real_dir", allowed_dir.join("internal_link")).unwrap();

        let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

        // Mount scoped directly to allowed_url (no FsIntercept policy).
        let mounted_fs = Fs::new();
        let _mount_guard = mounted_fs
            .mount(allowed_url.as_str(), Arc::new(crate::LocalFs::new()))
            .unwrap();

        // Mount at file: with FsIntercept restricted to allowed_url.
        let policy_base = Fs::new();
        let _file_guard = policy_base
            .mount("file:", Arc::new(crate::LocalFs::new()))
            .unwrap();
        let scoped_fs = policy_base
            .with_intercept(FsIntercept::allow(
                allowed_url.as_str(),
                FsPermissionSet::ALL,
            ))
            .unwrap();

        // 1. Multi-segment external symlink prefix with follow_symlinks=false must not leak
        //    either without FsIntercept or with FsIntercept.
        for (label, fs_inst) in [
            ("without intercept", &mounted_fs),
            ("with intercept", &scoped_fs),
        ] {
            let items: Vec<_> = fs_inst
                .glob(
                    allowed_url.clone(),
                    GlobOptions {
                        follow_symlinks: false,
                        ..GlobOptions::pattern("escape_link/sub/*.txt")
                    },
                )
                .unwrap()
                .collect::<Vec<_>>()
                .await;
            assert!(
                items.is_empty(),
                "expected empty result for escape_link/sub/*.txt ({label}), got {items:?}"
            );
        }

        // 2. Multi-segment internal symlink prefix with follow_symlinks=false must not traverse
        //    the intermediate symlink either without FsIntercept or with FsIntercept.
        for (label, fs_inst) in [
            ("without intercept", &mounted_fs),
            ("with intercept", &scoped_fs),
        ] {
            let items: Vec<_> = fs_inst
                .glob(
                    allowed_url.clone(),
                    GlobOptions {
                        follow_symlinks: false,
                        ..GlobOptions::pattern("internal_link/sub/*.txt")
                    },
                )
                .unwrap()
                .collect::<Vec<_>>()
                .await;
            assert!(
                items.is_empty(),
                "expected empty result for internal_link/sub/*.txt ({label}), got {items:?}"
            );
        }

        // 3. Single-segment external symlink prefix with follow_symlinks=true must enforce
        //    mount boundary even without FsIntercept (InvalidPath) and policy with FsIntercept (InterceptDenied).
        let items_mount_escape: Vec<_> = mounted_fs
            .glob(
                allowed_url.clone(),
                GlobOptions {
                    follow_symlinks: true,
                    ..GlobOptions::pattern("escape_link/*.txt")
                },
            )
            .unwrap()
            .collect::<Vec<_>>()
            .await;
        assert!(
            items_mount_escape
                .iter()
                .any(|r| matches!(r, Err(e) if e.code == FsErrorCode::InvalidPath)),
            "expected InvalidPath on cross-mount symlink prefix jump without intercept, got {items_mount_escape:?}"
        );

        let items_policy_escape: Vec<_> = scoped_fs
            .glob(
                allowed_url.clone(),
                GlobOptions {
                    follow_symlinks: true,
                    ..GlobOptions::pattern("escape_link/*.txt")
                },
            )
            .unwrap()
            .collect::<Vec<_>>()
            .await;
        assert!(
            items_policy_escape
                .iter()
                .any(|r| matches!(r, Err(e) if e.code == FsErrorCode::InterceptDenied)),
            "expected InterceptDenied on policy-escaping symlink prefix jump, got {items_policy_escape:?}"
        );

        // 4. Valid internal static multi-segment prefix continues to match expected files.
        for follow in [false, true] {
            for (label, fs_inst) in [
                ("without intercept", &mounted_fs),
                ("with intercept", &scoped_fs),
            ] {
                let entries: Vec<_> = fs_inst
                    .glob(
                        allowed_url.clone(),
                        GlobOptions {
                            follow_symlinks: follow,
                            ..GlobOptions::pattern("real_dir/sub/*.txt")
                        },
                    )
                    .unwrap()
                    .collect::<Vec<_>>()
                    .await
                    .into_iter()
                    .map(|r| r.expect("valid static prefix should succeed").relative_path)
                    .collect();
                assert_eq!(
                    entries,
                    vec!["real_dir/sub/ok.txt"],
                    "expected match for real_dir/sub/*.txt (follow={follow}, {label})"
                );
            }
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}

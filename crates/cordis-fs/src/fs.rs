//! Virtual filesystem routing service, mount table, staged write pipeline, and copy orchestration.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context as TaskContext, Poll, Waker};

use cordis_core::{Scoped, Service, sleep_ms};
use futures_util::{StreamExt, stream};
use url::Url;

use crate::entry::{
    AccessMode, CopyOptions, EntryType, MkdirOptions, ReadOptions, RemoveOptions,
    ResolveAndStatResult, StatOptions, Stats, TransferOptions, VersionedText, WriteOptions,
    WriteResult,
};
use crate::error::{FsError, FsErrorCode, FsResult};
use crate::intercept::{FsIntercept, FsPermissionSet, FsPolicy};
use crate::path::{
    PathInput, assert_location, is_hierarchical, is_scheme_only as is_scheme_prefix, resolve_path,
};
use crate::provider::{
    BoxFuture, ByteStream, FsProvider, RangeCapability, ReadResult, SupportedOps, bytes_stream,
    collect_stream, empty_stream,
};
use crate::ref_::{DirEntryRef, DirRef, EntryRef, FileRef, WriteSource};
use crate::slice::{SliceRange, resolve_slices, slice_stream};
use crate::version::match_version;
use crate::walk::{GlobOptions, WalkOptions, WalkStream, start_glob, start_walk};
use crate::watcher::{WatchOptions, Watcher};
use crate::write::{Attempts, create_temporary, file_target, reserve_file};

/// Maximum number of concurrent child operations during a recursive directory copy.
#[doc(hidden)]
pub const COPY_DIRECTORY_CONCURRENCY: usize = 16;

/// Maximum directory nesting depth allowed during a recursive copy.
#[doc(hidden)]
pub const MAX_COPY_DEPTH: usize = 64;

const MAX_POLICY_SYMLINK_DEPTH: usize = 40;
const MKDTEMP_MAX_ATTEMPTS: usize = 16;
const RENAME_RETRIES: usize = 10;
const RENAME_BACKOFF_MS: u64 = 20;

// --- Policy & local confinement helpers ---

/// Confinement root paths propagated from [`FsPolicy`] into [`crate::LocalFs`] operations.
#[derive(Clone, Debug, Default)]
pub(crate) struct LocalConfinement {
    pub(crate) primary: Option<PathBuf>,
    pub(crate) copy_src: Option<PathBuf>,
}

impl LocalConfinement {
    fn single(primary: Option<PathBuf>) -> Self {
        Self {
            primary,
            copy_src: None,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
tokio::task_local! {
    static LOCAL_CONFINEMENT: LocalConfinement;
}

#[cfg(not(target_arch = "wasm32"))]
async fn with_local_confinement<F: Future>(confinement: LocalConfinement, fut: F) -> F::Output {
    if confinement.primary.is_none() && confinement.copy_src.is_none() {
        fut.await
    } else {
        LOCAL_CONFINEMENT.scope(confinement, fut).await
    }
}

#[cfg(target_arch = "wasm32")]
async fn with_local_confinement<F: Future>(confinement: LocalConfinement, fut: F) -> F::Output {
    let _ = (confinement.primary, confinement.copy_src);
    fut.await
}

#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
pub(crate) fn current_local_confinement() -> LocalConfinement {
    LOCAL_CONFINEMENT.try_with(Clone::clone).unwrap_or_default()
}

#[cfg(not(target_arch = "wasm32"))]
fn policy_confinement_root(
    policy: Option<&FsPolicy>,
    url: &Url,
    required: FsPermissionSet,
) -> Option<PathBuf> {
    policy?.confinement_root(url, required)?.to_file_path().ok()
}

#[cfg(target_arch = "wasm32")]
fn policy_confinement_root(
    _policy: Option<&FsPolicy>,
    _url: &Url,
    _required: FsPermissionSet,
) -> Option<PathBuf> {
    None
}

pub(crate) fn is_root_path(url: &Url) -> bool {
    let path = url.path();
    if path.is_empty() || path == "/" {
        return true;
    }
    let b = path.as_bytes();
    url.scheme() == "file"
        && b[0] == b'/'
        && b.len() >= 3
        && b[1].is_ascii_alphabetic()
        && b[2] == b':'
        && (b.len() == 3 || (b.len() == 4 && b[3] == b'/'))
}

/// Split a hierarchical URL into `(parent_dir_url, raw_percent_encoded_leaf, trailing_slash)`.
/// Returns `None` for non-hierarchical URLs or root paths.
#[doc(hidden)]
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
                if ops.readlink
                    && let Ok(link) = provider.readlink(current.clone()).await
                {
                    if symlink_hops >= MAX_POLICY_SYMLINK_DEPTH {
                        return Err(FsError::invalid_path(
                            Some(url.clone()),
                            format!("too many symbolic links while resolving {url}"),
                        ));
                    }
                    symlink_hops += 1;
                    let Some((parent, _, _)) = split_parent_leaf(&current) else {
                        return Err(err);
                    };
                    let mut next = resolve_path(link.target, Some(&parent))?;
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
#[doc(hidden)]
pub fn canonicalize_local_watch_url(url: &Url) -> FsResult<Url> {
    use std::ffi::OsString;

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
                        return Err(FsError::invalid_path(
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
        FsError::invalid_path(
            Some(url.clone()),
            format!("failed to convert canonical path for {url}"),
        )
    })?;
    Ok(preserve_trailing_slash(canonical_url, url))
}

// --- Mount table & RAII guard ---

fn normalize_prefix(prefix: &str) -> FsResult<String> {
    if prefix.is_empty() {
        return Ok(String::new());
    }
    if is_scheme_prefix(prefix) {
        return Ok(prefix.to_ascii_lowercase());
    }
    let url = Url::parse(prefix).map_err(|err| {
        FsError::invalid_path(None, format!("invalid mount prefix {prefix:?}")).with_cause(err)
    })?;
    assert_location(&url)?;
    let href = url.as_str();
    Ok(if href.ends_with('/') {
        href.to_owned()
    } else {
        format!("{href}/")
    })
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
        self.mount
            .as_ref()
            .or_else(|| self.children.values().find_map(Self::first_mount))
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
        self.catch_all
            .as_ref()
            .or_else(|| self.schemes.values().next())
            .or_else(|| {
                self.url_tries
                    .values()
                    .find_map(PrefixTrieNode::first_mount)
            })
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
            if let Some(existing) = self
                .catch_all
                .as_ref()
                .or_else(|| self.schemes.get(scheme))
                .or_else(|| self.url_tries.get(scheme).and_then(|t| t.first_mount()))
            {
                return Err(existing.prefix.clone());
            }
            self.schemes.insert(scheme.to_owned(), mount);
            return Ok(());
        }

        let scheme = mount.prefix.split(':').next().unwrap_or("");
        if let Some(existing) = self.catch_all.as_ref().or_else(|| self.schemes.get(scheme)) {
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
        } else if let Some(scheme) = prefix.strip_suffix(':') {
            self.schemes.remove(scheme);
        } else {
            let scheme = prefix.split(':').next().unwrap_or("");
            let body = prefix.strip_suffix('/').unwrap_or(prefix);
            if let Some(root) = self.url_tries.get_mut(scheme) {
                root.remove_segments(body.split('/'));
                if root.is_empty() {
                    self.url_tries.remove(scheme);
                }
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

// --- O(1) FIFO copy concurrency limiter ---

struct WaiterNode {
    id: u64,
    waker: Waker,
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Default)]
struct WaiterSlab {
    nodes: Vec<Option<WaiterNode>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl WaiterSlab {
    fn push_back(&mut self, id: u64, waker: Waker) -> usize {
        let prev = self.tail;
        let node = WaiterNode {
            id,
            waker,
            prev,
            next: None,
        };
        let slot = if let Some(slot) = self.free.pop() {
            self.nodes[slot] = Some(node);
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(node));
            slot
        };
        if let Some(old_tail) = prev {
            if let Some(tail_node) = self.nodes[old_tail].as_mut() {
                tail_node.next = Some(slot);
            }
        } else {
            self.head = Some(slot);
        }
        self.tail = Some(slot);
        slot
    }

    fn pop_front(&mut self) -> Option<Waker> {
        let slot = self.head?;
        let node = self.nodes[slot].take()?;
        self.head = node.next;
        if let Some(next_slot) = node.next {
            if let Some(next_node) = self.nodes[next_slot].as_mut() {
                next_node.prev = None;
            }
        } else {
            self.tail = None;
        }
        self.free.push(slot);
        Some(node.waker)
    }

    fn update_waker_if_matches(&mut self, slot: usize, id: u64, waker: &Waker) -> bool {
        if let Some(Some(node)) = self.nodes.get_mut(slot)
            && node.id == id
        {
            node.waker.clone_from(waker);
            return true;
        }
        false
    }

    fn remove_if_matches(&mut self, slot: usize, id: u64) -> bool {
        if !self
            .nodes
            .get(slot)
            .and_then(Option::as_ref)
            .is_some_and(|n| n.id == id)
        {
            return false;
        }
        let Some(node) = self.nodes[slot].take() else {
            return false;
        };
        if let Some(prev) = node.prev {
            if let Some(n) = self.nodes[prev].as_mut() {
                n.next = node.next;
            }
        } else {
            self.head = node.next;
        }
        if let Some(next) = node.next {
            if let Some(n) = self.nodes[next].as_mut() {
                n.prev = node.prev;
            }
        } else {
            self.tail = node.prev;
        }
        self.free.push(slot);
        true
    }
}

struct CopyLimiterState {
    available: usize,
    next_id: u64,
    waiters: WaiterSlab,
}

#[doc(hidden)]
pub struct CopyLimiter {
    state: Mutex<CopyLimiterState>,
}

impl CopyLimiter {
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(CopyLimiterState {
                available: limit,
                next_id: 0,
                waiters: WaiterSlab::default(),
            }),
        })
    }

    pub fn acquire(self: &Arc<Self>) -> CopyAcquireFuture {
        CopyAcquireFuture {
            limiter: Arc::clone(self),
            waiter: None,
            acquired: false,
        }
    }

    #[doc(hidden)]
    pub fn waiter_slab_slots(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .waiters
            .nodes
            .len()
    }
}

#[doc(hidden)]
pub struct CopyPermit {
    limiter: Arc<CopyLimiter>,
}

impl Drop for CopyPermit {
    fn drop(&mut self) {
        let waker = {
            let mut state = self.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
            state.available += 1;
            state.waiters.pop_front()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

#[doc(hidden)]
pub struct CopyAcquireFuture {
    limiter: Arc<CopyLimiter>,
    waiter: Option<(usize, u64)>,
    acquired: bool,
}

impl Future for CopyAcquireFuture {
    type Output = CopyPermit;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut state = this.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.available > 0 {
            if let Some((slot, id)) = this.waiter.take() {
                state.waiters.remove_if_matches(slot, id);
            }
            state.available -= 1;
            this.acquired = true;
            return Poll::Ready(CopyPermit {
                limiter: Arc::clone(&this.limiter),
            });
        }
        match this.waiter {
            Some((slot, id)) => {
                if !state.waiters.update_waker_if_matches(slot, id, cx.waker()) {
                    let new_slot = state.waiters.push_back(id, cx.waker().clone());
                    this.waiter = Some((new_slot, id));
                }
            }
            None => {
                let id = state.next_id;
                state.next_id = state.next_id.wrapping_add(1);
                let slot = state.waiters.push_back(id, cx.waker().clone());
                this.waiter = Some((slot, id));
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
        let Some((slot, id)) = self.waiter.take() else {
            return;
        };
        let waker = {
            let mut state = self.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.waiters.remove_if_matches(slot, id) {
                None
            } else if state.available > 0 {
                state.waiters.pop_front()
            } else {
                None
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

// --- Fs service core ---

struct WatchEntry {
    watcher: Weak<Watcher>,
    mount_id: Option<u64>,
}

struct FsState {
    next_mount_id: u64,
    next_watcher_id: u64,
    mounts: MountTable,
    watchers: HashMap<u64, WatchEntry>,
}

struct FsInner {
    base_url: Option<Url>,
    state: RwLock<FsState>,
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
        values
            .iter()
            .fold(FsIntercept::default(), |acc, layer| acc.intersect(layer))
    }
}

fn normalize_base_url(mut url: Url) -> FsResult<Url> {
    if !is_hierarchical(&url) {
        return Err(FsError::invalid_path(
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

fn has_versioned_stat(provider: &dyn FsProvider) -> bool {
    provider.capabilities().conditional.stat && provider.supported_ops().stat
}

pub(crate) fn decode_utf8_strip_bom(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(mut text) => {
            if text.starts_with('\u{FEFF}') {
                text.drain(..'\u{FEFF}'.len_utf8());
            }
            text
        }
        Err(err) => {
            let text = String::from_utf8_lossy(err.as_bytes());
            text.strip_prefix('\u{FEFF}').unwrap_or(&text).to_owned()
        }
    }
}

#[derive(Clone, Default)]
struct CopyAncestors {
    inodes: HashSet<(u64, u64)>,
    urls: HashSet<Url>,
}

impl CopyAncestors {
    fn insert_url(&mut self, mut url: Url) -> bool {
        url.set_query(None);
        url.set_fragment(None);
        if is_hierarchical(&url) && !url.path().ends_with('/') {
            let mut path = url.path().to_owned();
            path.push('/');
            url.set_path(&path);
        }
        self.urls.insert(url)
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
    let (prefix, key) = (to_key(base), to_key(url));
    key == prefix
        || (key.len() > prefix.len()
            && key.starts_with(prefix)
            && key.as_bytes()[prefix.len()] == b'/')
}

async fn primed(mut source: ByteStream) -> FsResult<ByteStream> {
    match source.next().await {
        None => Ok(empty_stream()),
        Some(Err(err)) => Err(err),
        Some(Ok(first)) => Ok(Box::pin(
            stream::once(async move { Ok(first) }).chain(source),
        )),
    }
}

impl Fs {
    fn new_with_base(base_url: Option<Url>) -> Self {
        Self {
            inner: Arc::new(FsInner {
                base_url,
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

    /// Create a new [`Fs`] service with no base URL.
    pub fn new() -> Self {
        Self::new_with_base(None)
    }

    /// Create a new [`Fs`] service with a default directory base URL.
    pub fn with_base_url(base: impl Into<PathInput>) -> FsResult<Self> {
        Ok(Self::new_with_base(Some(normalize_base_url(
            resolve_path(base, None)?,
        )?)))
    }

    /// Return the configured base URL, if any.
    pub fn base_url(&self) -> Option<&Url> {
        self.base_url.as_ref().or(self.inner.base_url.as_ref())
    }

    /// Return the active compiled intercept policy for this view, if restricted.
    pub fn policy(&self) -> Option<&FsPolicy> {
        self.policy.as_deref()
    }

    /// Derive a narrowed [`Fs`] view sharing mounts and watchers with `self`.
    pub fn with_intercept(&self, intercept: FsIntercept) -> FsResult<Fs> {
        let base_url = match intercept.base_url() {
            Some(url) => Some(normalize_base_url(url.clone())?),
            None => self.base_url.clone(),
        };
        let merged = match &self.policy {
            Some(existing) => existing.intercept().intersect(&intercept),
            None => intercept,
        };
        let policy = (!merged.is_unrestricted())
            .then(|| FsPolicy::compile(merged).map(Arc::new))
            .transpose()?;
        Ok(Self {
            inner: Arc::clone(&self.inner),
            base_url,
            policy,
        })
    }

    /// Derive a scoped [`Fs`] view from a [`Scoped<Fs>`] handle.
    pub fn from_scoped(scoped: &Scoped<Fs>) -> FsResult<Fs> {
        scoped.inner().with_intercept(scoped.resolve_intercept())
    }

    /// Mount `provider` at `prefix`. Overlapping mounts return [`FsErrorCode::AlreadyExists`].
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
        self.inner
            .state
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .mounts
            .remove(prefix);
        self.reroute_watchers();
    }

    pub(crate) fn match_mount(&self, url: &Url) -> Option<Mount> {
        self.inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .mounts
            .match_url(url)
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

    async fn prepare_op(
        &self,
        url: &Url,
        required: FsPermissionSet,
        op: FsOp,
        op_name: &str,
        follow_leaf: bool,
    ) -> FsResult<(Mount, Url)> {
        self.check_policy(url, required, op_name)?;
        let mount = self.route(url)?;
        mount.require_op(op, url)?;
        let canonical = self
            .resolve_policy_url(&mount, url, required, op_name, follow_leaf)
            .await?;
        Ok((mount, canonical))
    }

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
        let parent_dir = split_parent_leaf(canonical_link_url)
            .map(|(p, _, _)| p)
            .unwrap_or_else(|| canonical_link_url.clone());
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
        Ok(EntryRef {
            fs: self.clone(),
            url: self.resolve(path)?,
        })
    }

    /// Create a [`FileRef`] for `path`.
    pub fn file(&self, path: impl Into<PathInput>) -> FsResult<FileRef> {
        Ok(FileRef::new(self.clone(), self.resolve(path)?, None))
    }

    /// Create a [`DirRef`] for `path`.
    pub fn dir(&self, path: impl Into<PathInput>) -> FsResult<DirRef> {
        DirRef::new(self.clone(), self.resolve(path)?)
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

    // --- File & directory operations ---

    /// Read a file as raw bytes.
    pub async fn read_bytes(
        &self,
        path: impl Into<PathInput>,
        if_match: Option<String>,
    ) -> FsResult<Vec<u8>> {
        self.file(path)?.bytes(if_match).await
    }

    /// Read a file as UTF-8 text (stripping a leading UTF-8 BOM if present).
    pub async fn read_text(
        &self,
        path: impl Into<PathInput>,
        if_match: Option<String>,
    ) -> FsResult<String> {
        self.file(path)?.text(if_match).await
    }

    /// Replace or create the content of a file.
    pub async fn write_file(
        &self,
        path: impl Into<PathInput>,
        data: impl Into<WriteSource>,
        options: WriteOptions,
    ) -> FsResult<WriteResult> {
        self.file(path)?.write(data, options).await
    }

    /// Replace or create a file with UTF-8 text content.
    pub async fn write_text(
        &self,
        path: impl Into<PathInput>,
        text: impl Into<String>,
        options: WriteOptions,
    ) -> FsResult<WriteResult> {
        self.file(path)?.write(text.into(), options).await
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

    /// Read a file as UTF-8 text along with the version reported by the provider, if any.
    pub async fn read_text_with_version(
        &self,
        path: impl Into<PathInput>,
        if_match: Option<String>,
    ) -> FsResult<VersionedText> {
        let url = self.resolve(path)?;
        self.read_text_with_version_url(&url, &[], if_match).await
    }

    /// Returns `true` if the provider mounted for `path` declares conditional `stat` support.
    pub fn supports_versioned_stat(&self, path: impl Into<PathInput>) -> FsResult<bool> {
        let url = self.resolve(path)?;
        Ok(has_versioned_stat(self.route(&url)?.provider.as_ref()))
    }

    pub(crate) async fn read_text_with_version_url(
        &self,
        url: &Url,
        slices: &[SliceRange],
        if_match: Option<String>,
    ) -> FsResult<VersionedText> {
        let result = self.open_read(url, slices, if_match)?.await?;
        let bytes = collect_stream(result.stream).await?;
        Ok(VersionedText {
            text: decode_utf8_strip_bom(bytes),
            version: result.version,
        })
    }

    fn open_read(
        &self,
        url: &Url,
        slices: &[SliceRange],
        if_match: Option<String>,
    ) -> FsResult<impl Future<Output = FsResult<ReadResult>> + Send + 'static> {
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
        Ok(async move {
            let provider = mount.provider.as_ref();
            let prefix = mount.prefix.as_str();

            let url = if let Some(ref policy) = policy
                && ops.realpath
            {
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
            };

            let read_root = policy_confinement_root(policy.as_deref(), &url, FsPermissionSet::READ);

            let check_stat = || async {
                let stats = provider.stat(url.clone(), true).await?;
                if let Some(ref expected) = if_match {
                    match_version(&url, Some(&stats), expected, prefix)?;
                }
                Ok::<Stats, FsError>(stats)
            };

            let do_read = |mut options: ReadOptions, rest: Vec<SliceRange>| {
                let (url, if_match, read_root) = (url.clone(), if_match.clone(), read_root.clone());
                async move {
                    if native {
                        options.if_match = if_match;
                    }
                    let result = with_local_confinement(
                        LocalConfinement::single(read_root),
                        provider.read(url, options),
                    )
                    .await?;
                    let stream = rest.into_iter().fold(result.stream, slice_stream);
                    Ok::<ReadResult, FsError>(ReadResult {
                        stream,
                        version: result.version,
                    })
                }
            };

            let precheck = if_match.is_some() && !native;
            if caps.range.is_none() || slices.is_empty() {
                if precheck {
                    check_stat().await?;
                }
                return do_read(ReadOptions::default(), slices).await;
            }

            let (first, rest) = (slices[0], slices[1..].to_vec());
            let can_read_first = caps.range == Some(RangeCapability::Signed)
                || (first.start.unwrap_or(0) >= 0 && first.end.unwrap_or(0) >= 0);

            if can_read_first && rest.is_empty() {
                if precheck {
                    check_stat().await?;
                }
                return do_read(first.into_read_options(), Vec::new()).await;
            }

            let file_size = |s: &Stats| (s.entry_type == EntryType::File).then_some(s.size);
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
                return do_read(
                    resolve_slices(&slices, size).into_read_options(),
                    Vec::new(),
                )
                .await;
            }
            if can_read_first {
                do_read(first.into_read_options(), rest).await
            } else {
                do_read(ReadOptions::default(), slices).await
            }
        })
    }

    pub(crate) fn read_stream(
        &self,
        url: &Url,
        slices: &[SliceRange],
        if_match: Option<String>,
    ) -> FsResult<ByteStream> {
        let open_fut = self.open_read(url, slices, if_match)?;
        Ok(Box::pin(stream::once(open_fut).flat_map(|res| match res {
            Ok(read) => read.stream,
            Err(err) => Box::pin(stream::once(async move { Err(err) })),
        })))
    }

    /// Check whether `mode` access is permitted on `path`.
    pub async fn access(&self, path: impl Into<PathInput>, mode: AccessMode) -> FsResult<()> {
        let url = self.resolve(path)?;
        let required = match mode {
            AccessMode::Exists | AccessMode::Read | AccessMode::Execute => FsPermissionSet::READ,
            AccessMode::Write => FsPermissionSet::WRITE,
        };
        let (mount, canonical) = self
            .prepare_op(&url, required, FsOp::Access, "access", true)
            .await?;
        mount.provider.access(canonical, mode).await
    }

    /// Update permission bits (lower 12 bits of POSIX mode) for `path`.
    pub async fn set_permissions(&self, path: impl Into<PathInput>, mode: u32) -> FsResult<()> {
        let url = self.resolve(path)?;
        let (mount, canonical) = self
            .prepare_op(
                &url,
                FsPermissionSet::WRITE,
                FsOp::SetPermissions,
                "set_permissions",
                true,
            )
            .await?;
        mount.provider.set_permissions(canonical, mode).await
    }

    /// Update access and/or modification timestamps (in milliseconds since Unix epoch) for `path`.
    pub async fn set_times(
        &self,
        path: impl Into<PathInput>,
        atime_ms: Option<i64>,
        mtime_ms: Option<i64>,
    ) -> FsResult<()> {
        let url = self.resolve(path)?;
        let (mount, canonical) = self
            .prepare_op(
                &url,
                FsPermissionSet::WRITE,
                FsOp::SetTimes,
                "set_times",
                true,
            )
            .await?;
        let confinement = LocalConfinement::single(policy_confinement_root(
            self.policy.as_deref(),
            &canonical,
            FsPermissionSet::WRITE,
        ));
        with_local_confinement(
            confinement,
            mount.provider.set_times(canonical, atime_ms, mtime_ms),
        )
        .await
    }

    /// Truncate or zero-extend a regular file to `size` bytes.
    pub async fn set_len(&self, path: impl Into<PathInput>, size: u64) -> FsResult<()> {
        let url = self.resolve(path)?;
        let (mount, canonical) = self
            .prepare_op(&url, FsPermissionSet::WRITE, FsOp::SetLen, "set_len", true)
            .await?;
        let confinement = LocalConfinement::single(policy_confinement_root(
            self.policy.as_deref(),
            &canonical,
            FsPermissionSet::WRITE,
        ));
        with_local_confinement(confinement, mount.provider.set_len(canonical, size)).await
    }

    /// Rename an entry within the same mount.
    pub async fn rename(
        &self,
        src: impl Into<PathInput>,
        dest: impl Into<PathInput>,
    ) -> FsResult<()> {
        let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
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
        let (mount, canonical) = self
            .prepare_op(&url, FsPermissionSet::WRITE, FsOp::Remove, "remove", false)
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
        let follow_leaf = options.follow
            || (is_hierarchical(&url) && !is_root_path(&url) && url.path().ends_with('/'));
        let (mount, canonical) = self
            .prepare_op(&url, FsPermissionSet::READ, FsOp::Stat, "stat", follow_leaf)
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
        let (mount, canonical) = self
            .prepare_op(url, FsPermissionSet::READ, FsOp::Readdir, "readdir", true)
            .await?;
        let mut stream = mount.provider.readdir(canonical).await?;
        let mut out = Vec::new();
        while let Some(item) = stream.next().await {
            let entry = item?;
            let location = resolve_path(vec![entry.name], Some(url))?;
            out.push(match entry.entry_type {
                EntryType::File => DirEntryRef::File(FileRef::new(self.clone(), location, None)),
                EntryType::Directory => {
                    DirEntryRef::Directory(DirRef::new(self.clone(), location)?)
                }
                entry_type => DirEntryRef::Other {
                    entry: EntryRef {
                        fs: self.clone(),
                        url: location,
                    },
                    entry_type,
                },
            });
        }
        Ok(out)
    }

    /// Create a directory (and optionally missing parents with `recursive: true`).
    pub async fn mkdir(&self, path: impl Into<PathInput>, options: MkdirOptions) -> FsResult<()> {
        let url = self.resolve(path)?;
        let (mount, canonical) = self
            .prepare_op(&url, FsPermissionSet::WRITE, FsOp::Mkdir, "mkdir", true)
            .await?;
        mount.provider.mkdir(canonical, options.recursive).await
    }

    /// Create a unique temporary directory with a random 12-hex-digit suffix appended to `prefix`.
    pub async fn mkdtemp(&self, prefix: impl Into<PathInput>) -> FsResult<Url> {
        let base = self.resolve(prefix)?;
        if !is_hierarchical(&base) {
            return Err(FsError::invalid_path(
                Some(base.clone()),
                format!("expected a location with a hierarchical path, got {base}"),
            ));
        }
        let base_path = base.path();
        let mut path_buf = String::with_capacity(base_path.len() + 13);
        for attempt in 0..MKDTEMP_MAX_ATTEMPTS {
            path_buf.clear();
            path_buf.push_str(base_path);
            if path_buf.is_empty() {
                path_buf.push('/');
            }
            let _ = write!(&mut path_buf, "{:012x}", crate::write::random_u48());
            let mut candidate = base.clone();
            candidate.set_path(&path_buf);
            match self
                .mkdir(candidate.clone(), MkdirOptions { recursive: false })
                .await
            {
                Ok(()) => return Ok(candidate),
                Err(err)
                    if err.code == FsErrorCode::AlreadyExists
                        && attempt + 1 < MKDTEMP_MAX_ATTEMPTS => {}
                Err(err) => return Err(err),
            }
        }
        unreachable!("mkdtemp loop always returns on success or final error")
    }

    /// Create a symbolic link at `path` storing `target` as given.
    pub async fn symlink(
        &self,
        target: impl Into<String>,
        path: impl Into<PathInput>,
    ) -> FsResult<()> {
        let target = target.into();
        let url = self.resolve(path)?;
        let (mount, canonical) = self
            .prepare_op(
                &url,
                FsPermissionSet::WRITE,
                FsOp::Symlink,
                "symlink",
                false,
            )
            .await?;
        self.validate_symlink_target(&mount, &canonical, &target, "symlink")
            .await?;
        mount.provider.symlink(target, canonical).await
    }

    /// Read the stored target of a symbolic link.
    pub async fn readlink(&self, path: impl Into<PathInput>) -> FsResult<String> {
        let url = self.resolve(path)?;
        let (mount, canonical) = self
            .prepare_op(
                &url,
                FsPermissionSet::READ,
                FsOp::Readlink,
                "readlink",
                false,
            )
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

    /// Resolve symbolic links in `path` and report metadata for the resolved entry in a single call.
    pub async fn resolve_and_stat(
        &self,
        path: impl Into<PathInput>,
        options: StatOptions,
    ) -> FsResult<ResolveAndStatResult> {
        let url = self.resolve(path)?;
        let follow_leaf = options.follow
            || (is_hierarchical(&url) && !is_root_path(&url) && url.path().ends_with('/'));
        let (mount, canonical) = self
            .prepare_op(
                &url,
                FsPermissionSet::READ,
                FsOp::Stat,
                "resolve_and_stat",
                follow_leaf,
            )
            .await?;
        let result = match mount
            .provider
            .resolve_and_stat(canonical, follow_leaf)
            .await
        {
            Ok(result) => result,
            Err(err) => {
                if let (Some(policy), Some(err_url)) = (&self.policy, &err.url)
                    && !policy.permits(err_url, FsPermissionSet::READ)
                {
                    return Err(FsError::intercept_denied(
                        Some(url.clone()),
                        format!("intercept policy denied resolve_and_stat() for {url}"),
                    ));
                }
                return Err(err);
            }
        };
        self.check_policy(&result.url, FsPermissionSet::READ, "resolve_and_stat")?;
        Ok(result)
    }

    async fn stat_if_exists(&self, url: &Url, follow: bool) -> FsResult<Option<Stats>> {
        match self.stat(url.clone(), StatOptions { follow }).await {
            Ok(stats) => Ok(Some(stats)),
            Err(err) if err.code == FsErrorCode::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    // --- Write pipeline ---

    pub(crate) async fn write_source(
        &self,
        url: &Url,
        source: WriteSource,
        options: WriteOptions,
    ) -> FsResult<WriteResult> {
        self.check_policy(url, FsPermissionSet::WRITE, "write")?;
        if options.exclusive && options.if_match.is_some() {
            return Err(FsError::invalid_path(
                Some(url.clone()),
                "cannot combine `exclusive` with `ifMatch`",
            ));
        }
        if options.atomic && options.append {
            return Err(FsError::invalid_path(
                Some(url.clone()),
                "cannot combine `atomic` with `append`",
            ));
        }
        let mount = self.route(url)?;
        mount.require_op(FsOp::Write, url)?;

        match source {
            WriteSource::Bytes(bytes)
                if options.atomic && !mount.provider.capabilities().atomic =>
            {
                let bytes = Arc::new(bytes);
                self.write_file_pipeline(mount, url, &options, true, move |dm, dest, opts| {
                    let bytes = Arc::clone(&bytes);
                    Box::pin(async move {
                        dm.require_op(FsOp::Write, &dest)?;
                        dm.provider
                            .write(dest, bytes_stream((*bytes).clone()), opts)
                            .await
                    })
                })
                .await
            }
            source => {
                let stream = match source {
                    WriteSource::Bytes(b) => bytes_stream(b),
                    WriteSource::Stream(s) => s,
                };
                let cell = Arc::new(Mutex::new(Some(stream)));
                self.write_file_pipeline(mount, url, &options, false, move |dm, dest, opts| {
                    let cell = Arc::clone(&cell);
                    Box::pin(async move {
                        dm.require_op(FsOp::Write, &dest)?;
                        let body = cell
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take()
                            .unwrap_or_else(empty_stream);
                        dm.provider.write(dest, body, opts).await
                    })
                })
                .await
            }
        }
    }

    async fn write_file_pipeline<F>(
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
            if_match: native.then(|| options.if_match.clone()).flatten(),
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
            let confinement = LocalConfinement::single(policy_confinement_root(
                self.policy.as_deref(),
                &canonical_url,
                FsPermissionSet::WRITE,
            ));
            return with_local_confinement(
                confinement,
                transfer(mount.clone(), canonical_url, forwarded),
            )
            .await;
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

        let (dest, stats) = (target.url, target.stats);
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

        let dest_root =
            policy_confinement_root(self.policy.as_deref(), &dest, FsPermissionSet::WRITE);
        if !staged {
            return with_local_confinement(
                LocalConfinement::single(dest_root),
                transfer(mount.clone(), dest, forwarded),
            )
            .await;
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

        let final_mode = options.mode.or_else(|| stats.as_ref().and_then(|s| s.mode));
        let temporary = if retryable {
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
                    let confinement = LocalConfinement::single(
                        policy_confinement_root(
                            self.policy.as_deref(),
                            &candidate,
                            FsPermissionSet::WRITE,
                        )
                        .or_else(|| dest_root.clone()),
                    );
                    let fut = transfer(mount.clone(), candidate, opts);
                    async move {
                        with_local_confinement(confinement, fut).await?;
                        Ok(())
                    }
                },
                &mut attempts,
            )
            .await?
        } else {
            mount.require_op(FsOp::Write, &dest)?;
            let staging_root = split_parent_leaf(&dest)
                .and_then(|(parent, _, _)| {
                    policy_confinement_root(self.policy.as_deref(), &parent, FsPermissionSet::WRITE)
                })
                .or_else(|| dest_root.clone());
            let reservation = with_local_confinement(
                LocalConfinement::single(staging_root),
                reserve_file(&dest, provider, &owns, final_mode),
            )
            .await?;
            if let Some(mode) = reservation.mode {
                forwarded.mode = Some(mode);
            }
            reservation.url
        };

        let commit_result: FsResult<WriteResult> = async {
            if !retryable {
                let confinement = LocalConfinement::single(
                    policy_confinement_root(
                        self.policy.as_deref(),
                        &temporary,
                        FsPermissionSet::WRITE,
                    )
                    .or_else(|| dest_root.clone()),
                );
                with_local_confinement(
                    confinement,
                    transfer(mount.clone(), temporary.clone(), forwarded),
                )
                .await?;
            }
            for retries in 0.. {
                if options.if_match.is_some() {
                    check_version_at(dest.clone(), false).await?;
                }
                match provider.rename(temporary.clone(), dest.clone()).await {
                    Ok(()) => return Ok(WriteResult::default()),
                    Err(err) if retries < RENAME_RETRIES && err.code == FsErrorCode::Busy => {
                        sleep_ms(RENAME_BACKOFF_MS * (retries as u64 + 1)).await;
                    }
                    Err(err) => return Err(err),
                }
            }
            unreachable!()
        }
        .await;

        if commit_result.is_err() {
            let _ = provider.remove(temporary, false).await;
        }
        commit_result
    }

    // --- Copy orchestration ---

    /// Copy a file, symlink, or (with `recursive`) directory, including across mounts.
    pub async fn copy(
        &self,
        src: impl Into<PathInput>,
        dest: impl Into<PathInput>,
        options: CopyOptions,
    ) -> FsResult<()> {
        let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
        self.check_policy(&from, FsPermissionSet::READ, "copy")?;
        self.check_policy(&to, FsPermissionSet::WRITE, "copy")?;
        if contains(&from, &to) {
            return Err(FsError::invalid_path(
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
        self.copy_entry(
            from,
            to,
            stats.entry_type,
            options,
            Some(stats),
            None,
            0,
            CopyAncestors::default(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    fn copy_entry<'a>(
        &'a self,
        from: Url,
        to: Url,
        entry_type: EntryType,
        options: CopyOptions,
        stats: Option<Stats>,
        limiter: Option<Arc<CopyLimiter>>,
        depth: usize,
        ancestors: CopyAncestors,
    ) -> BoxFuture<'a, FsResult<()>> {
        if options.atomic && entry_type != EntryType::File {
            let err = FsError::new(
                FsErrorCode::NotSupported,
                Some(from.clone()),
                format!("cannot atomically copy a {entry_type:?} at {from}"),
            );
            return Box::pin(async move { Err(err) });
        }
        match entry_type {
            EntryType::Symlink => Box::pin(self.copy_link(from, to, options)),
            EntryType::Directory => {
                let limiter =
                    limiter.unwrap_or_else(|| CopyLimiter::new(COPY_DIRECTORY_CONCURRENCY));
                Box::pin(self.copy_directory(from, to, options, stats, limiter, depth, ancestors))
            }
            EntryType::Other => {
                let err = FsError::new(
                    FsErrorCode::NotSupported,
                    Some(from.clone()),
                    format!("cannot copy {from}, which is neither a file, a directory nor a link"),
                );
                Box::pin(async move { Err(err) })
            }
            EntryType::File => Box::pin(self.copy_file(from, to, options, stats)),
        }
    }

    async fn record_copy_ancestor(
        &self,
        from: &Url,
        stats: Option<&Stats>,
        ancestors: &mut CopyAncestors,
    ) -> FsResult<()> {
        let check_inode = |s: &Stats, ancestors: &mut CopyAncestors| -> Option<FsResult<()>> {
            let (dev, ino) = (s.dev?, s.ino?);
            if ancestors.inodes.insert((dev, ino)) {
                Some(Ok(()))
            } else {
                Some(Err(FsError::invalid_path(
                    Some(from.clone()),
                    format!("symbolic link loop detected at {from}"),
                )))
            }
        };
        if let Some(s) = stats
            && let Some(res) = check_inode(s, ancestors)
        {
            return res;
        }
        let mount = self.route(from)?;
        if stats.is_none() && mount.provider.supported_ops().stat {
            let resolved_stats = self.stat(from.clone(), StatOptions::default()).await?;
            if let Some(res) = check_inode(&resolved_stats, ancestors) {
                return res;
            }
        }
        let canonical = self.realpath(from.clone()).await?;
        if !ancestors.insert_url(canonical.clone()) {
            return Err(FsError::invalid_path(
                Some(from.clone()),
                format!("symbolic link loop detected at {canonical}"),
            ));
        }
        Ok(())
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

        let src_mode = stats.as_ref().and_then(|s| s.mode);
        let write_opts = WriteOptions {
            exclusive: options.exclusive,
            atomic: options.atomic,
            mode: src_mode,
            if_match: None,
            append: false,
        };

        let fs = self.clone();
        let src_root =
            policy_confinement_root(self.policy.as_deref(), &from, FsPermissionSet::READ);
        let policy = self.policy.clone();
        self.write_file_pipeline(
            dest_mount,
            &to,
            &write_opts,
            retryable,
            move |mount, dest, mut transfer| {
                let (source, from, fs, src_root, policy) = (
                    source.clone(),
                    from.clone(),
                    fs.clone(),
                    src_root.clone(),
                    policy.clone(),
                );
                Box::pin(async move {
                    let dest_root =
                        policy_confinement_root(policy.as_deref(), &dest, FsPermissionSet::WRITE);
                    if mount.id == source.id && mount.provider.supported_ops().copy {
                        with_local_confinement(
                            LocalConfinement {
                                primary: dest_root,
                                copy_src: src_root,
                            },
                            mount
                                .provider
                                .copy(from, dest, transfer.exclusive, transfer.atomic),
                        )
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
                    let read_res = with_local_confinement(
                        LocalConfinement::single(src_root),
                        source.provider.read(from, ReadOptions::default()),
                    )
                    .await?;
                    let body = primed(read_res.stream).await?;
                    transfer.mode = effective_mode;
                    with_local_confinement(
                        LocalConfinement::single(dest_root),
                        mount.provider.write(dest, body, transfer),
                    )
                    .await
                })
            },
        )
        .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn copy_directory(
        &self,
        from: Url,
        to: Url,
        options: CopyOptions,
        stats: Option<Stats>,
        limiter: Arc<CopyLimiter>,
        depth: usize,
        mut ancestors: CopyAncestors,
    ) -> FsResult<()> {
        if !options.recursive {
            return Err(FsError::new(
                FsErrorCode::IsADirectory,
                Some(from.clone()),
                format!("cannot copy the directory {from} without `recursive`"),
            ));
        }
        if depth > MAX_COPY_DEPTH {
            return Err(FsError::invalid_path(
                Some(from.clone()),
                format!("maximum copy depth ({MAX_COPY_DEPTH}) exceeded at {from}"),
            ));
        }
        let entries = {
            let _permit = limiter.acquire().await;
            if options.dereference {
                self.record_copy_ancestor(&from, stats.as_ref(), &mut ancestors)
                    .await?;
            }
            let entries = self.list_dir(&from).await?;
            match self.stat_if_exists(&to, true).await? {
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

        let next_depth = depth + 1;
        let mut copies = stream::iter(entries)
            .map(|entry| {
                let (to, limiter, child_ancestors) =
                    (to.clone(), Arc::clone(&limiter), ancestors.clone());
                async move {
                    let child_url = entry.url().clone();
                    let child_type = entry.entry_type();
                    let dest_child = resolve_path(vec![entry.name()], Some(&to))?;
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
                            next_depth,
                            child_ancestors,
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
                            next_depth,
                            CopyAncestors::default(),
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
        if let Some(s) = self.stat_if_exists(&to, false).await? {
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

    // --- Watcher management ---

    fn reroute_watchers(&self) {
        let mut to_dispose = Vec::new();
        let mut to_connect: Vec<(Arc<Watcher>, Mount)> = Vec::new();
        {
            let mut state = self.inner.state.write().unwrap_or_else(|e| e.into_inner());
            let FsState {
                mounts, watchers, ..
            } = &mut *state;
            watchers.retain(|_, entry| {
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
            if watcher.is_closed() {
                continue;
            }
            if let Err(err) = mount.require_op(FsOp::Watch, watcher.url()) {
                watcher.emit_error(err);
                continue;
            }
            match mount.provider.watch(Arc::clone(&watcher)) {
                Ok(disposer) => {
                    if let Some(d) = watcher.set_disposer(Some(disposer)) {
                        d();
                    }
                }
                Err(err) => watcher.emit_error(err),
            }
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
        let watcher = Arc::new(Watcher::new(url, options).with_policy(self.policy.clone()));
        let disposer = mount.provider.watch(Arc::clone(&watcher))?;
        if let Some(d) = watcher.set_disposer(Some(disposer)) {
            d();
            return Ok(watcher);
        }
        let watcher_id = {
            let mut state = self.inner.state.write().unwrap_or_else(|e| e.into_inner());
            let id = state.next_watcher_id;
            state.next_watcher_id = state.next_watcher_id.wrapping_add(1);
            state.watchers.insert(
                id,
                WatchEntry {
                    watcher: Arc::downgrade(&watcher),
                    mount_id: Some(mount.id),
                },
            );
            id
        };
        let weak_inner = Arc::downgrade(&self.inner);
        if let Some(unreg) = watcher.set_unregister(Some(Box::new(move || {
            if let Some(inner) = weak_inner.upgrade() {
                inner
                    .state
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .watchers
                    .remove(&watcher_id);
            }
        }))) {
            unreg();
        }
        Ok(watcher)
    }

    #[doc(hidden)]
    pub fn debug_watcher_count(&self) -> usize {
        self.inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .watchers
            .len()
    }
}

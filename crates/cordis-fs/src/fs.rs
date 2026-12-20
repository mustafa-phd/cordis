use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, Weak};

use futures_util::{stream, StreamExt};
use url::Url;

use crate::entry::{
    AccessMode, CopyOptions, EntryType, MkdirOptions, ReadOptions, RemoveOptions, StatOptions,
    Stats, TransferOptions, WriteOptions, WriteResult,
};
use crate::error::{FsError, FsErrorCode, FsResult};
use crate::path::{assert_location, is_hierarchical, resolve_path, PathInput};
use crate::provider::{
    bytes_stream, empty_stream, BoxFuture, ByteStream, FsProvider, RangeCapability, SupportedOps,
};
use crate::ref_::{DirEntryRef, DirRef, EntryRef, FileRef, WriteSource};
use crate::slice::{resolve_slices, slice_stream, SliceRange};
use crate::version::match_version;
use crate::watcher::{WatchOptions, Watcher};
use crate::write::{create_temporary, file_target, reserve_file, Attempts};

/// Number of retries of an atomic rename that fails with `Busy`.
const RENAME_RETRIES: usize = 10;
/// Base linear backoff delay (ms) between rename retries.
const RENAME_BACKOFF_MS: u64 = 20;

async fn sleep_ms(ms: u64) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = ms;
    }
}

fn is_scheme_prefix(prefix: &str) -> bool {
    let Some(stem) = prefix.strip_suffix(':') else {
        return false;
    };
    let bytes = stem.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
}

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

fn serves(prefix: &str, url: &Url) -> bool {
    if prefix.is_empty() {
        return true;
    }
    if let Some(scheme) = prefix.strip_suffix(':') {
        return url.scheme() == scheme;
    }
    let href = url.as_str();
    href.starts_with(prefix)
        || (href.len() + 1 == prefix.len() && prefix.starts_with(href) && prefix.ends_with('/'))
}

fn overlaps(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return true;
    }
    if a.ends_with(':') && b.ends_with(':') {
        return a == b;
    }
    if let Some(scheme_a) = a.strip_suffix(':') {
        return Url::parse(b).is_ok_and(|u| u.scheme() == scheme_a);
    }
    if let Some(scheme_b) = b.strip_suffix(':') {
        return Url::parse(a).is_ok_and(|u| u.scheme() == scheme_b);
    }
    a.starts_with(b) || b.starts_with(a)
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
enum FsOp {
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
struct Mount {
    id: u64,
    prefix: String,
    provider: Arc<dyn FsProvider>,
}

impl Mount {
    fn require_op(&self, op: FsOp, url: &Url) -> FsResult<()> {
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

struct WatchEntry {
    watcher: Weak<Watcher>,
    mount_id: Option<u64>,
}

struct FsState {
    next_mount_id: u64,
    mounts: HashMap<String, Mount>,
    watchers: Vec<WatchEntry>,
}

struct FsInner {
    base_url: Option<Url>,
    state: Mutex<FsState>,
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
}

impl Default for Fs {
    fn default() -> Self {
        Self::new()
    }
}

impl Fs {
    /// Create a new [`Fs`] service with no base URL (only absolute URLs can be resolved unless a base is given).
    pub fn new() -> Self {
        Self {
            inner: Arc::new(FsInner {
                base_url: None,
                state: Mutex::new(FsState {
                    next_mount_id: 1,
                    mounts: HashMap::new(),
                    watchers: Vec::new(),
                }),
            }),
        }
    }

    /// Create a new [`Fs`] service with a default directory base URL.
    pub fn with_base_url(base: impl Into<PathInput>) -> FsResult<Self> {
        let mut url = resolve_path(base, None)?;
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
        Ok(Self {
            inner: Arc::new(FsInner {
                base_url: Some(url),
                state: Mutex::new(FsState {
                    next_mount_id: 1,
                    mounts: HashMap::new(),
                    watchers: Vec::new(),
                }),
            }),
        })
    }

    /// Return the configured base URL, if any.
    pub fn base_url(&self) -> Option<&Url> {
        self.inner.base_url.as_ref()
    }

    /// Mount `provider` at `prefix` (a scheme like `"memory:"`, a URL like `"file:///"`, or `""`).
    ///
    /// Mount prefixes must be disjoint; overlapping mounts return [`FsErrorCode::AlreadyExists`].
    pub fn mount(&self, prefix: &str, provider: Arc<dyn FsProvider>) -> FsResult<MountGuard> {
        let key = normalize_prefix(prefix)?;
        {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            for other in state.mounts.keys() {
                if overlaps(&key, other) {
                    return Err(FsError::new(
                        FsErrorCode::AlreadyExists,
                        None,
                        format!("cannot mount at {key}, which overlaps the mount at {other}"),
                    ));
                }
            }
            let id = state.next_mount_id;
            state.next_mount_id += 1;
            state.mounts.insert(
                key.clone(),
                Mount {
                    id,
                    prefix: key.clone(),
                    provider,
                },
            );
        }
        self.reroute_watchers();
        Ok(MountGuard {
            fs: Some(self.clone()),
            prefix: key,
        })
    }

    fn unmount_prefix(&self, prefix: &str) {
        {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            state.mounts.remove(prefix);
        }
        self.reroute_watchers();
    }

    fn match_mount(&self, url: &Url) -> Option<Mount> {
        let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .mounts
            .values()
            .find(|mount| serves(&mount.prefix, url))
            .cloned()
    }

    fn route(&self, url: &Url) -> FsResult<Mount> {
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
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let mounts: Vec<Mount> = state.mounts.values().cloned().collect();
            state.watchers.retain_mut(|entry| {
                let Some(watcher) = entry.watcher.upgrade() else {
                    return false;
                };
                if watcher.is_closed() {
                    return false;
                }
                let matched = mounts
                    .iter()
                    .find(|m| serves(&m.prefix, watcher.url()))
                    .cloned();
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

    /// Internal read pipeline implementing range resolution, stream slicing, and conditional read fallbacks.
    pub(crate) fn read_stream(
        &self,
        url: &Url,
        slices: &[SliceRange],
        if_match: Option<String>,
    ) -> FsResult<ByteStream> {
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
        let open_fut = async move {
            let provider = mount.provider.as_ref();
            let prefix = mount.prefix.as_str();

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
        if options.exclusive && options.if_match.is_some() {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(url.clone()),
                "cannot combine `exclusive` with `ifMatch`",
            ));
        }
        let mount = self.route(url)?;
        mount.require_op(FsOp::Write, url)?;

        match source {
            WriteSource::Bytes(bytes) => {
                let bytes = Arc::new(bytes);
                self.write_file(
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
            }
            WriteSource::Stream(body) => {
                let body_cell = Arc::new(Mutex::new(Some(body)));
                self.write_file(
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
        let mount = self.route(url)?;
        let provider = mount.provider.as_ref();
        let caps = provider.capabilities();
        let ops = provider.supported_ops();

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
        };

        if !staged && !(options.exclusive && ops.realpath) {
            if options.if_match.is_some() && !native {
                if is_hierarchical(url) && url.path().ends_with('/') {
                    return Err(FsError::new(
                        FsErrorCode::IsADirectory,
                        Some(url.clone()),
                        format!("expected a file at {url}"),
                    ));
                }
                check_version_at(url.clone(), true).await?;
            }
            return transfer(mount.clone(), url.clone(), forwarded).await;
        }

        let owns = |location: &Url| self.match_mount(location).is_some_and(|m| m.id == mount.id);
        let target = match file_target(url, &mount.prefix, provider, &owns, staged).await {
            Ok(t) => t,
            Err(err) => {
                if let Some(ref expected) = options.if_match {
                    if err.code == FsErrorCode::NotFound {
                        match_version(url, None, expected, &mount.prefix)?;
                    }
                }
                return Err(err);
            }
        };

        let dest = target.url;
        let stats = target.stats;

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
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Access, &url)?;
        mount.provider.access(url, mode).await
    }

    /// Rename an entry within the same mount.
    pub async fn rename(
        &self,
        src: impl Into<PathInput>,
        dest: impl Into<PathInput>,
    ) -> FsResult<()> {
        let from = self.resolve(src)?;
        let to = self.resolve(dest)?;
        let mount = self.route(&from)?;
        if self.route(&to)?.id != mount.id {
            return Err(FsError::new(
                FsErrorCode::CrossesDevices,
                Some(from.clone()),
                format!("cannot rename {from} to {to} of another mount"),
            ));
        }
        mount.require_op(FsOp::Rename, &from)?;
        mount.provider.rename(from, to).await
    }

    /// Remove a file, empty directory, or recursively a directory tree.
    pub async fn remove(&self, path: impl Into<PathInput>, options: RemoveOptions) -> FsResult<()> {
        let url = self.resolve(path)?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Remove, &url)?;
        match mount.provider.remove(url, options.recursive).await {
            Ok(()) => Ok(()),
            Err(err) if options.force && err.code == FsErrorCode::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Report metadata for an entry.
    pub async fn stat(&self, path: impl Into<PathInput>, options: StatOptions) -> FsResult<Stats> {
        let url = self.resolve(path)?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Stat, &url)?;
        mount.provider.stat(url, options.follow).await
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
        let mount = self.route(url)?;
        mount.require_op(FsOp::Readdir, url)?;
        let mut stream = mount.provider.readdir(url.clone()).await?;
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
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Mkdir, &url)?;
        mount.provider.mkdir(url, options.recursive).await
    }

    /// Create a symbolic link at `path` storing `target` as given.
    pub async fn symlink(
        &self,
        target: impl Into<String>,
        path: impl Into<PathInput>,
    ) -> FsResult<()> {
        let url = self.resolve(path)?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Symlink, &url)?;
        mount.provider.symlink(target.into(), url).await
    }

    /// Read the stored target of a symbolic link.
    pub async fn readlink(&self, path: impl Into<PathInput>) -> FsResult<String> {
        let url = self.resolve(path)?;
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Readlink, &url)?;
        Ok(mount.provider.readlink(url).await?.target)
    }

    /// Resolve all symbolic links in `path`, or return the resolved URL as-is if the provider has no `realpath`.
    pub async fn realpath(&self, path: impl Into<PathInput>) -> FsResult<Url> {
        let url = self.resolve(path)?;
        let mount = self.route(&url)?;
        if !mount.provider.supported_ops().realpath {
            return Ok(url);
        }
        Ok(mount.provider.realpath(url).await?.url)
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
        self.copy_entry(from, to, stats.entry_type, options, Some(stats))
            .await
    }

    fn copy_entry<'a>(
        &'a self,
        from: Url,
        to: Url,
        entry_type: EntryType,
        options: CopyOptions,
        stats: Option<Stats>,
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
                EntryType::Directory => self.copy_directory(from, to, options).await,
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
        };

        let fs = self.clone();
        let src_mode = stats.as_ref().and_then(|s| s.mode);
        self.write_file(&to, &write_opts, retryable, move |mount, dest, transfer| {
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
        })
        .await?;
        Ok(())
    }

    async fn copy_directory(&self, from: Url, to: Url, options: CopyOptions) -> FsResult<()> {
        if !options.recursive {
            return Err(FsError::new(
                FsErrorCode::IsADirectory,
                Some(from.clone()),
                format!("cannot copy the directory {from} without `recursive`"),
            ));
        }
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
        for entry in entries {
            let child_name = entry.name();
            let child_url = entry.url().clone();
            let child_type = entry.entry_type();
            let dest_child = resolve_path(vec![child_name], Some(&to))?;
            if child_type == EntryType::Symlink && options.dereference {
                let target_stats = self.stat(child_url.clone(), StatOptions::default()).await?;
                let target_type = target_stats.entry_type;
                self.copy_entry(
                    child_url,
                    dest_child,
                    target_type,
                    options,
                    Some(target_stats),
                )
                .await?;
            } else {
                self.copy_entry(child_url, dest_child, child_type, options, None)
                    .await?;
            }
        }
        Ok(())
    }

    async fn copy_link(&self, from: Url, to: Url, options: CopyOptions) -> FsResult<()> {
        let dest_mount = self.route(&to)?;
        dest_mount.require_op(FsOp::Symlink, &to)?;
        let target = self.readlink(from.clone()).await?;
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
        dest_mount.provider.symlink(target, to).await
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
        let mount = self.route(&url)?;
        mount.require_op(FsOp::Watch, &url)?;
        let watcher = Arc::new(Watcher::new(url, options));
        let disposer = mount.provider.watch(Arc::clone(&watcher))?;
        watcher.set_disposer(Some(disposer));
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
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
            errors_clone.lock().unwrap().push(err);
        });

        first_guard.unmount();

        let no_watch_provider = MockProvider::with_ops(SupportedOps::default());
        let _second_guard = fs.mount("mock:", no_watch_provider).unwrap();

        let captured = errors.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_not_supported(captured[0].clone(), "mock:///watched", "mock:", "watch");
    }
}

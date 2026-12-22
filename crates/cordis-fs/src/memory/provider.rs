use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use futures_util::stream;
use url::Url;

use crate::provider::collect_stream_bounded;
use crate::{
    AccessMode, BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities,
    DirEntry, DirEntryStream, EntryType, FsError, FsErrorCode, FsProvider, FsResult,
    RangeCapability, ReadOptions, ReadResult, Stats, SupportedOps, TransferOptions, WatchDisposer,
    Watcher, WriteResult, bytes_stream, now_millis, resolve_path,
};

use super::state::MemoryState;
use super::types::{
    ClockFn, DEFAULT_DIR_MODE, DEFAULT_FILE_MODE, DirNode, Entry, EntryMut, EntryRef, FileNode,
    MemoryTree, Scope, Subscription, locate, match_entry, place, slice_bytes, starts_with, unlink,
};

/// Pure-Rust in-memory virtual filesystem provider.
pub struct MemoryFs {
    capabilities: Capabilities,
    clock: ClockFn,
    max_file_bytes: usize,
    max_total_bytes: usize,
    pub(super) state: Arc<RwLock<MemoryState>>,
}

impl Default for MemoryFs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryFs {
    /// Default maximum size of a single file (64 MiB).
    pub const DEFAULT_MAX_FILE_BYTES: usize = 64 * 1024 * 1024;

    /// Default maximum aggregate byte size across all stored files (256 MiB).
    pub const DEFAULT_MAX_TOTAL_BYTES: usize = 256 * 1024 * 1024;

    /// Full capabilities declared by default [`MemoryFs`].
    pub const FULL_CAPABILITIES: Capabilities = Capabilities {
        range: Some(RangeCapability::Signed),
        atomic: true,
        exclusive: true,
        conditional: ConditionalCapabilities {
            stat: true,
            read: true,
            write: true,
        },
        append: true,
    };

    /// Create an empty [`MemoryFs`] with full capabilities and the system clock.
    pub fn new() -> Self {
        Self::with_capabilities(Self::FULL_CAPABILITIES)
    }

    /// Create an empty [`MemoryFs`] with custom [`Capabilities`] (useful for conformance profiles).
    pub fn with_capabilities(capabilities: Capabilities) -> Self {
        Self {
            capabilities,
            clock: Arc::new(now_millis),
            max_file_bytes: Self::DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: Self::DEFAULT_MAX_TOTAL_BYTES,
            state: Arc::new(RwLock::new(MemoryState {
                roots: BTreeMap::new(),
                total_bytes: 0,
                revision: 0,
                next_sub_id: 1,
                subscription_count: 0,
                watch_roots: HashMap::new(),
                subscription_paths: HashMap::new(),
            })),
        }
    }

    /// Override the clock used for file and directory modification timestamps.
    pub fn with_clock(mut self, clock: ClockFn) -> Self {
        self.clock = clock;
        self
    }

    /// Set the maximum allowed byte size for any single file.
    pub fn with_max_file_bytes(mut self, max_file_bytes: usize) -> Self {
        self.max_file_bytes = max_file_bytes;
        self
    }

    /// Set the maximum allowed aggregate byte size across all stored files.
    pub fn with_max_total_bytes(mut self, max_total_bytes: usize) -> Self {
        self.max_total_bytes = max_total_bytes;
        self
    }

    /// Populate initial entries under `mount_prefix` (e.g. `"memory:"`, `"memory://app/"`, or `""`).
    pub fn populate(
        &self,
        mount_prefix: &str,
        tree: &BTreeMap<String, MemoryTree>,
    ) -> FsResult<()> {
        let scope = Scope::parse(mount_prefix)?;
        let now = (self.clock)();
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        let mut projected_total = state.total_bytes;
        let mut planned_files = HashMap::new();
        validate_populate_tree(
            &state,
            tree,
            &scope,
            scope.base.as_ref(),
            now,
            self.max_file_bytes,
            self.max_total_bytes,
            &mut projected_total,
            &mut planned_files,
        )?;
        populate_tree(
            &mut state,
            tree,
            &scope,
            scope.base.as_ref(),
            now,
            self.max_file_bytes,
            self.max_total_bytes,
        )
    }

    fn check_quota(
        &self,
        current_total: usize,
        old_bytes: usize,
        new_bytes: usize,
        url: &Url,
    ) -> FsResult<usize> {
        check_quota(
            current_total,
            old_bytes,
            new_bytes,
            self.max_file_bytes,
            self.max_total_bytes,
            url,
        )
    }

    #[doc(hidden)]
    pub fn debug_state_counts(&self) -> (usize, usize, usize, usize) {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        (
            state.roots.len(),
            state.subscription_count,
            state.watch_roots.len(),
            state.subscription_paths.len(),
        )
    }

    #[doc(hidden)]
    pub fn debug_state_weak(&self) -> std::sync::Weak<dyn std::any::Any + Send + Sync> {
        let cloned = Arc::clone(&self.state);
        let erased: Arc<dyn std::any::Any + Send + Sync> = cloned;
        Arc::downgrade(&erased)
    }
}

fn check_quota(
    current_total: usize,
    old_bytes: usize,
    new_bytes: usize,
    max_file_bytes: usize,
    max_total_bytes: usize,
    url: &Url,
) -> FsResult<usize> {
    if new_bytes > max_file_bytes {
        return Err(FsError::new(
            FsErrorCode::Unknown,
            Some(url.clone()),
            format!("file size {new_bytes} exceeds max_file_bytes limit of {max_file_bytes}"),
        ));
    }
    let next_total = current_total
        .saturating_sub(old_bytes)
        .checked_add(new_bytes)
        .ok_or_else(|| {
            FsError::new(
                FsErrorCode::Unknown,
                Some(url.clone()),
                format!("total memory usage exceeds max_total_bytes limit of {max_total_bytes}"),
            )
        })?;
    if next_total > max_total_bytes {
        return Err(FsError::new(
            FsErrorCode::Unknown,
            Some(url.clone()),
            format!(
                "total memory usage {next_total} exceeds max_total_bytes limit of {max_total_bytes}"
            ),
        ));
    }
    Ok(next_total)
}

fn try_clone_bytes(bytes: &[u8], url: &Url) -> FsResult<Vec<u8>> {
    let mut out = Vec::new();
    out.try_reserve_exact(bytes.len()).map_err(|err| {
        FsError::new(
            FsErrorCode::Unknown,
            Some(url.clone()),
            format!("failed to allocate {} bytes: {err}", bytes.len()),
        )
    })?;
    out.extend_from_slice(bytes);
    Ok(out)
}

fn resize_content(content: &mut Arc<Vec<u8>>, new_len: usize, url: &Url) -> FsResult<()> {
    if let Some(vec) = Arc::get_mut(content) {
        if new_len > vec.len() {
            vec.try_reserve(new_len - vec.len()).map_err(|err| {
                FsError::new(
                    FsErrorCode::Unknown,
                    Some(url.clone()),
                    format!("failed to allocate {new_len} bytes: {err}"),
                )
            })?;
            vec.resize(new_len, 0);
        } else {
            vec.truncate(new_len);
        }
    } else {
        let mut fresh = Vec::new();
        fresh.try_reserve_exact(new_len).map_err(|err| {
            FsError::new(
                FsErrorCode::Unknown,
                Some(url.clone()),
                format!("failed to allocate {new_len} bytes: {err}"),
            )
        })?;
        let copy_len = content.len().min(new_len);
        fresh.extend_from_slice(&content[..copy_len]);
        if new_len > copy_len {
            fresh.resize(new_len, 0);
        }
        *content = Arc::new(fresh);
    }
    Ok(())
}

fn append_content(content: &mut Arc<Vec<u8>>, suffix: &[u8], url: &Url) -> FsResult<()> {
    if suffix.is_empty() {
        return Ok(());
    }
    if let Some(vec) = Arc::get_mut(content) {
        vec.try_reserve(suffix.len()).map_err(|err| {
            FsError::new(
                FsErrorCode::Unknown,
                Some(url.clone()),
                format!(
                    "failed to allocate {} bytes: {err}",
                    vec.len() + suffix.len()
                ),
            )
        })?;
        vec.extend_from_slice(suffix);
    } else {
        let new_len = content.len() + suffix.len();
        let mut fresh = Vec::new();
        fresh.try_reserve_exact(new_len).map_err(|err| {
            FsError::new(
                FsErrorCode::Unknown,
                Some(url.clone()),
                format!("failed to allocate {new_len} bytes: {err}"),
            )
        })?;
        fresh.extend_from_slice(content);
        fresh.extend_from_slice(suffix);
        *content = Arc::new(fresh);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_populate_tree(
    state: &MemoryState,
    tree: &BTreeMap<String, MemoryTree>,
    scope: &Scope,
    base: Option<&Url>,
    now: i64,
    max_file_bytes: usize,
    max_total_bytes: usize,
    projected_total: &mut usize,
    planned_files: &mut HashMap<(String, Vec<String>), usize>,
) -> FsResult<()> {
    for (key, value) in tree {
        let url = resolve_path(key.as_str(), base)?;
        crate::assert_location(&url)?;
        if !scope.contains(&url) {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(url.clone()),
                format!("expected a location of the mount, got {key:?} at {url}"),
            ));
        }
        match value {
            MemoryTree::File(bytes) => {
                let location = locate(&url)?;
                if location.directory || location.names.is_empty() {
                    return Err(FsError::new(
                        FsErrorCode::IsADirectory,
                        Some(url.clone()),
                        format!("expected a file at {url}"),
                    ));
                }
                let path_key = (location.root.clone(), location.names.clone());
                let old_len = if let Some(&planned) = planned_files.get(&path_key) {
                    planned
                } else {
                    match state.lookup_entry(&location, now) {
                        Ok(Some(EntryRef::File(existing))) => existing.content.len(),
                        _ => 0,
                    }
                };
                *projected_total = check_quota(
                    *projected_total,
                    old_len,
                    bytes.len(),
                    max_file_bytes,
                    max_total_bytes,
                    &url,
                )?;
                planned_files.insert(path_key, bytes.len());
            }
            MemoryTree::Dir(children) => {
                let mut dir_url = url.clone();
                if !dir_url.path().ends_with('/') {
                    let mut path = dir_url.path().to_owned();
                    path.push('/');
                    dir_url.set_path(&path);
                }
                let _ = locate(&dir_url)?;
                validate_populate_tree(
                    state,
                    children,
                    scope,
                    Some(&dir_url),
                    now,
                    max_file_bytes,
                    max_total_bytes,
                    projected_total,
                    planned_files,
                )?;
            }
        }
    }
    Ok(())
}

fn populate_tree(
    state: &mut MemoryState,
    tree: &BTreeMap<String, MemoryTree>,
    scope: &Scope,
    base: Option<&Url>,
    now: i64,
    max_file_bytes: usize,
    max_total_bytes: usize,
) -> FsResult<()> {
    for (key, value) in tree {
        let url = resolve_path(key.as_str(), base)?;
        crate::assert_location(&url)?;
        if !scope.contains(&url) {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(url.clone()),
                format!("expected a location of the mount, got {key:?} at {url}"),
            ));
        }
        match value {
            MemoryTree::File(bytes) => {
                let location = locate(&url)?;
                if location.directory || location.names.is_empty() {
                    return Err(FsError::new(
                        FsErrorCode::IsADirectory,
                        Some(url.clone()),
                        format!("expected a file at {url}"),
                    ));
                }
                let current_total = state.total_bytes;
                let next_rev = state.revision + 1;
                let cloned = try_clone_bytes(bytes, &url)?;
                let new_total = {
                    let (parent, name) = state
                        .lookup_parent_mut(&location, true, now)?
                        .ok_or_else(|| {
                            FsError::new(
                                FsErrorCode::IsADirectory,
                                Some(url.clone()),
                                format!("expected a file at {url}"),
                            )
                        })?;
                    let old_len = match parent.children.get(&name) {
                        Some(Entry::File(existing)) => existing.content.len(),
                        Some(Entry::Directory(_)) => {
                            return Err(FsError::new(
                                FsErrorCode::IsADirectory,
                                Some(url.clone()),
                                format!("expected a file at {url}"),
                            ));
                        }
                        None => 0,
                    };
                    let new_total = check_quota(
                        current_total,
                        old_len,
                        cloned.len(),
                        max_file_bytes,
                        max_total_bytes,
                        &url,
                    )?;
                    let file = FileNode {
                        content: Arc::new(cloned),
                        mtime_ms: now,
                        atime_ms: None,
                        mode: DEFAULT_FILE_MODE,
                        version: next_rev.to_string(),
                    };
                    parent.children.insert(name, Entry::File(file));
                    new_total
                };
                state.revision = next_rev;
                state.total_bytes = new_total;
            }
            MemoryTree::Dir(children) => {
                let mut dir_url = url.clone();
                if !dir_url.path().ends_with('/') {
                    let mut path = dir_url.path().to_owned();
                    path.push('/');
                    dir_url.set_path(&path);
                }
                let location = locate(&dir_url)?;
                if let Some((parent, name)) = state.lookup_parent_mut(&location, true, now)? {
                    if matches!(parent.children.get(&name), Some(Entry::File(_))) {
                        return Err(FsError::new(
                            FsErrorCode::NotADirectory,
                            Some(dir_url.clone()),
                            format!("expected a directory at {dir_url}"),
                        ));
                    }
                    parent.children.entry(name).or_insert_with(|| {
                        Entry::Directory(DirNode {
                            children: BTreeMap::new(),
                            mtime_ms: now,
                            atime_ms: None,
                            mode: DEFAULT_DIR_MODE,
                        })
                    });
                }
                populate_tree(
                    state,
                    children,
                    scope,
                    Some(&dir_url),
                    now,
                    max_file_bytes,
                    max_total_bytes,
                )?;
            }
        }
    }
    Ok(())
}

impl FsProvider for MemoryFs {
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    fn supported_ops(&self) -> SupportedOps {
        SupportedOps::WITHOUT_SYMLINKS
    }

    fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        Box::pin(async move {
            let location = locate(&url)?;
            if location.directory {
                return Err(FsError::new(
                    FsErrorCode::IsADirectory,
                    Some(url.clone()),
                    format!("is a directory: {url}"),
                ));
            }
            let now = (self.clock)();
            let (content, version) = {
                let state = self.state.read().unwrap_or_else(|e| e.into_inner());
                let entry = state.find_entry(&location, now)?;
                if let Some(ref if_match) = options.if_match {
                    match_entry(&location, Some(entry), if_match)?;
                }
                let EntryRef::File(file) = entry else {
                    return Err(FsError::new(
                        FsErrorCode::IsADirectory,
                        Some(url.clone()),
                        format!("is a directory: {url}"),
                    ));
                };
                let version = if self.capabilities.conditional.read {
                    Some(file.version.clone())
                } else {
                    None
                };
                (Arc::clone(&file.content), version)
            };
            let bytes = slice_bytes(&content, options.start, options.end);
            Ok(ReadResult {
                stream: bytes_stream(bytes),
                version,
            })
        })
    }

    fn write(
        &self,
        url: Url,
        body: ByteStream,
        options: TransferOptions,
    ) -> BoxFuture<'_, FsResult<WriteResult>> {
        Box::pin(async move {
            let location = locate(&url)?;
            if location.directory {
                return Err(FsError::new(
                    FsErrorCode::IsADirectory,
                    Some(url.clone()),
                    format!("is a directory: {url}"),
                ));
            }
            // Validate target before consuming stream.
            {
                let now = (self.clock)();
                let state = self.state.read().unwrap_or_else(|e| e.into_inner());
                state.check_write_target(
                    &location,
                    options.exclusive,
                    options.if_match.as_deref(),
                    now,
                )?;
            }
            // Consume body without holding the lock, bounded by both file and total quotas.
            let stream_limit = self.max_file_bytes.min(self.max_total_bytes);
            let content = collect_stream_bounded(body, stream_limit, Some(&url)).await?;
            // Re-validate and commit atomically.
            let (version, notifications) = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                state.check_write_target(
                    &location,
                    options.exclusive,
                    options.if_match.as_deref(),
                    now,
                )?;
                let existing_len = match state.lookup_entry(&location, now)? {
                    Some(EntryRef::File(existing)) => Some(existing.content.len()),
                    _ => None,
                };
                let new_total = if options.append
                    && let Some(old_len) = existing_len
                {
                    let new_len = old_len.checked_add(content.len()).ok_or_else(|| {
                        FsError::new(
                            FsErrorCode::Unknown,
                            Some(url.clone()),
                            format!(
                                "file size exceeds max_file_bytes limit of {}",
                                self.max_file_bytes
                            ),
                        )
                    })?;
                    self.check_quota(state.total_bytes, old_len, new_len, &url)?
                } else {
                    let old_len = existing_len.unwrap_or(0);
                    self.check_quota(state.total_bytes, old_len, content.len(), &url)?
                };
                let next_rev = state.revision + 1;
                let version = next_rev.to_string();
                let (parent, name) =
                    state
                        .lookup_parent_mut(&location, false, now)?
                        .ok_or_else(|| {
                            FsError::new(
                                FsErrorCode::IsADirectory,
                                Some(url.clone()),
                                format!("is a directory: {url}"),
                            )
                        })?;
                if options.append
                    && let Some(Entry::File(existing)) = parent.children.get_mut(&name)
                {
                    append_content(&mut existing.content, &content, &url)?;
                    existing.mtime_ms = now;
                    if let Some(mode) = options.mode {
                        existing.mode = mode & 0o7777;
                    }
                    existing.version = version.clone();
                } else {
                    let preserved_mode = match parent.children.get(&name) {
                        Some(Entry::File(existing)) => existing.mode,
                        _ => DEFAULT_FILE_MODE,
                    };
                    let mode = options.mode.map_or(preserved_mode, |m| m & 0o7777);
                    let file = FileNode {
                        content: Arc::new(content),
                        mtime_ms: now,
                        atime_ms: None,
                        mode,
                        version: version.clone(),
                    };
                    place(parent, name, Entry::File(file), now);
                }
                state.total_bytes = new_total;
                state.revision = next_rev;
                let notes = state.collect_notifications(&location.root, &location.names, false);
                (version, notes)
            };
            for (watcher, changed_url) in notifications {
                watcher.emit_change(changed_url);
            }
            Ok(WriteResult {
                version: Some(version),
            })
        })
    }

    fn access(&self, url: Url, mode: AccessMode) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = locate(&url)?;
            let now = (self.clock)();
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            let entry = state.find_entry(&location, now)?;
            let bits = entry.mode();
            let permitted = match mode {
                AccessMode::Exists => true,
                AccessMode::Read => (bits & 0o400) != 0,
                AccessMode::Write => (bits & 0o200) != 0,
                AccessMode::Execute => (bits & 0o100) != 0,
            };
            if !permitted {
                return Err(FsError::new(
                    FsErrorCode::PermissionDenied,
                    Some(url.clone()),
                    format!("permission denied: {url}"),
                ));
            }
            Ok(())
        })
    }

    fn set_permissions(&self, url: Url, mode: u32) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = locate(&url)?;
            let notifications = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                let next_rev = state.revision + 1;
                let is_dir = match state.find_entry_mut(&location, now)? {
                    EntryMut::File(file) => {
                        file.mode = mode & 0o7777;
                        file.version = next_rev.to_string();
                        false
                    }
                    EntryMut::Directory(dir) => {
                        dir.mode = mode & 0o7777;
                        true
                    }
                };
                state.revision = next_rev;
                state.collect_notifications(&location.root, &location.names, is_dir)
            };
            for (watcher, changed_url) in notifications {
                watcher.emit_change(changed_url);
            }
            Ok(())
        })
    }

    fn set_times(
        &self,
        url: Url,
        atime_ms: Option<i64>,
        mtime_ms: Option<i64>,
    ) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = locate(&url)?;
            let notifications = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                let next_rev = state.revision + 1;
                let is_dir = match state.find_entry_mut(&location, now)? {
                    EntryMut::File(file) => {
                        if let Some(a) = atime_ms {
                            file.atime_ms = Some(a);
                        }
                        if let Some(m) = mtime_ms {
                            file.mtime_ms = m;
                        }
                        file.version = next_rev.to_string();
                        false
                    }
                    EntryMut::Directory(dir) => {
                        if let Some(a) = atime_ms {
                            dir.atime_ms = Some(a);
                        }
                        if let Some(m) = mtime_ms {
                            dir.mtime_ms = m;
                        }
                        true
                    }
                };
                state.revision = next_rev;
                state.collect_notifications(&location.root, &location.names, is_dir)
            };
            for (watcher, changed_url) in notifications {
                watcher.emit_change(changed_url);
            }
            Ok(())
        })
    }

    fn set_len(&self, url: Url, size: u64) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = locate(&url)?;
            if location.directory || location.names.is_empty() {
                return Err(FsError::new(
                    FsErrorCode::IsADirectory,
                    Some(url.clone()),
                    format!("is a directory: {url}"),
                ));
            }
            if size > self.max_file_bytes as u64 {
                return Err(FsError::new(
                    FsErrorCode::Unknown,
                    Some(url.clone()),
                    format!(
                        "file length {size} exceeds max_file_bytes limit of {}",
                        self.max_file_bytes
                    ),
                ));
            }
            let new_len = usize::try_from(size).map_err(|_| {
                FsError::new(
                    FsErrorCode::Unknown,
                    Some(url.clone()),
                    format!("file length {size} exceeds platform usize"),
                )
            })?;
            let notifications = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                let current_total = state.total_bytes;
                let next_rev = state.revision + 1;
                let new_total = match state.find_entry_mut(&location, now)? {
                    EntryMut::File(file) => {
                        let old_len = file.content.len();
                        let new_total = self.check_quota(current_total, old_len, new_len, &url)?;
                        resize_content(&mut file.content, new_len, &url)?;
                        file.mtime_ms = now;
                        file.version = next_rev.to_string();
                        new_total
                    }
                    EntryMut::Directory(_) => {
                        return Err(FsError::new(
                            FsErrorCode::IsADirectory,
                            Some(url.clone()),
                            format!("is a directory: {url}"),
                        ));
                    }
                };
                state.total_bytes = new_total;
                state.revision = next_rev;
                state.collect_notifications(&location.root, &location.names, false)
            };
            for (watcher, changed_url) in notifications {
                watcher.emit_change(changed_url);
            }
            Ok(())
        })
    }

    fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let from = locate(&src)?;
            let to = locate(&dest)?;
            let notifications = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                let source_type = state.find_entry(&from, now)?.entry_type();
                if from.names.is_empty() {
                    return Err(FsError::new(
                        FsErrorCode::PermissionDenied,
                        Some(src.clone()),
                        format!("cannot rename the root {src}"),
                    ));
                }
                if to.names.is_empty() {
                    return Err(FsError::new(
                        FsErrorCode::PermissionDenied,
                        Some(dest.clone()),
                        format!("cannot replace the root {dest}"),
                    ));
                }
                let target_info = state.lookup_entry(&to, now)?.map(|entry| {
                    let non_empty_dir =
                        matches!(entry, EntryRef::Directory(d) if !d.children.is_empty());
                    (entry.entry_type(), non_empty_dir)
                });
                if to.directory && source_type != EntryType::Directory {
                    return Err(FsError::new(
                        FsErrorCode::NotADirectory,
                        Some(dest.clone()),
                        format!("not a directory: {dest}"),
                    ));
                }
                if from.root == to.root && from.names == to.names {
                    return Ok(());
                }
                if from.root == to.root && starts_with(&to.names, &from.names) {
                    return Err(FsError::new(
                        FsErrorCode::InvalidPath,
                        Some(dest.clone()),
                        format!("cannot move {src} into itself"),
                    ));
                }
                if let Some((target_type, non_empty_dir)) = target_info {
                    match (source_type, target_type) {
                        (EntryType::File, EntryType::Directory) => {
                            return Err(FsError::new(
                                FsErrorCode::IsADirectory,
                                Some(dest.clone()),
                                format!("is a directory: {dest}"),
                            ));
                        }
                        (EntryType::Directory, EntryType::File) => {
                            return Err(FsError::new(
                                FsErrorCode::NotADirectory,
                                Some(dest.clone()),
                                format!("not a directory: {dest}"),
                            ));
                        }
                        (_, EntryType::Directory) if non_empty_dir => {
                            return Err(FsError::new(
                                FsErrorCode::DirectoryNotEmpty,
                                Some(dest.clone()),
                                format!("directory not empty: {dest}"),
                            ));
                        }
                        _ => {}
                    }
                }
                let moved = {
                    let (src_parent, src_name) = state
                        .lookup_parent_mut(&from, false, now)?
                        .expect("non-root source");
                    let entry = src_parent
                        .children
                        .remove(&src_name)
                        .expect("verified source entry");
                    src_parent.mtime_ms = now;
                    entry
                };
                let mut notes = Vec::new();
                state.collect_tree_notifications(&to.root, &to.names, &moved, &mut notes);
                let replaced = {
                    let (dst_parent, dst_name) = state
                        .lookup_parent_mut(&to, false, now)?
                        .expect("non-root target");
                    let prev = dst_parent.children.insert(dst_name, moved);
                    dst_parent.mtime_ms = now;
                    prev
                };
                if let Some(prev) = replaced {
                    state.total_bytes = state.total_bytes.saturating_sub(prev.total_bytes());
                }
                notes
            };
            for (watcher, changed_url) in notifications {
                watcher.emit_change(changed_url);
            }
            Ok(())
        })
    }

    fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = locate(&url)?;
            let now = (self.clock)();
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            let entry = state.find_entry(&location, now)?;
            if location.names.is_empty() {
                return Err(FsError::new(
                    FsErrorCode::PermissionDenied,
                    Some(url.clone()),
                    format!("cannot remove the root {url}"),
                ));
            }
            if let EntryRef::Directory(d) = entry
                && !d.children.is_empty()
                && !recursive
            {
                return Err(FsError::new(
                    FsErrorCode::DirectoryNotEmpty,
                    Some(url.clone()),
                    format!("directory not empty: {url}"),
                ));
            }
            let (parent, name) = state
                .lookup_parent_mut(&location, false, now)?
                .expect("non-root entry");
            if let Some(removed) = unlink(parent, &name, now) {
                state.total_bytes = state.total_bytes.saturating_sub(removed.total_bytes());
            }
            Ok(())
        })
    }

    fn stat(&self, url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        Box::pin(async move {
            let location = locate(&url)?;
            let now = (self.clock)();
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            match state.find_entry(&location, now)? {
                EntryRef::File(f) => Ok(Stats {
                    entry_type: EntryType::File,
                    size: f.content.len() as u64,
                    mtime_ms: f.mtime_ms,
                    mode: Some(f.mode),
                    ino: None,
                    dev: None,
                    version: if self.capabilities.conditional.stat {
                        Some(f.version.clone())
                    } else {
                        None
                    },
                }),
                EntryRef::Directory(d) => Ok(Stats {
                    entry_type: EntryType::Directory,
                    size: 0,
                    mtime_ms: d.mtime_ms,
                    mode: Some(d.mode),
                    ino: None,
                    dev: None,
                    version: None,
                }),
                EntryRef::EmptyDir(mtime_ms) => Ok(Stats {
                    entry_type: EntryType::Directory,
                    size: 0,
                    mtime_ms,
                    mode: Some(DEFAULT_DIR_MODE),
                    ino: None,
                    dev: None,
                    version: None,
                }),
            }
        })
    }

    fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<DirEntryStream>> {
        Box::pin(async move {
            let location = locate(&url)?;
            let now = (self.clock)();
            let items: Vec<FsResult<DirEntry>> = {
                let state = self.state.read().unwrap_or_else(|e| e.into_inner());
                match state.find_entry(&location, now)? {
                    EntryRef::Directory(dir) => dir
                        .children
                        .iter()
                        .map(|(name, child)| {
                            Ok(DirEntry {
                                name: name.clone(),
                                entry_type: child.entry_type(),
                            })
                        })
                        .collect(),
                    EntryRef::EmptyDir(_) => Vec::new(),
                    EntryRef::File(_) => {
                        return Err(FsError::new(
                            FsErrorCode::NotADirectory,
                            Some(url.clone()),
                            format!("not a directory: {url}"),
                        ));
                    }
                }
            };
            Ok(Box::pin(stream::iter(items)) as DirEntryStream)
        })
    }

    fn mkdir(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = locate(&url)?;
            let now = (self.clock)();
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            if !recursive {
                let Some((parent, name)) = state.lookup_parent_mut(&location, false, now)? else {
                    return Err(FsError::new(
                        FsErrorCode::AlreadyExists,
                        Some(url.clone()),
                        format!("file already exists: {url}"),
                    ));
                };
                if parent.children.contains_key(&name) {
                    return Err(FsError::new(
                        FsErrorCode::AlreadyExists,
                        Some(url.clone()),
                        format!("file already exists: {url}"),
                    ));
                }
                place(
                    parent,
                    name,
                    Entry::Directory(DirNode {
                        children: BTreeMap::new(),
                        mtime_ms: now,
                        atime_ms: None,
                        mode: DEFAULT_DIR_MODE,
                    }),
                    now,
                );
                return Ok(());
            }
            let Some((parent, name)) = state.lookup_parent_mut(&location, true, now)? else {
                return Ok(());
            };
            match parent.children.get(&name) {
                Some(Entry::File(_)) => Err(FsError::new(
                    FsErrorCode::AlreadyExists,
                    Some(url.clone()),
                    format!("file already exists: {url}"),
                )),
                Some(Entry::Directory(_)) => Ok(()),
                None => {
                    place(
                        parent,
                        name,
                        Entry::Directory(DirNode {
                            children: BTreeMap::new(),
                            mtime_ms: now,
                            atime_ms: None,
                            mode: DEFAULT_DIR_MODE,
                        }),
                        now,
                    );
                    Ok(())
                }
            }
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
            let from = locate(&src)?;
            let to = locate(&dest)?;
            if from.directory {
                return Err(FsError::new(
                    FsErrorCode::IsADirectory,
                    Some(src.clone()),
                    format!("is a directory: {src}"),
                ));
            }
            if to.directory {
                return Err(FsError::new(
                    FsErrorCode::IsADirectory,
                    Some(dest.clone()),
                    format!("is a directory: {dest}"),
                ));
            }
            let notifications = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                let (src_content, src_mode) = match state.find_entry(&from, now)? {
                    EntryRef::File(src_file) => (Arc::clone(&src_file.content), src_file.mode),
                    EntryRef::Directory(_) | EntryRef::EmptyDir(_) => {
                        return Err(FsError::new(
                            FsErrorCode::IsADirectory,
                            Some(src.clone()),
                            format!("is a directory: {src}"),
                        ));
                    }
                };
                state.check_write_target(&to, exclusive, None, now)?;
                let old_dest_len = match state.lookup_entry(&to, now)? {
                    Some(EntryRef::File(existing)) => existing.content.len(),
                    _ => 0,
                };
                let new_total =
                    self.check_quota(state.total_bytes, old_dest_len, src_content.len(), &dest)?;
                let new_file = state.create_file(src_content, now, Some(src_mode));
                let (parent, name) = state
                    .lookup_parent_mut(&to, false, now)?
                    .expect("verified non-root target");
                place(parent, name, Entry::File(new_file), now);
                state.total_bytes = new_total;
                state.collect_notifications(&to.root, &to.names, false)
            };
            for (watcher, changed_url) in notifications {
                watcher.emit_change(changed_url);
            }
            Ok(())
        })
    }

    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
        let location = locate(watcher.url())?;
        let keep = watcher
            .options()
            .filter
            .as_ref()
            .map(CompiledWatchFilter::compile)
            .transpose()?;
        let sub_id = {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            let id = state.next_sub_id;
            state.next_sub_id += 1;
            state.add_subscription(Subscription {
                id,
                watcher: Arc::downgrade(&watcher),
                location,
                keep,
            });
            id
        };
        watcher.emit_ready();
        let state = Arc::downgrade(&self.state);
        Ok(Box::new(move || {
            if let Some(state) = state.upgrade() {
                let mut guard = state.write().unwrap_or_else(|e| e.into_inner());
                guard.remove_subscription(sub_id);
            }
        }))
    }
}

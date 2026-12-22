use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use futures_util::{StreamExt, stream};
use url::Url;

use crate::{
    AccessMode, BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities,
    DirEntry, DirEntryStream, EntryType, FsError, FsErrorCode, FsProvider, FsResult,
    RangeCapability, ReadOptions, ReadResult, Stats, SupportedOps, TransferOptions, WatchDisposer,
    Watcher, WriteResult, bytes_stream, now_millis, resolve_path,
};

use super::state::MemoryState;
use super::types::{
    ClockFn, DEFAULT_DIR_MODE, DEFAULT_FILE_MODE, DirNode, Entry, EntryMut, EntryRef, FileNode,
    Location, MemoryTree, Scope, Subscription, locate_with_limits, match_entry, place, slice_bytes,
    starts_with, unlink,
};

#[derive(Clone, Copy)]
struct MemoryQuotas {
    max_file_bytes: usize,
    max_total_bytes: usize,
    max_entries: usize,
    max_segment_bytes: usize,
    max_path_depth: usize,
}

/// RAII guard tracking bytes reserved in `budget_used` and `in_flight_bytes` while streaming a write.
struct ReservationGuard {
    budget_used: Arc<AtomicUsize>,
    in_flight_bytes: Arc<AtomicUsize>,
    max_total_bytes: usize,
    reserved: usize,
}

impl ReservationGuard {
    fn new(
        budget_used: Arc<AtomicUsize>,
        in_flight_bytes: Arc<AtomicUsize>,
        max_total_bytes: usize,
    ) -> Self {
        Self {
            budget_used,
            in_flight_bytes,
            max_total_bytes,
            reserved: 0,
        }
    }

    fn reserve(&mut self, bytes: usize, url: &Url) -> FsResult<()> {
        if bytes == 0 {
            return Ok(());
        }
        reserve_budget(&self.budget_used, bytes, self.max_total_bytes, url)?;
        self.in_flight_bytes.fetch_add(bytes, Ordering::AcqRel);
        self.reserved += bytes;
        Ok(())
    }

    fn reserved(&self) -> usize {
        self.reserved
    }

    /// Disarm the guard after its reservation has been accounted for at commit time.
    fn disarm(&mut self) -> usize {
        let taken = self.reserved;
        self.reserved = 0;
        if taken > 0 {
            self.in_flight_bytes.fetch_sub(taken, Ordering::AcqRel);
        }
        taken
    }
}

impl Drop for ReservationGuard {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.budget_used.fetch_sub(self.reserved, Ordering::AcqRel);
            self.in_flight_bytes
                .fetch_sub(self.reserved, Ordering::AcqRel);
            self.reserved = 0;
        }
    }
}

fn reserve_budget(
    budget_used: &AtomicUsize,
    bytes: usize,
    max_total_bytes: usize,
    url: &Url,
) -> FsResult<()> {
    if bytes == 0 {
        return Ok(());
    }
    budget_used
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            let next = cur.checked_add(bytes)?;
            (next <= max_total_bytes).then_some(next)
        })
        .map(|_| ())
        .map_err(|cur| {
            FsError::new(
                FsErrorCode::Unknown,
                Some(url.clone()),
                format!(
                    "total memory usage {} exceeds max_total_bytes limit of {max_total_bytes}",
                    cur.saturating_add(bytes)
                ),
            )
        })
}

fn adjust_budget(
    budget_used: &AtomicUsize,
    delta: isize,
    max_total_bytes: usize,
    url: &Url,
) -> FsResult<()> {
    if delta > 0 {
        reserve_budget(budget_used, delta as usize, max_total_bytes, url)?;
    } else if delta < 0 {
        budget_used.fetch_sub(delta.unsigned_abs(), Ordering::AcqRel);
    }
    Ok(())
}

/// Pure-Rust in-memory virtual filesystem provider.
pub struct MemoryFs {
    capabilities: Capabilities,
    clock: ClockFn,
    quotas: MemoryQuotas,
    budget_used: Arc<AtomicUsize>,
    in_flight_bytes: Arc<AtomicUsize>,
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

    /// Default maximum number of stored entries (files and directories).
    pub const DEFAULT_MAX_ENTRIES: usize = 65_536;

    /// Default maximum UTF-8 byte length of any single path segment (POSIX `NAME_MAX`).
    pub const DEFAULT_MAX_SEGMENT_BYTES: usize = 255;

    /// Default maximum path nesting depth (segments below root).
    pub const DEFAULT_MAX_PATH_DEPTH: usize = 64;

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
            quotas: MemoryQuotas {
                max_file_bytes: Self::DEFAULT_MAX_FILE_BYTES,
                max_total_bytes: Self::DEFAULT_MAX_TOTAL_BYTES,
                max_entries: Self::DEFAULT_MAX_ENTRIES,
                max_segment_bytes: Self::DEFAULT_MAX_SEGMENT_BYTES,
                max_path_depth: Self::DEFAULT_MAX_PATH_DEPTH,
            },
            budget_used: Arc::new(AtomicUsize::new(0)),
            in_flight_bytes: Arc::new(AtomicUsize::new(0)),
            state: Arc::new(RwLock::new(MemoryState {
                roots: BTreeMap::new(),
                total_bytes: 0,
                total_entries: 0,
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
        self.quotas.max_file_bytes = max_file_bytes;
        self
    }

    /// Set the maximum allowed aggregate byte size across all stored files.
    pub fn with_max_total_bytes(mut self, max_total_bytes: usize) -> Self {
        self.quotas.max_total_bytes = max_total_bytes;
        self
    }

    /// Set the maximum allowed total number of files and directories.
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.quotas.max_entries = max_entries;
        self
    }

    /// Set the maximum allowed UTF-8 byte length of any single path segment.
    pub fn with_max_segment_bytes(mut self, max_segment_bytes: usize) -> Self {
        self.quotas.max_segment_bytes = max_segment_bytes;
        self
    }

    /// Set the maximum allowed path depth (number of segments below root).
    pub fn with_max_path_depth(mut self, max_path_depth: usize) -> Self {
        self.quotas.max_path_depth = max_path_depth;
        self
    }

    fn locate(&self, url: &Url) -> FsResult<Location> {
        locate_with_limits(
            url,
            self.quotas.max_segment_bytes,
            self.quotas.max_path_depth,
        )
    }

    /// Populate initial entries under `mount_prefix` (e.g. `"memory:"`, `"memory://app/"`, or `""`).
    pub fn populate(
        &self,
        mount_prefix: &str,
        tree: &BTreeMap<String, MemoryTree>,
    ) -> FsResult<()> {
        let scope = Scope::parse(mount_prefix)?;
        let now = (self.clock)();
        let detached = {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            let old_total_bytes = state.total_bytes;
            let mut projected_total = state.total_bytes;
            let mut projected_entries = state.total_entries;
            let mut planned_files = HashMap::new();
            let mut planned_dirs = HashSet::new();
            validate_populate_tree(
                &state,
                tree,
                &scope,
                scope.base.as_ref(),
                now,
                self.quotas,
                &mut projected_total,
                &mut projected_entries,
                &mut planned_files,
                &mut planned_dirs,
            )?;
            let byte_delta = projected_total as isize - old_total_bytes as isize;
            if byte_delta > 0 {
                let err_url = scope
                    .base
                    .clone()
                    .unwrap_or_else(|| Url::parse("memory:///").expect("valid fallback URL"));
                reserve_budget(
                    &self.budget_used,
                    byte_delta as usize,
                    self.quotas.max_total_bytes,
                    &err_url,
                )?;
            }
            let mut detached = Vec::new();
            let res = populate_tree(
                &mut state,
                tree,
                &scope,
                scope.base.as_ref(),
                now,
                self.quotas,
                &mut detached,
            );
            let actual_delta = state.total_bytes as isize - old_total_bytes as isize;
            let reserved_delta = byte_delta.max(0);
            let diff = actual_delta - reserved_delta;
            if diff > 0 {
                let add = diff as usize;
                self.budget_used
                    .update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        cur.saturating_add(add)
                    });
            } else if diff < 0 {
                let sub = diff.unsigned_abs();
                self.budget_used
                    .update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        cur.saturating_sub(sub)
                    });
            }
            res?;
            detached
        };
        drop(detached);
        Ok(())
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
            self.quotas.max_file_bytes,
            self.quotas.max_total_bytes,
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
    pub fn debug_accounting(&self) -> (usize, usize, usize) {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        (
            state.total_bytes,
            state.total_entries,
            self.in_flight_bytes.load(Ordering::Acquire),
        )
    }

    #[doc(hidden)]
    pub fn debug_state_weak(&self) -> std::sync::Weak<dyn std::any::Any + Send + Sync> {
        let cloned = Arc::clone(&self.state);
        let erased: Arc<dyn std::any::Any + Send + Sync> = cloned;
        Arc::downgrade(&erased)
    }
}

fn check_entry_quota(
    current_entries: usize,
    old_entries: usize,
    new_entries: usize,
    max_entries: usize,
    url: &Url,
) -> FsResult<usize> {
    let next_entries = current_entries
        .saturating_sub(old_entries)
        .checked_add(new_entries)
        .ok_or_else(|| {
            FsError::new(
                FsErrorCode::Unknown,
                Some(url.clone()),
                format!("entry count exceeds max_entries limit of {max_entries}"),
            )
        })?;
    if next_entries > max_entries {
        return Err(FsError::new(
            FsErrorCode::Unknown,
            Some(url.clone()),
            format!("entry count {next_entries} exceeds max_entries limit of {max_entries}"),
        ));
    }
    Ok(next_entries)
}

async fn collect_stream_reserved(
    mut stream: ByteStream,
    guard: &mut ReservationGuard,
    max_file_bytes: usize,
    existing_append_len: usize,
    reclaimable: usize,
    url: &Url,
) -> FsResult<Vec<u8>> {
    let mut chunks = Vec::new();
    let mut total = 0usize;
    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        if bytes.is_empty() {
            continue;
        }
        let next_total = total.checked_add(bytes.len()).ok_or_else(|| {
            FsError::new(
                FsErrorCode::Unknown,
                Some(url.clone()),
                format!("payload size exceeds max_file_bytes limit of {max_file_bytes}"),
            )
        })?;
        let projected_file_len = existing_append_len.checked_add(next_total).ok_or_else(|| {
            FsError::new(
                FsErrorCode::Unknown,
                Some(url.clone()),
                format!("payload size exceeds max_file_bytes limit of {max_file_bytes}"),
            )
        })?;
        if projected_file_len > max_file_bytes {
            return Err(FsError::new(
                FsErrorCode::Unknown,
                Some(url.clone()),
                format!(
                    "payload size {projected_file_len} exceeds max_file_bytes limit of {max_file_bytes}"
                ),
            ));
        }
        let prev_over = total.saturating_sub(reclaimable);
        let next_over = next_total.saturating_sub(reclaimable);
        let need_reserve = next_over.saturating_sub(prev_over);
        guard.reserve(need_reserve, url)?;
        total = next_total;
        chunks.push(bytes);
    }
    if chunks.len() == 1 {
        return Ok(chunks.pop().unwrap_or_default());
    }
    let mut out = Vec::new();
    out.try_reserve_exact(total).map_err(|err| {
        FsError::new(
            FsErrorCode::Unknown,
            Some(url.clone()),
            format!("failed to allocate {total} bytes for stream buffer: {err}"),
        )
    })?;
    for chunk in chunks {
        out.extend_from_slice(&chunk);
    }
    Ok(out)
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

fn resize_content(
    content: &mut Arc<Vec<u8>>,
    new_len: usize,
    url: &Url,
) -> FsResult<Option<Arc<Vec<u8>>>> {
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
        Ok(None)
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
        let old = std::mem::replace(content, Arc::new(fresh));
        Ok(Some(old))
    }
}

fn append_content(
    content: &mut Arc<Vec<u8>>,
    suffix: &[u8],
    url: &Url,
) -> FsResult<Option<Arc<Vec<u8>>>> {
    if suffix.is_empty() {
        return Ok(None);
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
        Ok(None)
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
        let old = std::mem::replace(content, Arc::new(fresh));
        Ok(Some(old))
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_missing_ancestors(
    state: &MemoryState,
    root: &str,
    dir_names: &[String],
    url: &Url,
    max_entries: usize,
    projected_entries: &mut usize,
    planned_files: &HashMap<(String, Vec<String>), usize>,
    planned_dirs: &mut HashSet<(String, Vec<String>)>,
) -> FsResult<()> {
    let mut current_dir = state.roots.get(root);
    let mut prefix = Vec::with_capacity(dir_names.len());
    for seg in dir_names {
        prefix.push(seg.clone());
        let key = (root.to_owned(), prefix.clone());
        if planned_files.contains_key(&key) {
            return Err(FsError::new(
                FsErrorCode::NotADirectory,
                Some(url.clone()),
                format!("not a directory: {url}"),
            ));
        }
        let exists = match current_dir {
            Some(dir) => match dir.children.get(seg) {
                Some(Entry::Directory(sub)) => {
                    current_dir = Some(sub);
                    true
                }
                Some(Entry::File(_)) => {
                    return Err(FsError::new(
                        FsErrorCode::NotADirectory,
                        Some(url.clone()),
                        format!("not a directory: {url}"),
                    ));
                }
                None => {
                    current_dir = None;
                    false
                }
            },
            None => false,
        };
        if !exists && !planned_dirs.contains(&key) {
            *projected_entries = check_entry_quota(*projected_entries, 0, 1, max_entries, url)?;
            planned_dirs.insert(key);
        }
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
    quotas: MemoryQuotas,
    projected_total: &mut usize,
    projected_entries: &mut usize,
    planned_files: &mut HashMap<(String, Vec<String>), usize>,
    planned_dirs: &mut HashSet<(String, Vec<String>)>,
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
                let location =
                    locate_with_limits(&url, quotas.max_segment_bytes, quotas.max_path_depth)?;
                if location.directory || location.names.is_empty() {
                    return Err(FsError::new(
                        FsErrorCode::IsADirectory,
                        Some(url.clone()),
                        format!("expected a file at {url}"),
                    ));
                }
                plan_missing_ancestors(
                    state,
                    &location.root,
                    &location.names[..location.names.len() - 1],
                    &url,
                    quotas.max_entries,
                    projected_entries,
                    planned_files,
                    planned_dirs,
                )?;
                let path_key = (location.root.clone(), location.names.clone());
                if planned_dirs.contains(&path_key) {
                    return Err(FsError::new(
                        FsErrorCode::IsADirectory,
                        Some(url.clone()),
                        format!("expected a file at {url}"),
                    ));
                }
                let (old_len, old_entries) = if let Some(&planned) = planned_files.get(&path_key) {
                    (planned, 1)
                } else {
                    match state.lookup_entry(&location, now) {
                        Ok(Some(EntryRef::File(existing))) => (existing.content.len(), 1),
                        Ok(Some(EntryRef::Directory(_) | EntryRef::EmptyDir(_))) => {
                            return Err(FsError::new(
                                FsErrorCode::IsADirectory,
                                Some(url.clone()),
                                format!("expected a file at {url}"),
                            ));
                        }
                        Ok(None) => (0, 0),
                        Err(err) if err.code == FsErrorCode::NotFound => (0, 0),
                        Err(err) => return Err(err),
                    }
                };
                *projected_entries = check_entry_quota(
                    *projected_entries,
                    old_entries,
                    1,
                    quotas.max_entries,
                    &url,
                )?;
                *projected_total = check_quota(
                    *projected_total,
                    old_len,
                    bytes.len(),
                    quotas.max_file_bytes,
                    quotas.max_total_bytes,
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
                let location =
                    locate_with_limits(&dir_url, quotas.max_segment_bytes, quotas.max_path_depth)?;
                plan_missing_ancestors(
                    state,
                    &location.root,
                    &location.names,
                    &dir_url,
                    quotas.max_entries,
                    projected_entries,
                    planned_files,
                    planned_dirs,
                )?;
                validate_populate_tree(
                    state,
                    children,
                    scope,
                    Some(&dir_url),
                    now,
                    quotas,
                    projected_total,
                    projected_entries,
                    planned_files,
                    planned_dirs,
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
    quotas: MemoryQuotas,
    detached: &mut Vec<Entry>,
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
                let location =
                    locate_with_limits(&url, quotas.max_segment_bytes, quotas.max_path_depth)?;
                if location.directory || location.names.is_empty() {
                    return Err(FsError::new(
                        FsErrorCode::IsADirectory,
                        Some(url.clone()),
                        format!("expected a file at {url}"),
                    ));
                }
                let next_rev = state.revision + 1;
                let cloned = try_clone_bytes(bytes, &url)?;
                let new_len = cloned.len();
                let current_total = state.total_bytes;
                let (old_len, old_entries, prev_entry) = {
                    let (parent, name) = state
                        .lookup_parent_mut(&location, true, now)?
                        .ok_or_else(|| {
                            FsError::new(
                                FsErrorCode::IsADirectory,
                                Some(url.clone()),
                                format!("expected a file at {url}"),
                            )
                        })?;
                    let (old_len, old_entries) = match parent.children.get(&name) {
                        Some(Entry::File(existing)) => (existing.content.len(), 1usize),
                        Some(Entry::Directory(_)) => {
                            return Err(FsError::new(
                                FsErrorCode::IsADirectory,
                                Some(url.clone()),
                                format!("expected a file at {url}"),
                            ));
                        }
                        None => (0, 0),
                    };
                    let _ = check_quota(
                        current_total,
                        old_len,
                        new_len,
                        quotas.max_file_bytes,
                        quotas.max_total_bytes,
                        &url,
                    )?;
                    let file = FileNode {
                        content: Arc::new(cloned),
                        mtime_ms: now,
                        atime_ms: None,
                        mode: DEFAULT_FILE_MODE,
                        version: next_rev.to_string(),
                    };
                    let prev = parent.children.insert(name, Entry::File(file));
                    (old_len, old_entries, prev)
                };
                if let Some(prev) = prev_entry {
                    detached.push(prev);
                }
                state.adjust_ancestors(
                    &location.root,
                    &location.names[..location.names.len() - 1],
                    new_len as isize - old_len as isize,
                    1isize - old_entries as isize,
                );
                state.revision = next_rev;
            }
            MemoryTree::Dir(children) => {
                let mut dir_url = url.clone();
                if !dir_url.path().ends_with('/') {
                    let mut path = dir_url.path().to_owned();
                    path.push('/');
                    dir_url.set_path(&path);
                }
                let location =
                    locate_with_limits(&dir_url, quotas.max_segment_bytes, quotas.max_path_depth)?;
                state.ensure_dirs(&location.root, &location.names, &dir_url, now)?;
                populate_tree(
                    state,
                    children,
                    scope,
                    Some(&dir_url),
                    now,
                    quotas,
                    detached,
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
            let location = self.locate(&url)?;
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
            let location = self.locate(&url)?;
            if location.directory {
                return Err(FsError::new(
                    FsErrorCode::IsADirectory,
                    Some(url.clone()),
                    format!("is a directory: {url}"),
                ));
            }
            // Validate target and inspect existing size/entry headroom before consuming stream.
            let (pre_existing_len, pre_reclaimable) = {
                let now = (self.clock)();
                let state = self.state.read().unwrap_or_else(|e| e.into_inner());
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
                if existing_len.is_none() {
                    check_entry_quota(state.total_entries, 0, 1, self.quotas.max_entries, &url)?;
                }
                let append_existing = if options.append {
                    existing_len.unwrap_or(0)
                } else {
                    0
                };
                let reclaimable = if !options.append {
                    existing_len.unwrap_or(0)
                } else {
                    0
                };
                (append_existing, reclaimable)
            };

            // Stream body without holding the lock, reserving per-chunk headroom atomically.
            let mut guard = ReservationGuard::new(
                Arc::clone(&self.budget_used),
                Arc::clone(&self.in_flight_bytes),
                self.quotas.max_total_bytes,
            );
            let content = collect_stream_reserved(
                body,
                &mut guard,
                self.quotas.max_file_bytes,
                pre_existing_len,
                pre_reclaimable,
                &url,
            )
            .await?;

            // Re-validate and commit atomically; drop any overwritten entry/buffer outside lock.
            let (version, notifications, detached_entry, detached_buf) = {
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
                let old_entries = usize::from(existing_len.is_some());
                check_entry_quota(
                    state.total_entries,
                    old_entries,
                    1,
                    self.quotas.max_entries,
                    &url,
                )?;
                let (old_bytes, new_bytes) = if options.append
                    && let Some(old_len) = existing_len
                {
                    let new_len = old_len.checked_add(content.len()).ok_or_else(|| {
                        FsError::new(
                            FsErrorCode::Unknown,
                            Some(url.clone()),
                            format!(
                                "file size exceeds max_file_bytes limit of {}",
                                self.quotas.max_file_bytes
                            ),
                        )
                    })?;
                    let _ = self.check_quota(state.total_bytes, old_len, new_len, &url)?;
                    (old_len, new_len)
                } else {
                    let old_len = existing_len.unwrap_or(0);
                    let _ = self.check_quota(state.total_bytes, old_len, content.len(), &url)?;
                    (old_len, content.len())
                };
                let committed_delta = new_bytes as isize - old_bytes as isize;
                let budget_delta = committed_delta - guard.reserved() as isize;
                adjust_budget(
                    &self.budget_used,
                    budget_delta,
                    self.quotas.max_total_bytes,
                    &url,
                )?;

                let next_rev = state.revision + 1;
                let version = next_rev.to_string();
                let mut detached_entry: Option<Entry> = None;
                let mut detached_buf: Option<Arc<Vec<u8>>> = None;
                let write_res: FsResult<()> = (|| {
                    let (parent, name) = state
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
                        detached_buf = append_content(&mut existing.content, &content, &url)?;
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
                        detached_entry = place(parent, name, Entry::File(file), now);
                    }
                    Ok(())
                })();
                if let Err(err) = write_res {
                    // Roll back the budget adjustment; `guard` will still release its own reservation on drop.
                    let _ = adjust_budget(&self.budget_used, -budget_delta, usize::MAX, &url);
                    return Err(err);
                }
                let _ = guard.disarm();
                state.adjust_ancestors(
                    &location.root,
                    &location.names[..location.names.len() - 1],
                    committed_delta,
                    1isize - old_entries as isize,
                );
                state.revision = next_rev;
                let notes = state.collect_notifications(&location.root, &location.names, false);
                (version, notes, detached_entry, detached_buf)
            };
            drop(detached_entry);
            drop(detached_buf);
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
            let location = self.locate(&url)?;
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
            let location = self.locate(&url)?;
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
            let location = self.locate(&url)?;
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
            let location = self.locate(&url)?;
            if location.directory || location.names.is_empty() {
                return Err(FsError::new(
                    FsErrorCode::IsADirectory,
                    Some(url.clone()),
                    format!("is a directory: {url}"),
                ));
            }
            if size > self.quotas.max_file_bytes as u64 {
                return Err(FsError::new(
                    FsErrorCode::Unknown,
                    Some(url.clone()),
                    format!(
                        "file length {size} exceeds max_file_bytes limit of {}",
                        self.quotas.max_file_bytes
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
            let (notifications, detached_buf) = {
                let now = (self.clock)();
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                let current_total = state.total_bytes;
                let next_rev = state.revision + 1;
                let (bytes_delta, detached_buf) = match state.find_entry_mut(&location, now)? {
                    EntryMut::File(file) => {
                        let old_len = file.content.len();
                        let _ = self.check_quota(current_total, old_len, new_len, &url)?;
                        let delta = new_len as isize - old_len as isize;
                        adjust_budget(&self.budget_used, delta, self.quotas.max_total_bytes, &url)?;
                        let detached = match resize_content(&mut file.content, new_len, &url) {
                            Ok(old_buf) => old_buf,
                            Err(err) => {
                                let _ = adjust_budget(&self.budget_used, -delta, usize::MAX, &url);
                                return Err(err);
                            }
                        };
                        file.mtime_ms = now;
                        file.version = next_rev.to_string();
                        (delta, detached)
                    }
                    EntryMut::Directory(_) => {
                        return Err(FsError::new(
                            FsErrorCode::IsADirectory,
                            Some(url.clone()),
                            format!("is a directory: {url}"),
                        ));
                    }
                };
                state.adjust_ancestors(
                    &location.root,
                    &location.names[..location.names.len() - 1],
                    bytes_delta,
                    0,
                );
                state.revision = next_rev;
                let notes = state.collect_notifications(&location.root, &location.names, false);
                (notes, detached_buf)
            };
            drop(detached_buf);
            for (watcher, changed_url) in notifications {
                watcher.emit_change(changed_url);
            }
            Ok(())
        })
    }

    fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let from = self.locate(&src)?;
            let to = self.locate(&dest)?;
            let (notifications, detached) = {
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
                let moved_bytes = moved.subtree_bytes();
                let moved_entries = moved.subtree_entries();
                state.adjust_ancestors(
                    &from.root,
                    &from.names[..from.names.len() - 1],
                    -(moved_bytes as isize),
                    -(moved_entries as isize),
                );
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
                let replaced_bytes = replaced.as_ref().map_or(0, Entry::subtree_bytes);
                let replaced_entries = replaced.as_ref().map_or(0, Entry::subtree_entries);
                state.adjust_ancestors(
                    &to.root,
                    &to.names[..to.names.len() - 1],
                    moved_bytes as isize - replaced_bytes as isize,
                    moved_entries as isize - replaced_entries as isize,
                );
                if replaced_bytes > 0 {
                    self.budget_used.fetch_sub(replaced_bytes, Ordering::AcqRel);
                }
                (notes, replaced)
            };
            drop(detached);
            for (watcher, changed_url) in notifications {
                watcher.emit_change(changed_url);
            }
            Ok(())
        })
    }

    fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let location = self.locate(&url)?;
            let now = (self.clock)();
            let detached = {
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
                let removed = {
                    let (parent, name) = state
                        .lookup_parent_mut(&location, false, now)?
                        .expect("non-root entry");
                    unlink(parent, &name, now)
                };
                if let Some(ref removed_entry) = removed {
                    let removed_bytes = removed_entry.subtree_bytes();
                    let removed_entries = removed_entry.subtree_entries();
                    state.adjust_ancestors(
                        &location.root,
                        &location.names[..location.names.len() - 1],
                        -(removed_bytes as isize),
                        -(removed_entries as isize),
                    );
                    if removed_bytes > 0 {
                        self.budget_used.fetch_sub(removed_bytes, Ordering::AcqRel);
                    }
                }
                removed
            };
            drop(detached);
            Ok(())
        })
    }

    fn stat(&self, url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        Box::pin(async move {
            let location = self.locate(&url)?;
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
            let location = self.locate(&url)?;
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
            let location = self.locate(&url)?;
            let now = (self.clock)();
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            if !recursive {
                if location.names.is_empty() {
                    return Err(FsError::new(
                        FsErrorCode::AlreadyExists,
                        Some(url.clone()),
                        format!("file already exists: {url}"),
                    ));
                }
                let existing = state.lookup_entry(&location, now)?;
                if existing.is_some() {
                    return Err(FsError::new(
                        FsErrorCode::AlreadyExists,
                        Some(url.clone()),
                        format!("file already exists: {url}"),
                    ));
                }
                check_entry_quota(state.total_entries, 0, 1, self.quotas.max_entries, &url)?;
                let (parent, name) = state
                    .lookup_parent_mut(&location, false, now)?
                    .expect("verified non-root entry");
                let _ = place(parent, name, Entry::Directory(DirNode::new(now)), now);
                state.adjust_ancestors(
                    &location.root,
                    &location.names[..location.names.len() - 1],
                    0,
                    1,
                );
                return Ok(());
            }
            if location.names.is_empty() {
                state.ensure_root(&location.root, now);
                return Ok(());
            }
            let missing = state.count_missing_dirs(&location.root, &location.names, &url, true)?;
            if missing == 0 {
                return Ok(());
            }
            check_entry_quota(
                state.total_entries,
                0,
                missing,
                self.quotas.max_entries,
                &url,
            )?;
            state.ensure_dirs(&location.root, &location.names, &url, now)?;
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
            let from = self.locate(&src)?;
            let to = self.locate(&dest)?;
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
            let (notifications, detached) = {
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
                let (old_dest_len, old_dest_entries) = match state.lookup_entry(&to, now)? {
                    Some(EntryRef::File(existing)) => (existing.content.len(), 1usize),
                    _ => (0, 0),
                };
                check_entry_quota(
                    state.total_entries,
                    old_dest_entries,
                    1,
                    self.quotas.max_entries,
                    &dest,
                )?;
                let src_len = src_content.len();
                let _ = self.check_quota(state.total_bytes, old_dest_len, src_len, &dest)?;
                let bytes_delta = src_len as isize - old_dest_len as isize;
                adjust_budget(
                    &self.budget_used,
                    bytes_delta,
                    self.quotas.max_total_bytes,
                    &dest,
                )?;
                let new_file = state.create_file(src_content, now, Some(src_mode));
                let replaced = {
                    let (parent, name) = state
                        .lookup_parent_mut(&to, false, now)?
                        .expect("verified non-root target");
                    place(parent, name, Entry::File(new_file), now)
                };
                state.adjust_ancestors(
                    &to.root,
                    &to.names[..to.names.len() - 1],
                    bytes_delta,
                    1isize - old_dest_entries as isize,
                );
                let notes = state.collect_notifications(&to.root, &to.names, false);
                (notes, replaced)
            };
            drop(detached);
            for (watcher, changed_url) in notifications {
                watcher.emit_change(changed_url);
            }
            Ok(())
        })
    }

    fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
        let location = self.locate(watcher.url())?;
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

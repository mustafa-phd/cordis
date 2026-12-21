use std::cmp::{Ordering as CmpOrdering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant};

use cordis_fs::{
    create_filter, is_temporary_file, FilterPredicate, FsError, FsErrorCode, FsResult,
    WatchDisposer, WatchEvent, WatchEventKind, WatchFilter, Watcher,
};
use notify::{
    Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
};
use url::Url;

use crate::error::{classify_io_error, to_fs_error, Operation};

/// Default capacity of the bounded watch event channel between `notify` and the worker thread.
const WATCH_CHANNEL_CAPACITY: usize = 4096;

/// Map a [`notify::ErrorKind`] to an [`FsErrorCode`].
pub fn classify_notify_error(kind: &notify::ErrorKind) -> FsErrorCode {
    match kind {
        notify::ErrorKind::PathNotFound => FsErrorCode::NotFound,
        notify::ErrorKind::MaxFilesWatch => FsErrorCode::Busy,
        notify::ErrorKind::Io(io_err) => classify_io_error(io_err, Operation::Stat),
        notify::ErrorKind::WatchNotFound
        | notify::ErrorKind::InvalidConfig(_)
        | notify::ErrorKind::Generic(_) => FsErrorCode::Unknown,
    }
}

/// Convert a [`notify::Error`] into an [`FsError`] preserving the original error as cause.
pub fn notify_error_to_fs_error(err: notify::Error, url: &Url) -> FsError {
    let code = classify_notify_error(&err.kind);
    let message = err.to_string();
    FsError::new(code, Some(url.clone()), message).with_cause(err)
}

fn path_to_dir_url(path: &Path, fallback: &Url) -> Url {
    Url::from_directory_path(path)
        .or_else(|_| Url::from_file_path(path))
        .unwrap_or_else(|_| fallback.clone())
}

fn is_non_regular_special(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let ft = meta.file_type();
    !ft.is_file() && !ft.is_dir() && !ft.is_symlink()
}

fn is_temporary_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(is_temporary_file)
}

fn is_transient_not_found(err: &notify::Error) -> bool {
    match &err.kind {
        notify::ErrorKind::PathNotFound | notify::ErrorKind::WatchNotFound => true,
        notify::ErrorKind::Io(io_err) => io_err.kind() == io::ErrorKind::NotFound,
        _ => false,
    }
}

fn is_symlink_loop_or_not_found(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound
        || classify_io_error(err, Operation::Stat) == FsErrorCode::InvalidPath
}

/// Map a [`notify::EventKind`] to a [`WatchEventKind`], returning `None` for ignored access/other events.
pub(crate) fn map_event_kind(kind: &EventKind) -> Option<WatchEventKind> {
    match kind {
        EventKind::Create(_) => Some(WatchEventKind::Create),
        EventKind::Modify(_) => Some(WatchEventKind::Modify),
        EventKind::Remove(_) => Some(WatchEventKind::Remove),
        EventKind::Any => Some(WatchEventKind::Any),
        EventKind::Access(_) | EventKind::Other => None,
    }
}

/// Coalesce two consecutive [`WatchEventKind`] values for the same path while preserving
/// the most significant lifecycle transition.
pub(crate) fn merge_event_kind(prev: WatchEventKind, next: WatchEventKind) -> WatchEventKind {
    match (prev, next) {
        (_, WatchEventKind::Remove) => WatchEventKind::Remove,
        (_, WatchEventKind::RemoveDir) => WatchEventKind::RemoveDir,
        (_, WatchEventKind::CreateDir) => WatchEventKind::CreateDir,
        (WatchEventKind::Remove | WatchEventKind::RemoveDir, WatchEventKind::Create) => {
            WatchEventKind::Create
        }
        (
            WatchEventKind::Remove | WatchEventKind::RemoveDir,
            WatchEventKind::Modify | WatchEventKind::Any,
        ) => WatchEventKind::Modify,
        (
            WatchEventKind::Create,
            WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Any,
        ) => WatchEventKind::Create,
        (WatchEventKind::Modify, WatchEventKind::Modify | WatchEventKind::Any) => {
            WatchEventKind::Modify
        }
        (WatchEventKind::Modify, WatchEventKind::Create) => WatchEventKind::Create,
        (WatchEventKind::CreateDir, WatchEventKind::Create) => WatchEventKind::Create,
        (WatchEventKind::CreateDir, WatchEventKind::Modify | WatchEventKind::Any) => {
            WatchEventKind::Modify
        }
        (WatchEventKind::Any, other) => other,
    }
}

fn relative_posix(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        let s = comp.as_os_str().to_str()?;
        parts.push(s);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

enum CompiledFilter {
    Patterns(FilterPredicate),
    Predicate(FilterPredicate),
}

fn compile_filter(filter: &WatchFilter) -> FsResult<CompiledFilter> {
    let pred = create_filter(filter)?;
    Ok(match filter {
        WatchFilter::Patterns(_) => CompiledFilter::Patterns(pred),
        WatchFilter::Predicate(_) => CompiledFilter::Predicate(pred),
    })
}

fn passes_filter(filter: &CompiledFilter, rel: &str, is_dir: bool) -> bool {
    match filter {
        CompiledFilter::Patterns(pred) => pred(rel, is_dir),
        CompiledFilter::Predicate(pred) => {
            for (pos, _) in rel.match_indices('/') {
                if !pred(&rel[..pos], true) {
                    return false;
                }
            }
            pred(rel, is_dir)
        }
    }
}

/// Internal abstraction over OS directory watch registration to enable deterministic unit tests.
trait OsWatcher: Send {
    fn watch(&mut self, path: &Path, recursive_mode: RecursiveMode) -> notify::Result<()>;
    fn unwatch(&mut self, path: &Path) -> notify::Result<()>;
}

impl OsWatcher for RecommendedWatcher {
    fn watch(&mut self, path: &Path, recursive_mode: RecursiveMode) -> notify::Result<()> {
        NotifyWatcher::watch(self, path, recursive_mode)
    }

    fn unwatch(&mut self, path: &Path) -> notify::Result<()> {
        NotifyWatcher::unwatch(self, path)
    }
}

struct WatchRegistry {
    notify_watcher: Option<Box<dyn OsWatcher>>,
    /// Maps each watched logical directory path to its canonical on-disk target directory.
    logical_to_canonical: HashMap<PathBuf, PathBuf>,
    /// Reverse index mapping each canonical target directory to all logical aliases watching it.
    canonical_to_logicals: HashMap<PathBuf, HashSet<PathBuf>>,
    /// Reference count of active logical watches per canonical OS watch handle.
    canonical_refcounts: HashMap<PathBuf, usize>,
    /// Parent-to-children adjacency map over logical directory paths for O(k) subtree unwatch.
    children: HashMap<PathBuf, HashSet<PathBuf>>,
    /// Reverse parent pointer for O(1) parent detachment and ancestor traversal.
    parent_of: HashMap<PathBuf, PathBuf>,
}

impl WatchRegistry {
    fn new(notify_watcher: Box<dyn OsWatcher>) -> Self {
        Self {
            notify_watcher: Some(notify_watcher),
            logical_to_canonical: HashMap::new(),
            canonical_to_logicals: HashMap::new(),
            canonical_refcounts: HashMap::new(),
            children: HashMap::new(),
            parent_of: HashMap::new(),
        }
    }

    fn register_dir(
        &mut self,
        logical_dir: PathBuf,
        canonical_dir: PathBuf,
        parent_logical: Option<&Path>,
    ) -> notify::Result<bool> {
        if let Some(existing_canon) = self.logical_to_canonical.get(&logical_dir) {
            if *existing_canon == canonical_dir {
                return Ok(false);
            }
            unwatch_dir_tree(self, &logical_dir);
        }

        if let Some(count) = self.canonical_refcounts.get_mut(&canonical_dir) {
            *count += 1;
        } else {
            let Some(nw) = self.notify_watcher.as_mut() else {
                return Ok(false);
            };
            nw.watch(&canonical_dir, RecursiveMode::NonRecursive)?;
            self.canonical_refcounts.insert(canonical_dir.clone(), 1);
        }

        self.logical_to_canonical
            .insert(logical_dir.clone(), canonical_dir.clone());
        self.canonical_to_logicals
            .entry(canonical_dir)
            .or_default()
            .insert(logical_dir.clone());

        if let Some(parent) = parent_logical {
            if parent != logical_dir {
                self.children
                    .entry(parent.to_path_buf())
                    .or_default()
                    .insert(logical_dir.clone());
                self.parent_of.insert(logical_dir, parent.to_path_buf());
            }
        }

        Ok(true)
    }

    fn ancestor_canonicals(&self, start_logical: Option<&Path>) -> HashSet<PathBuf> {
        let mut ancestors = HashSet::new();
        let mut seen_logical = HashSet::new();
        let mut current = start_logical.map(Path::to_path_buf);
        while let Some(logical) = current {
            if !seen_logical.insert(logical.clone()) {
                break;
            }
            if let Some(canon) = self.logical_to_canonical.get(&logical) {
                ancestors.insert(canon.clone());
            }
            current = self.parent_of.get(&logical).cloned();
        }
        ancestors
    }

    /// Map a canonical OS event path to all logical paths aliasing it in O(1) per alias.
    fn map_canonical_event_path(&self, event_path: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let (Some(parent), Some(file_name)) = (event_path.parent(), event_path.file_name()) {
            if let Some(parent_aliases) = self.canonical_to_logicals.get(parent) {
                for logical_parent in parent_aliases {
                    out.push(logical_parent.join(file_name));
                }
            }
        }
        if let Some(self_aliases) = self.canonical_to_logicals.get(event_path) {
            for logical_self in self_aliases {
                if !out.contains(logical_self) {
                    out.push(logical_self.clone());
                }
            }
        }
        out
    }

    fn watched_logical_dirs(&self) -> HashSet<PathBuf> {
        self.logical_to_canonical.keys().cloned().collect()
    }

    #[cfg(test)]
    fn watched_canonical_dirs(&self) -> HashSet<PathBuf> {
        self.canonical_refcounts.keys().cloned().collect()
    }

    fn dispose(&mut self) {
        if let Some(mut nw) = self.notify_watcher.take() {
            for (canonical_dir, _) in self.canonical_refcounts.drain() {
                let _ = nw.unwatch(&canonical_dir);
            }
        } else {
            self.canonical_refcounts.clear();
        }
        self.logical_to_canonical.clear();
        self.canonical_to_logicals.clear();
        self.children.clear();
        self.parent_of.clear();
    }
}

enum WalkFrame {
    Enter {
        logical: PathBuf,
        canonical: PathBuf,
        parent: Option<PathBuf>,
        is_start: bool,
    },
    Exit(PathBuf),
}

#[allow(clippy::too_many_arguments)]
fn register_dir_tree(
    registry: &mut WatchRegistry,
    watch_root: &Path,
    start_logical: &Path,
    parent_logical: Option<&Path>,
    filter: Option<&CompiledFilter>,
    watcher: &Watcher,
    strict_start: bool,
    collect_files: bool,
    stop_flag: &AtomicBool,
) -> FsResult<Vec<PathBuf>> {
    if stop_flag.load(Ordering::Acquire) {
        return Ok(Vec::new());
    }

    let start_canonical = match std::fs::canonicalize(start_logical) {
        Ok(canon) => canon,
        Err(err) if strict_start => {
            return Err(to_fs_error(err, watcher.url(), Operation::Stat));
        }
        Err(err) if is_symlink_loop_or_not_found(&err) => {
            return Ok(Vec::new());
        }
        Err(err) => {
            let dir_url = path_to_dir_url(start_logical, watcher.url());
            watcher.emit_error(to_fs_error(err, &dir_url, Operation::Stat));
            return Ok(Vec::new());
        }
    };

    let mut visited_ancestors = registry.ancestor_canonicals(parent_logical);
    if visited_ancestors.contains(&start_canonical) {
        return Ok(Vec::new());
    }

    let mut discovered_files = Vec::new();
    let mut stack = vec![WalkFrame::Enter {
        logical: start_logical.to_path_buf(),
        canonical: start_canonical,
        parent: parent_logical.map(Path::to_path_buf),
        is_start: true,
    }];

    while let Some(frame) = stack.pop() {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        match frame {
            WalkFrame::Exit(canonical) => {
                visited_ancestors.remove(&canonical);
            }
            WalkFrame::Enter {
                logical,
                canonical,
                parent,
                is_start,
            } => {
                if !visited_ancestors.insert(canonical.clone()) {
                    continue;
                }
                stack.push(WalkFrame::Exit(canonical.clone()));

                match registry.register_dir(logical.clone(), canonical.clone(), parent.as_deref()) {
                    Ok(_) => {}
                    Err(err) if strict_start && is_start => {
                        return Err(notify_error_to_fs_error(err, watcher.url()));
                    }
                    Err(err) if is_transient_not_found(&err) => {
                        continue;
                    }
                    Err(err) => {
                        let dir_url = path_to_dir_url(&logical, watcher.url());
                        watcher.emit_error(notify_error_to_fs_error(err, &dir_url));
                        continue;
                    }
                }

                let entries = match std::fs::read_dir(&canonical) {
                    Ok(entries) => entries,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        let dir_url = path_to_dir_url(&logical, watcher.url());
                        watcher.emit_error(to_fs_error(err, &dir_url, Operation::Readdir));
                        continue;
                    }
                };

                for entry_res in entries {
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(entry) = entry_res else {
                        continue;
                    };
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    let name = entry.file_name();
                    let child_logical = logical.join(&name);

                    if ft.is_dir() {
                        if let Some(f) = filter {
                            let Some(rel) = relative_posix(watch_root, &child_logical) else {
                                continue;
                            };
                            if !passes_filter(f, &rel, true) {
                                continue;
                            }
                        }
                        let child_canonical = canonical.join(&name);
                        if !visited_ancestors.contains(&child_canonical)
                            && !registry.logical_to_canonical.contains_key(&child_logical)
                        {
                            stack.push(WalkFrame::Enter {
                                logical: child_logical,
                                canonical: child_canonical,
                                parent: Some(logical.clone()),
                                is_start: false,
                            });
                        }
                    } else if ft.is_symlink() {
                        match std::fs::metadata(&child_logical) {
                            Ok(meta) if meta.is_dir() => {
                                if let Some(f) = filter {
                                    let Some(rel) = relative_posix(watch_root, &child_logical)
                                    else {
                                        continue;
                                    };
                                    if !passes_filter(f, &rel, true) {
                                        continue;
                                    }
                                }
                                match std::fs::canonicalize(&child_logical) {
                                    Ok(child_canonical) => {
                                        if !visited_ancestors.contains(&child_canonical)
                                            && !registry
                                                .logical_to_canonical
                                                .contains_key(&child_logical)
                                        {
                                            stack.push(WalkFrame::Enter {
                                                logical: child_logical,
                                                canonical: child_canonical,
                                                parent: Some(logical.clone()),
                                                is_start: false,
                                            });
                                        }
                                    }
                                    Err(err) if is_symlink_loop_or_not_found(&err) => continue,
                                    Err(err) => {
                                        let dir_url =
                                            path_to_dir_url(&child_logical, watcher.url());
                                        watcher.emit_error(to_fs_error(
                                            err,
                                            &dir_url,
                                            Operation::Stat,
                                        ));
                                    }
                                }
                            }
                            Ok(meta) if collect_files && meta.is_file() => {
                                if let Some(f) = filter {
                                    let Some(rel) = relative_posix(watch_root, &child_logical)
                                    else {
                                        continue;
                                    };
                                    if !passes_filter(f, &rel, false) {
                                        continue;
                                    }
                                }
                                discovered_files.push(child_logical);
                            }
                            Ok(_) => {}
                            Err(err) if is_symlink_loop_or_not_found(&err) => continue,
                            Err(err) => {
                                let dir_url = path_to_dir_url(&child_logical, watcher.url());
                                watcher.emit_error(to_fs_error(err, &dir_url, Operation::Stat));
                            }
                        }
                    } else if collect_files && ft.is_file() {
                        if let Some(f) = filter {
                            let Some(rel) = relative_posix(watch_root, &child_logical) else {
                                continue;
                            };
                            if !passes_filter(f, &rel, false) {
                                continue;
                            }
                        }
                        discovered_files.push(child_logical);
                    }
                }
            }
        }
    }

    Ok(discovered_files)
}

fn unwatch_dir_tree(registry: &mut WatchRegistry, logical_path: &Path) -> bool {
    if !registry.logical_to_canonical.contains_key(logical_path) {
        return false;
    }

    // Detach from parent in O(1)
    if let Some(parent) = registry.parent_of.remove(logical_path) {
        if let Some(siblings) = registry.children.get_mut(&parent) {
            siblings.remove(logical_path);
            if siblings.is_empty() {
                registry.children.remove(&parent);
            }
        }
    }

    // Traverse and unwatch only descendants in O(k) time
    let mut stack = vec![logical_path.to_path_buf()];
    while let Some(curr) = stack.pop() {
        if let Some(child_set) = registry.children.remove(&curr) {
            for child in child_set {
                registry.parent_of.remove(&child);
                stack.push(child);
            }
        }
        if let Some(canonical) = registry.logical_to_canonical.remove(&curr) {
            if let Some(aliases) = registry.canonical_to_logicals.get_mut(&canonical) {
                aliases.remove(&curr);
                if aliases.is_empty() {
                    registry.canonical_to_logicals.remove(&canonical);
                }
            }
            if let Some(count) = registry.canonical_refcounts.get_mut(&canonical) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    registry.canonical_refcounts.remove(&canonical);
                    if let Some(nw) = registry.notify_watcher.as_mut() {
                        let _ = nw.unwatch(&canonical);
                    }
                }
            }
        }
    }

    true
}

enum WatchMsg {
    Event(Event),
    Error(notify::Error),
    Dispose,
}

struct EventProcessor {
    watcher: Arc<Watcher>,
    registry: Arc<Mutex<WatchRegistry>>,
    canonical_root: PathBuf,
    target_file: PathBuf,
    is_file: bool,
    keep: Option<CompiledFilter>,
    stop_flag: Arc<AtomicBool>,
}

impl EventProcessor {
    fn process(&self, event: Event) -> Vec<(PathBuf, WatchEvent)> {
        let Some(kind) = map_event_kind(&event.kind) else {
            return Vec::new();
        };
        let mut out = Vec::new();

        for raw_path in event.paths {
            if self.stop_flag.load(Ordering::Acquire) {
                break;
            }
            if self.is_file {
                if raw_path != self.target_file {
                    continue;
                }
                if is_non_regular_special(&raw_path) {
                    continue;
                }
                // Drop directory change events even in single-file watch mode.
                if let Ok(meta) = std::fs::metadata(&raw_path) {
                    if meta.is_dir() {
                        let dir_kind = match kind {
                            WatchEventKind::Create => WatchEventKind::CreateDir,
                            WatchEventKind::Remove => WatchEventKind::RemoveDir,
                            WatchEventKind::Modify
                            | WatchEventKind::Any
                            | WatchEventKind::CreateDir
                            | WatchEventKind::RemoveDir => continue,
                        };
                        if let Ok(url) = Url::from_file_path(&raw_path) {
                            out.push((
                                raw_path,
                                WatchEvent {
                                    url,
                                    kind: dir_kind,
                                },
                            ));
                        }
                        continue;
                    }
                } else if kind == WatchEventKind::Remove
                    && matches!(
                        event.kind,
                        EventKind::Remove(notify::event::RemoveKind::Folder)
                    )
                {
                    if let Ok(url) = Url::from_file_path(&raw_path) {
                        out.push((
                            raw_path,
                            WatchEvent {
                                url,
                                kind: WatchEventKind::RemoveDir,
                            },
                        ));
                    }
                    continue;
                }
                if let Ok(url) = Url::from_file_path(&raw_path) {
                    out.push((raw_path, WatchEvent { url, kind }));
                }
                continue;
            }

            let logical_paths = {
                let reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                let mapped = reg.map_canonical_event_path(&raw_path);
                if mapped.is_empty() && raw_path.starts_with(&self.canonical_root) {
                    vec![raw_path]
                } else {
                    mapped
                }
            };

            for path in logical_paths {
                if self.stop_flag.load(Ordering::Acquire) {
                    break;
                }
                if is_non_regular_special(&path) || is_temporary_path(&path) {
                    continue;
                }

                let Some(rel) = relative_posix(&self.canonical_root, &path) else {
                    if kind == WatchEventKind::Remove && path == self.canonical_root {
                        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                        unwatch_dir_tree(&mut reg, &path);
                    }
                    continue;
                };

                let emitted_kind = match kind {
                    WatchEventKind::Remove => {
                        let was_watched_dir = {
                            let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                            unwatch_dir_tree(&mut reg, &path)
                        };
                        let is_dir = was_watched_dir
                            || matches!(
                                event.kind,
                                EventKind::Remove(notify::event::RemoveKind::Folder)
                            );
                        if let Some(ref filter) = self.keep {
                            if !passes_filter(filter, &rel, is_dir) {
                                continue;
                            }
                        }
                        if is_dir {
                            WatchEventKind::RemoveDir
                        } else {
                            WatchEventKind::Remove
                        }
                    }
                    WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Any => {
                        match std::fs::metadata(&path) {
                            Ok(meta) if meta.is_dir() => {
                                let kept = self
                                    .keep
                                    .as_ref()
                                    .is_none_or(|f| passes_filter(f, &rel, true));
                                if !kept {
                                    continue;
                                }
                                let discovered_files = {
                                    let canon_now = std::fs::canonicalize(&path).ok();
                                    let mut reg =
                                        self.registry.lock().unwrap_or_else(|e| e.into_inner());
                                    let needs_register = match (
                                        reg.logical_to_canonical.get(&path),
                                        canon_now.as_ref(),
                                    ) {
                                        (Some(existing), Some(current)) if existing == current => {
                                            false
                                        }
                                        (Some(_), _) => {
                                            unwatch_dir_tree(&mut reg, &path);
                                            true
                                        }
                                        (None, _) => true,
                                    };
                                    if needs_register {
                                        register_dir_tree(
                                            &mut reg,
                                            &self.canonical_root,
                                            &path,
                                            path.parent(),
                                            self.keep.as_ref(),
                                            &self.watcher,
                                            false,
                                            true,
                                            &self.stop_flag,
                                        )
                                        .unwrap_or_default()
                                    } else {
                                        Vec::new()
                                    }
                                };
                                for file_path in discovered_files {
                                    if is_temporary_path(&file_path) {
                                        continue;
                                    }
                                    if let Ok(file_url) = Url::from_file_path(&file_path) {
                                        out.push((
                                            file_path,
                                            WatchEvent {
                                                url: file_url,
                                                kind: WatchEventKind::Create,
                                            },
                                        ));
                                    }
                                }
                                // Drop directory Modify / Any notifications; only emit CreateDir on Create.
                                if kind == WatchEventKind::Create {
                                    WatchEventKind::CreateDir
                                } else {
                                    continue;
                                }
                            }
                            Ok(_) => {
                                // Regular file (or symlink to file). If it previously was a watched
                                // directory (e.g. symlink-to-dir replaced by file), unwatch it first.
                                {
                                    let mut reg =
                                        self.registry.lock().unwrap_or_else(|e| e.into_inner());
                                    if reg.logical_to_canonical.contains_key(&path) {
                                        unwatch_dir_tree(&mut reg, &path);
                                    }
                                }
                                if let Some(ref filter) = self.keep {
                                    if !passes_filter(filter, &rel, false) {
                                        continue;
                                    }
                                }
                                kind
                            }
                            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                                let was_watched_dir = {
                                    let mut reg =
                                        self.registry.lock().unwrap_or_else(|e| e.into_inner());
                                    unwatch_dir_tree(&mut reg, &path)
                                };
                                let is_dir = was_watched_dir
                                    || matches!(
                                        event.kind,
                                        EventKind::Create(notify::event::CreateKind::Folder)
                                            | EventKind::Remove(notify::event::RemoveKind::Folder)
                                    );
                                if let Some(ref filter) = self.keep {
                                    if !passes_filter(filter, &rel, is_dir) {
                                        continue;
                                    }
                                }
                                if is_dir {
                                    if kind == WatchEventKind::Create {
                                        WatchEventKind::CreateDir
                                    } else {
                                        continue;
                                    }
                                } else {
                                    kind
                                }
                            }
                            Err(err) => {
                                if classify_io_error(&err, Operation::Stat)
                                    != FsErrorCode::InvalidPath
                                {
                                    let err_url = path_to_dir_url(&path, self.watcher.url());
                                    self.watcher.emit_error(to_fs_error(
                                        err,
                                        &err_url,
                                        Operation::Stat,
                                    ));
                                }
                                continue;
                            }
                        }
                    }
                    WatchEventKind::CreateDir | WatchEventKind::RemoveDir => kind,
                };

                if let Ok(url) = Url::from_file_path(&path) {
                    out.push((
                        path,
                        WatchEvent {
                            url,
                            kind: emitted_kind,
                        },
                    ));
                }
            }
        }

        out
    }
}

struct PendingEntry {
    url: Url,
    kind: WatchEventKind,
    deadline: StdInstant,
    generation: u64,
}

#[derive(Eq, PartialEq)]
struct HeapItem {
    deadline: Reverse<StdInstant>,
    generation: u64,
    path: PathBuf,
}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.deadline
            .cmp(&other.deadline)
            .then_with(|| other.generation.cmp(&self.generation))
            .then_with(|| other.path.cmp(&self.path))
    }
}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

/// O(log n) min-heap debounce queue with lazy stale-entry invalidation via generation counters.
#[derive(Default)]
struct DebounceQueue {
    pending: HashMap<PathBuf, PendingEntry>,
    heap: BinaryHeap<HeapItem>,
    next_generation: u64,
}

impl DebounceQueue {
    fn push(&mut self, path: PathBuf, event: WatchEvent, deadline: StdInstant) {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);

        self.pending
            .entry(path.clone())
            .and_modify(|existing| {
                existing.url = event.url.clone();
                existing.kind = merge_event_kind(existing.kind, event.kind);
                existing.deadline = deadline;
                existing.generation = generation;
            })
            .or_insert(PendingEntry {
                url: event.url,
                kind: event.kind,
                deadline,
                generation,
            });

        self.heap.push(HeapItem {
            deadline: Reverse(deadline),
            generation,
            path,
        });
    }

    fn peek_deadline(&mut self) -> Option<StdInstant> {
        while let Some(top) = self.heap.peek() {
            match self.pending.get(&top.path) {
                Some(entry) if entry.generation == top.generation => return Some(entry.deadline),
                _ => {
                    self.heap.pop();
                }
            }
        }
        None
    }

    fn pop_expired(&mut self, now: StdInstant, out: &mut Vec<WatchEvent>) {
        while let Some(top) = self.heap.peek() {
            if top.deadline.0 > now {
                break;
            }
            let Some(item) = self.heap.pop() else {
                break;
            };
            let is_current = self
                .pending
                .get(&item.path)
                .is_some_and(|entry| entry.generation == item.generation);
            if is_current {
                if let Some(entry) = self.pending.remove(&item.path) {
                    out.push(WatchEvent {
                        url: entry.url,
                        kind: entry.kind,
                    });
                }
            }
        }
    }

    fn clear(&mut self) {
        self.pending.clear();
        self.heap.clear();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.pending.len()
    }
}

fn emit_overflow_error(watcher: &Watcher) {
    watcher.emit_error(FsError::new(
        FsErrorCode::Busy,
        Some(watcher.url().clone()),
        "watch event queue overflowed; some filesystem events may have been dropped",
    ));
}

fn run_event_loop(
    processor: EventProcessor,
    rx: mpsc::Receiver<WatchMsg>,
    debounce: Option<Duration>,
    overflow: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
) {
    let mut queue = DebounceQueue::default();
    let mut expired = Vec::new();

    loop {
        if stop_flag.load(Ordering::Acquire) || processor.watcher.is_closed() {
            queue.clear();
            break;
        }

        if overflow.swap(false, Ordering::AcqRel) {
            emit_overflow_error(&processor.watcher);
        }

        if let Some(next_deadline) = queue.peek_deadline() {
            let now = StdInstant::now();
            if next_deadline <= now {
                expired.clear();
                queue.pop_expired(now, &mut expired);
                for ev in expired.drain(..) {
                    if stop_flag.load(Ordering::Acquire) || processor.watcher.is_closed() {
                        queue.clear();
                        break;
                    }
                    processor.watcher.emit_event(ev);
                }
                continue;
            }
            let timeout = next_deadline.saturating_duration_since(now);
            match rx.recv_timeout(timeout) {
                Ok(msg) => {
                    if !handle_msg(&processor, msg, debounce, &mut queue, &stop_flag) {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    queue.clear();
                    break;
                }
            }
        } else {
            match rx.recv() {
                Ok(msg) => {
                    if !handle_msg(&processor, msg, debounce, &mut queue, &stop_flag) {
                        break;
                    }
                }
                Err(mpsc::RecvError) => {
                    queue.clear();
                    break;
                }
            }
        }
    }

    let mut reg = processor.registry.lock().unwrap_or_else(|e| e.into_inner());
    reg.dispose();
}

fn handle_msg(
    processor: &EventProcessor,
    msg: WatchMsg,
    debounce: Option<Duration>,
    queue: &mut DebounceQueue,
    stop_flag: &AtomicBool,
) -> bool {
    match msg {
        WatchMsg::Event(event) => {
            if stop_flag.load(Ordering::Acquire) || processor.watcher.is_closed() {
                queue.clear();
                return false;
            }
            let events = processor.process(event);
            match debounce {
                Some(window) => {
                    let deadline = StdInstant::now() + window;
                    for (path, ev) in events {
                        queue.push(path, ev, deadline);
                    }
                }
                None => {
                    for (_, ev) in events {
                        if stop_flag.load(Ordering::Acquire) || processor.watcher.is_closed() {
                            return false;
                        }
                        processor.watcher.emit_event(ev);
                    }
                }
            }
            true
        }
        WatchMsg::Error(err) => {
            if stop_flag.load(Ordering::Acquire) || processor.watcher.is_closed() {
                queue.clear();
                return false;
            }
            processor
                .watcher
                .emit_error(notify_error_to_fs_error(err, processor.watcher.url()));
            true
        }
        WatchMsg::Dispose => {
            queue.clear();
            false
        }
    }
}

/// Active local filesystem watch handle exposing watched directory inspection and disposal.
pub struct WatchSession {
    registry: Arc<Mutex<WatchRegistry>>,
    disposer: Option<WatchDisposer>,
}

impl WatchSession {
    /// Snapshot of logical directories currently registered with `notify`.
    pub fn watched_dirs(&self) -> HashSet<PathBuf> {
        self.registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .watched_logical_dirs()
    }

    /// Convert this session into a [`WatchDisposer`] closure.
    pub fn into_disposer(mut self) -> WatchDisposer {
        self.disposer.take().unwrap_or_else(|| Box::new(|| {}))
    }

    /// Dispose this watch session immediately, cancelling pending debounce timers
    /// and releasing all OS watch handles.
    pub fn dispose(&mut self) {
        if let Some(disposer) = self.disposer.take() {
            disposer();
        }
    }
}

impl Drop for WatchSession {
    fn drop(&mut self) {
        if let Some(disposer) = self.disposer.take() {
            disposer();
        }
    }
}

/// Start watching `filename` via `notify` and return a [`WatchSession`] that allows
/// inspecting the registered watched directory set and disposing the watch.
pub fn start_watch(watcher: Arc<Watcher>, filename: PathBuf) -> FsResult<WatchSession> {
    start_watch_with_capacity(watcher, filename, WATCH_CHANNEL_CAPACITY)
}

fn start_watch_with_capacity(
    watcher: Arc<Watcher>,
    filename: PathBuf,
    channel_capacity: usize,
) -> FsResult<WatchSession> {
    let keep: Option<CompiledFilter> = match watcher.options().filter.as_ref() {
        Some(filter) => Some(compile_filter(filter)?),
        None => None,
    };
    let debounce = watcher
        .options()
        .debounce_ms
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis);

    let filename = std::fs::canonicalize(&filename).unwrap_or(filename);
    let is_file = !std::fs::metadata(&filename)
        .map(|m| m.is_dir())
        .unwrap_or(false);
    let root = if is_file {
        filename
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| filename.clone())
    } else {
        filename.clone()
    };
    // Canonicalize root so notify's event paths match `root` and `filename` on macOS/Linux.
    let canonical_root = std::fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
    let target_file = if is_file {
        filename
            .file_name()
            .map(|name| canonical_root.join(name))
            .unwrap_or_else(|| filename.clone())
    } else {
        canonical_root.clone()
    };

    let (tx, rx) = mpsc::sync_channel::<WatchMsg>(channel_capacity);
    let tx_cb = tx.clone();
    let overflow = Arc::new(AtomicBool::new(false));
    let overflow_cb = Arc::clone(&overflow);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_cb = Arc::clone(&stop_flag);

    let notify_watcher = RecommendedWatcher::new(
        move |res: notify::Result<Event>| {
            if stop_cb.load(Ordering::Acquire) {
                return;
            }
            let msg = match res {
                Ok(event) => WatchMsg::Event(event),
                Err(err) => WatchMsg::Error(err),
            };
            match tx_cb.try_send(msg) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    overflow_cb.store(true, Ordering::Release);
                }
                Err(TrySendError::Disconnected(_)) => {}
            }
        },
        Config::default(),
    )
    .map_err(|err| notify_error_to_fs_error(err, watcher.url()))?;

    let registry = Arc::new(Mutex::new(WatchRegistry::new(Box::new(notify_watcher))));

    {
        let mut reg = registry.lock().unwrap_or_else(|e| e.into_inner());
        if is_file {
            reg.register_dir(canonical_root.clone(), canonical_root.clone(), None)
                .map_err(|err| notify_error_to_fs_error(err, watcher.url()))?;
        } else {
            register_dir_tree(
                &mut reg,
                &canonical_root,
                &canonical_root,
                None,
                keep.as_ref(),
                &watcher,
                true,
                false,
                &stop_flag,
            )?;
        }
    }

    let processor = EventProcessor {
        watcher: Arc::clone(&watcher),
        registry: Arc::clone(&registry),
        canonical_root,
        target_file,
        is_file,
        keep,
        stop_flag: Arc::clone(&stop_flag),
    };

    let stop_worker = Arc::clone(&stop_flag);
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn_blocking(move || {
            run_event_loop(processor, rx, debounce, overflow, stop_worker);
        });
    } else {
        std::thread::spawn(move || {
            run_event_loop(processor, rx, debounce, overflow, stop_worker);
        });
    }

    watcher.emit_ready();

    let registry_dispose = Arc::clone(&registry);
    let stop_dispose = Arc::clone(&stop_flag);
    let disposer: WatchDisposer = Box::new(move || {
        stop_dispose.store(true, Ordering::Release);
        let _ = tx.try_send(WatchMsg::Dispose);
        let mut reg = registry_dispose.lock().unwrap_or_else(|e| e.into_inner());
        reg.dispose();
    });

    Ok(WatchSession {
        registry,
        disposer: Some(disposer),
    })
}

/// Start watching `filename` via `notify` and forward matching events to `watcher`.
///
/// Mirrors `packages/fs/node/src/watcher.ts:L8-L39` while adding Chokidar/Vite parity:
/// - For a single file (or non-directory), watches its parent directory non-recursively
///   so atomic replace-via-rename events are not lost.
/// - For a directory, walks the tree iteratively and prunes filter-excluded directories
///   before registering `RecursiveMode::NonRecursive` watches on kept directories.
/// - Dynamically registers newly created non-excluded subdirectories (including directory
///   symlinks with cycle protection and ref-counted OS watches) and unwatches removed
///   subtrees in O(k) time to prevent OS descriptor leaks.
/// - Excludes special entries (such as FIFOs) that are neither file, directory, nor symlink,
///   and filters directory `Modify` notifications.
/// - Coalesces burst events per path in O(log n) using a min-heap debounce queue on a
///   dedicated blocking worker thread.
pub fn watch_path(watcher: Arc<Watcher>, filename: PathBuf) -> FsResult<WatchDisposer> {
    start_watch(watcher, filename).map(WatchSession::into_disposer)
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::io;

    use cordis_fs::WatchOptions;
    use notify::event::{AccessKind, CreateKind, DataChange, ModifyKind, RemoveKind};

    use super::*;

    #[test]
    fn classify_notify_error_maps_known_and_io_variants() {
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::PathNotFound),
            FsErrorCode::NotFound
        );
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::MaxFilesWatch),
            FsErrorCode::Busy
        );
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "permission denied",
            ))),
            FsErrorCode::PermissionDenied
        );
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "not found",
            ))),
            FsErrorCode::NotFound
        );
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::Io(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "busy",
            ))),
            FsErrorCode::Busy
        );
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::WatchNotFound),
            FsErrorCode::Unknown
        );
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::InvalidConfig(Config::default())),
            FsErrorCode::Unknown
        );
        assert_eq!(
            classify_notify_error(&notify::ErrorKind::Generic("unexpected".to_owned())),
            FsErrorCode::Unknown
        );
    }

    #[test]
    fn notify_error_to_fs_error_attaches_url_and_cause() {
        let url = Url::parse("file:///workspace/watched").unwrap();
        let notify_err = notify::Error::new(notify::ErrorKind::MaxFilesWatch);
        let expected_msg = notify_err.to_string();

        let fs_err = notify_error_to_fs_error(notify_err, &url);
        assert_eq!(fs_err.code, FsErrorCode::Busy);
        assert_eq!(fs_err.url(), Some(&url));
        assert_eq!(fs_err.message, expected_msg);
        assert!(fs_err.cause().is_some());
        assert!(fs_err.source().is_some());
        assert!(fs_err.to_string().contains(url.as_str()));
    }

    #[test]
    fn watch_path_missing_target_returns_not_found_with_url_and_cause() {
        let missing = std::env::temp_dir()
            .join(format!("cordis-missing-watch-{}", std::process::id()))
            .join("nonexistent.txt");
        let url = Url::from_file_path(&missing).unwrap();
        let watcher = Arc::new(Watcher::new(url.clone(), WatchOptions::default()));

        let err = match watch_path(watcher, missing) {
            Ok(disposer) => {
                disposer();
                panic!("expected watching a nonexistent path to fail");
            }
            Err(err) => err,
        };
        assert_eq!(err.code, FsErrorCode::NotFound);
        assert_eq!(err.url(), Some(&url));
        assert!(err.cause().is_some());
        assert!(err.to_string().contains(url.as_str()));
    }

    #[test]
    fn passes_filter_handles_trailing_negated_patterns_and_custom_predicates() {
        let patterns = compile_filter(&WatchFilter::Patterns(vec![
            "**".to_owned(),
            "!node_modules".to_owned(),
        ]))
        .unwrap();
        assert!(!passes_filter(&patterns, "node_modules", true));
        assert!(!passes_filter(
            &patterns,
            "node_modules/pkg/index.js",
            false
        ));
        assert!(passes_filter(&patterns, "src/index.ts", false));

        let predicate = compile_filter(&WatchFilter::Predicate(Arc::new(|rel, is_dir| {
            !(is_dir && rel == "ignored")
        })))
        .unwrap();
        assert!(!passes_filter(&predicate, "ignored", true));
        assert!(!passes_filter(&predicate, "ignored/nested/file.txt", false));
        assert!(passes_filter(&predicate, "kept/nested/file.txt", false));
    }

    #[test]
    fn map_event_kind_maps_create_modify_remove_and_any() {
        assert_eq!(
            map_event_kind(&EventKind::Create(CreateKind::File)),
            Some(WatchEventKind::Create)
        );
        assert_eq!(
            map_event_kind(&EventKind::Modify(ModifyKind::Data(DataChange::Content))),
            Some(WatchEventKind::Modify)
        );
        assert_eq!(
            map_event_kind(&EventKind::Remove(RemoveKind::File)),
            Some(WatchEventKind::Remove)
        );
        assert_eq!(map_event_kind(&EventKind::Any), Some(WatchEventKind::Any));
        assert_eq!(map_event_kind(&EventKind::Access(AccessKind::Any)), None);
        assert_eq!(map_event_kind(&EventKind::Other), None);
    }

    #[test]
    fn merge_event_kind_preserves_most_significant_transition() {
        assert_eq!(
            merge_event_kind(WatchEventKind::Create, WatchEventKind::Modify),
            WatchEventKind::Create
        );
        assert_eq!(
            merge_event_kind(WatchEventKind::Modify, WatchEventKind::Remove),
            WatchEventKind::Remove
        );
        assert_eq!(
            merge_event_kind(WatchEventKind::Create, WatchEventKind::Remove),
            WatchEventKind::Remove
        );
        assert_eq!(
            merge_event_kind(WatchEventKind::Remove, WatchEventKind::Create),
            WatchEventKind::Create
        );
        assert_eq!(
            merge_event_kind(WatchEventKind::Modify, WatchEventKind::Modify),
            WatchEventKind::Modify
        );
        assert_eq!(
            merge_event_kind(WatchEventKind::Any, WatchEventKind::Modify),
            WatchEventKind::Modify
        );
        assert_eq!(
            merge_event_kind(WatchEventKind::Modify, WatchEventKind::Any),
            WatchEventKind::Modify
        );
        assert_eq!(
            merge_event_kind(WatchEventKind::CreateDir, WatchEventKind::RemoveDir),
            WatchEventKind::RemoveDir
        );
        assert_eq!(
            merge_event_kind(WatchEventKind::RemoveDir, WatchEventKind::CreateDir),
            WatchEventKind::CreateDir
        );
    }

    type SharedPathLog = Arc<Mutex<Vec<PathBuf>>>;
    type SharedFailMap = Arc<Mutex<HashMap<PathBuf, notify::ErrorKind>>>;

    struct MockOsWatcher {
        watched: SharedPathLog,
        unwatched: SharedPathLog,
        fail_watch: SharedFailMap,
    }

    impl MockOsWatcher {
        fn new() -> (Self, SharedPathLog, SharedPathLog, SharedFailMap) {
            let watched = Arc::new(Mutex::new(Vec::new()));
            let unwatched = Arc::new(Mutex::new(Vec::new()));
            let fail_watch = Arc::new(Mutex::new(HashMap::new()));
            (
                Self {
                    watched: Arc::clone(&watched),
                    unwatched: Arc::clone(&unwatched),
                    fail_watch: Arc::clone(&fail_watch),
                },
                watched,
                unwatched,
                fail_watch,
            )
        }
    }

    impl OsWatcher for MockOsWatcher {
        fn watch(&mut self, path: &Path, _recursive_mode: RecursiveMode) -> notify::Result<()> {
            if let Some(kind) = self.fail_watch.lock().unwrap().get(path) {
                let err_kind = match kind {
                    notify::ErrorKind::MaxFilesWatch => notify::ErrorKind::MaxFilesWatch,
                    notify::ErrorKind::PathNotFound => notify::ErrorKind::PathNotFound,
                    _ => notify::ErrorKind::Generic("mock watch failure".to_owned()),
                };
                return Err(notify::Error::new(err_kind));
            }
            self.watched.lock().unwrap().push(path.to_path_buf());
            Ok(())
        }

        fn unwatch(&mut self, path: &Path) -> notify::Result<()> {
            self.unwatched.lock().unwrap().push(path.to_path_buf());
            Ok(())
        }
    }

    fn make_temp_dir(label: &str) -> PathBuf {
        use std::sync::atomic::AtomicU64;
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-watcher-unit-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(&dir).unwrap()
    }

    #[test]
    fn debounce_queue_handles_10000_event_burst_without_quadratic_scans() {
        let mut queue = DebounceQueue::default();
        let base = StdInstant::now();

        // Push 10,000 events across 5,000 paths (2 coalesced updates per path)
        for i in 0..5_000usize {
            let path = PathBuf::from(format!("/workspace/file_{i}.txt"));
            let url = Url::parse(&format!("file:///workspace/file_{i}.txt")).unwrap();
            queue.push(
                path.clone(),
                WatchEvent {
                    url: url.clone(),
                    kind: WatchEventKind::Create,
                },
                base + Duration::from_millis(10 + (i % 50) as u64),
            );
            queue.push(
                path,
                WatchEvent {
                    url,
                    kind: WatchEventKind::Modify,
                },
                base + Duration::from_millis(60 + (i % 50) as u64),
            );
        }

        assert_eq!(queue.len(), 5_000);
        // Earliest valid deadline is base + 60ms (stale 10ms entries are skipped lazily)
        assert_eq!(
            queue.peek_deadline(),
            Some(base + Duration::from_millis(60))
        );

        // Pop half at base + 84ms
        let mut ready = Vec::new();
        queue.pop_expired(base + Duration::from_millis(84), &mut ready);
        assert_eq!(ready.len(), 2_500);
        assert!(ready.iter().all(|ev| ev.kind == WatchEventKind::Create));

        // Pop remainder at base + 120ms
        queue.pop_expired(base + Duration::from_millis(120), &mut ready);
        assert_eq!(ready.len(), 5_000);
        assert_eq!(queue.len(), 0);
        assert_eq!(queue.peek_deadline(), None);

        // Every unique path was emitted exactly once
        let unique_urls: HashSet<Url> = ready.into_iter().map(|ev| ev.url).collect();
        assert_eq!(unique_urls.len(), 5_000);
    }

    #[test]
    fn unwatch_dir_tree_touches_only_removed_subtree_among_1000_siblings() {
        let (mock, _watched, unwatched, _fail) = MockOsWatcher::new();
        let mut registry = WatchRegistry::new(Box::new(mock));

        let root = PathBuf::from("/workspace");
        registry
            .register_dir(root.clone(), root.clone(), None)
            .unwrap();

        for i in 0..1_000usize {
            let sib = root.join(format!("sib_{i:04}"));
            registry
                .register_dir(sib.clone(), sib, Some(&root))
                .unwrap();
        }

        let target = root.join("sib_0500");
        for c in 0..5usize {
            let child = target.join(format!("child_{c}"));
            registry
                .register_dir(child.clone(), child, Some(&target))
                .unwrap();
        }

        assert_eq!(registry.watched_logical_dirs().len(), 1 + 1_000 + 5);

        assert!(unwatch_dir_tree(&mut registry, &target));

        let unwatched_list = unwatched.lock().unwrap().clone();
        assert_eq!(
            unwatched_list.len(),
            6,
            "expected only target + 5 children to be unwatched, got {}",
            unwatched_list.len()
        );
        assert!(unwatched_list.contains(&target));
        for c in 0..5usize {
            assert!(unwatched_list.contains(&target.join(format!("child_{c}"))));
        }
        assert_eq!(registry.watched_logical_dirs().len(), 1 + 999);
        assert!(!registry.watched_logical_dirs().contains(&target));
        assert!(registry
            .watched_logical_dirs()
            .contains(&root.join("sib_0499")));
        assert!(registry
            .watched_logical_dirs()
            .contains(&root.join("sib_0501")));
    }

    #[test]
    fn register_dir_tree_propagates_max_files_watch_error_for_subdir_and_fails_fast_on_root() {
        let root = make_temp_dir("max-watch");
        let ok_dir = root.join("ok");
        let fail_dir = root.join("overflow");
        std::fs::create_dir_all(&ok_dir).unwrap();
        std::fs::create_dir_all(&fail_dir).unwrap();

        let root_url = Url::from_directory_path(&root).unwrap();
        let watcher = Arc::new(Watcher::new(root_url.clone(), WatchOptions::default()));
        let errors = Arc::new(Mutex::new(Vec::<FsError>::new()));
        let err_cb = Arc::clone(&errors);
        let _unsub = watcher.on_error(move |err| err_cb.lock().unwrap().push(err));

        let (mock, _watched, _unwatched, fail_watch) = MockOsWatcher::new();
        fail_watch
            .lock()
            .unwrap()
            .insert(fail_dir.clone(), notify::ErrorKind::MaxFilesWatch);

        let mut registry = WatchRegistry::new(Box::new(mock));
        let stop_flag = AtomicBool::new(false);
        register_dir_tree(
            &mut registry,
            &root,
            &root,
            None,
            None,
            &watcher,
            true,
            false,
            &stop_flag,
        )
        .unwrap();

        let captured = errors.lock().unwrap().clone();
        assert_eq!(captured.len(), 1, "expected 1 subdir error: {captured:?}");
        assert_eq!(captured[0].code, FsErrorCode::Busy);
        assert_eq!(
            captured[0].url(),
            Some(&Url::from_directory_path(&fail_dir).unwrap())
        );
        assert!(registry.watched_logical_dirs().contains(&ok_dir));
        assert!(!registry.watched_logical_dirs().contains(&fail_dir));

        // Fail fast on root when strict_start is true
        let (mock_root, _w, _u, fail_root) = MockOsWatcher::new();
        fail_root
            .lock()
            .unwrap()
            .insert(root.clone(), notify::ErrorKind::MaxFilesWatch);
        let mut reg_root = WatchRegistry::new(Box::new(mock_root));
        let err = register_dir_tree(
            &mut reg_root,
            &root,
            &root,
            None,
            None,
            &watcher,
            true,
            false,
            &stop_flag,
        )
        .unwrap_err();
        assert_eq!(err.code, FsErrorCode::Busy);
        assert_eq!(err.url(), Some(&root_url));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn register_dir_tree_propagates_permission_denied_for_unreadable_subdir() {
        use std::os::unix::fs::PermissionsExt;

        // Skip if running as root (UID 0 bypasses 0o000 permissions).
        if unsafe { libc::geteuid() } == 0 {
            return;
        }

        let root = make_temp_dir("unreadable");
        let secret = root.join("secret");
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();

        let root_url = Url::from_directory_path(&root).unwrap();
        let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
        let errors = Arc::new(Mutex::new(Vec::<FsError>::new()));
        let err_cb = Arc::clone(&errors);
        let _unsub = watcher.on_error(move |err| err_cb.lock().unwrap().push(err));

        let (mock, _w, _u, _f) = MockOsWatcher::new();
        let mut registry = WatchRegistry::new(Box::new(mock));
        let stop_flag = AtomicBool::new(false);
        register_dir_tree(
            &mut registry,
            &root,
            &root,
            None,
            None,
            &watcher,
            true,
            false,
            &stop_flag,
        )
        .unwrap();

        // Restore permissions before assertions so cleanup always succeeds
        let _ = std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&root);

        let captured = errors.lock().unwrap().clone();
        assert_eq!(
            captured.len(),
            1,
            "expected PermissionDenied error for unreadable subdir: {captured:?}"
        );
        assert_eq!(captured[0].code, FsErrorCode::PermissionDenied);
        assert_eq!(
            captured[0].url(),
            Some(&Url::from_directory_path(&secret).unwrap())
        );
    }

    #[test]
    fn overflow_flag_emits_coalesced_busy_error_in_event_loop() {
        let root = make_temp_dir("overflow-loop");
        let root_url = Url::from_directory_path(&root).unwrap();
        let watcher = Arc::new(Watcher::new(root_url.clone(), WatchOptions::default()));
        let errors = Arc::new(Mutex::new(Vec::<FsError>::new()));
        let err_cb = Arc::clone(&errors);
        let _unsub = watcher.on_error(move |err| err_cb.lock().unwrap().push(err));

        let (mock, _w, _u, _f) = MockOsWatcher::new();
        let registry = Arc::new(Mutex::new(WatchRegistry::new(Box::new(mock))));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let processor = EventProcessor {
            watcher: Arc::clone(&watcher),
            registry,
            canonical_root: root.clone(),
            target_file: root.clone(),
            is_file: false,
            keep: None,
            stop_flag: Arc::clone(&stop_flag),
        };

        let (tx, rx) = mpsc::sync_channel::<WatchMsg>(1);
        let overflow = Arc::new(AtomicBool::new(true));
        tx.try_send(WatchMsg::Dispose).unwrap();

        run_event_loop(processor, rx, None, overflow, stop_flag);

        let captured = errors.lock().unwrap().clone();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].code, FsErrorCode::Busy);
        assert_eq!(captured[0].url(), Some(&root_url));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn event_processor_drops_directory_modify_events_in_dir_and_file_modes() {
        let root = make_temp_dir("drop-dir-modify");
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();

        let root_url = Url::from_directory_path(&root).unwrap();
        let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
        let (mock, _w, _u, _f) = MockOsWatcher::new();
        let mut reg = WatchRegistry::new(Box::new(mock));
        reg.register_dir(root.clone(), root.clone(), None).unwrap();
        reg.register_dir(sub.clone(), sub.clone(), Some(&root))
            .unwrap();
        let registry = Arc::new(Mutex::new(reg));
        let stop_flag = Arc::new(AtomicBool::new(false));

        // Directory watch mode
        let dir_processor = EventProcessor {
            watcher: Arc::clone(&watcher),
            registry: Arc::clone(&registry),
            canonical_root: root.clone(),
            target_file: root.clone(),
            is_file: false,
            keep: None,
            stop_flag: Arc::clone(&stop_flag),
        };
        let modify_dir = Event::new(EventKind::Modify(ModifyKind::Metadata(
            notify::event::MetadataKind::Any,
        )))
        .add_path(sub.clone());
        assert!(dir_processor.process(modify_dir).is_empty());

        let any_dir = Event::new(EventKind::Any).add_path(sub.clone());
        assert!(dir_processor.process(any_dir).is_empty());

        // Single-file watch mode targeting a path that is a directory
        let file_processor = EventProcessor {
            watcher,
            registry,
            canonical_root: root.clone(),
            target_file: sub.clone(),
            is_file: true,
            keep: None,
            stop_flag,
        };
        let modify_target_dir = Event::new(EventKind::Modify(ModifyKind::Any)).add_path(sub);
        assert!(file_processor.process(modify_target_dir).is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn watch_registry_refcounts_shared_canonical_symlink_targets() {
        let (mock, watched, unwatched, _fail) = MockOsWatcher::new();
        let mut registry = WatchRegistry::new(Box::new(mock));

        let root = PathBuf::from("/workspace");
        let target = PathBuf::from("/external/shared");
        let alias1 = root.join("alias1");
        let alias2 = root.join("alias2");

        registry
            .register_dir(root.clone(), root.clone(), None)
            .unwrap();
        registry
            .register_dir(alias1.clone(), target.clone(), Some(&root))
            .unwrap();
        registry
            .register_dir(alias2.clone(), target.clone(), Some(&root))
            .unwrap();

        // OS watch on `target` was registered only ONCE despite 2 logical aliases
        assert_eq!(
            watched
                .lock()
                .unwrap()
                .iter()
                .filter(|p| *p == &target)
                .count(),
            1
        );
        assert_eq!(registry.watched_canonical_dirs().len(), 2);

        // Events on `/external/shared/a.txt` fan out to BOTH logical aliases in O(1)
        let mapped = registry.map_canonical_event_path(&target.join("a.txt"));
        assert_eq!(mapped.len(), 2);
        assert!(mapped.contains(&alias1.join("a.txt")));
        assert!(mapped.contains(&alias2.join("a.txt")));

        // Removing first alias decrements refcount to 1 without unwatching OS handle
        assert!(unwatch_dir_tree(&mut registry, &alias1));
        assert!(unwatched.lock().unwrap().is_empty());
        assert!(registry.watched_canonical_dirs().contains(&target));

        // Removing second alias drops refcount to 0 and unwatches OS handle
        assert!(unwatch_dir_tree(&mut registry, &alias2));
        assert_eq!(unwatched.lock().unwrap().as_slice(), &[target]);
        assert!(!registry
            .watched_canonical_dirs()
            .contains(&PathBuf::from("/external/shared")));
    }

    #[cfg(unix)]
    #[test]
    fn register_dir_tree_terminates_immediately_on_cyclic_symlinks() {
        use std::os::unix::fs::symlink;

        let root = make_temp_dir("cyclic-symlinks");
        let dir_a = root.join("a");
        let dir_b = root.join("b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        // Self-cycle, root-cycle, and mutual cycle
        symlink(&root, dir_a.join("to_root")).unwrap();
        symlink(&dir_a, dir_a.join("to_self")).unwrap();
        symlink(&dir_b, dir_a.join("to_b")).unwrap();
        symlink(&dir_a, dir_b.join("to_a")).unwrap();

        let root_url = Url::from_directory_path(&root).unwrap();
        let watcher = Arc::new(Watcher::new(root_url, WatchOptions::default()));
        let (mock, watched, _unwatched, _fail) = MockOsWatcher::new();
        let mut registry = WatchRegistry::new(Box::new(mock));
        let stop_flag = AtomicBool::new(false);

        register_dir_tree(
            &mut registry,
            &root,
            &root,
            None,
            None,
            &watcher,
            true,
            false,
            &stop_flag,
        )
        .unwrap();

        // Each canonical directory (`root`, `dir_a`, `dir_b`) must be OS-watched exactly once
        let watched_list = watched.lock().unwrap().clone();
        let unique_watched: HashSet<PathBuf> = watched_list.iter().cloned().collect();
        assert_eq!(
            watched_list.len(),
            unique_watched.len(),
            "duplicate OS watches registered: {watched_list:?}"
        );
        assert!(unique_watched.contains(&root));
        assert!(unique_watched.contains(&dir_a));
        assert!(unique_watched.contains(&dir_b));

        let _ = std::fs::remove_dir_all(&root);
    }
}

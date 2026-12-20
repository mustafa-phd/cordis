use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant};

use cordis_fs::{
    create_filter, is_temporary_file, FilterPredicate, FsError, FsErrorCode, FsResult,
    WatchDisposer, WatchEvent, WatchEventKind, WatchFilter, Watcher,
};
use notify::{
    Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
};
use tokio::sync::mpsc;
use url::Url;

use crate::error::{classify_io_error, Operation};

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
        (WatchEventKind::Remove, WatchEventKind::Create) => WatchEventKind::Create,
        (WatchEventKind::Remove, WatchEventKind::Modify | WatchEventKind::Any) => {
            WatchEventKind::Modify
        }
        (
            WatchEventKind::Create,
            WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Any,
        ) => WatchEventKind::Create,
        (WatchEventKind::Modify, WatchEventKind::Modify | WatchEventKind::Any) => {
            WatchEventKind::Modify
        }
        (WatchEventKind::Modify, WatchEventKind::Create) => WatchEventKind::Create,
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

struct WatchRegistry {
    notify_watcher: Option<RecommendedWatcher>,
    watched_dirs: HashSet<PathBuf>,
}

impl WatchRegistry {
    fn dispose(&mut self) {
        if let Some(mut nw) = self.notify_watcher.take() {
            for dir in self.watched_dirs.drain() {
                let _ = nw.unwatch(&dir);
            }
        } else {
            self.watched_dirs.clear();
        }
    }
}

fn register_dir_tree(
    registry: &mut WatchRegistry,
    watch_root: &Path,
    start_dir: &Path,
    filter: Option<&CompiledFilter>,
    watcher_url: &Url,
    strict_start: bool,
    collect_files: bool,
) -> FsResult<Vec<PathBuf>> {
    let mut discovered_files = Vec::new();
    let mut stack = vec![start_dir.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let is_start = dir == start_dir;
        if !registry.watched_dirs.contains(&dir) {
            let Some(nw) = registry.notify_watcher.as_mut() else {
                break;
            };
            match nw.watch(&dir, RecursiveMode::NonRecursive) {
                Ok(()) => {
                    registry.watched_dirs.insert(dir.clone());
                }
                Err(err) if !(strict_start && is_start) && is_transient_not_found(&err) => {
                    continue;
                }
                Err(err) if strict_start && is_start => {
                    return Err(notify_error_to_fs_error(err, watcher_url));
                }
                Err(_) => continue,
            }
        }

        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let child_path = entry.path();
            if ft.is_dir() {
                if let Some(f) = filter {
                    let Some(rel) = relative_posix(watch_root, &child_path) else {
                        continue;
                    };
                    if !passes_filter(f, &rel, true) {
                        continue;
                    }
                }
                if !registry.watched_dirs.contains(&child_path) {
                    stack.push(child_path);
                }
            } else if collect_files && ft.is_file() {
                if let Some(f) = filter {
                    let Some(rel) = relative_posix(watch_root, &child_path) else {
                        continue;
                    };
                    if !passes_filter(f, &rel, false) {
                        continue;
                    }
                }
                discovered_files.push(child_path);
            }
        }
    }

    Ok(discovered_files)
}

fn unwatch_dir_tree(registry: &mut WatchRegistry, path: &Path) -> bool {
    if !registry.watched_dirs.remove(path) {
        return false;
    }
    let descendants: Vec<PathBuf> = registry
        .watched_dirs
        .iter()
        .filter(|p| p.starts_with(path))
        .cloned()
        .collect();
    if let Some(nw) = registry.notify_watcher.as_mut() {
        let _ = nw.unwatch(path);
        for desc in &descendants {
            let _ = nw.unwatch(desc);
        }
    }
    for desc in descendants {
        registry.watched_dirs.remove(&desc);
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
}

impl EventProcessor {
    fn process(&self, event: Event) -> Vec<(PathBuf, WatchEvent)> {
        let Some(kind) = map_event_kind(&event.kind) else {
            return Vec::new();
        };
        let mut out = Vec::new();

        for path in event.paths {
            if is_non_regular_special(&path) {
                continue;
            }
            if self.is_file {
                if path != self.target_file {
                    continue;
                }
                if let Ok(url) = Url::from_file_path(&path) {
                    out.push((path, WatchEvent { url, kind }));
                }
                continue;
            }

            if is_temporary_path(&path) {
                continue;
            }

            let Some(rel) = relative_posix(&self.canonical_root, &path) else {
                if kind == WatchEventKind::Remove && path == self.canonical_root {
                    let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
                    unwatch_dir_tree(&mut reg, &path);
                }
                continue;
            };

            match kind {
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
                }
                WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Any => {
                    match std::fs::symlink_metadata(&path) {
                        Ok(meta) if meta.file_type().is_dir() => {
                            let kept = self
                                .keep
                                .as_ref()
                                .is_none_or(|f| passes_filter(f, &rel, true));
                            if !kept {
                                continue;
                            }
                            let discovered_files = {
                                let mut reg =
                                    self.registry.lock().unwrap_or_else(|e| e.into_inner());
                                if reg.watched_dirs.contains(&path) {
                                    Vec::new()
                                } else {
                                    register_dir_tree(
                                        &mut reg,
                                        &self.canonical_root,
                                        &path,
                                        self.keep.as_ref(),
                                        self.watcher.url(),
                                        false,
                                        true,
                                    )
                                    .unwrap_or_default()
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
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            let was_watched_dir = {
                                let mut reg =
                                    self.registry.lock().unwrap_or_else(|e| e.into_inner());
                                unwatch_dir_tree(&mut reg, &path)
                            };
                            if let Some(ref filter) = self.keep {
                                if !passes_filter(filter, &rel, was_watched_dir) {
                                    continue;
                                }
                            }
                        }
                        _ => {
                            if let Some(ref filter) = self.keep {
                                if !passes_filter(filter, &rel, false) {
                                    continue;
                                }
                            }
                        }
                    }
                }
            }

            if let Ok(url) = Url::from_file_path(&path) {
                out.push((path, WatchEvent { url, kind }));
            }
        }

        out
    }
}

struct PendingEvent<I> {
    url: Url,
    kind: WatchEventKind,
    deadline: I,
}

async fn run_async_event_loop(
    processor: EventProcessor,
    mut rx: mpsc::UnboundedReceiver<WatchMsg>,
    debounce: Option<Duration>,
) {
    let mut pending: HashMap<PathBuf, PendingEvent<tokio::time::Instant>> = HashMap::new();

    loop {
        let next_deadline = pending.values().map(|p| p.deadline).min();
        let msg = match next_deadline {
            Some(deadline) => {
                tokio::select! {
                    biased;
                    msg = rx.recv() => msg,
                    _ = tokio::time::sleep_until(deadline) => {
                        let now = tokio::time::Instant::now();
                        let mut ready = Vec::new();
                        pending.retain(|_, ev| {
                            if ev.deadline <= now {
                                ready.push(WatchEvent {
                                    url: ev.url.clone(),
                                    kind: ev.kind,
                                });
                                false
                            } else {
                                true
                            }
                        });
                        for ev in ready {
                            if processor.watcher.is_closed() {
                                pending.clear();
                                break;
                            }
                            processor.watcher.emit_event(ev);
                        }
                        continue;
                    }
                }
            }
            None => rx.recv().await,
        };

        match msg {
            Some(WatchMsg::Event(event)) => {
                if processor.watcher.is_closed() {
                    pending.clear();
                    break;
                }
                let events = processor.process(event);
                match debounce {
                    Some(window) => {
                        let deadline = tokio::time::Instant::now() + window;
                        for (path, ev) in events {
                            pending
                                .entry(path)
                                .and_modify(|existing| {
                                    existing.kind = merge_event_kind(existing.kind, ev.kind);
                                    existing.deadline = deadline;
                                })
                                .or_insert(PendingEvent {
                                    url: ev.url,
                                    kind: ev.kind,
                                    deadline,
                                });
                        }
                    }
                    None => {
                        for (_, ev) in events {
                            if processor.watcher.is_closed() {
                                break;
                            }
                            processor.watcher.emit_event(ev);
                        }
                    }
                }
            }
            Some(WatchMsg::Error(err)) => {
                if processor.watcher.is_closed() {
                    pending.clear();
                    break;
                }
                processor
                    .watcher
                    .emit_error(notify_error_to_fs_error(err, processor.watcher.url()));
            }
            Some(WatchMsg::Dispose) | None => {
                pending.clear();
                break;
            }
        }
    }

    let mut reg = processor.registry.lock().unwrap_or_else(|e| e.into_inner());
    reg.dispose();
}

fn run_blocking_event_loop(
    processor: EventProcessor,
    mut rx: mpsc::UnboundedReceiver<WatchMsg>,
    debounce: Option<Duration>,
) {
    let mut pending: HashMap<PathBuf, PendingEvent<StdInstant>> = HashMap::new();

    loop {
        if let Some(next_deadline) = pending.values().map(|p| p.deadline).min() {
            let now = StdInstant::now();
            if next_deadline <= now {
                let mut ready = Vec::new();
                pending.retain(|_, ev| {
                    if ev.deadline <= now {
                        ready.push(WatchEvent {
                            url: ev.url.clone(),
                            kind: ev.kind,
                        });
                        false
                    } else {
                        true
                    }
                });
                for ev in ready {
                    if processor.watcher.is_closed() {
                        pending.clear();
                        break;
                    }
                    processor.watcher.emit_event(ev);
                }
                continue;
            }
            match rx.try_recv() {
                Ok(msg) => {
                    if !handle_blocking_msg(&processor, msg, debounce, &mut pending) {
                        break;
                    }
                }
                Err(mpsc::error::TryRecvError::Empty) => {
                    let sleep_for = next_deadline
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(5));
                    std::thread::sleep(sleep_for);
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    pending.clear();
                    break;
                }
            }
        } else {
            let Some(msg) = rx.blocking_recv() else {
                break;
            };
            if !handle_blocking_msg(&processor, msg, debounce, &mut pending) {
                break;
            }
        }
    }

    let mut reg = processor.registry.lock().unwrap_or_else(|e| e.into_inner());
    reg.dispose();
}

fn handle_blocking_msg(
    processor: &EventProcessor,
    msg: WatchMsg,
    debounce: Option<Duration>,
    pending: &mut HashMap<PathBuf, PendingEvent<StdInstant>>,
) -> bool {
    match msg {
        WatchMsg::Event(event) => {
            if processor.watcher.is_closed() {
                pending.clear();
                return false;
            }
            let events = processor.process(event);
            match debounce {
                Some(window) => {
                    let deadline = StdInstant::now() + window;
                    for (path, ev) in events {
                        pending
                            .entry(path)
                            .and_modify(|existing| {
                                existing.kind = merge_event_kind(existing.kind, ev.kind);
                                existing.deadline = deadline;
                            })
                            .or_insert(PendingEvent {
                                url: ev.url,
                                kind: ev.kind,
                                deadline,
                            });
                    }
                }
                None => {
                    for (_, ev) in events {
                        if processor.watcher.is_closed() {
                            return false;
                        }
                        processor.watcher.emit_event(ev);
                    }
                }
            }
            true
        }
        WatchMsg::Error(err) => {
            if processor.watcher.is_closed() {
                pending.clear();
                return false;
            }
            processor
                .watcher
                .emit_error(notify_error_to_fs_error(err, processor.watcher.url()));
            true
        }
        WatchMsg::Dispose => {
            pending.clear();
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
    /// Snapshot of directories currently registered with `notify`.
    pub fn watched_dirs(&self) -> HashSet<PathBuf> {
        self.registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .watched_dirs
            .clone()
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

    let (tx, rx) = mpsc::unbounded_channel::<WatchMsg>();
    let tx_cb = tx.clone();

    let notify_watcher = RecommendedWatcher::new(
        move |res: notify::Result<Event>| {
            let msg = match res {
                Ok(event) => WatchMsg::Event(event),
                Err(err) => WatchMsg::Error(err),
            };
            let _ = tx_cb.send(msg);
        },
        Config::default(),
    )
    .map_err(|err| notify_error_to_fs_error(err, watcher.url()))?;

    let registry = Arc::new(Mutex::new(WatchRegistry {
        notify_watcher: Some(notify_watcher),
        watched_dirs: HashSet::new(),
    }));

    {
        let mut reg = registry.lock().unwrap_or_else(|e| e.into_inner());
        if is_file {
            if let Some(nw) = reg.notify_watcher.as_mut() {
                nw.watch(&canonical_root, RecursiveMode::NonRecursive)
                    .map_err(|err| notify_error_to_fs_error(err, watcher.url()))?;
                reg.watched_dirs.insert(canonical_root.clone());
            }
        } else {
            register_dir_tree(
                &mut reg,
                &canonical_root,
                &canonical_root,
                keep.as_ref(),
                watcher.url(),
                true,
                false,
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
    };

    let task_handle = if let Ok(handle) = tokio::runtime::Handle::try_current() {
        Some(handle.spawn(run_async_event_loop(processor, rx, debounce)))
    } else {
        std::thread::spawn(move || run_blocking_event_loop(processor, rx, debounce));
        None
    };

    watcher.emit_ready();

    let registry_dispose = Arc::clone(&registry);
    let task_cell = Mutex::new(task_handle);
    let disposer: WatchDisposer = Box::new(move || {
        let _ = tx.send(WatchMsg::Dispose);
        if let Some(handle) = task_cell.lock().unwrap_or_else(|e| e.into_inner()).take() {
            handle.abort();
        }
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
/// - Dynamically registers newly created non-excluded subdirectories and unwatches
///   removed directories to prevent OS descriptor leaks.
/// - Excludes special entries (such as FIFOs) that are neither file, directory, nor symlink.
/// - Coalesces burst events per path when `watcher.options().debounce_ms` is set.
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
    }
}

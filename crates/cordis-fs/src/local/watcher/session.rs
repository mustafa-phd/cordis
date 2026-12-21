use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use notify::{Config, Event, RecommendedWatcher, Watcher as NotifyWatcher};

use crate::{FsResult, WatchDisposer, Watcher};

use super::super::error::{Operation, to_fs_error};
use super::debounce::{run_async_event_loop, run_event_loop};
use super::error::{
    CompiledFilter, WATCH_CHANNEL_CAPACITY, compile_filter, notify_error_to_fs_error,
};
use super::processor::{EventProcessor, WatchMsg};
use super::registry::{WatchRegistry, register_dir_tree_with_canonical};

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

pub(super) fn start_watch_with_capacity(
    watcher: Arc<Watcher>,
    filename: PathBuf,
    channel_capacity: usize,
) -> FsResult<WatchSession> {
    let keep: Option<Arc<CompiledFilter>> = match watcher.options().filter.as_ref() {
        Some(filter) => Some(Arc::new(compile_filter(filter)?)),
        None => None,
    };
    let debounce = watcher
        .options()
        .debounce_ms
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis);

    // Canonicalize at most once for existing directories and files so notify's event paths
    // match `canonical_root` and `target_file` on macOS/Linux without redundant syscalls.
    let (is_file, canonical_root, target_file) = match std::fs::canonicalize(&filename) {
        Ok(canonical) => {
            let is_dir = std::fs::metadata(&canonical)
                .map(|m| m.is_dir())
                .unwrap_or(false);
            if is_dir {
                (false, canonical.clone(), canonical)
            } else {
                let root = canonical
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| canonical.clone());
                (true, root, canonical)
            }
        }
        Err(_) => {
            let root = filename
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| filename.clone());
            let canonical_root = std::fs::canonicalize(&root).unwrap_or(root);
            let target_file = filename
                .file_name()
                .map(|name| canonical_root.join(name))
                .unwrap_or_else(|| filename.clone());
            (true, canonical_root, target_file)
        }
    };

    let capacity = channel_capacity.max(1);
    let overflow = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::new(AtomicBool::new(false));

    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let (tx, rx) = tokio::sync::mpsc::channel::<WatchMsg>(capacity);
        let tx_cb = tx.clone();
        let overflow_cb = Arc::clone(&overflow);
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
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                        overflow_cb.store(true, Ordering::Release);
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {}
                }
            },
            Config::default(),
        )
        .map_err(|err| notify_error_to_fs_error(err, watcher.url()))?;

        let registry = Arc::new(Mutex::new(WatchRegistry::new(Box::new(notify_watcher))));

        {
            let mut reg = registry.lock().unwrap_or_else(|e| e.into_inner());
            reg.register_dir(canonical_root.clone(), canonical_root.clone(), None)
                .map_err(|err| notify_error_to_fs_error(err, watcher.url()))?;
        }

        let processor = Arc::new(EventProcessor {
            watcher: Arc::downgrade(&watcher),
            registry: Arc::clone(&registry),
            canonical_root: canonical_root.clone(),
            target_file,
            is_file,
            keep: keep.clone(),
            stop_flag: Arc::clone(&stop_flag),
        });

        let stop_worker = Arc::clone(&stop_flag);
        handle.spawn(run_async_event_loop(
            processor,
            rx,
            debounce,
            overflow,
            stop_worker,
        ));

        if is_file {
            watcher.emit_ready();
        } else {
            let scan_registry = Arc::clone(&registry);
            let scan_watcher = Arc::downgrade(&watcher);
            let scan_url = watcher.url().clone();
            let scan_stop = Arc::clone(&stop_flag);
            handle.spawn_blocking(move || {
                let mut scan_errors = Vec::new();
                {
                    let Some(w) = scan_watcher.upgrade() else {
                        scan_stop.store(true, Ordering::Release);
                        let mut reg = scan_registry.lock().unwrap_or_else(|e| e.into_inner());
                        reg.dispose();
                        return;
                    };
                    if w.is_closed() {
                        scan_stop.store(true, Ordering::Release);
                        let mut reg = scan_registry.lock().unwrap_or_else(|e| e.into_inner());
                        reg.dispose();
                        return;
                    }
                    let policy = w.policy().cloned();
                    drop(w);
                    let mut reg = scan_registry.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = register_dir_tree_with_canonical(
                        &mut reg,
                        &canonical_root,
                        &canonical_root,
                        canonical_root.clone(),
                        None,
                        keep.as_deref(),
                        policy.as_deref(),
                        &scan_url,
                        false,
                        false,
                        &scan_stop,
                        &mut scan_errors,
                    );
                }
                let Some(w) = scan_watcher.upgrade() else {
                    scan_stop.store(true, Ordering::Release);
                    let mut reg = scan_registry.lock().unwrap_or_else(|e| e.into_inner());
                    reg.dispose();
                    return;
                };
                for err in scan_errors {
                    if scan_stop.load(Ordering::Acquire) || w.is_closed() {
                        break;
                    }
                    w.emit_error(err);
                }
                if !scan_stop.load(Ordering::Acquire) && !w.is_closed() {
                    w.emit_ready();
                }
            });
        }

        let registry_dispose = Arc::clone(&registry);
        let stop_dispose = Arc::clone(&stop_flag);
        let disposer: WatchDisposer = Box::new(move || {
            stop_dispose.store(true, Ordering::Release);
            let _ = tx.try_send(WatchMsg::Dispose);
            let mut reg = registry_dispose.lock().unwrap_or_else(|e| e.into_inner());
            reg.dispose();
        });

        return Ok(WatchSession {
            registry,
            disposer: Some(disposer),
        });
    }

    let (tx, rx) = mpsc::sync_channel::<WatchMsg>(capacity);
    let tx_cb = tx.clone();
    let overflow_cb = Arc::clone(&overflow);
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

    let mut scan_errors = Vec::new();
    {
        let mut reg = registry.lock().unwrap_or_else(|e| e.into_inner());
        if is_file {
            reg.register_dir(canonical_root.clone(), canonical_root.clone(), None)
                .map_err(|err| notify_error_to_fs_error(err, watcher.url()))?;
        } else {
            register_dir_tree_with_canonical(
                &mut reg,
                &canonical_root,
                &canonical_root,
                canonical_root.clone(),
                None,
                keep.as_deref(),
                watcher.policy().map(Arc::as_ref),
                watcher.url(),
                true,
                false,
                &stop_flag,
                &mut scan_errors,
            )?;
        }
    }
    for err in scan_errors {
        if stop_flag.load(Ordering::Acquire) || watcher.is_closed() {
            break;
        }
        watcher.emit_error(err);
    }

    let processor = EventProcessor {
        watcher: Arc::downgrade(&watcher),
        registry: Arc::clone(&registry),
        canonical_root,
        target_file,
        is_file,
        keep,
        stop_flag: Arc::clone(&stop_flag),
    };

    let stop_worker = Arc::clone(&stop_flag);
    if let Err(err) = std::thread::Builder::new()
        .name("cordis-fs-watcher".to_owned())
        .spawn(move || {
            run_event_loop(processor, rx, debounce, overflow, stop_worker);
        })
    {
        stop_flag.store(true, Ordering::Release);
        registry.lock().unwrap_or_else(|e| e.into_inner()).dispose();
        return Err(to_fs_error(err, watcher.url(), Operation::Stat));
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

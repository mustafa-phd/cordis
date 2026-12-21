use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use notify::{Config, Event, RecommendedWatcher, Watcher as NotifyWatcher};

use crate::{FsResult, WatchDisposer, Watcher};

use super::debounce::run_event_loop;
use super::error::{
    CompiledFilter, WATCH_CHANNEL_CAPACITY, compile_filter, notify_error_to_fs_error,
};
use super::processor::{EventProcessor, WatchMsg};
use super::registry::{WatchRegistry, register_dir_tree};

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

//! Native filesystem watcher subscribing to [`cordis_fs::Fs::watch`] debounced
//! `Create`, `Modify`, and `Remove` events for targeted [`TemplateCache`] invalidation.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

use cordis_fs::{Fs, FsResult, PathInput, WatchEvent, WatchEventKind, WatchOptions, Watcher};

use crate::cache::{TemplateCache, TemplateId};
use crate::service::TemplateService;

/// Default debounce window in milliseconds for template file watch events.
pub const DEFAULT_TEMPLATE_DEBOUNCE_MS: u64 = 50;

/// Event emitted when [`TemplateWatcher`] processes a filesystem notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateWatchInvalidation {
    /// Affected template file path.
    pub path: PathBuf,
    /// Underlying `cordis-fs` event kind.
    pub kind: WatchEventKind,
    /// Template IDs evicted from [`TemplateCache`] (target + transitive dependents).
    pub invalidated: Vec<TemplateId>,
    /// Compilation or reload error message when reloading the updated source failed.
    ///
    /// When `Some`, the last-known-good compiled template and component snapshot remain
    /// intact in [`TemplateCache`] and `invalidated` is empty.
    pub error: Option<String>,
}

/// Callback invoked whenever a watch event invalidates cached templates.
pub type InvalidationListener = Arc<dyn Fn(TemplateWatchInvalidation) + Send + Sync>;

/// Native HMR template watcher backed by [`cordis_fs::Fs::watch`].
///
/// Automatically unsubscribes and disposes the underlying [`Watcher`] on drop.
pub struct TemplateWatcher {
    watcher: Arc<Watcher>,
    unsub: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl TemplateWatcher {
    /// Starts watching `root` on `fs` with debounced `WatchOptions`, triggering
    /// targeted invalidation and asynchronous reload via `fs` on `cache` whenever
    /// a `.cordis` or `.astro` file emits `Create`, `Modify`, `Remove`, or `Any`.
    pub fn watch(
        fs: &Fs,
        root: impl Into<PathInput>,
        cache: Arc<RwLock<TemplateCache>>,
        debounce_ms: Option<u64>,
        on_invalidation: Option<InvalidationListener>,
    ) -> FsResult<Self> {
        let options = WatchOptions {
            filter: None,
            debounce_ms: debounce_ms.or(Some(DEFAULT_TEMPLATE_DEBOUNCE_MS)),
        };
        let watcher = fs.watch(root, options)?;
        Ok(Self::attach_inner(
            watcher,
            Some(fs.clone()),
            cache,
            on_invalidation,
        ))
    }

    /// Attaches targeted invalidation handling to an existing [`cordis_fs::Watcher`].
    ///
    /// Without an [`Fs`] handle, modify/create events perform targeted invalidation
    /// without reading file contents. Use [`Self::attach_with_fs`] or [`Self::watch`]
    /// to reload updated sources asynchronously through [`cordis_fs::Fs`].
    pub fn attach(
        watcher: Arc<Watcher>,
        cache: Arc<RwLock<TemplateCache>>,
        on_invalidation: Option<InvalidationListener>,
    ) -> Self {
        Self::attach_inner(watcher, None, cache, on_invalidation)
    }

    /// Attaches asynchronous reload and targeted invalidation handling to an existing
    /// [`cordis_fs::Watcher`], reading updated file contents through `fs` before
    /// acquiring the [`TemplateCache`] write lock.
    pub fn attach_with_fs(
        watcher: Arc<Watcher>,
        fs: Fs,
        cache: Arc<RwLock<TemplateCache>>,
        on_invalidation: Option<InvalidationListener>,
    ) -> Self {
        Self::attach_inner(watcher, Some(fs), cache, on_invalidation)
    }

    /// Starts watching `root` on `fs` for a [`TemplateService`], updating both its
    /// [`TemplateCache`] and copy-on-write `ComponentLibrary` snapshots on reload/removal.
    pub fn watch_service(
        fs: &Fs,
        root: impl Into<PathInput>,
        service: &TemplateService,
        debounce_ms: Option<u64>,
        on_invalidation: Option<InvalidationListener>,
    ) -> FsResult<Self> {
        Self::watch(fs, root, service.cache(), debounce_ms, on_invalidation)
    }

    /// Attaches targeted invalidation and live component snapshot refresh handling
    /// to an existing [`cordis_fs::Watcher`] for `service`.
    pub fn attach_service(
        watcher: Arc<Watcher>,
        service: &TemplateService,
        on_invalidation: Option<InvalidationListener>,
    ) -> Self {
        Self::attach(watcher, service.cache(), on_invalidation)
    }

    /// Attaches asynchronous reload and live component snapshot refresh handling
    /// to an existing [`cordis_fs::Watcher`] for `service`, reading updated sources
    /// through `fs` without holding locks across `.await`.
    pub fn attach_service_with_fs(
        watcher: Arc<Watcher>,
        fs: Fs,
        service: &TemplateService,
        on_invalidation: Option<InvalidationListener>,
    ) -> Self {
        Self::attach_with_fs(watcher, fs, service.cache(), on_invalidation)
    }

    /// Processes a single [`WatchEvent`] asynchronously, reading updated template
    /// sources through `fs` BEFORE acquiring the [`TemplateCache`] write lock.
    ///
    /// Never holds any `RwLock` guard across an `.await` point or blocking I/O call.
    pub async fn handle_watch_event(
        event: WatchEvent,
        fs: Option<Fs>,
        cache: Arc<RwLock<TemplateCache>>,
        on_invalidation: Option<InvalidationListener>,
    ) -> Option<TemplateWatchInvalidation> {
        let path = extract_template_event_path(&event)?;

        // Perform all asynchronous filesystem I/O BEFORE acquiring the cache write lock.
        let source = match event.kind {
            WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Any => {
                if let Some(ref fs) = fs {
                    match fs.file(event.url.clone()) {
                        Ok(file) => file.text(None).await.ok(),
                        Err(_) => None,
                    }
                } else {
                    None
                }
            }
            WatchEventKind::Remove | WatchEventKind::CreateDir | WatchEventKind::RemoveDir => None,
        };

        let invalidation = apply_watch_event_to_cache(&event, path, source.as_deref(), &cache);
        if let Some(ref listener) = on_invalidation {
            listener(invalidation.clone());
        }
        Some(invalidation)
    }

    fn attach_inner(
        watcher: Arc<Watcher>,
        fs: Option<Fs>,
        cache: Arc<RwLock<TemplateCache>>,
        on_invalidation: Option<InvalidationListener>,
    ) -> Self {
        let unsub = if let Some(fs) = fs {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
                let fs_for_task = Some(fs);
                let cache_for_task = Arc::clone(&cache);
                let listener_for_task = on_invalidation.clone();
                handle.spawn(async move {
                    while let Some(event) = rx.recv().await {
                        Self::handle_watch_event(
                            event,
                            fs_for_task.clone(),
                            Arc::clone(&cache_for_task),
                            listener_for_task.clone(),
                        )
                        .await;
                    }
                });
                watcher.on_event(move |event: WatchEvent| {
                    if extract_template_event_path(&event).is_some() {
                        let _ = tx.send(event);
                    }
                })
            } else {
                let worker_tx = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .ok()
                    .and_then(|rt| {
                        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
                        let fs_for_thread = Some(fs.clone());
                        let cache_for_thread = Arc::clone(&cache);
                        let listener_for_thread = on_invalidation.clone();
                        std::thread::Builder::new()
                            .name("cordis-template-watcher".to_owned())
                            .spawn(move || {
                                rt.block_on(async move {
                                    while let Some(event) = rx.recv().await {
                                        Self::handle_watch_event(
                                            event,
                                            fs_for_thread.clone(),
                                            Arc::clone(&cache_for_thread),
                                            listener_for_thread.clone(),
                                        )
                                        .await;
                                    }
                                });
                            })
                            .ok()
                            .map(|_| tx)
                    });

                if let Some(tx) = worker_tx {
                    watcher.on_event(move |event: WatchEvent| {
                        if extract_template_event_path(&event).is_some() {
                            let _ = tx.send(event);
                        }
                    })
                } else {
                    watcher.on_event(move |event: WatchEvent| {
                        let Some(path) = extract_template_event_path(&event) else {
                            return;
                        };
                        if let Ok(handle) = tokio::runtime::Handle::try_current() {
                            let fs = Some(fs.clone());
                            let cache = Arc::clone(&cache);
                            let listener = on_invalidation.clone();
                            handle.spawn(async move {
                                Self::handle_watch_event(event, fs, cache, listener).await;
                            });
                        } else {
                            let invalidation =
                                apply_watch_event_to_cache(&event, path, None, &cache);
                            if let Some(ref listener) = on_invalidation {
                                listener(invalidation);
                            }
                        }
                    })
                }
            }
        } else {
            watcher.on_event(move |event: WatchEvent| {
                if let Some(path) = extract_template_event_path(&event) {
                    let invalidation = apply_watch_event_to_cache(&event, path, None, &cache);
                    if let Some(ref listener) = on_invalidation {
                        listener(invalidation);
                    }
                }
            })
        };
        Self {
            watcher,
            unsub: Mutex::new(Some(unsub)),
        }
    }

    /// Borrows the underlying [`cordis_fs::Watcher`].
    #[inline]
    pub fn watcher(&self) -> &Arc<Watcher> {
        &self.watcher
    }

    /// Unsubscribes and disposes the underlying [`cordis_fs::Watcher`].
    pub fn dispose(&self) {
        if let Some(unsub) = self.unsub.lock().unwrap_or_else(|e| e.into_inner()).take() {
            unsub();
        }
        self.watcher.dispose();
    }
}

impl Drop for TemplateWatcher {
    fn drop(&mut self) {
        self.dispose();
    }
}

fn extract_template_event_path(event: &WatchEvent) -> Option<PathBuf> {
    if !matches!(
        event.kind,
        WatchEventKind::Create
            | WatchEventKind::Modify
            | WatchEventKind::Remove
            | WatchEventKind::Any
    ) {
        return None;
    }

    let path = event
        .url
        .to_file_path()
        .unwrap_or_else(|()| PathBuf::from(event.url.path()));

    if !is_template_path(&path) {
        return None;
    }

    Some(path)
}

fn apply_watch_event_to_cache(
    event: &WatchEvent,
    path: PathBuf,
    source: Option<&str>,
    cache: &Arc<RwLock<TemplateCache>>,
) -> TemplateWatchInvalidation {
    let (invalidated, error) = {
        let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
        match event.kind {
            WatchEventKind::Remove => (guard.remove_path(&path), None),
            WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Any => {
                if let Some(src) = source {
                    match guard.reload_source(&path, src) {
                        Ok((_, evicted)) => (evicted, None),
                        Err(err) => (Vec::new(), Some(err.to_string())),
                    }
                } else {
                    (guard.invalidate_path(&path), None)
                }
            }
            WatchEventKind::CreateDir | WatchEventKind::RemoveDir => (Vec::new(), None),
        }
    };

    TemplateWatchInvalidation {
        path,
        kind: event.kind,
        invalidated,
        error,
    }
}

/// Returns `true` if `path` has a `.cordis` or `.astro` extension (ASCII case-insensitive).
#[inline]
pub fn is_template_path(path: &std::path::Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("cordis") || ext.eq_ignore_ascii_case("astro"))
}

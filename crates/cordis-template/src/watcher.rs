//! Native filesystem watcher subscribing to [`cordis_fs::Fs::watch`] debounced
//! `Create`, `Modify`, and `Remove` events for targeted [`TemplateCache`] invalidation.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

use cordis_fs::{Fs, FsResult, PathInput, WatchEvent, WatchEventKind, WatchOptions, Watcher};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::cache::{TemplateCache, TemplateId};
use crate::service::TemplateService;

/// Default debounce window in milliseconds for template file watch events.
pub const DEFAULT_TEMPLATE_DEBOUNCE_MS: u64 = 50;

/// Event emitted when [`TemplateWatcher`] processes a filesystem notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateWatchInvalidation {
    pub path: PathBuf,
    pub kind: WatchEventKind,
    pub invalidated: Vec<TemplateId>,
    pub error: Option<String>,
}

/// Callback invoked whenever a watch event invalidates cached templates.
pub type InvalidationListener = Arc<dyn Fn(TemplateWatchInvalidation) + Send + Sync>;

/// Native HMR template watcher backed by [`cordis_fs::Fs::watch`].
pub struct TemplateWatcher {
    watcher: Arc<Watcher>,
    unsub: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl TemplateWatcher {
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

    pub fn attach(
        watcher: Arc<Watcher>,
        cache: Arc<RwLock<TemplateCache>>,
        on_invalidation: Option<InvalidationListener>,
    ) -> Self {
        Self::attach_inner(watcher, None, cache, on_invalidation)
    }

    pub fn attach_with_fs(
        watcher: Arc<Watcher>,
        fs: Fs,
        cache: Arc<RwLock<TemplateCache>>,
        on_invalidation: Option<InvalidationListener>,
    ) -> Self {
        Self::attach_inner(watcher, Some(fs), cache, on_invalidation)
    }

    pub fn watch_service(
        fs: &Fs,
        root: impl Into<PathInput>,
        service: &TemplateService,
        debounce_ms: Option<u64>,
        on_invalidation: Option<InvalidationListener>,
    ) -> FsResult<Self> {
        Self::watch(fs, root, service.cache(), debounce_ms, on_invalidation)
    }

    pub fn attach_service(
        watcher: Arc<Watcher>,
        service: &TemplateService,
        on_invalidation: Option<InvalidationListener>,
    ) -> Self {
        Self::attach(watcher, service.cache(), on_invalidation)
    }

    pub fn attach_service_with_fs(
        watcher: Arc<Watcher>,
        fs: Fs,
        service: &TemplateService,
        on_invalidation: Option<InvalidationListener>,
    ) -> Self {
        Self::attach_with_fs(watcher, fs, service.cache(), on_invalidation)
    }

    /// Processes a single [`WatchEvent`] asynchronously, reading updated template sources
    /// through `fs` BEFORE acquiring the [`TemplateCache`] write lock.
    pub async fn handle_watch_event(
        event: WatchEvent,
        fs: Option<Fs>,
        cache: Arc<RwLock<TemplateCache>>,
        on_invalidation: Option<InvalidationListener>,
    ) -> Option<TemplateWatchInvalidation> {
        let path = extract_template_event_path(&event)?;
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
        let send_filtered = |tx: UnboundedSender<WatchEvent>| {
            move |event: WatchEvent| {
                if extract_template_event_path(&event).is_some() {
                    let _ = tx.send(event);
                }
            }
        };
        let unsub = if let Some(fs) = fs {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let (tx, rx) = unbounded_channel();
                handle.spawn(run_event_loop(rx, Some(fs), cache, on_invalidation));
                watcher.on_event(send_filtered(tx))
            } else if let Some(tx) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()
                .and_then(|rt| {
                    let (tx, rx) = unbounded_channel();
                    let (fs_t, cache_t, listener_t) = (
                        Some(fs.clone()),
                        Arc::clone(&cache),
                        on_invalidation.clone(),
                    );
                    std::thread::Builder::new()
                        .name("cordis-template-watcher".to_owned())
                        .spawn(move || rt.block_on(run_event_loop(rx, fs_t, cache_t, listener_t)))
                        .ok()
                        .map(|_| tx)
                })
            {
                watcher.on_event(send_filtered(tx))
            } else {
                watcher.on_event(move |event: WatchEvent| {
                    let Some(path) = extract_template_event_path(&event) else {
                        return;
                    };
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn(Self::handle_watch_event(
                            event,
                            Some(fs.clone()),
                            Arc::clone(&cache),
                            on_invalidation.clone(),
                        ));
                    } else {
                        let inv = apply_watch_event_to_cache(&event, path, None, &cache);
                        if let Some(ref listener) = on_invalidation {
                            listener(inv);
                        }
                    }
                })
            }
        } else {
            watcher.on_event(move |event: WatchEvent| {
                if let Some(path) = extract_template_event_path(&event) {
                    let inv = apply_watch_event_to_cache(&event, path, None, &cache);
                    if let Some(ref listener) = on_invalidation {
                        listener(inv);
                    }
                }
            })
        };
        Self {
            watcher,
            unsub: Mutex::new(Some(unsub)),
        }
    }

    #[inline]
    pub fn watcher(&self) -> &Arc<Watcher> {
        &self.watcher
    }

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

async fn run_event_loop(
    mut rx: UnboundedReceiver<WatchEvent>,
    fs: Option<Fs>,
    cache: Arc<RwLock<TemplateCache>>,
    on_invalidation: Option<InvalidationListener>,
) {
    while let Some(event) = rx.recv().await {
        TemplateWatcher::handle_watch_event(
            event,
            fs.clone(),
            Arc::clone(&cache),
            on_invalidation.clone(),
        )
        .await;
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
    is_template_path(&path).then_some(path)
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

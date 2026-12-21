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
    /// targeted invalidation on `cache` whenever a `.cordis` or `.astro` file
    /// emits `Create`, `Modify`, `Remove`, or `Any`.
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
        Ok(Self::attach(watcher, cache, on_invalidation))
    }

    /// Attaches targeted invalidation handling to an existing [`cordis_fs::Watcher`].
    pub fn attach(
        watcher: Arc<Watcher>,
        cache: Arc<RwLock<TemplateCache>>,
        on_invalidation: Option<InvalidationListener>,
    ) -> Self {
        let unsub = watcher.on_event(move |event: WatchEvent| {
            handle_watch_event(&event, &cache, on_invalidation.as_ref());
        });
        Self {
            watcher,
            unsub: Mutex::new(Some(unsub)),
        }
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

fn handle_watch_event(
    event: &WatchEvent,
    cache: &Arc<RwLock<TemplateCache>>,
    on_invalidation: Option<&InvalidationListener>,
) {
    if !matches!(
        event.kind,
        WatchEventKind::Create
            | WatchEventKind::Modify
            | WatchEventKind::Remove
            | WatchEventKind::Any
    ) {
        return;
    }

    let path = event
        .url
        .to_file_path()
        .unwrap_or_else(|()| PathBuf::from(event.url.path()));

    if !is_template_path(&path) {
        return;
    }

    let (invalidated, component_link, reloaded, removed_id) = {
        let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
        let component_link = guard.component_link();
        match event.kind {
            WatchEventKind::Remove => {
                let removed_id = guard.id_for_path(&path);
                let evicted = guard.remove_path(&path);
                (evicted, component_link, None, removed_id)
            }
            WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Any => {
                // Attempt to read updated source from disk when file:// exists so unchanged
                // Blake3Hash saves skip invalidation; otherwise perform targeted invalidation.
                if let Ok(source) = std::fs::read_to_string(&path) {
                    match guard.reload_source(&path, &source) {
                        Ok((outcome, evicted)) => (
                            evicted,
                            component_link,
                            Some((outcome.id(), Arc::clone(outcome.template()))),
                            None,
                        ),
                        Err(_) => (guard.invalidate_path(&path), component_link, None, None),
                    }
                } else {
                    (guard.invalidate_path(&path), component_link, None, None)
                }
            }
            WatchEventKind::CreateDir | WatchEventKind::RemoveDir => {
                (Vec::new(), component_link, None, None)
            }
        }
    };

    if let Some(link) = component_link {
        if let Some(id) = removed_id {
            link.remove_template(id);
        } else if let Some((id, template)) = reloaded {
            link.refresh_template(id, &template);
        }
    }

    if let Some(listener) = on_invalidation {
        listener(TemplateWatchInvalidation {
            path,
            kind: event.kind,
            invalidated,
        });
    }
}

/// Returns `true` if `path` has a `.cordis` or `.astro` extension (ASCII case-insensitive).
#[inline]
pub fn is_template_path(path: &std::path::Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("cordis") || ext.eq_ignore_ascii_case("astro"))
}

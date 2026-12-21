use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cordis_fs::{Fs, PathInput, WatchFilter, WatchOptions, Watcher};
use cordis_wasm_host::WasmSignatureEnvelope;
use tokio::sync::mpsc;

use crate::protocol::{HmrError, ReloadEvent};

use super::debounce::run_debounce_loop;
use super::types::{
    DirWatchEntry, SharedDebounce, SharedFileWatches, WasmHmr, WatchBinding,
    canonicalize_best_effort,
};

impl WasmHmr {
    /// Watches a directory via [`cordis_fs::Fs::watch`] using [`WatchFilter::Patterns`]
    /// and spawns a debounced reload task for changed `.wasm` files.
    pub fn watch_dir(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
        // Keep `debounce_ms` as `None` (default) so `HmrConfig::debounce` in
        // `run_debounce_loop` remains the single debounce window without double-debouncing.
        let options = WatchOptions {
            filter: Some(WatchFilter::Patterns(
                self.inner.config.watch_patterns.clone(),
            )),
            ..WatchOptions::default()
        };
        let (watcher, binding) = self.build_watch_binding(fs, dir, options)?;
        self.inner
            .dir_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(binding);
        Ok(watcher)
    }

    /// Watches a single `.wasm` file via [`cordis_fs::Fs::watch`].
    ///
    /// For local `file://` targets, shares one parent directory watcher per canonical parent
    /// directory, dispatches `<name>.wasm` and `<name>.wasm.sig` filenames in O(1) time via a
    /// `HashMap`, and routes matched changes into one shared debounce loop on [`WasmHmr`].
    /// Virtual URLs (such as `mem://`) preserve direct `Fs::watch` behavior.
    ///
    /// Calling [`WasmHmr::unregister`] removes the file and its `.wasm.sig` sidecar in O(1) time
    /// and disposes the shared directory watcher when the last file in that directory leaves.
    pub fn watch_file(
        &self,
        fs: &Fs,
        file: impl Into<PathInput>,
    ) -> Result<Arc<Watcher>, HmrError> {
        let input = file.into();
        let resolved_url = fs.resolve(input.clone()).ok();

        if let Some(ref url) = resolved_url
            && url.scheme() == "file"
            && let Ok(raw_path) = url.to_file_path()
        {
            let canonical = canonicalize_best_effort(&raw_path);
            let parent_dir = canonical_parent_dir(&canonical);
            let (wasm_name, sig_name) = watched_file_names(&canonical);

            // Fast path: reuse existing shared watcher for this canonical parent directory.
            let initial_dispose_epoch = {
                let mut stale_dir: Option<DirWatchEntry> = None;
                let (existing_watcher, dispose_epoch) = {
                    let mut shared = self
                        .inner
                        .shared_file_watches
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if let Some(entry) = shared.dirs.get_mut(&parent_dir) {
                        insert_entry_names(
                            entry,
                            &canonical,
                            wasm_name.as_ref(),
                            sig_name.as_ref(),
                        );
                        let watcher = Arc::clone(&entry.watcher);
                        if let Some(old_parent) = shared
                            .file_parents
                            .insert(canonical.clone(), parent_dir.clone())
                            && old_parent != parent_dir
                        {
                            stale_dir = remove_from_dir_entry(&mut shared, &old_parent, &canonical);
                        }
                        (Some(watcher), shared.dispose_epoch)
                    } else {
                        (None, shared.dispose_epoch)
                    }
                };
                if let Some(mut old_dir) = stale_dir {
                    old_dir.dispose();
                }
                if let Some(watcher) = existing_watcher {
                    let _ = self.ensure_shared_debounce();
                    return Ok(watcher);
                }
                dispose_epoch
            };

            // Slow path: invoke `fs.watch` WITHOUT holding `shared_file_watches` lock.
            let _ = self.ensure_shared_debounce();
            let parent_url = fs.resolve_from(
                PathInput::from(parent_dir.to_string_lossy().into_owned()),
                Some(url),
            )?;
            let watcher = fs.watch(PathInput::from(parent_url), WatchOptions::default())?;

            let watched_names = Arc::new(Mutex::new(HashMap::with_capacity(2)));
            {
                let mut names = watched_names.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref name) = wasm_name {
                    names.insert(name.clone(), canonical.clone());
                }
                if let Some(ref name) = sig_name {
                    names.insert(name.clone(), canonical.clone());
                }
            }

            let names_for_cb = Arc::clone(&watched_names);
            let weak_for_cb = Arc::downgrade(&self.inner);
            let unsub = watcher.on_change(move |changed_url| {
                let Some(file_name) = changed_url
                    .to_file_path()
                    .ok()
                    .and_then(|p| p.file_name().map(OsStr::to_os_string))
                else {
                    return;
                };
                let target_canonical = {
                    let names = names_for_cb.lock().unwrap_or_else(|e| e.into_inner());
                    names.get(&file_name).cloned()
                };
                if let Some(target_canonical) = target_canonical
                    && let Some(inner) = weak_for_cb.upgrade()
                {
                    let hmr = WasmHmr { inner };
                    hmr.send_shared_debounce(target_canonical);
                }
            });

            // Re-acquire lock and double-check in case another thread raced on the same directory
            // or `dispose()` ran concurrently while `fs.watch` was in flight.
            let mut redundant_dir: Option<DirWatchEntry> = None;
            let mut stale_dir: Option<DirWatchEntry> = None;
            let result_watcher = {
                let mut shared = self
                    .inner
                    .shared_file_watches
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if shared.dispose_epoch != initial_dispose_epoch {
                    let returned = Arc::clone(&watcher);
                    redundant_dir = Some(DirWatchEntry {
                        watcher,
                        unsub: Some(unsub),
                        watched_names,
                        watched_plugins: HashSet::new(),
                    });
                    returned
                } else if let Some(existing) = shared.dirs.get_mut(&parent_dir) {
                    insert_entry_names(existing, &canonical, wasm_name.as_ref(), sig_name.as_ref());
                    let existing_watcher = Arc::clone(&existing.watcher);
                    if let Some(old_parent) = shared
                        .file_parents
                        .insert(canonical.clone(), parent_dir.clone())
                        && old_parent != parent_dir
                    {
                        stale_dir = remove_from_dir_entry(&mut shared, &old_parent, &canonical);
                    }
                    redundant_dir = Some(DirWatchEntry {
                        watcher,
                        unsub: Some(unsub),
                        watched_names,
                        watched_plugins: HashSet::new(),
                    });
                    existing_watcher
                } else {
                    let mut watched_plugins = HashSet::with_capacity(1);
                    watched_plugins.insert(canonical.clone());
                    let returned = Arc::clone(&watcher);
                    shared.dirs.insert(
                        parent_dir.clone(),
                        DirWatchEntry {
                            watcher,
                            unsub: Some(unsub),
                            watched_names,
                            watched_plugins,
                        },
                    );
                    if let Some(old_parent) = shared
                        .file_parents
                        .insert(canonical.clone(), parent_dir.clone())
                        && old_parent != parent_dir
                    {
                        stale_dir = remove_from_dir_entry(&mut shared, &old_parent, &canonical);
                    }
                    returned
                }
            };

            // Dispose outside all locks to prevent lock inversion.
            if let Some(mut dup) = redundant_dir {
                dup.dispose();
            }
            if let Some(mut old_dir) = stale_dir {
                old_dir.dispose();
            }
            return Ok(result_watcher);
        }

        let (watcher, binding) = self.build_watch_binding(fs, input, WatchOptions::default())?;
        let key = watcher
            .url()
            .to_file_path()
            .map(|p| canonicalize_best_effort(&p))
            .unwrap_or_else(|()| PathBuf::from(watcher.url().as_str()));
        let mut prev = self
            .inner
            .file_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, binding);
        if let Some(ref mut old) = prev {
            old.dispose();
        }
        Ok(watcher)
    }

    pub(super) fn unwatch_local_file(&self, path: &Path, canonical_key: Option<&Path>) -> bool {
        let (removed, disposed_dir) = {
            let mut shared = self
                .inner
                .shared_file_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let removed_entry = if let Some(parent_dir) = shared.file_parents.remove(path) {
                Some((path.to_path_buf(), parent_dir))
            } else if let Some(canon) = canonical_key {
                shared
                    .file_parents
                    .remove(canon)
                    .map(|parent_dir| (canon.to_path_buf(), parent_dir))
            } else {
                None
            };

            if let Some((watched_path, parent_dir)) = removed_entry {
                let empty_dir = remove_from_dir_entry(&mut shared, &parent_dir, &watched_path);
                (true, empty_dir)
            } else {
                (false, None)
            }
        };

        // Dispose outside `shared_file_watches` lock to prevent lock inversion.
        if let Some(mut entry) = disposed_dir {
            entry.dispose();
        }
        removed
    }

    fn send_shared_debounce(&self, path: PathBuf) {
        let existing_tx = {
            let slot = self
                .inner
                .shared_debounce
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            slot.as_ref()
                .filter(|d| !d.task.is_finished() && !d.tx.is_closed())
                .map(|d| d.tx.clone())
        };
        if let Some(tx) = existing_tx
            && tx.send(path.clone()).is_ok()
        {
            return;
        }
        if tokio::runtime::Handle::try_current().is_ok() {
            let tx = self.ensure_shared_debounce();
            let _ = tx.send(path);
        }
    }

    fn ensure_shared_debounce(&self) -> mpsc::UnboundedSender<PathBuf> {
        let mut slot = self
            .inner
            .shared_debounce
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ref existing) = *slot
            && !existing.task.is_finished()
            && !existing.tx.is_closed()
        {
            return existing.tx.clone();
        }
        let (tx, rx) = mpsc::unbounded_channel::<PathBuf>();
        let weak_for_loop = Arc::downgrade(&self.inner);
        let debounce = self.inner.config.debounce;
        let task = tokio::spawn(async move {
            run_debounce_loop(weak_for_loop, rx, debounce).await;
        });
        let sender = tx.clone();
        *slot = Some(SharedDebounce { tx, task });
        sender
    }

    fn build_watch_binding(
        &self,
        fs: &Fs,
        target: impl Into<PathInput>,
        options: WatchOptions,
    ) -> Result<(Arc<Watcher>, WatchBinding), HmrError> {
        let watcher = fs.watch(target, options)?;
        let (tx, rx) = mpsc::unbounded_channel::<PathBuf>();
        let weak_for_cb = Arc::downgrade(&self.inner);
        let unsub = watcher.on_change(move |url| {
            if url.scheme() == "file"
                && let Ok(path) = url.to_file_path()
            {
                let _ = tx.send(path);
                return;
            }
            if let Some(inner) = weak_for_cb.upgrade() {
                let hmr = WasmHmr { inner };
                let _ = hmr.emit_event(ReloadEvent::Skipped {
                    path: url.to_string(),
                    reason: format!("non-file:// watch URL ignored (scheme: {})", url.scheme()),
                });
            }
        });

        let weak_for_loop = Arc::downgrade(&self.inner);
        let debounce = self.inner.config.debounce;
        let task = tokio::spawn(async move {
            run_debounce_loop(weak_for_loop, rx, debounce).await;
        });

        let binding = WatchBinding {
            watcher: Arc::clone(&watcher),
            unsub: Some(unsub),
            task,
        };
        Ok((watcher, binding))
    }

    /// Disposes all active filesystem watchers and aborts background debounce tasks.
    pub fn dispose(&self) {
        let dir_watches: Vec<WatchBinding> = {
            let mut guard = self
                .inner
                .dir_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for mut binding in dir_watches {
            binding.dispose();
        }

        let shared_dirs: Vec<DirWatchEntry> = {
            let mut guard = self
                .inner
                .shared_file_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.dispose_epoch = guard.dispose_epoch.wrapping_add(1);
            guard.file_parents.clear();
            guard.dirs.drain().map(|(_, entry)| entry).collect()
        };
        for mut entry in shared_dirs {
            entry.dispose();
        }

        let debounce = self
            .inner
            .shared_debounce
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(d) = debounce {
            d.task.abort();
        }

        let file_watches: Vec<WatchBinding> = {
            let mut guard = self
                .inner
                .file_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, binding)| binding).collect()
        };
        for mut binding in file_watches {
            binding.dispose();
        }
    }
}

fn canonical_parent_dir(canonical_file: &Path) -> PathBuf {
    let parent = canonical_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    canonicalize_best_effort(parent)
}

fn watched_file_names(canonical_file: &Path) -> (Option<OsString>, Option<OsString>) {
    let wasm_name = canonical_file.file_name().map(OsStr::to_os_string);
    let sig_name = WasmSignatureEnvelope::sidecar_path_for(canonical_file)
        .file_name()
        .map(OsStr::to_os_string);
    (wasm_name, sig_name)
}

fn insert_entry_names(
    entry: &mut DirWatchEntry,
    canonical: &Path,
    wasm_name: Option<&OsString>,
    sig_name: Option<&OsString>,
) {
    let mut names = entry
        .watched_names
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(name) = wasm_name {
        names.insert(name.clone(), canonical.to_path_buf());
    }
    if let Some(name) = sig_name {
        names.insert(name.clone(), canonical.to_path_buf());
    }
    entry.watched_plugins.insert(canonical.to_path_buf());
}

fn remove_from_dir_entry(
    shared: &mut SharedFileWatches,
    parent_dir: &Path,
    canonical_file: &Path,
) -> Option<DirWatchEntry> {
    let (wasm_name, sig_name) = watched_file_names(canonical_file);
    let should_remove = if let Some(entry) = shared.dirs.get_mut(parent_dir) {
        entry.watched_plugins.remove(canonical_file);
        let mut names = entry
            .watched_names
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ref name) = wasm_name
            && names.get(name).is_some_and(|p| p == canonical_file)
        {
            names.remove(name);
        }
        if let Some(ref name) = sig_name
            && names.get(name).is_some_and(|p| p == canonical_file)
        {
            names.remove(name);
        }
        entry.watched_plugins.is_empty()
    } else {
        false
    };

    if should_remove {
        shared.dirs.remove(parent_dir)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use cordis_core::Context;
    use cordis_fs::{Capabilities, Fs, FsProvider, FsResult, SupportedOps, WatchDisposer, Watcher};
    use cordis_wasm_host::{WasmPluginLoader, WasmTrustPolicy};
    use url::Url;

    use super::*;

    struct CountingFileFs {
        watch_calls: AtomicUsize,
        dispose_calls: Arc<AtomicUsize>,
    }

    impl CountingFileFs {
        fn new() -> Self {
            Self {
                watch_calls: AtomicUsize::new(0),
                dispose_calls: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl FsProvider for CountingFileFs {
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }

        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                watch: true,
                ..SupportedOps::default()
            }
        }

        fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
            self.watch_calls.fetch_add(1, Ordering::SeqCst);
            watcher.emit_ready();
            let disposed = Arc::clone(&self.dispose_calls);
            Ok(Box::new(move || {
                disposed.fetch_add(1, Ordering::SeqCst);
            }))
        }
    }

    #[tokio::test]
    async fn shared_dir_watcher_map_reuses_one_watcher_and_one_debounce_task() {
        let temp_dir =
            std::env::temp_dir().join(format!("cordis-hmr-unit-shared-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let ctx = Context::new();
        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let hmr = WasmHmr::with_defaults(ctx, loader);

        let provider = Arc::new(CountingFileFs::new());
        let fs = Fs::new();
        let guard = fs.mount("file:", Arc::clone(&provider) as Arc<dyn FsProvider>);
        std::mem::forget(guard);

        let mut paths = Vec::with_capacity(50);
        let mut first_watcher: Option<Arc<Watcher>> = None;
        for i in 0..50 {
            let p = temp_dir.join(format!("mod_{i}.wasm"));
            std::fs::write(&p, b"").unwrap();
            let url = Url::from_file_path(&p).unwrap();
            let w = hmr.watch_file(&fs, PathInput::from(url)).unwrap();
            if let Some(ref first) = first_watcher {
                assert!(
                    Arc::ptr_eq(first, &w),
                    "all 50 files in the same directory must share one Arc<Watcher>"
                );
            } else {
                first_watcher = Some(w);
            }
            paths.push(canonicalize_best_effort(&p));
        }

        assert_eq!(provider.watch_calls.load(Ordering::SeqCst), 1);
        assert_eq!(hmr.watched_file_count(), 50);
        {
            let shared = hmr
                .inner
                .shared_file_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            assert_eq!(shared.dirs.len(), 1);
            assert_eq!(shared.file_parents.len(), 50);
        }
        assert!(
            hmr.inner
                .shared_debounce
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
        );

        // Unregister first 49 files: shared watcher remains open.
        for p in &paths[..49] {
            assert!(hmr.unregister(p));
        }
        assert_eq!(hmr.watched_file_count(), 1);
        assert!(!first_watcher.as_ref().unwrap().is_closed());

        // Unregister final file: shared watcher is disposed and directory entry removed.
        assert!(hmr.unregister(&paths[49]));
        assert_eq!(hmr.watched_file_count(), 0);
        assert!(first_watcher.as_ref().unwrap().is_closed());
        {
            let shared = hmr
                .inner
                .shared_file_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            assert!(shared.dirs.is_empty());
            assert!(shared.file_parents.is_empty());
        }

        assert_eq!(provider.dispose_calls.load(Ordering::SeqCst), 1);
        hmr.dispose();
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    type OnWatchHook = Box<dyn FnOnce() + Send>;

    struct RecordingFileFs {
        watched_urls: Mutex<Vec<Url>>,
        dispose_calls: Arc<AtomicUsize>,
        on_first_watch: Mutex<Option<OnWatchHook>>,
    }

    impl RecordingFileFs {
        fn new(on_first_watch: Option<OnWatchHook>) -> Self {
            Self {
                watched_urls: Mutex::new(Vec::new()),
                dispose_calls: Arc::new(AtomicUsize::new(0)),
                on_first_watch: Mutex::new(on_first_watch),
            }
        }
    }

    impl FsProvider for RecordingFileFs {
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }

        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                watch: true,
                ..SupportedOps::default()
            }
        }

        fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
            self.watched_urls
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(watcher.url().clone());
            if let Some(hook) = self
                .on_first_watch
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                hook();
            }
            watcher.emit_ready();
            let disposed = Arc::clone(&self.dispose_calls);
            Ok(Box::new(move || {
                disposed.fetch_add(1, Ordering::SeqCst);
            }))
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinked_wasm_plugin_watches_canonical_parent_dir_and_fires_reload() {
        use std::os::unix::fs::symlink;
        use std::time::Duration;

        use crate::protocol::HmrConfig;

        let base_dir =
            std::env::temp_dir().join(format!("cordis-hmr-unit-symlink-{}", std::process::id()));
        let real_dir = base_dir.join("real");
        let link_dir = base_dir.join("links");
        let _ = std::fs::remove_dir_all(&base_dir);
        std::fs::create_dir_all(&real_dir).unwrap();
        std::fs::create_dir_all(&link_dir).unwrap();

        let target_wasm = real_dir.join("target.wasm");
        std::fs::write(&target_wasm, b"").unwrap();
        let link_wasm = link_dir.join("alias.wasm");
        symlink(&target_wasm, &link_wasm).unwrap();

        let canonical_real_dir = canonicalize_best_effort(&real_dir);
        let canonical_target = canonicalize_best_effort(&target_wasm);

        let ctx = Context::new();
        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let config = HmrConfig {
            debounce: Duration::from_millis(10),
            ..HmrConfig::default()
        };
        let hmr = WasmHmr::new(ctx, loader, config);
        let mut events = hmr.subscribe();

        let provider = Arc::new(RecordingFileFs::new(None));
        let fs = Fs::new();
        let guard = fs.mount("file:", Arc::clone(&provider) as Arc<dyn FsProvider>);
        std::mem::forget(guard);

        let link_url = Url::from_file_path(&link_wasm).unwrap();
        let watcher = hmr.watch_file(&fs, PathInput::from(link_url)).unwrap();

        let watched_urls = provider
            .watched_urls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        assert_eq!(watched_urls.len(), 1);
        let watched_path = watched_urls[0].to_file_path().unwrap();
        assert_eq!(
            canonicalize_best_effort(&watched_path),
            canonical_real_dir,
            "fs.watch must watch the canonical parent directory of the symlink target"
        );

        let target_url = Url::from_file_path(&canonical_target).unwrap();
        watcher.emit_change(target_url);

        let envelope = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("reload event should fire for symlink target change")
            .expect("event channel should stay open");
        let event_path = match envelope.event {
            ReloadEvent::Skipped { path, .. }
            | ReloadEvent::Reloaded { path, .. }
            | ReloadEvent::Failed { path, .. } => path,
            other => panic!("unexpected reload event: {other:?}"),
        };
        assert_eq!(
            event_path,
            canonical_target.to_string_lossy(),
            "reload event should reference canonical target wasm path"
        );

        hmr.dispose();
        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn concurrent_dispose_during_watch_file_slow_path_leaves_no_stale_entry_and_recovers() {
        use std::time::Duration;

        use crate::protocol::HmrConfig;

        let temp_dir = std::env::temp_dir().join(format!(
            "cordis-hmr-unit-dispose-race-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let plugin_wasm = temp_dir.join("plugin.wasm");
        std::fs::write(&plugin_wasm, b"").unwrap();
        let canonical_plugin = canonicalize_best_effort(&plugin_wasm);

        let ctx = Context::new();
        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let config = HmrConfig {
            debounce: Duration::from_millis(10),
            ..HmrConfig::default()
        };
        let hmr = WasmHmr::new(ctx, loader, config);
        let mut events = hmr.subscribe();

        // Deterministically invoke `hmr.dispose()` while `fs.watch` is in flight on the slow path.
        let hmr_for_hook = hmr.clone();
        let provider = Arc::new(RecordingFileFs::new(Some(Box::new(move || {
            hmr_for_hook.dispose();
        }))));
        let fs = Fs::new();
        let guard = fs.mount("file:", Arc::clone(&provider) as Arc<dyn FsProvider>);
        std::mem::forget(guard);

        let plugin_url = Url::from_file_path(&plugin_wasm).unwrap();
        let w1 = hmr
            .watch_file(&fs, PathInput::from(plugin_url.clone()))
            .unwrap();

        assert!(
            w1.is_closed(),
            "in-flight watcher must be disposed when dispose() raced with slow-path fs.watch"
        );
        assert_eq!(
            provider.dispose_calls.load(Ordering::SeqCst),
            1,
            "provider disposer must be called once outside locks"
        );
        assert_eq!(hmr.watched_file_count(), 0);
        {
            let shared = hmr
                .inner
                .shared_file_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            assert!(
                shared.dirs.is_empty(),
                "no stale DirWatchEntry may remain cached after concurrent dispose"
            );
            assert!(shared.file_parents.is_empty());
            assert_eq!(shared.dispose_epoch, 1);
        }

        // Subsequent `watch_file` creates a fresh watcher and routes reload events on a live channel.
        let w2 = hmr
            .watch_file(&fs, PathInput::from(plugin_url.clone()))
            .unwrap();
        assert!(!w2.is_closed());
        assert_eq!(hmr.watched_file_count(), 1);

        let canonical_url = Url::from_file_path(&canonical_plugin).unwrap();
        w2.emit_change(canonical_url.clone());

        let envelope = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("reload event should fire after recovery watch_file")
            .expect("event channel should stay open");
        let event_path = match envelope.event {
            ReloadEvent::Skipped { path, .. }
            | ReloadEvent::Reloaded { path, .. }
            | ReloadEvent::Failed { path, .. } => path,
            other => panic!("unexpected reload event: {other:?}"),
        };
        assert_eq!(event_path, canonical_plugin.to_string_lossy());

        // Even if the cached shared_debounce task is aborted/cleared, the live on_change lookup
        // refreshes the debounce channel and still delivers reload events.
        if let Some(old_debounce) = hmr
            .inner
            .shared_debounce
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            old_debounce.task.abort();
        }
        w2.emit_change(canonical_url);

        let envelope2 = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("reload event should fire after refreshing closed shared_debounce")
            .expect("event channel should stay open");
        let event_path2 = match envelope2.event {
            ReloadEvent::Skipped { path, .. }
            | ReloadEvent::Reloaded { path, .. }
            | ReloadEvent::Failed { path, .. } => path,
            other => panic!("unexpected reload event: {other:?}"),
        };
        assert_eq!(event_path2, canonical_plugin.to_string_lossy());

        hmr.dispose();
        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}

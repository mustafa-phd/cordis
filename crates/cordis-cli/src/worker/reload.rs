use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cordis_core::{Component, Context, FiberSnapshot};
use cordis_fs::{PathInput, WatchOptions};
#[cfg(feature = "hmr")]
use cordis_hmr::{ReloadEvent, WasmHmr};
use cordis_logger::Logger;
use cordis_wasm_host::{
    WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmSignatureEnvelope,
};
use futures_util::future::join_all;
use url::Url;

use super::helpers::boot_concurrency;
use super::runtime::{
    DirWatchEntry, NativeRuntime, WATCH_DEBOUNCE, WasmReloadOutcome, WasmReloadSuccess,
    WatchedWasmPlugin,
};

impl NativeRuntime {
    /// Drives one watch event (either a config file edit or a `.wasm` hot-reload completion).
    ///
    /// Resolves only when a watch event is available; pends forever when watching is disabled.
    /// Cancel-safe across `tokio::select!` polls: pending pre-canonicalized reload paths are
    /// stored in a `BTreeSet` with an explicit debounce deadline, and active reloads execute
    /// concurrently (bounded by `boot_concurrency()`) inside `self.in_flight_reloads`.
    pub async fn next_watch_event(&mut self, logger: &Logger) {
        if self
            .wasm_reload_deadline
            .is_some_and(|deadline| deadline <= tokio::time::Instant::now())
        {
            self.wasm_reload_deadline = None;
            self.launch_ready_wasm_reloads();
        }

        loop {
            let has_config = self.config_change_rx.is_some();
            let has_wasm = self.wasm_change_rx.is_some();
            let deadline = self.wasm_reload_deadline;
            let has_in_flight = !self.in_flight_reloads.is_empty();

            if !has_config && !has_wasm && deadline.is_none() && !has_in_flight {
                std::future::pending::<()>().await;
            }

            tokio::select! {
                maybe_cfg = async {
                    match self.config_change_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }, if has_config => {
                    if maybe_cfg.is_some() {
                        self.handle_config_change(logger).await;
                        return;
                    }
                    self.config_change_rx = None;
                }
                maybe_wasm = async {
                    match self.wasm_change_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }, if has_wasm => {
                    match maybe_wasm {
                        Some(canonical_path) => {
                            if self.watched_plugins.contains_key(&canonical_path) {
                                self.pending_wasm_reloads.insert(canonical_path);
                                self.wasm_reload_deadline =
                                    Some(tokio::time::Instant::now() + WATCH_DEBOUNCE);
                            }
                        }
                        None => {
                            self.wasm_change_rx = None;
                        }
                    }
                }
                () = async {
                    if let Some(d) = deadline {
                        tokio::time::sleep_until(d).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if deadline.is_some() => {
                    self.wasm_reload_deadline = None;
                    self.launch_ready_wasm_reloads();
                }
                maybe_joined = self.in_flight_reloads.join_next_with_id(), if has_in_flight => {
                    if let Some(join_res) = maybe_joined {
                        self.finish_wasm_reload(join_res, logger);
                        return;
                    }
                }
            }
        }
    }

    fn launch_ready_wasm_reloads(&mut self) {
        let max_concurrency = boot_concurrency();
        if self.in_flight_reloads.len() >= max_concurrency || self.pending_wasm_reloads.is_empty() {
            return;
        }

        let mut deferred = Vec::new();
        while self.in_flight_reloads.len() < max_concurrency {
            let Some(path) = self.pending_wasm_reloads.pop_first() else {
                break;
            };
            if self.in_flight_paths.contains(&path) {
                deferred.push(path);
                continue;
            }
            let Some(watched) = self.watched_plugins.get(&path) else {
                continue;
            };
            let old_component = watched.component.clone();
            let manifest = Arc::clone(&watched.manifest);
            let loader = self.loader.clone();
            let ctx = self.ctx.clone();
            #[cfg(feature = "hmr")]
            let attached_hmr = self.attached_hmr();
            self.in_flight_paths.insert(path.clone());
            let task_path = path.clone();
            let handle = self.in_flight_reloads.spawn(async move {
                #[cfg(feature = "hmr")]
                if let Some(hmr) = attached_hmr {
                    let result =
                        execute_wasm_reload_via_hmr(&hmr, &task_path, &old_component).await;
                    return WasmReloadOutcome {
                        path: task_path,
                        result,
                    };
                }
                let result =
                    execute_wasm_reload(&ctx, &loader, &task_path, &old_component, &manifest).await;
                WasmReloadOutcome {
                    path: task_path,
                    result,
                }
            });
            self.in_flight_task_paths.insert(handle.id(), path);
        }

        for path in deferred {
            self.pending_wasm_reloads.insert(path);
        }
    }

    fn finish_wasm_reload(
        &mut self,
        join_res: Result<(tokio::task::Id, WasmReloadOutcome), tokio::task::JoinError>,
        logger: &Logger,
    ) {
        match join_res {
            Ok((task_id, outcome)) => {
                self.in_flight_task_paths.remove(&task_id);
                self.in_flight_paths.remove(&outcome.path);
                match outcome.result {
                    Ok(success) => {
                        if let Some(watched) = self.watched_plugins.get_mut(&outcome.path) {
                            watched.component = success.new_component;
                            watched.observer = success.new_observer;
                        }
                        self.wasm_reload_count = self.wasm_reload_count.saturating_add(1);
                        logger.info(vec![
                            format!(
                                "hot-reloaded wasm plugin {} ({}, replaced {} fiber(s))",
                                success.plugin_name,
                                outcome.path.display(),
                                success.replaced_fibers
                            )
                            .into(),
                        ]);
                    }
                    Err(error) => {
                        logger.warn(vec![
                            format!(
                                "failed to hot-reload wasm plugin {}: {error}",
                                outcome.path.display()
                            )
                            .into(),
                        ]);
                    }
                }
                if self.wasm_reload_deadline.is_none()
                    || self.pending_wasm_reloads.contains(&outcome.path)
                {
                    self.launch_ready_wasm_reloads();
                }
            }
            Err(join_err) => {
                let path = self.in_flight_task_paths.remove(&join_err.id());
                if let Some(ref path) = path {
                    self.in_flight_paths.remove(path);
                }
                if !join_err.is_cancelled() {
                    match &path {
                        Some(path) => logger.warn(vec![
                            format!(
                                "wasm hot-reload task panicked for {}: {join_err}",
                                path.display()
                            )
                            .into(),
                        ]),
                        None => logger.warn(vec![
                            format!("wasm hot-reload task panicked: {join_err}").into(),
                        ]),
                    }
                }
                let path_pending = path
                    .as_ref()
                    .is_some_and(|p| self.pending_wasm_reloads.contains(p));
                if self.wasm_reload_deadline.is_none() || path_pending {
                    self.launch_ready_wasm_reloads();
                }
            }
        }
    }

    #[doc(hidden)]
    pub fn reload_concurrency_limit() -> usize {
        boot_concurrency()
    }

    #[doc(hidden)]
    pub fn in_flight_reload_count(&self) -> usize {
        self.in_flight_paths.len()
    }

    #[doc(hidden)]
    pub fn in_flight_task_path_count(&self) -> usize {
        self.in_flight_task_paths.len()
    }

    #[doc(hidden)]
    pub fn is_wasm_reload_in_flight(&self, path: &Path) -> bool {
        self.resolve_watched_key(path)
            .is_some_and(|key| self.in_flight_paths.contains(&key))
    }

    #[doc(hidden)]
    pub fn queue_pending_wasm_reload(&mut self, path: &Path) -> bool {
        let Some(canonical) = self.resolve_watched_key(path) else {
            return false;
        };
        self.pending_wasm_reloads.insert(canonical);
        true
    }

    #[doc(hidden)]
    pub fn spawn_test_wasm_reload_task<F>(
        &mut self,
        path: &Path,
        task: F,
    ) -> tokio::task::AbortHandle
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let key = self
            .resolve_watched_key(path)
            .unwrap_or_else(|| path.to_path_buf());
        self.in_flight_paths.insert(key.clone());
        let task_path = key.clone();
        let handle = self.in_flight_reloads.spawn(async move {
            task.await;
            WasmReloadOutcome {
                path: task_path,
                result: Err("test reload task exited".to_owned()),
            }
        });
        self.in_flight_task_paths.insert(handle.id(), key);
        handle
    }

    /// Hot-reloads a watched `.wasm` plugin in place while preserving its stored
    /// [`WasmPluginManifest`] (`inject`, `allowed_events`, `fs_scope`, clamped `limits`,
    /// and integrity pins).
    ///
    /// If compilation, SHA-256/signature verification, cycle detection, or fiber settlement
    /// fails, the previous live component remains active and untouched.
    pub async fn reload_wasm_path(&mut self, path: &Path, logger: &Logger) -> bool {
        let Some(canonical_path) = self.resolve_watched_key(path) else {
            return false;
        };
        let Some(watched) = self.watched_plugins.get(&canonical_path) else {
            return false;
        };
        let old_component = watched.component.clone();
        let manifest = Arc::clone(&watched.manifest);
        #[cfg(feature = "hmr")]
        let reload_result = if let Some(hmr) = self.attached_hmr() {
            execute_wasm_reload_via_hmr(&hmr, &canonical_path, &old_component).await
        } else {
            execute_wasm_reload(
                &self.ctx,
                &self.loader,
                &canonical_path,
                &old_component,
                &manifest,
            )
            .await
        };
        #[cfg(not(feature = "hmr"))]
        let reload_result = execute_wasm_reload(
            &self.ctx,
            &self.loader,
            &canonical_path,
            &old_component,
            &manifest,
        )
        .await;
        match reload_result {
            Ok(success) => {
                if let Some(slot) = self.watched_plugins.get_mut(&canonical_path) {
                    slot.component = success.new_component;
                    slot.observer = success.new_observer;
                }
                self.wasm_reload_count = self.wasm_reload_count.saturating_add(1);
                logger.info(vec![
                    format!(
                        "hot-reloaded wasm plugin {} ({}, replaced {} fiber(s))",
                        success.plugin_name,
                        canonical_path.display(),
                        success.replaced_fibers
                    )
                    .into(),
                ]);
                true
            }
            Err(error) => {
                logger.warn(vec![
                    format!(
                        "failed to hot-reload wasm plugin {}: {error}",
                        canonical_path.display()
                    )
                    .into(),
                ]);
                false
            }
        }
    }

    /// Manually refreshes the active configuration (`Include::refresh` / `Include::flush`),
    /// settles fibers, and synchronizes declarative `.wasm` plugin watches.
    ///
    /// Returns `true` when the reload and settle succeeded, or `false` if an error was logged.
    pub async fn reload_config(&mut self, logger: &Logger) -> bool {
        let flush_res = if self.include.has_pending_read() {
            self.include.flush().await
        } else {
            self.include.refresh().await
        };
        if let Err(err) = flush_res {
            logger.warn(vec![
                format!("config reload failed for {}: {err}", self.include.url()).into(),
            ]);
            return false;
        }
        if let Err(err) = self.include.settle().await {
            logger.warn(vec![
                format!("config settle failed for {}: {err}", self.include.url()).into(),
            ]);
            return false;
        }

        logger.info(vec![
            format!("reloaded config {}", self.include.url()).into(),
        ]);
        self.sync_declarative_wasm_watches(logger).await;
        true
    }

    /// Coalesces rapid config file notifications, drives `Include::flush` + `Include::settle`,
    /// and watches any newly declared `.wasm` plugins.
    async fn handle_config_change(&mut self, logger: &Logger) {
        if let Some(rx) = self.config_change_rx.as_mut() {
            let timer = tokio::time::sleep(WATCH_DEBOUNCE);
            tokio::pin!(timer);
            loop {
                tokio::select! {
                    maybe_evt = rx.recv() => {
                        if maybe_evt.is_none() {
                            break;
                        }
                        timer.as_mut().reset(tokio::time::Instant::now() + WATCH_DEBOUNCE);
                    }
                    () = &mut timer => break,
                }
            }
        }

        self.reload_config(logger).await;
    }

    pub(super) fn register_preloaded_wasm_watches(&mut self, logger: &Logger) {
        let entries: Vec<(
            PathBuf,
            Component,
            Arc<WasmPluginManifest>,
            WasmPluginObserver,
        )> = self
            .preloaded
            .iter()
            .map(|plugin| {
                (
                    plugin.path.clone(),
                    plugin.component.clone(),
                    Arc::clone(&plugin.manifest),
                    plugin.observer.clone(),
                )
            })
            .collect();
        for (path, component, manifest, observer) in entries {
            self.watch_wasm_plugin(&path, component, manifest, observer, logger);
        }
    }

    pub(super) async fn sync_declarative_wasm_watches(&mut self, logger: &Logger) {
        let active = self.include.wasm_plugins().all();
        let mut active_paths: HashSet<PathBuf> = HashSet::with_capacity(active.len());

        for plugin in active {
            let comp_id = plugin.component.id();
            if let Some(&prev_id) = self.synced_include_components.get(&plugin.path) {
                let canonical = plugin.path;
                active_paths.insert(canonical.clone());
                if prev_id != comp_id {
                    self.watch_wasm_plugin(
                        &canonical,
                        plugin.component,
                        plugin.manifest,
                        plugin.observer,
                        logger,
                    );
                    self.synced_include_components.insert(canonical, comp_id);
                }
                continue;
            }

            let canonical = tokio::fs::canonicalize(&plugin.path)
                .await
                .unwrap_or_else(|_| plugin.path.clone());
            active_paths.insert(canonical.clone());
            let needs_update = self
                .synced_include_components
                .get(&canonical)
                .is_none_or(|&prev_id| prev_id != comp_id);
            if needs_update {
                self.watch_wasm_plugin(
                    &canonical,
                    plugin.component,
                    plugin.manifest,
                    plugin.observer,
                    logger,
                );
                self.synced_include_components.insert(canonical, comp_id);
            }
        }

        // Prune removed declarative plugins that are not preloaded and refcount-dispose shared
        // directory watchers in O(1).
        let removed: Vec<PathBuf> = self
            .synced_include_components
            .keys()
            .filter(|path| !active_paths.contains(*path) && !self.preloaded_paths.contains(*path))
            .cloned()
            .collect();
        for path in removed {
            self.synced_include_components.remove(&path);
            self.unwatch_wasm_plugin(&path);
        }
    }

    fn watch_wasm_plugin(
        &mut self,
        canonical_path: &Path,
        component: Component,
        manifest: Arc<WasmPluginManifest>,
        observer: WasmPluginObserver,
        logger: &Logger,
    ) {
        let canonical = canonical_path.to_path_buf();
        let already_watched = self.watched_plugins.contains_key(&canonical);
        #[cfg(feature = "hmr")]
        if let Some(hmr) = self.attached_hmr() {
            let _ = hmr.register(
                &canonical,
                component.clone(),
                (*manifest).clone(),
                Some(observer.clone()),
            );
        }
        self.watched_plugins.insert(
            canonical.clone(),
            WatchedWasmPlugin {
                component,
                manifest,
                observer,
            },
        );
        if already_watched {
            return;
        }

        let parent_dir = canonical
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let wasm_name = canonical.file_name().map(OsStr::to_os_string);
        let sig_name = WasmSignatureEnvelope::sidecar_path_for(&canonical)
            .file_name()
            .map(OsStr::to_os_string);

        if let Some(entry) = self.dir_watchers.get_mut(&parent_dir) {
            if let Ok(mut names) = entry.watched_names.lock() {
                if let Some(name) = wasm_name {
                    names.insert(name, canonical.clone());
                }
                if let Some(name) = sig_name {
                    names.insert(name, canonical.clone());
                }
            }
            entry.watched_plugins.insert(canonical);
            return;
        }

        let parent_input = match Url::from_directory_path(&parent_dir) {
            Ok(url) => PathInput::from(url),
            Err(()) => PathInput::from(parent_dir.to_string_lossy().into_owned()),
        };
        let watcher = match self.fs.watch(parent_input, WatchOptions::default()) {
            Ok(w) => w,
            Err(err) => {
                logger.warn(vec![
                    format!(
                        "failed to watch wasm plugin directory {}: {err}",
                        parent_dir.display()
                    )
                    .into(),
                ]);
                return;
            }
        };

        let watched_names = Arc::new(Mutex::new(HashMap::new()));
        if let Ok(mut names) = watched_names.lock() {
            if let Some(name) = wasm_name {
                names.insert(name, canonical.clone());
            }
            if let Some(name) = sig_name {
                names.insert(name, canonical.clone());
            }
        }

        let names_for_cb = Arc::clone(&watched_names);
        let tx = self.wasm_change_tx.clone();
        let unsub = watcher.on_change(move |changed_url| {
            let Some(file_name) = changed_url
                .to_file_path()
                .ok()
                .and_then(|p| p.file_name().map(OsStr::to_os_string))
            else {
                return;
            };
            if let Ok(names) = names_for_cb.lock()
                && let Some(target_canonical) = names.get(&file_name)
            {
                let _ = tx.send(target_canonical.clone());
            }
        });

        let mut watched_plugins = HashSet::with_capacity(1);
        watched_plugins.insert(canonical);
        self.dir_watchers.insert(
            parent_dir,
            DirWatchEntry {
                watcher,
                unsub: Some(unsub),
                watched_names,
                watched_plugins,
            },
        );
    }

    fn unwatch_wasm_plugin(&mut self, canonical_path: &Path) {
        self.watched_plugins.remove(canonical_path);
        self.pending_wasm_reloads.remove(canonical_path);
        #[cfg(feature = "hmr")]
        if let Some(hmr) = self.attached_hmr() {
            hmr.unregister(canonical_path);
        }

        let parent_dir = canonical_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let wasm_name = canonical_path.file_name().map(OsStr::to_os_string);
        let sig_name = WasmSignatureEnvelope::sidecar_path_for(canonical_path)
            .file_name()
            .map(OsStr::to_os_string);

        let should_dispose = if let Some(entry) = self.dir_watchers.get_mut(parent_dir) {
            entry.watched_plugins.remove(canonical_path);
            if let Ok(mut names) = entry.watched_names.lock() {
                if let Some(ref name) = wasm_name {
                    names.remove(name);
                }
                if let Some(ref name) = sig_name {
                    names.remove(name);
                }
            }
            entry.watched_plugins.is_empty()
        } else {
            false
        };

        if should_dispose && let Some(mut entry) = self.dir_watchers.remove(parent_dir) {
            entry.dispose();
        }
    }
}

#[cfg(feature = "hmr")]
async fn execute_wasm_reload_via_hmr(
    hmr: &WasmHmr,
    path: &Path,
    fallback_component: &Component,
) -> Result<WasmReloadSuccess, String> {
    match hmr.reload_path(path).await {
        ReloadEvent::Reloaded {
            plugin_name,
            replaced_fibers,
            ..
        } => {
            let new_component = hmr
                .get_component(path)
                .unwrap_or_else(|| fallback_component.clone());
            let new_observer = hmr.latest_observer(path).unwrap_or_default();
            Ok(WasmReloadSuccess {
                plugin_name,
                new_component,
                new_observer,
                replaced_fibers,
            })
        }
        ReloadEvent::Failed { error, .. } => Err(error.to_string()),
        ReloadEvent::Skipped { reason, .. } => Err(format!("wasm reload skipped: {reason}")),
        ReloadEvent::Connected { .. }
        | ReloadEvent::FullReload { .. }
        | ReloadEvent::Custom { .. } => {
            Err("unexpected HMR lifecycle event during wasm reload".to_owned())
        }
    }
}

async fn execute_wasm_reload(
    ctx: &Context,
    loader: &WasmPluginLoader,
    path: &Path,
    old_component: &Component,
    manifest: &Arc<WasmPluginManifest>,
) -> Result<WasmReloadSuccess, String> {
    let compiled = loader
        .compile_file_with_manifest_async(path, manifest)
        .await
        .map_err(|err| err.to_string())?;
    let plugin_name = if manifest.name.trim().is_empty() {
        compiled.name().to_owned()
    } else {
        manifest.name.clone()
    };
    let new_observer = WasmPluginObserver::new();
    let (new_component, replaced_fibers) = loader
        .reload_with_manifest(
            &ctx.components(),
            old_component,
            compiled,
            manifest,
            Some(new_observer.clone()),
        )
        .map_err(|err| err.to_string())?;
    let snapshots = join_all(replaced_fibers.iter().map(|f| f.settle())).await;
    if let Some(reason) = snapshots.into_iter().find_map(|snap| match snap {
        FiberSnapshot::Failed { reason } => Some(reason),
        _ => None,
    }) {
        if let Ok(restored) = ctx
            .components()
            .try_replace(&new_component, old_component.clone())
        {
            let _ = join_all(restored.iter().map(|f| f.settle())).await;
        }
        return Err(format!("plugin init failed after reload: {reason}"));
    }
    Ok(WasmReloadSuccess {
        plugin_name,
        new_component,
        new_observer,
        replaced_fibers: replaced_fibers.len(),
    })
}

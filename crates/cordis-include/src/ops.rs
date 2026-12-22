use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use cordis_core::integrity::{Blake3Hash, IntegrityLedger};
use cordis_core::lock::lock;
use cordis_core::{
    AggregateError, Context, FiberSnapshot, FiberState, PendingDiagnostic, format_pending_details,
};
use cordis_fs::{Fs, PathInput, WatchFilter, WatchOptions};
use cordis_spec::{ConfigValue, DiagnosticWarning, SpecHostBoundary as _};
use url::Url;

use crate::engine::ConfigEngine;
use crate::error::IncludeError;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use crate::host::WasmPluginTable;
use crate::host::{self, ActiveIsolateMap, ComponentMap, NativeSpecHost, WasmExprEvaluator};
use crate::io::interpolate_changes;
use crate::journal::{ChangeValue, Conflict, Journal, JournalRecord, ParentTarget, merge_journal};
use crate::patch::PatchOptions;
use crate::state::{
    ConfigFormat, Include, IncludeConfig, IncludeErrorEvent, IncludeErrorSnapshot, IncludeInner,
    IncludeState, PendingSpecDiagnostic, config_watched_names, resolve_overlay_urls,
};
use crate::tree::{ActiveTree, IncrementalOutcome};

impl Include {
    /// Start a new [`Include`] instance, performing initial load (or writing `config.initial`
    /// if the file does not exist) and attaching a [`cordis_fs::Watcher`] when `config.watch` is true.
    pub async fn start(
        ctx: Context,
        fs: Fs,
        config: IncludeConfig,
        components: ComponentMap,
    ) -> Result<Self, IncludeError> {
        Self::start_with_evaluator(ctx, fs, config, components, None).await
    }

    /// Start a new [`Include`] instance with an optional WASM `!!js` expression evaluator.
    pub async fn start_with_evaluator(
        ctx: Context,
        fs: Fs,
        config: IncludeConfig,
        components: ComponentMap,
        expr_evaluator: Option<WasmExprEvaluator>,
    ) -> Result<Self, IncludeError> {
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        {
            Self::start_internal(
                ctx,
                fs,
                config,
                components,
                expr_evaluator,
                None,
                cordis_package_wasm::WasmResourceProfile::Minimal,
            )
            .await
        }
        #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
        {
            Self::start_internal(ctx, fs, config, components, expr_evaluator).await
        }
    }

    /// Start a new [`Include`] instance with an explicit [`cordis_package_wasm::WasmPluginLoader`]
    /// and optional WASM `!!js` expression evaluator.
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub async fn start_with_wasm_loader(
        ctx: Context,
        fs: Fs,
        config: IncludeConfig,
        components: ComponentMap,
        wasm_loader: cordis_package_wasm::WasmPluginLoader,
        expr_evaluator: Option<WasmExprEvaluator>,
    ) -> Result<Self, IncludeError> {
        Self::start_internal(
            ctx,
            fs,
            config,
            components,
            expr_evaluator,
            Some(wasm_loader),
            cordis_package_wasm::WasmResourceProfile::Minimal,
        )
        .await
    }

    /// Start a new [`Include`] instance configured with a host
    /// [`cordis_package_wasm::WasmResourceProfile`] shared across manifest validation and lazy
    /// [`cordis_package_wasm::WasmPluginLoader`] startup.
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub async fn start_with_wasm_profile(
        ctx: Context,
        fs: Fs,
        config: IncludeConfig,
        components: ComponentMap,
        wasm_profile: cordis_package_wasm::WasmResourceProfile,
        expr_evaluator: Option<WasmExprEvaluator>,
    ) -> Result<Self, IncludeError> {
        Self::start_internal(
            ctx,
            fs,
            config,
            components,
            expr_evaluator,
            None,
            wasm_profile,
        )
        .await
    }

    async fn start_internal(
        ctx: Context,
        fs: Fs,
        config: IncludeConfig,
        components: ComponentMap,
        expr_evaluator: Option<WasmExprEvaluator>,
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))] wasm_loader: Option<
            cordis_package_wasm::WasmPluginLoader,
        >,
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        wasm_profile: cordis_package_wasm::WasmResourceProfile,
    ) -> Result<Self, IncludeError> {
        let url = fs.resolve(PathInput::from(config.path.as_str()))?;
        let format = ConfigFormat::from_url(&url)?;
        let overlay_urls = resolve_overlay_urls(&url, config.mode.as_deref())?;
        let active_isolates: ActiveIsolateMap = Arc::new(Mutex::new(BTreeMap::new()));
        let global_realms: host::GlobalRealmMap = Arc::new(Mutex::new(HashMap::new()));
        let state_ref: Arc<OnceLock<Weak<IncludeState>>> = Arc::new(OnceLock::new());
        let commit_state_ref = Arc::clone(&state_ref);
        let on_commit: crate::group::GroupCommitCallback =
            Arc::new(move |id: &str, next: &ConfigValue| {
                if let Some(weak) = commit_state_ref.get()
                    && let Some(st) = weak.upgrade()
                {
                    st.handle_spec_commit(id, next);
                }
            });
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        let wasm_plugins = WasmPluginTable::new();
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        let base_dir = (url.scheme() == "file")
            .then(|| url.to_file_path().ok())
            .flatten()
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        let wasm_loader = match (wasm_loader, base_dir.as_ref()) {
            (Some(loader), Some(dir)) if loader.module_root().is_none() => {
                Some(loader.with_module_root(dir.clone()))
            }
            (loader, _) => loader,
        };
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        let validated_wasm_batch = host::new_shared_validated_wasm_batch();
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        let spawner = host::build_spec_spawner_with_wasm_and_isolates(
            components.clone(),
            wasm_loader.clone(),
            wasm_profile,
            wasm_plugins.clone(),
            base_dir.clone(),
            Arc::clone(&validated_wasm_batch),
            Arc::clone(&active_isolates),
            Arc::clone(&global_realms),
            Some(Arc::clone(&on_commit)),
        );
        #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
        let spawner = host::build_spec_spawner_with_isolates(
            components.clone(),
            Arc::clone(&active_isolates),
            Arc::clone(&global_realms),
            Some(Arc::clone(&on_commit)),
        );
        let group = crate::group::Group::new(ctx.clone(), spawner).with_on_commit(on_commit);
        let mut host = NativeSpecHost::new(group, components).with_active_isolates(active_isolates);
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        {
            host = host
                .with_wasm_profile(wasm_profile)
                .with_wasm_plugins(wasm_plugins)
                .with_shared_validated_wasm(validated_wasm_batch);
            if let Some(loader) = wasm_loader {
                host = host.with_wasm_loader(loader);
            }
            if let Some(dir) = base_dir {
                host = host.with_base_dir(dir);
            }
        }
        if let Some(eval) = expr_evaluator {
            host = host.with_expr_evaluator(eval);
        }

        let env = config
            .env
            .unwrap_or_else(|| Arc::new(std::env::vars().collect()));
        let mut engine = ConfigEngine::new(url.as_str()).with_env(env);
        engine.set_patches(config.patches.clone());

        #[cfg(not(target_arch = "wasm32"))]
        let watch_notify = Arc::new(tokio::sync::Notify::new());

        let state = Arc::new(IncludeState {
            ctx,
            fs: fs.clone(),
            url: url.clone(),
            overlay_urls: overlay_urls.clone(),
            format,
            dirty_read: AtomicBool::new(false),
            dirty_write: AtomicBool::new(false),
            stale_retries: AtomicU64::new(0),
            error_count: AtomicU64::new(0),
            #[cfg(not(target_arch = "wasm32"))]
            watch_notify: Arc::clone(&watch_notify),
            #[cfg(not(target_arch = "wasm32"))]
            flush_lock: tokio::sync::Mutex::new(()),
            inner: Mutex::new(IncludeInner {
                engine,
                host,
                active_tree: ActiveTree::new(),
                cached_content: None,
                cached_base_digest: None,
                cached_overlay_digests: [None, None, None],
                cached_digest: None,
                cached_version: None,
                env_dirty: false,
                ledger: IntegrityLedger::new(),
                overlay_patches: Vec::new(),
                programmatic_patches: config.patches,
                conflicts: Vec::new(),
                warnings: Vec::new(),
                last_error: None,
                watcher: None,
                watch_unsub: None,
                #[cfg(not(target_arch = "wasm32"))]
                watch_task: None,
                disposed: false,
            }),
        });

        let _ = state_ref.set(Arc::downgrade(&state));

        if config.watch {
            let watch_dir = url.join("./").unwrap_or_else(|_| url.clone());
            let watched_names = Arc::new(config_watched_names(&url, &overlay_urls));
            let filter_names = Arc::clone(&watched_names);
            let watch_opts = WatchOptions {
                filter: Some(WatchFilter::Predicate(Arc::new(
                    move |rel: &str, is_dir: bool| !is_dir && filter_names.contains(rel),
                ))),
                debounce_ms: None,
            };
            let watcher = fs.watch(PathInput::from(watch_dir), watch_opts)?;
            let weak_for_cb = Arc::downgrade(&state);
            #[cfg(not(target_arch = "wasm32"))]
            let notify_for_cb = Arc::clone(&watch_notify);
            let cb_names = Arc::clone(&watched_names);
            let unsub = watcher.on_change(move |changed_url| {
                let changed_name = changed_url.path().rsplit('/').next().unwrap_or("");
                if !cb_names.contains(changed_name) {
                    return;
                }
                if let Some(st) = weak_for_cb.upgrade() {
                    st.dirty_read.store(true, Ordering::SeqCst);
                    #[cfg(not(target_arch = "wasm32"))]
                    notify_for_cb.notify_one();
                }
            });
            let mut inner = lock(&state.inner);
            inner.watcher = Some(watcher);
            inner.watch_unsub = Some(unsub);
        }

        let instance = Self { state };
        instance.read_initial(config.initial).await?;

        #[cfg(not(target_arch = "wasm32"))]
        if config.watch {
            let weak_for_task = Arc::downgrade(&instance.state);
            let notify_for_task = Arc::clone(&instance.state.watch_notify);
            let task = tokio::spawn(async move {
                loop {
                    notify_for_task.notified().await;
                    let Some(st) = weak_for_task.upgrade() else {
                        break;
                    };
                    if st.inner.lock().unwrap_or_else(|e| e.into_inner()).disposed {
                        break;
                    }
                    let include = Include { state: st };
                    if include.has_pending_read() {
                        let errors_before = include.error_count();
                        match include.settle().await {
                            Ok(()) => {}
                            Err(err) => {
                                if include.error_count() == errors_before {
                                    let snapshot = include.record_error_snapshot(&err);
                                    let _ = include.state.ctx.emit::<IncludeErrorEvent>(&snapshot);
                                }
                            }
                        }
                    }
                }
            });
            lock(&instance.state.inner).watch_task = Some(task);
        }

        Ok(instance)
    }

    /// Resolved URL of the included configuration file.
    pub fn url(&self) -> &Url {
        &self.state.url
    }

    /// Resolved candidate overlay URLs in Vite precedence order
    /// (`[<stem>.local.<ext>, <stem>.<mode>.<ext>, <stem>.<mode>.local.<ext>]`).
    pub fn overlay_urls(&self) -> &[Option<Url>; 3] {
        &self.state.overlay_urls
    }

    /// Returns the base config URL followed by all resolved candidate overlay URLs.
    pub fn watched_urls(&self) -> Vec<Url> {
        let mut urls = Vec::with_capacity(4);
        urls.push(self.state.url.clone());
        for overlay_url in self.state.overlay_urls.iter().flatten() {
            urls.push(overlay_url.clone());
        }
        urls
    }

    /// Context owning this include's root group.
    pub fn ctx(&self) -> &Context {
        &self.state.ctx
    }

    /// Returns the active [`WasmPluginTable`] recording all declarative `.wasm` plugins
    /// spawned by this [`Include`] instance.
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn wasm_plugins(&self) -> WasmPluginTable {
        lock(&self.state.inner).host.wasm_plugins().clone()
    }

    /// Returns a snapshot of child fibers managed by this [`Include`]'s root [`crate::group::Group`].
    pub fn children(&self) -> Vec<(String, cordis_core::Fiber)> {
        lock(&self.state.inner).host.group().children()
    }

    /// Returns the number of stale-write retries that have occurred.
    pub fn stale_write_retries(&self) -> u64 {
        self.state.stale_retries.load(Ordering::SeqCst)
    }

    /// Returns the effective declaration tree currently applied.
    pub fn effective_tree(&self) -> Vec<ConfigValue> {
        lock(&self.state.inner).active_tree.entries().to_vec()
    }

    /// Returns the accumulated reconciliation conflicts (file wins).
    pub fn conflicts(&self) -> Vec<Conflict> {
        lock(&self.state.inner).conflicts.clone()
    }

    /// Drain and return accumulated conflicts.
    pub fn take_conflicts(&self) -> Vec<Conflict> {
        std::mem::take(&mut lock(&self.state.inner).conflicts)
    }

    /// Returns accumulated diagnostic warnings.
    pub fn warnings(&self) -> Vec<DiagnosticWarning> {
        lock(&self.state.inner).warnings.clone()
    }

    /// Returns the most recent error snapshot recorded during watch settlement or flush, if any.
    pub fn last_error(&self) -> Option<IncludeErrorSnapshot> {
        lock(&self.state.inner).last_error.clone()
    }

    /// Takes and clears the most recent error snapshot, if any.
    pub fn take_last_error(&self) -> Option<IncludeErrorSnapshot> {
        lock(&self.state.inner).last_error.take()
    }

    /// Returns the total number of errors recorded during watch settlement or flush.
    pub fn error_count(&self) -> u64 {
        self.state.error_count.load(Ordering::SeqCst)
    }

    fn record_error_snapshot(&self, err: &IncludeError) -> IncludeErrorSnapshot {
        let count = self.state.error_count.fetch_add(1, Ordering::SeqCst) + 1;
        let snapshot = IncludeErrorSnapshot {
            url: self.state.url.as_str().to_owned(),
            kind: err.kind(),
            message: err.to_string(),
            count,
        };
        lock(&self.state.inner).last_error = Some(snapshot.clone());
        snapshot
    }

    fn clear_last_error(&self) {
        lock(&self.state.inner).last_error = None;
    }

    /// Returns whether a watcher event has marked the file dirty for reload.
    pub fn has_pending_read(&self) -> bool {
        self.state.dirty_read.load(Ordering::SeqCst)
    }

    /// Returns whether pending journal mutations await persistence.
    pub fn has_pending_write(&self) -> bool {
        self.state.dirty_write.load(Ordering::SeqCst)
    }

    /// Returns the BLAKE3 digest of the last loaded or written configuration file, if any.
    pub fn cached_digest(&self) -> Option<Blake3Hash> {
        lock(&self.state.inner).cached_digest
    }

    /// Returns a cloned snapshot of this [`Include`]'s BLAKE3 hash-chained [`IntegrityLedger`].
    pub fn ledger_snapshot(&self) -> IntegrityLedger {
        lock(&self.state.inner).ledger.clone()
    }

    /// Returns the current head hash of this [`Include`]'s [`IntegrityLedger`] in O(1) time.
    pub fn ledger_head(&self) -> Blake3Hash {
        lock(&self.state.inner).ledger.head()
    }

    /// Verifies both this [`Include`]'s reconciliation/write [`IntegrityLedger`] and the
    /// underlying [`ConfigEngine`] journal's hash-chained ledger.
    pub fn verify_ledger(&self) -> Result<(), IncludeError> {
        let inner = lock(&self.state.inner);
        inner.ledger.verify()?;
        inner.engine.journal().verify_ledger()?;
        Ok(())
    }

    /// Serializes the pending [`Journal`] (including its hash-chained ledger) to `postcard` bytes.
    pub fn export_journal_postcard(&self) -> Result<Vec<u8>, IncludeError> {
        let inner = lock(&self.state.inner);
        inner.engine.journal().verify_ledger()?;
        Ok(inner.engine.journal().to_postcard()?)
    }

    /// Imports a `postcard`-serialized [`Journal`], rejecting tampered or corrupted ledgers
    /// before mutating in-memory state.
    pub fn import_journal_postcard(&self, bytes: &[u8]) -> Result<(), IncludeError> {
        let journal = Journal::from_postcard(bytes)?;
        {
            let mut inner = lock(&self.state.inner);
            *inner.engine.journal_mut() = journal;
            Self::rebuild_in_memory_locked(&mut inner)?;
        }
        self.state.dirty_write.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Update the programmatic overlay patches (applied after file overlays) and
    /// re-reconcile in memory against the cached base data without re-parsing YAML.
    pub fn set_patches(&self, patches: Vec<PatchOptions>) -> Result<(), IncludeError> {
        let mut inner = lock(&self.state.inner);
        let prev_programmatic = std::mem::replace(&mut inner.programmatic_patches, patches);
        let prev_engine_patches = inner.engine.patches().to_vec();
        let mut combined =
            Vec::with_capacity(inner.overlay_patches.len() + inner.programmatic_patches.len());
        combined.extend(inner.overlay_patches.iter().cloned());
        combined.extend(inner.programmatic_patches.iter().cloned());
        inner.engine.set_patches(combined);
        if inner.cached_content.is_some() {
            let IncludeInner {
                engine,
                host,
                active_tree,
                conflicts,
                warnings,
                ..
            } = &mut *inner;
            let res = match engine.reapply_patches_and_reconcile(host) {
                Ok(res) => res,
                Err(err) => {
                    engine.set_patches(prev_engine_patches);
                    inner.programmatic_patches = prev_programmatic;
                    return Err(err.into());
                }
            };
            active_tree.rebuild(res.effective_tree);
            conflicts.extend(res.conflicts);
            warnings.extend(res.warnings);
        }
        Ok(())
    }

    fn apply_journal_mutation_locked(
        inner: &mut IncludeInner,
        id: &str,
        record: JournalRecord,
        outcome: Option<IncrementalOutcome>,
    ) -> Result<(), IncludeError> {
        match outcome {
            Some(IncrementalOutcome::Applied { actions, warnings }) => {
                Self::finish_incremental_locked(
                    inner,
                    IncrementalOutcome::Applied { actions, warnings },
                )?;
                merge_journal(inner.engine.journal_mut(), id, record);
                Ok(())
            }
            Some(IncrementalOutcome::Fallback) | None => {
                let is_fallback = matches!(outcome, Some(IncrementalOutcome::Fallback));
                let prev_journal = inner.engine.journal().clone();
                merge_journal(inner.engine.journal_mut(), id, record);
                if let Err(err) = Self::rebuild_in_memory_locked(inner) {
                    *inner.engine.journal_mut() = prev_journal;
                    if is_fallback {
                        let live_tree = inner.host.group().config();
                        inner.active_tree.rebuild(Arc::new(live_tree));
                    }
                    return Err(err);
                }
                Ok(())
            }
        }
    }

    /// Add a new declaration to the journal, apply it to the runtime group, and schedule persistence.
    pub fn create(
        &self,
        id: impl Into<String>,
        changes: Vec<(String, ChangeValue)>,
        parent: ParentTarget,
        position: Option<usize>,
    ) -> Result<String, IncludeError> {
        let id = id.into();
        if id.is_empty() {
            return Err(IncludeError::InvalidConfig("id is required".to_owned()));
        }
        {
            let mut inner = lock(&self.state.inner);
            let needs_fallback =
                matches!(inner.engine.journal().get(&id), Some(JournalRecord::Remove))
                    || inner.active_tree.contains(&id);
            let outcome = if needs_fallback {
                None
            } else {
                let env = inner.engine.env_snapshot();
                let interpolated = interpolate_changes(&changes, env.as_ref())?;
                Some(
                    inner
                        .active_tree
                        .apply_upsert(&id, &interpolated, &parent, position),
                )
            };
            let record = JournalRecord::Upsert {
                created: true,
                parent,
                position,
                changes,
            };
            Self::apply_journal_mutation_locked(&mut inner, &id, record, outcome)?;
        }
        self.state.dirty_write.store(true, Ordering::SeqCst);
        Ok(id)
    }

    /// Update an existing declaration by `id` in the journal, apply it to the runtime group,
    /// and schedule persistence.
    pub fn update(
        &self,
        id: impl Into<String>,
        changes: Vec<(String, ChangeValue)>,
        parent: ParentTarget,
        position: Option<usize>,
    ) -> Result<(), IncludeError> {
        let id = id.into();
        {
            let mut inner = lock(&self.state.inner);
            let prev_record = inner.engine.journal().get(&id);
            let needs_fallback = matches!(prev_record, Some(JournalRecord::Remove))
                || (matches!(
                    prev_record,
                    Some(JournalRecord::Upsert { created: true, .. })
                ) && matches!(&parent, ParentTarget::Group(g) if !inner.active_tree.contains(g)));
            let outcome = if needs_fallback {
                None
            } else {
                let env = inner.engine.env_snapshot();
                let interpolated = interpolate_changes(&changes, env.as_ref())?;
                Some(
                    inner
                        .active_tree
                        .apply_upsert(&id, &interpolated, &parent, position),
                )
            };
            let record = JournalRecord::Upsert {
                created: false,
                parent,
                position,
                changes,
            };
            Self::apply_journal_mutation_locked(&mut inner, &id, record, outcome)?;
        }
        self.state.dirty_write.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Remove a declaration by `id` in the journal, apply it to the runtime group,
    /// and schedule persistence.
    pub fn remove(&self, id: impl Into<String>) -> Result<(), IncludeError> {
        let id = id.into();
        {
            let mut inner = lock(&self.state.inner);
            let outcome = inner.active_tree.apply_remove(&id);
            Self::apply_journal_mutation_locked(
                &mut inner,
                &id,
                JournalRecord::Remove,
                Some(outcome),
            )?;
        }
        self.state.dirty_write.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Re-read the configuration file, reconcile pending journal edits, and flush any pending writes.
    pub async fn refresh(&self) -> Result<(), IncludeError> {
        self.state.dirty_read.store(true, Ordering::SeqCst);
        self.flush().await
    }

    /// Replace the active environment snapshot for `${VAR}` interpolation and re-reconcile
    /// the configuration file (bypassing the YAML composite digest short-circuit).
    ///
    /// If `${VAR}` interpolation, YAML parsing, or host reconciliation fails, the previous
    /// environment snapshot is restored in memory and the last valid active configuration tree
    /// remains intact.
    pub async fn refresh_with_env(
        &self,
        env: Arc<HashMap<String, String>>,
    ) -> Result<(), IncludeError> {
        let result: Result<(), (IncludeError, IncludeErrorSnapshot)> = {
            #[cfg(not(target_arch = "wasm32"))]
            let _flush_guard = self.state.flush_lock.lock().await;

            let (prev_env, prev_env_dirty) = {
                let mut inner = lock(&self.state.inner);
                let prev_env = inner.engine.env_snapshot();
                let prev_env_dirty = inner.env_dirty;
                inner.engine.set_env(env);
                inner.env_dirty = true;
                (prev_env, prev_env_dirty)
            };

            let prev_dirty_read = self.state.dirty_read.swap(false, Ordering::SeqCst);
            let mut outcome = Ok(());
            if let Err(err) = self.read_and_reconcile().await {
                {
                    let mut inner = lock(&self.state.inner);
                    inner.engine.set_env(prev_env);
                    inner.env_dirty = prev_env_dirty;
                }
                if prev_dirty_read {
                    self.state.dirty_read.store(true, Ordering::SeqCst);
                }
                let snapshot = self.record_error_snapshot(&err);
                outcome = Err((err, snapshot));
            } else {
                loop {
                    let need_read = self.state.dirty_read.swap(false, Ordering::SeqCst);
                    if need_read {
                        if let Err(err) = self.read_and_reconcile().await {
                            self.state.dirty_read.store(true, Ordering::SeqCst);
                            let snapshot = self.record_error_snapshot(&err);
                            outcome = Err((err, snapshot));
                            break;
                        }
                        continue;
                    }
                    let need_write = self.state.dirty_write.swap(false, Ordering::SeqCst);
                    if need_write {
                        if let Err(err) = self.write_pending_journal().await {
                            if !lock(&self.state.inner).engine.journal().is_empty() {
                                self.state.dirty_write.store(true, Ordering::SeqCst);
                            }
                            let snapshot = self.record_error_snapshot(&err);
                            outcome = Err((err, snapshot));
                            break;
                        }
                        continue;
                    }
                    break;
                }
                if outcome.is_ok() {
                    self.clear_last_error();
                }
            }
            outcome
        };

        if let Err((err, snapshot)) = result {
            let _ = self.state.ctx.emit::<IncludeErrorEvent>(&snapshot);
            return Err(err);
        }
        self.state.ctx.tick().await;
        Ok(())
    }

    /// Drain all pending reads and writes until the file and runtime state are synchronized.
    pub async fn flush(&self) -> Result<(), IncludeError> {
        let result: Result<(), (IncludeError, IncludeErrorSnapshot)> = {
            #[cfg(not(target_arch = "wasm32"))]
            let _flush_guard = self.state.flush_lock.lock().await;

            let mut outcome = Ok(());
            loop {
                let need_read = self.state.dirty_read.swap(false, Ordering::SeqCst);
                if need_read {
                    if let Err(err) = self.read_and_reconcile().await {
                        self.state.dirty_read.store(true, Ordering::SeqCst);
                        let snapshot = self.record_error_snapshot(&err);
                        outcome = Err((err, snapshot));
                        break;
                    }
                    continue;
                }
                let need_write = self.state.dirty_write.swap(false, Ordering::SeqCst);
                if need_write {
                    if let Err(err) = self.write_pending_journal().await {
                        if !lock(&self.state.inner).engine.journal().is_empty() {
                            self.state.dirty_write.store(true, Ordering::SeqCst);
                        }
                        let snapshot = self.record_error_snapshot(&err);
                        outcome = Err((err, snapshot));
                        break;
                    }
                    continue;
                }
                break;
            }
            if outcome.is_ok() {
                self.clear_last_error();
            }
            outcome
        };
        if let Err((err, snapshot)) = result {
            let _ = self.state.ctx.emit::<IncludeErrorEvent>(&snapshot);
            return Err(err);
        }
        self.state.ctx.tick().await;
        Ok(())
    }

    /// Wait until all pending reads, writes, and child spec fibers have converged.
    pub async fn settle(&self) -> Result<(), IncludeError> {
        loop {
            self.flush().await?;
            let group = lock(&self.state.inner).host.group().clone();
            group.settle().await?;
            let mut inner_errors = Vec::new();
            let mut settled_any_inner = false;
            for (_id, fiber) in group.children() {
                if let Some(inner) = host::resolve_inner_fiber(&fiber)
                    && inner.has_inertia()
                {
                    settled_any_inner = true;
                    if let FiberSnapshot::Failed { reason } = inner.settle().await {
                        inner_errors.push(reason);
                    }
                }
            }
            if !inner_errors.is_empty() {
                return Err(AggregateError::new(
                    format!("{} inner spec(s) failed", inner_errors.len()),
                    inner_errors,
                )
                .into());
            }
            if !settled_any_inner
                && !self.state.dirty_read.load(Ordering::SeqCst)
                && !self.state.dirty_write.load(Ordering::SeqCst)
            {
                self.clear_last_error();
                return Ok(());
            }
        }
    }

    /// Return structured dependency-injection diagnostics for all managed specs currently
    /// in [`FiberState::Pending`].
    pub fn pending_specs(&self) -> Vec<PendingSpecDiagnostic> {
        let pending_children: Vec<(String, String, cordis_core::Fiber)> = {
            let inner = lock(&self.state.inner);
            inner
                .host
                .group()
                .children()
                .into_iter()
                .filter_map(|(id, fiber)| {
                    let effective = if fiber.state() == FiberState::Pending {
                        fiber
                    } else if let Some(inner_fiber) = host::resolve_inner_fiber(&fiber)
                        && inner_fiber.state() == FiberState::Pending
                    {
                        inner_fiber
                    } else {
                        return None;
                    };
                    let decl_name = inner
                        .active_tree
                        .root_decl_name(&id)
                        .unwrap_or_default()
                        .to_owned();
                    Some((id, decl_name, effective))
                })
                .collect()
        };

        if pending_children.is_empty() {
            return Vec::new();
        }

        let components = self.state.ctx.components();
        let mut by_fiber: HashMap<u64, PendingDiagnostic> = components
            .get_pending_diagnostics()
            .into_iter()
            .map(|diag| (diag.fiber_id, diag))
            .collect();

        let mut results = Vec::with_capacity(pending_children.len());
        for (id, decl_name, fiber) in pending_children {
            let diag = by_fiber
                .remove(&fiber.id())
                .or_else(|| components.get_pending_diagnostic(&fiber));
            if let Some(diag) = diag {
                let details = format_pending_details(
                    &diag.missing,
                    Some(&diag.suggestions),
                    diag.cycle.as_deref(),
                );
                results.push(PendingSpecDiagnostic {
                    id,
                    name: decl_name,
                    component: diag.name,
                    missing: diag.missing,
                    suggestions: diag.suggestions,
                    cycle: diag.cycle,
                    details,
                });
            }
        }
        results.sort_by(|a, b| a.id.cmp(&b.id));
        results
    }

    /// Evaluate a `ConfigValue` tree through `ConfigEngine::interpolate_value` using
    /// this include's [`NativeSpecHost`].
    pub fn interpolate_value(&self, value: &ConfigValue) -> Result<ConfigValue, IncludeError> {
        let mut inner = lock(&self.state.inner);
        let IncludeInner { engine, host, .. } = &mut *inner;
        Ok(engine.interpolate_value(value, &[], host)?)
    }

    /// Verify a module specifier through [`cordis_spec::SpecHostBoundary::import_module`].
    pub fn import_module(
        &self,
        specifier: &str,
        base_url: Option<&str>,
    ) -> Result<cordis_spec::ModuleHandle, IncludeError> {
        let mut inner = lock(&self.state.inner);
        Ok(inner.host.import_module(specifier, base_url)?)
    }

    /// Flush any pending changes, close the file watcher, and dispose the managed group.
    pub async fn dispose(&self) -> Result<(), IncludeError> {
        let has_journal = !lock(&self.state.inner).engine.journal().is_empty();
        let flush_result = if has_journal {
            self.state.dirty_write.store(true, Ordering::SeqCst);
            self.flush().await
        } else {
            Ok(())
        };
        #[cfg(not(target_arch = "wasm32"))]
        let (watcher, unsub, watch_task, group) = {
            let mut inner = lock(&self.state.inner);
            inner.disposed = true;
            (
                inner.watcher.take(),
                inner.watch_unsub.take(),
                inner.watch_task.take(),
                inner.host.group().clone(),
            )
        };
        #[cfg(target_arch = "wasm32")]
        let (watcher, unsub, group) = {
            let mut inner = lock(&self.state.inner);
            inner.disposed = true;
            (
                inner.watcher.take(),
                inner.watch_unsub.take(),
                inner.host.group().clone(),
            )
        };
        if let Some(unsub) = unsub {
            unsub();
        }
        if let Some(watcher) = watcher {
            watcher.dispose();
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(task) = watch_task {
            task.abort();
        }
        group.dispose().await;
        flush_result
    }
}

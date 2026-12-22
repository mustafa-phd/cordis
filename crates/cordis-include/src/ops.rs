use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use crate::{DiagnosticWarning, SpecHostBoundary as _};
use cordis_core::integrity::{Blake3Hash, IntegrityLedger};
use cordis_core::lock::lock;
use cordis_core::{
    AggregateError, Context, FiberSnapshot, FiberState, PendingDiagnostic, format_pending_details,
};
use cordis_fs::{Fs, PathInput, WatchFilter, WatchOptions};
use cordis_spec::ConfigValue;
use url::Url;

use crate::engine::ConfigEngine;
use crate::error::IncludeError;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use crate::host::WasmPluginTable;
use crate::host::{self, ActiveIsolateMap, ComponentMap, NativeSpecHost, WasmExprEvaluator};
use crate::io::{combine_patches, interpolate_changes};
use crate::journal::{ChangeValue, Conflict, Journal, JournalRecord, ParentTarget, merge_journal};
use crate::patch::PatchOptions;
use crate::state::{
    ConfigFormat, Include, IncludeConfig, IncludeErrorEvent, IncludeErrorSnapshot, IncludeInner,
    IncludeState, PendingSpecDiagnostic, config_watched_names, resolve_overlay_urls,
};
use crate::tree::{ActiveTree, IncrementalOutcome};

impl Include {
    pub async fn start(
        ctx: Context,
        fs: Fs,
        config: IncludeConfig,
        components: ComponentMap,
    ) -> Result<Self, IncludeError> {
        Self::start_with_evaluator(ctx, fs, config, components, None).await
    }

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
        Self::start_internal(ctx, fs, config, components, expr_evaluator).await
    }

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
        let commit_ref = Arc::clone(&state_ref);
        let on_commit: crate::group::GroupCommitCallback = Arc::new(move |id, next| {
            if let Some(st) = commit_ref.get().and_then(Weak::upgrade) {
                st.handle_spec_commit(id, next);
            }
        });

        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        let (wasm_plugins, base_dir, wasm_loader, validated_batch, spawner) = {
            let wasm_plugins = WasmPluginTable::new();
            let base_dir = (url.scheme() == "file")
                .then(|| url.to_file_path().ok())
                .flatten()
                .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
            let wasm_loader = match (wasm_loader, base_dir.as_ref()) {
                (Some(l), Some(d)) if l.module_root().is_none() => {
                    Some(l.with_module_root(d.clone()))
                }
                (l, _) => l,
            };
            let validated_batch = host::new_shared_validated_wasm_batch();
            let spawner = host::build_spec_spawner_with_wasm_and_isolates(
                components.clone(),
                wasm_loader.clone(),
                wasm_profile,
                wasm_plugins.clone(),
                base_dir.clone(),
                Arc::clone(&validated_batch),
                Arc::clone(&active_isolates),
                Arc::clone(&global_realms),
                Some(Arc::clone(&on_commit)),
            );
            (
                wasm_plugins,
                base_dir,
                wasm_loader,
                validated_batch,
                spawner,
            )
        };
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
                .with_shared_validated_wasm(validated_batch);
            if let Some(l) = wasm_loader {
                host = host.with_wasm_loader(l);
            }
            if let Some(d) = base_dir {
                host = host.with_base_dir(d);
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
            let watcher = fs.watch(
                PathInput::from(watch_dir),
                WatchOptions {
                    filter: Some(WatchFilter::Predicate(Arc::new(move |rel, is_dir| {
                        !is_dir && filter_names.contains(rel)
                    }))),
                    debounce_ms: None,
                },
            )?;
            let weak_cb = Arc::downgrade(&state);
            #[cfg(not(target_arch = "wasm32"))]
            let notify_cb = Arc::clone(&watch_notify);
            let cb_names = Arc::clone(&watched_names);
            let unsub = watcher.on_change(move |changed_url| {
                let name = changed_url.path().rsplit('/').next().unwrap_or("");
                if cb_names.contains(name)
                    && let Some(st) = weak_cb.upgrade()
                {
                    st.dirty_read.store(true, Ordering::SeqCst);
                    #[cfg(not(target_arch = "wasm32"))]
                    notify_cb.notify_one();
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
            let weak_task = Arc::downgrade(&instance.state);
            let notify_task = Arc::clone(&instance.state.watch_notify);
            let task = tokio::spawn(async move {
                loop {
                    notify_task.notified().await;
                    let Some(st) = weak_task.upgrade() else {
                        break;
                    };
                    if lock(&st.inner).disposed {
                        break;
                    }
                    let include = Include { state: st };
                    if include.has_pending_read() {
                        let before = include.error_count();
                        if let Err(err) = include.settle().await
                            && include.error_count() == before
                        {
                            let snap = include.record_error_snapshot(&err);
                            let _ = include.state.ctx.emit::<IncludeErrorEvent>(&snap);
                        }
                    }
                }
            });
            lock(&instance.state.inner).watch_task = Some(task);
        }

        Ok(instance)
    }

    pub fn url(&self) -> &Url {
        &self.state.url
    }
    pub fn overlay_urls(&self) -> &[Option<Url>; 3] {
        &self.state.overlay_urls
    }
    pub fn watched_urls(&self) -> Vec<Url> {
        std::iter::once(&self.state.url)
            .chain(self.state.overlay_urls.iter().flatten())
            .cloned()
            .collect()
    }
    pub fn ctx(&self) -> &Context {
        &self.state.ctx
    }
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn wasm_plugins(&self) -> WasmPluginTable {
        lock(&self.state.inner).host.wasm_plugins().clone()
    }
    pub fn children(&self) -> Vec<(String, cordis_core::Fiber)> {
        lock(&self.state.inner).host.group().children()
    }
    pub fn stale_write_retries(&self) -> u64 {
        self.state.stale_retries.load(Ordering::SeqCst)
    }
    pub fn effective_tree(&self) -> Vec<ConfigValue> {
        lock(&self.state.inner).active_tree.entries().to_vec()
    }
    pub fn conflicts(&self) -> Vec<Conflict> {
        lock(&self.state.inner).conflicts.clone()
    }
    pub fn take_conflicts(&self) -> Vec<Conflict> {
        std::mem::take(&mut lock(&self.state.inner).conflicts)
    }
    pub fn warnings(&self) -> Vec<DiagnosticWarning> {
        lock(&self.state.inner).warnings.clone()
    }
    pub fn last_error(&self) -> Option<IncludeErrorSnapshot> {
        lock(&self.state.inner).last_error.clone()
    }
    pub fn take_last_error(&self) -> Option<IncludeErrorSnapshot> {
        lock(&self.state.inner).last_error.take()
    }
    pub fn error_count(&self) -> u64 {
        self.state.error_count.load(Ordering::SeqCst)
    }
    pub fn has_pending_read(&self) -> bool {
        self.state.dirty_read.load(Ordering::SeqCst)
    }
    pub fn has_pending_write(&self) -> bool {
        self.state.dirty_write.load(Ordering::SeqCst)
    }
    pub fn cached_digest(&self) -> Option<Blake3Hash> {
        lock(&self.state.inner).cached_digest
    }
    pub fn ledger_snapshot(&self) -> IntegrityLedger {
        lock(&self.state.inner).ledger.clone()
    }
    pub fn ledger_head(&self) -> Blake3Hash {
        lock(&self.state.inner).ledger.head()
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

    pub fn verify_ledger(&self) -> Result<(), IncludeError> {
        let inner = lock(&self.state.inner);
        inner.ledger.verify()?;
        inner.engine.journal().verify_ledger()?;
        Ok(())
    }

    pub fn export_journal_postcard(&self) -> Result<Vec<u8>, IncludeError> {
        let inner = lock(&self.state.inner);
        inner.engine.journal().verify_ledger()?;
        Ok(inner.engine.journal().to_postcard()?)
    }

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

    pub fn set_patches(&self, patches: Vec<PatchOptions>) -> Result<(), IncludeError> {
        let mut inner = lock(&self.state.inner);
        let prev_prog = std::mem::replace(&mut inner.programmatic_patches, patches);
        let prev_engine = inner.engine.patches().to_vec();
        let combined = combine_patches(&inner.overlay_patches, &inner.programmatic_patches);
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
                    engine.set_patches(prev_engine);
                    inner.programmatic_patches = prev_prog;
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
                        inner
                            .active_tree
                            .rebuild(Arc::new(inner.host.group().config()));
                    }
                    return Err(err);
                }
                Ok(())
            }
        }
    }

    fn upsert_internal(
        &self,
        id: String,
        created: bool,
        changes: Vec<(String, ChangeValue)>,
        parent: ParentTarget,
        position: Option<usize>,
    ) -> Result<(), IncludeError> {
        {
            let mut inner = lock(&self.state.inner);
            let prev_record = inner.engine.journal().get(&id);
            let needs_fallback = if created {
                matches!(prev_record, Some(JournalRecord::Remove))
                    || inner.active_tree.contains(&id)
            } else {
                matches!(prev_record, Some(JournalRecord::Remove))
                    || (matches!(
                        prev_record,
                        Some(JournalRecord::Upsert { created: true, .. })
                    ) && matches!(&parent, ParentTarget::Group(g) if !inner.active_tree.contains(g)))
            };
            let outcome = if needs_fallback {
                None
            } else {
                let env = inner.engine.env_snapshot();
                let interp = interpolate_changes(&changes, env.as_ref())?;
                Some(
                    inner
                        .active_tree
                        .apply_upsert(&id, &interp, &parent, position),
                )
            };
            let record = JournalRecord::Upsert {
                created,
                parent,
                position,
                changes,
            };
            Self::apply_journal_mutation_locked(&mut inner, &id, record, outcome)?;
        }
        self.state.dirty_write.store(true, Ordering::SeqCst);
        Ok(())
    }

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
        self.upsert_internal(id.clone(), true, changes, parent, position)?;
        Ok(id)
    }

    pub fn update(
        &self,
        id: impl Into<String>,
        changes: Vec<(String, ChangeValue)>,
        parent: ParentTarget,
        position: Option<usize>,
    ) -> Result<(), IncludeError> {
        self.upsert_internal(id.into(), false, changes, parent, position)
    }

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

    pub async fn refresh(&self) -> Result<(), IncludeError> {
        self.state.dirty_read.store(true, Ordering::SeqCst);
        self.flush().await
    }

    async fn drain_dirty_loop(&self) -> Result<(), Box<(IncludeError, IncludeErrorSnapshot)>> {
        loop {
            if self.state.dirty_read.swap(false, Ordering::SeqCst) {
                if let Err(err) = self.read_and_reconcile().await {
                    self.state.dirty_read.store(true, Ordering::SeqCst);
                    let snap = self.record_error_snapshot(&err);
                    return Err(Box::new((err, snap)));
                }
                continue;
            }
            if self.state.dirty_write.swap(false, Ordering::SeqCst) {
                if let Err(err) = self.write_pending_journal().await {
                    if !lock(&self.state.inner).engine.journal().is_empty() {
                        self.state.dirty_write.store(true, Ordering::SeqCst);
                    }
                    let snap = self.record_error_snapshot(&err);
                    return Err(Box::new((err, snap)));
                }
                continue;
            }
            break;
        }
        self.clear_last_error();
        Ok(())
    }

    async fn finish_flush(
        &self,
        result: Result<(), Box<(IncludeError, IncludeErrorSnapshot)>>,
    ) -> Result<(), IncludeError> {
        if let Err(boxed) = result {
            let (err, snapshot) = *boxed;
            let _ = self.state.ctx.emit::<IncludeErrorEvent>(&snapshot);
            return Err(err);
        }
        self.state.ctx.tick().await;
        Ok(())
    }

    pub async fn refresh_with_env(
        &self,
        env: Arc<HashMap<String, String>>,
    ) -> Result<(), IncludeError> {
        let result = {
            #[cfg(not(target_arch = "wasm32"))]
            let _guard = self.state.flush_lock.lock().await;
            let (prev_env, prev_dirty) = {
                let mut inner = lock(&self.state.inner);
                let prev = (inner.engine.env_snapshot(), inner.env_dirty);
                inner.engine.set_env(env);
                inner.env_dirty = true;
                prev
            };
            let prev_read = self.state.dirty_read.swap(false, Ordering::SeqCst);
            if let Err(err) = self.read_and_reconcile().await {
                {
                    let mut inner = lock(&self.state.inner);
                    inner.engine.set_env(prev_env);
                    inner.env_dirty = prev_dirty;
                }
                if prev_read {
                    self.state.dirty_read.store(true, Ordering::SeqCst);
                }
                let snap = self.record_error_snapshot(&err);
                Err(Box::new((err, snap)))
            } else {
                self.drain_dirty_loop().await
            }
        };
        self.finish_flush(result).await
    }

    pub async fn flush(&self) -> Result<(), IncludeError> {
        let result = {
            #[cfg(not(target_arch = "wasm32"))]
            let _guard = self.state.flush_lock.lock().await;
            self.drain_dirty_loop().await
        };
        self.finish_flush(result).await
    }

    pub async fn settle(&self) -> Result<(), IncludeError> {
        loop {
            self.flush().await?;
            let group = lock(&self.state.inner).host.group().clone();
            group.settle().await?;
            let mut inner_errors = Vec::new();
            let mut settled_any = false;
            for (_, fiber) in group.children() {
                if let Some(inner) = host::resolve_inner_fiber(&fiber)
                    && inner.has_inertia()
                {
                    settled_any = true;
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
            if !settled_any
                && !self.state.dirty_read.load(Ordering::SeqCst)
                && !self.state.dirty_write.load(Ordering::SeqCst)
            {
                self.clear_last_error();
                return Ok(());
            }
        }
    }

    pub fn pending_specs(&self) -> Vec<PendingSpecDiagnostic> {
        let pending_children: Vec<_> = {
            let inner = lock(&self.state.inner);
            inner
                .host
                .group()
                .children()
                .into_iter()
                .filter_map(|(id, fiber)| {
                    let eff = if fiber.state() == FiberState::Pending {
                        fiber
                    } else {
                        host::resolve_inner_fiber(&fiber)
                            .filter(|f| f.state() == FiberState::Pending)?
                    };
                    let name = inner
                        .active_tree
                        .root_decl_name(&id)
                        .unwrap_or_default()
                        .to_owned();
                    Some((id, name, eff))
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
            .map(|d| (d.fiber_id, d))
            .collect();
        let mut results: Vec<_> = pending_children
            .into_iter()
            .filter_map(|(id, name, fiber)| {
                let d = by_fiber
                    .remove(&fiber.id())
                    .or_else(|| components.get_pending_diagnostic(&fiber))?;
                let details =
                    format_pending_details(&d.missing, Some(&d.suggestions), d.cycle.as_deref());
                Some(PendingSpecDiagnostic {
                    id,
                    name,
                    component: d.name,
                    missing: d.missing,
                    suggestions: d.suggestions,
                    cycle: d.cycle,
                    details,
                })
            })
            .collect();
        results.sort_by(|a, b| a.id.cmp(&b.id));
        results
    }

    pub fn interpolate_value(&self, value: &ConfigValue) -> Result<ConfigValue, IncludeError> {
        let mut inner = lock(&self.state.inner);
        let IncludeInner { engine, host, .. } = &mut *inner;
        Ok(engine.interpolate_value(value, &[], host)?)
    }

    pub fn import_module(
        &self,
        specifier: &str,
        base_url: Option<&str>,
    ) -> Result<crate::ModuleHandle, IncludeError> {
        Ok(lock(&self.state.inner)
            .host
            .import_module(specifier, base_url)?)
    }

    pub async fn dispose(&self) -> Result<(), IncludeError> {
        let flush_result = if !lock(&self.state.inner).engine.journal().is_empty() {
            self.state.dirty_write.store(true, Ordering::SeqCst);
            self.flush().await
        } else {
            Ok(())
        };
        let (watcher, unsub, group) = {
            let mut inner = lock(&self.state.inner);
            inner.disposed = true;
            #[cfg(not(target_arch = "wasm32"))]
            if let Some(task) = inner.watch_task.take() {
                task.abort();
            }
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
        group.dispose().await;
        flush_result
    }
}

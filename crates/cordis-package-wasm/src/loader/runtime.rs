use super::{
    CompiledWasmPlugin, ComponentLruCache, GuestSchemaCell, InFlightCompileGuard,
    InFlightCompileMap, InFlightCompileSender, WasmPluginHandle, WasmPluginHandleSlot,
    WasmPluginObserver, WasmSignatureVerifier, contextualize_wasmtime_error,
    extract_postcard_config, extract_typed_config, record_wasm_ledger_event, report_delivery_error,
    spawn_epoch_ticker, verify_manifest_integrity_with_digest,
};
use crate::abi::{WasmConfigEntry, WasmPluginAbiVersion, decode_postcard};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::host::{
    CapabilitySource, Plugin, PluginResourceRegistry, SharedWasmEvent, VersionedPlugin,
    VersionedPluginPre, WasmCapabilitySet, WasmFsScope, WasmStoreState,
    estimate_wit_config_schema_bytes, from_wit_config_schema, to_wit_config_entries, v2,
};
use crate::limits::{WasmDiskCacheConfig, WasmResourceLimits, WasmResourceProfile};
use crate::manifest::{WasmConfigSchema, WasmPluginManifest, WasmWasiPolicy};
use crate::signature::{WasmTrustPolicy, WasmTrustStore};
use cordis_core::{
    Blake3Hash, Component, ComponentRegistry, Context, CoreError, EffectOutput, Fiber, Inject,
    IntegrityError, IntegrityLedger, MlDsa65PublicKey, blake3_hash,
};
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use futures_util::future::join_all;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use tokio::sync::{Semaphore, mpsc};
use wasmtime::component::{Instance, Linker};
use wasmtime::{
    Cache, CacheConfig, Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig, Store,
    UpdateDeadline,
};

// ---------------------------------------------------------------------------
// Engine & Disk Cache Setup
// ---------------------------------------------------------------------------

fn add_selective_wasi_to_linker_async(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
    use wasmtime_wasi::cli::{WasiCli, WasiCliView};
    use wasmtime_wasi::p2::bindings::{cli, random};
    use wasmtime_wasi::random::{WasiRandom, WasiRandomView};

    wasmtime_wasi::p2::add_to_linker_proxy_interfaces_async(linker)?;
    random::insecure::add_to_linker::<WasmStoreState, WasiRandom>(linker, WasiRandomView::random)?;
    random::insecure_seed::add_to_linker::<WasmStoreState, WasiRandom>(
        linker,
        WasiRandomView::random,
    )?;
    cli::environment::add_to_linker::<WasmStoreState, WasiCli>(linker, WasiCliView::cli)?;
    cli::exit::add_to_linker::<WasmStoreState, WasiCli>(linker, WasiCliView::cli)?;
    cli::terminal_input::add_to_linker::<WasmStoreState, WasiCli>(linker, WasiCliView::cli)?;
    cli::terminal_output::add_to_linker::<WasmStoreState, WasiCli>(linker, WasiCliView::cli)?;
    cli::terminal_stdin::add_to_linker::<WasmStoreState, WasiCli>(linker, WasiCliView::cli)?;
    cli::terminal_stdout::add_to_linker::<WasmStoreState, WasiCli>(linker, WasiCliView::cli)?;
    cli::terminal_stderr::add_to_linker::<WasmStoreState, WasiCli>(linker, WasiCliView::cli)?;
    Ok(())
}

fn log_disk_cache_fallback_warning(logger: &LoggerService, directory: Option<&Path>, error: &str) {
    let mut bindings = BTreeMap::new();
    if let Some(dir) = directory {
        bindings.insert(
            "directory".to_owned(),
            LogValue::String(dir.display().to_string()),
        );
    }
    bindings.insert("error".to_owned(), LogValue::String(error.to_owned()));
    bindings.insert(
        "fallback".to_owned(),
        LogValue::String("memory_only".to_owned()),
    );
    logger.log_with_bindings(
        LoggerType::Warn,
        LoggerLevel::Warn.as_u8(),
        vec![LogValue::String(format!("failed to initialize Wasmtime persistent disk cache; falling back to memory-only caching: {error}"))],
        "wasm.disk_cache",
        None,
        None,
        &bindings,
    );
}

type PendingDiskCacheWarning = (Option<PathBuf>, String);
static NEXT_DISK_CACHE_PROBE_ID: AtomicU64 = AtomicU64::new(1);

fn resolve_disk_cache_dir(configured_dir: Option<&Path>) -> wasmtime::Result<PathBuf> {
    if let Some(dir) = configured_dir {
        return Ok(dir.components().collect());
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join("Library/Caches/wasmtime"))
            .ok_or_else(|| {
                wasmtime::Error::msg(
                    "cannot determine default Wasmtime disk cache directory: HOME is not set",
                )
            })
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            let p = PathBuf::from(xdg);
            if p.is_absolute() {
                return Ok(p.join("wasmtime"));
            }
        }
        std::env::var_os("HOME").filter(|v| !v.is_empty()).map(|h| PathBuf::from(h).join(".cache").join("wasmtime"))
            .ok_or_else(|| wasmtime::Error::msg("cannot determine default Wasmtime disk cache directory: neither XDG_CACHE_HOME nor HOME is set"))
    }
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()).map(|l| PathBuf::from(l).join("wasmtime"))
            .ok_or_else(|| wasmtime::Error::msg("cannot determine default Wasmtime disk cache directory: LOCALAPPDATA is not set"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(wasmtime::Error::msg(
            "cannot determine default Wasmtime disk cache directory on this platform",
        ))
    }
}

fn prepare_disk_cache_dir(dir: &Path) -> wasmtime::Result<()> {
    let dir_meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(dir).map_err(|ce| {
                wasmtime::Error::msg(format!(
                    "failed to create Wasmtime disk cache directory {}: {ce}",
                    dir.display()
                ))
            })?;
            std::fs::symlink_metadata(dir).map_err(|me| {
                wasmtime::Error::msg(format!(
                    "failed to inspect Wasmtime disk cache directory {}: {me}",
                    dir.display()
                ))
            })?
        }
        Err(e) => {
            return Err(wasmtime::Error::msg(format!(
                "failed to inspect Wasmtime disk cache directory {}: {e}",
                dir.display()
            )));
        }
    };
    if dir_meta.file_type().is_symlink() {
        return Err(wasmtime::Error::msg(format!(
            "refusing to use symlink as Wasmtime disk cache directory: {}",
            dir.display()
        )));
    }
    if !dir_meta.is_dir() {
        return Err(wasmtime::Error::msg(format!(
            "Wasmtime disk cache path is not a directory: {}",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if dir_meta.mode() & 0o022 != 0 {
            return Err(wasmtime::Error::msg(format!(
                "refusing to use group- or world-writable Wasmtime disk cache directory {} (mode {:04o})",
                dir.display(),
                dir_meta.mode() & 0o7777
            )));
        }
    }
    let probe_path = dir.join(format!(
        ".cordis-wasm-cache-probe-{}-{}",
        std::process::id(),
        NEXT_DISK_CACHE_PROBE_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let probe_file = open_opts.open(&probe_path).map_err(|e| {
        wasmtime::Error::msg(format!(
            "Wasmtime disk cache directory {} is not writable: {e}",
            dir.display()
        ))
    })?;
    #[cfg(unix)]
    let ownership_result = {
        use std::os::unix::fs::MetadataExt;
        match probe_file.metadata() {
            Ok(pm) if pm.uid() == dir_meta.uid() => Ok(()),
            Ok(pm) => Err(wasmtime::Error::msg(format!(
                "refusing to use Wasmtime disk cache directory {} owned by uid {} (expected uid {})",
                dir.display(),
                dir_meta.uid(),
                pm.uid()
            ))),
            Err(e) => Err(wasmtime::Error::msg(format!(
                "failed to inspect Wasmtime disk cache probe file {}: {e}",
                probe_path.display()
            ))),
        }
    };
    #[cfg(not(unix))]
    let ownership_result: wasmtime::Result<()> = Ok(());
    drop(probe_file);
    let remove_result = std::fs::remove_file(&probe_path);
    ownership_result?;
    remove_result.map_err(|e| {
        wasmtime::Error::msg(format!(
            "failed to remove Wasmtime disk cache probe file {}: {e}",
            probe_path.display()
        ))
    })
}

fn init_disk_cache(
    cfg: &WasmDiskCacheConfig,
    logger: Option<&LoggerService>,
) -> Result<(Option<Cache>, Option<PendingDiskCacheWarning>), WasmHostError> {
    if !cfg.enabled {
        return Ok((None, None));
    }
    let resolved_dir = resolve_disk_cache_dir(cfg.directory.as_deref());
    let reported_dir = resolved_dir
        .as_ref()
        .ok()
        .cloned()
        .or_else(|| cfg.directory.clone());
    let init_result = resolved_dir.and_then(|validated_dir| {
        prepare_disk_cache_dir(&validated_dir)?;
        let mut cache_config = CacheConfig::new();
        cache_config.with_directory(&validated_dir);
        if let Some(interval) = cfg.cleanup_interval {
            cache_config.with_cleanup_interval(interval);
        }
        if let Some(limit) = cfg.files_total_size_soft_limit {
            cache_config.with_files_total_size_soft_limit(limit);
        }
        Cache::new(cache_config)
    });
    match init_result {
        Ok(cache) => Ok((Some(cache), None)),
        Err(err) if cfg.fallback_to_memory => {
            let err_msg = err.to_string();
            if let Some(logger) = logger {
                log_disk_cache_fallback_warning(logger, reported_dir.as_deref(), &err_msg);
                Ok((None, None))
            } else {
                Ok((None, Some((reported_dir, err_msg))))
            }
        }
        Err(err) => Err(WasmHostError::from(err)),
    }
}

struct BuiltEngineComponents {
    engine: Engine,
    linker_v1: Arc<Linker<WasmStoreState>>,
    linker_v2: Arc<Linker<WasmStoreState>>,
    tick_epoch: Arc<AtomicU64>,
    disk_cache: Option<Cache>,
    pending_disk_cache_warning: Option<PendingDiskCacheWarning>,
}

fn build_engine_components(
    limits: &WasmResourceLimits,
    logger: Option<&LoggerService>,
) -> Result<BuiltEngineComponents, WasmHostError> {
    let mut config = Config::new();
    config.wasm_component_model(true);
    config.consume_fuel(true);
    config.epoch_interruption(true);
    config.max_wasm_stack(limits.max_wasm_stack_bytes);
    config.async_stack_size(
        limits
            .max_wasm_stack_bytes
            .saturating_add(1024 * 1024)
            .max(2 * 1024 * 1024),
    );

    let (disk_cache, pending_disk_cache_warning) = match limits.disk_cache.as_ref() {
        Some(cfg) => init_disk_cache(cfg, logger)?,
        None => (None, None),
    };
    if let Some(cache) = &disk_cache {
        config.cache(Some(cache.clone()));
    }

    if limits.enable_pooling_allocator {
        let mut pool = PoolingAllocationConfig::default();
        let total_components = limits.pool_total_component_instances.max(1);
        let max_instances = u32::try_from(limits.max_instances.max(1)).unwrap_or(u32::MAX);
        let max_memories = u32::try_from(limits.max_memories.max(1)).unwrap_or(u32::MAX);
        let max_tables = u32::try_from(limits.max_tables.max(1)).unwrap_or(u32::MAX);
        pool.total_component_instances(total_components);
        pool.total_core_instances(
            total_components
                .saturating_mul(max_instances)
                .max(total_components),
        );
        pool.total_memories(limits.pool_total_memories.max(1));
        pool.total_tables(limits.pool_total_tables.max(1));
        pool.max_memories_per_component(max_memories);
        pool.max_memories_per_module(max_memories);
        pool.max_tables_per_component(max_tables);
        pool.max_tables_per_module(max_tables);
        pool.max_core_instances_per_component(max_instances);
        pool.max_memory_size(limits.max_memory_bytes);
        pool.table_elements(limits.max_table_elements as usize);
        config.memory_reservation(limits.max_memory_bytes.max(64 * 1024) as u64);
        config.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    }

    let engine = Engine::new(&config)?;
    let mut linker_v1 = Linker::<WasmStoreState>::new(&engine);
    add_selective_wasi_to_linker_async(&mut linker_v1)?;
    Plugin::add_to_linker::<_, wasmtime::component::HasSelf<_>>(&mut linker_v1, |s| s)?;

    let mut linker_v2 = Linker::<WasmStoreState>::new(&engine);
    add_selective_wasi_to_linker_async(&mut linker_v2)?;
    v2::Plugin::add_to_linker::<_, wasmtime::component::HasSelf<_>>(&mut linker_v2, |s| s)?;

    let tick_epoch = Arc::new(AtomicU64::new(0));
    if let Some(interval) = limits.epoch_tick_interval {
        spawn_epoch_ticker(&engine, Arc::clone(&tick_epoch), interval);
    }
    Ok(BuiltEngineComponents {
        engine,
        linker_v1: Arc::new(linker_v1),
        linker_v2: Arc::new(linker_v2),
        tick_epoch,
        disk_cache,
        pending_disk_cache_warning,
    })
}

// ---------------------------------------------------------------------------
// Instance, Factory & Pool
// ---------------------------------------------------------------------------

pub(super) struct LivePluginInstance {
    pub(super) store: Store<WasmStoreState>,
    pub(super) bindings: VersionedPlugin,
    pub(super) limits: WasmResourceLimits,
    pub(super) tick_epoch: Arc<AtomicU64>,
    pub(super) deadline_tick: Arc<AtomicU64>,
    pub(super) disposed: bool,
}

impl LivePluginInstance {
    pub(super) fn arm_epoch_deadline(&mut self) {
        arm_store_epoch_deadline(
            &mut self.store,
            &self.tick_epoch,
            &self.deadline_tick,
            self.limits.epoch_deadline,
        );
    }
}

fn arm_store_epoch_deadline(
    store: &mut Store<WasmStoreState>,
    tick_epoch: &AtomicU64,
    deadline_tick: &AtomicU64,
    budget: Option<u64>,
) {
    let deadline = budget.map_or(u64::MAX, |ticks| {
        tick_epoch.load(Ordering::Acquire).saturating_add(ticks)
    });
    deadline_tick.store(deadline, Ordering::Release);
    store.set_epoch_deadline(1);
}

fn effective_fuel_async_yield_interval(limits: &WasmResourceLimits) -> Option<u64> {
    match limits.fuel_async_yield_interval {
        Some(0) => Some(1),
        Some(i) => Some(i),
        None if limits.epoch_tick_interval.is_none() => {
            Some(crate::limits::DEFAULT_FUEL_ASYNC_YIELD_INTERVAL)
        }
        None => None,
    }
}

fn configure_store(
    engine: &Engine,
    state: WasmStoreState,
    plugin_name: &str,
    limits: &WasmResourceLimits,
    tick_epoch: &Arc<AtomicU64>,
    aborted: Option<&Arc<AtomicBool>>,
) -> Result<(Store<WasmStoreState>, Arc<AtomicU64>), WasmHostError> {
    let mut store = Store::new(engine, state);
    store.limiter(|s| &mut s.limits);
    store
        .set_fuel(limits.effective_init_fuel().unwrap_or(u64::MAX))
        .map_err(|e| {
            contextualize_wasmtime_error(
                plugin_name,
                WasmLifecycleStage::Instantiate,
                None,
                limits,
                e,
                None,
            )
        })?;
    store
        .fuel_async_yield_interval(effective_fuel_async_yield_interval(limits))
        .map_err(|e| {
            contextualize_wasmtime_error(
                plugin_name,
                WasmLifecycleStage::Instantiate,
                None,
                limits,
                e,
                None,
            )
        })?;
    let deadline_tick = Arc::new(AtomicU64::new(u64::MAX));
    let tick_cb = Arc::clone(tick_epoch);
    let dead_cb = Arc::clone(&deadline_tick);
    let abort_cb = aborted.cloned();
    store.epoch_deadline_callback(move |_| {
        if abort_cb.as_ref().is_some_and(|a| a.load(Ordering::Acquire)) {
            return Ok(UpdateDeadline::Interrupt);
        }
        let d = dead_cb.load(Ordering::Acquire);
        if d != u64::MAX && tick_cb.load(Ordering::Acquire) >= d {
            return Ok(UpdateDeadline::Interrupt);
        }
        Ok(UpdateDeadline::Yield(1))
    });
    arm_store_epoch_deadline(
        &mut store,
        tick_epoch,
        &deadline_tick,
        limits.epoch_deadline,
    );
    Ok((store, deadline_tick))
}

async fn probe_guest_schema_on_instance(
    store: &mut Store<WasmStoreState>,
    instance: &Instance,
    abi_version: WasmPluginAbiVersion,
    plugin_name: &str,
    limits: &WasmResourceLimits,
) -> Result<Option<Arc<WasmConfigSchema>>, WasmHostError> {
    let schema_interface = match abi_version {
        WasmPluginAbiVersion::V0_1_0 => "cordis:plugin/config-schema@0.1.0",
        WasmPluginAbiVersion::V0_2_0 => "cordis:plugin/config-schema@0.2.0",
    };
    let Some(iface_idx) = instance.get_export_index(&mut *store, None, schema_interface) else {
        return Ok(None);
    };
    let Some(func_idx) = instance.get_export_index(&mut *store, Some(&iface_idx), "schema") else {
        return Ok(None);
    };
    match abi_version {
        WasmPluginAbiVersion::V0_1_0 => {
            let func = instance
                .get_typed_func::<(), (Result<Vec<u8>, String>,)>(&mut *store, func_idx)
                .map_err(|e| {
                    contextualize_wasmtime_error(
                        plugin_name,
                        WasmLifecycleStage::Init,
                        Some("config-schema.schema"),
                        limits,
                        e,
                        None,
                    )
                })?;
            let (guest_res,) = match func.call_async(&mut *store, ()).await {
                Ok(res) => {
                    store.data_mut().flush_stdio();
                    res
                }
                Err(e) => {
                    let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
                    return Err(contextualize_wasmtime_error(
                        plugin_name,
                        WasmLifecycleStage::Init,
                        Some("config-schema.schema"),
                        limits,
                        e,
                        ex,
                    ));
                }
            };
            let bytes = guest_res.map_err(|m| {
                WasmHostError::GuestError(m)
                    .with_context(WasmErrorContext::new(plugin_name, WasmLifecycleStage::Init))
            })?;
            if bytes.len() > limits.max_payload_bytes {
                return Err(WasmHostError::InvalidManifest(format!(
                    "guest config schema payload ({} bytes) exceeds max_payload_bytes ({})",
                    bytes.len(),
                    limits.max_payload_bytes
                )));
            }
            if bytes.is_empty() {
                return Ok(None);
            }
            let schema: WasmConfigSchema = decode_postcard(&bytes)?;
            schema.validate()?;
            Ok(Some(Arc::new(schema)))
        }
        WasmPluginAbiVersion::V0_2_0 => {
            type WitConfigSchema =
                v2::config_schema_bindings::exports::cordis::plugin::config_schema::ConfigSchema;
            let func = instance
                .get_typed_func::<(), (Result<Option<WitConfigSchema>, String>,)>(
                    &mut *store,
                    func_idx,
                )
                .map_err(|e| {
                    contextualize_wasmtime_error(
                        plugin_name,
                        WasmLifecycleStage::Init,
                        Some("config-schema.schema"),
                        limits,
                        e,
                        None,
                    )
                })?;
            let (guest_res,) = match func.call_async(&mut *store, ()).await {
                Ok(res) => {
                    store.data_mut().flush_stdio();
                    res
                }
                Err(e) => {
                    let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
                    return Err(contextualize_wasmtime_error(
                        plugin_name,
                        WasmLifecycleStage::Init,
                        Some("config-schema.schema"),
                        limits,
                        e,
                        ex,
                    ));
                }
            };
            let Some(wit_schema) = guest_res.map_err(|m| {
                WasmHostError::GuestError(m)
                    .with_context(WasmErrorContext::new(plugin_name, WasmLifecycleStage::Init))
            })?
            else {
                return Ok(None);
            };
            let estimated = estimate_wit_config_schema_bytes(&wit_schema);
            if estimated > limits.max_payload_bytes {
                return Err(WasmHostError::InvalidManifest(format!(
                    "guest config schema payload ({estimated} bytes) exceeds max_payload_bytes ({})",
                    limits.max_payload_bytes
                )));
            }
            let schema = from_wit_config_schema(wit_schema);
            schema.validate()?;
            Ok(Some(Arc::new(schema)))
        }
    }
}

pub(super) struct InstanceFactory {
    pub(super) engine: Engine,
    pub(super) plugin_pre: Arc<VersionedPluginPre>,
    pub(super) guest_schema: GuestSchemaCell,
    pub(super) manifest_schema: Option<Arc<WasmConfigSchema>>,
    pub(super) plugin_name: Arc<str>,
    pub(super) ctx: Context,
    pub(super) inject: Inject,
    pub(super) limits: WasmResourceLimits,
    pub(super) wasi_policy: WasmWasiPolicy,
    pub(super) fs_scope: Option<WasmFsScope>,
    pub(super) logger: Option<Arc<LoggerService>>,
    pub(super) capabilities: WasmCapabilitySet,
    pub(super) capability_source: CapabilitySource,
    pub(super) event_tx: mpsc::Sender<SharedWasmEvent>,
    pub(super) observer: Option<WasmPluginObserver>,
    pub(super) handle_slot: WasmPluginHandleSlot,
    pub(super) resources: Arc<PluginResourceRegistry>,
    pub(super) tick_epoch: Arc<AtomicU64>,
    pub(super) aborted: Arc<AtomicBool>,
    pub(super) config_bytes: Arc<[u8]>,
    pub(super) config_entries: Arc<[WasmConfigEntry]>,
}

impl InstanceFactory {
    fn validate_schema(
        &self,
        schema: &WasmConfigSchema,
        abi: WasmPluginAbiVersion,
    ) -> Result<(), WasmHostError> {
        match abi {
            WasmPluginAbiVersion::V0_1_0 => {
                schema.validate_postcard_config(&self.plugin_name, &self.config_bytes)
            }
            WasmPluginAbiVersion::V0_2_0 => {
                schema.validate_config_entries(&self.plugin_name, &self.config_entries)
            }
        }
    }

    pub(super) async fn instantiate_and_init(
        &self,
    ) -> Result<(LivePluginInstance, Vec<u8>), WasmHostError> {
        let abi = self.plugin_pre.abi_version();
        if let Some(schema) = self.manifest_schema.as_deref() {
            self.validate_schema(schema, abi)?;
        }
        let state = WasmStoreState::new_with_capabilities(
            Arc::clone(&self.plugin_name),
            self.ctx.clone(),
            self.inject.clone(),
            &self.limits,
            &self.wasi_policy,
            self.fs_scope.clone(),
            &self.capabilities,
            self.capability_source,
            self.event_tx.clone(),
            self.observer.clone(),
            Some(self.handle_slot.clone()),
            Arc::clone(&self.resources),
            self.observer.as_ref().map(WasmPluginObserver::drop_tracker),
            self.logger.clone(),
        );
        let (mut store, deadline_tick) = configure_store(
            &self.engine,
            state,
            &self.plugin_name,
            &self.limits,
            &self.tick_epoch,
            Some(&self.aborted),
        )?;
        let instance = match self
            .plugin_pre
            .instance_pre()
            .instantiate_async(&mut store)
            .await
        {
            Ok(i) => i,
            Err(e) => {
                let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
                return Err(contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Instantiate,
                    None,
                    &self.limits,
                    e,
                    ex,
                ));
            }
        };
        let guest_schema = if let Some(cached) = self.guest_schema.get() {
            cached.clone()
        } else {
            let probed = probe_guest_schema_on_instance(
                &mut store,
                &instance,
                abi,
                &self.plugin_name,
                &self.limits,
            )
            .await?;
            let _ = self.guest_schema.set(probed.clone());
            self.guest_schema.get().cloned().unwrap_or(probed)
        };
        if let Some(schema) = guest_schema.as_deref() {
            self.validate_schema(schema, abi)?;
        }

        let bindings = match self.plugin_pre.as_ref() {
            VersionedPluginPre::V0_1_0(_) => {
                Plugin::new(&mut store, &instance).map(VersionedPlugin::V0_1_0)
            }
            VersionedPluginPre::V0_2_0(_) => {
                v2::Plugin::new(&mut store, &instance).map(VersionedPlugin::V0_2_0)
            }
        }
        .map_err(|e| {
            let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
            contextualize_wasmtime_error(
                &self.plugin_name,
                WasmLifecycleStage::Instantiate,
                None,
                &self.limits,
                e,
                ex,
            )
        })?;

        let init_result = match &bindings {
            VersionedPlugin::V0_1_0(p) => {
                p.cordis_plugin_lifecycle()
                    .call_init(&mut store, &self.config_bytes)
                    .await
            }
            VersionedPlugin::V0_2_0(p) => {
                let wit_entries = to_wit_config_entries(&self.config_entries);
                p.cordis_plugin_lifecycle()
                    .call_init(&mut store, &wit_entries)
                    .await
            }
        };
        let init_output =
            match init_result {
                Ok(Ok(output)) => {
                    store.data_mut().flush_stdio();
                    output
                }
                Ok(Err(msg)) => {
                    store.data_mut().flush_stdio();
                    return Err(WasmHostError::GuestError(msg).with_context(
                        WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Init),
                    ));
                }
                Err(e) => {
                    let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
                    return Err(contextualize_wasmtime_error(
                        &self.plugin_name,
                        WasmLifecycleStage::Init,
                        None,
                        &self.limits,
                        e,
                        ex,
                    ));
                }
            };
        Ok((
            LivePluginInstance {
                store,
                bindings,
                limits: self.limits.clone(),
                tick_epoch: Arc::clone(&self.tick_epoch),
                deadline_tick,
                disposed: false,
            },
            init_output,
        ))
    }
}

pub(super) struct InstancePool {
    pub(super) max_instances: usize,
    pub(super) permits: Arc<Semaphore>,
    pub(super) idle: Mutex<Vec<LivePluginInstance>>,
    pub(super) disposed: AtomicBool,
    pub(super) resources: Arc<PluginResourceRegistry>,
    pub(super) factory: InstanceFactory,
}

impl InstancePool {
    pub(super) fn lock_idle(&self) -> MutexGuard<'_, Vec<LivePluginInstance>> {
        self.idle.lock().unwrap_or_else(|p| p.into_inner())
    }
}

async fn dispatch_shared_event(
    handle: &WasmPluginHandle,
    envelope: &SharedWasmEvent,
) -> Result<Vec<u8>, WasmHostError> {
    if let Some(fs_event) = &envelope.fs_watch_event {
        handle
            .call_fs_watch(&envelope.event_name, fs_event)
            .await
            .map(|()| Vec::new())
    } else {
        handle
            .call_event_with_hops(&envelope.event_name, &envelope.payload, envelope.hops)
            .await
    }
}

fn handle_delivery_err(
    handle_alive: bool,
    observer: &Option<WasmPluginObserver>,
    ctx: &Context,
    err: &WasmHostError,
) -> bool {
    if !handle_alive {
        return false;
    }
    if let Some(obs) = observer {
        obs.record_error(err);
    }
    report_delivery_error(ctx, err);
    true
}

// ---------------------------------------------------------------------------
// WasmPluginLoader
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct WasmPluginLoader {
    pub(super) engine: Engine,
    pub(super) linker_v1: Arc<Linker<WasmStoreState>>,
    pub(super) linker_v2: Arc<Linker<WasmStoreState>>,
    pub(super) limits: WasmResourceLimits,
    pub(super) wasi_policy: WasmWasiPolicy,
    pub(super) fs_scope: Option<WasmFsScope>,
    pub(super) logger: Option<Arc<LoggerService>>,
    pub(super) module_root: Option<PathBuf>,
    pub(super) canonical_module_root: Arc<OnceLock<PathBuf>>,
    pub(super) capabilities: WasmCapabilitySet,
    pub(super) signature_verifier: Option<WasmSignatureVerifier>,
    pub(super) trust_policy: WasmTrustPolicy,
    pub(super) trust_store: Arc<WasmTrustStore>,
    pub(super) ledger: Arc<Mutex<IntegrityLedger>>,
    pub(super) component_cache: Arc<Mutex<ComponentLruCache>>,
    pub(super) in_flight: InFlightCompileMap,
    pub(super) tick_epoch: Arc<AtomicU64>,
    pub(super) compile_count: Arc<AtomicU64>,
    pub(super) disk_cache: Option<Cache>,
    pub(super) pending_disk_cache_warning: Arc<Mutex<Option<PendingDiskCacheWarning>>>,
}

fn clamp_wasi_with_limits(
    policy: &WasmWasiPolicy,
    ceiling: &WasmWasiPolicy,
    limits: &WasmResourceLimits,
) -> WasmWasiPolicy {
    policy.clamp_to(
        ceiling,
        limits.wasi_allow_stdout,
        limits.wasi_allow_stderr,
        limits.wasi_allow_env,
        limits.wasi_allow_args,
        limits.wasi_allow_wall_clock,
        limits.wasi_allow_monotonic_clock,
        limits.max_wasi_env_entries,
        limits.max_wasi_args,
        limits.effective_max_stdio_line_bytes(),
        limits.effective_max_stdio_buffer_bytes(),
    )
}

impl WasmPluginLoader {
    pub fn new(limits: WasmResourceLimits) -> Result<Self, WasmHostError> {
        Self::build_with_logger(limits, None)
    }
    pub fn new_with_logger(
        limits: WasmResourceLimits,
        logger: Arc<LoggerService>,
    ) -> Result<Self, WasmHostError> {
        Self::build_with_logger(limits, Some(logger))
    }
    pub fn with_defaults() -> Result<Self, WasmHostError> {
        Self::new(WasmResourceLimits::default())
    }
    pub fn with_profile(profile: WasmResourceProfile) -> Result<Self, WasmHostError> {
        Self::new(WasmResourceLimits::from_profile(profile))
    }

    fn build_with_logger(
        limits: WasmResourceLimits,
        logger: Option<Arc<LoggerService>>,
    ) -> Result<Self, WasmHostError> {
        let built = build_engine_components(&limits, logger.as_deref())?;
        let default_wasi = WasmWasiPolicy::bounded_logger();
        let wasi_policy = clamp_wasi_with_limits(&default_wasi, &default_wasi, &limits);
        let cache_capacity = limits.max_cached_components;
        Ok(Self {
            engine: built.engine,
            linker_v1: built.linker_v1,
            linker_v2: built.linker_v2,
            limits,
            wasi_policy,
            fs_scope: None,
            logger,
            module_root: None,
            canonical_module_root: Arc::new(OnceLock::new()),
            capabilities: WasmCapabilitySet::deny_all(),
            signature_verifier: None,
            trust_policy: WasmTrustPolicy::Strict,
            trust_store: Arc::new(WasmTrustStore::new()),
            ledger: Arc::new(Mutex::new(IntegrityLedger::new())),
            component_cache: Arc::new(Mutex::new(ComponentLruCache::new(cache_capacity))),
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            tick_epoch: built.tick_epoch,
            compile_count: Arc::new(AtomicU64::new(0)),
            disk_cache: built.disk_cache,
            pending_disk_cache_warning: Arc::new(Mutex::new(built.pending_disk_cache_warning)),
        })
    }

    fn rebuild_engine(&mut self) -> Result<(), WasmHostError> {
        let built = build_engine_components(&self.limits, self.logger.as_deref())?;
        self.engine = built.engine;
        self.linker_v1 = built.linker_v1;
        self.linker_v2 = built.linker_v2;
        self.tick_epoch = built.tick_epoch;
        self.disk_cache = built.disk_cache;
        self.component_cache = Arc::new(Mutex::new(ComponentLruCache::new(
            self.limits.max_cached_components,
        )));
        self.in_flight = Arc::new(Mutex::new(HashMap::new()));
        self.pending_disk_cache_warning = Arc::new(Mutex::new(built.pending_disk_cache_warning));
        Ok(())
    }

    pub fn with_disk_cache(mut self, config: WasmDiskCacheConfig) -> Result<Self, WasmHostError> {
        self.limits.disk_cache = Some(config);
        self.rebuild_engine()?;
        Ok(self)
    }
    pub fn with_disk_cache_dir(self, directory: impl Into<PathBuf>) -> Result<Self, WasmHostError> {
        let mut config = self.limits.disk_cache.clone().unwrap_or_default();
        config.enabled = true;
        config.directory = Some(directory.into());
        self.with_disk_cache(config)
    }
    pub fn without_disk_cache(mut self) -> Result<Self, WasmHostError> {
        self.limits.disk_cache = None;
        self.rebuild_engine()?;
        Ok(self)
    }
    pub fn disk_cache_config(&self) -> Option<&WasmDiskCacheConfig> {
        self.limits.disk_cache.as_ref()
    }
    pub fn is_disk_cache_active(&self) -> bool {
        self.disk_cache.is_some()
    }
    pub fn disk_cache_dir(&self) -> Option<&Path> {
        self.disk_cache.as_ref().map(|c| c.directory().as_path())
    }
    pub fn disk_cache_hits(&self) -> usize {
        self.disk_cache.as_ref().map_or(0, Cache::cache_hits)
    }
    pub fn disk_cache_misses(&self) -> usize {
        self.disk_cache.as_ref().map_or(0, Cache::cache_misses)
    }

    pub fn with_trust_policy(mut self, policy: WasmTrustPolicy) -> Self {
        self.trust_policy = policy;
        self
    }
    pub fn with_trust_store(mut self, store: WasmTrustStore) -> Self {
        self.trust_store = Arc::new(store);
        self
    }
    pub fn with_trusted_key(mut self, public_key: MlDsa65PublicKey) -> Self {
        let mut store = (*self.trust_store).clone();
        store.insert(public_key);
        self.trust_store = Arc::new(store);
        self
    }
    pub fn trust_policy(&self) -> WasmTrustPolicy {
        self.trust_policy
    }
    pub fn trust_store(&self) -> &WasmTrustStore {
        &self.trust_store
    }

    #[doc(hidden)]
    pub fn compile_count(&self) -> u64 {
        self.compile_count.load(Ordering::Acquire)
    }
    #[doc(hidden)]
    pub fn in_flight_len(&self) -> usize {
        self.lock_in_flight().len()
    }
    #[doc(hidden)]
    pub fn canonical_module_root(&self) -> &Arc<OnceLock<PathBuf>> {
        &self.canonical_module_root
    }
    #[doc(hidden)]
    pub fn insert_in_flight_guard(&self, digest: Blake3Hash) -> InFlightCompileGuard {
        let (tx, _rx) = tokio::sync::watch::channel(None);
        self.lock_in_flight().insert(digest, tx.clone());
        InFlightCompileGuard {
            map: Arc::clone(&self.in_flight),
            digest,
            tx,
            active: true,
        }
    }

    pub fn ledger_snapshot(&self) -> IntegrityLedger {
        self.ledger
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    pub fn ledger_head(&self) -> Blake3Hash {
        self.ledger.lock().unwrap_or_else(|p| p.into_inner()).head()
    }
    pub fn ledger_len(&self) -> usize {
        self.ledger.lock().unwrap_or_else(|p| p.into_inner()).len()
    }
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        self.ledger
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .verify()
    }

    pub(super) fn record_ledger_event(
        &self,
        kind: &str,
        plugin_name: &str,
        digest: Blake3Hash,
        signer_key_id: Option<Blake3Hash>,
    ) {
        record_wasm_ledger_event(&self.ledger, kind, plugin_name, digest, signer_key_id);
    }

    pub fn with_fs_scope(mut self, fs_scope: WasmFsScope) -> Self {
        self.fs_scope = Some(fs_scope);
        self
    }
    pub fn fs_scope(&self) -> Option<&WasmFsScope> {
        self.fs_scope.as_ref()
    }
    pub fn with_logger(mut self, logger: Arc<LoggerService>) -> Self {
        if let Some((dir, err_msg)) = self
            .pending_disk_cache_warning
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            log_disk_cache_fallback_warning(&logger, dir.as_deref(), &err_msg);
        }
        self.logger = Some(logger);
        self
    }
    pub fn logger(&self) -> Option<&Arc<LoggerService>> {
        self.logger.as_ref()
    }

    pub fn with_wasi_policy(mut self, policy: WasmWasiPolicy) -> Self {
        self.wasi_policy = clamp_wasi_with_limits(&policy, &policy, &self.limits);
        self
    }
    pub fn wasi_policy(&self) -> &WasmWasiPolicy {
        &self.wasi_policy
    }

    pub fn with_module_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.module_root = Some(root.into());
        self.canonical_module_root = Arc::new(OnceLock::new());
        self
    }
    pub fn module_root(&self) -> Option<&Path> {
        self.module_root.as_deref()
    }

    pub fn with_allowed_events<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        topics: I,
    ) -> Self {
        self.capabilities = self.capabilities.with_allowed_events(topics);
        self
    }
    pub fn with_allowed_outbound_hosts<I: IntoIterator<Item = S>, S: AsRef<str>>(
        mut self,
        hosts: I,
    ) -> Result<Self, WasmHostError> {
        self.capabilities = self.capabilities.with_allowed_outbound_hosts(hosts)?;
        Ok(self)
    }
    pub fn with_allowed_env<I: IntoIterator<Item = S>, S: Into<String>>(mut self, keys: I) -> Self {
        self.capabilities = self.capabilities.with_allowed_env(keys);
        self
    }
    pub fn with_allowed_kv_stores<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        stores: I,
    ) -> Self {
        self.capabilities = self.capabilities.with_allowed_kv_stores(stores);
        self
    }
    pub fn with_allowed_variables<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        keys: I,
    ) -> Self {
        self.capabilities = self.capabilities.with_allowed_variables(keys);
        self
    }
    pub fn capabilities(&self) -> &WasmCapabilitySet {
        &self.capabilities
    }
    pub fn with_signature_verifier(mut self, verifier: WasmSignatureVerifier) -> Self {
        self.signature_verifier = Some(verifier);
        self
    }

    pub fn resolve_manifest_limits(
        &self,
        manifest: &WasmPluginManifest,
    ) -> Result<WasmResourceLimits, WasmHostError> {
        self.limits
            .apply_manifest_profile_and_limits(manifest.profile, manifest.limits.as_ref())
    }

    pub fn resolve_manifest_wasi_policy(
        &self,
        manifest: &WasmPluginManifest,
    ) -> Result<WasmWasiPolicy, WasmHostError> {
        let limits = self.resolve_manifest_limits(manifest)?;
        self.resolve_manifest_wasi_policy_with_limits(manifest, &limits)
    }

    fn resolve_manifest_wasi_policy_with_limits(
        &self,
        manifest: &WasmPluginManifest,
        limits: &WasmResourceLimits,
    ) -> Result<WasmWasiPolicy, WasmHostError> {
        let requested = match &manifest.wasi {
            Some(p) => {
                p.validate()?;
                p
            }
            None => &self.wasi_policy,
        };
        Ok(clamp_wasi_with_limits(requested, &self.wasi_policy, limits))
    }

    pub fn resolve_manifest_fs_scope(
        &self,
        manifest: &WasmPluginManifest,
    ) -> Result<Option<WasmFsScope>, WasmHostError> {
        match &manifest.fs_root {
            Some(sub_root) => {
                let base = self.fs_scope.as_ref().ok_or_else(|| {
                    WasmHostError::CapabilityDenied(format!("manifest for plugin {:?} requests fs_root {sub_root:?} but loader has no workspace WasmFsScope", manifest.name))
                })?;
                Ok(Some(base.sub_scope(sub_root)?))
            }
            None => Ok(self.fs_scope.clone()),
        }
    }

    pub fn verify_manifest_integrity(
        &self,
        manifest: &WasmPluginManifest,
        wasm_bytes: &[u8],
    ) -> Result<(), WasmHostError> {
        verify_manifest_integrity_with_digest(
            manifest,
            wasm_bytes,
            self.signature_verifier.as_ref(),
            self.trust_store.as_ref(),
            self.ledger.as_ref(),
        )
        .map(|_| ())
    }

    pub fn cached_component_count(&self) -> usize {
        self.lock_cache().len()
    }
    pub fn evict_cached_component(&self, bytes: &[u8]) -> bool {
        self.lock_cache().remove(&blake3_hash(bytes))
    }
    pub fn clear_component_cache(&self) {
        self.lock_cache().clear();
    }
    pub(super) fn lock_cache(&self) -> MutexGuard<'_, ComponentLruCache> {
        self.component_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }
    pub(super) fn lock_in_flight(
        &self,
    ) -> MutexGuard<'_, HashMap<Blake3Hash, InFlightCompileSender>> {
        self.in_flight.lock().unwrap_or_else(|p| p.into_inner())
    }
    pub fn engine(&self) -> &Engine {
        &self.engine
    }
    pub fn limits(&self) -> &WasmResourceLimits {
        &self.limits
    }
    pub fn increment_epoch(&self) {
        self.tick_epoch.fetch_add(1, Ordering::Release);
        self.engine.increment_epoch();
    }

    // -----------------------------------------------------------------------
    // Lifecycle, Schema Inspection & Hot Reload
    // -----------------------------------------------------------------------

    pub async fn inspect_guest_schema(
        &self,
        compiled: &CompiledWasmPlugin,
    ) -> Result<Option<WasmConfigSchema>, WasmHostError> {
        if let Some(cached) = compiled.guest_schema.get() {
            return Ok(cached.as_deref().cloned());
        }
        let (event_tx, _event_rx) = mpsc::channel(1);
        let schema_ctx = Context::new();
        let schema_resources =
            PluginResourceRegistry::new(&schema_ctx, self.limits.max_subscriptions);
        let state = WasmStoreState::new_with_capabilities(
            Arc::from(compiled.name()),
            schema_ctx,
            Inject::default(),
            &self.limits,
            &WasmWasiPolicy::default(),
            None,
            &WasmCapabilitySet::deny_all(),
            CapabilitySource::Loader,
            event_tx,
            None,
            None,
            schema_resources,
            None,
            self.logger.clone(),
        );
        let (mut store, _) = configure_store(
            &self.engine,
            state,
            compiled.name(),
            &self.limits,
            &self.tick_epoch,
            None,
        )?;
        let instance = match compiled
            .plugin_pre
            .instance_pre()
            .instantiate_async(&mut store)
            .await
        {
            Ok(i) => i,
            Err(e) => {
                let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
                return Err(contextualize_wasmtime_error(
                    compiled.name(),
                    WasmLifecycleStage::Instantiate,
                    None,
                    &self.limits,
                    e,
                    ex,
                ));
            }
        };
        let probed = probe_guest_schema_on_instance(
            &mut store,
            &instance,
            compiled.abi_version(),
            compiled.name(),
            &self.limits,
        )
        .await?;
        let _ = compiled.guest_schema.set(probed.clone());
        Ok(probed.as_deref().cloned())
    }

    pub fn into_component(&self, compiled: CompiledWasmPlugin, inject: Inject) -> Component {
        self.into_component_with_observer(compiled, inject, None)
    }

    pub fn into_component_with_observer(
        &self,
        compiled: CompiledWasmPlugin,
        inject: Inject,
        observer: Option<WasmPluginObserver>,
    ) -> Component {
        self.build_component(
            compiled,
            inject,
            self.limits.clone(),
            self.wasi_policy.clone(),
            self.fs_scope.clone(),
            self.capabilities.clone(),
            CapabilitySource::Loader,
            None,
            observer,
        )
    }

    pub fn into_component_with_manifest(
        &self,
        mut compiled: CompiledWasmPlugin,
        manifest: &WasmPluginManifest,
        observer: Option<WasmPluginObserver>,
    ) -> Result<Component, WasmHostError> {
        manifest.validate()?;
        let limits = self.resolve_manifest_limits(manifest)?;
        let wasi_policy = self.resolve_manifest_wasi_policy_with_limits(manifest, &limits)?;
        let fs_scope = self.resolve_manifest_fs_scope(manifest)?;
        let capabilities = WasmCapabilitySet::from_manifest(manifest)?;
        let manifest_schema = manifest.config_schema.clone().map(Arc::new);
        let inject = manifest.to_inject();
        if !manifest.name.trim().is_empty() {
            compiled.name = manifest.name.clone();
        }
        Ok(self.build_component(
            compiled,
            inject,
            limits,
            wasi_policy,
            fs_scope,
            capabilities,
            CapabilitySource::Manifest,
            manifest_schema,
            observer,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_component(
        &self,
        compiled: CompiledWasmPlugin,
        inject: Inject,
        limits: WasmResourceLimits,
        wasi_policy: WasmWasiPolicy,
        fs_scope: Option<WasmFsScope>,
        capabilities: WasmCapabilitySet,
        capability_source: CapabilitySource,
        manifest_schema: Option<Arc<WasmConfigSchema>>,
        observer: Option<WasmPluginObserver>,
    ) -> Component {
        let engine = self.engine.clone();
        let logger = self.logger.clone();
        let tick_epoch = Arc::clone(&self.tick_epoch);
        let ledger = Arc::clone(&self.ledger);
        let plugin_name: Arc<str> = Arc::from(compiled.name.as_str());
        let component_name = compiled.name;
        let plugin_digest = compiled.digest;
        let plugin_signer_key_id = compiled.signer_key_id;
        let plugin_pre = compiled.plugin_pre;
        let guest_schema = compiled.guest_schema;
        let inject_for_exec = inject.clone();

        Component::from_executor(Arc::new(move |ctx, raw_config| {
            let engine = engine.clone();
            let logger = logger.clone();
            let limits = limits.clone();
            let wasi_policy = wasi_policy.clone();
            let fs_scope = fs_scope.clone();
            let capabilities = capabilities.clone();
            let tick_epoch = Arc::clone(&tick_epoch);
            let ledger = Arc::clone(&ledger);
            let plugin_name = Arc::clone(&plugin_name);
            let plugin_pre = Arc::clone(&plugin_pre);
            let guest_schema = Arc::clone(&guest_schema);
            let manifest_schema = manifest_schema.clone();
            let inject_for_exec = inject_for_exec.clone();
            let observer = observer.clone();

            Box::pin(async move {
                let (config_bytes, config_entries): (Arc<[u8]>, Arc<[WasmConfigEntry]>) =
                    match plugin_pre.abi_version() {
                        WasmPluginAbiVersion::V0_1_0 => (
                            Arc::from(extract_postcard_config(&raw_config)?),
                            Arc::from([]),
                        ),
                        WasmPluginAbiVersion::V0_2_0 => (
                            Arc::from([]),
                            Arc::from(extract_typed_config(&raw_config, limits.max_payload_bytes)?),
                        ),
                    };
                let (event_tx, mut event_rx) = mpsc::channel(limits.event_queue_capacity.max(1));
                let aborted = Arc::new(AtomicBool::new(false));
                let engine_for_abort = engine.clone();
                let aborted_for_signal = Arc::clone(&aborted);
                ctx.fiber().signal().on_abort(move || {
                    aborted_for_signal.store(true, Ordering::Release);
                    engine_for_abort.increment_epoch();
                });

                let handle_slot = WasmPluginHandleSlot::new();
                let resources = PluginResourceRegistry::new(&ctx, limits.max_subscriptions);
                let factory = InstanceFactory {
                    engine,
                    plugin_pre,
                    guest_schema,
                    manifest_schema,
                    plugin_name: Arc::clone(&plugin_name),
                    ctx: ctx.clone(),
                    inject: inject_for_exec,
                    limits: limits.clone(),
                    wasi_policy,
                    fs_scope,
                    logger,
                    capabilities,
                    capability_source,
                    event_tx,
                    observer: observer.clone(),
                    handle_slot: handle_slot.clone(),
                    resources: Arc::clone(&resources),
                    tick_epoch,
                    aborted,
                    config_bytes,
                    config_entries,
                };

                let (initial_instance, init_output) = factory.instantiate_and_init().await?;
                let max_instances = limits.max_concurrent_instances.max(1);
                let mut idle = Vec::with_capacity(max_instances);
                idle.push(initial_instance);
                let pool = Arc::new(InstancePool {
                    max_instances,
                    permits: Arc::new(Semaphore::new(max_instances)),
                    idle: Mutex::new(idle),
                    disposed: AtomicBool::new(false),
                    resources,
                    factory,
                });
                let handle = WasmPluginHandle {
                    plugin_name: Arc::clone(&plugin_name),
                    init_output: Arc::from(init_output),
                    pool: Arc::clone(&pool),
                };
                handle_slot.set(handle.clone());
                if let Some(obs) = &observer {
                    obs.record_handle(handle.clone());
                }
                record_wasm_ledger_event(
                    &ledger,
                    if plugin_signer_key_id.is_some() {
                        "wasm.load"
                    } else {
                        "wasm.load.unsigned"
                    },
                    &plugin_name,
                    plugin_digest,
                    plugin_signer_key_id,
                );

                let delivery_handle = handle.clone();
                let delivery_ctx = ctx.clone();
                let delivery_observer = observer.clone();
                let delivery_task = tokio::spawn(async move {
                    if max_instances == 1 {
                        while let Some(envelope) = event_rx.recv().await {
                            if !delivery_handle.is_alive().await {
                                break;
                            }
                            if let Err(err) =
                                dispatch_shared_event(&delivery_handle, &envelope).await
                                && !handle_delivery_err(
                                    delivery_handle.is_alive().await,
                                    &delivery_observer,
                                    &delivery_ctx,
                                    &err,
                                )
                            {
                                break;
                            }
                        }
                        return;
                    }
                    enum Step {
                        Event(Option<SharedWasmEvent>),
                        Done(Result<Result<Vec<u8>, WasmHostError>, tokio::task::JoinError>),
                    }
                    let mut in_flight: tokio::task::JoinSet<Result<Vec<u8>, WasmHostError>> =
                        tokio::task::JoinSet::new();
                    let mut rx_closed = false;
                    loop {
                        if !delivery_handle.is_alive().await {
                            break;
                        }
                        if rx_closed || in_flight.len() >= max_instances {
                            let Some(res) = in_flight.join_next().await else {
                                break;
                            };
                            if let Ok(Err(err)) = res
                                && !handle_delivery_err(
                                    delivery_handle.is_alive().await,
                                    &delivery_observer,
                                    &delivery_ctx,
                                    &err,
                                )
                            {
                                break;
                            }
                            continue;
                        }
                        let step = std::future::poll_fn(|cx| {
                            if !in_flight.is_empty()
                                && let std::task::Poll::Ready(Some(res)) =
                                    in_flight.poll_join_next(cx)
                            {
                                return std::task::Poll::Ready(Step::Done(res));
                            }
                            match event_rx.poll_recv(cx) {
                                std::task::Poll::Ready(ev) => {
                                    std::task::Poll::Ready(Step::Event(ev))
                                }
                                std::task::Poll::Pending => std::task::Poll::Pending,
                            }
                        })
                        .await;
                        match step {
                            Step::Event(Some(envelope)) => {
                                if !delivery_handle.is_alive().await {
                                    break;
                                }
                                let h = delivery_handle.clone();
                                in_flight.spawn(async move {
                                    dispatch_shared_event(&h, &envelope).await
                                });
                            }
                            Step::Event(None) => rx_closed = true,
                            Step::Done(Ok(Err(err))) => {
                                if !handle_delivery_err(
                                    delivery_handle.is_alive().await,
                                    &delivery_observer,
                                    &delivery_ctx,
                                    &err,
                                ) {
                                    break;
                                }
                            }
                            Step::Done(_) => {}
                        }
                    }
                });

                let dispose_plugin_name = Arc::clone(&plugin_name);
                let dispose_handle_slot = handle_slot.clone();
                let dispose_ledger = Arc::clone(&ledger);
                Ok(EffectOutput::async_disposer(move || {
                    let dispose_plugin_name = Arc::clone(&dispose_plugin_name);
                    let dispose_handle_slot = dispose_handle_slot.clone();
                    let dispose_ledger = Arc::clone(&dispose_ledger);
                    let pool = Arc::clone(&pool);
                    Box::pin(async move {
                        pool.disposed.store(true, Ordering::Release);
                        dispose_handle_slot.clear();
                        pool.resources.close();
                        delivery_task.abort();
                        let _ = delivery_task.await;

                        let max_permits = u32::try_from(pool.max_instances).unwrap_or(u32::MAX);
                        let drained_permits = pool.permits.acquire_many(max_permits).await.ok();
                        pool.permits.close();
                        drop(drained_permits);

                        let instances = std::mem::take(&mut *pool.lock_idle());
                        pool.factory.aborted.store(false, Ordering::Release);

                        let dispose_futures = instances.into_iter().map(|mut live| {
                            let name = Arc::clone(&dispose_plugin_name);
                            async move {
                                let mut err_out = None;
                                if !live.disposed {
                                    live.disposed = true;
                                    if let Err(e) = live
                                        .store
                                        .set_fuel(live.limits.dispose_fuel.unwrap_or(u64::MAX))
                                    {
                                        err_out = Some(contextualize_wasmtime_error(
                                            &name,
                                            WasmLifecycleStage::Dispose,
                                            None,
                                            &live.limits,
                                            e,
                                            None,
                                        ));
                                    } else {
                                        live.arm_epoch_deadline();
                                        let res = match &live.bindings {
                                            VersionedPlugin::V0_1_0(p) => {
                                                p.cordis_plugin_lifecycle()
                                                    .call_dispose(&mut live.store)
                                                    .await
                                            }
                                            VersionedPlugin::V0_2_0(p) => {
                                                p.cordis_plugin_lifecycle()
                                                    .call_dispose(&mut live.store)
                                                    .await
                                            }
                                        };
                                        match res {
                                            Ok(Ok(())) => live.store.data_mut().flush_stdio(),
                                            Ok(Err(msg)) => {
                                                live.store.data_mut().flush_stdio();
                                                err_out = Some(
                                                    WasmHostError::GuestError(msg).with_context(
                                                        WasmErrorContext::new(
                                                            &*name,
                                                            WasmLifecycleStage::Dispose,
                                                        ),
                                                    ),
                                                );
                                            }
                                            Err(e) => {
                                                let ex = live
                                                    .store
                                                    .data_mut()
                                                    .flush_stdio_and_take_stderr_excerpt();
                                                err_out = Some(contextualize_wasmtime_error(
                                                    &name,
                                                    WasmLifecycleStage::Dispose,
                                                    None,
                                                    &live.limits,
                                                    e,
                                                    ex,
                                                ));
                                            }
                                        }
                                    }
                                }
                                drop(live);
                                err_out
                            }
                        });

                        let dispose_err =
                            join_all(dispose_futures).await.into_iter().flatten().next();
                        pool.resources.drain_all();
                        record_wasm_ledger_event(
                            &dispose_ledger,
                            "wasm.unload",
                            &dispose_plugin_name,
                            plugin_digest,
                            plugin_signer_key_id,
                        );
                        if let Some(err) = dispose_err {
                            return Err(CoreError::from(err));
                        }
                        Ok(())
                    })
                }))
            })
        }))
        .with_name(component_name)
        .with_inject(inject)
    }

    fn reload_ledger_kind(signer_key_id: Option<Blake3Hash>) -> &'static str {
        if signer_key_id.is_some() {
            "wasm.reload"
        } else {
            "wasm.reload.unsigned"
        }
    }

    pub fn reload(
        &self,
        registry: &ComponentRegistry,
        old_component: &Component,
        new_compiled: CompiledWasmPlugin,
        new_inject: Inject,
        observer: Option<WasmPluginObserver>,
    ) -> (Component, Vec<Fiber>) {
        let (name, digest, signer) = (
            new_compiled.name.clone(),
            new_compiled.digest,
            new_compiled.signer_key_id,
        );
        let new_component = self.into_component_with_observer(new_compiled, new_inject, observer);
        let fibers = registry.replace(old_component, new_component.clone());
        self.record_ledger_event(Self::reload_ledger_kind(signer), &name, digest, signer);
        (new_component, fibers)
    }

    pub fn try_reload(
        &self,
        registry: &ComponentRegistry,
        old_component: &Component,
        new_compiled: CompiledWasmPlugin,
        new_inject: Inject,
        observer: Option<WasmPluginObserver>,
    ) -> Result<(Component, Vec<Fiber>), WasmHostError> {
        let (name, digest, signer) = (
            new_compiled.name.clone(),
            new_compiled.digest,
            new_compiled.signer_key_id,
        );
        let new_component = self.into_component_with_observer(new_compiled, new_inject, observer);
        let fibers = registry.try_replace(old_component, new_component.clone())?;
        self.record_ledger_event(Self::reload_ledger_kind(signer), &name, digest, signer);
        Ok((new_component, fibers))
    }

    pub fn reload_batch<
        I: IntoIterator<
            Item = (
                Component,
                CompiledWasmPlugin,
                Inject,
                Option<WasmPluginObserver>,
            ),
        >,
    >(
        &self,
        registry: &ComponentRegistry,
        replacements: I,
    ) -> Result<(Vec<Component>, Vec<Fiber>), WasmHostError> {
        let mut pairs = Vec::new();
        let mut new_components = Vec::new();
        let mut entries = Vec::new();
        for (old, compiled, inject, obs) in replacements {
            entries.push((
                compiled.name.clone(),
                compiled.digest,
                compiled.signer_key_id,
            ));
            let c = self.into_component_with_observer(compiled, inject, obs);
            new_components.push(c.clone());
            pairs.push((old, c));
        }
        let fibers = registry.try_replace_batch(pairs)?;
        for (name, digest, signer) in entries {
            self.record_ledger_event(Self::reload_ledger_kind(signer), &name, digest, signer);
        }
        Ok((new_components, fibers))
    }

    pub fn reload_with_manifest(
        &self,
        registry: &ComponentRegistry,
        old_component: &Component,
        new_compiled: CompiledWasmPlugin,
        manifest: &WasmPluginManifest,
        observer: Option<WasmPluginObserver>,
    ) -> Result<(Component, Vec<Fiber>), WasmHostError> {
        let name = if manifest.name.trim().is_empty() {
            new_compiled.name.clone()
        } else {
            manifest.name.clone()
        };
        let (digest, signer) = (new_compiled.digest, new_compiled.signer_key_id);
        let new_component = self.into_component_with_manifest(new_compiled, manifest, observer)?;
        let fibers = registry.try_replace(old_component, new_component.clone())?;
        self.record_ledger_event(Self::reload_ledger_kind(signer), &name, digest, signer);
        Ok((new_component, fibers))
    }
}

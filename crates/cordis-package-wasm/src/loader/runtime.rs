use super::cache::{ComponentLruCache, InFlightCompileMap, InFlightCompileSender};
use super::helpers::{
    WasmSignatureVerifier, record_wasm_ledger_event, spawn_epoch_ticker,
    verify_manifest_integrity_with_digest,
};
use crate::error::WasmHostError;
use crate::host::{Plugin, WasmCapabilitySet, WasmFsScope, WasmStoreState, v2};
use crate::limits::{WasmDiskCacheConfig, WasmResourceLimits, WasmResourceProfile};
use crate::manifest::{WasmPluginManifest, WasmWasiPolicy};
use crate::signature::{WasmTrustPolicy, WasmTrustStore};
use cordis_core::{Blake3Hash, IntegrityError, IntegrityLedger, MlDsa65PublicKey, blake3_hash};
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use wasmtime::component::Linker;
use wasmtime::{
    Cache, CacheConfig, Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig,
};

/// Links the curated WASI Preview 2 interface subset supported by Cordis plugins:
/// - `wasi:io/{error,poll,streams}`
/// - `wasi:clocks/{wall-clock,monotonic-clock}`
/// - `wasi:random/{random,insecure,insecure-seed}`
/// - `wasi:cli/{stdin,stdout,stderr,environment,exit,terminal-*}`
///
/// Deliberately excludes `wasi:filesystem/*` and `wasi:sockets/*` because Cordis mediates
/// filesystem and network capabilities exclusively through `cordis-fs` and `cordis-http`.
fn add_selective_wasi_to_linker_async(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
    use wasmtime_wasi::cli::{WasiCli, WasiCliView};
    use wasmtime_wasi::p2::bindings::{cli, random};
    use wasmtime_wasi::random::{WasiRandom, WasiRandomView};

    // Links wasi:io/{error,poll,streams}, wasi:clocks/{wall-clock,monotonic-clock},
    // wasi:random/random, and wasi:cli/{stdin,stdout,stderr}.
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
        vec![LogValue::String(format!(
            "failed to initialize Wasmtime persistent disk cache; falling back to memory-only caching: {error}"
        ))],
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
        let normalized: PathBuf = dir.components().collect();
        return Ok(normalized);
    }

    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|home| PathBuf::from(home).join("Library/Caches/wasmtime"))
            .ok_or_else(|| {
                wasmtime::Error::msg(
                    "cannot determine default Wasmtime disk cache directory: HOME is not set",
                )
            })
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            let xdg_path = PathBuf::from(xdg);
            if xdg_path.is_absolute() {
                return Ok(xdg_path.join("wasmtime"));
            }
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|home| PathBuf::from(home).join(".cache").join("wasmtime"))
            .ok_or_else(|| {
                wasmtime::Error::msg(
                    "cannot determine default Wasmtime disk cache directory: neither XDG_CACHE_HOME nor HOME is set",
                )
            })
    }

    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(|local| PathBuf::from(local).join("wasmtime"))
            .ok_or_else(|| {
                wasmtime::Error::msg(
                    "cannot determine default Wasmtime disk cache directory: LOCALAPPDATA is not set",
                )
            })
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
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir).map_err(|create_err| {
                wasmtime::Error::msg(format!(
                    "failed to create Wasmtime disk cache directory {}: {create_err}",
                    dir.display()
                ))
            })?;
            std::fs::symlink_metadata(dir).map_err(|meta_err| {
                wasmtime::Error::msg(format!(
                    "failed to inspect Wasmtime disk cache directory {}: {meta_err}",
                    dir.display()
                ))
            })?
        }
        Err(err) => {
            return Err(wasmtime::Error::msg(format!(
                "failed to inspect Wasmtime disk cache directory {}: {err}",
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
        let mode = dir_meta.mode();
        if mode & 0o022 != 0 {
            return Err(wasmtime::Error::msg(format!(
                "refusing to use group- or world-writable Wasmtime disk cache directory {} (mode {:04o})",
                dir.display(),
                mode & 0o7777
            )));
        }
    }

    let probe_id = NEXT_DISK_CACHE_PROBE_ID.fetch_add(1, Ordering::Relaxed);
    let probe_path = dir.join(format!(
        ".cordis-wasm-cache-probe-{}-{probe_id}",
        std::process::id()
    ));
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let probe_file = open_opts.open(&probe_path).map_err(|err| {
        wasmtime::Error::msg(format!(
            "Wasmtime disk cache directory {} is not writable: {err}",
            dir.display()
        ))
    })?;

    #[cfg(unix)]
    let ownership_result = {
        use std::os::unix::fs::MetadataExt;
        match probe_file.metadata() {
            Ok(probe_meta) if probe_meta.uid() == dir_meta.uid() => Ok(()),
            Ok(probe_meta) => Err(wasmtime::Error::msg(format!(
                "refusing to use Wasmtime disk cache directory {} owned by uid {} (expected uid {})",
                dir.display(),
                dir_meta.uid(),
                probe_meta.uid()
            ))),
            Err(err) => Err(wasmtime::Error::msg(format!(
                "failed to inspect Wasmtime disk cache probe file {}: {err}",
                probe_path.display()
            ))),
        }
    };
    #[cfg(not(unix))]
    let ownership_result: wasmtime::Result<()> = Ok(());

    drop(probe_file);
    let remove_result = std::fs::remove_file(&probe_path);
    ownership_result?;
    remove_result.map_err(|err| {
        wasmtime::Error::msg(format!(
            "failed to remove Wasmtime disk cache probe file {}: {err}",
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
        Some(disk_cache_cfg) => init_disk_cache(disk_cache_cfg, logger)?,
        None => (None, None),
    };
    if let Some(cache) = &disk_cache {
        config.cache(Some(cache.clone()));
    }

    if limits.enable_pooling_allocator {
        let mut pool = PoolingAllocationConfig::default();
        let total_components = limits.pool_total_component_instances.max(1);
        let max_instances_per_component =
            u32::try_from(limits.max_instances.max(1)).unwrap_or(u32::MAX);
        let total_core_instances = total_components
            .saturating_mul(max_instances_per_component)
            .max(total_components);
        let max_memories = u32::try_from(limits.max_memories.max(1)).unwrap_or(u32::MAX);
        let max_tables = u32::try_from(limits.max_tables.max(1)).unwrap_or(u32::MAX);

        pool.total_component_instances(total_components);
        pool.total_core_instances(total_core_instances);
        pool.total_memories(limits.pool_total_memories.max(1));
        pool.total_tables(limits.pool_total_tables.max(1));
        pool.max_memories_per_component(max_memories);
        pool.max_memories_per_module(max_memories);
        pool.max_tables_per_component(max_tables);
        pool.max_tables_per_module(max_tables);
        pool.max_core_instances_per_component(max_instances_per_component);
        pool.max_memory_size(limits.max_memory_bytes);
        pool.table_elements(limits.max_table_elements as usize);
        config.memory_reservation(limits.max_memory_bytes.max(64 * 1024) as u64);
        config.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    }

    let engine = Engine::new(&config)?;
    let mut linker_v1 = Linker::<WasmStoreState>::new(&engine);
    add_selective_wasi_to_linker_async(&mut linker_v1)?;
    Plugin::add_to_linker::<_, wasmtime::component::HasSelf<_>>(&mut linker_v1, |state| state)?;

    let mut linker_v2 = Linker::<WasmStoreState>::new(&engine);
    add_selective_wasi_to_linker_async(&mut linker_v2)?;
    v2::Plugin::add_to_linker::<_, wasmtime::component::HasSelf<_>>(&mut linker_v2, |state| state)?;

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

/// Compiles and loads sandboxed WebAssembly Component Model plugins into
/// `cordis-core::Component` values compatible with `ComponentRegistry::use_component_with`
/// and `ComponentRegistry::replace`.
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

impl WasmPluginLoader {
    /// Creates a new [`WasmPluginLoader`] with the given [`WasmResourceLimits`].
    pub fn new(limits: WasmResourceLimits) -> Result<Self, WasmHostError> {
        Self::build_with_logger(limits, None)
    }

    /// Creates a new [`WasmPluginLoader`] with the given [`WasmResourceLimits`] and
    /// [`LoggerService`], ensuring any disk cache fallback warning is emitted immediately.
    pub fn new_with_logger(
        limits: WasmResourceLimits,
        logger: Arc<LoggerService>,
    ) -> Result<Self, WasmHostError> {
        Self::build_with_logger(limits, Some(logger))
    }

    fn build_with_logger(
        limits: WasmResourceLimits,
        logger: Option<Arc<LoggerService>>,
    ) -> Result<Self, WasmHostError> {
        let built = build_engine_components(&limits, logger.as_deref())?;

        let default_wasi = WasmWasiPolicy::bounded_logger();
        let wasi_policy = default_wasi.clamp_to(
            &default_wasi,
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
        );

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

    /// Configures Wasmtime's persistent disk cache on this loader and rebuilds its engine.
    pub fn with_disk_cache(mut self, config: WasmDiskCacheConfig) -> Result<Self, WasmHostError> {
        self.limits.disk_cache = Some(config);
        self.rebuild_engine()?;
        Ok(self)
    }

    /// Enables Wasmtime's persistent disk cache using the given absolute directory path
    /// and rebuilds the loader's engine.
    pub fn with_disk_cache_dir(self, directory: impl Into<PathBuf>) -> Result<Self, WasmHostError> {
        let mut config = self.limits.disk_cache.clone().unwrap_or_default();
        config.enabled = true;
        config.directory = Some(directory.into());
        self.with_disk_cache(config)
    }

    /// Disables Wasmtime's persistent disk cache on this loader and rebuilds its engine.
    pub fn without_disk_cache(mut self) -> Result<Self, WasmHostError> {
        self.limits.disk_cache = None;
        self.rebuild_engine()?;
        Ok(self)
    }

    /// Returns the configured [`WasmDiskCacheConfig`], if any.
    pub fn disk_cache_config(&self) -> Option<&WasmDiskCacheConfig> {
        self.limits.disk_cache.as_ref()
    }

    /// Returns `true` if Wasmtime's persistent disk cache is currently active on this loader.
    pub fn is_disk_cache_active(&self) -> bool {
        self.disk_cache.is_some()
    }

    /// Returns the canonical active Wasmtime disk cache directory path, if disk caching is active.
    pub fn disk_cache_dir(&self) -> Option<&Path> {
        self.disk_cache
            .as_ref()
            .map(|cache| cache.directory().as_path())
    }

    /// Returns the number of Wasmtime persistent disk cache hits observed by this loader's engine.
    pub fn disk_cache_hits(&self) -> usize {
        self.disk_cache.as_ref().map_or(0, Cache::cache_hits)
    }

    /// Returns the number of Wasmtime persistent disk cache misses observed by this loader's engine.
    pub fn disk_cache_misses(&self) -> usize {
        self.disk_cache.as_ref().map_or(0, Cache::cache_misses)
    }

    /// Creates a new [`WasmPluginLoader`] with default resource limits and
    /// [`WasmTrustPolicy::Strict`] post-quantum signature enforcement.
    pub fn with_defaults() -> Result<Self, WasmHostError> {
        Self::new(WasmResourceLimits::default())
    }

    /// Creates a new [`WasmPluginLoader`] configured with the exact ceilings of `profile`
    /// and [`WasmTrustPolicy::Strict`] post-quantum signature enforcement.
    pub fn with_profile(profile: WasmResourceProfile) -> Result<Self, WasmHostError> {
        Self::new(WasmResourceLimits::from_profile(profile))
    }

    /// Sets the [`WasmTrustPolicy`] governing whether unsigned `.wasm` plugins are permitted.
    pub fn with_trust_policy(mut self, policy: WasmTrustPolicy) -> Self {
        self.trust_policy = policy;
        self
    }

    #[doc(hidden)]
    pub fn compile_count(&self) -> u64 {
        self.compile_count
            .load(std::sync::atomic::Ordering::Acquire)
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
    pub fn insert_in_flight_guard(
        &self,
        digest: cordis_core::Blake3Hash,
    ) -> super::cache::InFlightCompileGuard {
        let (tx, _rx) = tokio::sync::watch::channel(None);
        self.lock_in_flight().insert(digest, tx.clone());
        super::cache::InFlightCompileGuard {
            map: Arc::clone(&self.in_flight),
            digest,
            tx,
            active: true,
        }
    }

    /// Replaces the O(1) [`WasmTrustStore`] containing trusted ML-DSA-65 verifying keys.
    pub fn with_trust_store(mut self, store: WasmTrustStore) -> Self {
        self.trust_store = Arc::new(store);
        self
    }

    /// Inserts a trusted ML-DSA-65 public key into this loader's O(1) [`WasmTrustStore`].
    pub fn with_trusted_key(mut self, public_key: MlDsa65PublicKey) -> Self {
        let mut store = (*self.trust_store).clone();
        store.insert(public_key);
        self.trust_store = Arc::new(store);
        self
    }

    /// Returns the active [`WasmTrustPolicy`].
    pub fn trust_policy(&self) -> WasmTrustPolicy {
        self.trust_policy
    }

    /// Returns a reference to the configured O(1) [`WasmTrustStore`].
    pub fn trust_store(&self) -> &WasmTrustStore {
        &self.trust_store
    }

    /// Returns a cloned snapshot of the verifiable BLAKE3 [`IntegrityLedger`] recording
    /// plugin load, reload, unload, and rejection events.
    pub fn ledger_snapshot(&self) -> IntegrityLedger {
        self.ledger
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Returns the current BLAKE3 head digest of the plugin integrity ledger in O(1) time.
    pub fn ledger_head(&self) -> Blake3Hash {
        self.ledger
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .head()
    }

    /// Returns the number of entries in the plugin integrity ledger in O(1) time.
    pub fn ledger_len(&self) -> usize {
        self.ledger
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Verifies the entire plugin integrity ledger hash chain in O(n) time.
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        self.ledger
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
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

    /// Attaches a capability-scoped [`WasmFsScope`] mediated by `cordis-fs`.
    pub fn with_fs_scope(mut self, fs_scope: WasmFsScope) -> Self {
        self.fs_scope = Some(fs_scope);
        self
    }

    /// Attaches an explicit [`LoggerService`] sink for captured guest WASI stdout/stderr lines
    /// and host runtime diagnostics (including disk cache fallback warnings).
    pub fn with_logger(mut self, logger: Arc<LoggerService>) -> Self {
        if let Some((dir, err_msg)) = self
            .pending_disk_cache_warning
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            log_disk_cache_fallback_warning(&logger, dir.as_deref(), &err_msg);
        }
        self.logger = Some(logger);
        self
    }

    /// Returns the configured [`LoggerService`] sink for captured guest WASI stdio, if any.
    pub fn logger(&self) -> Option<&Arc<LoggerService>> {
        self.logger.as_ref()
    }

    /// Configures the default host [`WasmWasiPolicy`] acting as both the fallback policy for
    /// plugins without `manifest.wasi` and the host capability ceiling for manifest policies.
    pub fn with_wasi_policy(mut self, policy: WasmWasiPolicy) -> Self {
        self.wasi_policy = policy.clamp_to(
            &policy,
            self.limits.wasi_allow_stdout,
            self.limits.wasi_allow_stderr,
            self.limits.wasi_allow_env,
            self.limits.wasi_allow_args,
            self.limits.wasi_allow_wall_clock,
            self.limits.wasi_allow_monotonic_clock,
            self.limits.max_wasi_env_entries,
            self.limits.max_wasi_args,
            self.limits.effective_max_stdio_line_bytes(),
            self.limits.effective_max_stdio_buffer_bytes(),
        );
        self
    }

    /// Returns the configured default/ceiling host [`WasmWasiPolicy`].
    pub fn wasi_policy(&self) -> &WasmWasiPolicy {
        &self.wasi_policy
    }

    /// Constrains file-based `.wasm` compilation to paths whose canonical target resides
    /// inside `root`.
    pub fn with_module_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.module_root = Some(root.into());
        self.canonical_module_root = Arc::new(OnceLock::new());
        self
    }

    /// Returns the configured filesystem module root boundary for file-based `.wasm` compilation,
    /// if any.
    pub fn module_root(&self) -> Option<&Path> {
        self.module_root.as_deref()
    }

    /// Grants event capability for the given allowed event topics.
    ///
    /// Event `emit` and `subscribe` are deny-by-default unless topics are explicitly
    /// permitted via this builder method.
    pub fn with_allowed_events<I, S>(mut self, topics: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.capabilities = self.capabilities.with_allowed_events(topics);
        self
    }

    /// Validates and grants outbound HTTP host patterns for manifest-free mounts.
    ///
    /// Patterns are validated eagerly using [`crate::OutboundHostMatcher::compile`].
    /// Outbound HTTP requests are deny-by-default unless hosts are explicitly permitted
    /// via this builder method.
    pub fn with_allowed_outbound_hosts<I, S>(mut self, hosts: I) -> Result<Self, WasmHostError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.capabilities = self.capabilities.with_allowed_outbound_hosts(hosts)?;
        Ok(self)
    }

    /// Grants environment variable key capabilities for manifest-free mounts.
    ///
    /// Environment reads are deny-by-default unless keys are explicitly permitted via
    /// this builder method (and permitted by the host `env` bridge allowlist).
    pub fn with_allowed_env<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.capabilities = self.capabilities.with_allowed_env(keys);
        self
    }

    /// Grants KV store capabilities for manifest-free mounts.
    ///
    /// KV store access is deny-by-default unless store names are explicitly permitted
    /// via this builder method.
    pub fn with_allowed_kv_stores<I, S>(mut self, stores: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.capabilities = self.capabilities.with_allowed_kv_stores(stores);
        self
    }

    /// Grants scoped runtime variable key capabilities for manifest-free mounts.
    ///
    /// Variable reads are deny-by-default unless keys are explicitly permitted via
    /// this builder method.
    pub fn with_allowed_variables<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.capabilities = self.capabilities.with_allowed_variables(keys);
        self
    }

    /// Returns the loader's configured [`WasmCapabilitySet`] used for manifest-free mounts.
    pub fn capabilities(&self) -> &WasmCapabilitySet {
        &self.capabilities
    }

    /// Attaches a post-quantum signature verifier used to validate [`WasmManifestSignature`]
    /// pins before compiling or reloading `.wasm` artifacts.
    pub fn with_signature_verifier(mut self, verifier: WasmSignatureVerifier) -> Self {
        self.signature_verifier = Some(verifier);
        self
    }

    /// Returns the configured workspace-level [`WasmFsScope`], if any.
    pub fn fs_scope(&self) -> Option<&WasmFsScope> {
        self.fs_scope.as_ref()
    }

    /// Resolves and clamps per-plugin [`WasmResourceLimits`] from `manifest` against this
    /// loader's host-level ceilings.
    pub fn resolve_manifest_limits(
        &self,
        manifest: &WasmPluginManifest,
    ) -> Result<WasmResourceLimits, WasmHostError> {
        self.limits
            .apply_manifest_profile_and_limits(manifest.profile, manifest.limits.as_ref())
    }

    /// Resolves and clamps the per-plugin [`WasmWasiPolicy`] from `manifest` against this
    /// loader's host [`WasmWasiPolicy`] and [`WasmResourceLimits`] ceilings.
    pub fn resolve_manifest_wasi_policy(
        &self,
        manifest: &WasmPluginManifest,
    ) -> Result<WasmWasiPolicy, WasmHostError> {
        let resolved_limits = self.resolve_manifest_limits(manifest)?;
        self.resolve_manifest_wasi_policy_with_limits(manifest, &resolved_limits)
    }

    pub(super) fn resolve_manifest_wasi_policy_with_limits(
        &self,
        manifest: &WasmPluginManifest,
        limits: &WasmResourceLimits,
    ) -> Result<WasmWasiPolicy, WasmHostError> {
        let requested = match &manifest.wasi {
            Some(policy) => {
                policy.validate()?;
                policy
            }
            None => &self.wasi_policy,
        };
        Ok(requested.clamp_to(
            &self.wasi_policy,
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
        ))
    }

    /// Resolves a per-plugin [`WasmFsScope`] confined strictly inside this loader's workspace
    /// [`WasmFsScope`].
    pub fn resolve_manifest_fs_scope(
        &self,
        manifest: &WasmPluginManifest,
    ) -> Result<Option<WasmFsScope>, WasmHostError> {
        match &manifest.fs_root {
            Some(sub_root) => {
                let base = self.fs_scope.as_ref().ok_or_else(|| {
                    WasmHostError::CapabilityDenied(format!(
                        "manifest for plugin {:?} requests fs_root {sub_root:?} but loader has no workspace WasmFsScope",
                        manifest.name
                    ))
                })?;
                Ok(Some(base.sub_scope(sub_root)?))
            }
            None => Ok(self.fs_scope.clone()),
        }
    }

    /// Verifies optional BLAKE3 / SHA-256 content hashes and optional post-quantum signature
    /// declared in `manifest` against raw `.wasm` bytes before compiling or reloading.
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

    /// Returns the number of compiled components currently stored in the content-addressed cache.
    pub fn cached_component_count(&self) -> usize {
        self.lock_cache().len()
    }

    /// Explicitly evicts a compiled component matching `bytes` from the content-addressed LRU cache.
    ///
    /// Returns `true` if a matching entry was present and removed.
    pub fn evict_cached_component(&self, bytes: &[u8]) -> bool {
        let key = blake3_hash(bytes);
        self.lock_cache().remove(&key)
    }

    /// Clears all entries from the content-addressed compiled component LRU cache.
    pub fn clear_component_cache(&self) {
        self.lock_cache().clear();
    }

    pub(super) fn lock_cache(&self) -> MutexGuard<'_, ComponentLruCache> {
        self.component_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn lock_in_flight(
        &self,
    ) -> MutexGuard<'_, HashMap<Blake3Hash, InFlightCompileSender>> {
        self.in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Returns the shared Wasmtime [`Engine`].
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Returns the configured [`WasmResourceLimits`].
    pub fn limits(&self) -> &WasmResourceLimits {
        &self.limits
    }

    /// Advances the Wasmtime engine epoch by 1 tick, interrupting any stores
    /// whose epoch deadline has been reached.
    pub fn increment_epoch(&self) {
        self.tick_epoch.fetch_add(1, Ordering::Release);
        self.engine.increment_epoch();
    }
}

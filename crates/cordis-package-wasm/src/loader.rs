use crate::abi::{
    FsWatchEvent, HttpRequestEnvelope, HttpResponseEnvelope, SsrHeadElement, WasmConfigEntry,
    WasmPluginAbiVersion, WasmPluginConfig, decode_postcard, encode_postcard,
};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
use crate::host::{
    CapabilitySource, Plugin, PluginPre, PluginResourceRegistry, SharedWasmEvent, VersionedPlugin,
    VersionedPluginPre, WasmCapabilitySet, WasmFsScope, WasmStoreState,
    estimate_wit_config_schema_bytes, from_wit_config_schema, from_wit_head_element,
    from_wit_http_response, to_wit_config_entries, to_wit_http_request, to_wit_page_info,
    to_wit_watch_event, v2, wit_head_element_byte_len,
};
use crate::limits::{
    StoreDropTracker, WasmDiskCacheConfig, WasmResourceLimits, WasmResourceProfile,
};
use crate::manifest::{
    WasmConfigSchema, WasmManifestSignature, WasmPluginManifest, WasmWasiPolicy, format_sha256_hex,
    parse_blake3_hex, parse_sha256_hex,
};
use crate::signature::{
    VerifiedWasmArtifact, WasmSignatureEnvelope, WasmTrustPolicy, WasmTrustStore,
    verify_manifest_ml_dsa_65_signature_with_digest,
};
pub use crate::wasm_policy::FORBIDDEN_NATIVE_EXTENSION_STEMS as FORBIDDEN_NATIVE_EXTENSIONS;
use cordis_core::integrity::constant_time_eq_32;
use cordis_core::{
    Blake3Hash, Blake3Hasher, Component, ComponentRegistry, Context, CoreError, EffectOutput,
    ErrorEvent, EventKey, Fiber, FiberErrorReport, Inject, IntegrityError, IntegrityLedger,
    MlDsa65PublicKey, blake3_hash,
};
pub use cordis_core::{sha256_bytes, sha256_hex};
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use futures_util::future::join_all;
use serde::{Serialize, de::DeserializeOwned};
use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc, watch};
use wasmtime::component::{Component as WasmComponent, Instance, Linker};
use wasmtime::{
    Cache, CacheConfig, Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig, Store,
    Trap, UpdateDeadline,
};

// ---------------------------------------------------------------------------
// Public Callback Types & Compiled Artifact / Cache
// ---------------------------------------------------------------------------

pub type WasmEventDropHook = Arc<dyn Fn(&str) + Send + Sync + 'static>;
pub type WasmPluginErrorHook = Arc<dyn Fn(&WasmHostError) + Send + Sync + 'static>;
pub type WasmSignatureVerifier = Arc<
    dyn Fn(&[u8], &WasmPluginManifest, &WasmManifestSignature) -> Result<(), String>
        + Send
        + Sync
        + 'static,
>;

type GuestSchemaCell = Arc<OnceLock<Option<Arc<WasmConfigSchema>>>>;

#[derive(Clone)]
struct CachedPluginEntry {
    plugin_pre: Arc<VersionedPluginPre>,
    guest_schema: GuestSchemaCell,
}

#[derive(Clone)]
pub struct CompiledWasmPlugin {
    name: String,
    digest: Blake3Hash,
    signer_key_id: Option<Blake3Hash>,
    plugin_pre: Arc<VersionedPluginPre>,
    guest_schema: GuestSchemaCell,
}

impl CompiledWasmPlugin {
    pub fn name(&self) -> &str {
        &self.name
    }
    #[inline]
    pub fn abi_version(&self) -> WasmPluginAbiVersion {
        self.plugin_pre.abi_version()
    }
    pub fn digest(&self) -> Blake3Hash {
        self.digest
    }
    pub fn signer_key_id(&self) -> Option<Blake3Hash> {
        self.signer_key_id
    }
    pub fn wasm_component(&self) -> &WasmComponent {
        self.plugin_pre.instance_pre().component()
    }
    #[doc(hidden)]
    pub fn same_pre(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.plugin_pre, &other.plugin_pre)
    }
}

struct ComponentLruCache {
    capacity: usize,
    clock: u64,
    entries: HashMap<Blake3Hash, (u64, CachedPluginEntry)>,
}

impl ComponentLruCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            clock: 0,
            entries: HashMap::new(),
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn get(&mut self, key: &Blake3Hash) -> Option<CachedPluginEntry> {
        let (tick, entry) = self.entries.get_mut(key)?;
        self.clock = self.clock.wrapping_add(1);
        *tick = self.clock;
        Some(entry.clone())
    }

    fn insert(
        &mut self,
        key: Blake3Hash,
        plugin_pre: Arc<VersionedPluginPre>,
    ) -> CachedPluginEntry {
        let entry = CachedPluginEntry {
            plugin_pre,
            guest_schema: Arc::new(OnceLock::new()),
        };
        if self.capacity == 0 {
            return entry;
        }
        if let Some(existing) = self.get(&key) {
            return existing;
        }
        if self.entries.len() >= self.capacity
            && let Some(lru_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (tick, _))| *tick)
                .map(|(k, _)| *k)
        {
            self.entries.remove(&lru_key);
        }
        self.clock = self.clock.wrapping_add(1);
        self.entries.insert(key, (self.clock, entry.clone()));
        entry
    }

    fn remove(&mut self, key: &Blake3Hash) -> bool {
        self.entries.remove(key).is_some()
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

type InFlightCompileOutcome = Option<Result<CachedPluginEntry, String>>;
type InFlightCompileSender = watch::Sender<InFlightCompileOutcome>;
type InFlightCompileMap = Arc<Mutex<HashMap<Blake3Hash, InFlightCompileSender>>>;

#[doc(hidden)]
pub struct InFlightCompileGuard {
    map: InFlightCompileMap,
    digest: Blake3Hash,
    tx: InFlightCompileSender,
    active: bool,
}

impl InFlightCompileGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for InFlightCompileGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        if map
            .get(&self.digest)
            .is_some_and(|e| e.same_channel(&self.tx))
        {
            map.remove(&self.digest);
        }
    }
}

// ---------------------------------------------------------------------------
// Handle, HandleSlot & Observer
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct WasmPluginHandle {
    plugin_name: Arc<str>,
    init_output: Arc<[u8]>,
    pool: Arc<InstancePool>,
}

impl WasmPluginHandle {
    pub fn name(&self) -> &str {
        &self.plugin_name
    }
    #[inline]
    pub fn abi_version(&self) -> WasmPluginAbiVersion {
        self.pool.factory.plugin_pre.abi_version()
    }
    pub fn init_output_bytes(&self) -> &[u8] {
        &self.init_output
    }

    fn decode_ctx(&self, event_name: Option<&str>) -> WasmErrorContext {
        let ctx = WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Decode);
        match event_name {
            Some(ev) => ctx.with_event(ev),
            None => ctx,
        }
    }

    pub fn decode_init_output<T: DeserializeOwned>(&self) -> Result<T, WasmHostError> {
        decode_postcard(&self.init_output).map_err(|e| e.with_context(self.decode_ctx(None)))
    }

    pub async fn call_event(
        &self,
        event_name: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, WasmHostError> {
        self.call_event_bytes(event_name, &payload).await
    }

    pub async fn call_event_bytes(
        &self,
        event_name: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, WasmHostError> {
        self.call_event_with_hops(event_name, payload, 0).await
    }

    async fn run_pooled_call<T, F>(
        &self,
        event_name: &str,
        hops: u8,
        f: F,
    ) -> Result<T, WasmHostError>
    where
        F: AsyncFnOnce(&mut LivePluginInstance) -> Result<Result<T, String>, wasmtime::Error>,
    {
        let ev_ctx = || {
            WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Event)
                .with_event(event_name)
        };
        let disposed_err = || {
            WasmHostError::GuestError(format!("plugin \"{}\" has been disposed", self.plugin_name))
                .with_context(ev_ctx())
        };
        if self.pool.disposed.load(Ordering::Acquire) {
            return Err(disposed_err());
        }
        let _permit = self
            .pool
            .permits
            .acquire()
            .await
            .map_err(|_| disposed_err())?;
        if self.pool.disposed.load(Ordering::Acquire) {
            return Err(disposed_err());
        }
        if self.pool.factory.aborted.load(Ordering::Acquire) {
            return Err(WasmHostError::GuestError(format!(
                "plugin \"{}\" has been aborted",
                self.plugin_name
            ))
            .with_context(ev_ctx()));
        }
        let maybe_idle = self.pool.lock_idle().pop();
        let mut live = match maybe_idle {
            Some(live) => live,
            None => self.pool.factory.instantiate_and_init().await?.0,
        };
        let initial_fuel = live.limits.initial_fuel.unwrap_or(u64::MAX);
        if let Err(err) = live.store.set_fuel(initial_fuel) {
            drop(live);
            return Err(contextualize_wasmtime_error(
                &self.plugin_name,
                WasmLifecycleStage::Event,
                Some(event_name),
                &self.pool.factory.limits,
                err,
                None,
            ));
        }
        live.arm_epoch_deadline();
        live.store.data_mut().set_active_event_hops(hops);

        let started = std::time::Instant::now();
        let result = f(&mut live).await;
        if let Some(obs) = &self.pool.factory.observer {
            let remaining = live.store.get_fuel().unwrap_or(initial_fuel);
            obs.record_invocation(
                initial_fuel.saturating_sub(remaining),
                u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
            );
        }
        match result {
            Ok(guest_result) => {
                live.store.data_mut().flush_stdio();
                live.store.data_mut().set_active_event_hops(0);
                if !self.pool.disposed.load(Ordering::Acquire)
                    && !self.pool.factory.aborted.load(Ordering::Acquire)
                {
                    self.pool.lock_idle().push(live);
                } else {
                    drop(live);
                }
                guest_result.map_err(|msg| WasmHostError::GuestError(msg).with_context(ev_ctx()))
            }
            Err(err) => {
                let stderr_excerpt = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
                let limits = live.limits.clone();
                drop(live);
                Err(contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Event,
                    Some(event_name),
                    &limits,
                    err,
                    stderr_excerpt,
                ))
            }
        }
    }

    fn check_return_size(
        &self,
        event_name: &str,
        actual_bytes: usize,
        max_bytes: usize,
    ) -> Result<(), WasmHostError> {
        if actual_bytes > max_bytes {
            return Err(WasmHostError::PayloadTooLarge {
                actual_bytes,
                max_bytes,
            }
            .with_context(self.decode_ctx(Some(event_name))));
        }
        Ok(())
    }

    async fn call_event_with_hops(
        &self,
        event_name: &str,
        payload: &[u8],
        hops: u8,
    ) -> Result<Vec<u8>, WasmHostError> {
        let bytes = self
            .run_pooled_call(event_name, hops, async |live| match &live.bindings {
                VersionedPlugin::V0_1_0(p) => {
                    p.cordis_plugin_lifecycle()
                        .call_on_event(&mut live.store, event_name, payload)
                        .await
                }
                VersionedPlugin::V0_2_0(p) => {
                    p.cordis_plugin_lifecycle()
                        .call_on_event(&mut live.store, event_name, payload)
                        .await
                }
            })
            .await?;
        self.check_return_size(
            event_name,
            bytes.len(),
            self.pool.factory.limits.max_payload_bytes,
        )?;
        Ok(bytes)
    }

    pub async fn call_http_request(
        &self,
        event_name: &str,
        request: &HttpRequestEnvelope,
    ) -> Result<HttpResponseEnvelope, WasmHostError> {
        if self.abi_version() == WasmPluginAbiVersion::V0_1_0 {
            return self.call_event_typed(event_name, request).await;
        }
        let wit_request = to_wit_http_request(request);
        let wit_resp = self
            .run_pooled_call(event_name, 0, async |live| match &live.bindings {
                VersionedPlugin::V0_2_0(p) => {
                    p.cordis_plugin_lifecycle()
                        .call_on_http_request(&mut live.store, event_name, &wit_request)
                        .await
                }
                VersionedPlugin::V0_1_0(_) => unreachable!("handled above"),
            })
            .await?;
        let total_bytes =
            wit_resp
                .headers
                .iter()
                .fold(2usize.saturating_add(wit_resp.body.len()), |acc, h| {
                    acc.saturating_add(h.name.len())
                        .saturating_add(h.value.len())
                });
        self.check_return_size(
            event_name,
            total_bytes,
            self.pool.factory.limits.max_payload_bytes,
        )?;
        Ok(from_wit_http_response(wit_resp))
    }

    pub async fn call_fs_watch(
        &self,
        event_name: &str,
        event: &FsWatchEvent,
    ) -> Result<(), WasmHostError> {
        if self.abi_version() == WasmPluginAbiVersion::V0_1_0 {
            let payload = encode_postcard(event)?;
            let _ = self.call_event_with_hops(event_name, &payload, 1).await?;
            return Ok(());
        }
        let wit_event = to_wit_watch_event(event);
        self.run_pooled_call(event_name, 1, async |live| match &live.bindings {
            VersionedPlugin::V0_2_0(p) => {
                p.cordis_plugin_lifecycle()
                    .call_on_fs_watch(&mut live.store, event_name, &wit_event)
                    .await
            }
            VersionedPlugin::V0_1_0(_) => unreachable!("handled above"),
        })
        .await
    }

    pub async fn call_ssr_head(
        &self,
        event_name: &str,
        path: &str,
        title: &str,
    ) -> Result<Vec<SsrHeadElement>, WasmHostError> {
        self.call_ssr_head_bounded(
            event_name,
            path,
            title,
            self.pool.factory.limits.max_payload_bytes,
        )
        .await
    }

    pub(crate) async fn call_ssr_head_bounded(
        &self,
        event_name: &str,
        path: &str,
        title: &str,
        max_bytes: usize,
    ) -> Result<Vec<SsrHeadElement>, WasmHostError> {
        if self.abi_version() == WasmPluginAbiVersion::V0_1_0 {
            let payload = encode_postcard(&(path, title))?;
            let resp_bytes = self.call_event_bytes(event_name, &payload).await?;
            if resp_bytes.len() > max_bytes {
                return Err(WasmHostError::GuestError(format!(
                    "ssr head hook response ({} bytes) exceeds max_head_bytes_per_hook ({max_bytes})",
                    resp_bytes.len()
                ))
                .with_context(self.decode_ctx(Some(event_name))));
            }
            return decode_postcard(&resp_bytes)
                .map_err(|e| e.with_context(self.decode_ctx(Some(event_name))));
        }
        let wit_page = to_wit_page_info(path, title);
        let elements = self
            .run_pooled_call(event_name, 0, async |live| match &live.bindings {
                VersionedPlugin::V0_2_0(p) => {
                    p.cordis_plugin_lifecycle()
                        .call_on_ssr_head(&mut live.store, event_name, &wit_page)
                        .await
                }
                VersionedPlugin::V0_1_0(_) => unreachable!("handled above"),
            })
            .await?;
        let mut total_bytes = 0usize;
        let mut converted = Vec::with_capacity(elements.len().min(64));
        for el in elements {
            total_bytes = total_bytes.saturating_add(wit_head_element_byte_len(&el));
            self.check_return_size(event_name, total_bytes, max_bytes)?;
            converted.push(from_wit_head_element(el));
        }
        Ok(converted)
    }

    pub async fn call_ssr_slot(
        &self,
        event_name: &str,
        slot_name: &str,
        props: &[WasmConfigEntry],
    ) -> Result<String, WasmHostError> {
        let legacy = if self.abi_version() == WasmPluginAbiVersion::V0_1_0 && !props.is_empty() {
            encode_postcard(props)?
        } else {
            Vec::new()
        };
        self.call_ssr_slot_with_legacy_payload(event_name, slot_name, props, &legacy)
            .await
    }

    pub(crate) async fn call_ssr_slot_with_legacy_payload(
        &self,
        event_name: &str,
        slot_name: &str,
        props: &[WasmConfigEntry],
        legacy_payload: &[u8],
    ) -> Result<String, WasmHostError> {
        if self.abi_version() == WasmPluginAbiVersion::V0_1_0 {
            let resp_bytes = self.call_event_bytes(event_name, legacy_payload).await?;
            return decode_postcard(&resp_bytes)
                .map_err(|e| e.with_context(self.decode_ctx(Some(event_name))));
        }
        let wit_props = to_wit_config_entries(props);
        let html = self
            .run_pooled_call(event_name, 0, async |live| match &live.bindings {
                VersionedPlugin::V0_2_0(p) => {
                    p.cordis_plugin_lifecycle()
                        .call_on_ssr_slot(&mut live.store, event_name, slot_name, &wit_props)
                        .await
                }
                VersionedPlugin::V0_1_0(_) => unreachable!("handled above"),
            })
            .await?;
        self.check_return_size(
            event_name,
            html.len(),
            self.pool.factory.limits.max_payload_bytes,
        )?;
        Ok(html)
    }

    pub async fn call_event_typed<Req: Serialize + ?Sized, Res: DeserializeOwned>(
        &self,
        event_name: &str,
        request: &Req,
    ) -> Result<Res, WasmHostError> {
        let response_bytes = self
            .call_event(event_name, encode_postcard(request)?)
            .await?;
        decode_postcard(&response_bytes)
            .map_err(|e| e.with_context(self.decode_ctx(Some(event_name))))
    }

    pub async fn is_alive(&self) -> bool {
        !self.pool.disposed.load(Ordering::Acquire)
    }
}

#[derive(Clone, Default)]
pub struct WasmPluginHandleSlot {
    inner: Arc<RwLock<Option<WasmPluginHandle>>>,
}

impl WasmPluginHandleSlot {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_handle(handle: WasmPluginHandle) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Some(handle))),
        }
    }
    pub fn set(&self, handle: WasmPluginHandle) {
        *self.inner.write().unwrap_or_else(|p| p.into_inner()) = Some(handle);
    }
    pub fn get(&self) -> Option<WasmPluginHandle> {
        self.inner.read().unwrap_or_else(|p| p.into_inner()).clone()
    }
    pub fn clear(&self) {
        *self.inner.write().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

#[derive(Clone, Default)]
pub struct WasmPluginObserver {
    drop_tracker: Arc<StoreDropTracker>,
    latest_handle: Arc<Mutex<Option<WasmPluginHandle>>>,
    dropped_events: Arc<AtomicU64>,
    error_count: Arc<AtomicU64>,
    invocation_count: Arc<AtomicU64>,
    total_fuel_consumed: Arc<AtomicU64>,
    last_fuel_consumed: Arc<AtomicU64>,
    total_latency_us: Arc<AtomicU64>,
    max_latency_us: Arc<AtomicU64>,
    on_event_dropped: Arc<Mutex<Option<WasmEventDropHook>>>,
    on_error: Arc<Mutex<Option<WasmPluginErrorHook>>>,
}

impl WasmPluginObserver {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn drop_tracker(&self) -> &Arc<StoreDropTracker> {
        &self.drop_tracker
    }
    pub fn latest_handle(&self) -> Option<WasmPluginHandle> {
        self.latest_handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    pub fn dropped_event_count(&self) -> u64 {
        self.dropped_events.load(Ordering::Acquire)
    }
    pub fn error_count(&self) -> u64 {
        self.error_count.load(Ordering::Acquire)
    }
    pub fn invocation_count(&self) -> u64 {
        self.invocation_count.load(Ordering::Acquire)
    }
    pub fn total_fuel_consumed(&self) -> u64 {
        self.total_fuel_consumed.load(Ordering::Acquire)
    }
    pub fn last_fuel_consumed(&self) -> u64 {
        self.last_fuel_consumed.load(Ordering::Acquire)
    }
    pub fn total_latency_us(&self) -> u64 {
        self.total_latency_us.load(Ordering::Acquire)
    }
    pub fn max_latency_us(&self) -> u64 {
        self.max_latency_us.load(Ordering::Acquire)
    }

    pub fn with_on_event_dropped<F: Fn(&str) + Send + Sync + 'static>(self, hook: F) -> Self {
        self.set_on_event_dropped(hook);
        self
    }
    pub fn set_on_event_dropped<F: Fn(&str) + Send + Sync + 'static>(&self, hook: F) {
        *self
            .on_event_dropped
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(hook));
    }
    pub fn with_on_error<F: Fn(&WasmHostError) + Send + Sync + 'static>(self, hook: F) -> Self {
        self.set_on_error(hook);
        self
    }
    pub fn set_on_error<F: Fn(&WasmHostError) + Send + Sync + 'static>(&self, hook: F) {
        *self.on_error.lock().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(hook));
    }

    fn record_handle(&self, handle: WasmPluginHandle) {
        *self.latest_handle.lock().unwrap_or_else(|p| p.into_inner()) = Some(handle);
    }

    pub(crate) fn record_dropped_event(&self, topic: &str) {
        self.dropped_events.fetch_add(1, Ordering::Release);
        if let Some(hook) = self
            .on_event_dropped
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            hook(topic);
        }
    }

    fn record_invocation(&self, fuel_consumed: u64, latency_us: u64) {
        self.invocation_count.fetch_add(1, Ordering::Release);
        self.total_fuel_consumed
            .fetch_add(fuel_consumed, Ordering::Release);
        self.last_fuel_consumed
            .store(fuel_consumed, Ordering::Release);
        self.total_latency_us
            .fetch_add(latency_us, Ordering::Release);
        self.max_latency_us.fetch_max(latency_us, Ordering::AcqRel);
    }

    pub(crate) fn record_error(&self, err: &WasmHostError) {
        self.error_count.fetch_add(1, Ordering::Release);
        if let Some(hook) = self
            .on_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            hook(err);
        }
    }
}

// ---------------------------------------------------------------------------
// Artifact Validation, Integrity, Ledger & Error Helpers
// ---------------------------------------------------------------------------

const WASM_MAGIC: &[u8] = b"\0asm";
const WASM_CORE_MODULE_VERSION: &[u8] = b"\x01\x00\x00\x00";
const WASM_COMPONENT_MODEL_VERSION: &[u8] = b"\x0d\x00\x01\x00";
const WASM_LEDGER_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:ledger:v1\0";

fn validate_wasm_file_path(path: &Path) -> Result<(), WasmHostError> {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if FORBIDDEN_NATIVE_EXTENSIONS.contains(&lower.as_str()) {
            return Err(WasmHostError::NativeAddonForbidden {
                path: path.to_path_buf(),
            });
        }
        if lower == "wasm" {
            return Ok(());
        }
    }
    Err(WasmHostError::InvalidArtifact {
        message: format!("expected a .wasm component file, got {}", path.display()),
    })
}

pub fn validate_wasm_component_header(
    path: Option<&Path>,
    bytes: &[u8],
) -> Result<(), WasmHostError> {
    let label = path.map_or_else(|| "binary".to_owned(), |p| format!("file {}", p.display()));
    if !bytes.starts_with(WASM_MAGIC) {
        return Err(WasmHostError::InvalidArtifact {
            message: format!("{label} does not start with WebAssembly magic header"),
        });
    }
    if bytes.len() < 8 {
        return Err(WasmHostError::InvalidArtifact {
            message: format!(
                "{label} is truncated ({} bytes; expected at least 8-byte WebAssembly header)",
                bytes.len()
            ),
        });
    }
    match &bytes[4..8] {
        WASM_COMPONENT_MODEL_VERSION => Ok(()),
        WASM_CORE_MODULE_VERSION => Err(WasmHostError::UnsupportedCoreModule {
            path: path.map(Path::to_path_buf),
        }),
        version => Err(WasmHostError::InvalidArtifact {
            message: format!(
                "{label} has unsupported WebAssembly header version {version:02x?}; expected Component Model header {WASM_COMPONENT_MODEL_VERSION:02x?}"
            ),
        }),
    }
}

fn default_plugin_name_from_path(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("wasm-plugin")
        .to_owned()
}

fn resolve_manifest_plugin_name(manifest: &WasmPluginManifest, path: Option<&Path>) -> String {
    if manifest.name.trim().is_empty() {
        path.map_or_else(|| "wasm-plugin".to_owned(), default_plugin_name_from_path)
    } else {
        manifest.name.clone()
    }
}

fn map_sidecar_read_error(sig_path: PathBuf, err: std::io::Error) -> WasmHostError {
    if err.kind() == std::io::ErrorKind::NotFound {
        WasmHostError::MissingSignature { path: sig_path }
    } else {
        WasmHostError::Io {
            path: sig_path,
            source: err,
        }
    }
}

fn has_wasm_sig_suffix(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().ends_with(".wasm.sig"))
}

fn check_confined_target(
    path: &Path,
    canonical_root: &Path,
    canonical_target: &Path,
    is_sig: bool,
) -> Result<(), WasmHostError> {
    let kind = if is_sig { "signature" } else { "module" };
    if !canonical_target.starts_with(canonical_root) || canonical_target == canonical_root {
        return Err(WasmHostError::CapabilityDenied(format!(
            "wasm {kind} path {} resolves to {} which escapes configured module root {}",
            path.display(),
            canonical_target.display(),
            canonical_root.display()
        )));
    }
    if is_sig {
        if !has_wasm_sig_suffix(canonical_target) {
            return Err(WasmHostError::CapabilityDenied(format!(
                "wasm signature path {} resolves to {} which lacks required .wasm.sig suffix",
                path.display(),
                canonical_target.display()
            )));
        }
    } else {
        validate_wasm_file_path(canonical_target)?;
    }
    Ok(())
}

fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
    crate::manifest::read_regular_file_bounded_io(path, max_bytes)
}

async fn read_file_bounded_async(path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || read_file_bounded(&owned, max_bytes))
        .await
        .map_err(|e| WasmHostError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::other(e.to_string()),
        })?
}

async fn hash_bytes_async(
    name: &str,
    bytes: Vec<u8>,
) -> Result<(Vec<u8>, Blake3Hash), WasmHostError> {
    tokio::task::spawn_blocking(move || {
        let d = blake3_hash(&bytes);
        (bytes, d)
    })
    .await
    .map_err(|e| {
        WasmHostError::from(e)
            .with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile))
    })
}

fn record_wasm_ledger_event(
    ledger: &Mutex<IntegrityLedger>,
    kind: &str,
    plugin_name: &str,
    digest: Blake3Hash,
    signer_key_id: Option<Blake3Hash>,
) {
    let mut hasher = Blake3Hasher::new();
    hasher
        .update(WASM_LEDGER_PAYLOAD_DOMAIN)
        .update_len_prefixed(kind.as_bytes())
        .update_len_prefixed(plugin_name.as_bytes())
        .update(digest.as_bytes());
    match signer_key_id {
        Some(key_id) => {
            hasher.update(&[1u8]).update(key_id.as_bytes());
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
    ledger
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .append(kind, hasher.finalize());
}

fn verify_manifest_integrity_with_known_digest(
    manifest: &WasmPluginManifest,
    wasm_bytes: &[u8],
    digest: Blake3Hash,
    signature_verifier: Option<&WasmSignatureVerifier>,
    trust_store: &WasmTrustStore,
    ledger: &Mutex<IntegrityLedger>,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
    manifest.validate()?;
    let reject = || record_wasm_ledger_event(ledger, "wasm.rejected", &manifest.name, digest, None);
    if let Some(ref expected_hex) = manifest.expected_blake3 {
        let expected = parse_blake3_hex(expected_hex)?;
        if digest != expected {
            reject();
            return Err(WasmHostError::DigestMismatch {
                expected,
                actual: digest,
            });
        }
    }
    if let Some(ref expected_hex) = manifest.expected_sha256 {
        let expected = parse_sha256_hex(expected_hex)?;
        let actual = sha256_bytes(wasm_bytes);
        if !constant_time_eq_32(&actual, &expected) {
            reject();
            return Err(WasmHostError::IntegrityMismatch {
                plugin_name: manifest.name.clone(),
                reason: format!(
                    "sha256 mismatch: expected {}, got {}",
                    format_sha256_hex(&expected),
                    format_sha256_hex(&actual)
                ),
            });
        }
    }
    let mut signer_key_id = None;
    if let Some(ref sig) = manifest.signature {
        if let Some(verifier) = signature_verifier {
            verifier(wasm_bytes, manifest, sig).map_err(|reason| {
                reject();
                WasmHostError::IntegrityMismatch {
                    plugin_name: manifest.name.clone(),
                    reason,
                }
            })?;
            signer_key_id = MlDsa65PublicKey::try_from_slice(&sig.public_key)
                .ok()
                .map(|pk| pk.key_id());
        } else if sig.algorithm.eq_ignore_ascii_case("ml-dsa-65") {
            let key_id = verify_manifest_ml_dsa_65_signature_with_digest(
                digest,
                manifest,
                sig,
                Some(trust_store),
            )
            .map_err(|reason| {
                reject();
                WasmHostError::IntegrityMismatch {
                    plugin_name: manifest.name.clone(),
                    reason,
                }
            })?;
            signer_key_id = Some(key_id);
        } else {
            reject();
            return Err(WasmHostError::IntegrityMismatch {
                plugin_name: manifest.name.clone(),
                reason: format!(
                    "manifest requires {} signature verification but no signature verifier is configured",
                    sig.algorithm
                ),
            });
        }
    }
    Ok(VerifiedWasmArtifact {
        digest,
        signer_key_id,
    })
}

fn report_delivery_error(ctx: &Context, err: &WasmHostError) {
    let report = FiberErrorReport {
        fiber: ctx.fiber().clone(),
        error: CoreError::custom(err.to_string()),
    };
    let events = ctx.components().events();
    if !events.has_hooks(ErrorEvent::NAME) {
        eprintln!(
            "[cordis-package-wasm] unhandled event delivery error on fiber #{}: {err}",
            ctx.fiber().id()
        );
        return;
    }
    if let Err(le) = events.emit::<ErrorEvent>(&report) {
        eprintln!(
            "[cordis-package-wasm] error listener failed while reporting fiber #{} error ({err}): {le}",
            ctx.fiber().id()
        );
    }
}

fn classify_wasmtime_error(
    err: &wasmtime::Error,
    limits: &WasmResourceLimits,
    stage: WasmLifecycleStage,
) -> WasmTrapKind {
    let trap = err
        .downcast_ref::<Trap>()
        .copied()
        .or_else(|| err.chain().find_map(|c| c.downcast_ref::<Trap>().copied()));
    if let Some(trap) = trap {
        return match trap {
            Trap::OutOfFuel => WasmTrapKind::OutOfFuel {
                budget: match stage {
                    WasmLifecycleStage::Instantiate | WasmLifecycleStage::Init => {
                        limits.effective_init_fuel()
                    }
                    WasmLifecycleStage::Dispose => limits.dispose_fuel,
                    _ => limits.initial_fuel,
                },
            },
            Trap::Interrupt => WasmTrapKind::EpochInterrupted {
                deadline_ticks: limits.epoch_deadline,
            },
            Trap::UnreachableCodeReached => WasmTrapKind::Unreachable,
            other => WasmTrapKind::Other {
                detail: other.to_string(),
            },
        };
    }
    for cause in err.chain() {
        let msg = cause.to_string();
        if msg.contains("growing memory")
            || msg.contains("memory growth")
            || msg.contains("memory minimum size")
            || msg.contains("memory limit")
            || msg.contains("maximum memory size")
            || msg.contains("exceeds the maximum")
        {
            return WasmTrapKind::MemoryLimitExceeded {
                max_memory_bytes: limits.max_memory_bytes,
            };
        }
    }
    WasmTrapKind::Other {
        detail: err.root_cause().to_string(),
    }
}

fn contextualize_wasmtime_error(
    plugin_name: &str,
    stage: WasmLifecycleStage,
    event_name: Option<&str>,
    limits: &WasmResourceLimits,
    err: wasmtime::Error,
    stderr_excerpt: Option<String>,
) -> WasmHostError {
    let mut ctx = WasmErrorContext::new(plugin_name, stage)
        .with_trap(classify_wasmtime_error(&err, limits, stage));
    if let Some(ev) = event_name {
        ctx = ctx.with_event(ev);
    }
    if let Some(ex) = stderr_excerpt {
        ctx = ctx.with_stderr_excerpt(ex);
    }
    WasmHostError::Wasmtime(err).with_context(ctx)
}

fn spawn_epoch_ticker(engine: &Engine, tick_epoch: Arc<AtomicU64>, interval: Duration) {
    let interval = interval.max(Duration::from_nanos(1));
    let weak = engine.weak();
    let _ = std::thread::Builder::new()
        .name("cordis-wasm-epoch-ticker".to_owned())
        .spawn(move || {
            loop {
                std::thread::sleep(interval);
                let Some(engine) = weak.upgrade() else {
                    break;
                };
                tick_epoch.fetch_add(1, Ordering::Release);
                engine.increment_epoch();
            }
        });
}

fn extract_postcard_config(raw: &Arc<dyn Any + Send + Sync>) -> Result<Vec<u8>, CoreError> {
    if let Some(cfg) = raw.downcast_ref::<WasmPluginConfig>() {
        return Ok(cfg.as_bytes().to_vec());
    }
    if let Some(bytes) = raw.downcast_ref::<Vec<u8>>() {
        return Ok(bytes.clone());
    }
    if raw.downcast_ref::<()>().is_some() {
        return Ok(Vec::new());
    }
    Err(CoreError::custom(
        "WASM plugin config must be WasmPluginConfig, Vec<u8>, or () (postcard binary only)",
    ))
}

fn extract_typed_config(
    raw: &Arc<dyn Any + Send + Sync>,
    max_payload_bytes: usize,
) -> Result<Vec<WasmConfigEntry>, CoreError> {
    let entries = if let Some(cfg) = raw.downcast_ref::<WasmPluginConfig>() {
        cfg.entries()
            .map(<[WasmConfigEntry]>::to_vec)
            .unwrap_or_default()
    } else if let Some(entries) = raw.downcast_ref::<Vec<WasmConfigEntry>>() {
        entries.clone()
    } else if raw.downcast_ref::<()>().is_some() {
        Vec::new()
    } else {
        return Err(CoreError::custom(
            "WASM 0.2.0 plugin config must be WasmPluginConfig, Vec<WasmConfigEntry>, or ()",
        ));
    };
    let estimated = entries
        .iter()
        .fold(0usize, |acc, e| acc.saturating_add(e.estimated_bytes()));
    if estimated > max_payload_bytes {
        return Err(CoreError::custom(format!(
            "typed config size {estimated} exceeds maximum allowed {max_payload_bytes} bytes"
        )));
    }
    Ok(entries)
}

// ---------------------------------------------------------------------------
// Engine, Disk Cache & Linker Setup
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
    let mut bindings = BTreeMap::from([
        ("error".to_owned(), LogValue::String(error.to_owned())),
        (
            "fallback".to_owned(),
            LogValue::String("memory_only".to_owned()),
        ),
    ]);
    if let Some(dir) = directory {
        bindings.insert(
            "directory".to_owned(),
            LogValue::String(dir.display().to_string()),
        );
    }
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
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join(".cache").join("wasmtime"))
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
            .map(|l| PathBuf::from(l).join("wasmtime"))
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

fn instantiate_versioned_plugin_pre(
    linker_v1: &Linker<WasmStoreState>,
    linker_v2: &Linker<WasmStoreState>,
    component: &WasmComponent,
) -> Result<VersionedPluginPre, wasmtime::Error> {
    if component
        .get_export_index(None, "cordis:plugin/lifecycle@0.2.0")
        .is_some()
    {
        let instance_pre = linker_v2.instantiate_pre(component).map_err(|err| {
            wasmtime::Error::msg(format!(
                "ABI mismatch: cordis:plugin@0.2.0 component failed to link against 0.2.0-only host imports (ensure no 0.1.0 cordis:plugin/* imports are used): {err}"
            ))
        })?;
        Ok(VersionedPluginPre::V0_2_0(v2::PluginPre::new(
            instance_pre,
        )?))
    } else {
        let instance_pre = linker_v1.instantiate_pre(component).map_err(|err| {
            wasmtime::Error::msg(format!(
                "ABI mismatch: cordis:plugin@0.1.0 component failed to link against 0.1.0-only host imports: {err}"
            ))
        })?;
        Ok(VersionedPluginPre::V0_1_0(PluginPre::new(instance_pre)?))
    }
}

// ---------------------------------------------------------------------------
// Instance, Factory & Pool
// ---------------------------------------------------------------------------

struct LivePluginInstance {
    store: Store<WasmStoreState>,
    bindings: VersionedPlugin,
    limits: WasmResourceLimits,
    tick_epoch: Arc<AtomicU64>,
    deadline_tick: Arc<AtomicU64>,
    disposed: bool,
}

impl LivePluginInstance {
    fn arm_epoch_deadline(&mut self) {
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
    let map_inst = |e| {
        contextualize_wasmtime_error(
            plugin_name,
            WasmLifecycleStage::Instantiate,
            None,
            limits,
            e,
            None,
        )
    };
    store
        .set_fuel(limits.effective_init_fuel().unwrap_or(u64::MAX))
        .map_err(map_inst)?;
    store
        .fuel_async_yield_interval(effective_fuel_async_yield_interval(limits))
        .map_err(map_inst)?;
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

async fn call_schema_func<
    R: wasmtime::component::Lift + wasmtime::component::ComponentNamedList + 'static,
>(
    store: &mut Store<WasmStoreState>,
    instance: &Instance,
    func_idx: wasmtime::component::ComponentExportIndex,
    plugin_name: &str,
    limits: &WasmResourceLimits,
) -> Result<R, WasmHostError> {
    let func = instance
        .get_typed_func::<(), R>(&mut *store, func_idx)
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
    match func.call_async(&mut *store, ()).await {
        Ok(res) => {
            store.data_mut().flush_stdio();
            Ok(res)
        }
        Err(e) => {
            let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
            Err(contextualize_wasmtime_error(
                plugin_name,
                WasmLifecycleStage::Init,
                Some("config-schema.schema"),
                limits,
                e,
                ex,
            ))
        }
    }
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
    let map_guest_err = |m: String| {
        WasmHostError::GuestError(m)
            .with_context(WasmErrorContext::new(plugin_name, WasmLifecycleStage::Init))
    };
    match abi_version {
        WasmPluginAbiVersion::V0_1_0 => {
            let (guest_res,): (Result<Vec<u8>, String>,) =
                call_schema_func(store, instance, func_idx, plugin_name, limits).await?;
            let bytes = guest_res.map_err(map_guest_err)?;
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
            let (guest_res,): (Result<Option<WitConfigSchema>, String>,) =
                call_schema_func(store, instance, func_idx, plugin_name, limits).await?;
            let Some(wit_schema) = guest_res.map_err(map_guest_err)? else {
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

struct InstanceFactory {
    engine: Engine,
    plugin_pre: Arc<VersionedPluginPre>,
    guest_schema: GuestSchemaCell,
    manifest_schema: Option<Arc<WasmConfigSchema>>,
    plugin_name: Arc<str>,
    ctx: Context,
    inject: Inject,
    limits: WasmResourceLimits,
    wasi_policy: WasmWasiPolicy,
    fs_scope: Option<WasmFsScope>,
    logger: Option<Arc<LoggerService>>,
    capabilities: WasmCapabilitySet,
    capability_source: CapabilitySource,
    event_tx: mpsc::Sender<SharedWasmEvent>,
    observer: Option<WasmPluginObserver>,
    handle_slot: WasmPluginHandleSlot,
    resources: Arc<PluginResourceRegistry>,
    tick_epoch: Arc<AtomicU64>,
    aborted: Arc<AtomicBool>,
    config_bytes: Arc<[u8]>,
    config_entries: Arc<[WasmConfigEntry]>,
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

    async fn instantiate_and_init(&self) -> Result<(LivePluginInstance, Vec<u8>), WasmHostError> {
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

struct InstancePool {
    max_instances: usize,
    permits: Arc<Semaphore>,
    idle: Mutex<Vec<LivePluginInstance>>,
    disposed: AtomicBool,
    resources: Arc<PluginResourceRegistry>,
    factory: InstanceFactory,
}

impl InstancePool {
    fn lock_idle(&self) -> MutexGuard<'_, Vec<LivePluginInstance>> {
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
    engine: Engine,
    linker_v1: Arc<Linker<WasmStoreState>>,
    linker_v2: Arc<Linker<WasmStoreState>>,
    limits: WasmResourceLimits,
    wasi_policy: WasmWasiPolicy,
    fs_scope: Option<WasmFsScope>,
    logger: Option<Arc<LoggerService>>,
    module_root: Option<PathBuf>,
    canonical_module_root: Arc<OnceLock<PathBuf>>,
    capabilities: WasmCapabilitySet,
    signature_verifier: Option<WasmSignatureVerifier>,
    trust_policy: WasmTrustPolicy,
    trust_store: Arc<WasmTrustStore>,
    ledger: Arc<Mutex<IntegrityLedger>>,
    component_cache: Arc<Mutex<ComponentLruCache>>,
    in_flight: InFlightCompileMap,
    tick_epoch: Arc<AtomicU64>,
    compile_count: Arc<AtomicU64>,
    disk_cache: Option<Cache>,
    pending_disk_cache_warning: Arc<Mutex<Option<PendingDiskCacheWarning>>>,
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
        let (tx, _rx) = watch::channel(None);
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

    fn record_ledger_event(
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

    pub fn verify_manifest_integrity(
        &self,
        manifest: &WasmPluginManifest,
        wasm_bytes: &[u8],
    ) -> Result<(), WasmHostError> {
        verify_manifest_integrity_with_known_digest(
            manifest,
            wasm_bytes,
            blake3_hash(wasm_bytes),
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
    fn lock_cache(&self) -> MutexGuard<'_, ComponentLruCache> {
        self.component_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }
    fn lock_in_flight(&self) -> MutexGuard<'_, HashMap<Blake3Hash, InFlightCompileSender>> {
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
    // Compilation & Verification Pipeline (Sync + Async)
    // -----------------------------------------------------------------------

    fn build_compiled(
        name: String,
        digest: Blake3Hash,
        signer_key_id: Option<Blake3Hash>,
        cached: CachedPluginEntry,
    ) -> CompiledWasmPlugin {
        CompiledWasmPlugin {
            name,
            digest,
            signer_key_id,
            plugin_pre: cached.plugin_pre,
            guest_schema: cached.guest_schema,
        }
    }

    fn resolve_confined_path_sync(
        &self,
        path: &Path,
        is_sig: bool,
    ) -> Result<PathBuf, WasmHostError> {
        if is_sig {
            if !has_wasm_sig_suffix(path) {
                return Err(WasmHostError::CapabilityDenied(format!(
                    "wasm signature path {} lacks required .wasm.sig suffix",
                    path.display()
                )));
            }
        } else {
            validate_wasm_file_path(path)?;
        }
        let Some(ref root) = self.module_root else {
            return Ok(path.to_path_buf());
        };
        let canonical_root = match self.canonical_module_root.get() {
            Some(c) => c.clone(),
            None => {
                let canon = std::fs::canonicalize(root).map_err(|e| {
                    WasmHostError::CapabilityDenied(format!(
                        "failed to canonicalize wasm module root {}: {e}",
                        root.display()
                    ))
                })?;
                self.canonical_module_root.get_or_init(|| canon).clone()
            }
        };
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            canonical_root.join(path)
        };
        let canonical_target = match std::fs::canonicalize(&candidate) {
            Ok(t) => t,
            Err(e) if is_sig && e.kind() == std::io::ErrorKind::NotFound => {
                if std::fs::symlink_metadata(&candidate).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(WasmHostError::CapabilityDenied(format!(
                        "failed to canonicalize wasm signature path {} within module root {}: {e}",
                        path.display(),
                        canonical_root.display()
                    )));
                }
                return Err(WasmHostError::MissingSignature {
                    path: path.to_path_buf(),
                });
            }
            Err(e) => {
                let kind = if is_sig { "signature" } else { "module" };
                return Err(WasmHostError::CapabilityDenied(format!(
                    "failed to canonicalize wasm {kind} path {} within module root {}: {e}",
                    path.display(),
                    canonical_root.display()
                )));
            }
        };
        check_confined_target(path, &canonical_root, &canonical_target, is_sig)?;
        Ok(if is_sig { canonical_target } else { candidate })
    }

    async fn resolve_confined_path_async(
        &self,
        path: &Path,
        is_sig: bool,
    ) -> Result<PathBuf, WasmHostError> {
        let loader = self.clone();
        let owned = path.to_path_buf();
        tokio::task::spawn_blocking(move || loader.resolve_confined_path_sync(&owned, is_sig))
            .await
            .map_err(|e| WasmHostError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::other(e.to_string()),
            })?
    }

    fn prepare_manifest_bytes(
        &self,
        manifest: &WasmPluginManifest,
        name: &str,
        verified: VerifiedWasmArtifact,
    ) -> Result<Option<Blake3Hash>, WasmHostError> {
        if self.trust_policy == WasmTrustPolicy::Strict && manifest.signature.is_none() {
            self.record_ledger_event("wasm.rejected", name, verified.digest, None);
            return Err(WasmHostError::UnsignedPluginRejected {
                plugin_name: name.to_owned(),
            });
        }
        Ok(verified.signer_key_id)
    }

    fn compile_verified_bytes_inner(
        &self,
        name: String,
        bytes: &[u8],
        digest: Blake3Hash,
        signer_key_id: Option<Blake3Hash>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        if let Some(cached) = self.lock_cache().get(&digest) {
            return Ok(Self::build_compiled(name, digest, signer_key_id, cached));
        }
        let ctx = || WasmErrorContext::new(&name, WasmLifecycleStage::Compile);
        validate_wasm_component_header(None, bytes).map_err(|e| e.with_context(ctx()))?;
        let component = WasmComponent::new(&self.engine, bytes)
            .map_err(|e| WasmHostError::from(e).with_context(ctx()))?;
        let plugin_pre =
            instantiate_versioned_plugin_pre(&self.linker_v1, &self.linker_v2, &component)
                .map_err(|e| WasmHostError::from(e).with_context(ctx()))?;
        let cached = self.lock_cache().insert(digest, Arc::new(plugin_pre));
        Ok(Self::build_compiled(name, digest, signer_key_id, cached))
    }

    async fn compile_verified_bytes_async_inner(
        &self,
        name: String,
        bytes: Vec<u8>,
        digest: Blake3Hash,
        signer_key_id: Option<Blake3Hash>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        if let Some(cached) = self.lock_cache().get(&digest) {
            return Ok(Self::build_compiled(name, digest, signer_key_id, cached));
        }
        let ctx = || WasmErrorContext::new(&name, WasmLifecycleStage::Compile);
        validate_wasm_component_header(None, &bytes).map_err(|e| e.with_context(ctx()))?;
        loop {
            let mut waiter_rx = None;
            let mut leader_tx = None;
            {
                let mut in_flight = self.lock_in_flight();
                if let Some(existing) = in_flight.get(&digest) {
                    waiter_rx = Some(existing.subscribe());
                } else if let Some(cached) = self.lock_cache().get(&digest) {
                    return Ok(Self::build_compiled(name, digest, signer_key_id, cached));
                } else {
                    let (tx, _rx) = watch::channel(None);
                    in_flight.insert(digest, tx.clone());
                    leader_tx = Some(tx);
                }
            }
            if let Some(mut rx) = waiter_rx {
                match rx.wait_for(|v| v.is_some()).await {
                    Ok(guard) => match guard.as_ref().expect("watch value present") {
                        Ok(cached) => {
                            return Ok(Self::build_compiled(
                                name,
                                digest,
                                signer_key_id,
                                cached.clone(),
                            ));
                        }
                        Err(message) => {
                            return Err(WasmHostError::InvalidArtifact {
                                message: message.clone(),
                            }
                            .with_context(ctx()));
                        }
                    },
                    Err(_) => continue,
                }
            }
            let tx = leader_tx.expect("either waiter or leader");
            let mut guard = InFlightCompileGuard {
                map: Arc::clone(&self.in_flight),
                digest,
                tx: tx.clone(),
                active: true,
            };
            self.compile_count.fetch_add(1, Ordering::Release);
            let (engine, l1, l2) = (
                self.engine.clone(),
                Arc::clone(&self.linker_v1),
                Arc::clone(&self.linker_v2),
            );
            let compile_result = tokio::task::spawn_blocking(move || {
                let c = WasmComponent::new(&engine, &bytes)?;
                instantiate_versioned_plugin_pre(&l1, &l2, &c)
            })
            .await
            .map_err(|e| WasmHostError::from(e).with_context(ctx()))
            .and_then(|r| r.map_err(|e| WasmHostError::from(e).with_context(ctx())));

            let remove_in_flight = || {
                let mut in_flight = self.lock_in_flight();
                if in_flight.get(&digest).is_some_and(|e| e.same_channel(&tx)) {
                    in_flight.remove(&digest);
                }
            };
            match compile_result {
                Ok(plugin_pre) => {
                    let cached = self.lock_cache().insert(digest, Arc::new(plugin_pre));
                    remove_in_flight();
                    guard.disarm();
                    let _ = tx.send(Some(Ok(cached.clone())));
                    return Ok(Self::build_compiled(name, digest, signer_key_id, cached));
                }
                Err(err) => {
                    let msg = err.to_string();
                    remove_in_flight();
                    guard.disarm();
                    let _ = tx.send(Some(Err(msg)));
                    return Err(err);
                }
            }
        }
    }

    pub fn compile_bytes(
        &self,
        name: impl Into<String>,
        bytes: &[u8],
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = name.into();
        let digest = blake3_hash(bytes);
        if self.trust_policy == WasmTrustPolicy::Strict {
            self.record_ledger_event("wasm.rejected", &name, digest, None);
            return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
        }
        self.compile_verified_bytes_inner(name, bytes, digest, None)
    }

    pub async fn compile_bytes_async(
        &self,
        name: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = name.into();
        let (bytes, digest) = hash_bytes_async(&name, bytes).await?;
        if self.trust_policy == WasmTrustPolicy::Strict {
            self.record_ledger_event("wasm.rejected", &name, digest, None);
            return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
        }
        self.compile_verified_bytes_async_inner(name, bytes, digest, None)
            .await
    }

    fn verify_envelope_with_digest_sync(
        &self,
        name: &str,
        digest: Blake3Hash,
        envelope: &WasmSignatureEnvelope,
    ) -> Result<VerifiedWasmArtifact, WasmHostError> {
        self.trust_store
            .verify_envelope_with_digest(digest, envelope, Some(name))
            .inspect_err(|_| {
                self.record_ledger_event("wasm.rejected", name, digest, Some(envelope.key_id));
            })
    }

    async fn verify_envelope_with_digest_async(
        &self,
        name: &str,
        digest: Blake3Hash,
        envelope: WasmSignatureEnvelope,
    ) -> Result<VerifiedWasmArtifact, WasmHostError> {
        let trust_store = Arc::clone(&self.trust_store);
        let key_id = envelope.key_id;
        let expected_name = name.to_owned();
        let verified_res = tokio::task::spawn_blocking(move || {
            trust_store.verify_envelope_with_digest(digest, &envelope, Some(&expected_name))
        })
        .await
        .map_err(|e| {
            WasmHostError::from(e)
                .with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile))
        })?;
        verified_res.inspect_err(|_| {
            self.record_ledger_event("wasm.rejected", name, digest, Some(key_id));
        })
    }

    pub fn compile_signed_bytes(
        &self,
        name: impl Into<String>,
        bytes: &[u8],
        envelope: &WasmSignatureEnvelope,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = name.into();
        let digest = blake3_hash(bytes);
        let verified = self.verify_envelope_with_digest_sync(&name, digest, envelope)?;
        self.compile_verified_bytes_inner(name, bytes, verified.digest, verified.signer_key_id)
    }

    pub async fn compile_signed_bytes_async(
        &self,
        name: impl Into<String>,
        bytes: Vec<u8>,
        envelope: WasmSignatureEnvelope,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = name.into();
        let trust_store = Arc::clone(&self.trust_store);
        let key_id = envelope.key_id;
        let expected_name = name.clone();
        let (bytes, digest, verified_res) = tokio::task::spawn_blocking(move || {
            let digest = blake3_hash(&bytes);
            let res =
                trust_store.verify_envelope_with_digest(digest, &envelope, Some(&expected_name));
            (bytes, digest, res)
        })
        .await
        .map_err(|e| {
            WasmHostError::from(e)
                .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        let verified = verified_res.inspect_err(|_| {
            self.record_ledger_event("wasm.rejected", &name, digest, Some(key_id));
        })?;
        self.compile_verified_bytes_async_inner(
            name,
            bytes,
            verified.digest,
            verified.signer_key_id,
        )
        .await
    }

    fn load_sidecar_envelope_sync(
        &self,
        path: &Path,
        name: &str,
        bytes: &[u8],
        digest: Option<Blake3Hash>,
    ) -> Result<WasmSignatureEnvelope, WasmHostError> {
        let sig_path = WasmSignatureEnvelope::sidecar_path_for(path);
        let reject = || {
            self.record_ledger_event(
                "wasm.rejected",
                name,
                digest.unwrap_or_else(|| blake3_hash(bytes)),
                None,
            );
        };
        let confined = self
            .resolve_confined_path_sync(&sig_path, true)
            .inspect_err(|_| reject())?;
        let sig_bytes =
            read_file_bounded(&confined, self.limits.max_signature_bytes).map_err(|err| {
                reject();
                match err {
                    WasmHostError::Io { path, source } => map_sidecar_read_error(path, source),
                    other => other,
                }
            })?;
        WasmSignatureEnvelope::from_postcard(&sig_bytes).inspect_err(|_| reject())
    }

    async fn load_sidecar_envelope_async(
        &self,
        path: &Path,
        name: &str,
        digest: Blake3Hash,
    ) -> Result<WasmSignatureEnvelope, WasmHostError> {
        let loader = self.clone();
        let owned_path = path.to_path_buf();
        let owned_name = name.to_owned();
        tokio::task::spawn_blocking(move || {
            loader.load_sidecar_envelope_sync(&owned_path, &owned_name, &[], Some(digest))
        })
        .await
        .map_err(|e| {
            WasmHostError::from(e)
                .with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile))
        })?
    }

    pub fn compile_file(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let path = self.resolve_confined_path_sync(path.as_ref(), false)?;
        let bytes = read_file_bounded(&path, self.limits.max_wasm_module_bytes)?;
        validate_wasm_component_header(Some(&path), &bytes)?;
        let name = default_plugin_name_from_path(&path);
        let digest = blake3_hash(&bytes);
        if self.trust_policy == WasmTrustPolicy::Strict {
            let envelope = self.load_sidecar_envelope_sync(&path, &name, &bytes, Some(digest))?;
            let verified = self.verify_envelope_with_digest_sync(&name, digest, &envelope)?;
            return self.compile_verified_bytes_inner(
                name,
                &bytes,
                verified.digest,
                verified.signer_key_id,
            );
        }
        self.compile_verified_bytes_inner(name, &bytes, digest, None)
    }

    pub async fn compile_file_async(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let path = self
            .resolve_confined_path_async(path.as_ref(), false)
            .await?;
        let bytes = read_file_bounded_async(&path, self.limits.max_wasm_module_bytes).await?;
        validate_wasm_component_header(Some(&path), &bytes)?;
        let name = default_plugin_name_from_path(&path);
        let (bytes, digest) = hash_bytes_async(&name, bytes).await?;
        if self.trust_policy == WasmTrustPolicy::Strict {
            let envelope = self
                .load_sidecar_envelope_async(&path, &name, digest)
                .await?;
            let verified = self
                .verify_envelope_with_digest_async(&name, digest, envelope)
                .await?;
            return self
                .compile_verified_bytes_async_inner(
                    name,
                    bytes,
                    verified.digest,
                    verified.signer_key_id,
                )
                .await;
        }
        self.compile_verified_bytes_async_inner(name, bytes, digest, None)
            .await
    }

    async fn verify_manifest_async(
        &self,
        name: &str,
        manifest: &WasmPluginManifest,
        bytes: Vec<u8>,
        digest: Option<Blake3Hash>,
    ) -> Result<(Vec<u8>, VerifiedWasmArtifact), WasmHostError> {
        let manifest_owned = manifest.clone();
        let signature_verifier = self.signature_verifier.clone();
        let trust_store = Arc::clone(&self.trust_store);
        let ledger = Arc::clone(&self.ledger);
        let (bytes, verify_res) = tokio::task::spawn_blocking(move || {
            let d = digest.unwrap_or_else(|| blake3_hash(&bytes));
            let res = verify_manifest_integrity_with_known_digest(
                &manifest_owned,
                &bytes,
                d,
                signature_verifier.as_ref(),
                trust_store.as_ref(),
                ledger.as_ref(),
            );
            (bytes, res)
        })
        .await
        .map_err(|e| {
            WasmHostError::from(e)
                .with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile))
        })?;
        Ok((bytes, verify_res?))
    }

    pub fn compile_bytes_with_manifest(
        &self,
        manifest: &WasmPluginManifest,
        bytes: &[u8],
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let verified = verify_manifest_integrity_with_known_digest(
            manifest,
            bytes,
            blake3_hash(bytes),
            self.signature_verifier.as_ref(),
            self.trust_store.as_ref(),
            self.ledger.as_ref(),
        )?;
        let name = resolve_manifest_plugin_name(manifest, None);
        let signer_key_id = self.prepare_manifest_bytes(manifest, &name, verified)?;
        self.compile_verified_bytes_inner(name, bytes, verified.digest, signer_key_id)
    }

    pub async fn compile_bytes_with_manifest_async(
        &self,
        manifest: &WasmPluginManifest,
        bytes: Vec<u8>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = resolve_manifest_plugin_name(manifest, None);
        let (bytes, verified) = self
            .verify_manifest_async(&name, manifest, bytes, None)
            .await?;
        let signer_key_id = self.prepare_manifest_bytes(manifest, &name, verified)?;
        self.compile_verified_bytes_async_inner(name, bytes, verified.digest, signer_key_id)
            .await
    }

    pub fn compile_file_with_manifest(
        &self,
        path: impl AsRef<Path>,
        manifest: &WasmPluginManifest,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let path = self.resolve_confined_path_sync(path.as_ref(), false)?;
        let bytes = read_file_bounded(&path, self.limits.max_wasm_module_bytes)?;
        validate_wasm_component_header(Some(&path), &bytes)?;
        let digest = blake3_hash(&bytes);
        let verified = verify_manifest_integrity_with_known_digest(
            manifest,
            &bytes,
            digest,
            self.signature_verifier.as_ref(),
            self.trust_store.as_ref(),
            self.ledger.as_ref(),
        )?;
        let name = resolve_manifest_plugin_name(manifest, Some(&path));
        let signer_key_id = if self.trust_policy == WasmTrustPolicy::Strict
            && manifest.signature.is_none()
        {
            let envelope = self.load_sidecar_envelope_sync(&path, &name, &bytes, Some(digest))?;
            self.verify_envelope_with_digest_sync(&name, digest, &envelope)?
                .signer_key_id
        } else {
            verified.signer_key_id
        };
        self.compile_verified_bytes_inner(name, &bytes, verified.digest, signer_key_id)
    }

    pub async fn compile_file_with_manifest_if_changed_async(
        &self,
        path: impl AsRef<Path>,
        manifest: &WasmPluginManifest,
        skip_if_digest: Option<Blake3Hash>,
    ) -> Result<Option<CompiledWasmPlugin>, WasmHostError> {
        let path = self
            .resolve_confined_path_async(path.as_ref(), false)
            .await?;
        let bytes = read_file_bounded_async(&path, self.limits.max_wasm_module_bytes).await?;
        validate_wasm_component_header(Some(&path), &bytes)?;
        let name = resolve_manifest_plugin_name(manifest, Some(&path));
        let (bytes, digest) = hash_bytes_async(&name, bytes).await?;
        let (bytes, verified) = self
            .verify_manifest_async(&name, manifest, bytes, Some(digest))
            .await?;
        let signer_key_id =
            if self.trust_policy == WasmTrustPolicy::Strict && manifest.signature.is_none() {
                let envelope = self
                    .load_sidecar_envelope_async(&path, &name, digest)
                    .await?;
                self.verify_envelope_with_digest_async(&name, digest, envelope)
                    .await?
                    .signer_key_id
            } else {
                verified.signer_key_id
            };
        if let Some(active_digest) = skip_if_digest
            && active_digest != Blake3Hash::ZERO
            && active_digest == digest
        {
            return Ok(None);
        }
        self.compile_verified_bytes_async_inner(name, bytes, digest, signer_key_id)
            .await
            .map(Some)
    }

    pub async fn compile_file_with_manifest_async(
        &self,
        path: impl AsRef<Path>,
        manifest: &WasmPluginManifest,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        Ok(self
            .compile_file_with_manifest_if_changed_async(path, manifest, None)
            .await?
            .expect("None skip must compile"))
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

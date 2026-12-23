use crate::abi::{
    FsWatchEvent, HttpRequestEnvelope, HttpResponseEnvelope, SsrHeadElement, WasmConfigEntry,
    WasmConfigField, WasmConfigValue, WasmPluginAbiVersion, WasmPluginConfig, decode_postcard,
    encode_postcard,
};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
use crate::host::{
    CapabilitySource, PluginResourceRegistry, SharedWasmEvent, WasmCapabilitySet, WasmFsScope,
    WasmStoreState, estimate_wit_config_schema_bytes, from_wit_config_schema,
    from_wit_head_element, from_wit_http_response, to_wit_config_entries, to_wit_http_request,
    to_wit_page_info, to_wit_watch_event, v2, wit_head_element_byte_len,
};
use crate::limits::{
    DEFAULT_FUEL_ASYNC_YIELD_INTERVAL, StoreDropTracker, WasmDiskCacheConfig, WasmResourceLimits,
    WasmResourceProfile,
};
use crate::manifest::{
    WasmConfigSchema, WasmManifestSignature, WasmPluginManifest, WasmWasiPolicy, format_sha256_hex,
    parse_blake3_hex, parse_sha256_hex, read_regular_file_bounded_io,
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
use cordis_spec::ConfigValue;
use futures_util::future::join_all;
use serde::{Serialize, de::DeserializeOwned};
use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, mpsc, watch};
use wasmtime::component::{Component as WasmComponent, Instance, Linker};
use wasmtime::{
    Cache, CacheConfig, Config, Engine, EngineWeak, InstanceAllocationStrategy,
    PoolingAllocationConfig, Store, Trap, UpdateDeadline,
};

pub type WasmEventDropHook = Arc<dyn Fn(&str) + Send + Sync + 'static>;
pub type WasmPluginErrorHook = Arc<dyn Fn(&WasmHostError) + Send + Sync + 'static>;
pub type WasmSignatureVerifier = Arc<
    dyn Fn(&[u8], &WasmPluginManifest, &WasmManifestSignature) -> Result<(), String>
        + Send
        + Sync
        + 'static,
>;
type GuestSchemaCell = Arc<OnceLock<Option<Arc<WasmConfigSchema>>>>;
type PluginPreV2 = v2::PluginPre<WasmStoreState>;
type InFlightCompileOutcome = Option<Result<CachedPluginEntry, String>>;
type InFlightCompileSender = watch::Sender<InFlightCompileOutcome>;
type InFlightCompileMap = Arc<Mutex<HashMap<Blake3Hash, InFlightCompileSender>>>;
type PendingDiskCacheWarning = (Option<PathBuf>, String);
const WASM_MAGIC: &[u8] = b"\0asm";
const WASM_CORE_MODULE_VERSION: &[u8] = b"\x01\x00\x00\x00";
const WASM_COMPONENT_MODEL_VERSION: &[u8] = b"\x0d\x00\x01\x00";
const WASM_LEDGER_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:ledger:v1\0";
static NEXT_DISK_CACHE_PROBE_ID: AtomicU64 = AtomicU64::new(1);
#[derive(Clone)]
struct CachedPluginEntry {
    plugin_pre: Arc<PluginPreV2>,
    guest_schema: GuestSchemaCell,
}
#[derive(Clone)]
pub struct CompiledWasmPlugin {
    name: String,
    digest: Blake3Hash,
    signer_key_id: Option<Blake3Hash>,
    plugin_pre: Arc<PluginPreV2>,
    guest_schema: GuestSchemaCell,
}
impl CompiledWasmPlugin {
    pub fn name(&self) -> &str {
        &self.name
    }
    #[inline]
    pub fn abi_version(&self) -> WasmPluginAbiVersion {
        WasmPluginAbiVersion::V0_2_0
    }
    pub fn digest(&self) -> Blake3Hash {
        self.digest
    }
    pub fn signer_key_id(&self) -> Option<Blake3Hash> {
        self.signer_key_id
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
    fn insert(&mut self, key: Blake3Hash, plugin_pre: Arc<PluginPreV2>) -> CachedPluginEntry {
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
            && let Some(lru) = self
                .entries
                .iter()
                .min_by_key(|(_, (t, _))| *t)
                .map(|(k, _)| *k)
        {
            self.entries.remove(&lru);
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
#[doc(hidden)]
pub struct InFlightCompileGuard {
    map: InFlightCompileMap,
    digest: Blake3Hash,
    tx: InFlightCompileSender,
    active: bool,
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
        WasmPluginAbiVersion::V0_2_0
    }
    pub fn init_output_bytes(&self) -> &[u8] {
        &self.init_output
    }
    fn decode_ctx(&self, ev: Option<&str>) -> WasmErrorContext {
        let ctx = WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Decode);
        ev.map_or(ctx.clone(), |e| ctx.with_event(e))
    }
    pub fn decode_init_output<T: DeserializeOwned>(&self) -> Result<T, WasmHostError> {
        decode_postcard(&self.init_output).map_err(|e| e.with_context(self.decode_ctx(None)))
    }
    pub async fn call_event(
        &self,
        event_name: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, WasmHostError> {
        self.call_event_with_hops(event_name, &payload, 0).await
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
        let disposed = || {
            WasmHostError::GuestError(format!("plugin \"{}\" has been disposed", self.plugin_name))
                .with_context(ev_ctx())
        };
        if self.pool.disposed.load(Ordering::Acquire) {
            return Err(disposed());
        }
        let _permit = self.pool.permits.acquire().await.map_err(|_| disposed())?;
        if self.pool.disposed.load(Ordering::Acquire) {
            return Err(disposed());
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
            Some(l) => l,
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
            let rem = live.store.get_fuel().unwrap_or(initial_fuel);
            obs.record_invocation(
                initial_fuel.saturating_sub(rem),
                u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
            );
        }
        match result {
            Ok(guest_res) => {
                live.store.data_mut().flush_stdio();
                live.store.data_mut().set_active_event_hops(0);
                if !self.pool.disposed.load(Ordering::Acquire)
                    && !self.pool.factory.aborted.load(Ordering::Acquire)
                {
                    self.pool.lock_idle().push(live);
                } else {
                    drop(live);
                }
                guest_res.map_err(|msg| WasmHostError::GuestError(msg).with_context(ev_ctx()))
            }
            Err(err) => {
                let ex = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
                let limits = live.limits.clone();
                drop(live);
                Err(contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Event,
                    Some(event_name),
                    &limits,
                    err,
                    ex,
                ))
            }
        }
    }
    fn check_return_size(&self, ev: &str, actual: usize, max: usize) -> Result<(), WasmHostError> {
        if actual > max {
            return Err(WasmHostError::PayloadTooLarge {
                actual_bytes: actual,
                max_bytes: max,
            }
            .with_context(self.decode_ctx(Some(ev))));
        }
        Ok(())
    }
    async fn call_event_with_hops(
        &self,
        ev: &str,
        payload: &[u8],
        hops: u8,
    ) -> Result<Vec<u8>, WasmHostError> {
        let bytes = self
            .run_pooled_call(ev, hops, async |live| {
                live.bindings
                    .cordis_plugin_lifecycle()
                    .call_on_event(&mut live.store, ev, payload)
                    .await
            })
            .await?;
        self.check_return_size(ev, bytes.len(), self.pool.factory.limits.max_payload_bytes)?;
        Ok(bytes)
    }
    pub async fn call_http_request(
        &self,
        ev: &str,
        req: &HttpRequestEnvelope,
    ) -> Result<HttpResponseEnvelope, WasmHostError> {
        let wit_req = to_wit_http_request(req);
        let wit_resp = self
            .run_pooled_call(ev, 0, async |live| {
                live.bindings
                    .cordis_plugin_lifecycle()
                    .call_on_http_request(&mut live.store, ev, &wit_req)
                    .await
            })
            .await?;
        let total = wit_resp
            .headers
            .iter()
            .fold(2usize.saturating_add(wit_resp.body.len()), |a, h| {
                a.saturating_add(h.name.len()).saturating_add(h.value.len())
            });
        self.check_return_size(ev, total, self.pool.factory.limits.max_payload_bytes)?;
        Ok(from_wit_http_response(wit_resp))
    }
    pub async fn call_fs_watch(&self, ev: &str, event: &FsWatchEvent) -> Result<(), WasmHostError> {
        let wit_ev = to_wit_watch_event(event);
        self.run_pooled_call(ev, 1, async |live| {
            live.bindings
                .cordis_plugin_lifecycle()
                .call_on_fs_watch(&mut live.store, ev, &wit_ev)
                .await
        })
        .await
    }
    pub async fn call_ssr_head(
        &self,
        ev: &str,
        path: &str,
        title: &str,
    ) -> Result<Vec<SsrHeadElement>, WasmHostError> {
        self.call_ssr_head_bounded(ev, path, title, self.pool.factory.limits.max_payload_bytes)
            .await
    }
    pub(crate) async fn call_ssr_head_bounded(
        &self,
        ev: &str,
        path: &str,
        title: &str,
        max_bytes: usize,
    ) -> Result<Vec<SsrHeadElement>, WasmHostError> {
        let page = to_wit_page_info(path, title);
        let els = self
            .run_pooled_call(ev, 0, async |live| {
                live.bindings
                    .cordis_plugin_lifecycle()
                    .call_on_ssr_head(&mut live.store, ev, &page)
                    .await
            })
            .await?;
        let (mut total, mut out) = (0usize, Vec::with_capacity(els.len().min(64)));
        for el in els {
            total = total.saturating_add(wit_head_element_byte_len(&el));
            self.check_return_size(ev, total, max_bytes)?;
            out.push(from_wit_head_element(el));
        }
        Ok(out)
    }
    pub async fn call_ssr_slot(
        &self,
        ev: &str,
        slot_name: &str,
        props: &[WasmConfigEntry],
    ) -> Result<String, WasmHostError> {
        let wit_props = to_wit_config_entries(props);
        let html = self
            .run_pooled_call(ev, 0, async |live| {
                live.bindings
                    .cordis_plugin_lifecycle()
                    .call_on_ssr_slot(&mut live.store, ev, slot_name, &wit_props)
                    .await
            })
            .await?;
        self.check_return_size(ev, html.len(), self.pool.factory.limits.max_payload_bytes)?;
        Ok(html)
    }
    pub async fn call_event_typed<Req: Serialize + ?Sized, Res: DeserializeOwned>(
        &self,
        ev: &str,
        req: &Req,
    ) -> Result<Res, WasmHostError> {
        let bytes = self.call_event(ev, encode_postcard(req)?).await?;
        decode_postcard(&bytes).map_err(|e| e.with_context(self.decode_ctx(Some(ev))))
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
    pub fn with_handle(h: WasmPluginHandle) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Some(h))),
        }
    }
    pub fn set(&self, h: WasmPluginHandle) {
        *self.inner.write().unwrap_or_else(|p| p.into_inner()) = Some(h);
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
    pub fn with_on_event_dropped<F: Fn(&str) + Send + Sync + 'static>(self, h: F) -> Self {
        self.set_on_event_dropped(h);
        self
    }
    pub fn set_on_event_dropped<F: Fn(&str) + Send + Sync + 'static>(&self, h: F) {
        *self
            .on_event_dropped
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(h));
    }
    pub fn with_on_error<F: Fn(&WasmHostError) + Send + Sync + 'static>(self, h: F) -> Self {
        self.set_on_error(h);
        self
    }
    pub fn set_on_error<F: Fn(&WasmHostError) + Send + Sync + 'static>(&self, h: F) {
        *self.on_error.lock().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(h));
    }
    fn record_handle(&self, h: WasmPluginHandle) {
        *self.latest_handle.lock().unwrap_or_else(|p| p.into_inner()) = Some(h);
    }
    pub(crate) fn record_dropped_event(&self, topic: &str) {
        self.dropped_events.fetch_add(1, Ordering::Release);
        if let Some(h) = self
            .on_event_dropped
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            h(topic);
        }
    }
    fn record_invocation(&self, fuel: u64, us: u64) {
        self.invocation_count.fetch_add(1, Ordering::Release);
        self.total_fuel_consumed.fetch_add(fuel, Ordering::Release);
        self.last_fuel_consumed.store(fuel, Ordering::Release);
        self.total_latency_us.fetch_add(us, Ordering::Release);
        self.max_latency_us.fetch_max(us, Ordering::AcqRel);
    }
    pub(crate) fn record_error(&self, err: &WasmHostError) {
        self.error_count.fetch_add(1, Ordering::Release);
        if let Some(h) = self
            .on_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            h(err);
        }
    }
}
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
        v => Err(WasmHostError::InvalidArtifact {
            message: format!(
                "{label} has unsupported WebAssembly header version {v:02x?}; expected Component Model header {WASM_COMPONENT_MODEL_VERSION:02x?}"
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
fn resolve_manifest_plugin_name(m: &WasmPluginManifest, path: Option<&Path>) -> String {
    if m.name.trim().is_empty() {
        path.map_or_else(|| "wasm-plugin".to_owned(), default_plugin_name_from_path)
    } else {
        m.name.clone()
    }
}
fn has_wasm_sig_suffix(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().ends_with(".wasm.sig"))
}
fn check_confined_target(
    path: &Path,
    root: &Path,
    target: &Path,
    is_sig: bool,
) -> Result<(), WasmHostError> {
    let kind = if is_sig { "signature" } else { "module" };
    if !target.starts_with(root) || target == root {
        return Err(WasmHostError::CapabilityDenied(format!(
            "wasm {kind} path {} resolves to {} which escapes configured module root {}",
            path.display(),
            target.display(),
            root.display()
        )));
    }
    if is_sig {
        if !has_wasm_sig_suffix(target) {
            return Err(WasmHostError::CapabilityDenied(format!(
                "wasm signature path {} resolves to {} which lacks required .wasm.sig suffix",
                path.display(),
                target.display()
            )));
        }
    } else {
        validate_wasm_file_path(target)?;
    }
    Ok(())
}
async fn read_file_bounded_async(path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || read_regular_file_bounded_io(&owned, max_bytes))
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
    plugin: &str,
    digest: Blake3Hash,
    signer: Option<Blake3Hash>,
) {
    let mut h = Blake3Hasher::new();
    h.update(WASM_LEDGER_PAYLOAD_DOMAIN)
        .update_len_prefixed(kind.as_bytes())
        .update_len_prefixed(plugin.as_bytes())
        .update(digest.as_bytes());
    match signer {
        Some(k) => {
            h.update(&[1u8]).update(k.as_bytes());
        }
        None => {
            h.update(&[0u8]);
        }
    }
    ledger
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .append(kind, h.finalize());
}
fn verify_manifest_integrity_with_known_digest(
    manifest: &WasmPluginManifest,
    wasm_bytes: &[u8],
    digest: Blake3Hash,
    sig_verifier: Option<&WasmSignatureVerifier>,
    trust_store: &WasmTrustStore,
    ledger: &Mutex<IntegrityLedger>,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
    manifest.validate()?;
    let reject = || record_wasm_ledger_event(ledger, "wasm.rejected", &manifest.name, digest, None);
    if let Some(ref hex) = manifest.expected_blake3 {
        let expected = parse_blake3_hex(hex)?;
        if digest != expected {
            reject();
            return Err(WasmHostError::DigestMismatch {
                expected,
                actual: digest,
            });
        }
    }
    if let Some(ref hex) = manifest.expected_sha256 {
        let expected = parse_sha256_hex(hex)?;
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
        if let Some(v) = sig_verifier {
            v(wasm_bytes, manifest, sig).map_err(|reason| {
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
            signer_key_id = Some(
                verify_manifest_ml_dsa_65_signature_with_digest(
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
                })?,
            );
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
    } else if let Err(le) = events.emit::<ErrorEvent>(&report) {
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
    if let Some(trap) = err
        .downcast_ref::<Trap>()
        .copied()
        .or_else(|| err.chain().find_map(|c| c.downcast_ref::<Trap>().copied()))
    {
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
        if [
            "growing memory",
            "memory growth",
            "memory minimum size",
            "memory limit",
            "maximum memory size",
            "exceeds the maximum",
        ]
        .iter()
        .any(|k| msg.contains(k))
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
    plugin: &str,
    stage: WasmLifecycleStage,
    event: Option<&str>,
    limits: &WasmResourceLimits,
    err: wasmtime::Error,
    stderr: Option<String>,
) -> WasmHostError {
    let mut ctx = WasmErrorContext::new(plugin, stage)
        .with_trap(classify_wasmtime_error(&err, limits, stage));
    if let Some(ev) = event {
        ctx = ctx.with_event(ev);
    }
    if let Some(ex) = stderr {
        ctx = ctx.with_stderr_excerpt(ex);
    }
    WasmHostError::Wasmtime(err).with_context(ctx)
}
struct EpochTickerEntry {
    engine: EngineWeak,
    tick_epoch: Arc<AtomicU64>,
    interval: Duration,
    next_tick: Instant,
}
struct EpochTickerRegistry {
    entries: Vec<EpochTickerEntry>,
    generation: u64,
}
struct SharedEpochTicker {
    registry: Mutex<EpochTickerRegistry>,
    notify: Condvar,
}
static SHARED_EPOCH_TICKER: OnceLock<Arc<SharedEpochTicker>> = OnceLock::new();
fn shared_epoch_ticker() -> &'static Arc<SharedEpochTicker> {
    SHARED_EPOCH_TICKER.get_or_init(|| {
        let state = Arc::new(SharedEpochTicker {
            registry: Mutex::new(EpochTickerRegistry {
                entries: Vec::new(),
                generation: 0,
            }),
            notify: Condvar::new(),
        });
        let worker_state = Arc::clone(&state);
        let _ = std::thread::Builder::new()
            .name("cordis-wasm-epoch-ticker".to_owned())
            .spawn(move || {
                let mut to_tick: Vec<(Engine, Arc<AtomicU64>)> = Vec::new();
                let mut to_drop: Vec<Engine> = Vec::new();
                loop {
                    let (gen_before, earliest) = {
                        let mut guard = worker_state
                            .registry
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        let now = Instant::now();
                        let mut earliest: Option<Instant> = None;
                        guard.entries.retain_mut(|entry| {
                            let Some(engine) = entry.engine.upgrade() else {
                                return false;
                            };
                            if now >= entry.next_tick {
                                entry.next_tick = now + entry.interval;
                                to_tick.push((engine, Arc::clone(&entry.tick_epoch)));
                            } else {
                                to_drop.push(engine);
                            }
                            earliest = Some(match earliest {
                                Some(cur) => cur.min(entry.next_tick),
                                None => entry.next_tick,
                            });
                            true
                        });
                        (guard.generation, earliest)
                    };
                    for (engine, tick_epoch) in to_tick.drain(..) {
                        tick_epoch.fetch_add(1, Ordering::Release);
                        engine.increment_epoch();
                    }
                    to_drop.clear();
                    let guard = worker_state
                        .registry
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if guard.generation != gen_before {
                        continue;
                    }
                    match earliest {
                        None => {
                            drop(
                                worker_state
                                    .notify
                                    .wait(guard)
                                    .unwrap_or_else(|e| e.into_inner()),
                            );
                        }
                        Some(deadline) => {
                            let now = Instant::now();
                            if deadline > now {
                                drop(
                                    worker_state
                                        .notify
                                        .wait_timeout(
                                            guard,
                                            deadline.saturating_duration_since(now),
                                        )
                                        .unwrap_or_else(|e| e.into_inner()),
                                );
                            }
                        }
                    }
                }
            });
        state
    })
}
fn register_epoch_ticker(engine: &Engine, tick_epoch: Arc<AtomicU64>, interval: Duration) {
    let interval = interval.max(Duration::from_nanos(1));
    let ticker = shared_epoch_ticker();
    let mut guard = ticker.registry.lock().unwrap_or_else(|e| e.into_inner());
    guard.entries.push(EpochTickerEntry {
        engine: engine.weak(),
        tick_epoch,
        interval,
        next_tick: Instant::now() + interval,
    });
    guard.generation = guard.generation.wrapping_add(1);
    ticker.notify.notify_one();
}
fn config_value_to_wasm(v: ConfigValue, nodes: &mut Vec<WasmConfigValue>) -> WasmConfigValue {
    match v {
        ConfigValue::Null => WasmConfigValue::Null,
        ConfigValue::Bool(b) => WasmConfigValue::Bool(b),
        ConfigValue::Int(i) => WasmConfigValue::Int(i),
        ConfigValue::Float(f) => WasmConfigValue::Float(f),
        ConfigValue::String(s) => WasmConfigValue::String(s),
        ConfigValue::Array(items) => WasmConfigValue::Array(
            items
                .into_iter()
                .map(|it| {
                    let w = config_value_to_wasm(it, nodes);
                    let idx = nodes.len() as u32;
                    nodes.push(w);
                    idx
                })
                .collect(),
        ),
        ConfigValue::Object(obj) => WasmConfigValue::Object(
            obj.into_entries()
                .into_iter()
                .map(|(k, val)| {
                    let w = config_value_to_wasm(val, nodes);
                    let idx = nodes.len() as u32;
                    nodes.push(w);
                    WasmConfigField { key: k, node: idx }
                })
                .collect(),
        ),
        ConfigValue::RawValue(inner) => config_value_to_wasm(*inner, nodes),
        ConfigValue::JsExpr(s) => WasmConfigValue::String(s),
        ConfigValue::Opaque(_) => WasmConfigValue::Null,
    }
}
fn extract_typed_config(
    raw: &Arc<dyn Any + Send + Sync>,
    max_bytes: usize,
) -> Result<Vec<WasmConfigEntry>, CoreError> {
    let entries = if let Some(cfg) = raw.downcast_ref::<WasmPluginConfig>() {
        if let Some(e) = cfg.entries() {
            e.to_vec()
        } else if !cfg.as_bytes().is_empty()
            && let Ok(ConfigValue::Object(obj)) = decode_postcard::<ConfigValue>(cfg.as_bytes())
        {
            obj.into_entries()
                .into_iter()
                .map(|(k, v)| {
                    let mut nodes = Vec::new();
                    let value = config_value_to_wasm(v, &mut nodes);
                    WasmConfigEntry {
                        key: k,
                        value,
                        nodes,
                    }
                })
                .collect()
        } else {
            Vec::new()
        }
    } else if let Some(entries) = raw.downcast_ref::<Vec<WasmConfigEntry>>() {
        entries.clone()
    } else if raw.downcast_ref::<()>().is_some() {
        Vec::new()
    } else {
        return Err(CoreError::custom(
            "WASM 0.2.0 plugin config must be WasmPluginConfig, Vec<WasmConfigEntry>, or ()",
        ));
    };
    let est = entries
        .iter()
        .fold(0usize, |a, e| a.saturating_add(e.estimated_bytes()));
    if est > max_bytes {
        return Err(CoreError::custom(format!(
            "typed config size {est} exceeds maximum allowed {max_bytes} bytes"
        )));
    }
    Ok(entries)
}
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
fn log_disk_cache_fallback_warning(logger: &LoggerService, dir: Option<&Path>, error: &str) {
    let mut b = BTreeMap::from([
        ("error".to_owned(), LogValue::String(error.to_owned())),
        (
            "fallback".to_owned(),
            LogValue::String("memory_only".to_owned()),
        ),
    ]);
    if let Some(d) = dir {
        b.insert(
            "directory".to_owned(),
            LogValue::String(d.display().to_string()),
        );
    }
    logger.log_with_bindings(LoggerType::Warn, LoggerLevel::Warn.as_u8(), vec![LogValue::String(format!("failed to initialize Wasmtime persistent disk cache; falling back to memory-only caching: {error}"))], "wasm.disk_cache", None, None, &b);
}
fn resolve_disk_cache_dir(configured: Option<&Path>) -> wasmtime::Result<PathBuf> {
    if let Some(d) = configured {
        return Ok(d.components().collect());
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
        std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()).map(|l| PathBuf::from(l).join("wasmtime")).ok_or_else(|| wasmtime::Error::msg("cannot determine default Wasmtime disk cache directory: LOCALAPPDATA is not set"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(wasmtime::Error::msg(
            "cannot determine default Wasmtime disk cache directory on this platform",
        ))
    }
}
fn prepare_disk_cache_dir(dir: &Path) -> wasmtime::Result<()> {
    let meta = match std::fs::symlink_metadata(dir) {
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
    if meta.file_type().is_symlink() {
        return Err(wasmtime::Error::msg(format!(
            "refusing to use symlink as Wasmtime disk cache directory: {}",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(wasmtime::Error::msg(format!(
            "Wasmtime disk cache path is not a directory: {}",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o022 != 0 {
            return Err(wasmtime::Error::msg(format!(
                "refusing to use group- or world-writable Wasmtime disk cache directory {} (mode {:04o})",
                dir.display(),
                meta.mode() & 0o7777
            )));
        }
    }
    let probe = dir.join(format!(
        ".cordis-wasm-cache-probe-{}-{}",
        std::process::id(),
        NEXT_DISK_CACHE_PROBE_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&probe).map_err(|e| {
        wasmtime::Error::msg(format!(
            "Wasmtime disk cache directory {} is not writable: {e}",
            dir.display()
        ))
    })?;
    #[cfg(unix)]
    let own = {
        use std::os::unix::fs::MetadataExt;
        match file.metadata() {
            Ok(pm) if pm.uid() == meta.uid() => Ok(()),
            Ok(pm) => Err(wasmtime::Error::msg(format!(
                "refusing to use Wasmtime disk cache directory {} owned by uid {} (expected uid {})",
                dir.display(),
                meta.uid(),
                pm.uid()
            ))),
            Err(e) => Err(wasmtime::Error::msg(format!(
                "failed to inspect Wasmtime disk cache probe file {}: {e}",
                probe.display()
            ))),
        }
    };
    #[cfg(not(unix))]
    let own: wasmtime::Result<()> = Ok(());
    drop(file);
    let rm = std::fs::remove_file(&probe);
    own?;
    rm.map_err(|e| {
        wasmtime::Error::msg(format!(
            "failed to remove Wasmtime disk cache probe file {}: {e}",
            probe.display()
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
    let resolved = resolve_disk_cache_dir(cfg.directory.as_deref());
    let reported = resolved
        .as_ref()
        .ok()
        .cloned()
        .or_else(|| cfg.directory.clone());
    let res = resolved.and_then(|dir| {
        prepare_disk_cache_dir(&dir)?;
        let mut cc = CacheConfig::new();
        cc.with_directory(&dir);
        if let Some(i) = cfg.cleanup_interval {
            cc.with_cleanup_interval(i);
        }
        if let Some(l) = cfg.files_total_size_soft_limit {
            cc.with_files_total_size_soft_limit(l);
        }
        Cache::new(cc)
    });
    match res {
        Ok(c) => Ok((Some(c), None)),
        Err(e) if cfg.fallback_to_memory => {
            let msg = e.to_string();
            if let Some(l) = logger {
                log_disk_cache_fallback_warning(l, reported.as_deref(), &msg);
                Ok((None, None))
            } else {
                Ok((None, Some((reported, msg))))
            }
        }
        Err(e) => Err(WasmHostError::from(e)),
    }
}
struct BuiltEngineComponents {
    engine: Engine,
    linker: Arc<Linker<WasmStoreState>>,
    tick_epoch: Arc<AtomicU64>,
    disk_cache: Option<Cache>,
    pending_disk_cache_warning: Option<PendingDiskCacheWarning>,
}
fn build_engine_components(
    limits: &WasmResourceLimits,
    logger: Option<&LoggerService>,
) -> Result<BuiltEngineComponents, WasmHostError> {
    let mut cfg = Config::new();
    cfg.wasm_component_model(true)
        .consume_fuel(true)
        .epoch_interruption(true)
        .max_wasm_stack(limits.max_wasm_stack_bytes)
        .async_stack_size(
            limits
                .max_wasm_stack_bytes
                .saturating_add(1024 * 1024)
                .max(2 * 1024 * 1024),
        );
    let (disk_cache, pending_disk_cache_warning) = match limits.disk_cache.as_ref() {
        Some(c) => init_disk_cache(c, logger)?,
        None => (None, None),
    };
    if let Some(c) = &disk_cache {
        cfg.cache(Some(c.clone()));
    }
    if limits.enable_pooling_allocator {
        let mut p = PoolingAllocationConfig::default();
        let tc = limits.pool_total_component_instances.max(1);
        let mi = u32::try_from(limits.max_instances.max(1)).unwrap_or(u32::MAX);
        let mm = u32::try_from(limits.max_memories.max(1)).unwrap_or(u32::MAX);
        let mt = u32::try_from(limits.max_tables.max(1)).unwrap_or(u32::MAX);
        p.total_component_instances(tc)
            .total_core_instances(tc.saturating_mul(mi).max(tc))
            .total_memories(limits.pool_total_memories.max(1))
            .total_tables(limits.pool_total_tables.max(1))
            .max_memories_per_component(mm)
            .max_memories_per_module(mm)
            .max_tables_per_component(mt)
            .max_tables_per_module(mt)
            .max_core_instances_per_component(mi)
            .max_memory_size(limits.max_memory_bytes)
            .table_elements(limits.max_table_elements as usize);
        cfg.memory_reservation(limits.max_memory_bytes.max(64 * 1024) as u64);
        cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(p));
    }
    let engine = Engine::new(&cfg)?;
    let mut linker = Linker::<WasmStoreState>::new(&engine);
    add_selective_wasi_to_linker_async(&mut linker)?;
    v2::Plugin::add_to_linker::<_, wasmtime::component::HasSelf<_>>(&mut linker, |s| s)?;
    let tick_epoch = Arc::new(AtomicU64::new(0));
    if let Some(interval) = limits.epoch_tick_interval {
        register_epoch_ticker(&engine, Arc::clone(&tick_epoch), interval);
    }
    Ok(BuiltEngineComponents {
        engine,
        linker: Arc::new(linker),
        tick_epoch,
        disk_cache,
        pending_disk_cache_warning,
    })
}
fn instantiate_plugin_pre(
    linker: &Linker<WasmStoreState>,
    component: &WasmComponent,
) -> Result<PluginPreV2, wasmtime::Error> {
    if component
        .get_export_index(None, "cordis:plugin/lifecycle@0.2.0")
        .is_none()
    {
        return Err(wasmtime::Error::msg(
            "ABI mismatch: component must export `cordis:plugin/lifecycle@0.2.0` (legacy 0.1.0 ABI is no longer supported)",
        ));
    }
    let instance_pre = linker.instantiate_pre(component).map_err(|err| wasmtime::Error::msg(format!("ABI mismatch: cordis:plugin@0.2.0 component failed to link against 0.2.0 host imports: {err}")))?;
    v2::PluginPre::new(instance_pre)
}
struct LivePluginInstance {
    store: Store<WasmStoreState>,
    bindings: v2::Plugin,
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
    deadline_tick.store(
        budget.map_or(u64::MAX, |t| {
            tick_epoch.load(Ordering::Acquire).saturating_add(t)
        }),
        Ordering::Release,
    );
    store.set_epoch_deadline(1);
}
fn configure_store(
    engine: &Engine,
    state: WasmStoreState,
    plugin: &str,
    limits: &WasmResourceLimits,
    tick_epoch: &Arc<AtomicU64>,
    aborted: Option<&Arc<AtomicBool>>,
) -> Result<(Store<WasmStoreState>, Arc<AtomicU64>), WasmHostError> {
    let mut store = Store::new(engine, state);
    store.limiter(|s| &mut s.limits);
    let map_inst = |e| {
        contextualize_wasmtime_error(
            plugin,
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
    let yield_iv = match limits.fuel_async_yield_interval {
        Some(0) => Some(1),
        Some(i) => Some(i),
        None if limits.epoch_tick_interval.is_none() => Some(DEFAULT_FUEL_ASYNC_YIELD_INTERVAL),
        None => None,
    };
    store
        .fuel_async_yield_interval(yield_iv)
        .map_err(map_inst)?;
    let deadline_tick = Arc::new(AtomicU64::new(u64::MAX));
    let (tick_cb, dead_cb, abort_cb) = (
        Arc::clone(tick_epoch),
        Arc::clone(&deadline_tick),
        aborted.cloned(),
    );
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
    plugin: &str,
    limits: &WasmResourceLimits,
) -> Result<Option<Arc<WasmConfigSchema>>, WasmHostError> {
    let Some(iface) =
        instance.get_export_index(&mut *store, None, "cordis:plugin/config-schema@0.2.0")
    else {
        return Ok(None);
    };
    let Some(func_idx) = instance.get_export_index(&mut *store, Some(&iface), "schema") else {
        return Ok(None);
    };
    type WitConfigSchema =
        v2::config_schema_bindings::exports::cordis::plugin::config_schema::ConfigSchema;
    let func = instance
        .get_typed_func::<(), (Result<Option<WitConfigSchema>, String>,)>(&mut *store, func_idx)
        .map_err(|e| {
            contextualize_wasmtime_error(
                plugin,
                WasmLifecycleStage::Init,
                Some("config-schema.schema"),
                limits,
                e,
                None,
            )
        })?;
    let (guest_res,) = match func.call_async(&mut *store, ()).await {
        Ok(r) => {
            store.data_mut().flush_stdio();
            r
        }
        Err(e) => {
            let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
            return Err(contextualize_wasmtime_error(
                plugin,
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
            .with_context(WasmErrorContext::new(plugin, WasmLifecycleStage::Init))
    })?
    else {
        return Ok(None);
    };
    let est = estimate_wit_config_schema_bytes(&wit_schema);
    if est > limits.max_payload_bytes {
        return Err(WasmHostError::InvalidManifest(format!(
            "guest config schema payload ({est} bytes) exceeds max_payload_bytes ({})",
            limits.max_payload_bytes
        )));
    }
    let schema = from_wit_config_schema(wit_schema);
    schema.validate()?;
    Ok(Some(Arc::new(schema)))
}
struct InstanceFactory {
    engine: Engine,
    plugin_pre: Arc<PluginPreV2>,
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
    config_entries: Arc<[WasmConfigEntry]>,
}
impl InstanceFactory {
    async fn instantiate_and_init(&self) -> Result<(LivePluginInstance, Vec<u8>), WasmHostError> {
        if let Some(s) = self.manifest_schema.as_deref() {
            s.validate_config_entries(&self.plugin_name, &self.config_entries)?;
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
        let instance = self
            .plugin_pre
            .instance_pre()
            .instantiate_async(&mut store)
            .await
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
        let guest_schema = match self.guest_schema.get() {
            Some(c) => c.clone(),
            None => {
                let p = probe_guest_schema_on_instance(
                    &mut store,
                    &instance,
                    &self.plugin_name,
                    &self.limits,
                )
                .await?;
                let _ = self.guest_schema.set(p.clone());
                self.guest_schema.get().cloned().unwrap_or(p)
            }
        };
        if let Some(s) = guest_schema.as_deref() {
            s.validate_config_entries(&self.plugin_name, &self.config_entries)?;
        }
        let bindings = v2::Plugin::new(&mut store, &instance).map_err(|e| {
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
        let wit_entries = to_wit_config_entries(&self.config_entries);
        let init_output =
            match bindings
                .cordis_plugin_lifecycle()
                .call_init(&mut store, &wit_entries)
                .await
            {
                Ok(Ok(out)) => {
                    store.data_mut().flush_stdio();
                    out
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
    env: &SharedWasmEvent,
) -> Result<Vec<u8>, WasmHostError> {
    if let Some(fs_ev) = &env.fs_watch_event {
        handle
            .call_fs_watch(&env.event_name, fs_ev)
            .await
            .map(|()| Vec::new())
    } else {
        handle
            .call_event_with_hops(&env.event_name, &env.payload, env.hops)
            .await
    }
}
fn handle_delivery_err(
    alive: bool,
    obs: &Option<WasmPluginObserver>,
    ctx: &Context,
    err: &WasmHostError,
) -> bool {
    if !alive {
        return false;
    }
    if let Some(o) = obs {
        o.record_error(err);
    }
    report_delivery_error(ctx, err);
    true
}
fn clamp_wasi_with_limits(
    policy: &WasmWasiPolicy,
    ceiling: &WasmWasiPolicy,
    l: &WasmResourceLimits,
) -> WasmWasiPolicy {
    policy.clamp_to(
        ceiling,
        l.wasi_allow_stdout,
        l.wasi_allow_stderr,
        l.wasi_allow_env,
        l.wasi_allow_args,
        l.wasi_allow_wall_clock,
        l.wasi_allow_monotonic_clock,
        l.max_wasi_env_entries,
        l.max_wasi_args,
        l.effective_max_stdio_line_bytes(),
        l.effective_max_stdio_buffer_bytes(),
    )
}
#[derive(Clone)]
pub struct WasmPluginLoader {
    engine: Engine,
    linker: Arc<Linker<WasmStoreState>>,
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
        let dw = WasmWasiPolicy::bounded_logger();
        let wasi_policy = clamp_wasi_with_limits(&dw, &dw, &limits);
        let cap = limits.max_cached_components;
        Ok(Self {
            engine: built.engine,
            linker: built.linker,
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
            component_cache: Arc::new(Mutex::new(ComponentLruCache::new(cap))),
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
        self.linker = built.linker;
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
    pub fn with_disk_cache_dir(self, dir: impl Into<PathBuf>) -> Result<Self, WasmHostError> {
        let mut c = self.limits.disk_cache.clone().unwrap_or_default();
        c.enabled = true;
        c.directory = Some(dir.into());
        self.with_disk_cache(c)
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
    pub fn with_trust_policy(mut self, p: WasmTrustPolicy) -> Self {
        self.trust_policy = p;
        self
    }
    pub fn with_trust_store(mut self, s: WasmTrustStore) -> Self {
        self.trust_store = Arc::new(s);
        self
    }
    pub fn with_trusted_key(mut self, pk: MlDsa65PublicKey) -> Self {
        let mut s = (*self.trust_store).clone();
        s.insert(pk);
        self.trust_store = Arc::new(s);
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
    pub fn tick_epoch(&self) -> u64 {
        self.tick_epoch.load(Ordering::Acquire)
    }
    #[doc(hidden)]
    pub fn shared_epoch_ticker_entry_count() -> usize {
        SHARED_EPOCH_TICKER.get().map_or(0, |t| {
            t.registry
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entries
                .len()
        })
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
        name: &str,
        digest: Blake3Hash,
        signer: Option<Blake3Hash>,
    ) {
        record_wasm_ledger_event(&self.ledger, kind, name, digest, signer);
    }
    pub fn with_fs_scope(mut self, fs_scope: WasmFsScope) -> Self {
        self.fs_scope = Some(fs_scope);
        self
    }
    pub fn fs_scope(&self) -> Option<&WasmFsScope> {
        self.fs_scope.as_ref()
    }
    pub fn with_logger(mut self, logger: Arc<LoggerService>) -> Self {
        if let Some((dir, msg)) = self
            .pending_disk_cache_warning
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            log_disk_cache_fallback_warning(&logger, dir.as_deref(), &msg);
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
    pub fn with_allowed_events<I: IntoIterator<Item = S>, S: Into<String>>(mut self, t: I) -> Self {
        self.capabilities = self.capabilities.with_allowed_events(t);
        self
    }
    pub fn with_allowed_outbound_hosts<I: IntoIterator<Item = S>, S: AsRef<str>>(
        mut self,
        h: I,
    ) -> Result<Self, WasmHostError> {
        self.capabilities = self.capabilities.with_allowed_outbound_hosts(h)?;
        Ok(self)
    }
    pub fn with_allowed_env<I: IntoIterator<Item = S>, S: Into<String>>(mut self, k: I) -> Self {
        self.capabilities = self.capabilities.with_allowed_env(k);
        self
    }
    pub fn with_allowed_kv_stores<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        s: I,
    ) -> Self {
        self.capabilities = self.capabilities.with_allowed_kv_stores(s);
        self
    }
    pub fn with_allowed_variables<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        k: I,
    ) -> Self {
        self.capabilities = self.capabilities.with_allowed_variables(k);
        self
    }
    pub fn capabilities(&self) -> &WasmCapabilitySet {
        &self.capabilities
    }
    pub fn with_signature_verifier(mut self, v: WasmSignatureVerifier) -> Self {
        self.signature_verifier = Some(v);
        self
    }
    pub fn resolve_manifest_limits(
        &self,
        m: &WasmPluginManifest,
    ) -> Result<WasmResourceLimits, WasmHostError> {
        self.limits
            .apply_manifest_profile_and_limits(m.profile, m.limits.as_ref())
    }
    pub fn resolve_manifest_wasi_policy(
        &self,
        m: &WasmPluginManifest,
    ) -> Result<WasmWasiPolicy, WasmHostError> {
        let l = self.resolve_manifest_limits(m)?;
        self.resolve_manifest_wasi_policy_with_limits(m, &l)
    }
    fn resolve_manifest_wasi_policy_with_limits(
        &self,
        m: &WasmPluginManifest,
        l: &WasmResourceLimits,
    ) -> Result<WasmWasiPolicy, WasmHostError> {
        let req = match &m.wasi {
            Some(p) => {
                p.validate()?;
                p
            }
            None => &self.wasi_policy,
        };
        Ok(clamp_wasi_with_limits(req, &self.wasi_policy, l))
    }
    pub fn resolve_manifest_fs_scope(
        &self,
        m: &WasmPluginManifest,
    ) -> Result<Option<WasmFsScope>, WasmHostError> {
        match &m.fs_root {
            Some(sub) => {
                let base = self.fs_scope.as_ref().ok_or_else(|| WasmHostError::CapabilityDenied(format!("manifest for plugin {:?} requests fs_root {sub:?} but loader has no workspace WasmFsScope", m.name)))?;
                Ok(Some(base.sub_scope(sub)?))
            }
            None => Ok(self.fs_scope.clone()),
        }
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
    fn build_compiled(
        name: String,
        digest: Blake3Hash,
        signer_key_id: Option<Blake3Hash>,
        c: CachedPluginEntry,
    ) -> CompiledWasmPlugin {
        CompiledWasmPlugin {
            name,
            digest,
            signer_key_id,
            plugin_pre: c.plugin_pre,
            guest_schema: c.guest_schema,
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
        let canon_root = match self.canonical_module_root.get() {
            Some(c) => c.clone(),
            None => {
                let c = std::fs::canonicalize(root).map_err(|e| {
                    WasmHostError::CapabilityDenied(format!(
                        "failed to canonicalize wasm module root {}: {e}",
                        root.display()
                    ))
                })?;
                self.canonical_module_root.get_or_init(|| c).clone()
            }
        };
        let cand = if path.is_absolute() {
            path.to_path_buf()
        } else {
            canon_root.join(path)
        };
        let target = match std::fs::canonicalize(&cand) {
            Ok(t) => t,
            Err(e) if is_sig && e.kind() == std::io::ErrorKind::NotFound => {
                if std::fs::symlink_metadata(&cand).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(WasmHostError::CapabilityDenied(format!(
                        "failed to canonicalize wasm signature path {} within module root {}: {e}",
                        path.display(),
                        canon_root.display()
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
                    canon_root.display()
                )));
            }
        };
        check_confined_target(path, &canon_root, &target, is_sig)?;
        Ok(if is_sig { target } else { cand })
    }
    async fn resolve_confined_path_async(
        &self,
        path: &Path,
        is_sig: bool,
    ) -> Result<PathBuf, WasmHostError> {
        let (loader, owned) = (self.clone(), path.to_path_buf());
        tokio::task::spawn_blocking(move || loader.resolve_confined_path_sync(&owned, is_sig))
            .await
            .map_err(|e| WasmHostError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::other(e.to_string()),
            })?
    }
    fn prepare_manifest_bytes(
        &self,
        m: &WasmPluginManifest,
        name: &str,
        v: VerifiedWasmArtifact,
    ) -> Result<Option<Blake3Hash>, WasmHostError> {
        if self.trust_policy == WasmTrustPolicy::Strict && m.signature.is_none() {
            self.record_ledger_event("wasm.rejected", name, v.digest, None);
            return Err(WasmHostError::UnsignedPluginRejected {
                plugin_name: name.to_owned(),
            });
        }
        Ok(v.signer_key_id)
    }
    fn check_wasm_bytes_len(&self, name: &str, bytes: &[u8]) -> Result<(), WasmHostError> {
        if bytes.len() > self.limits.max_wasm_module_bytes {
            return Err(WasmHostError::PayloadTooLarge {
                actual_bytes: bytes.len(),
                max_bytes: self.limits.max_wasm_module_bytes,
            }
            .with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile)));
        }
        Ok(())
    }
    fn compile_verified_bytes_inner(
        &self,
        name: String,
        bytes: &[u8],
        digest: Blake3Hash,
        signer: Option<Blake3Hash>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        self.check_wasm_bytes_len(&name, bytes)?;
        if let Some(c) = self.lock_cache().get(&digest) {
            return Ok(Self::build_compiled(name, digest, signer, c));
        }
        let ctx = || WasmErrorContext::new(&name, WasmLifecycleStage::Compile);
        validate_wasm_component_header(None, bytes).map_err(|e| e.with_context(ctx()))?;
        let comp = WasmComponent::new(&self.engine, bytes)
            .map_err(|e| WasmHostError::from(e).with_context(ctx()))?;
        let pre = instantiate_plugin_pre(&self.linker, &comp)
            .map_err(|e| WasmHostError::from(e).with_context(ctx()))?;
        let c = self.lock_cache().insert(digest, Arc::new(pre));
        Ok(Self::build_compiled(name, digest, signer, c))
    }
    async fn compile_verified_bytes_async_inner(
        &self,
        name: String,
        bytes: Vec<u8>,
        digest: Blake3Hash,
        signer: Option<Blake3Hash>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        self.check_wasm_bytes_len(&name, &bytes)?;
        if let Some(c) = self.lock_cache().get(&digest) {
            return Ok(Self::build_compiled(name, digest, signer, c));
        }
        let ctx = || WasmErrorContext::new(&name, WasmLifecycleStage::Compile);
        validate_wasm_component_header(None, &bytes).map_err(|e| e.with_context(ctx()))?;
        loop {
            let (mut waiter_rx, mut leader_tx) = (None, None);
            {
                let mut map = self.lock_in_flight();
                if let Some(ex) = map.get(&digest) {
                    waiter_rx = Some(ex.subscribe());
                } else if let Some(c) = self.lock_cache().get(&digest) {
                    return Ok(Self::build_compiled(name, digest, signer, c));
                } else {
                    let (tx, _rx) = watch::channel(None);
                    map.insert(digest, tx.clone());
                    leader_tx = Some(tx);
                }
            }
            if let Some(mut rx) = waiter_rx {
                match rx.wait_for(|v| v.is_some()).await {
                    Ok(g) => match g.as_ref().expect("watch value present") {
                        Ok(c) => return Ok(Self::build_compiled(name, digest, signer, c.clone())),
                        Err(m) => {
                            return Err(WasmHostError::InvalidArtifact { message: m.clone() }
                                .with_context(ctx()));
                        }
                    },
                    Err(_) => continue,
                }
            }
            let tx = leader_tx.expect("leader");
            let mut guard = InFlightCompileGuard {
                map: Arc::clone(&self.in_flight),
                digest,
                tx: tx.clone(),
                active: true,
            };
            self.compile_count.fetch_add(1, Ordering::Release);
            let (engine, linker) = (self.engine.clone(), Arc::clone(&self.linker));
            let res = tokio::task::spawn_blocking(move || {
                instantiate_plugin_pre(&linker, &WasmComponent::new(&engine, &bytes)?)
            })
            .await
            .map_err(|e| WasmHostError::from(e).with_context(ctx()))
            .and_then(|r| r.map_err(|e| WasmHostError::from(e).with_context(ctx())));
            let rm = || {
                let mut map = self.lock_in_flight();
                if map.get(&digest).is_some_and(|e| e.same_channel(&tx)) {
                    map.remove(&digest);
                }
            };
            match res {
                Ok(pre) => {
                    let c = self.lock_cache().insert(digest, Arc::new(pre));
                    rm();
                    guard.active = false;
                    let _ = tx.send(Some(Ok(c.clone())));
                    return Ok(Self::build_compiled(name, digest, signer, c));
                }
                Err(err) => {
                    let msg = err.to_string();
                    rm();
                    guard.active = false;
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
        self.check_wasm_bytes_len(&name, bytes)?;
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
        self.check_wasm_bytes_len(&name, &bytes)?;
        let (bytes, digest) = hash_bytes_async(&name, bytes).await?;
        if self.trust_policy == WasmTrustPolicy::Strict {
            self.record_ledger_event("wasm.rejected", &name, digest, None);
            return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
        }
        self.compile_verified_bytes_async_inner(name, bytes, digest, None)
            .await
    }
    fn verify_envelope_sync(
        &self,
        name: &str,
        digest: Blake3Hash,
        env: &WasmSignatureEnvelope,
    ) -> Result<VerifiedWasmArtifact, WasmHostError> {
        self.trust_store
            .verify_envelope_with_digest(digest, env, Some(name))
            .inspect_err(|_| {
                self.record_ledger_event("wasm.rejected", name, digest, Some(env.key_id))
            })
    }
    async fn verify_envelope_async(
        &self,
        name: &str,
        digest: Blake3Hash,
        env: WasmSignatureEnvelope,
    ) -> Result<VerifiedWasmArtifact, WasmHostError> {
        let (ts, key_id, exp) = (Arc::clone(&self.trust_store), env.key_id, name.to_owned());
        tokio::task::spawn_blocking(move || {
            ts.verify_envelope_with_digest(digest, &env, Some(&exp))
        })
        .await
        .map_err(|e| {
            WasmHostError::from(e)
                .with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile))
        })?
        .inspect_err(|_| self.record_ledger_event("wasm.rejected", name, digest, Some(key_id)))
    }
    pub fn compile_signed_bytes(
        &self,
        name: impl Into<String>,
        bytes: &[u8],
        env: &WasmSignatureEnvelope,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = name.into();
        self.check_wasm_bytes_len(&name, bytes)?;
        let digest = blake3_hash(bytes);
        let v = self.verify_envelope_sync(&name, digest, env)?;
        self.compile_verified_bytes_inner(name, bytes, v.digest, v.signer_key_id)
    }
    pub async fn compile_signed_bytes_async(
        &self,
        name: impl Into<String>,
        bytes: Vec<u8>,
        env: WasmSignatureEnvelope,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = name.into();
        self.check_wasm_bytes_len(&name, &bytes)?;
        let (ts, key_id, exp) = (Arc::clone(&self.trust_store), env.key_id, name.clone());
        let (bytes, digest, res) = tokio::task::spawn_blocking(move || {
            let d = blake3_hash(&bytes);
            let r = ts.verify_envelope_with_digest(d, &env, Some(&exp));
            (bytes, d, r)
        })
        .await
        .map_err(|e| {
            WasmHostError::from(e)
                .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        let v = res.inspect_err(|_| {
            self.record_ledger_event("wasm.rejected", &name, digest, Some(key_id))
        })?;
        self.compile_verified_bytes_async_inner(name, bytes, v.digest, v.signer_key_id)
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
            )
        };
        let confined = self
            .resolve_confined_path_sync(&sig_path, true)
            .inspect_err(|_| reject())?;
        let sig_bytes = read_regular_file_bounded_io(&confined, self.limits.max_signature_bytes)
            .map_err(|err| {
                reject();
                match err {
                    WasmHostError::Io { path, source }
                        if source.kind() == std::io::ErrorKind::NotFound =>
                    {
                        WasmHostError::MissingSignature { path }
                    }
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
        let (loader, p, n) = (self.clone(), path.to_path_buf(), name.to_owned());
        tokio::task::spawn_blocking(move || {
            loader.load_sidecar_envelope_sync(&p, &n, &[], Some(digest))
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
        let bytes = read_regular_file_bounded_io(&path, self.limits.max_wasm_module_bytes)?;
        validate_wasm_component_header(Some(&path), &bytes)?;
        let (name, digest) = (default_plugin_name_from_path(&path), blake3_hash(&bytes));
        let signer = if self.trust_policy == WasmTrustPolicy::Strict {
            let env = self.load_sidecar_envelope_sync(&path, &name, &bytes, Some(digest))?;
            self.verify_envelope_sync(&name, digest, &env)?
                .signer_key_id
        } else {
            None
        };
        self.compile_verified_bytes_inner(name, &bytes, digest, signer)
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
        let signer = if self.trust_policy == WasmTrustPolicy::Strict {
            let env = self
                .load_sidecar_envelope_async(&path, &name, digest)
                .await?;
            self.verify_envelope_async(&name, digest, env)
                .await?
                .signer_key_id
        } else {
            None
        };
        self.compile_verified_bytes_async_inner(name, bytes, digest, signer)
            .await
    }
    async fn verify_manifest_async(
        &self,
        name: &str,
        m: &WasmPluginManifest,
        bytes: Vec<u8>,
        digest: Option<Blake3Hash>,
    ) -> Result<(Vec<u8>, VerifiedWasmArtifact), WasmHostError> {
        let (mo, sv, ts, ledger) = (
            m.clone(),
            self.signature_verifier.clone(),
            Arc::clone(&self.trust_store),
            Arc::clone(&self.ledger),
        );
        let (bytes, res) = tokio::task::spawn_blocking(move || {
            let d = digest.unwrap_or_else(|| blake3_hash(&bytes));
            let r = verify_manifest_integrity_with_known_digest(
                &mo,
                &bytes,
                d,
                sv.as_ref(),
                ts.as_ref(),
                ledger.as_ref(),
            );
            (bytes, r)
        })
        .await
        .map_err(|e| {
            WasmHostError::from(e)
                .with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile))
        })?;
        Ok((bytes, res?))
    }
    pub fn compile_bytes_with_manifest(
        &self,
        m: &WasmPluginManifest,
        bytes: &[u8],
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = resolve_manifest_plugin_name(m, None);
        self.check_wasm_bytes_len(&name, bytes)?;
        let v = verify_manifest_integrity_with_known_digest(
            m,
            bytes,
            blake3_hash(bytes),
            self.signature_verifier.as_ref(),
            self.trust_store.as_ref(),
            self.ledger.as_ref(),
        )?;
        let signer = self.prepare_manifest_bytes(m, &name, v)?;
        self.compile_verified_bytes_inner(name, bytes, v.digest, signer)
    }
    pub async fn compile_bytes_with_manifest_async(
        &self,
        m: &WasmPluginManifest,
        bytes: Vec<u8>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = resolve_manifest_plugin_name(m, None);
        self.check_wasm_bytes_len(&name, &bytes)?;
        let (bytes, v) = self.verify_manifest_async(&name, m, bytes, None).await?;
        let signer = self.prepare_manifest_bytes(m, &name, v)?;
        self.compile_verified_bytes_async_inner(name, bytes, v.digest, signer)
            .await
    }
    pub fn compile_file_with_manifest(
        &self,
        path: impl AsRef<Path>,
        m: &WasmPluginManifest,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let path = self.resolve_confined_path_sync(path.as_ref(), false)?;
        let bytes = read_regular_file_bounded_io(&path, self.limits.max_wasm_module_bytes)?;
        validate_wasm_component_header(Some(&path), &bytes)?;
        let digest = blake3_hash(&bytes);
        let v = verify_manifest_integrity_with_known_digest(
            m,
            &bytes,
            digest,
            self.signature_verifier.as_ref(),
            self.trust_store.as_ref(),
            self.ledger.as_ref(),
        )?;
        let name = resolve_manifest_plugin_name(m, Some(&path));
        let signer = if self.trust_policy == WasmTrustPolicy::Strict && m.signature.is_none() {
            let env = self.load_sidecar_envelope_sync(&path, &name, &bytes, Some(digest))?;
            self.verify_envelope_sync(&name, digest, &env)?
                .signer_key_id
        } else {
            v.signer_key_id
        };
        self.compile_verified_bytes_inner(name, &bytes, v.digest, signer)
    }
    pub async fn compile_file_with_manifest_if_changed_async(
        &self,
        path: impl AsRef<Path>,
        m: &WasmPluginManifest,
        skip_if_digest: Option<Blake3Hash>,
    ) -> Result<Option<CompiledWasmPlugin>, WasmHostError> {
        let path = self
            .resolve_confined_path_async(path.as_ref(), false)
            .await?;
        let bytes = read_file_bounded_async(&path, self.limits.max_wasm_module_bytes).await?;
        validate_wasm_component_header(Some(&path), &bytes)?;
        let name = resolve_manifest_plugin_name(m, Some(&path));
        let (bytes, digest) = hash_bytes_async(&name, bytes).await?;
        let (bytes, v) = self
            .verify_manifest_async(&name, m, bytes, Some(digest))
            .await?;
        let signer = if self.trust_policy == WasmTrustPolicy::Strict && m.signature.is_none() {
            let env = self
                .load_sidecar_envelope_async(&path, &name, digest)
                .await?;
            self.verify_envelope_async(&name, digest, env)
                .await?
                .signer_key_id
        } else {
            v.signer_key_id
        };
        if skip_if_digest.is_some_and(|d| d != Blake3Hash::ZERO && d == digest) {
            return Ok(None);
        }
        self.compile_verified_bytes_async_inner(name, bytes, digest, signer)
            .await
            .map(Some)
    }
    pub async fn compile_file_with_manifest_async(
        &self,
        path: impl AsRef<Path>,
        m: &WasmPluginManifest,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        Ok(self
            .compile_file_with_manifest_if_changed_async(path, m, None)
            .await?
            .expect("None skip must compile"))
    }
    pub async fn inspect_guest_schema(
        &self,
        compiled: &CompiledWasmPlugin,
    ) -> Result<Option<WasmConfigSchema>, WasmHostError> {
        if let Some(c) = compiled.guest_schema.get() {
            return Ok(c.as_deref().cloned());
        }
        let (tx, _rx) = mpsc::channel(1);
        let ctx = Context::new();
        let res = PluginResourceRegistry::new(&ctx, self.limits.max_subscriptions);
        let state = WasmStoreState::new_with_capabilities(
            Arc::from(compiled.name()),
            ctx,
            Inject::default(),
            &self.limits,
            &WasmWasiPolicy::default(),
            None,
            &WasmCapabilitySet::deny_all(),
            CapabilitySource::Loader,
            tx,
            None,
            None,
            res,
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
        let inst = compiled
            .plugin_pre
            .instance_pre()
            .instantiate_async(&mut store)
            .await
            .map_err(|e| {
                let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
                contextualize_wasmtime_error(
                    compiled.name(),
                    WasmLifecycleStage::Instantiate,
                    None,
                    &self.limits,
                    e,
                    ex,
                )
            })?;
        let probed =
            probe_guest_schema_on_instance(&mut store, &inst, compiled.name(), &self.limits)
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
        obs: Option<WasmPluginObserver>,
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
            obs,
        )
    }
    pub fn into_component_with_manifest(
        &self,
        mut compiled: CompiledWasmPlugin,
        m: &WasmPluginManifest,
        obs: Option<WasmPluginObserver>,
    ) -> Result<Component, WasmHostError> {
        m.validate()?;
        let limits = self.resolve_manifest_limits(m)?;
        let wasi = self.resolve_manifest_wasi_policy_with_limits(m, &limits)?;
        let fs = self.resolve_manifest_fs_scope(m)?;
        let caps = WasmCapabilitySet::from_manifest(m)?;
        let schema = m.config_schema.clone().map(Arc::new);
        let inject = m.to_inject();
        if !m.name.trim().is_empty() {
            compiled.name = m.name.clone();
        }
        Ok(self.build_component(
            compiled,
            inject,
            limits,
            wasi,
            fs,
            caps,
            CapabilitySource::Manifest,
            schema,
            obs,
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
        let (engine, logger, tick_epoch, ledger) = (
            self.engine.clone(),
            self.logger.clone(),
            Arc::clone(&self.tick_epoch),
            Arc::clone(&self.ledger),
        );
        let plugin_name: Arc<str> = Arc::from(compiled.name.as_str());
        let (component_name, digest, signer, plugin_pre, guest_schema) = (
            compiled.name,
            compiled.digest,
            compiled.signer_key_id,
            compiled.plugin_pre,
            compiled.guest_schema,
        );
        let inject_exec = inject.clone();
        Component::from_executor(Arc::new(move |ctx, raw_config| {
            let (engine, logger, limits, wasi_policy, fs_scope, capabilities) = (
                engine.clone(),
                logger.clone(),
                limits.clone(),
                wasi_policy.clone(),
                fs_scope.clone(),
                capabilities.clone(),
            );
            let (tick_epoch, ledger, plugin_name, plugin_pre, guest_schema) = (
                Arc::clone(&tick_epoch),
                Arc::clone(&ledger),
                Arc::clone(&plugin_name),
                Arc::clone(&plugin_pre),
                Arc::clone(&guest_schema),
            );
            let (manifest_schema, inject_exec, observer) = (
                manifest_schema.clone(),
                inject_exec.clone(),
                observer.clone(),
            );
            Box::pin(async move {
                let config_entries: Arc<[WasmConfigEntry]> =
                    Arc::from(extract_typed_config(&raw_config, limits.max_payload_bytes)?);
                let (event_tx, mut event_rx) = mpsc::channel(limits.event_queue_capacity.max(1));
                let aborted = Arc::new(AtomicBool::new(false));
                let (ea, aa) = (engine.clone(), Arc::clone(&aborted));
                ctx.fiber().signal().on_abort(move || {
                    aa.store(true, Ordering::Release);
                    ea.increment_epoch();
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
                    inject: inject_exec,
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
                    config_entries,
                };
                let (initial, init_output) = factory.instantiate_and_init().await?;
                let max_instances = limits.max_concurrent_instances.max(1);
                let mut idle = Vec::with_capacity(max_instances);
                idle.push(initial);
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
                    if signer.is_some() {
                        "wasm.load"
                    } else {
                        "wasm.load.unsigned"
                    },
                    &plugin_name,
                    digest,
                    signer,
                );
                let (dh, dc, dobs) = (handle.clone(), ctx.clone(), observer.clone());
                let delivery_task = tokio::spawn(async move {
                    if max_instances == 1 {
                        while let Some(env) = event_rx.recv().await {
                            if !dh.is_alive().await {
                                break;
                            }
                            if let Err(err) = dispatch_shared_event(&dh, &env).await
                                && !handle_delivery_err(dh.is_alive().await, &dobs, &dc, &err)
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
                    let mut closed = false;
                    while dh.is_alive().await {
                        if closed || in_flight.len() >= max_instances {
                            let Some(res) = in_flight.join_next().await else {
                                break;
                            };
                            if let Ok(Err(err)) = res
                                && !handle_delivery_err(dh.is_alive().await, &dobs, &dc, &err)
                            {
                                break;
                            }
                            continue;
                        }
                        let step = std::future::poll_fn(|cx| {
                            if !in_flight.is_empty()
                                && let std::task::Poll::Ready(Some(r)) =
                                    in_flight.poll_join_next(cx)
                            {
                                return std::task::Poll::Ready(Step::Done(r));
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
                            Step::Event(Some(env)) if dh.is_alive().await => {
                                let h = dh.clone();
                                in_flight
                                    .spawn(async move { dispatch_shared_event(&h, &env).await });
                            }
                            Step::Event(Some(_)) => break,
                            Step::Event(None) => closed = true,
                            Step::Done(Ok(Err(err)))
                                if !handle_delivery_err(dh.is_alive().await, &dobs, &dc, &err) =>
                            {
                                break;
                            }
                            Step::Done(_) => {}
                        }
                    }
                });
                Ok(EffectOutput::async_disposer(move || {
                    let (name, slot, ledger, pool) = (
                        Arc::clone(&plugin_name),
                        handle_slot.clone(),
                        Arc::clone(&ledger),
                        Arc::clone(&pool),
                    );
                    Box::pin(async move {
                        pool.disposed.store(true, Ordering::Release);
                        slot.clear();
                        pool.resources.close();
                        delivery_task.abort();
                        let _ = delivery_task.await;
                        let max_p = u32::try_from(pool.max_instances).unwrap_or(u32::MAX);
                        let drained = pool.permits.acquire_many(max_p).await.ok();
                        pool.permits.close();
                        drop(drained);
                        let instances = std::mem::take(&mut *pool.lock_idle());
                        pool.factory.aborted.store(false, Ordering::Release);
                        let futs = instances.into_iter().map(|mut live| {
                            let name = Arc::clone(&name);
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
                                        match live
                                            .bindings
                                            .cordis_plugin_lifecycle()
                                            .call_dispose(&mut live.store)
                                            .await
                                        {
                                            Ok(Ok(())) => live.store.data_mut().flush_stdio(),
                                            Ok(Err(m)) => {
                                                live.store.data_mut().flush_stdio();
                                                err_out = Some(
                                                    WasmHostError::GuestError(m).with_context(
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
                        let dispose_err = join_all(futs).await.into_iter().flatten().next();
                        pool.resources.drain_all();
                        record_wasm_ledger_event(&ledger, "wasm.unload", &name, digest, signer);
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
    fn reload_ledger_kind(signer: Option<Blake3Hash>) -> &'static str {
        if signer.is_some() {
            "wasm.reload"
        } else {
            "wasm.reload.unsigned"
        }
    }
    pub fn reload(
        &self,
        reg: &ComponentRegistry,
        old: &Component,
        new_c: CompiledWasmPlugin,
        inject: Inject,
        obs: Option<WasmPluginObserver>,
    ) -> (Component, Vec<Fiber>) {
        let (name, d, s) = (new_c.name.clone(), new_c.digest, new_c.signer_key_id);
        let c = self.into_component_with_observer(new_c, inject, obs);
        let fibers = reg.replace(old, c.clone());
        self.record_ledger_event(Self::reload_ledger_kind(s), &name, d, s);
        (c, fibers)
    }
    pub fn try_reload(
        &self,
        reg: &ComponentRegistry,
        old: &Component,
        new_c: CompiledWasmPlugin,
        inject: Inject,
        obs: Option<WasmPluginObserver>,
    ) -> Result<(Component, Vec<Fiber>), WasmHostError> {
        let (name, d, s) = (new_c.name.clone(), new_c.digest, new_c.signer_key_id);
        let c = self.into_component_with_observer(new_c, inject, obs);
        let fibers = reg.try_replace(old, c.clone())?;
        self.record_ledger_event(Self::reload_ledger_kind(s), &name, d, s);
        Ok((c, fibers))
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
        reg: &ComponentRegistry,
        replacements: I,
    ) -> Result<(Vec<Component>, Vec<Fiber>), WasmHostError> {
        let (mut pairs, mut comps, mut entries) = (Vec::new(), Vec::new(), Vec::new());
        for (old, compiled, inject, obs) in replacements {
            entries.push((
                compiled.name.clone(),
                compiled.digest,
                compiled.signer_key_id,
            ));
            let c = self.into_component_with_observer(compiled, inject, obs);
            comps.push(c.clone());
            pairs.push((old, c));
        }
        let fibers = reg.try_replace_batch(pairs)?;
        for (name, d, s) in entries {
            self.record_ledger_event(Self::reload_ledger_kind(s), &name, d, s);
        }
        Ok((comps, fibers))
    }
    pub fn reload_with_manifest(
        &self,
        reg: &ComponentRegistry,
        old: &Component,
        new_c: CompiledWasmPlugin,
        m: &WasmPluginManifest,
        obs: Option<WasmPluginObserver>,
    ) -> Result<(Component, Vec<Fiber>), WasmHostError> {
        let name = if m.name.trim().is_empty() {
            new_c.name.clone()
        } else {
            m.name.clone()
        };
        let (d, s) = (new_c.digest, new_c.signer_key_id);
        let c = self.into_component_with_manifest(new_c, m, obs)?;
        let fibers = reg.try_replace(old, c.clone())?;
        self.record_ledger_event(Self::reload_ledger_kind(s), &name, d, s);
        Ok((c, fibers))
    }
}

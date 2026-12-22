mod compile;
mod runtime;

use crate::abi::{
    FsWatchEvent, HttpRequestEnvelope, HttpResponseEnvelope, SsrHeadElement, WasmConfigEntry,
    WasmPluginAbiVersion, WasmPluginConfig, decode_postcard, encode_postcard,
};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
use crate::host::{
    VersionedPlugin, VersionedPluginPre, from_wit_head_element, from_wit_http_response,
    to_wit_config_entries, to_wit_http_request, to_wit_page_info, to_wit_watch_event,
    wit_head_element_byte_len,
};
use crate::limits::{StoreDropTracker, WasmResourceLimits};
use crate::manifest::{
    WasmConfigSchema, WasmManifestSignature, WasmPluginManifest, format_sha256_hex,
    parse_blake3_hex, parse_sha256_hex,
};
use crate::signature::{
    VerifiedWasmArtifact, WasmTrustStore, verify_manifest_ml_dsa_65_signature_with_digest,
};
pub use crate::wasm_policy::FORBIDDEN_NATIVE_EXTENSION_STEMS as FORBIDDEN_NATIVE_EXTENSIONS;
use cordis_core::integrity::constant_time_eq_32;
use cordis_core::{
    Blake3Hash, Blake3Hasher, Context, CoreError, ErrorEvent, EventKey, FiberErrorReport,
    IntegrityLedger, MlDsa65PublicKey, blake3_hash,
};
pub use cordis_core::{sha256_bytes, sha256_hex};
pub use runtime::WasmPluginLoader;
use runtime::{InstancePool, LivePluginInstance};
use serde::{Serialize, de::DeserializeOwned};
use std::any::Any;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;
use tokio::sync::watch;
use wasmtime::component::Component as WasmComponent;
use wasmtime::{Engine, Trap};

// ---------------------------------------------------------------------------
// Public callback & verifier type aliases
// ---------------------------------------------------------------------------

pub type WasmEventDropHook = Arc<dyn Fn(&str) + Send + Sync + 'static>;
pub type WasmPluginErrorHook = Arc<dyn Fn(&WasmHostError) + Send + Sync + 'static>;
pub type WasmSignatureVerifier = Arc<
    dyn Fn(&[u8], &WasmPluginManifest, &WasmManifestSignature) -> Result<(), String>
        + Send
        + Sync
        + 'static,
>;

// ---------------------------------------------------------------------------
// Cache & Compiled Artifact
// ---------------------------------------------------------------------------

pub(super) type GuestSchemaCell = Arc<OnceLock<Option<Arc<WasmConfigSchema>>>>;

#[derive(Clone)]
pub(super) struct CachedPluginEntry {
    pub(super) plugin_pre: Arc<VersionedPluginPre>,
    pub(super) guest_schema: GuestSchemaCell,
}

#[derive(Clone)]
pub struct CompiledWasmPlugin {
    pub(super) name: String,
    pub(super) digest: Blake3Hash,
    pub(super) signer_key_id: Option<Blake3Hash>,
    pub(super) plugin_pre: Arc<VersionedPluginPre>,
    pub(super) guest_schema: GuestSchemaCell,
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

struct LruNode {
    key: Blake3Hash,
    value: CachedPluginEntry,
    prev: Option<usize>,
    next: Option<usize>,
}

pub(super) struct ComponentLruCache {
    capacity: usize,
    nodes: Vec<Option<LruNode>>,
    free_list: Vec<usize>,
    index: HashMap<Blake3Hash, usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl ComponentLruCache {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            nodes: Vec::new(),
            free_list: Vec::new(),
            index: HashMap::new(),
            head: None,
            tail: None,
        }
    }
    pub(super) fn len(&self) -> usize {
        self.index.len()
    }

    pub(super) fn get(&mut self, key: &Blake3Hash) -> Option<CachedPluginEntry> {
        let idx = *self.index.get(key)?;
        self.move_to_front(idx);
        self.nodes[idx].as_ref().map(|n| n.value.clone())
    }

    pub(super) fn insert(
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
        if let Some(&idx) = self.index.get(&key) {
            self.move_to_front(idx);
            return self.nodes[idx]
                .as_ref()
                .map(|n| n.value.clone())
                .unwrap_or(entry);
        }
        if self.index.len() >= self.capacity {
            self.evict_lru();
        }
        let idx = if let Some(free) = self.free_list.pop() {
            self.nodes[free] = Some(LruNode {
                key,
                value: entry.clone(),
                prev: None,
                next: None,
            });
            free
        } else {
            let idx = self.nodes.len();
            self.nodes.push(Some(LruNode {
                key,
                value: entry.clone(),
                prev: None,
                next: None,
            }));
            idx
        };
        self.push_front(idx);
        self.index.insert(key, idx);
        entry
    }

    pub(super) fn remove(&mut self, key: &Blake3Hash) -> bool {
        let Some(idx) = self.index.remove(key) else {
            return false;
        };
        self.unlink(idx);
        self.nodes[idx] = None;
        self.free_list.push(idx);
        true
    }

    pub(super) fn clear(&mut self) {
        self.nodes.clear();
        self.free_list.clear();
        self.index.clear();
        self.head = None;
        self.tail = None;
    }

    fn evict_lru(&mut self) {
        let Some(tail_idx) = self.tail else {
            return;
        };
        self.unlink(tail_idx);
        if let Some(node) = self.nodes[tail_idx].take() {
            self.index.remove(&node.key);
        }
        self.free_list.push(tail_idx);
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.unlink(idx);
        self.push_front(idx);
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(n) = self.nodes[idx].as_mut() {
            n.prev = None;
            n.next = old_head;
        }
        if let Some(h) = old_head {
            if let Some(hn) = self.nodes[h].as_mut() {
                hn.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn unlink(&mut self, idx: usize) {
        let Some((prev, next)) = self.nodes[idx].as_ref().map(|n| (n.prev, n.next)) else {
            return;
        };
        match prev {
            Some(p) => {
                if let Some(pn) = self.nodes[p].as_mut() {
                    pn.next = next;
                }
            }
            None => self.head = next,
        }
        match next {
            Some(n) => {
                if let Some(nn) = self.nodes[n].as_mut() {
                    nn.prev = prev;
                }
            }
            None => self.tail = prev,
        }
        if let Some(node) = self.nodes[idx].as_mut() {
            node.prev = None;
            node.next = None;
        }
    }
}

pub(super) type InFlightCompileOutcome = Option<Result<CachedPluginEntry, String>>;
pub(super) type InFlightCompileSender = watch::Sender<InFlightCompileOutcome>;
pub(super) type InFlightCompileReceiver = watch::Receiver<InFlightCompileOutcome>;
pub(super) type InFlightCompileMap = Arc<Mutex<HashMap<Blake3Hash, InFlightCompileSender>>>;

#[doc(hidden)]
pub struct InFlightCompileGuard {
    pub(super) map: InFlightCompileMap,
    pub(super) digest: Blake3Hash,
    pub(super) tx: InFlightCompileSender,
    pub(super) active: bool,
}

impl InFlightCompileGuard {
    pub(super) fn disarm(&mut self) {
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
// Handle, HandleSlot, Observer
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct WasmPluginHandle {
    pub(super) plugin_name: Arc<str>,
    pub(super) init_output: Arc<[u8]>,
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

    pub fn decode_init_output<T: DeserializeOwned>(&self) -> Result<T, WasmHostError> {
        decode_postcard(&self.init_output).map_err(|e| {
            e.with_context(WasmErrorContext::new(
                &*self.plugin_name,
                WasmLifecycleStage::Decode,
            ))
        })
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

    async fn checkout_instance(
        &self,
        event_name: &str,
        hops: u8,
    ) -> Result<(tokio::sync::SemaphorePermit<'_>, LivePluginInstance), WasmHostError> {
        let disposed_err = || {
            WasmHostError::GuestError(format!("plugin \"{}\" has been disposed", self.plugin_name))
                .with_context(
                    WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Event)
                        .with_event(event_name),
                )
        };
        if self.pool.disposed.load(Ordering::Acquire) {
            return Err(disposed_err());
        }
        let permit = self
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
            .with_context(
                WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Event)
                    .with_event(event_name),
            ));
        }
        let maybe_idle = self.pool.lock_idle().pop();
        let mut live = match maybe_idle {
            Some(live) => live,
            None => self.pool.factory.instantiate_and_init().await?.0,
        };
        if let Err(err) = live
            .store
            .set_fuel(live.limits.initial_fuel.unwrap_or(u64::MAX))
        {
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
        Ok((permit, live))
    }

    fn return_instance(&self, mut live: LivePluginInstance) {
        live.store.data_mut().flush_stdio();
        live.store.data_mut().set_active_event_hops(0);
        if !self.pool.disposed.load(Ordering::Acquire)
            && !self.pool.factory.aborted.load(Ordering::Acquire)
        {
            self.pool.lock_idle().push(live);
        } else {
            drop(live);
        }
    }

    async fn invoke_instance<T, F>(
        &self,
        event_name: &str,
        hops: u8,
        f: F,
    ) -> Result<T, WasmHostError>
    where
        F: AsyncFnOnce(&mut LivePluginInstance) -> Result<Result<T, String>, wasmtime::Error>,
    {
        let (_permit, mut live) = self.checkout_instance(event_name, hops).await?;
        let initial_fuel = live.limits.initial_fuel.unwrap_or(u64::MAX);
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
                self.return_instance(live);
                guest_result.map_err(|msg| {
                    WasmHostError::GuestError(msg).with_context(
                        WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Event)
                            .with_event(event_name),
                    )
                })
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
            .with_context(
                WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Decode)
                    .with_event(event_name),
            ));
        }
        Ok(())
    }

    pub(super) async fn call_event_with_hops(
        &self,
        event_name: &str,
        payload: &[u8],
        hops: u8,
    ) -> Result<Vec<u8>, WasmHostError> {
        let bytes = self
            .invoke_instance(event_name, hops, async |live| match &live.bindings {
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
            .invoke_instance(event_name, 0, async |live| match &live.bindings {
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
        self.invoke_instance(event_name, 1, async |live| match &live.bindings {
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
                return Err(WasmHostError::GuestError(format!("ssr head hook response ({} bytes) exceeds max_head_bytes_per_hook ({max_bytes})", resp_bytes.len()))
                    .with_context(WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Decode).with_event(event_name)));
            }
            return decode_postcard(&resp_bytes).map_err(|e| {
                e.with_context(
                    WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Decode)
                        .with_event(event_name),
                )
            });
        }
        let wit_page = to_wit_page_info(path, title);
        let elements = self
            .invoke_instance(event_name, 0, async |live| match &live.bindings {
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
        if self.abi_version() == WasmPluginAbiVersion::V0_1_0 {
            let legacy = if props.is_empty() {
                Vec::new()
            } else {
                encode_postcard(props)?
            };
            return self
                .call_ssr_slot_with_legacy_payload(event_name, slot_name, props, &legacy)
                .await;
        }
        self.call_ssr_slot_with_legacy_payload(event_name, slot_name, props, &[])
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
            return decode_postcard(&resp_bytes).map_err(|e| {
                e.with_context(
                    WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Decode)
                        .with_event(event_name),
                )
            });
        }
        let wit_props = to_wit_config_entries(props);
        let html = self
            .invoke_instance(event_name, 0, async |live| match &live.bindings {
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
        decode_postcard(&response_bytes).map_err(|e| {
            e.with_context(
                WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Decode)
                    .with_event(event_name),
            )
        })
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

    pub(super) fn record_handle(&self, handle: WasmPluginHandle) {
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

    pub(super) fn record_invocation(&self, fuel_consumed: u64, latency_us: u64) {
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
// Loader Helpers
// ---------------------------------------------------------------------------

pub(super) fn validate_wasm_file_path(path: &Path) -> Result<(), WasmHostError> {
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

const WASM_MAGIC: &[u8] = b"\0asm";
const WASM_CORE_MODULE_VERSION: &[u8] = b"\x01\x00\x00\x00";
const WASM_COMPONENT_MODEL_VERSION: &[u8] = b"\x0d\x00\x01\x00";

pub fn validate_wasm_component_header(
    path: Option<&Path>,
    bytes: &[u8],
) -> Result<(), WasmHostError> {
    let label = |p: Option<&Path>| {
        p.map_or_else(|| "binary".to_owned(), |p| format!("file {}", p.display()))
    };
    if !bytes.starts_with(WASM_MAGIC) {
        return Err(WasmHostError::InvalidArtifact {
            message: format!(
                "{} does not start with WebAssembly magic header",
                label(path)
            ),
        });
    }
    if bytes.len() < 8 {
        return Err(WasmHostError::InvalidArtifact {
            message: format!(
                "{} is truncated ({} bytes; expected at least 8-byte WebAssembly header)",
                label(path),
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
                "{} has unsupported WebAssembly header version {:02x?}; expected Component Model header {:02x?}",
                label(path),
                version,
                WASM_COMPONENT_MODEL_VERSION
            ),
        }),
    }
}

pub(super) fn default_plugin_name_from_path(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("wasm-plugin")
        .to_owned()
}

pub(super) fn resolve_manifest_plugin_name(
    manifest: &WasmPluginManifest,
    path: Option<&Path>,
) -> String {
    if manifest.name.trim().is_empty() {
        path.map_or_else(|| "wasm-plugin".to_owned(), default_plugin_name_from_path)
    } else {
        manifest.name.clone()
    }
}

pub(super) fn map_sidecar_read_error(sig_path: PathBuf, err: std::io::Error) -> WasmHostError {
    if err.kind() == std::io::ErrorKind::NotFound {
        WasmHostError::MissingSignature { path: sig_path }
    } else {
        WasmHostError::Io {
            path: sig_path,
            source: err,
        }
    }
}

pub(super) fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
    crate::manifest::read_regular_file_bounded_io(path, max_bytes)
}

pub(super) async fn read_file_bounded_async(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, WasmHostError> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        crate::manifest::read_regular_file_bounded_io(&owned, max_bytes)
    })
    .await
    .map_err(|e| WasmHostError::Io {
        path: path.to_path_buf(),
        source: std::io::Error::other(e.to_string()),
    })?
}

const WASM_LEDGER_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:ledger:v1\0";

pub(super) async fn hash_bytes_async(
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

pub(super) fn verify_manifest_integrity_with_known_digest(
    manifest: &WasmPluginManifest,
    wasm_bytes: &[u8],
    digest: Blake3Hash,
    signature_verifier: Option<&WasmSignatureVerifier>,
    trust_store: &WasmTrustStore,
    ledger: &Mutex<IntegrityLedger>,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
    manifest.validate()?;
    if let Some(ref expected_hex) = manifest.expected_blake3 {
        let expected = parse_blake3_hex(expected_hex)?;
        if digest != expected {
            record_wasm_ledger_event(ledger, "wasm.rejected", &manifest.name, digest, None);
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
            record_wasm_ledger_event(ledger, "wasm.rejected", &manifest.name, digest, None);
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
                record_wasm_ledger_event(ledger, "wasm.rejected", &manifest.name, digest, None);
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
                record_wasm_ledger_event(ledger, "wasm.rejected", &manifest.name, digest, None);
                WasmHostError::IntegrityMismatch {
                    plugin_name: manifest.name.clone(),
                    reason,
                }
            })?;
            signer_key_id = Some(key_id);
        } else {
            record_wasm_ledger_event(ledger, "wasm.rejected", &manifest.name, digest, None);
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

pub(super) fn verify_manifest_integrity_with_digest(
    manifest: &WasmPluginManifest,
    wasm_bytes: &[u8],
    signature_verifier: Option<&WasmSignatureVerifier>,
    trust_store: &WasmTrustStore,
    ledger: &Mutex<IntegrityLedger>,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
    verify_manifest_integrity_with_known_digest(
        manifest,
        wasm_bytes,
        blake3_hash(wasm_bytes),
        signature_verifier,
        trust_store,
        ledger,
    )
}

pub(super) fn record_wasm_ledger_event(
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

pub(super) fn report_delivery_error(ctx: &Context, err: &WasmHostError) {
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

pub(super) fn classify_wasmtime_error(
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

pub(super) fn contextualize_wasmtime_error(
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

pub(super) fn spawn_epoch_ticker(engine: &Engine, tick_epoch: Arc<AtomicU64>, interval: Duration) {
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

pub(super) fn extract_postcard_config(
    raw: &Arc<dyn Any + Send + Sync>,
) -> Result<Vec<u8>, CoreError> {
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

pub(super) fn extract_typed_config(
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

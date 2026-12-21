use crate::abi::{WasmPluginConfig, decode_postcard, encode_postcard};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
use crate::host::{
    OutboundHostMatcher, Plugin, PluginPre, PluginResourceRegistry, SharedWasmEvent, WasmFsScope,
    WasmStoreState,
};
use crate::limits::{StoreDropTracker, WasmResourceLimits};
use crate::manifest::{
    WasmConfigSchema, WasmManifestSignature, WasmPluginManifest, constant_time_eq_32,
    format_sha256_hex, parse_blake3_hex, parse_sha256_hex,
};
use crate::signature::{
    WasmSignatureEnvelope, WasmTrustPolicy, WasmTrustStore, verify_manifest_ml_dsa_65_signature,
};
use cordis_core::integrity::{
    Blake3Hash, Blake3Hasher, IntegrityError, IntegrityLedger, MlDsa65PublicKey, blake3_hash,
};
use cordis_core::{
    Component, ComponentRegistry, Context, CoreError, EffectOutput, ErrorEvent, EventKey, Fiber,
    FiberErrorReport, Inject,
};
use serde::{Serialize, de::DeserializeOwned};
use std::any::Any;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc, watch};
use wasmtime::component::{Component as WasmComponent, Linker};
use wasmtime::{
    Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig, Store, Trap,
    UpdateDeadline,
};

/// File extensions forbidden across all Cordis plugin loaders (native addons).
pub use cordis_core::FORBIDDEN_NATIVE_EXTENSION_STEMS as FORBIDDEN_NATIVE_EXTENSIONS;

/// Callback invoked whenever a subscribed event frame is dropped due to a full or closed queue.
pub type WasmEventDropHook = Arc<dyn Fn(&str) + Send + Sync + 'static>;

/// Callback invoked whenever asynchronous event delivery fails with a [`WasmHostError`].
pub type WasmPluginErrorHook = Arc<dyn Fn(&WasmHostError) + Send + Sync + 'static>;

/// Pluggable verifier for post-quantum manifest signatures (such as ML-DSA) over raw `.wasm` bytes.
pub type WasmSignatureVerifier =
    Arc<dyn Fn(&[u8], &WasmManifestSignature) -> Result<(), String> + Send + Sync + 'static>;

/// Rejects forbidden native addon file paths.
fn reject_native_addon_path(path: &Path) -> Result<(), WasmHostError> {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if FORBIDDEN_NATIVE_EXTENSIONS.contains(&lower.as_str()) {
            return Err(WasmHostError::NativeAddonForbidden {
                path: path.to_path_buf(),
            });
        }
    }
    Ok(())
}

/// Compiled and pre-linked WebAssembly Component Model artifact ready for fast
/// instantiation inside one or more `cordis-core` fibers.
#[derive(Clone)]
pub struct CompiledWasmPlugin {
    name: String,
    digest: Blake3Hash,
    signer_key_id: Option<Blake3Hash>,
    plugin_pre: Arc<PluginPre<WasmStoreState>>,
}

impl CompiledWasmPlugin {
    /// Returns the logical plugin name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the 32-byte BLAKE3 digest of the compiled `.wasm` bytes.
    pub fn digest(&self) -> Blake3Hash {
        self.digest
    }

    /// Returns the BLAKE3 key ID of the trusted ML-DSA-65 signer that attested this plugin,
    /// or `None` when loaded under [`WasmTrustPolicy::AllowUnsigned`].
    pub fn signer_key_id(&self) -> Option<Blake3Hash> {
        self.signer_key_id
    }

    /// Returns the underlying compiled [`wasmtime::component::Component`].
    pub fn wasm_component(&self) -> &WasmComponent {
        self.plugin_pre.instance_pre().component()
    }
}

struct LruNode {
    key: Blake3Hash,
    value: Arc<PluginPre<WasmStoreState>>,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Zero-dependency O(1) bounded LRU cache backed by an index-based slab and `HashMap`
/// keyed by 32-byte [`Blake3Hash`] artifact digests.
struct ComponentLruCache {
    capacity: usize,
    nodes: Vec<Option<LruNode>>,
    free_list: Vec<usize>,
    index: HashMap<Blake3Hash, usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl ComponentLruCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            nodes: Vec::new(),
            free_list: Vec::new(),
            index: HashMap::new(),
            head: None,
            tail: None,
        }
    }

    fn len(&self) -> usize {
        self.index.len()
    }

    fn get(&mut self, key: &Blake3Hash) -> Option<Arc<PluginPre<WasmStoreState>>> {
        let idx = *self.index.get(key)?;
        self.move_to_front(idx);
        self.nodes[idx].as_ref().map(|node| Arc::clone(&node.value))
    }

    fn insert(
        &mut self,
        key: Blake3Hash,
        value: Arc<PluginPre<WasmStoreState>>,
    ) -> Arc<PluginPre<WasmStoreState>> {
        if self.capacity == 0 {
            return value;
        }
        if let Some(&idx) = self.index.get(&key) {
            self.move_to_front(idx);
            return self.nodes[idx]
                .as_ref()
                .map(|node| Arc::clone(&node.value))
                .unwrap_or(value);
        }
        if self.index.len() >= self.capacity {
            self.evict_lru();
        }
        let idx = self.alloc_slot(LruNode {
            key,
            value: Arc::clone(&value),
            prev: None,
            next: None,
        });
        self.push_front(idx);
        self.index.insert(key, idx);
        value
    }

    fn remove(&mut self, key: &Blake3Hash) -> bool {
        let Some(idx) = self.index.remove(key) else {
            return false;
        };
        self.unlink(idx);
        self.nodes[idx] = None;
        self.free_list.push(idx);
        true
    }

    fn clear(&mut self) {
        self.nodes.clear();
        self.free_list.clear();
        self.index.clear();
        self.head = None;
        self.tail = None;
    }

    fn alloc_slot(&mut self, node: LruNode) -> usize {
        if let Some(idx) = self.free_list.pop() {
            self.nodes[idx] = Some(node);
            idx
        } else {
            let idx = self.nodes.len();
            self.nodes.push(Some(node));
            idx
        }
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
        if let Some(node) = self.nodes[idx].as_mut() {
            node.prev = None;
            node.next = old_head;
        }
        if let Some(head_idx) = old_head {
            if let Some(head_node) = self.nodes[head_idx].as_mut() {
                head_node.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn unlink(&mut self, idx: usize) {
        let (prev, next) = match self.nodes[idx].as_ref() {
            Some(node) => (node.prev, node.next),
            None => return,
        };
        match prev {
            Some(prev_idx) => {
                if let Some(prev_node) = self.nodes[prev_idx].as_mut() {
                    prev_node.next = next;
                }
            }
            None => self.head = next,
        }
        match next {
            Some(next_idx) => {
                if let Some(next_node) = self.nodes[next_idx].as_mut() {
                    next_node.prev = prev;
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

struct LivePluginInstance {
    store: Store<WasmStoreState>,
    bindings: Plugin,
    limits: WasmResourceLimits,
    aborted: Arc<AtomicBool>,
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
    let deadline = match budget {
        Some(ticks) => tick_epoch.load(Ordering::Acquire).saturating_add(ticks),
        None => u64::MAX,
    };
    deadline_tick.store(deadline, Ordering::Release);
    store.set_epoch_deadline(1);
}

struct InstanceFactory {
    engine: Engine,
    plugin_pre: Arc<PluginPre<WasmStoreState>>,
    plugin_name: Arc<str>,
    ctx: Context,
    inject: Inject,
    limits: WasmResourceLimits,
    fs_scope: Option<WasmFsScope>,
    allowed_events: Arc<HashSet<String>>,
    allowed_outbound_hosts: Option<Arc<OutboundHostMatcher>>,
    allowed_env: Option<Arc<HashSet<String>>>,
    allowed_kv_stores: Option<Arc<HashSet<String>>>,
    allowed_variables: Option<Arc<HashSet<String>>>,
    event_tx: mpsc::Sender<SharedWasmEvent>,
    observer: Option<WasmPluginObserver>,
    handle_slot: WasmPluginHandleSlot,
    resources: Arc<PluginResourceRegistry>,
    tick_epoch: Arc<AtomicU64>,
    aborted: Arc<AtomicBool>,
    config_bytes: Arc<[u8]>,
}

fn effective_fuel_async_yield_interval(limits: &WasmResourceLimits) -> Option<u64> {
    match limits.fuel_async_yield_interval {
        Some(0) => Some(1),
        Some(interval) => Some(interval),
        None if limits.epoch_tick_interval.is_none() => {
            Some(crate::limits::DEFAULT_FUEL_ASYNC_YIELD_INTERVAL)
        }
        None => None,
    }
}

impl InstanceFactory {
    async fn instantiate_and_init(&self) -> Result<(LivePluginInstance, Vec<u8>), WasmHostError> {
        let state = WasmStoreState::new(
            Arc::clone(&self.plugin_name),
            self.ctx.clone(),
            self.inject.clone(),
            &self.limits,
            self.fs_scope.clone(),
            Arc::clone(&self.allowed_events),
            self.allowed_outbound_hosts.clone(),
            self.allowed_env.clone(),
            self.allowed_kv_stores.clone(),
            self.allowed_variables.clone(),
            self.event_tx.clone(),
            self.observer.clone(),
            Some(self.handle_slot.clone()),
            Arc::clone(&self.resources),
            self.observer.as_ref().map(WasmPluginObserver::drop_tracker),
        );
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);

        store
            .set_fuel(self.limits.initial_fuel.unwrap_or(u64::MAX))
            .map_err(|err| {
                contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Instantiate,
                    None,
                    &self.limits,
                    err,
                )
            })?;
        store
            .fuel_async_yield_interval(effective_fuel_async_yield_interval(&self.limits))
            .map_err(|err| {
                contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Instantiate,
                    None,
                    &self.limits,
                    err,
                )
            })?;

        // Isolate epoch traps per plugin store: only trap when this plugin's
        // abort flag is set or its own tick deadline expires.
        let deadline_tick = Arc::new(AtomicU64::new(u64::MAX));
        let aborted_for_cb = Arc::clone(&self.aborted);
        let tick_epoch_for_cb = Arc::clone(&self.tick_epoch);
        let deadline_tick_for_cb = Arc::clone(&deadline_tick);
        store.epoch_deadline_callback(move |_store_ctx| {
            if aborted_for_cb.load(Ordering::Acquire) {
                return Ok(UpdateDeadline::Interrupt);
            }
            let deadline = deadline_tick_for_cb.load(Ordering::Acquire);
            if deadline != u64::MAX && tick_epoch_for_cb.load(Ordering::Acquire) >= deadline {
                return Ok(UpdateDeadline::Interrupt);
            }
            Ok(UpdateDeadline::Yield(1))
        });
        arm_store_epoch_deadline(
            &mut store,
            &self.tick_epoch,
            &deadline_tick,
            self.limits.epoch_deadline,
        );

        let bindings = self
            .plugin_pre
            .instantiate_async(&mut store)
            .await
            .map_err(|err| {
                contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Instantiate,
                    None,
                    &self.limits,
                    err,
                )
            })?;

        let init_output = bindings
            .cordis_plugin_lifecycle()
            .call_init(&mut store, &self.config_bytes)
            .await
            .map_err(|err| {
                contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Init,
                    None,
                    &self.limits,
                    err,
                )
            })?
            .map_err(|msg| {
                WasmHostError::GuestError(msg).with_context(WasmErrorContext::new(
                    self.plugin_name.as_ref(),
                    WasmLifecycleStage::Init,
                ))
            })?;

        Ok((
            LivePluginInstance {
                store,
                bindings,
                limits: self.limits.clone(),
                aborted: Arc::clone(&self.aborted),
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
    idle: Mutex<VecDeque<LivePluginInstance>>,
    disposed: AtomicBool,
    resources: Arc<PluginResourceRegistry>,
    factory: InstanceFactory,
}

impl InstancePool {
    fn lock_idle(&self) -> MutexGuard<'_, VecDeque<LivePluginInstance>> {
        self.idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Handle to a running WASM plugin instance pool inside a `cordis-core` [`Fiber`].
///
/// Cloning a handle is an O(1) reference-count increment regardless of `init_output` size.
/// Allows host code (such as the `ntex` HTTP bridge or tests) to inspect the
/// `postcard`-encoded initialization output and invoke `lifecycle.on-event`
/// with binary `postcard` payloads.
#[derive(Clone)]
pub struct WasmPluginHandle {
    plugin_name: Arc<str>,
    init_output: Arc<[u8]>,
    pool: Arc<InstancePool>,
}

impl WasmPluginHandle {
    /// Returns the plugin name.
    pub fn name(&self) -> &str {
        &self.plugin_name
    }

    /// Returns the raw `postcard`-encoded bytes returned by `lifecycle.init`.
    pub fn init_output_bytes(&self) -> &[u8] {
        &self.init_output
    }

    /// Decodes the `postcard`-encoded output returned by `lifecycle.init`.
    pub fn decode_init_output<T: DeserializeOwned>(&self) -> Result<T, WasmHostError> {
        decode_postcard(&self.init_output).map_err(|err| {
            err.with_context(WasmErrorContext::new(
                self.plugin_name.as_ref(),
                WasmLifecycleStage::Decode,
            ))
        })
    }

    /// Invokes guest `lifecycle.on-event` with raw `postcard` payload bytes.
    pub async fn call_event(
        &self,
        event_name: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, WasmHostError> {
        self.call_event_bytes(event_name, &payload).await
    }

    /// Invokes guest `lifecycle.on-event` with borrowed `postcard` payload bytes,
    /// avoiding per-call `Vec<u8>` clones when dispatching the same payload to multiple hooks.
    pub async fn call_event_bytes(
        &self,
        event_name: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, WasmHostError> {
        self.call_event_with_hops(event_name, payload, 0).await
    }

    async fn call_event_with_hops(
        &self,
        event_name: &str,
        payload: &[u8],
        hops: u8,
    ) -> Result<Vec<u8>, WasmHostError> {
        let disposed_err = || {
            WasmHostError::GuestError(format!("plugin \"{}\" has been disposed", self.plugin_name))
                .with_context(
                    WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Event)
                        .with_event(event_name),
                )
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
            .with_context(
                WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Event)
                    .with_event(event_name),
            ));
        }

        let maybe_idle = { self.pool.lock_idle().pop_front() };
        let mut live = match maybe_idle {
            Some(live) => live,
            None => {
                let (live, _) = self.pool.factory.instantiate_and_init().await?;
                live
            }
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
            ));
        }
        live.arm_epoch_deadline();
        live.store.data_mut().set_active_event_hops(hops);

        // Execute guest `on-event` without holding any mutex so pooled instances run in parallel.
        let result = live
            .bindings
            .cordis_plugin_lifecycle()
            .call_on_event(&mut live.store, event_name, payload)
            .await;

        match result {
            Ok(guest_result) => {
                live.store.data_mut().set_active_event_hops(0);
                if !self.pool.disposed.load(Ordering::Acquire)
                    && !self.pool.factory.aborted.load(Ordering::Acquire)
                {
                    self.pool.lock_idle().push_back(live);
                } else {
                    drop(live);
                }
                guest_result.map_err(|msg| {
                    WasmHostError::GuestError(msg).with_context(
                        WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Event)
                            .with_event(event_name),
                    )
                })
            }
            Err(err) => {
                // Discard trapped or aborted slots instead of returning them to the idle pool.
                let limits = live.limits.clone();
                drop(live);
                Err(contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Event,
                    Some(event_name),
                    &limits,
                    err,
                ))
            }
        }
    }

    /// Invokes guest `lifecycle.on-event` with a typed `Serialize` payload and
    /// decodes the `postcard` response into `Res`.
    pub async fn call_event_typed<Req, Res>(
        &self,
        event_name: &str,
        request: &Req,
    ) -> Result<Res, WasmHostError>
    where
        Req: Serialize + ?Sized,
        Res: DeserializeOwned,
    {
        let encoded = encode_postcard(request)?;
        let response_bytes = self.call_event(event_name, encoded).await?;
        decode_postcard(&response_bytes).map_err(|err| {
            err.with_context(
                WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Decode)
                    .with_event(event_name),
            )
        })
    }

    /// Returns `true` if the underlying plugin instance pool is still live.
    pub async fn is_alive(&self) -> bool {
        !self.pool.disposed.load(Ordering::Acquire)
    }
}

/// Thread-safe fiber-scoped slot holding a plugin's [`WasmPluginHandle`] once initialized.
///
/// Populated immediately after `lifecycle.init` completes and cleared deterministically on
/// fiber disposal so host RPC bridges (such as live `cordis-server` route registration or
/// SSR head hooks) can bind to the plugin during `lifecycle.init` without forming reference cycles.
#[derive(Clone, Default)]
pub struct WasmPluginHandleSlot {
    inner: Arc<RwLock<Option<WasmPluginHandle>>>,
}

impl WasmPluginHandleSlot {
    /// Creates an empty [`WasmPluginHandleSlot`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a pre-populated [`WasmPluginHandleSlot`].
    pub fn with_handle(handle: WasmPluginHandle) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Some(handle))),
        }
    }

    /// Stores the live [`WasmPluginHandle`] in this slot.
    pub fn set(&self, handle: WasmPluginHandle) {
        *self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(handle);
    }

    /// Returns a cloned [`WasmPluginHandle`] if the plugin is initialized and not yet disposed.
    pub fn get(&self) -> Option<WasmPluginHandle> {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Clears the stored handle (called on fiber disposal to break reference cycles).
    pub fn clear(&self) {
        *self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

/// Observer attached to a [`WasmPluginLoader`] component to capture live handles,
/// observe Wasmtime `Store` drops across hot reloads and disposal, and receive
/// event queue drop and async delivery error telemetry.
#[derive(Clone, Default)]
pub struct WasmPluginObserver {
    drop_tracker: Arc<StoreDropTracker>,
    latest_handle: Arc<Mutex<Option<WasmPluginHandle>>>,
    dropped_events: Arc<AtomicU64>,
    error_count: Arc<AtomicU64>,
    on_event_dropped: Arc<Mutex<Option<WasmEventDropHook>>>,
    on_error: Arc<Mutex<Option<WasmPluginErrorHook>>>,
}

impl WasmPluginObserver {
    /// Creates a new [`WasmPluginObserver`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the [`StoreDropTracker`] observing all stores created for this observer.
    pub fn drop_tracker(&self) -> &Arc<StoreDropTracker> {
        &self.drop_tracker
    }

    /// Returns the most recently initialized [`WasmPluginHandle`], if any.
    pub fn latest_handle(&self) -> Option<WasmPluginHandle> {
        self.latest_handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Returns the total number of subscribed event frames dropped due to queue overflow or closure.
    pub fn dropped_event_count(&self) -> u64 {
        self.dropped_events.load(Ordering::Acquire)
    }

    /// Returns the total number of async event delivery errors observed for this plugin.
    pub fn error_count(&self) -> u64 {
        self.error_count.load(Ordering::Acquire)
    }

    /// Attaches a callback invoked whenever an event frame is dropped for this plugin.
    pub fn with_on_event_dropped<F>(self, hook: F) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        self.set_on_event_dropped(hook);
        self
    }

    /// Sets or replaces the callback invoked whenever an event frame is dropped for this plugin.
    pub fn set_on_event_dropped<F>(&self, hook: F)
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        *self
            .on_event_dropped
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(hook));
    }

    /// Attaches a callback invoked whenever async event delivery fails with a [`WasmHostError`].
    pub fn with_on_error<F>(self, hook: F) -> Self
    where
        F: Fn(&WasmHostError) + Send + Sync + 'static,
    {
        self.set_on_error(hook);
        self
    }

    /// Sets or replaces the callback invoked whenever async event delivery fails.
    pub fn set_on_error<F>(&self, hook: F)
    where
        F: Fn(&WasmHostError) + Send + Sync + 'static,
    {
        *self
            .on_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(hook));
    }

    fn record_handle(&self, handle: WasmPluginHandle) {
        *self
            .latest_handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(handle);
    }

    pub(crate) fn record_dropped_event(&self, topic: &str) {
        self.dropped_events.fetch_add(1, Ordering::Release);
        let hook = self
            .on_event_dropped
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook(topic);
        }
    }

    pub(crate) fn record_error(&self, err: &WasmHostError) {
        self.error_count.fetch_add(1, Ordering::Release);
        let hook = self
            .on_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook(err);
        }
    }
}

type InFlightCompileOutcome = Option<Result<Arc<PluginPre<WasmStoreState>>, String>>;
type InFlightCompileSender = watch::Sender<InFlightCompileOutcome>;
type InFlightCompileReceiver = watch::Receiver<InFlightCompileOutcome>;
type InFlightCompileMap = Arc<Mutex<HashMap<Blake3Hash, InFlightCompileSender>>>;

struct InFlightCompileGuard {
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
        let mut map = self
            .map
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if map
            .get(&self.digest)
            .is_some_and(|existing| existing.same_channel(&self.tx))
        {
            map.remove(&self.digest);
        }
    }
}

/// Compiles and loads sandboxed WebAssembly Component Model plugins into
/// `cordis-core::Component` values compatible with `ComponentRegistry::use_component_with`
/// and `ComponentRegistry::replace`.
#[derive(Clone)]
pub struct WasmPluginLoader {
    engine: Engine,
    linker: Arc<Linker<WasmStoreState>>,
    limits: WasmResourceLimits,
    fs_scope: Option<WasmFsScope>,
    allowed_events: Arc<HashSet<String>>,
    signature_verifier: Option<WasmSignatureVerifier>,
    trust_policy: WasmTrustPolicy,
    trust_store: Arc<WasmTrustStore>,
    ledger: Arc<Mutex<IntegrityLedger>>,
    component_cache: Arc<Mutex<ComponentLruCache>>,
    in_flight: InFlightCompileMap,
    tick_epoch: Arc<AtomicU64>,
    #[cfg(test)]
    compile_count: Arc<AtomicU64>,
}

impl WasmPluginLoader {
    /// Creates a new [`WasmPluginLoader`] with the given [`WasmResourceLimits`].
    pub fn new(limits: WasmResourceLimits) -> Result<Self, WasmHostError> {
        let mut config = Config::new();
        config.wasm_component_model(true);
        config.consume_fuel(true);
        config.epoch_interruption(true);
        config.max_wasm_stack(limits.max_wasm_stack_bytes);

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
        let mut linker = Linker::<WasmStoreState>::new(&engine);
        wasmtime_wasi::p2::add_to_linker_async(&mut linker)?;
        Plugin::add_to_linker::<_, wasmtime::component::HasSelf<_>>(&mut linker, |state| state)?;

        let tick_epoch = Arc::new(AtomicU64::new(0));
        if let Some(interval) = limits.epoch_tick_interval {
            spawn_epoch_ticker(&engine, Arc::clone(&tick_epoch), interval);
        }

        let cache_capacity = limits.max_cached_components;
        Ok(Self {
            engine,
            linker: Arc::new(linker),
            limits,
            fs_scope: None,
            allowed_events: Arc::new(HashSet::new()),
            signature_verifier: None,
            trust_policy: WasmTrustPolicy::Strict,
            trust_store: Arc::new(WasmTrustStore::new()),
            ledger: Arc::new(Mutex::new(IntegrityLedger::new())),
            component_cache: Arc::new(Mutex::new(ComponentLruCache::new(cache_capacity))),
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            tick_epoch,
            #[cfg(test)]
            compile_count: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Creates a new [`WasmPluginLoader`] with default resource limits and
    /// [`WasmTrustPolicy::Strict`] post-quantum signature enforcement.
    pub fn with_defaults() -> Result<Self, WasmHostError> {
        Self::new(WasmResourceLimits::default())
    }

    /// Sets the [`WasmTrustPolicy`] governing whether unsigned `.wasm` plugins are permitted.
    pub fn with_trust_policy(mut self, policy: WasmTrustPolicy) -> Self {
        self.trust_policy = policy;
        self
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

    fn record_ledger_event(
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

    /// Grants event capability for the given allowed event topics.
    ///
    /// Event `emit` and `subscribe` are deny-by-default unless topics are explicitly
    /// permitted via this builder method.
    pub fn with_allowed_events<I, S>(mut self, topics: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut allowed = (*self.allowed_events).clone();
        allowed.extend(topics.into_iter().map(Into::into));
        self.allowed_events = Arc::new(allowed);
        self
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
        match &manifest.limits {
            Some(overrides) => self.limits.apply_manifest_limits(overrides),
            None => Ok(self.limits.clone()),
        }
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
            self.trust_policy,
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

    fn lock_cache(&self) -> MutexGuard<'_, ComponentLruCache> {
        self.component_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_in_flight(&self) -> MutexGuard<'_, HashMap<Blake3Hash, InFlightCompileSender>> {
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

    /// Compiles and pre-links a `.wasm` binary (or `.wat` component text in tests) into a
    /// [`CompiledWasmPlugin`], reusing any previously compiled `PluginPre` matching the same
    /// BLAKE3 content hash in O(1).
    ///
    /// Rejects unsigned bytes under [`WasmTrustPolicy::Strict`] (use
    /// [`WasmPluginLoader::compile_signed_bytes`] or opt into [`WasmTrustPolicy::AllowUnsigned`]).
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

    /// Verifies a detached [`WasmSignatureEnvelope`] against this loader's O(1) [`WasmTrustStore`]
    /// and compiles `bytes` into a [`CompiledWasmPlugin`].
    pub fn compile_signed_bytes(
        &self,
        name: impl Into<String>,
        bytes: &[u8],
        envelope: &WasmSignatureEnvelope,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = name.into();
        let digest = blake3_hash(bytes);
        let verified = match self
            .trust_store
            .verify_envelope_with_digest(digest, envelope)
        {
            Ok(v) => v,
            Err(err) => {
                self.record_ledger_event("wasm.rejected", &name, digest, Some(envelope.key_id));
                return Err(err);
            }
        };
        self.compile_verified_bytes_inner(name, bytes, verified.digest, verified.signer_key_id)
    }

    /// Async version of [`WasmPluginLoader::compile_signed_bytes`] that offloads both
    /// BLAKE3 hashing / ML-DSA-65 verification and Cranelift JIT compilation onto Tokio's
    /// blocking pool so async executor threads never stall.
    pub async fn compile_signed_bytes_async(
        &self,
        name: impl Into<String>,
        bytes: Vec<u8>,
        envelope: WasmSignatureEnvelope,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = name.into();
        let trust_store = Arc::clone(&self.trust_store);
        let key_id = envelope.key_id;
        let (bytes, digest, verified_res) = tokio::task::spawn_blocking(move || {
            let digest = blake3_hash(&bytes);
            let res = trust_store.verify_envelope_with_digest(digest, &envelope);
            (bytes, digest, res)
        })
        .await
        .map_err(|err| {
            WasmHostError::from(err)
                .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        let verified = match verified_res {
            Ok(v) => v,
            Err(err) => {
                self.record_ledger_event("wasm.rejected", &name, digest, Some(key_id));
                return Err(err);
            }
        };
        self.compile_verified_bytes_async_inner(
            name,
            bytes,
            verified.digest,
            verified.signer_key_id,
        )
        .await
    }

    fn compile_verified_bytes_inner(
        &self,
        name: String,
        bytes: &[u8],
        digest: Blake3Hash,
        signer_key_id: Option<Blake3Hash>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        if let Some(plugin_pre) = self.lock_cache().get(&digest) {
            return Ok(CompiledWasmPlugin {
                name,
                digest,
                signer_key_id,
                plugin_pre,
            });
        }
        let component = WasmComponent::new(&self.engine, bytes).map_err(|err| {
            WasmHostError::from(err)
                .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        let instance_pre = self.linker.instantiate_pre(&component).map_err(|err| {
            WasmHostError::from(err)
                .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        let plugin_pre = PluginPre::new(instance_pre).map_err(|err| {
            WasmHostError::from(err)
                .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        let plugin_pre = self.lock_cache().insert(digest, Arc::new(plugin_pre));
        Ok(CompiledWasmPlugin {
            name,
            digest,
            signer_key_id,
            plugin_pre,
        })
    }

    /// Async version of [`WasmPluginLoader::compile_bytes`] that offloads BLAKE3 hashing,
    /// checks the content-addressed component cache, deduplicates concurrent cold compiles,
    /// and offloads Cranelift JIT compilation and WIT pre-linking onto Tokio's blocking pool.
    ///
    /// Rejects unsigned bytes under [`WasmTrustPolicy::Strict`].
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

    async fn compile_signed_bytes_with_digest_async(
        &self,
        name: String,
        bytes: Vec<u8>,
        digest: Blake3Hash,
        envelope: WasmSignatureEnvelope,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let trust_store = Arc::clone(&self.trust_store);
        let key_id = envelope.key_id;
        let verified_res = tokio::task::spawn_blocking(move || {
            trust_store.verify_envelope_with_digest(digest, &envelope)
        })
        .await
        .map_err(|err| {
            WasmHostError::from(err)
                .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        let verified = match verified_res {
            Ok(v) => v,
            Err(err) => {
                self.record_ledger_event("wasm.rejected", &name, digest, Some(key_id));
                return Err(err);
            }
        };
        self.compile_verified_bytes_async_inner(
            name,
            bytes,
            verified.digest,
            verified.signer_key_id,
        )
        .await
    }

    async fn compile_verified_bytes_async_inner(
        &self,
        name: String,
        bytes: Vec<u8>,
        digest: Blake3Hash,
        signer_key_id: Option<Blake3Hash>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        if let Some(plugin_pre) = self.lock_cache().get(&digest) {
            return Ok(CompiledWasmPlugin {
                name,
                digest,
                signer_key_id,
                plugin_pre,
            });
        }

        loop {
            let mut waiter_rx: Option<InFlightCompileReceiver> = None;
            let mut leader_tx: Option<InFlightCompileSender> = None;

            {
                let mut in_flight = self.lock_in_flight();
                if let Some(existing_tx) = in_flight.get(&digest) {
                    waiter_rx = Some(existing_tx.subscribe());
                } else if let Some(plugin_pre) = self.lock_cache().get(&digest) {
                    return Ok(CompiledWasmPlugin {
                        name,
                        digest,
                        signer_key_id,
                        plugin_pre,
                    });
                } else {
                    let (tx, _rx) = watch::channel(None);
                    in_flight.insert(digest, tx.clone());
                    leader_tx = Some(tx);
                }
            }

            if let Some(mut rx) = waiter_rx {
                match rx.wait_for(|v| v.is_some()).await {
                    Ok(guard) => match guard.as_ref().expect("watch value present") {
                        Ok(plugin_pre) => {
                            return Ok(CompiledWasmPlugin {
                                name,
                                digest,
                                signer_key_id,
                                plugin_pre: Arc::clone(plugin_pre),
                            });
                        }
                        Err(message) => {
                            return Err(WasmHostError::InvalidArtifact {
                                message: message.clone(),
                            }
                            .with_context(WasmErrorContext::new(
                                &name,
                                WasmLifecycleStage::Compile,
                            )));
                        }
                    },
                    // Leading caller was cancelled before completing; retry cleanly.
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

            #[cfg(test)]
            self.compile_count.fetch_add(1, Ordering::Release);

            let engine = self.engine.clone();
            let linker = Arc::clone(&self.linker);
            let compile_result = tokio::task::spawn_blocking(move || {
                let component = WasmComponent::new(&engine, &bytes)?;
                let instance_pre = linker.instantiate_pre(&component)?;
                PluginPre::new(instance_pre)
            })
            .await
            .map_err(|err| {
                WasmHostError::from(err)
                    .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
            })
            .and_then(|res| {
                res.map_err(|err| {
                    WasmHostError::from(err)
                        .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
                })
            });

            match compile_result {
                Ok(plugin_pre) => {
                    let plugin_pre = self.lock_cache().insert(digest, Arc::new(plugin_pre));
                    {
                        let mut in_flight = self.lock_in_flight();
                        if in_flight
                            .get(&digest)
                            .is_some_and(|existing| existing.same_channel(&tx))
                        {
                            in_flight.remove(&digest);
                        }
                    }
                    guard.disarm();
                    let _ = tx.send(Some(Ok(Arc::clone(&plugin_pre))));
                    return Ok(CompiledWasmPlugin {
                        name,
                        digest,
                        signer_key_id,
                        plugin_pre,
                    });
                }
                Err(err) => {
                    let err_msg = err.to_string();
                    {
                        let mut in_flight = self.lock_in_flight();
                        if in_flight
                            .get(&digest)
                            .is_some_and(|existing| existing.same_channel(&tx))
                        {
                            in_flight.remove(&digest);
                        }
                    }
                    guard.disarm();
                    let _ = tx.send(Some(Err(err_msg)));
                    return Err(err);
                }
            }
        }
    }

    /// Reads, verifies (under [`WasmTrustPolicy::Strict`]), and compiles a `.wasm` plugin
    /// artifact from disk.
    ///
    /// Rejects native addons (`.node`, `.so`, `.dylib`, `.dll`), non-`.wasm` files, and
    /// missing/invalid/untrusted `.wasm.sig` detached ML-DSA-65 signatures before Wasmtime
    /// touches the bytes.
    pub fn compile_file(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let path = path.as_ref();
        reject_native_addon_path(path)?;

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        if ext.as_deref() != Some("wasm") {
            return Err(WasmHostError::InvalidArtifact {
                message: format!("expected a .wasm component file, got {}", path.display()),
            });
        }

        let bytes = std::fs::read(path).map_err(|source| WasmHostError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if !bytes.starts_with(b"\0asm") {
            return Err(WasmHostError::InvalidArtifact {
                message: format!(
                    "file {} does not start with WebAssembly magic header",
                    path.display()
                ),
            });
        }

        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("wasm-plugin")
            .to_owned();

        if self.trust_policy == WasmTrustPolicy::Strict {
            let sig_path = WasmSignatureEnvelope::sidecar_path_for(path);
            let sig_bytes = std::fs::read(&sig_path).map_err(|err| {
                let digest = blake3_hash(&bytes);
                self.record_ledger_event("wasm.rejected", &name, digest, None);
                if err.kind() == std::io::ErrorKind::NotFound {
                    WasmHostError::MissingSignature { path: sig_path }
                } else {
                    WasmHostError::Io {
                        path: sig_path,
                        source: err,
                    }
                }
            })?;
            let envelope = WasmSignatureEnvelope::from_postcard(&sig_bytes).inspect_err(|_| {
                self.record_ledger_event("wasm.rejected", &name, blake3_hash(&bytes), None);
            })?;
            return self.compile_signed_bytes(name, &bytes, &envelope);
        }

        let digest = blake3_hash(&bytes);
        self.compile_verified_bytes_inner(name, &bytes, digest, None)
    }

    /// Async version of [`WasmPluginLoader::compile_file`] using `tokio::fs` and offloading
    /// ML-DSA-65 signature verification onto Tokio's blocking pool.
    pub async fn compile_file_async(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let path = path.as_ref();
        reject_native_addon_path(path)?;

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        if ext.as_deref() != Some("wasm") {
            return Err(WasmHostError::InvalidArtifact {
                message: format!("expected a .wasm component file, got {}", path.display()),
            });
        }

        let bytes = tokio::fs::read(path)
            .await
            .map_err(|source| WasmHostError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if !bytes.starts_with(b"\0asm") {
            return Err(WasmHostError::InvalidArtifact {
                message: format!(
                    "file {} does not start with WebAssembly magic header",
                    path.display()
                ),
            });
        }

        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("wasm-plugin")
            .to_owned();

        if self.trust_policy == WasmTrustPolicy::Strict {
            let sig_path = WasmSignatureEnvelope::sidecar_path_for(path);
            let sig_bytes = match tokio::fs::read(&sig_path).await {
                Ok(sig_bytes) => sig_bytes,
                Err(err) => {
                    let (_, digest) = hash_bytes_async(&name, bytes).await?;
                    self.record_ledger_event("wasm.rejected", &name, digest, None);
                    return Err(if err.kind() == std::io::ErrorKind::NotFound {
                        WasmHostError::MissingSignature { path: sig_path }
                    } else {
                        WasmHostError::Io {
                            path: sig_path,
                            source: err,
                        }
                    });
                }
            };
            let envelope = match WasmSignatureEnvelope::from_postcard(&sig_bytes) {
                Ok(envelope) => envelope,
                Err(err) => {
                    let (_, digest) = hash_bytes_async(&name, bytes).await?;
                    self.record_ledger_event("wasm.rejected", &name, digest, None);
                    return Err(err);
                }
            };
            return self.compile_signed_bytes_async(name, bytes, envelope).await;
        }

        let (bytes, digest) = hash_bytes_async(&name, bytes).await?;
        self.compile_verified_bytes_async_inner(name, bytes, digest, None)
            .await
    }

    /// Verifies `manifest` integrity pins (BLAKE3, SHA-256, and optional post-quantum signature)
    /// and enforces [`WasmTrustPolicy`] before compiling raw `.wasm` bytes into a
    /// [`CompiledWasmPlugin`].
    pub fn compile_bytes_with_manifest(
        &self,
        manifest: &WasmPluginManifest,
        bytes: &[u8],
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let digest = verify_manifest_integrity_with_digest(
            manifest,
            bytes,
            self.signature_verifier.as_ref(),
            self.trust_store.as_ref(),
            self.trust_policy,
            self.ledger.as_ref(),
        )?;
        let name = if manifest.name.trim().is_empty() {
            "wasm-plugin".to_owned()
        } else {
            manifest.name.clone()
        };
        if self.trust_policy == WasmTrustPolicy::Strict && manifest.signature.is_none() {
            self.record_ledger_event("wasm.rejected", &name, digest, None);
            return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
        }
        let signer_key_id = manifest
            .signature
            .as_ref()
            .and_then(|sig| MlDsa65PublicKey::try_from_slice(&sig.public_key).ok())
            .map(|pk| pk.key_id());
        self.compile_verified_bytes_inner(name, bytes, digest, signer_key_id)
    }

    /// Async version of [`WasmPluginLoader::compile_bytes_with_manifest`] that offloads
    /// single-pass BLAKE3 hashing, optional SHA-256 / signature verification, and Cranelift
    /// compilation onto Tokio's blocking pool.
    pub async fn compile_bytes_with_manifest_async(
        &self,
        manifest: &WasmPluginManifest,
        bytes: Vec<u8>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = if manifest.name.trim().is_empty() {
            "wasm-plugin".to_owned()
        } else {
            manifest.name.clone()
        };
        let manifest_owned = manifest.clone();
        let signature_verifier = self.signature_verifier.clone();
        let trust_store = Arc::clone(&self.trust_store);
        let trust_policy = self.trust_policy;
        let ledger = Arc::clone(&self.ledger);
        let (bytes, verify_res) = tokio::task::spawn_blocking(move || {
            let res = verify_manifest_integrity_with_digest(
                &manifest_owned,
                &bytes,
                signature_verifier.as_ref(),
                trust_store.as_ref(),
                trust_policy,
                ledger.as_ref(),
            );
            (bytes, res)
        })
        .await
        .map_err(|err| {
            WasmHostError::from(err)
                .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        let digest = verify_res?;
        if self.trust_policy == WasmTrustPolicy::Strict && manifest.signature.is_none() {
            self.record_ledger_event("wasm.rejected", &name, digest, None);
            return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
        }
        let signer_key_id = manifest
            .signature
            .as_ref()
            .and_then(|sig| MlDsa65PublicKey::try_from_slice(&sig.public_key).ok())
            .map(|pk| pk.key_id());
        self.compile_verified_bytes_async_inner(name, bytes, digest, signer_key_id)
            .await
    }

    /// Reads a `.wasm` file from disk, verifies `manifest` integrity pins and detached
    /// `.wasm.sig` (under [`WasmTrustPolicy::Strict`]) BEFORE compiling, and compiles it into a
    /// [`CompiledWasmPlugin`].
    pub fn compile_file_with_manifest(
        &self,
        path: impl AsRef<Path>,
        manifest: &WasmPluginManifest,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let path = path.as_ref();
        reject_native_addon_path(path)?;

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        if ext.as_deref() != Some("wasm") {
            return Err(WasmHostError::InvalidArtifact {
                message: format!("expected a .wasm component file, got {}", path.display()),
            });
        }

        let bytes = std::fs::read(path).map_err(|source| WasmHostError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if !bytes.starts_with(b"\0asm") {
            return Err(WasmHostError::InvalidArtifact {
                message: format!(
                    "file {} does not start with WebAssembly magic header",
                    path.display()
                ),
            });
        }

        let digest = verify_manifest_integrity_with_digest(
            manifest,
            &bytes,
            self.signature_verifier.as_ref(),
            self.trust_store.as_ref(),
            self.trust_policy,
            self.ledger.as_ref(),
        )?;
        let name = if manifest.name.trim().is_empty() {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("wasm-plugin")
                .to_owned()
        } else {
            manifest.name.clone()
        };

        if self.trust_policy == WasmTrustPolicy::Strict && manifest.signature.is_none() {
            let sig_path = WasmSignatureEnvelope::sidecar_path_for(path);
            let sig_bytes = std::fs::read(&sig_path).map_err(|err| {
                self.record_ledger_event("wasm.rejected", &name, digest, None);
                if err.kind() == std::io::ErrorKind::NotFound {
                    WasmHostError::MissingSignature { path: sig_path }
                } else {
                    WasmHostError::Io {
                        path: sig_path,
                        source: err,
                    }
                }
            })?;
            let envelope = WasmSignatureEnvelope::from_postcard(&sig_bytes).inspect_err(|_| {
                self.record_ledger_event("wasm.rejected", &name, digest, None);
            })?;
            let verified = match self
                .trust_store
                .verify_envelope_with_digest(digest, &envelope)
            {
                Ok(v) => v,
                Err(err) => {
                    self.record_ledger_event("wasm.rejected", &name, digest, Some(envelope.key_id));
                    return Err(err);
                }
            };
            return self.compile_verified_bytes_inner(
                name,
                &bytes,
                verified.digest,
                verified.signer_key_id,
            );
        }

        let signer_key_id = manifest
            .signature
            .as_ref()
            .and_then(|sig| MlDsa65PublicKey::try_from_slice(&sig.public_key).ok())
            .map(|pk| pk.key_id());
        self.compile_verified_bytes_inner(name, &bytes, digest, signer_key_id)
    }

    /// Async version of [`WasmPluginLoader::compile_file_with_manifest`] using `tokio::fs` and
    /// offloading single-pass BLAKE3 hashing and ML-DSA-65 signature verification onto Tokio's
    /// blocking pool.
    pub async fn compile_file_with_manifest_async(
        &self,
        path: impl AsRef<Path>,
        manifest: &WasmPluginManifest,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let path = path.as_ref();
        reject_native_addon_path(path)?;

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        if ext.as_deref() != Some("wasm") {
            return Err(WasmHostError::InvalidArtifact {
                message: format!("expected a .wasm component file, got {}", path.display()),
            });
        }

        let bytes = tokio::fs::read(path)
            .await
            .map_err(|source| WasmHostError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if !bytes.starts_with(b"\0asm") {
            return Err(WasmHostError::InvalidArtifact {
                message: format!(
                    "file {} does not start with WebAssembly magic header",
                    path.display()
                ),
            });
        }

        let name = if manifest.name.trim().is_empty() {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("wasm-plugin")
                .to_owned()
        } else {
            manifest.name.clone()
        };

        let manifest_owned = manifest.clone();
        let signature_verifier = self.signature_verifier.clone();
        let trust_store = Arc::clone(&self.trust_store);
        let trust_policy = self.trust_policy;
        let ledger = Arc::clone(&self.ledger);
        let (bytes, verify_res) = tokio::task::spawn_blocking(move || {
            let res = verify_manifest_integrity_with_digest(
                &manifest_owned,
                &bytes,
                signature_verifier.as_ref(),
                trust_store.as_ref(),
                trust_policy,
                ledger.as_ref(),
            );
            (bytes, res)
        })
        .await
        .map_err(|err| {
            WasmHostError::from(err)
                .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        let digest = verify_res?;

        if self.trust_policy == WasmTrustPolicy::Strict && manifest.signature.is_none() {
            let sig_path = WasmSignatureEnvelope::sidecar_path_for(path);
            let sig_bytes = tokio::fs::read(&sig_path).await.map_err(|err| {
                self.record_ledger_event("wasm.rejected", &name, digest, None);
                if err.kind() == std::io::ErrorKind::NotFound {
                    WasmHostError::MissingSignature { path: sig_path }
                } else {
                    WasmHostError::Io {
                        path: sig_path,
                        source: err,
                    }
                }
            })?;
            let envelope = WasmSignatureEnvelope::from_postcard(&sig_bytes).inspect_err(|_| {
                self.record_ledger_event("wasm.rejected", &name, digest, None);
            })?;
            return self
                .compile_signed_bytes_with_digest_async(name, bytes, digest, envelope)
                .await;
        }

        let signer_key_id = manifest
            .signature
            .as_ref()
            .and_then(|sig| MlDsa65PublicKey::try_from_slice(&sig.public_key).ok())
            .map(|pk| pk.key_id());
        self.compile_verified_bytes_async_inner(name, bytes, digest, signer_key_id)
            .await
    }

    /// Probes the optional `cordis:plugin/config-schema@0.1.0` WIT export on a compiled plugin
    /// using a capability-empty, resource-bounded Wasmtime store.
    ///
    /// Returns `Ok(None)` when the plugin omits `config-schema` or returns empty bytes, and
    /// `Ok(Some(schema))` after decoding the `postcard` payload into [`WasmConfigSchema`] and
    /// running [`WasmConfigSchema::validate`].
    pub async fn inspect_guest_schema(
        &self,
        compiled: &CompiledWasmPlugin,
    ) -> Result<Option<WasmConfigSchema>, WasmHostError> {
        let (event_tx, _event_rx) = mpsc::channel(1);
        let schema_ctx = Context::new();
        let schema_resources =
            PluginResourceRegistry::new(schema_ctx.fiber().id(), self.limits.max_subscriptions);
        let state = WasmStoreState::new(
            Arc::from(compiled.name()),
            schema_ctx,
            Inject::default(),
            &self.limits,
            None,
            Arc::new(HashSet::new()),
            None,
            None,
            Some(Arc::new(HashSet::new())),
            Some(Arc::new(HashSet::new())),
            event_tx,
            None,
            None,
            schema_resources,
            None,
        );
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(self.limits.initial_fuel.unwrap_or(u64::MAX))
            .map_err(|err| {
                contextualize_wasmtime_error(
                    compiled.name(),
                    WasmLifecycleStage::Instantiate,
                    None,
                    &self.limits,
                    err,
                )
            })?;
        store
            .fuel_async_yield_interval(effective_fuel_async_yield_interval(&self.limits))
            .map_err(|err| {
                contextualize_wasmtime_error(
                    compiled.name(),
                    WasmLifecycleStage::Instantiate,
                    None,
                    &self.limits,
                    err,
                )
            })?;

        let deadline_tick = Arc::new(AtomicU64::new(u64::MAX));
        let tick_epoch_for_cb = Arc::clone(&self.tick_epoch);
        let deadline_tick_for_cb = Arc::clone(&deadline_tick);
        store.epoch_deadline_callback(move |_store_ctx| {
            let deadline = deadline_tick_for_cb.load(Ordering::Acquire);
            if deadline != u64::MAX && tick_epoch_for_cb.load(Ordering::Acquire) >= deadline {
                return Ok(UpdateDeadline::Interrupt);
            }
            Ok(UpdateDeadline::Yield(1))
        });
        arm_store_epoch_deadline(
            &mut store,
            &self.tick_epoch,
            &deadline_tick,
            self.limits.epoch_deadline,
        );

        let instance = compiled
            .plugin_pre
            .instance_pre()
            .instantiate_async(&mut store)
            .await
            .map_err(|err| {
                contextualize_wasmtime_error(
                    compiled.name(),
                    WasmLifecycleStage::Instantiate,
                    None,
                    &self.limits,
                    err,
                )
            })?;

        let Some(iface_idx) =
            instance.get_export_index(&mut store, None, "cordis:plugin/config-schema@0.1.0")
        else {
            return Ok(None);
        };
        let Some(func_idx) = instance.get_export_index(&mut store, Some(&iface_idx), "schema")
        else {
            return Ok(None);
        };

        let func = instance
            .get_typed_func::<(), (Result<Vec<u8>, String>,)>(&mut store, func_idx)
            .map_err(|err| {
                contextualize_wasmtime_error(
                    compiled.name(),
                    WasmLifecycleStage::Init,
                    Some("config-schema.schema"),
                    &self.limits,
                    err,
                )
            })?;

        let (guest_res,) = func.call_async(&mut store, ()).await.map_err(|err| {
            contextualize_wasmtime_error(
                compiled.name(),
                WasmLifecycleStage::Init,
                Some("config-schema.schema"),
                &self.limits,
                err,
            )
        })?;

        let bytes = guest_res.map_err(|msg| {
            WasmHostError::GuestError(msg).with_context(WasmErrorContext::new(
                compiled.name(),
                WasmLifecycleStage::Init,
            ))
        })?;
        if bytes.len() > self.limits.max_payload_bytes {
            return Err(WasmHostError::InvalidManifest(format!(
                "guest config schema payload ({} bytes) exceeds max_payload_bytes ({})",
                bytes.len(),
                self.limits.max_payload_bytes
            )));
        }
        if bytes.is_empty() {
            return Ok(None);
        }
        let schema: WasmConfigSchema = decode_postcard(&bytes)?;
        schema.validate()?;
        Ok(Some(schema))
    }

    /// Wraps a [`CompiledWasmPlugin`] into a `cordis-core::Component` compatible with
    /// [`ComponentRegistry::use_component_with`] and [`ComponentRegistry::replace`].
    pub fn into_component(&self, compiled: CompiledWasmPlugin, inject: Inject) -> Component {
        self.into_component_with_observer(compiled, inject, None)
    }

    /// Same as [`WasmPluginLoader::into_component`], attaching an optional
    /// [`WasmPluginObserver`] to inspect live handles and store drop counts.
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
            self.fs_scope.clone(),
            Arc::clone(&self.allowed_events),
            None,
            None,
            Some(Arc::new(HashSet::new())),
            Some(Arc::new(HashSet::new())),
            observer,
        )
    }

    /// Wraps a [`CompiledWasmPlugin`] into a `cordis-core::Component` bound to its own
    /// per-plugin [`WasmPluginManifest`] rather than cloning loader-wide globals.
    ///
    /// - `allowed_events`, `allowed_outbound_hosts`, `allowed_env`, `allowed_kv_stores`,
    ///   and `allowed_variables` are strictly taken from `manifest` (deny-by-default).
    /// - `limits` is clamped against this loader's host-level ceilings.
    /// - `fs_root` (if specified) is confined strictly inside this loader's workspace `WasmFsScope`.
    pub fn into_component_with_manifest(
        &self,
        mut compiled: CompiledWasmPlugin,
        manifest: &WasmPluginManifest,
        observer: Option<WasmPluginObserver>,
    ) -> Result<Component, WasmHostError> {
        manifest.validate()?;
        let limits = self.resolve_manifest_limits(manifest)?;
        let fs_scope = self.resolve_manifest_fs_scope(manifest)?;
        let allowed_events = Arc::new(manifest.allowed_events.clone());
        let allowed_outbound_hosts = Arc::new(OutboundHostMatcher::compile(
            manifest.allowed_outbound_hosts.iter().map(String::as_str),
        )?);
        let allowed_env = Arc::new(manifest.allowed_env.clone());
        let allowed_kv_stores = Arc::new(manifest.allowed_kv_stores.clone());
        let allowed_variables = Arc::new(manifest.allowed_variables.clone());
        let inject = manifest.to_inject();
        if !manifest.name.trim().is_empty() {
            compiled.name = manifest.name.clone();
        }
        Ok(self.build_component(
            compiled,
            inject,
            limits,
            fs_scope,
            allowed_events,
            Some(allowed_outbound_hosts),
            Some(allowed_env),
            Some(allowed_kv_stores),
            Some(allowed_variables),
            observer,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_component(
        &self,
        compiled: CompiledWasmPlugin,
        inject: Inject,
        limits: WasmResourceLimits,
        fs_scope: Option<WasmFsScope>,
        allowed_events: Arc<HashSet<String>>,
        allowed_outbound_hosts: Option<Arc<OutboundHostMatcher>>,
        allowed_env: Option<Arc<HashSet<String>>>,
        allowed_kv_stores: Option<Arc<HashSet<String>>>,
        allowed_variables: Option<Arc<HashSet<String>>>,
        observer: Option<WasmPluginObserver>,
    ) -> Component {
        let engine = self.engine.clone();
        let tick_epoch = Arc::clone(&self.tick_epoch);
        let ledger = Arc::clone(&self.ledger);
        let plugin_name: Arc<str> = Arc::from(compiled.name.as_str());
        let component_name = compiled.name;
        let plugin_digest = compiled.digest;
        let plugin_signer_key_id = compiled.signer_key_id;
        let plugin_pre = compiled.plugin_pre;
        let inject_for_exec = inject.clone();

        Component::from_executor(Arc::new(move |ctx, raw_config| {
            let engine = engine.clone();
            let limits = limits.clone();
            let fs_scope = fs_scope.clone();
            let allowed_events = Arc::clone(&allowed_events);
            let allowed_outbound_hosts = allowed_outbound_hosts.clone();
            let allowed_env = allowed_env.clone();
            let allowed_kv_stores = allowed_kv_stores.clone();
            let allowed_variables = allowed_variables.clone();
            let tick_epoch = Arc::clone(&tick_epoch);
            let ledger = Arc::clone(&ledger);
            let plugin_name = Arc::clone(&plugin_name);
            let plugin_pre = Arc::clone(&plugin_pre);
            let inject_for_exec = inject_for_exec.clone();
            let observer = observer.clone();

            Box::pin(async move {
                let config_bytes: Arc<[u8]> = Arc::from(extract_postcard_config(&raw_config)?);
                let queue_capacity = limits.event_queue_capacity.max(1);
                let (event_tx, mut event_rx) = mpsc::channel(queue_capacity);

                let aborted = Arc::new(AtomicBool::new(false));
                // Tie epoch interruption directly to the owning Fiber's AbortSignal so
                // disposal or hot-reload interrupts only this plugin without trapping
                // healthy sibling plugins sharing the Engine.
                let engine_for_abort = engine.clone();
                let aborted_for_signal = Arc::clone(&aborted);
                ctx.fiber().signal().on_abort(move || {
                    aborted_for_signal.store(true, Ordering::Release);
                    engine_for_abort.increment_epoch();
                });

                let handle_slot = WasmPluginHandleSlot::new();
                let resources =
                    PluginResourceRegistry::new(ctx.fiber().id(), limits.max_subscriptions);

                let factory = InstanceFactory {
                    engine,
                    plugin_pre,
                    plugin_name: Arc::clone(&plugin_name),
                    ctx: ctx.clone(),
                    inject: inject_for_exec,
                    limits: limits.clone(),
                    fs_scope,
                    allowed_events,
                    allowed_outbound_hosts,
                    allowed_env,
                    allowed_kv_stores,
                    allowed_variables,
                    event_tx,
                    observer: observer.clone(),
                    handle_slot: handle_slot.clone(),
                    resources: Arc::clone(&resources),
                    tick_epoch,
                    aborted,
                    config_bytes,
                };

                let (initial_instance, init_output) = factory.instantiate_and_init().await?;
                let max_instances = limits.max_concurrent_instances.max(1);
                let mut idle = VecDeque::with_capacity(max_instances);
                idle.push_back(initial_instance);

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

                let load_kind = if plugin_signer_key_id.is_some() {
                    "wasm.load"
                } else {
                    "wasm.load.unsigned"
                };
                record_wasm_ledger_event(
                    &ledger,
                    load_kind,
                    &plugin_name,
                    plugin_digest,
                    plugin_signer_key_id,
                );

                // Spawn a fiber-scoped delivery task draining subscribed WasmEvent frames
                // into guest `lifecycle.on-event` asynchronously to avoid re-entrant Store locks.
                // When `max_instances > 1`, drives up to `max_instances` concurrent deliveries
                // via a bounded `JoinSet` while preserving channel backpressure and clean draining.
                // Every `Err(WasmHostError)` while the handle remains alive is surfaced to
                // `WasmPluginObserver` and emitted via `ErrorEvent` (with stderr fallback).
                let delivery_handle = handle.clone();
                let delivery_ctx = ctx.clone();
                let delivery_observer = observer.clone();
                let delivery_task = tokio::spawn(async move {
                    if max_instances == 1 {
                        while let Some(envelope) = event_rx.recv().await {
                            if !delivery_handle.is_alive().await {
                                break;
                            }
                            if let Err(err) = delivery_handle
                                .call_event_with_hops(
                                    &envelope.event_name,
                                    &envelope.payload,
                                    envelope.hops,
                                )
                                .await
                            {
                                if !delivery_handle.is_alive().await {
                                    break;
                                }
                                if let Some(obs) = &delivery_observer {
                                    obs.record_error(&err);
                                }
                                report_delivery_error(&delivery_ctx, &err);
                            }
                        }
                        return;
                    }

                    enum DeliveryStep {
                        Event(Option<SharedWasmEvent>),
                        Completed(Result<Result<Vec<u8>, WasmHostError>, tokio::task::JoinError>),
                    }

                    let mut in_flight: tokio::task::JoinSet<Result<Vec<u8>, WasmHostError>> =
                        tokio::task::JoinSet::new();
                    let mut rx_closed = false;

                    loop {
                        if !delivery_handle.is_alive().await {
                            break;
                        }

                        if rx_closed {
                            let Some(res) = in_flight.join_next().await else {
                                break;
                            };
                            if let Ok(Err(err)) = res {
                                if !delivery_handle.is_alive().await {
                                    break;
                                }
                                if let Some(obs) = &delivery_observer {
                                    obs.record_error(&err);
                                }
                                report_delivery_error(&delivery_ctx, &err);
                            }
                            continue;
                        }

                        if in_flight.len() >= max_instances {
                            // Backpressure: wait for an in-flight slot before polling `event_rx`.
                            if let Some(res) = in_flight.join_next().await
                                && let Ok(Err(err)) = res
                            {
                                if !delivery_handle.is_alive().await {
                                    break;
                                }
                                if let Some(obs) = &delivery_observer {
                                    obs.record_error(&err);
                                }
                                report_delivery_error(&delivery_ctx, &err);
                            }
                            continue;
                        }

                        let step = std::future::poll_fn(|cx| {
                            if !in_flight.is_empty()
                                && let std::task::Poll::Ready(Some(res)) =
                                    in_flight.poll_join_next(cx)
                            {
                                return std::task::Poll::Ready(DeliveryStep::Completed(res));
                            }
                            match event_rx.poll_recv(cx) {
                                std::task::Poll::Ready(ev) => {
                                    std::task::Poll::Ready(DeliveryStep::Event(ev))
                                }
                                std::task::Poll::Pending => std::task::Poll::Pending,
                            }
                        })
                        .await;

                        match step {
                            DeliveryStep::Event(Some(envelope)) => {
                                if !delivery_handle.is_alive().await {
                                    break;
                                }
                                let handle = delivery_handle.clone();
                                in_flight.spawn(async move {
                                    handle
                                        .call_event_with_hops(
                                            &envelope.event_name,
                                            &envelope.payload,
                                            envelope.hops,
                                        )
                                        .await
                                });
                            }
                            DeliveryStep::Event(None) => {
                                rx_closed = true;
                            }
                            DeliveryStep::Completed(Ok(Err(err))) => {
                                if !delivery_handle.is_alive().await {
                                    break;
                                }
                                if let Some(obs) = &delivery_observer {
                                    obs.record_error(&err);
                                }
                                report_delivery_error(&delivery_ctx, &err);
                            }
                            DeliveryStep::Completed(Ok(Ok(_)))
                            | DeliveryStep::Completed(Err(_)) => {}
                        }
                    }
                });

                // Register the live pool in an async disposer so Fiber teardown or
                // `ComponentRegistry::replace` stops event delivery, drains all in-flight
                // and idle slots, calls `lifecycle.dispose()` on every live instance,
                // drops all `wasmtime::Store` values unconditionally, and propagates any
                // disposal failure as a contextualized `CoreError`.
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
                        pool.resources.drain_all();
                        delivery_task.abort();
                        let _ = delivery_task.await;

                        // Wait for any in-flight calls to finish or abort and release their permits,
                        // then close the semaphore so no further checkouts can occur.
                        let max_permits = u32::try_from(pool.max_instances).unwrap_or(u32::MAX);
                        let drained_permits = pool.permits.acquire_many(max_permits).await.ok();
                        pool.permits.close();
                        drop(drained_permits);

                        let instances: Vec<LivePluginInstance> = {
                            let mut idle = pool.lock_idle();
                            idle.drain(..).collect()
                        };

                        let mut dispose_err: Option<WasmHostError> = None;
                        for mut live in instances {
                            if !live.disposed {
                                live.disposed = true;
                                // Clear the abort flag so `lifecycle.dispose()` can run
                                // with its dedicated fuel and epoch budget.
                                live.aborted.store(false, Ordering::Release);
                                if let Err(err) = live
                                    .store
                                    .set_fuel(live.limits.dispose_fuel.unwrap_or(u64::MAX))
                                {
                                    if dispose_err.is_none() {
                                        dispose_err = Some(contextualize_wasmtime_error(
                                            &dispose_plugin_name,
                                            WasmLifecycleStage::Dispose,
                                            None,
                                            &live.limits,
                                            err,
                                        ));
                                    }
                                } else {
                                    live.arm_epoch_deadline();
                                    match live
                                        .bindings
                                        .cordis_plugin_lifecycle()
                                        .call_dispose(&mut live.store)
                                        .await
                                    {
                                        Ok(Ok(())) => {}
                                        Ok(Err(msg)) => {
                                            if dispose_err.is_none() {
                                                dispose_err = Some(
                                                    WasmHostError::GuestError(msg).with_context(
                                                        WasmErrorContext::new(
                                                            dispose_plugin_name.as_ref(),
                                                            WasmLifecycleStage::Dispose,
                                                        ),
                                                    ),
                                                );
                                            }
                                        }
                                        Err(err) => {
                                            if dispose_err.is_none() {
                                                dispose_err = Some(contextualize_wasmtime_error(
                                                    &dispose_plugin_name,
                                                    WasmLifecycleStage::Dispose,
                                                    None,
                                                    &live.limits,
                                                    err,
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                            // `live` (and its `wasmtime::Store<WasmStoreState>`) drops unconditionally
                            // BEFORE returning any disposal error so `StoreDropTracker::all_dropped()`
                            // stays deterministic.
                            drop(live);
                        }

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

    /// Hot-reloads a live `.wasm` plugin in place by compiling the replacement
    /// into a new `cordis-core::Component` and invoking [`ComponentRegistry::replace`].
    pub fn reload(
        &self,
        registry: &ComponentRegistry,
        old_component: &Component,
        new_compiled: CompiledWasmPlugin,
        new_inject: Inject,
        observer: Option<WasmPluginObserver>,
    ) -> (Component, Vec<Fiber>) {
        let plugin_name = new_compiled.name.clone();
        let digest = new_compiled.digest;
        let signer_key_id = new_compiled.signer_key_id;
        let new_component = self.into_component_with_observer(new_compiled, new_inject, observer);
        let fibers = registry.replace(old_component, new_component.clone());
        let kind = if signer_key_id.is_some() {
            "wasm.reload"
        } else {
            "wasm.reload.unsigned"
        };
        self.record_ledger_event(kind, &plugin_name, digest, signer_key_id);
        (new_component, fibers)
    }

    /// Cycle-safe hot reload of a live `.wasm` plugin using [`ComponentRegistry::try_replace`].
    ///
    /// If replacing `old_component` with `new_compiled` would introduce a circular dependency
    /// in the `cordis-core` dependency graph, returns `Err(WasmHostError::Core(CoreError::CircularDependency { .. }))`
    /// while leaving all live fibers and stores untouched.
    pub fn try_reload(
        &self,
        registry: &ComponentRegistry,
        old_component: &Component,
        new_compiled: CompiledWasmPlugin,
        new_inject: Inject,
        observer: Option<WasmPluginObserver>,
    ) -> Result<(Component, Vec<Fiber>), WasmHostError> {
        let plugin_name = new_compiled.name.clone();
        let digest = new_compiled.digest;
        let signer_key_id = new_compiled.signer_key_id;
        let new_component = self.into_component_with_observer(new_compiled, new_inject, observer);
        let fibers = registry.try_replace(old_component, new_component.clone())?;
        let kind = if signer_key_id.is_some() {
            "wasm.reload"
        } else {
            "wasm.reload.unsigned"
        };
        self.record_ledger_event(kind, &plugin_name, digest, signer_key_id);
        Ok((new_component, fibers))
    }

    /// Atomically hot-reloads a batch of `.wasm` plugins using [`ComponentRegistry::try_replace_batch`].
    ///
    /// If the combined batch would introduce a circular dependency, returns
    /// `Err(WasmHostError::Core(CoreError::CircularDependency { .. }))` without mutating any
    /// live fibers or recording ledger reload events.
    pub fn reload_batch<I>(
        &self,
        registry: &ComponentRegistry,
        replacements: I,
    ) -> Result<(Vec<Component>, Vec<Fiber>), WasmHostError>
    where
        I: IntoIterator<
            Item = (
                Component,
                CompiledWasmPlugin,
                Inject,
                Option<WasmPluginObserver>,
            ),
        >,
    {
        let mut pairs = Vec::new();
        let mut new_components = Vec::new();
        let mut ledger_entries = Vec::new();

        for (old_component, new_compiled, new_inject, observer) in replacements {
            let plugin_name = new_compiled.name.clone();
            let digest = new_compiled.digest;
            let signer_key_id = new_compiled.signer_key_id;
            let new_component =
                self.into_component_with_observer(new_compiled, new_inject, observer);
            new_components.push(new_component.clone());
            pairs.push((old_component, new_component));
            ledger_entries.push((plugin_name, digest, signer_key_id));
        }

        let fibers = registry.try_replace_batch(pairs)?;
        for (plugin_name, digest, signer_key_id) in ledger_entries {
            let kind = if signer_key_id.is_some() {
                "wasm.reload"
            } else {
                "wasm.reload.unsigned"
            };
            self.record_ledger_event(kind, &plugin_name, digest, signer_key_id);
        }
        Ok((new_components, fibers))
    }

    /// Hot-reloads a live `.wasm` plugin in place while preserving its per-plugin
    /// [`WasmPluginManifest`] (`inject`, `allowed_events`, `fs_scope`, and clamped `limits`).
    ///
    /// Validates and resolves the manifest and checks for dependency cycles via
    /// [`ComponentRegistry::try_replace`] BEFORE mutating live fibers so any manifest
    /// or cycle error leaves `old_component` running untouched.
    pub fn reload_with_manifest(
        &self,
        registry: &ComponentRegistry,
        old_component: &Component,
        new_compiled: CompiledWasmPlugin,
        manifest: &WasmPluginManifest,
        observer: Option<WasmPluginObserver>,
    ) -> Result<(Component, Vec<Fiber>), WasmHostError> {
        let plugin_name = if manifest.name.trim().is_empty() {
            new_compiled.name.clone()
        } else {
            manifest.name.clone()
        };
        let digest = new_compiled.digest;
        let signer_key_id = new_compiled.signer_key_id;
        let new_component = self.into_component_with_manifest(new_compiled, manifest, observer)?;
        let fibers = registry.try_replace(old_component, new_component.clone())?;
        let kind = if signer_key_id.is_some() {
            "wasm.reload"
        } else {
            "wasm.reload.unsigned"
        };
        self.record_ledger_event(kind, &plugin_name, digest, signer_key_id);
        Ok((new_component, fibers))
    }
}

const WASM_LEDGER_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:ledger:v1\0";

async fn hash_bytes_async(
    name: &str,
    bytes: Vec<u8>,
) -> Result<(Vec<u8>, Blake3Hash), WasmHostError> {
    tokio::task::spawn_blocking(move || {
        let digest = blake3_hash(&bytes);
        (bytes, digest)
    })
    .await
    .map_err(|err| {
        WasmHostError::from(err)
            .with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile))
    })
}

fn verify_manifest_integrity_with_digest(
    manifest: &WasmPluginManifest,
    wasm_bytes: &[u8],
    signature_verifier: Option<&WasmSignatureVerifier>,
    trust_store: &WasmTrustStore,
    trust_policy: WasmTrustPolicy,
    ledger: &Mutex<IntegrityLedger>,
) -> Result<Blake3Hash, WasmHostError> {
    manifest.validate()?;
    let digest = blake3_hash(wasm_bytes);
    if let Some(ref expected_hex) = manifest.expected_blake3 {
        let expected = parse_blake3_hex(expected_hex)?;
        if !constant_time_eq_32(digest.as_bytes(), expected.as_bytes()) {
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
    if let Some(ref sig) = manifest.signature {
        if let Some(verifier) = signature_verifier {
            verifier(wasm_bytes, sig).map_err(|reason| {
                record_wasm_ledger_event(ledger, "wasm.rejected", &manifest.name, digest, None);
                WasmHostError::IntegrityMismatch {
                    plugin_name: manifest.name.clone(),
                    reason,
                }
            })?;
        } else if sig.algorithm.eq_ignore_ascii_case("ml-dsa-65") {
            let store = if trust_store.is_empty() && trust_policy == WasmTrustPolicy::AllowUnsigned
            {
                None
            } else {
                Some(trust_store)
            };
            verify_manifest_ml_dsa_65_signature(wasm_bytes, sig, store).map_err(|reason| {
                record_wasm_ledger_event(ledger, "wasm.rejected", &manifest.name, digest, None);
                WasmHostError::IntegrityMismatch {
                    plugin_name: manifest.name.clone(),
                    reason,
                }
            })?;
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
    Ok(digest)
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
    let payload_hash = hasher.finalize();
    ledger
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .append(kind, payload_hash);
}

fn report_delivery_error(ctx: &Context, err: &WasmHostError) {
    let report = FiberErrorReport {
        fiber: ctx.fiber().clone(),
        error: CoreError::custom(err.to_string()),
    };
    let events = ctx.components().events();
    if !events.has_hooks(ErrorEvent::NAME) {
        eprintln!(
            "[cordis-wasm-host] unhandled event delivery error on fiber #{}: {}",
            ctx.fiber().id(),
            err
        );
        return;
    }
    if let Err(listener_err) = events.emit::<ErrorEvent>(&report) {
        eprintln!(
            "[cordis-wasm-host] error listener failed while reporting fiber #{} error ({}): {}",
            ctx.fiber().id(),
            err,
            listener_err
        );
    }
}

fn classify_wasmtime_error(
    err: &wasmtime::Error,
    limits: &WasmResourceLimits,
    stage: WasmLifecycleStage,
) -> WasmTrapKind {
    let trap = err.downcast_ref::<Trap>().copied().or_else(|| {
        err.chain()
            .find_map(|cause| cause.downcast_ref::<Trap>().copied())
    });

    if let Some(trap) = trap {
        return match trap {
            Trap::OutOfFuel => WasmTrapKind::OutOfFuel {
                budget: match stage {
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
) -> WasmHostError {
    let trap = classify_wasmtime_error(&err, limits, stage);
    let mut context = WasmErrorContext::new(plugin_name, stage).with_trap(trap);
    if let Some(event_name) = event_name {
        context = context.with_event(event_name);
    }
    WasmHostError::Wasmtime(err).with_context(context)
}

fn spawn_epoch_ticker(engine: &Engine, tick_epoch: Arc<AtomicU64>, interval: Duration) {
    let interval = interval.max(Duration::from_nanos(1));
    let engine_weak = engine.weak();
    let _ = std::thread::Builder::new()
        .name("cordis-wasm-epoch-ticker".to_owned())
        .spawn(move || {
            loop {
                std::thread::sleep(interval);
                let Some(engine) = engine_weak.upgrade() else {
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

/// Re-exported zero-dependency FIPS 180-4 SHA-256 helpers from `cordis-core`.
pub use cordis_core::{sha256_bytes, sha256_hex};

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_component_bytes(tag: u8) -> Vec<u8> {
        let wat = format!(
            r#"
(component
  (core module $m
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096))
    (func (export "init") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const {tag}))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )
  (core instance $i (instantiate $m))
  (alias core export $i "memory" (core memory $mem))
  (alias core export $i "realloc" (core func $realloc))
  (func $init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $i "init") (memory $mem) (realloc $realloc)))
  (func $on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $i "on-event") (memory $mem) (realloc $realloc)))
  (func $dispose (result (result (error string)))
    (canon lift (core func $i "dispose") (memory $mem) (realloc $realloc)))
  (instance $lc
    (export "init" (func $init))
    (export "on-event" (func $on_event))
    (export "dispose" (func $dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lc))
)
"#
        );
        wat::parse_str(&wat).expect("valid minimal component WAT")
    }

    #[test]
    fn component_lru_cache_evicts_least_recently_used_and_supports_remove_and_clear() {
        let loader = WasmPluginLoader::new(WasmResourceLimits {
            max_cached_components: 2,
            ..WasmResourceLimits::default()
        })
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

        let a = minimal_component_bytes(1);
        let b = minimal_component_bytes(2);
        let c = minimal_component_bytes(3);

        loader.compile_bytes("a", &a).unwrap();
        loader.compile_bytes("b", &b).unwrap();
        assert_eq!(loader.cached_component_count(), 2);

        // Touch `a` so `b` becomes LRU.
        loader.compile_bytes("a-hit", &a).unwrap();
        // Insert `c` -> evicts `b`, keeping `a` and `c`.
        loader.compile_bytes("c", &c).unwrap();
        assert_eq!(loader.cached_component_count(), 2);

        // `b` was evicted, so explicit eviction of `b` returns false while `a` returns true.
        assert!(!loader.evict_cached_component(&b));
        assert!(loader.evict_cached_component(&a));
        assert_eq!(loader.cached_component_count(), 1);

        loader.clear_component_cache();
        assert_eq!(loader.cached_component_count(), 0);
    }

    #[test]
    fn default_loader_verifies_inline_ml_dsa_65_manifest_signature_without_custom_verifier() {
        use crate::signature::WASM_SIGNATURE_CONTEXT;
        use cordis_core::integrity::MlDsa65Keypair;

        let kp = MlDsa65Keypair::generate().unwrap();
        let wasm_bytes = minimal_component_bytes(7);
        let digest = blake3_hash(&wasm_bytes);
        let sig = kp
            .secret_key()
            .sign(digest.as_bytes(), WASM_SIGNATURE_CONTEXT)
            .unwrap();
        let manifest =
            WasmPluginManifest::new("inline-signed-plugin").with_signature(WasmManifestSignature {
                algorithm: "ml-dsa-65".to_owned(),
                public_key: kp.public_key().to_bytes().to_vec(),
                signature: sig.as_bytes().to_vec(),
            });

        // Loader constructed via `WasmPluginLoader::new` with a trusted key (NO `with_signature_verifier`).
        let loader = WasmPluginLoader::new(WasmResourceLimits::default())
            .unwrap()
            .with_trusted_key(kp.public_key().clone());

        let compiled = loader
            .compile_bytes_with_manifest(&manifest, &wasm_bytes)
            .expect("default loader must verify inline ml-dsa-65 signature");
        assert_eq!(compiled.name(), "inline-signed-plugin");
        assert_eq!(compiled.signer_key_id(), Some(kp.public_key().key_id()));

        // Tampered bytes must be rejected.
        let tampered = minimal_component_bytes(8);
        let err = loader
            .compile_bytes_with_manifest(&manifest, &tampered)
            .err()
            .expect("tampered bytes must fail inline ml-dsa-65 verification");
        assert!(matches!(err, WasmHostError::IntegrityMismatch { .. }));

        // Untrusted key under Strict policy must be rejected.
        let untrusted_loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap();
        let untrusted_err = untrusted_loader
            .compile_bytes_with_manifest(&manifest, &wasm_bytes)
            .err()
            .expect("untrusted key must be rejected under strict policy");
        assert!(matches!(
            untrusted_err,
            WasmHostError::IntegrityMismatch { .. }
        ));
    }

    fn escape_wat_bytes(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 3);
        for &b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "\\{b:02x}");
        }
        out
    }

    /// Builds a Component Model `.wasm` binary that subscribes to `topic` during `init`
    /// and forwards every `on-event` call to `service#call(service_name, event_name, payload)`.
    fn subscribing_rpc_component_bytes(topic: &str, service_name: &str) -> Vec<u8> {
        let topic_hex = escape_wat_bytes(topic.as_bytes());
        let topic_len = topic.len();
        let svc_hex = escape_wat_bytes(service_name.as_bytes());
        let svc_len = service_name.len();

        let wat = format!(
            r#"
(component
  (import "cordis:plugin/events@0.1.0" (instance $events
    (export "subscribe" (func (param "event-name" string) (result (result u64 (error string)))))
  ))
  (import "cordis:plugin/service@0.1.0" (instance $svc
    (export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
  ))

  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $events "subscribe" (func $ev_sub))
  (core func $core_ev_sub (canon lower (func $ev_sub) (memory $memory) (realloc $realloc)))

  (alias export $svc "call" (func $svc_call))
  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "ev_sub" (func $ev_sub (param i32 i32 i32)))
    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 64) "{topic_hex}")
    (data (i32.const 192) "{svc_hex}")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (call $ev_sub (i32.const 64) (i32.const {topic_len}) (i32.const 512))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (call $svc_call
        (i32.const 192) (i32.const {svc_len})
        (local.get $ev_ptr) (local.get $ev_len)
        (local.get $payload_ptr) (local.get $payload_len)
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "ev_sub" (func $core_ev_sub))
      (export "svc_call" (func $core_svc_call))
    ))
  ))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#
        );
        wat::parse_str(&wat).expect("valid subscribing rpc component WAT")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_cold_compile_bytes_async_deduplicates_singleflight() {
        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let bytes = minimal_component_bytes(42);

        let barrier = Arc::new(tokio::sync::Barrier::new(4));
        let mut tasks = tokio::task::JoinSet::new();
        for idx in 0..4usize {
            let loader = loader.clone();
            let bytes = bytes.clone();
            let barrier = Arc::clone(&barrier);
            tasks.spawn(async move {
                barrier.wait().await;
                loader
                    .compile_bytes_async(format!("singleflight-{idx}"), bytes)
                    .await
            });
        }

        let mut compiled = Vec::with_capacity(4);
        while let Some(res) = tasks.join_next().await {
            compiled.push(res.expect("task joined").expect("compile ok"));
        }

        assert_eq!(loader.compile_count.load(Ordering::Acquire), 1);
        assert_eq!(loader.cached_component_count(), 1);
        assert!(loader.lock_in_flight().is_empty());
        for item in &compiled[1..] {
            assert!(Arc::ptr_eq(&compiled[0].plugin_pre, &item.plugin_pre));
            assert_eq!(compiled[0].digest(), item.digest());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn singleflight_cleans_up_in_flight_on_failure_and_cancellation() {
        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

        // 1. Failure cleanup: concurrent invalid compiles all error and leave `in_flight` empty.
        let invalid_bytes = b"\0asm\x01\x00\x00\x00invalid-component".to_vec();
        let (r1, r2) = tokio::join!(
            loader.compile_bytes_async("bad-1", invalid_bytes.clone()),
            loader.compile_bytes_async("bad-2", invalid_bytes.clone()),
        );
        assert!(r1.is_err());
        assert!(r2.is_err());
        assert!(loader.lock_in_flight().is_empty());

        // 2. Cancellation cleanup: drop a leading in-flight guard while a waiter is subscribed;
        //    the waiter observes channel close, retries as leader, and succeeds cleanly.
        let valid_bytes = minimal_component_bytes(55);
        let digest = blake3_hash(&valid_bytes);
        let (tx, _rx) = watch::channel(None);
        loader.lock_in_flight().insert(digest, tx.clone());
        let guard = InFlightCompileGuard {
            map: Arc::clone(&loader.in_flight),
            digest,
            tx,
            active: true,
        };

        let waiter_loader = loader.clone();
        let waiter_bytes = valid_bytes.clone();
        let waiter = tokio::spawn(async move {
            waiter_loader
                .compile_bytes_async("waiter-after-cancel", waiter_bytes)
                .await
        });
        tokio::task::yield_now().await;

        // Simulate leader cancellation by dropping the guard (and its sender).
        drop(guard);

        let compiled = waiter
            .await
            .expect("waiter joined")
            .expect("waiter must retry and compile after leader cancellation");
        assert_eq!(compiled.digest(), digest);
        assert!(loader.lock_in_flight().is_empty());
        assert_eq!(loader.cached_component_count(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn compile_with_manifest_async_verifies_blake3_and_sha256() {
        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
        let bytes = minimal_component_bytes(99);
        let blake3_hex = blake3_hash(&bytes).to_hex();
        let sha256_str = sha256_hex(&bytes);

        // Valid expected_blake3 + expected_sha256
        let manifest_both = WasmPluginManifest::new("both-pins")
            .with_expected_blake3(blake3_hex.clone())
            .with_expected_sha256(sha256_str.clone());
        let compiled = loader
            .compile_bytes_with_manifest_async(&manifest_both, bytes.clone())
            .await
            .expect("valid blake3 + sha256 manifest must compile");
        assert_eq!(compiled.name(), "both-pins");

        // Mismatched expected_blake3
        let wrong_blake3 = "0".repeat(64);
        let manifest_bad_b3 = WasmPluginManifest::new("bad-b3").with_expected_blake3(wrong_blake3);
        let err = loader
            .compile_bytes_with_manifest_async(&manifest_bad_b3, bytes.clone())
            .await
            .err()
            .expect("mismatched expected_blake3 must fail");
        assert!(matches!(err, WasmHostError::DigestMismatch { .. }));

        // Mismatched expected_sha256
        let wrong_sha256 = "f".repeat(64);
        let manifest_bad_sha =
            WasmPluginManifest::new("bad-sha").with_expected_sha256(wrong_sha256);
        let err = loader
            .compile_bytes_with_manifest_async(&manifest_bad_sha, bytes.clone())
            .await
            .err()
            .expect("mismatched expected_sha256 must fail");
        assert!(matches!(err, WasmHostError::IntegrityMismatch { .. }));

        // File-based async manifest verification
        let tmp_path = std::env::temp_dir().join(format!(
            "cordis-loader-async-manifest-{}.wasm",
            std::process::id()
        ));
        std::fs::write(&tmp_path, &bytes).unwrap();
        let compiled_file = loader
            .compile_file_with_manifest_async(&tmp_path, &manifest_both)
            .await
            .expect("compile_file_with_manifest_async must succeed");
        assert_eq!(compiled_file.digest(), compiled.digest());
        let _ = std::fs::remove_file(&tmp_path);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn call_event_bytes_invokes_guest_without_cloning_payload() {
        use crate::host::WasmRpcService;
        use cordis_core::{FiberOptions, FiberSnapshot};

        let ctx = Context::new();
        ctx.provide_named(
            "echo",
            Arc::new(WasmRpcService::new("echo", |_method, payload| {
                Box::pin(async move { Ok(payload) })
            })),
        )
        .unwrap();

        let loader = WasmPluginLoader::with_defaults()
            .unwrap()
            .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
            .with_allowed_events(["ping"]);
        let bytes = subscribing_rpc_component_bytes("ping", "echo");
        let compiled = loader
            .compile_bytes_async("echo-plugin", bytes)
            .await
            .unwrap();
        let observer = WasmPluginObserver::new();
        let component = loader.into_component_with_observer(
            compiled,
            Inject::from_names(["echo"]),
            Some(observer.clone()),
        );

        let fiber = ctx
            .components()
            .use_component_with(component, Arc::new(()), FiberOptions::default())
            .unwrap();
        assert_eq!(fiber.settle().await, FiberSnapshot::Active);

        let handle = observer.latest_handle().expect("handle");
        let payload = b"borrowed-payload".to_vec();
        let resp = handle.call_event_bytes("ping", &payload).await.unwrap();
        assert_eq!(resp, payload);

        fiber.dispose().await.unwrap();
        assert!(observer.drop_tracker().all_dropped());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn subscribed_event_delivery_runs_concurrently_up_to_max_instances() {
        use crate::host::WasmRpcService;
        use cordis_core::{FiberOptions, FiberSnapshot};
        use std::sync::atomic::AtomicUsize;

        let ctx = Context::new();
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Barrier::new(4));
        let done_notify = Arc::new(tokio::sync::Notify::new());

        {
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            let completed = Arc::clone(&completed);
            let barrier = Arc::clone(&barrier);
            let done_notify = Arc::clone(&done_notify);
            ctx.provide_named(
                "work",
                Arc::new(WasmRpcService::new("work", move |_method, payload| {
                    let active = Arc::clone(&active);
                    let peak = Arc::clone(&peak);
                    let completed = Arc::clone(&completed);
                    let barrier = Arc::clone(&barrier);
                    let done_notify = Arc::clone(&done_notify);
                    Box::pin(async move {
                        let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
                        peak.fetch_max(cur, Ordering::AcqRel);
                        barrier.wait().await;
                        active.fetch_sub(1, Ordering::AcqRel);
                        if completed.fetch_add(1, Ordering::AcqRel) + 1 == 4 {
                            done_notify.notify_one();
                        }
                        Ok(payload)
                    })
                })),
            )
            .unwrap();
        }

        let loader = WasmPluginLoader::new(WasmResourceLimits {
            max_concurrent_instances: 4,
            ..WasmResourceLimits::default()
        })
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["job"]);
        let bytes = subscribing_rpc_component_bytes("job", "work");
        let compiled = loader
            .compile_bytes_async("concurrent-sub", bytes)
            .await
            .unwrap();
        let observer = WasmPluginObserver::new();
        let component = loader.into_component_with_observer(
            compiled,
            Inject::from_names(["work"]),
            Some(observer.clone()),
        );

        let fiber = ctx
            .components()
            .use_component_with(component, Arc::new(()), FiberOptions::default())
            .unwrap();
        assert_eq!(fiber.settle().await, FiberSnapshot::Active);

        for i in 0u8..4 {
            ctx.events().emit_raw("job", Arc::from(vec![i])).unwrap();
        }

        tokio::time::timeout(Duration::from_secs(5), done_notify.notified())
            .await
            .expect("all 4 concurrent deliveries must meet at the 4-party barrier");
        assert_eq!(peak.load(Ordering::Acquire), 4);
        assert_eq!(completed.load(Ordering::Acquire), 4);

        fiber.dispose().await.unwrap();
        assert!(observer.drop_tracker().all_dropped());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn subscribed_event_delivery_is_strictly_serial_when_max_instances_is_one() {
        use crate::host::WasmRpcService;
        use cordis_core::{FiberOptions, FiberSnapshot};
        use std::sync::atomic::AtomicUsize;

        let ctx = Context::new();
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let order = Arc::new(Mutex::new(Vec::new()));
        let done_notify = Arc::new(tokio::sync::Notify::new());

        {
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            let order = Arc::clone(&order);
            let done_notify = Arc::clone(&done_notify);
            ctx.provide_named(
                "serial",
                Arc::new(WasmRpcService::new("serial", move |_method, payload| {
                    let active = Arc::clone(&active);
                    let peak = Arc::clone(&peak);
                    let order = Arc::clone(&order);
                    let done_notify = Arc::clone(&done_notify);
                    Box::pin(async move {
                        let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
                        peak.fetch_max(cur, Ordering::AcqRel);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        let len = {
                            let mut guard = order.lock().unwrap();
                            guard.push(payload[0]);
                            guard.len()
                        };
                        active.fetch_sub(1, Ordering::AcqRel);
                        if len == 4 {
                            done_notify.notify_one();
                        }
                        Ok(payload)
                    })
                })),
            )
            .unwrap();
        }

        let loader = WasmPluginLoader::new(WasmResourceLimits {
            max_concurrent_instances: 1,
            ..WasmResourceLimits::default()
        })
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["fifo"]);
        let bytes = subscribing_rpc_component_bytes("fifo", "serial");
        let compiled = loader
            .compile_bytes_async("serial-sub", bytes)
            .await
            .unwrap();
        let observer = WasmPluginObserver::new();
        let component = loader.into_component_with_observer(
            compiled,
            Inject::from_names(["serial"]),
            Some(observer.clone()),
        );

        let fiber = ctx
            .components()
            .use_component_with(component, Arc::new(()), FiberOptions::default())
            .unwrap();
        assert_eq!(fiber.settle().await, FiberSnapshot::Active);

        for i in 0u8..4 {
            ctx.events().emit_raw("fifo", Arc::from(vec![i])).unwrap();
        }

        tokio::time::timeout(Duration::from_secs(5), done_notify.notified())
            .await
            .expect("serial deliveries must finish");
        assert_eq!(peak.load(Ordering::Acquire), 1);
        assert_eq!(*order.lock().unwrap(), vec![0, 1, 2, 3]);

        fiber.dispose().await.unwrap();
        assert!(observer.drop_tracker().all_dropped());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn subscribed_event_delivery_reports_errors_and_disposes_cleanly_while_in_flight() {
        use crate::host::WasmRpcService;
        use cordis_core::{FiberOptions, FiberSnapshot};
        use std::sync::atomic::AtomicUsize;

        // Part A: Error observation under concurrent delivery.
        let ctx = Context::new();
        ctx.provide_named(
            "fail_svc",
            Arc::new(WasmRpcService::new("fail_svc", |_method, _payload| {
                Box::pin(async move { Err("simulated delivery failure".to_owned()) })
            })),
        )
        .unwrap();

        let err_notify = Arc::new(tokio::sync::Notify::new());
        let err_seen = Arc::new(AtomicUsize::new(0));
        let observer = {
            let err_notify = Arc::clone(&err_notify);
            let err_seen = Arc::clone(&err_seen);
            WasmPluginObserver::new().with_on_error(move |_err| {
                if err_seen.fetch_add(1, Ordering::AcqRel) + 1 == 4 {
                    err_notify.notify_one();
                }
            })
        };

        let loader = WasmPluginLoader::new(WasmResourceLimits {
            max_concurrent_instances: 4,
            ..WasmResourceLimits::default()
        })
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["err.ev"]);
        let bytes = subscribing_rpc_component_bytes("err.ev", "fail_svc");
        let compiled = loader.compile_bytes_async("err-sub", bytes).await.unwrap();
        let component = loader.into_component_with_observer(
            compiled,
            Inject::from_names(["fail_svc"]),
            Some(observer.clone()),
        );

        let fiber = ctx
            .components()
            .use_component_with(component, Arc::new(()), FiberOptions::default())
            .unwrap();
        assert_eq!(fiber.settle().await, FiberSnapshot::Active);

        for i in 0u8..4 {
            ctx.events().emit_raw("err.ev", Arc::from(vec![i])).unwrap();
        }

        tokio::time::timeout(Duration::from_secs(5), err_notify.notified())
            .await
            .expect("all 4 delivery errors must be observed");
        assert_eq!(observer.error_count(), 4);
        fiber.dispose().await.unwrap();
        assert!(observer.drop_tracker().all_dropped());

        // Part B: Clean fiber disposal while 4 concurrent events are blocked in-flight.
        let ctx2 = Context::new();
        let in_flight = Arc::new(AtomicUsize::new(0));
        let all_entered = Arc::new(tokio::sync::Notify::new());
        {
            let in_flight = Arc::clone(&in_flight);
            let all_entered = Arc::clone(&all_entered);
            ctx2.provide_named(
                "hang_svc",
                Arc::new(WasmRpcService::new("hang_svc", move |_method, _payload| {
                    let in_flight = Arc::clone(&in_flight);
                    let all_entered = Arc::clone(&all_entered);
                    Box::pin(async move {
                        if in_flight.fetch_add(1, Ordering::AcqRel) + 1 == 4 {
                            all_entered.notify_one();
                        }
                        std::future::pending::<Result<Vec<u8>, String>>().await
                    })
                })),
            )
            .unwrap();
        }

        let bytes2 = subscribing_rpc_component_bytes("hang.ev", "hang_svc");
        let loader2 = WasmPluginLoader::new(WasmResourceLimits {
            max_concurrent_instances: 4,
            ..WasmResourceLimits::default()
        })
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
        .with_allowed_events(["hang.ev"]);
        let compiled2 = loader2
            .compile_bytes_async("hang-sub", bytes2)
            .await
            .unwrap();
        let observer2 = WasmPluginObserver::new();
        let component2 = loader2.into_component_with_observer(
            compiled2,
            Inject::from_names(["hang_svc"]),
            Some(observer2.clone()),
        );

        let fiber2 = ctx2
            .components()
            .use_component_with(component2, Arc::new(()), FiberOptions::default())
            .unwrap();
        assert_eq!(fiber2.settle().await, FiberSnapshot::Active);

        for i in 0u8..4 {
            ctx2.events()
                .emit_raw("hang.ev", Arc::from(vec![i]))
                .unwrap();
        }

        tokio::time::timeout(Duration::from_secs(5), all_entered.notified())
            .await
            .expect("all 4 events must be in-flight concurrently");

        tokio::time::timeout(Duration::from_secs(5), fiber2.dispose())
            .await
            .expect("disposal must not hang with in-flight deliveries")
            .unwrap();
        assert!(observer2.drop_tracker().all_dropped());
    }
}

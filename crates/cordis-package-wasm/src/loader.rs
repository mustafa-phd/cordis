use crate::abi::{WasmConfigEntry, WasmLogLevel, WasmLogSink, WasmPluginAbiVersion, WasmPluginConfig, decode_postcard, encode_postcard};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
use crate::host::{CapabilitySource, PluginResourceRegistry, SharedWasmEvent, WasmCapabilitySet, WasmStoreState, bindings};
use crate::limits::{DEFAULT_FUEL_ASYNC_YIELD_INTERVAL, WasmDiskCacheConfig, WasmResourceLimits, WasmResourceProfile};
use crate::manifest::{
  WasmConfigSchema, WasmManifestSignature, WasmPluginManifest, WasmWasiPolicy, format_sha256_hex, open_or_create_dir_nofollow, parse_blake3_hex, parse_sha256_hex, read_regular_file_bounded_io,
  read_regular_file_relative_bounded_io,
};
use crate::signature::{VerifiedWasmArtifact, WasmSignatureEnvelope, WasmTrustPolicy, WasmTrustStore, manifest_signing_payload, verify_manifest_ml_dsa_65_signature_with_digest};
pub use crate::wasm_policy::FORBIDDEN_NATIVE_EXTENSION_STEMS as FORBIDDEN_NATIVE_EXTENSIONS;
use cap_std::{ambient_authority, fs::Dir as CapDir};
use cordis_core::lock::{lock, read, write};
use cordis_core::{Component, Context, CoreError, EffectOutput, ErrorEvent, EventKey, FiberErrorReport, Inject, LruCache};
use cordis_integrity::{Blake3Hash, Blake3Hasher, IntegrityError, IntegrityLedger, MlDsa65PublicKey, blake3_hash, constant_time_eq_32};
pub use cordis_integrity::{sha256_bytes, sha256_hex};
use cordis_spec::ConfigValue;
use futures_util::future::{Either, join_all, select};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::any::Any;
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, TryAcquireError, mpsc, watch};
use wasmtime::component::{Component as WasmComponent, Linker};
use wasmtime::{Cache, CacheConfig, Config, Engine, EngineWeak, InstanceAllocationStrategy, PoolingAllocationConfig, Store, Trap, UpdateDeadline};

pub type WasmEventDropHook = Arc<dyn Fn(&str) + Send + Sync + 'static>;
pub type WasmPluginErrorHook = Arc<dyn Fn(&WasmHostError) + Send + Sync + 'static>;
pub type WasmSignatureVerifier = Arc<dyn Fn(&[u8], &WasmPluginManifest, &WasmManifestSignature) -> Result<(), String> + Send + Sync + 'static>;

type PluginPre = bindings::PluginPre<WasmStoreState>;
type InFlightCompileOutcome = Option<Result<Arc<PluginPre>, String>>;
type InFlightCompileSender = watch::Sender<InFlightCompileOutcome>;
type InFlightCompileMap = Arc<Mutex<HashMap<Blake3Hash, InFlightCompileSender>>>;
type PendingDiskCacheWarning = (Option<PathBuf>, String);

const WASM_MAGIC: &[u8] = b"\0asm";
const WASM_CORE_MODULE_VERSION: &[u8] = b"\x01\x00\x00\x00";
const WASM_COMPONENT_MODEL_VERSION: &[u8] = b"\x0d\x00\x01\x00";
const WASM_LEDGER_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:ledger:v1\0";
static NEXT_DISK_CACHE_PROBE_ID: AtomicU64 = AtomicU64::new(1);

struct LazySha256 {
  digest: OnceLock<[u8; 32]>,
  bytes: Mutex<Option<Vec<u8>>>,
}

impl LazySha256 {
  fn new(precomputed: Option<[u8; 32]>, bytes: Vec<u8>) -> Arc<Self> {
    let digest = OnceLock::new();
    let deferred = match precomputed {
      Some(d) => {
        let _ = digest.set(d);
        None
      }
      None => Some(bytes),
    };
    Arc::new(Self { digest, bytes: Mutex::new(deferred) })
  }

  fn get(&self) -> [u8; 32] {
    if let Some(&d) = self.digest.get() {
      return d;
    }
    let mut guard = lock(&self.bytes);
    if let Some(&d) = self.digest.get() {
      return d;
    }
    let raw = guard.take().expect("lazy sha256 bytes present before digest initialization");
    let d = sha256_bytes(&raw);
    let _ = self.digest.set(d);
    d
  }

  fn is_computed(&self) -> bool {
    self.digest.get().is_some()
  }
}

#[derive(Clone)]
pub struct CompiledWasmPlugin {
  name: String,
  digest: Blake3Hash,
  sha256: Arc<LazySha256>,
  signer_key_id: Option<Blake3Hash>,
  verified_custom_manifest: Option<Blake3Hash>,
  plugin_pre: Arc<PluginPre>,
}

impl CompiledWasmPlugin {
  pub fn name(&self) -> &str {
    &self.name
  }
  #[inline]
  pub fn abi_version(&self) -> WasmPluginAbiVersion {
    WasmPluginAbiVersion::V1_0_0
  }
  pub fn digest(&self) -> Blake3Hash {
    self.digest
  }
  pub fn sha256(&self) -> [u8; 32] {
    self.sha256.get()
  }
  #[doc(hidden)]
  pub fn has_computed_sha256(&self) -> bool {
    self.sha256.is_computed()
  }
  pub fn signer_key_id(&self) -> Option<Blake3Hash> {
    self.signer_key_id
  }
  #[doc(hidden)]
  pub fn same_pre(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.plugin_pre, &other.plugin_pre)
  }
}

const INLINE_FIBER_STACK_CAP: usize = 8;

#[derive(Clone)]
enum ActivePluginStack {
  Inline { items: [u64; INLINE_FIBER_STACK_CAP], len: u8 },
  Spilled(Vec<u64>),
}

impl ActivePluginStack {
  #[inline]
  fn single(fiber_id: u64) -> Self {
    let mut items = [0u64; INLINE_FIBER_STACK_CAP];
    items[0] = fiber_id;
    Self::Inline { items, len: 1 }
  }

  #[inline]
  fn push_cloned(&self, fiber_id: u64) -> Self {
    match self {
      Self::Inline { items, len } => {
        let n = usize::from(*len);
        if n < INLINE_FIBER_STACK_CAP {
          let mut next = *items;
          next[n] = fiber_id;
          Self::Inline { items: next, len: *len + 1 }
        } else {
          let mut vec = Vec::with_capacity(n + 1);
          vec.extend_from_slice(&items[..n]);
          vec.push(fiber_id);
          Self::Spilled(vec)
        }
      }
      Self::Spilled(vec) => {
        let mut next = Vec::with_capacity(vec.len() + 1);
        next.extend_from_slice(vec);
        next.push(fiber_id);
        Self::Spilled(next)
      }
    }
  }

  #[inline]
  fn count(&self, fiber_id: u64) -> usize {
    let slice = match self {
      Self::Inline { items, len } => &items[..usize::from(*len)],
      Self::Spilled(vec) => vec.as_slice(),
    };
    slice.iter().filter(|&&id| id == fiber_id).count()
  }
}

tokio::task_local! {
  static ACTIVE_PLUGIN_STACK: ActivePluginStack;
}

pub(crate) fn active_plugin_fiber_depth(fiber_id: u64) -> usize {
  ACTIVE_PLUGIN_STACK.try_with(|s| s.count(fiber_id)).unwrap_or(0)
}

pub(crate) async fn with_active_plugin_fiber<F, T>(fiber_id: u64, fut: F) -> T
where
  F: Future<Output = T>,
{
  let next = ACTIVE_PLUGIN_STACK.try_with(|s| s.push_cloned(fiber_id)).unwrap_or_else(|_| ActivePluginStack::single(fiber_id));
  ACTIVE_PLUGIN_STACK.scope(next, fut).await
}

fn current_active_plugin_stack() -> Option<ActivePluginStack> {
  ACTIVE_PLUGIN_STACK.try_with(Clone::clone).ok()
}

async fn with_inherited_plugin_stack<F, T>(stack: Option<ActivePluginStack>, fut: F) -> T
where
  F: Future<Output = T>,
{
  match stack {
    Some(stack) => ACTIVE_PLUGIN_STACK.scope(stack, fut).await,
    None => fut.await,
  }
}

async fn run_with_timeout<T, F: Future<Output = T>>(timeout: Option<Duration>, fut: F) -> Result<T, Duration> {
  match timeout {
    Some(dur) => tokio::time::timeout(dur, fut).await.map_err(|_| dur),
    None => Ok(fut.await),
  }
}

async fn race_disposed_lazy<T, F: Future<Output = T>>(disposed: &AtomicBool, dispose_tx: &watch::Sender<bool>, dispose_rx: &mut Option<watch::Receiver<bool>>, fut: F) -> Option<T> {
  if disposed.load(Ordering::Acquire) {
    return None;
  }
  let mut fut = pin!(fut);
  if let Some(val) = std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
    std::task::Poll::Ready(val) => std::task::Poll::Ready(Some(val)),
    std::task::Poll::Pending => std::task::Poll::Ready(None),
  })
  .await
  {
    return Some(val);
  }
  let rx = dispose_rx.get_or_insert_with(|| dispose_tx.subscribe());
  if *rx.borrow() || disposed.load(Ordering::Acquire) {
    return None;
  }
  match select(pin!(rx.wait_for(|&d| d)), fut).await {
    Either::Left(_) => None,
    Either::Right((val, _)) => Some(val),
  }
}

async fn race_disposed_with_deadline<T, F: Future<Output = T>>(
  disposed: &AtomicBool, dispose_tx: &watch::Sender<bool>, dispose_rx: &mut Option<watch::Receiver<bool>>, timeout: Option<Duration>, deadline: &mut Option<Option<tokio::time::Instant>>, fut: F,
) -> Option<Result<T, Duration>> {
  if disposed.load(Ordering::Acquire) {
    return None;
  }
  if let (Some(dur), Some(Some(dl))) = (timeout, *deadline)
    && tokio::time::Instant::now() >= dl
  {
    return Some(Err(dur));
  }
  let mut fut = pin!(fut);
  if let Some(val) = std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
    std::task::Poll::Ready(val) => std::task::Poll::Ready(Some(val)),
    std::task::Poll::Pending => std::task::Poll::Ready(None),
  })
  .await
  {
    return Some(Ok(val));
  }
  let rx = dispose_rx.get_or_insert_with(|| dispose_tx.subscribe());
  if *rx.borrow() || disposed.load(Ordering::Acquire) {
    return None;
  }
  match timeout {
    Some(dur) => {
      let dl = *deadline.get_or_insert_with(|| tokio::time::Instant::now().checked_add(dur));
      match dl {
        Some(instant) => match select(pin!(rx.wait_for(|&d| d)), pin!(tokio::time::timeout_at(instant, fut))).await {
          Either::Left(_) => None,
          Either::Right((res, _)) => Some(res.map_err(|_| dur)),
        },
        None => match select(pin!(rx.wait_for(|&d| d)), fut).await {
          Either::Left(_) => None,
          Either::Right((val, _)) => Some(Ok(val)),
        },
      }
    }
    None => match select(pin!(rx.wait_for(|&d| d)), fut).await {
      Either::Left(_) => None,
      Either::Right((val, _)) => Some(Ok(val)),
    },
  }
}

struct InFlightCompileGuard {
  map: InFlightCompileMap,
  digest: Blake3Hash,
  tx: InFlightCompileSender,
}

impl Drop for InFlightCompileGuard {
  fn drop(&mut self) {
    let mut map = lock(&self.map);
    if map.get(&self.digest).is_some_and(|e| e.same_channel(&self.tx)) {
      map.remove(&self.digest);
    }
  }
}

#[derive(Clone)]
pub struct WasmPluginHandle {
  plugin_name: Arc<str>,
  pool: Arc<InstancePool>,
}

impl WasmPluginHandle {
  pub fn name(&self) -> &str {
    &self.plugin_name
  }
  #[inline]
  pub fn abi_version(&self) -> WasmPluginAbiVersion {
    WasmPluginAbiVersion::V1_0_0
  }

  fn decode_ctx(&self, ev: Option<&str>) -> WasmErrorContext {
    let ctx = WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Decode);
    ev.map_or(ctx.clone(), |e| ctx.with_event(e))
  }

  async fn run_pooled_call<'a, T, L, F>(&self, stage: WasmLifecycleStage, label: L, hops: u8, f: F) -> Result<T, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
    F: AsyncFnOnce(&mut LivePluginInstance) -> Result<Result<T, String>, wasmtime::Error>,
  {
    let err_ctx = || WasmErrorContext::new(&*self.plugin_name, stage).with_event(label().as_ref());
    let disposed = || WasmHostError::GuestError(format!("plugin \"{}\" has been disposed", self.plugin_name)).with_context(err_ctx());
    let timed_out = |timeout| WasmHostError::CallTimedOut { timeout }.with_context(err_ctx().with_trap(WasmTrapKind::CallTimedOut { timeout }));
    if self.pool.disposed.load(Ordering::Acquire) {
      return Err(disposed());
    }
    let fiber_id = self.pool.resources.fiber_id();
    let active_depth = active_plugin_fiber_depth(fiber_id);
    if active_depth >= self.pool.max_instances {
      return Err(
        WasmHostError::GuestError(format!(
          "re-entrant call cycle detected for plugin \"{}\" (fiber #{fiber_id}, active depth {active_depth} >= max_concurrent_instances {})",
          self.plugin_name, self.pool.max_instances
        ))
        .with_context(err_ctx()),
      );
    }
    let timeout = self.pool.factory.limits.max_call_duration;
    let mut deadline: Option<Option<tokio::time::Instant>> = None;
    let mut dispose_rx: Option<watch::Receiver<bool>> = None;
    let _permit = match self.pool.permits.try_acquire() {
      Ok(permit) => permit,
      Err(TryAcquireError::Closed) => return Err(disposed()),
      Err(TryAcquireError::NoPermits) => match race_disposed_with_deadline(&self.pool.disposed, &self.pool.dispose_tx, &mut dispose_rx, timeout, &mut deadline, self.pool.permits.acquire()).await {
        None => return Err(disposed()),
        Some(Ok(Ok(permit))) => permit,
        Some(Ok(Err(_))) => return Err(disposed()),
        Some(Err(dur)) => return Err(timed_out(dur)),
      },
    };
    if self.pool.disposed.load(Ordering::Acquire) {
      return Err(disposed());
    }
    if self.pool.factory.aborted.load(Ordering::Acquire) {
      return Err(WasmHostError::GuestError(format!("plugin \"{}\" has been aborted", self.plugin_name)).with_context(err_ctx()));
    }
    let maybe_idle = self.pool.lock_idle().pop();
    let mut live = match maybe_idle {
      Some(l) => l,
      None => match race_disposed_lazy(&self.pool.disposed, &self.pool.dispose_tx, &mut dispose_rx, self.pool.factory.instantiate_and_apply()).await {
        Some(res) => res?,
        None => return Err(disposed()),
      },
    };
    let initial_fuel = live.limits.initial_fuel.unwrap_or(u64::MAX);
    if let Err(err) = live.store.set_fuel(initial_fuel) {
      let lbl = label();
      drop(live);
      return Err(contextualize_wasmtime_error(&self.plugin_name, stage, Some(lbl.as_ref()), &self.pool.factory.limits, err, None));
    }
    live.arm_epoch_deadline();
    live.store.data_mut().set_active_event_hops(hops);
    live.store.data_mut().reset_host_call_budget(live.limits.initial_fuel);
    let started = self.pool.factory.observer.as_ref().map(|_| Instant::now());
    let call_outcome = race_disposed_with_deadline(&self.pool.disposed, &self.pool.dispose_tx, &mut dispose_rx, timeout, &mut deadline, with_active_plugin_fiber(fiber_id, f(&mut live))).await;
    let result = match call_outcome {
      None => {
        drop(live);
        return Err(disposed());
      }
      Some(Ok(res)) => res,
      Some(Err(dur)) => {
        if let (Some(obs), Some(started)) = (&self.pool.factory.observer, started) {
          obs.record_invocation(0, u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
        }
        drop(live);
        return Err(timed_out(dur));
      }
    };
    reconcile_host_fuel(&mut live.store);
    if let (Some(obs), Some(started)) = (&self.pool.factory.observer, started) {
      let rem = live.store.get_fuel().unwrap_or(initial_fuel);
      obs.record_invocation(initial_fuel.saturating_sub(rem), u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
    }
    match result {
      Ok(guest_res) => {
        live.store.data_mut().flush_stdio();
        live.store.data_mut().set_active_event_hops(0);
        if !self.pool.disposed.load(Ordering::Acquire) && !self.pool.factory.aborted.load(Ordering::Acquire) {
          self.pool.lock_idle().push(live);
        } else {
          drop(live);
        }
        guest_res.map_err(|msg| WasmHostError::GuestError(msg).with_context(err_ctx()))
      }
      Err(err) => {
        let lbl = label();
        let ex = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
        let limits = live.limits.clone();
        drop(live);
        Err(contextualize_wasmtime_error(&self.plugin_name, stage, Some(lbl.as_ref()), &limits, err, ex))
      }
    }
  }

  fn check_payload_size<'a, L>(&self, stage: WasmLifecycleStage, label: L, actual: usize, max: usize) -> Result<(), WasmHostError>
  where
    L: FnOnce() -> Cow<'a, str>,
  {
    if actual > max {
      let lbl = label();
      return Err(WasmHostError::PayloadTooLarge { actual_bytes: actual, max_bytes: max }.with_context(WasmErrorContext::new(&*self.plugin_name, stage).with_event(lbl.as_ref())));
    }
    Ok(())
  }

  fn check_return_size<'a, L>(&self, label: L, actual: usize, max: usize) -> Result<(), WasmHostError>
  where
    L: FnOnce() -> Cow<'a, str>,
  {
    if actual > max {
      let lbl = label();
      return Err(WasmHostError::PayloadTooLarge { actual_bytes: actual, max_bytes: max }.with_context(self.decode_ctx(Some(lbl.as_ref()))));
    }
    Ok(())
  }

  pub async fn call_event(&self, topic: &str, payload: Vec<u8>) -> Result<(), WasmHostError> {
    self.call_event_with_hops(topic, &payload, 0).await
  }

  pub async fn call_event_bytes(&self, topic: &str, payload: &[u8]) -> Result<(), WasmHostError> {
    self.call_event_with_hops(topic, payload, 0).await
  }

  async fn call_event_with_hops(&self, topic: &str, payload: &[u8], hops: u8) -> Result<(), WasmHostError> {
    self.check_payload_size(WasmLifecycleStage::Event, || Cow::Borrowed(topic), payload.len(), self.pool.factory.limits.max_payload_bytes)?;
    self.run_pooled_call(WasmLifecycleStage::Event, || Cow::Borrowed(topic), hops, async |live| live.bindings.cordis_plugin_guest().call_on_event(&mut live.store, topic, payload).await).await
  }

  pub async fn call_service(&self, service: &str, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, WasmHostError> {
    self.call_service_bytes(service, method, &payload).await
  }

  pub async fn call_service_bytes(&self, service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, WasmHostError> {
    let label = || Cow::Owned(format!("{service}.{method}"));
    let max = self.pool.factory.limits.max_payload_bytes;
    self.check_payload_size(WasmLifecycleStage::Call, label, payload.len(), max)?;
    let bytes = self.run_pooled_call(WasmLifecycleStage::Call, label, 0, async |live| live.bindings.cordis_plugin_guest().call_on_call(&mut live.store, service, method, payload).await).await?;
    self.check_return_size(label, bytes.len(), max)?;
    Ok(bytes)
  }

  pub async fn call_service_typed<Req: Serialize + ?Sized, Res: DeserializeOwned>(&self, service: &str, method: &str, req: &Req) -> Result<Res, WasmHostError> {
    let bytes = self.call_service(service, method, encode_postcard(req)?).await?;
    decode_postcard(&bytes).map_err(|e| e.with_context(self.decode_ctx(Some(&format!("{service}.{method}")))))
  }

  pub async fn is_alive(&self) -> bool {
    !self.pool.disposed.load(Ordering::Acquire)
  }

  pub fn health(&self) -> WasmPluginHealth {
    if self.pool.disposed.load(Ordering::Acquire) {
      WasmPluginHealth::Disposed
    } else if self.pool.factory.aborted.load(Ordering::Acquire) {
      WasmPluginHealth::Aborted
    } else {
      WasmPluginHealth::Healthy
    }
  }

  pub fn pool_metrics(&self) -> WasmPoolMetrics {
    let max_instances = self.pool.max_instances;
    let available_permits = self.pool.permits.available_permits().min(max_instances);
    let active_instances = max_instances.saturating_sub(available_permits);
    let idle_instances = self.pool.lock_idle().len();
    WasmPoolMetrics { max_instances, available_permits, active_instances, idle_instances }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WasmPluginHealth {
  Healthy,
  Aborted,
  Disposed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmPoolMetrics {
  pub max_instances: usize,
  pub available_permits: usize,
  pub active_instances: usize,
  pub idle_instances: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmPluginMetricsSnapshot {
  pub dropped_events: u64,
  pub error_count: u64,
  pub invocation_count: u64,
  pub total_fuel_consumed: u64,
  pub last_fuel_consumed: u64,
  pub total_latency_us: u64,
  pub max_latency_us: u64,
  pub avg_latency_us: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmAllocatorMetricsSnapshot {
  pub core_instances: u64,
  pub component_instances: u64,
  pub memories: usize,
  pub tables: usize,
  pub stacks: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmLoaderMetricsSnapshot {
  pub cached_component_count: usize,
  pub compile_count: u64,
  pub in_flight_compiles: usize,
  pub disk_cache_hits: usize,
  pub disk_cache_misses: usize,
  pub ledger_len: usize,
  pub allocator: Option<WasmAllocatorMetricsSnapshot>,
}

fn reconcile_host_fuel(store: &mut Store<WasmStoreState>) {
  let host_fuel = store.data().host_fuel_charged();
  if host_fuel > 0
    && let Ok(rem) = store.get_fuel()
  {
    let _ = store.set_fuel(rem.saturating_sub(host_fuel));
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
  pub fn set(&self, h: WasmPluginHandle) {
    *write(&self.inner) = Some(h);
  }
  pub fn get(&self) -> Option<WasmPluginHandle> {
    read(&self.inner).clone()
  }
  pub fn clear(&self) {
    *write(&self.inner) = None;
  }
}

#[derive(Clone, Default)]
pub struct WasmPluginObserver {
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
  pub fn latest_handle(&self) -> Option<WasmPluginHandle> {
    lock(&self.latest_handle).clone()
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
  pub fn snapshot(&self) -> WasmPluginMetricsSnapshot {
    let dropped_events = self.dropped_events.load(Ordering::Acquire);
    let error_count = self.error_count.load(Ordering::Acquire);
    let invocation_count = self.invocation_count.load(Ordering::Acquire);
    let total_fuel_consumed = self.total_fuel_consumed.load(Ordering::Acquire);
    let last_fuel_consumed = self.last_fuel_consumed.load(Ordering::Acquire);
    let total_latency_us = self.total_latency_us.load(Ordering::Acquire);
    let max_latency_us = self.max_latency_us.load(Ordering::Acquire);
    let avg_latency_us = total_latency_us.checked_div(invocation_count).unwrap_or(0);
    WasmPluginMetricsSnapshot { dropped_events, error_count, invocation_count, total_fuel_consumed, last_fuel_consumed, total_latency_us, max_latency_us, avg_latency_us }
  }
  pub fn reset_metrics(&self) {
    self.dropped_events.swap(0, Ordering::AcqRel);
    self.error_count.swap(0, Ordering::AcqRel);
    self.invocation_count.swap(0, Ordering::AcqRel);
    self.total_fuel_consumed.swap(0, Ordering::AcqRel);
    self.last_fuel_consumed.swap(0, Ordering::AcqRel);
    self.total_latency_us.swap(0, Ordering::AcqRel);
    self.max_latency_us.swap(0, Ordering::AcqRel);
  }
  pub fn with_on_event_dropped<F: Fn(&str) + Send + Sync + 'static>(self, h: F) -> Self {
    self.set_on_event_dropped(h);
    self
  }
  pub fn set_on_event_dropped<F: Fn(&str) + Send + Sync + 'static>(&self, h: F) {
    *lock(&self.on_event_dropped) = Some(Arc::new(h));
  }
  pub fn with_on_error<F: Fn(&WasmHostError) + Send + Sync + 'static>(self, h: F) -> Self {
    self.set_on_error(h);
    self
  }
  pub fn set_on_error<F: Fn(&WasmHostError) + Send + Sync + 'static>(&self, h: F) {
    *lock(&self.on_error) = Some(Arc::new(h));
  }
  fn record_handle(&self, h: WasmPluginHandle) {
    *lock(&self.latest_handle) = Some(h);
  }
  pub(crate) fn record_dropped_event(&self, topic: &str) {
    self.dropped_events.fetch_add(1, Ordering::Release);
    if let Some(h) = lock(&self.on_event_dropped).clone() {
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
  fn record_error(&self, err: &WasmHostError) {
    self.error_count.fetch_add(1, Ordering::Release);
    if let Some(h) = lock(&self.on_error).clone() {
      h(err);
    }
  }
}

fn validate_wasm_file_path(path: &Path) -> Result<(), WasmHostError> {
  if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
    let lower = ext.to_ascii_lowercase();
    if FORBIDDEN_NATIVE_EXTENSIONS.contains(&lower.as_str()) {
      return Err(WasmHostError::NativeAddonForbidden { path: path.to_path_buf() });
    }
    if lower == "wasm" {
      return Ok(());
    }
  }
  Err(WasmHostError::InvalidArtifact { message: format!("expected a .wasm component file, got {}", path.display()) })
}

pub fn validate_wasm_component_header(path: Option<&Path>, bytes: &[u8]) -> Result<(), WasmHostError> {
  let label = path.map_or_else(|| "binary".to_owned(), |p| format!("file {}", p.display()));
  if !bytes.starts_with(WASM_MAGIC) {
    return Err(WasmHostError::InvalidArtifact { message: format!("{label} does not start with WebAssembly magic header") });
  }
  if bytes.len() < 8 {
    return Err(WasmHostError::InvalidArtifact { message: format!("{label} is truncated ({} bytes; expected at least 8-byte WebAssembly header)", bytes.len()) });
  }
  match &bytes[4..8] {
    WASM_COMPONENT_MODEL_VERSION => Ok(()),
    WASM_CORE_MODULE_VERSION => Err(WasmHostError::UnsupportedCoreModule { path: path.map(Path::to_path_buf) }),
    v => Err(WasmHostError::InvalidArtifact { message: format!("{label} has unsupported WebAssembly header version {v:02x?}; expected Component Model header {WASM_COMPONENT_MODEL_VERSION:02x?}") }),
  }
}

pub fn validate_fs_root(sub_root: &str) -> Result<String, WasmHostError> {
  let t = sub_root.trim();
  if t.is_empty() {
    return Err(WasmHostError::InvalidManifest("manifest fs_root cannot be empty".into()));
  }
  if t.contains("://") {
    return Err(WasmHostError::CapabilityDenied(format!("fs_root {sub_root:?} cannot specify a URL scheme; must be relative to workspace root")));
  }
  if t.starts_with('/') || t.starts_with('\\') {
    return Err(WasmHostError::CapabilityDenied(format!("fs_root {sub_root:?} cannot be an absolute path; must be relative to workspace root")));
  }
  if t.contains('\0') || t.split(['/', '\\']).any(|s| s == "..") || (t.len() >= 2 && t.as_bytes()[0].is_ascii_alphabetic() && t.as_bytes()[1] == b':') {
    return Err(WasmHostError::CapabilityDenied(format!("fs_root {sub_root:?} contains forbidden path traversal, prefix, or NUL byte")));
  }
  Ok(t.to_owned())
}

fn default_plugin_name_from_path(path: &Path) -> String {
  path.file_stem().and_then(|s| s.to_str()).unwrap_or("wasm-plugin").to_owned()
}

fn resolve_manifest_plugin_name(m: &WasmPluginManifest, path: Option<&Path>) -> String {
  if m.name.trim().is_empty() { path.map_or_else(|| "wasm-plugin".to_owned(), default_plugin_name_from_path) } else { m.name.clone() }
}

fn has_wasm_sig_suffix(path: &Path) -> bool {
  path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.to_ascii_lowercase().ends_with(".wasm.sig"))
}

fn is_symlink_io_error(err: &std::io::Error) -> bool {
  #[cfg(unix)]
  if err.raw_os_error() == Some(libc::ELOOP) {
    return true;
  }
  #[cfg(windows)]
  if err.kind() == std::io::ErrorKind::InvalidInput && err.to_string().contains("symlink") {
    return true;
  }
  let _ = err;
  false
}

fn normalize_confined_rel(rel: &Path, path: &Path, root: &Path, is_sig: bool) -> Result<PathBuf, WasmHostError> {
  let kind = if is_sig { "signature" } else { "module" };
  let mut out = PathBuf::new();
  for comp in rel.components() {
    match comp {
      std::path::Component::CurDir => {}
      std::path::Component::Normal(s) => out.push(s),
      std::path::Component::ParentDir | std::path::Component::RootDir | std::path::Component::Prefix(_) => {
        return Err(WasmHostError::CapabilityDenied(format!("wasm {kind} path {} escapes configured module root {}", path.display(), root.display())));
      }
    }
  }
  if out.as_os_str().is_empty() {
    return Err(WasmHostError::CapabilityDenied(format!("wasm {kind} path {} resolves to configured module root {}", path.display(), root.display())));
  }
  Ok(out)
}

fn record_wasm_ledger_event(ledger: &Mutex<IntegrityLedger>, kind: &str, plugin: &str, digest: Blake3Hash, signer: Option<Blake3Hash>) {
  let mut h = Blake3Hasher::new();
  h.update(WASM_LEDGER_PAYLOAD_DOMAIN).update_len_prefixed(kind.as_bytes()).update_len_prefixed(plugin.as_bytes()).update(digest.as_bytes());
  match signer {
    Some(k) => {
      h.update(&[1u8]).update(k.as_bytes());
    }
    None => {
      h.update(&[0u8]);
    }
  }
  lock(ledger).append(kind, h.finalize());
}

fn verified_custom_manifest_hash(digest: Blake3Hash, m: &WasmPluginManifest, sig: &WasmManifestSignature) -> Blake3Hash {
  let payload = manifest_signing_payload(&Blake3Hash::ZERO, &digest, m);
  let mut h = Blake3Hasher::new();
  h.update(b"cordis:wasm:custom-manifest-sig:v1\0").update(payload.as_bytes()).update_len_prefixed(sig.algorithm.as_bytes()).update_len_prefixed(&sig.public_key).update_len_prefixed(&sig.signature);
  h.finalize()
}

enum CustomVerifierInput<'a> {
  Bytes(&'a [u8]),
  PreVerified { hash: Option<Blake3Hash>, existing_signer: Option<Blake3Hash> },
}

fn report_delivery_error(ctx: &Context, err: &WasmHostError) {
  let report = FiberErrorReport { fiber: ctx.fiber().clone(), error: CoreError::custom(err.to_string()) };
  let events = ctx.components().events();
  if !events.has_hooks(ErrorEvent::NAME) {
    eprintln!("[cordis-package-wasm] unhandled event delivery error on fiber #{}: {err}", ctx.fiber().id());
  } else if let Err(le) = events.emit::<ErrorEvent>(&report) {
    eprintln!("[cordis-package-wasm] error listener failed while reporting fiber #{} error ({err}): {le}", ctx.fiber().id());
  }
}

fn classify_wasmtime_error(err: &wasmtime::Error, limits: &WasmResourceLimits, stage: WasmLifecycleStage) -> WasmTrapKind {
  if let Some(trap) = err.downcast_ref::<Trap>().copied().or_else(|| err.chain().find_map(|c| c.downcast_ref::<Trap>().copied())) {
    return match trap {
      Trap::OutOfFuel => WasmTrapKind::OutOfFuel {
        budget: match stage {
          WasmLifecycleStage::Instantiate | WasmLifecycleStage::Init => limits.effective_init_fuel(),
          WasmLifecycleStage::Dispose => limits.dispose_fuel,
          _ => limits.initial_fuel,
        },
      },
      Trap::Interrupt => WasmTrapKind::EpochInterrupted { deadline_ticks: limits.epoch_deadline },
      Trap::UnreachableCodeReached => WasmTrapKind::Unreachable,
      other => WasmTrapKind::Other { detail: other.to_string() },
    };
  }
  for cause in err.chain() {
    let msg = cause.to_string();
    if ["growing memory", "memory growth", "memory minimum size", "memory limit", "maximum memory size", "exceeds the maximum"].iter().any(|k| msg.contains(k)) {
      return WasmTrapKind::MemoryLimitExceeded { max_memory_bytes: limits.max_memory_bytes };
    }
  }
  WasmTrapKind::Other { detail: err.root_cause().to_string() }
}

fn contextualize_wasmtime_error(plugin: &str, stage: WasmLifecycleStage, event: Option<&str>, limits: &WasmResourceLimits, err: wasmtime::Error, stderr: Option<String>) -> WasmHostError {
  let mut ctx = WasmErrorContext::new(plugin, stage).with_trap(classify_wasmtime_error(&err, limits, stage));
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
}
struct EpochTickerRegistry {
  entries: HashMap<u64, EpochTickerEntry>,
  heap: BinaryHeap<Reverse<(Instant, u64)>>,
  next_id: u64,
  generation: u64,
}
struct SharedEpochTicker {
  registry: Mutex<EpochTickerRegistry>,
  notify: Condvar,
}
static SHARED_EPOCH_TICKER: OnceLock<Arc<SharedEpochTicker>> = OnceLock::new();

fn shared_epoch_ticker() -> &'static Arc<SharedEpochTicker> {
  SHARED_EPOCH_TICKER.get_or_init(|| {
    let state = Arc::new(SharedEpochTicker { registry: Mutex::new(EpochTickerRegistry { entries: HashMap::new(), heap: BinaryHeap::new(), next_id: 0, generation: 0 }), notify: Condvar::new() });
    let worker_state = Arc::clone(&state);
    let _ = std::thread::Builder::new().name("cordis-wasm-epoch-ticker".to_owned()).spawn(move || {
      let mut to_tick: Vec<(Engine, Arc<AtomicU64>)> = Vec::new();
      loop {
        let (gen_before, earliest) = {
          let mut guard = lock(&worker_state.registry);
          let now = Instant::now();
          while let Some(&Reverse((deadline, _))) = guard.heap.peek() {
            if deadline > now {
              break;
            }
            let Some(Reverse((_, id))) = guard.heap.pop() else {
              break;
            };
            let upgraded = guard.entries.get(&id).and_then(|entry| entry.engine.upgrade().map(|e| (e, Arc::clone(&entry.tick_epoch), entry.interval)));
            match upgraded {
              Some((engine, tick_epoch, interval)) => {
                to_tick.push((engine, tick_epoch));
                guard.heap.push(Reverse((now + interval, id)));
              }
              None => {
                guard.entries.remove(&id);
              }
            }
          }
          let earliest = guard.heap.peek().map(|&Reverse((deadline, _))| deadline);
          (guard.generation, earliest)
        };
        for (engine, tick_epoch) in to_tick.drain(..) {
          tick_epoch.fetch_add(1, Ordering::Release);
          engine.increment_epoch();
        }
        let guard = lock(&worker_state.registry);
        if guard.generation != gen_before {
          continue;
        }
        match earliest {
          None => drop(worker_state.notify.wait(guard)),
          Some(deadline) => {
            let now = Instant::now();
            if deadline > now {
              drop(worker_state.notify.wait_timeout(guard, deadline.saturating_duration_since(now)));
            }
          }
        }
      }
    });
    state
  })
}

fn register_epoch_ticker(engine: &Engine, tick_epoch: Arc<AtomicU64>, interval: Duration) {
  let interval = interval.max(Duration::from_millis(1));
  let ticker = shared_epoch_ticker();
  let mut guard = lock(&ticker.registry);
  let id = guard.next_id;
  guard.next_id = guard.next_id.wrapping_add(1);
  let next_tick = Instant::now() + interval;
  guard.entries.insert(id, EpochTickerEntry { engine: engine.weak(), tick_epoch, interval });
  guard.heap.push(Reverse((next_tick, id)));
  guard.generation = guard.generation.wrapping_add(1);
  ticker.notify.notify_one();
}

fn extract_config_bytes(raw: &Arc<dyn Any + Send + Sync>, max_bytes: usize) -> Result<Vec<u8>, CoreError> {
  let bytes = if let Some(cfg) = raw.downcast_ref::<WasmPluginConfig>() {
    cfg.as_bytes().to_vec()
  } else if let Some(raw_bytes) = raw.downcast_ref::<Vec<u8>>() {
    raw_bytes.clone()
  } else if raw.downcast_ref::<()>().is_some() {
    Vec::new()
  } else {
    return Err(CoreError::custom("WASM 1.0.0 plugin config must be WasmPluginConfig, Vec<u8>, or ()"));
  };
  if bytes.len() > max_bytes {
    return Err(CoreError::custom(format!("config payload size {} exceeds maximum allowed {max_bytes} bytes", bytes.len())));
  }
  Ok(bytes)
}

fn add_selective_wasi_to_linker_async(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  use wasmtime_wasi::cli::{WasiCli, WasiCliView};
  use wasmtime_wasi::p2::bindings::{cli, random};
  use wasmtime_wasi::random::{WasiRandom, WasiRandomView};
  wasmtime_wasi::p2::add_to_linker_proxy_interfaces_async(linker)?;
  random::insecure::add_to_linker::<WasmStoreState, WasiRandom>(linker, WasiRandomView::random)?;
  random::insecure_seed::add_to_linker::<WasmStoreState, WasiRandom>(linker, WasiRandomView::random)?;
  cli::environment::add_to_linker::<WasmStoreState, WasiCli>(linker, WasiCliView::cli)?;
  cli::exit::add_to_linker::<WasmStoreState, WasiCli>(linker, WasiCliView::cli)?;
  cli::terminal_input::add_to_linker::<WasmStoreState, WasiCli>(linker, WasiCliView::cli)?;
  cli::terminal_output::add_to_linker::<WasmStoreState, WasiCli>(linker, WasiCliView::cli)?;
  cli::terminal_stdin::add_to_linker::<WasmStoreState, WasiCli>(linker, WasiCliView::cli)?;
  cli::terminal_stdout::add_to_linker::<WasmStoreState, WasiCli>(linker, WasiCliView::cli)?;
  cli::terminal_stderr::add_to_linker::<WasmStoreState, WasiCli>(linker, WasiCliView::cli)?;
  Ok(())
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
      .ok_or_else(|| wasmtime::Error::msg("cannot determine default Wasmtime disk cache directory: HOME is not set"))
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
      .ok_or_else(|| wasmtime::Error::msg("cannot determine default Wasmtime disk cache directory: neither XDG_CACHE_HOME nor HOME is set"))
  }
  #[cfg(windows)]
  {
    std::env::var_os("LOCALAPPDATA")
      .filter(|v| !v.is_empty())
      .map(|l| PathBuf::from(l).join("wasmtime"))
      .ok_or_else(|| wasmtime::Error::msg("cannot determine default Wasmtime disk cache directory: LOCALAPPDATA is not set"))
  }
  #[cfg(not(any(unix, windows)))]
  {
    Err(wasmtime::Error::msg("cannot determine default Wasmtime disk cache directory on this platform"))
  }
}

fn prepare_disk_cache_dir(dir: &Path) -> wasmtime::Result<()> {
  let cap_dir = open_or_create_dir_nofollow(dir, Some(0o700)).map_err(|e| wasmtime::Error::msg(format!("failed to open Wasmtime disk cache directory {} safely: {e}", dir.display())))?;
  let meta = cap_dir.dir_metadata().map_err(|e| wasmtime::Error::msg(format!("failed to inspect Wasmtime disk cache directory {}: {e}", dir.display())))?;
  if !meta.is_dir() {
    return Err(wasmtime::Error::msg(format!("Wasmtime disk cache path is not a directory: {}", dir.display())));
  }
  #[cfg(unix)]
  {
    use cap_std::fs::MetadataExt;
    if meta.mode() & 0o022 != 0 {
      return Err(wasmtime::Error::msg(format!("refusing to use group- or world-writable Wasmtime disk cache directory {} (mode {:04o})", dir.display(), meta.mode() & 0o7777)));
    }
  }
  let probe_name = format!(".cordis-wasm-cache-probe-{}-{}", std::process::id(), NEXT_DISK_CACHE_PROBE_ID.fetch_add(1, Ordering::Relaxed));
  let mut opts = cap_std::fs::OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use cap_std::fs::OpenOptionsExt;
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
  }
  let file = cap_dir.open_with(&probe_name, &opts).map_err(|e| wasmtime::Error::msg(format!("Wasmtime disk cache directory {} is not writable: {e}", dir.display())))?;
  #[cfg(unix)]
  let own = {
    use cap_std::fs::MetadataExt;
    match file.metadata() {
      Ok(pm) if pm.uid() == meta.uid() => Ok(()),
      Ok(pm) => Err(wasmtime::Error::msg(format!("refusing to use Wasmtime disk cache directory {} owned by uid {} (expected uid {})", dir.display(), meta.uid(), pm.uid()))),
      Err(e) => Err(wasmtime::Error::msg(format!("failed to inspect Wasmtime disk cache probe file {}: {e}", dir.join(&probe_name).display()))),
    }
  };
  #[cfg(not(unix))]
  let own: wasmtime::Result<()> = Ok(());
  drop(file);
  let rm = cap_dir.remove_file(&probe_name);
  own?;
  rm.map_err(|e| wasmtime::Error::msg(format!("failed to remove Wasmtime disk cache probe file {}: {e}", dir.join(&probe_name).display())))
}

fn init_disk_cache(cfg: &WasmDiskCacheConfig, log_sink: Option<&WasmLogSink>) -> Result<(Option<Cache>, Option<PendingDiskCacheWarning>), WasmHostError> {
  if !cfg.enabled {
    return Ok((None, None));
  }
  let resolved = resolve_disk_cache_dir(cfg.directory.as_deref());
  let reported = resolved.as_ref().ok().cloned().or_else(|| cfg.directory.clone());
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
      if let Some(sink) = log_sink {
        sink("wasm.disk_cache", WasmLogLevel::Warn, &format!("failed to initialize Wasmtime persistent disk cache; falling back to memory-only caching: {msg}"));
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

fn build_engine_components(limits: &WasmResourceLimits, log_sink: Option<&WasmLogSink>) -> Result<BuiltEngineComponents, WasmHostError> {
  limits.validate()?;
  let mut cfg = Config::new();
  cfg
    .wasm_component_model(true)
    .consume_fuel(true)
    .epoch_interruption(true)
    .max_wasm_stack(limits.max_wasm_stack_bytes)
    .async_stack_size(limits.max_wasm_stack_bytes.saturating_add(1024 * 1024).max(2 * 1024 * 1024));
  let (disk_cache, pending_disk_cache_warning) = match limits.disk_cache.as_ref() {
    Some(c) => init_disk_cache(c, log_sink)?,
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
  bindings::Plugin::add_to_linker::<_, wasmtime::component::HasSelf<_>>(&mut linker, |s| s)?;
  let tick_epoch = Arc::new(AtomicU64::new(0));
  if let Some(interval) = limits.epoch_tick_interval {
    register_epoch_ticker(&engine, Arc::clone(&tick_epoch), interval);
  }
  Ok(BuiltEngineComponents { engine, linker: Arc::new(linker), tick_epoch, disk_cache, pending_disk_cache_warning })
}

fn instantiate_plugin_pre(linker: &Linker<WasmStoreState>, component: &WasmComponent) -> Result<PluginPre, wasmtime::Error> {
  if component.get_export_index(None, "cordis:plugin/guest@1.0.0").is_none() {
    return Err(wasmtime::Error::msg("ABI mismatch: component must export `cordis:plugin/guest@1.0.0`"));
  }
  let instance_pre = linker.instantiate_pre(component).map_err(|err| wasmtime::Error::msg(format!("ABI mismatch: cordis:plugin@1.0.0 component failed to link against 1.0.0 host imports: {err}")))?;
  bindings::PluginPre::new(instance_pre)
}

struct LivePluginInstance {
  store: Store<WasmStoreState>,
  bindings: bindings::Plugin,
  limits: WasmResourceLimits,
  tick_epoch: Arc<AtomicU64>,
  deadline_tick: Arc<AtomicU64>,
  disposed: bool,
}

impl LivePluginInstance {
  fn arm_epoch_deadline(&mut self) {
    arm_store_epoch_deadline(&mut self.store, &self.tick_epoch, &self.deadline_tick, self.limits.epoch_deadline);
  }
}

fn arm_store_epoch_deadline(store: &mut Store<WasmStoreState>, tick_epoch: &AtomicU64, deadline_tick: &AtomicU64, budget: Option<u64>) {
  deadline_tick.store(budget.map_or(u64::MAX, |t| tick_epoch.load(Ordering::Acquire).saturating_add(t)), Ordering::Release);
  store.set_epoch_deadline(1);
}

fn configure_store(
  engine: &Engine, state: WasmStoreState, plugin: &str, limits: &WasmResourceLimits, tick_epoch: &Arc<AtomicU64>, aborted: Option<&Arc<AtomicBool>>,
) -> Result<(Store<WasmStoreState>, Arc<AtomicU64>), WasmHostError> {
  let mut store = Store::new(engine, state);
  store.limiter(|s| &mut s.limits);
  let map_inst = |e| contextualize_wasmtime_error(plugin, WasmLifecycleStage::Instantiate, None, limits, e, None);
  store.set_fuel(limits.effective_init_fuel().unwrap_or(u64::MAX)).map_err(map_inst)?;
  let yield_iv = match limits.fuel_async_yield_interval {
    Some(0) => Some(1),
    Some(i) => Some(i),
    None if limits.epoch_tick_interval.is_none() => Some(DEFAULT_FUEL_ASYNC_YIELD_INTERVAL),
    None => None,
  };
  store.fuel_async_yield_interval(yield_iv).map_err(map_inst)?;
  let deadline_tick = Arc::new(AtomicU64::new(u64::MAX));
  let (tick_cb, dead_cb, abort_cb) = (Arc::clone(tick_epoch), Arc::clone(&deadline_tick), aborted.cloned());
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
  arm_store_epoch_deadline(&mut store, tick_epoch, &deadline_tick, limits.epoch_deadline);
  Ok((store, deadline_tick))
}

struct InstanceFactory {
  engine: Engine,
  plugin_pre: Arc<PluginPre>,
  plugin_name: Arc<str>,
  ctx: Context,
  inject: Inject,
  limits: WasmResourceLimits,
  wasi_policy: WasmWasiPolicy,
  fs_root: Option<String>,
  log_sink: Option<WasmLogSink>,
  capabilities: WasmCapabilitySet,
  capability_source: CapabilitySource,
  event_tx: mpsc::Sender<SharedWasmEvent>,
  observer: Option<WasmPluginObserver>,
  handle_slot: WasmPluginHandleSlot,
  resources: Arc<PluginResourceRegistry>,
  tick_epoch: Arc<AtomicU64>,
  aborted: Arc<AtomicBool>,
  config_bytes: Arc<[u8]>,
}

fn validate_manifest_config_bytes(schema: &WasmConfigSchema, plugin_name: &str, config_bytes: &[u8]) -> Result<(), WasmHostError> {
  if config_bytes.is_empty() {
    schema.validate_config_value(plugin_name, None)
  } else if let Ok(val) = decode_postcard::<ConfigValue>(config_bytes) {
    schema.validate_config_value(plugin_name, Some(&val))
  } else if let Ok(entries) = decode_postcard::<Vec<WasmConfigEntry>>(config_bytes) {
    schema.validate_config_entries(plugin_name, &entries)
  } else {
    Err(
      WasmHostError::InvalidManifest(format!("wasm plugin `{plugin_name}`: config payload could not be decoded as ConfigValue or Vec<WasmConfigEntry> for config_schema validation"))
        .with_context(WasmErrorContext::new(plugin_name, WasmLifecycleStage::Init)),
    )
  }
}

impl InstanceFactory {
  async fn instantiate_and_apply(&self) -> Result<LivePluginInstance, WasmHostError> {
    let state = WasmStoreState::new_with_capabilities(
      Arc::clone(&self.plugin_name),
      self.ctx.clone(),
      self.inject.clone(),
      &self.limits,
      &self.wasi_policy,
      self.fs_root.clone(),
      &self.capabilities,
      self.capability_source,
      self.event_tx.clone(),
      self.observer.clone(),
      Some(self.handle_slot.clone()),
      Arc::clone(&self.resources),
      self.log_sink.clone(),
    );
    let (mut store, deadline_tick) = configure_store(&self.engine, state, &self.plugin_name, &self.limits, &self.tick_epoch, Some(&self.aborted))?;
    let bindings = match run_with_timeout(self.limits.max_call_duration, self.plugin_pre.instantiate_async(&mut store)).await {
      Ok(Ok(bindings)) => bindings,
      Ok(Err(e)) => {
        let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
        return Err(contextualize_wasmtime_error(&self.plugin_name, WasmLifecycleStage::Instantiate, None, &self.limits, e, ex));
      }
      Err(timeout) => {
        drop(store);
        return Err(WasmHostError::CallTimedOut { timeout }.with_context(WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Instantiate).with_trap(WasmTrapKind::CallTimedOut { timeout })));
      }
    };
    store.data_mut().reset_host_call_budget(self.limits.effective_init_fuel());
    let apply_outcome =
      run_with_timeout(self.limits.max_call_duration, with_active_plugin_fiber(self.resources.fiber_id(), bindings.cordis_plugin_guest().call_apply(&mut store, &self.config_bytes))).await;
    match apply_outcome {
      Ok(Ok(Ok(()))) => {
        reconcile_host_fuel(&mut store);
        store.data_mut().flush_stdio();
      }
      Ok(Ok(Err(msg))) => {
        store.data_mut().flush_stdio();
        return Err(WasmHostError::GuestError(msg).with_context(WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Init)));
      }
      Ok(Err(e)) => {
        let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
        return Err(contextualize_wasmtime_error(&self.plugin_name, WasmLifecycleStage::Init, None, &self.limits, e, ex));
      }
      Err(timeout) => {
        drop(store);
        return Err(WasmHostError::CallTimedOut { timeout }.with_context(WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Init).with_trap(WasmTrapKind::CallTimedOut { timeout })));
      }
    }
    Ok(LivePluginInstance { store, bindings, limits: self.limits.clone(), tick_epoch: Arc::clone(&self.tick_epoch), deadline_tick, disposed: false })
  }
}

struct InstancePool {
  max_instances: usize,
  permits: Arc<Semaphore>,
  idle: Mutex<Vec<LivePluginInstance>>,
  disposed: AtomicBool,
  dispose_tx: watch::Sender<bool>,
  resources: Arc<PluginResourceRegistry>,
  factory: InstanceFactory,
}

impl InstancePool {
  fn lock_idle(&self) -> MutexGuard<'_, Vec<LivePluginInstance>> {
    lock(&self.idle)
  }
}

fn handle_delivery_err(alive: bool, obs: &Option<WasmPluginObserver>, ctx: &Context, err: &WasmHostError) -> bool {
  if !alive {
    return false;
  }
  if let Some(o) = obs {
    o.record_error(err);
  }
  report_delivery_error(ctx, err);
  true
}

fn handle_pooled_delivery_result(plugin_name: &str, alive: bool, obs: &Option<WasmPluginObserver>, ctx: &Context, res: Result<Result<(), WasmHostError>, tokio::task::JoinError>) -> bool {
  match res {
    Ok(Ok(())) => true,
    Ok(Err(err)) => handle_delivery_err(alive, obs, ctx, &err),
    Err(join_err) => {
      if !alive && join_err.is_cancelled() {
        return false;
      }
      let err = WasmHostError::TaskJoin(join_err.to_string()).with_context(WasmErrorContext::new(plugin_name, WasmLifecycleStage::Event));
      let _ = handle_delivery_err(alive || join_err.is_panic(), obs, ctx, &err);
      alive
    }
  }
}

struct PreparedWasmMeta {
  name: String,
  digest: Blake3Hash,
  sha256: Option<[u8; 32]>,
  signer: Option<Blake3Hash>,
  verified_custom_manifest: Option<Blake3Hash>,
}

impl PreparedWasmMeta {
  fn into_compiled(self, bytes: Vec<u8>, plugin_pre: Arc<PluginPre>) -> CompiledWasmPlugin {
    CompiledWasmPlugin {
      name: self.name,
      digest: self.digest,
      sha256: LazySha256::new(self.sha256, bytes),
      signer_key_id: self.signer,
      verified_custom_manifest: self.verified_custom_manifest,
      plugin_pre,
    }
  }
}

struct PreparedWasmModule {
  bytes: Vec<u8>,
  meta: PreparedWasmMeta,
}

fn compile_component_pre(engine: &Engine, linker: &Linker<WasmStoreState>, bytes: &[u8]) -> wasmtime::Result<PluginPre> {
  let comp = WasmComponent::new(engine, bytes)?;
  instantiate_plugin_pre(linker, &comp)
}

fn clamp_wasi_with_limits(policy: &WasmWasiPolicy, ceiling: &WasmWasiPolicy, l: &WasmResourceLimits) -> WasmWasiPolicy {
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

struct ModuleRootAnchor {
  canonical_root: PathBuf,
  dir: CapDir,
}

enum ResolvedModuleTarget<'a> {
  Confined { anchor: &'a ModuleRootAnchor, rel: PathBuf, display: PathBuf },
  Unconfined(PathBuf),
}

impl ResolvedModuleTarget<'_> {
  fn display_path(&self) -> &Path {
    match self {
      Self::Confined { display, .. } => display,
      Self::Unconfined(p) => p,
    }
  }
}

#[derive(Clone)]
pub struct WasmPluginLoader {
  engine: Engine,
  linker: Arc<Linker<WasmStoreState>>,
  limits: WasmResourceLimits,
  wasi_policy: WasmWasiPolicy,
  fs_root: Option<String>,
  log_sink: Option<WasmLogSink>,
  module_root: Option<PathBuf>,
  module_root_anchor: Arc<OnceLock<ModuleRootAnchor>>,
  capabilities: WasmCapabilitySet,
  signature_verifier: Option<WasmSignatureVerifier>,
  trust_policy: WasmTrustPolicy,
  trust_store: Arc<WasmTrustStore>,
  ledger: Arc<Mutex<IntegrityLedger>>,
  component_cache: Arc<Mutex<LruCache<Blake3Hash, Arc<PluginPre>>>>,
  in_flight: InFlightCompileMap,
  tick_epoch: Arc<AtomicU64>,
  compile_count: Arc<AtomicU64>,
  disk_cache: Option<Cache>,
  pending_disk_cache_warning: Arc<Mutex<Option<PendingDiskCacheWarning>>>,
}

impl WasmPluginLoader {
  pub fn new(limits: WasmResourceLimits) -> Result<Self, WasmHostError> {
    Self::build_with_log_sink(limits, None)
  }
  pub fn with_defaults() -> Result<Self, WasmHostError> {
    Self::new(WasmResourceLimits::default())
  }
  pub fn with_profile(profile: WasmResourceProfile) -> Result<Self, WasmHostError> {
    Self::new(WasmResourceLimits::from_profile(profile))
  }

  fn build_with_log_sink(limits: WasmResourceLimits, log_sink: Option<WasmLogSink>) -> Result<Self, WasmHostError> {
    let built = build_engine_components(&limits, log_sink.as_ref())?;
    let dw = WasmWasiPolicy::bounded_logger();
    let wasi_policy = clamp_wasi_with_limits(&dw, &dw, &limits);
    let cap = limits.max_cached_components;
    Ok(Self {
      engine: built.engine,
      linker: built.linker,
      limits,
      wasi_policy,
      fs_root: None,
      log_sink,
      module_root: None,
      module_root_anchor: Arc::new(OnceLock::new()),
      capabilities: WasmCapabilitySet::deny_all(),
      signature_verifier: None,
      trust_policy: WasmTrustPolicy::Strict,
      trust_store: Arc::new(WasmTrustStore::new()),
      ledger: Arc::new(Mutex::new(IntegrityLedger::new())),
      component_cache: Arc::new(Mutex::new(LruCache::with_capacity(cap))),
      in_flight: Arc::new(Mutex::new(HashMap::new())),
      tick_epoch: built.tick_epoch,
      compile_count: Arc::new(AtomicU64::new(0)),
      disk_cache: built.disk_cache,
      pending_disk_cache_warning: Arc::new(Mutex::new(built.pending_disk_cache_warning)),
    })
  }

  fn rebuild_engine(&mut self) -> Result<(), WasmHostError> {
    let built = build_engine_components(&self.limits, self.log_sink.as_ref())?;
    self.engine = built.engine;
    self.linker = built.linker;
    self.tick_epoch = built.tick_epoch;
    self.disk_cache = built.disk_cache;
    self.component_cache = Arc::new(Mutex::new(LruCache::with_capacity(self.limits.max_cached_components)));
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
    let _ = s.insert(pk);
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
  pub fn tick_epoch_weak(&self) -> std::sync::Weak<AtomicU64> {
    Arc::downgrade(&self.tick_epoch)
  }
  #[doc(hidden)]
  pub fn in_flight_len(&self) -> usize {
    self.lock_in_flight().len()
  }

  pub fn ledger_snapshot(&self) -> IntegrityLedger {
    lock(&self.ledger).clone()
  }
  pub fn ledger_len(&self) -> usize {
    lock(&self.ledger).len()
  }
  pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
    lock(&self.ledger).verify()
  }
  fn record_ledger_event(&self, kind: &str, name: &str, digest: Blake3Hash, signer: Option<Blake3Hash>) {
    record_wasm_ledger_event(&self.ledger, kind, name, digest, signer);
  }

  pub fn with_fs_root(mut self, root: impl Into<String>) -> Result<Self, WasmHostError> {
    self.fs_root = Some(validate_fs_root(&root.into())?);
    Ok(self)
  }
  pub fn fs_root(&self) -> Option<&str> {
    self.fs_root.as_deref()
  }

  pub fn with_log_sink(mut self, sink: WasmLogSink) -> Self {
    if let Some((_dir, msg)) = lock(&self.pending_disk_cache_warning).take() {
      sink("wasm.disk_cache", WasmLogLevel::Warn, &format!("failed to initialize Wasmtime persistent disk cache; falling back to memory-only caching: {msg}"));
    }
    self.log_sink = Some(sink);
    self
  }
  pub fn log_sink(&self) -> Option<&WasmLogSink> {
    self.log_sink.as_ref()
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
    self.module_root_anchor = Arc::new(OnceLock::new());
    self
  }
  pub fn module_root(&self) -> Option<&Path> {
    self.module_root.as_deref()
  }

  pub fn with_allowed_outbound_hosts<I: IntoIterator<Item = S>, S: AsRef<str>>(mut self, h: I) -> Result<Self, WasmHostError> {
    self.capabilities = self.capabilities.with_allowed_outbound_hosts(h)?;
    Ok(self)
  }
  pub fn capabilities(&self) -> &WasmCapabilitySet {
    &self.capabilities
  }
  pub fn with_signature_verifier(mut self, v: WasmSignatureVerifier) -> Self {
    self.signature_verifier = Some(v);
    self
  }
}

macro_rules! loader_cap_builders {
  ($($fn:ident),+ $(,)?) => {
    impl WasmPluginLoader {
      $(
        pub fn $fn<I: IntoIterator<Item = S>, S: Into<String>>(mut self, items: I) -> Self {
          self.capabilities = self.capabilities.$fn(items);
          self
        }
      )+
    }
  };
}
loader_cap_builders!(with_allowed_events, with_allowed_env, with_allowed_kv_stores, with_allowed_variables, with_allowed_provides);

impl WasmPluginLoader {
  pub fn resolve_manifest_limits(&self, m: &WasmPluginManifest) -> Result<WasmResourceLimits, WasmHostError> {
    self.limits.apply_manifest_profile_and_limits(m.profile, m.limits.as_ref())
  }
  pub fn resolve_manifest_wasi_policy(&self, m: &WasmPluginManifest) -> Result<WasmWasiPolicy, WasmHostError> {
    let l = self.resolve_manifest_limits(m)?;
    self.resolve_manifest_wasi_policy_with_limits(m, &l)
  }
  fn resolve_manifest_wasi_policy_with_limits(&self, m: &WasmPluginManifest, l: &WasmResourceLimits) -> Result<WasmWasiPolicy, WasmHostError> {
    let req = match &m.wasi {
      Some(p) => {
        p.validate()?;
        p
      }
      None => &self.wasi_policy,
    };
    Ok(clamp_wasi_with_limits(req, &self.wasi_policy, l))
  }
  pub fn resolve_manifest_fs_root(&self, m: &WasmPluginManifest) -> Result<Option<String>, WasmHostError> {
    let manifest_root = m.fs_root.as_deref().map(validate_fs_root).transpose()?;
    let Some(loader_root) = self.fs_root.as_deref() else {
      return Ok(None);
    };
    let Some(manifest_root) = manifest_root else {
      return Ok(Some(loader_root.to_owned()));
    };
    fn norm(p: &str) -> Vec<&str> {
      p.split(['/', '\\']).filter(|s| !s.is_empty() && *s != ".").collect()
    }
    let (a, b) = (norm(loader_root), norm(&manifest_root));
    let narrower = if b.starts_with(&a) {
      &b
    } else if a.starts_with(&b) {
      &a
    } else {
      return Ok(None);
    };
    Ok(Some(if narrower.is_empty() { ".".to_owned() } else { narrower.join("/") }))
  }

  pub fn cached_component_count(&self) -> usize {
    self.lock_cache().len()
  }
  pub fn metrics_snapshot(&self) -> WasmLoaderMetricsSnapshot {
    let allocator = self.engine.pooling_allocator_metrics().map(|m| WasmAllocatorMetricsSnapshot {
      core_instances: m.core_instances(),
      component_instances: m.component_instances(),
      memories: m.memories(),
      tables: m.tables(),
      stacks: m.stacks(),
    });
    WasmLoaderMetricsSnapshot {
      cached_component_count: self.cached_component_count(),
      compile_count: self.compile_count(),
      in_flight_compiles: self.in_flight_len(),
      disk_cache_hits: self.disk_cache_hits(),
      disk_cache_misses: self.disk_cache_misses(),
      ledger_len: self.ledger_len(),
      allocator,
    }
  }
  pub fn evict_cached_component(&self, bytes: &[u8]) -> bool {
    self.lock_cache().remove(&blake3_hash(bytes)).is_some()
  }
  pub fn clear_component_cache(&self) {
    self.lock_cache().clear();
  }
  fn lock_cache(&self) -> MutexGuard<'_, LruCache<Blake3Hash, Arc<PluginPre>>> {
    lock(&self.component_cache)
  }
  fn lock_in_flight(&self) -> MutexGuard<'_, HashMap<Blake3Hash, InFlightCompileSender>> {
    lock(&self.in_flight)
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

  fn verified_custom_manifest(&self, digest: Blake3Hash, m: &WasmPluginManifest) -> Option<Blake3Hash> {
    self.signature_verifier.as_ref().and(m.signature.as_ref()).map(|sig| verified_custom_manifest_hash(digest, m, sig))
  }

  fn verify_manifest_integrity(
    &self, manifest: &WasmPluginManifest, plugin_name: &str, custom_input: CustomVerifierInput<'_>, digest: Blake3Hash, get_sha256: impl FnOnce() -> [u8; 32],
  ) -> Result<(VerifiedWasmArtifact, Option<[u8; 32]>), WasmHostError> {
    manifest.validate()?;
    let reject = || self.record_ledger_event("wasm.rejected", plugin_name, digest, None);
    if let Some(ref hex) = manifest.expected_blake3 {
      let expected = parse_blake3_hex(hex)?;
      if digest != expected {
        reject();
        return Err(WasmHostError::DigestMismatch { expected, actual: digest });
      }
    }
    let verified_sha256 = if let Some(ref hex) = manifest.expected_sha256 {
      let expected = parse_sha256_hex(hex)?;
      let actual = get_sha256();
      if !constant_time_eq_32(&actual, &expected) {
        reject();
        return Err(WasmHostError::IntegrityMismatch {
          plugin_name: plugin_name.to_owned(),
          reason: format!("sha256 mismatch: expected {}, got {}", format_sha256_hex(&expected), format_sha256_hex(&actual)),
        });
      }
      Some(actual)
    } else {
      None
    };
    let mut signer_key_id = match custom_input {
      CustomVerifierInput::Bytes(_) => None,
      CustomVerifierInput::PreVerified { existing_signer, .. } => existing_signer,
    };
    if let Some(ref sig) = manifest.signature {
      match (self.signature_verifier.as_ref(), custom_input) {
        (Some(v), CustomVerifierInput::Bytes(wasm_bytes)) => {
          v(wasm_bytes, manifest, sig).map_err(|reason| {
            reject();
            WasmHostError::IntegrityMismatch { plugin_name: plugin_name.to_owned(), reason }
          })?;
          signer_key_id = MlDsa65PublicKey::try_from_slice(&sig.public_key).ok().map(|pk| pk.key_id());
        }
        (Some(_), CustomVerifierInput::PreVerified { hash, .. }) if hash == Some(verified_custom_manifest_hash(digest, manifest, sig)) => {}
        _ if sig.algorithm.eq_ignore_ascii_case("ml-dsa-65") => {
          signer_key_id = Some(verify_manifest_ml_dsa_65_signature_with_digest(digest, manifest, sig, Some(self.trust_store.as_ref())).map_err(|reason| {
            reject();
            WasmHostError::IntegrityMismatch { plugin_name: plugin_name.to_owned(), reason }
          })?);
        }
        _ => {
          reject();
          return Err(WasmHostError::IntegrityMismatch {
            plugin_name: plugin_name.to_owned(),
            reason: format!("manifest requires {} signature verification but no signature verifier is configured", sig.algorithm),
          });
        }
      }
    }
    Ok((VerifiedWasmArtifact { digest, signer_key_id }, verified_sha256))
  }

  fn module_root_anchor_sync(&self) -> Result<Option<&ModuleRootAnchor>, WasmHostError> {
    let Some(ref root) = self.module_root else {
      return Ok(None);
    };
    if let Some(anchor) = self.module_root_anchor.get() {
      return Ok(Some(anchor));
    }
    let canonical_root = std::fs::canonicalize(root).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to canonicalize wasm module root {}: {e}", root.display())))?;
    let dir = CapDir::open_ambient_dir(&canonical_root, ambient_authority()).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to open wasm module root {}: {e}", root.display())))?;
    Ok(Some(self.module_root_anchor.get_or_init(|| ModuleRootAnchor { canonical_root, dir })))
  }

  fn resolve_confined_path_sync(&self, path: &Path, is_sig: bool) -> Result<ResolvedModuleTarget<'_>, WasmHostError> {
    if is_sig {
      if !has_wasm_sig_suffix(path) {
        return Err(WasmHostError::CapabilityDenied(format!("wasm signature path {} lacks required .wasm.sig suffix", path.display())));
      }
    } else {
      validate_wasm_file_path(path)?;
    }
    let Some(anchor) = self.module_root_anchor_sync()? else {
      return Ok(ResolvedModuleTarget::Unconfined(path.to_path_buf()));
    };
    let raw_rel = if !path.is_absolute() {
      path
    } else if let Ok(r) = path.strip_prefix(&anchor.canonical_root) {
      r
    } else if let Some(raw_root) = self.module_root.as_deref()
      && let Ok(r) = path.strip_prefix(raw_root)
    {
      r
    } else {
      let matched = path.ancestors().skip(1).find_map(|anc| if std::fs::canonicalize(anc).ok().as_deref() == Some(anchor.canonical_root.as_path()) { path.strip_prefix(anc).ok() } else { None });
      let Some(r) = matched else {
        let kind = if is_sig { "signature" } else { "module" };
        return Err(WasmHostError::CapabilityDenied(format!("wasm {kind} path {} escapes configured module root {}", path.display(), anchor.canonical_root.display())));
      };
      r
    };
    let rel = normalize_confined_rel(raw_rel, path, &anchor.canonical_root, is_sig)?;
    let display = anchor.canonical_root.join(&rel);
    Ok(ResolvedModuleTarget::Confined { anchor, rel, display })
  }

  fn read_resolved_file_bounded(&self, target: &ResolvedModuleTarget<'_>, max_bytes: usize, is_sig: bool) -> Result<Vec<u8>, WasmHostError> {
    match target {
      ResolvedModuleTarget::Unconfined(path) => read_regular_file_bounded_io(path, max_bytes).map_err(|err| match err {
        WasmHostError::Io { path, source } if is_sig && source.kind() == std::io::ErrorKind::NotFound => WasmHostError::MissingSignature { path },
        other => other,
      }),
      ResolvedModuleTarget::Confined { anchor, rel, display } => read_regular_file_relative_bounded_io(&anchor.dir, rel, display, max_bytes).map_err(|err| match err {
        WasmHostError::Io { path, source } if source.kind() == std::io::ErrorKind::NotFound => {
          if is_sig {
            WasmHostError::MissingSignature { path }
          } else {
            WasmHostError::CapabilityDenied(format!("failed to open wasm module path {} within module root {}: {source}", path.display(), anchor.canonical_root.display()))
          }
        }
        WasmHostError::Io { path, source } if is_symlink_io_error(&source) => {
          if !is_sig
            && let Ok(link_target) = anchor.dir.read_link_contents(rel)
            && let Err(e @ WasmHostError::NativeAddonForbidden { .. }) = validate_wasm_file_path(&link_target)
          {
            return e;
          }
          let kind = if is_sig { "signature" } else { "module" };
          WasmHostError::CapabilityDenied(format!("symlink rejected for wasm {kind} path {} within module root {}: {source}", path.display(), anchor.canonical_root.display()))
        }
        other => other,
      }),
    }
  }

  fn check_wasm_bytes_len(&self, name: &str, bytes: &[u8]) -> Result<(), WasmHostError> {
    if bytes.len() > self.limits.max_wasm_module_bytes {
      return Err(WasmHostError::PayloadTooLarge { actual_bytes: bytes.len(), max_bytes: self.limits.max_wasm_module_bytes }.with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile)));
    }
    Ok(())
  }

  fn verify_envelope_sync(&self, name: &str, digest: Blake3Hash, env: &WasmSignatureEnvelope) -> Result<VerifiedWasmArtifact, WasmHostError> {
    self.trust_store.verify_envelope_with_digest(digest, env, Some(name)).inspect_err(|_| self.record_ledger_event("wasm.rejected", name, digest, Some(env.key_id)))
  }

  fn load_sidecar_envelope_sync(&self, path: &Path, name: &str, bytes: &[u8], digest: Option<Blake3Hash>) -> Result<WasmSignatureEnvelope, WasmHostError> {
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(path);
    let reject = || self.record_ledger_event("wasm.rejected", name, digest.unwrap_or_else(|| blake3_hash(bytes)), None);
    let confined = self.resolve_confined_path_sync(&sig_path, true).inspect_err(|_| reject())?;
    let sig_bytes = self.read_resolved_file_bounded(&confined, self.limits.max_signature_bytes, true).inspect_err(|_| reject())?;
    WasmSignatureEnvelope::from_postcard(&sig_bytes).inspect_err(|_| reject())
  }

  fn prepare_unsigned_bytes(&self, name: String, bytes: &[u8]) -> Result<PreparedWasmMeta, WasmHostError> {
    self.check_wasm_bytes_len(&name, bytes)?;
    let digest = blake3_hash(bytes);
    if self.trust_policy == WasmTrustPolicy::Strict {
      self.record_ledger_event("wasm.rejected", &name, digest, None);
      return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
    }
    Ok(PreparedWasmMeta { name, digest, sha256: None, signer: None, verified_custom_manifest: None })
  }

  fn prepare_signed_bytes(&self, name: String, bytes: &[u8], env: &WasmSignatureEnvelope) -> Result<PreparedWasmMeta, WasmHostError> {
    self.check_wasm_bytes_len(&name, bytes)?;
    let digest = blake3_hash(bytes);
    let v = self.verify_envelope_sync(&name, digest, env)?;
    Ok(PreparedWasmMeta { name, digest: v.digest, sha256: None, signer: v.signer_key_id, verified_custom_manifest: None })
  }

  fn prepare_manifest_bytes_core(&self, m: &WasmPluginManifest, bytes: &[u8]) -> Result<PreparedWasmMeta, WasmHostError> {
    let name = resolve_manifest_plugin_name(m, None);
    self.check_wasm_bytes_len(&name, bytes)?;
    let (v, sha256) = self.verify_manifest_integrity(m, &m.name, CustomVerifierInput::Bytes(bytes), blake3_hash(bytes), || sha256_bytes(bytes))?;
    if self.trust_policy == WasmTrustPolicy::Strict && m.signature.is_none() {
      self.record_ledger_event("wasm.rejected", &name, v.digest, None);
      return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
    }
    let verified_custom_manifest = self.verified_custom_manifest(v.digest, m);
    Ok(PreparedWasmMeta { name, digest: v.digest, sha256, signer: v.signer_key_id, verified_custom_manifest })
  }

  fn read_verified_wasm_file(&self, path: &Path) -> Result<(PathBuf, Vec<u8>, Blake3Hash), WasmHostError> {
    let resolved = self.resolve_confined_path_sync(path, false)?;
    let bytes = self.read_resolved_file_bounded(&resolved, self.limits.max_wasm_module_bytes, false)?;
    let display = resolved.display_path().to_path_buf();
    validate_wasm_component_header(Some(&display), &bytes)?;
    let digest = blake3_hash(&bytes);
    Ok((display, bytes, digest))
  }

  fn prepare_file(&self, path: &Path) -> Result<PreparedWasmModule, WasmHostError> {
    let (path, bytes, digest) = self.read_verified_wasm_file(path)?;
    let name = default_plugin_name_from_path(&path);
    let signer = if self.trust_policy == WasmTrustPolicy::Strict {
      let env = self.load_sidecar_envelope_sync(&path, &name, &bytes, Some(digest))?;
      self.verify_envelope_sync(&name, digest, &env)?.signer_key_id
    } else {
      None
    };
    Ok(PreparedWasmModule { bytes, meta: PreparedWasmMeta { name, digest, sha256: None, signer, verified_custom_manifest: None } })
  }

  fn prepare_file_with_manifest(&self, path: &Path, m: &WasmPluginManifest, skip_if_digest: Option<Blake3Hash>) -> Result<Option<PreparedWasmModule>, WasmHostError> {
    let (path, bytes, digest) = self.read_verified_wasm_file(path)?;
    let (v, sha256) = self.verify_manifest_integrity(m, &m.name, CustomVerifierInput::Bytes(&bytes), digest, || sha256_bytes(&bytes))?;
    let name = resolve_manifest_plugin_name(m, Some(&path));
    let signer = if self.trust_policy == WasmTrustPolicy::Strict && m.signature.is_none() {
      if m.has_policy_overrides() {
        self.record_ledger_event("wasm.rejected", &name, digest, None);
        return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
      }
      let env = self.load_sidecar_envelope_sync(&path, &name, &bytes, Some(digest))?;
      self.verify_envelope_sync(&name, digest, &env)?.signer_key_id
    } else {
      v.signer_key_id
    };
    if skip_if_digest.is_some_and(|d| d != Blake3Hash::ZERO && d == digest) {
      return Ok(None);
    }
    let verified_custom_manifest = self.verified_custom_manifest(v.digest, m);
    Ok(Some(PreparedWasmModule { bytes, meta: PreparedWasmMeta { name, digest: v.digest, sha256, signer, verified_custom_manifest } }))
  }

  async fn compile_verified_bytes_async_inner(&self, prepared: PreparedWasmModule) -> Result<CompiledWasmPlugin, WasmHostError> {
    let PreparedWasmModule { bytes, meta } = prepared;
    let digest = meta.digest;
    self.check_wasm_bytes_len(&meta.name, &bytes)?;
    if let Some(c) = self.lock_cache().get(&digest).cloned() {
      return Ok(meta.into_compiled(bytes, c));
    }
    let ctx = || WasmErrorContext::new(&meta.name, WasmLifecycleStage::Compile);
    validate_wasm_component_header(None, &bytes).map_err(|e| e.with_context(ctx()))?;
    loop {
      let (mut waiter_rx, mut leader_tx) = (None, None);
      {
        let mut map = self.lock_in_flight();
        if let Some(ex) = map.get(&digest) {
          waiter_rx = Some(ex.subscribe());
        } else if let Some(c) = self.lock_cache().get(&digest).cloned() {
          return Ok(meta.into_compiled(bytes, c));
        } else {
          let (tx, _rx) = watch::channel(None);
          map.insert(digest, tx.clone());
          leader_tx = Some(tx);
        }
      }
      if let Some(mut rx) = waiter_rx {
        match rx.wait_for(|v| v.is_some()).await {
          Ok(g) => match g.as_ref().expect("watch value present") {
            Ok(c) => return Ok(meta.into_compiled(bytes, Arc::clone(c))),
            Err(m) => return Err(WasmHostError::InvalidArtifact { message: m.clone() }.with_context(ctx())),
          },
          Err(_) => continue,
        }
      }
      let tx = leader_tx.expect("leader");
      let guard = InFlightCompileGuard { map: Arc::clone(&self.in_flight), digest, tx: tx.clone() };
      self.compile_count.fetch_add(1, Ordering::Release);
      let (engine, linker) = (self.engine.clone(), Arc::clone(&self.linker));
      let res = tokio::task::spawn_blocking(move || compile_component_pre(&engine, &linker, &bytes).map(|pre| (pre, bytes)))
        .await
        .map_err(|e| WasmHostError::from(e).with_context(ctx()))
        .and_then(|r| r.map_err(|e| WasmHostError::from(e).with_context(ctx())));
      match res {
        Ok((pre, bytes)) => {
          let c = {
            let mut cache = self.lock_cache();
            if let Some(existing) = cache.get(&digest) {
              Arc::clone(existing)
            } else {
              let pre = Arc::new(pre);
              cache.insert(digest, Arc::clone(&pre));
              pre
            }
          };
          drop(guard);
          let _ = tx.send(Some(Ok(Arc::clone(&c))));
          return Ok(meta.into_compiled(bytes, c));
        }
        Err(err) => {
          let msg = err.to_string();
          drop(guard);
          let _ = tx.send(Some(Err(msg)));
          return Err(err);
        }
      }
    }
  }

  async fn compile_prepared_bytes_async<F>(&self, err_name: String, bytes: Vec<u8>, prepare: F) -> Result<CompiledWasmPlugin, WasmHostError>
  where
    F: FnOnce(&Self, &[u8]) -> Result<PreparedWasmMeta, WasmHostError> + Send + 'static,
  {
    let loader = self.clone();
    let prepared = tokio::task::spawn_blocking(move || {
      let meta = prepare(&loader, &bytes)?;
      Ok::<_, WasmHostError>(PreparedWasmModule { bytes, meta })
    })
    .await
    .map_err(|e| WasmHostError::from(e).with_context(WasmErrorContext::new(&err_name, WasmLifecycleStage::Compile)))??;
    self.compile_verified_bytes_async_inner(prepared).await
  }

  async fn spawn_file_prepare<T, F>(&self, path: &Path, prepare: F) -> Result<T, WasmHostError>
  where
    T: Send + 'static,
    F: FnOnce(&Self, &Path) -> Result<T, WasmHostError> + Send + 'static,
  {
    let (loader, owned) = (self.clone(), path.to_path_buf());
    let err_path = owned.clone();
    tokio::task::spawn_blocking(move || prepare(&loader, &owned)).await.map_err(|e| WasmHostError::Io { path: err_path, source: std::io::Error::other(e.to_string()) })?
  }

  pub async fn compile_bytes_async(&self, name: impl Into<String>, bytes: Vec<u8>) -> Result<CompiledWasmPlugin, WasmHostError> {
    let name = name.into();
    self.compile_prepared_bytes_async(name.clone(), bytes, move |l, b| l.prepare_unsigned_bytes(name, b)).await
  }

  pub async fn compile_signed_bytes_async(&self, name: impl Into<String>, bytes: Vec<u8>, env: WasmSignatureEnvelope) -> Result<CompiledWasmPlugin, WasmHostError> {
    let name = name.into();
    self.compile_prepared_bytes_async(name.clone(), bytes, move |l, b| l.prepare_signed_bytes(name, b, &env)).await
  }

  pub async fn compile_file_async(&self, path: impl AsRef<Path>) -> Result<CompiledWasmPlugin, WasmHostError> {
    let prepared = self.spawn_file_prepare(path.as_ref(), Self::prepare_file).await?;
    self.compile_verified_bytes_async_inner(prepared).await
  }

  pub async fn compile_bytes_with_manifest_async(&self, m: &WasmPluginManifest, bytes: Vec<u8>) -> Result<CompiledWasmPlugin, WasmHostError> {
    let err_name = resolve_manifest_plugin_name(m, None);
    let manifest = m.clone();
    self.compile_prepared_bytes_async(err_name, bytes, move |l, b| l.prepare_manifest_bytes_core(&manifest, b)).await
  }

  pub async fn compile_file_with_manifest_if_changed_async(
    &self, path: impl AsRef<Path>, m: &WasmPluginManifest, skip_if_digest: Option<Blake3Hash>,
  ) -> Result<Option<CompiledWasmPlugin>, WasmHostError> {
    let manifest = m.clone();
    let Some(prepared) = self.spawn_file_prepare(path.as_ref(), move |l, p| l.prepare_file_with_manifest(p, &manifest, skip_if_digest)).await? else {
      return Ok(None);
    };
    self.compile_verified_bytes_async_inner(prepared).await.map(Some)
  }

  pub async fn compile_file_with_manifest_async(&self, path: impl AsRef<Path>, m: &WasmPluginManifest) -> Result<CompiledWasmPlugin, WasmHostError> {
    Ok(self.compile_file_with_manifest_if_changed_async(path, m, None).await?.expect("None skip must compile"))
  }

  pub fn into_component(&self, compiled: CompiledWasmPlugin, inject: Inject) -> Component {
    self.into_component_with_observer(compiled, inject, None)
  }

  pub fn into_component_with_observer(&self, compiled: CompiledWasmPlugin, inject: Inject, obs: Option<WasmPluginObserver>) -> Component {
    self.build_component(compiled, inject, self.limits.clone(), self.wasi_policy.clone(), self.fs_root.clone(), self.capabilities.clone(), CapabilitySource::Loader, None, obs)
  }

  pub fn into_component_with_manifest(&self, mut compiled: CompiledWasmPlugin, m: &WasmPluginManifest, obs: Option<WasmPluginObserver>) -> Result<Component, WasmHostError> {
    let digest = compiled.digest();
    let plugin_name = if !m.name.trim().is_empty() { m.name.clone() } else { compiled.name().to_owned() };
    let (v, _) =
      self.verify_manifest_integrity(m, &plugin_name, CustomVerifierInput::PreVerified { hash: compiled.verified_custom_manifest, existing_signer: compiled.signer_key_id }, digest, || {
        compiled.sha256()
      })?;
    compiled.signer_key_id = v.signer_key_id;
    if m.signature.is_none() && self.trust_policy == WasmTrustPolicy::Strict && (m.has_policy_overrides() || compiled.signer_key_id().is_none()) {
      self.record_ledger_event("wasm.rejected", &plugin_name, digest, None);
      return Err(WasmHostError::UnsignedPluginRejected { plugin_name });
    }
    let limits = self.resolve_manifest_limits(m)?;
    let wasi = self.resolve_manifest_wasi_policy_with_limits(m, &limits)?;
    let fs_root = self.resolve_manifest_fs_root(m)?;
    let caps = WasmCapabilitySet::from_manifest(m)?.clamp_to(&self.capabilities);
    let schema = m.config_schema.clone().map(Arc::new);
    let inject = m.to_inject();
    if !m.name.trim().is_empty() {
      compiled.name = m.name.clone();
    }
    Ok(self.build_component(compiled, inject, limits, wasi, fs_root, caps, CapabilitySource::Manifest, schema, obs))
  }

  #[allow(clippy::too_many_arguments)]
  fn build_component(
    &self, compiled: CompiledWasmPlugin, inject: Inject, limits: WasmResourceLimits, wasi_policy: WasmWasiPolicy, fs_root: Option<String>, capabilities: WasmCapabilitySet,
    capability_source: CapabilitySource, manifest_schema: Option<Arc<WasmConfigSchema>>, observer: Option<WasmPluginObserver>,
  ) -> Component {
    let (engine, log_sink, tick_epoch, ledger) = (self.engine.clone(), self.log_sink.clone(), Arc::clone(&self.tick_epoch), Arc::clone(&self.ledger));
    let plugin_name: Arc<str> = Arc::from(compiled.name.as_str());
    let (component_name, digest, signer, plugin_pre) = (compiled.name, compiled.digest, compiled.signer_key_id, compiled.plugin_pre);
    let inject_exec = inject.clone();
    Component::from_executor(Arc::new(move |ctx, raw_config| {
      let (engine, log_sink, limits, wasi_policy, fs_root, capabilities) = (engine.clone(), log_sink.clone(), limits.clone(), wasi_policy.clone(), fs_root.clone(), capabilities.clone());
      let (tick_epoch, ledger, plugin_name, plugin_pre) = (Arc::clone(&tick_epoch), Arc::clone(&ledger), Arc::clone(&plugin_name), Arc::clone(&plugin_pre));
      let (manifest_schema, inject_exec, observer) = (manifest_schema.clone(), inject_exec.clone(), observer.clone());
      Box::pin(async move {
        let config_bytes: Arc<[u8]> = Arc::from(extract_config_bytes(&raw_config, limits.max_payload_bytes)?);
        if let Some(schema) = manifest_schema.as_deref() {
          validate_manifest_config_bytes(schema, &plugin_name, &config_bytes)?;
        }
        let (event_tx, mut event_rx) = mpsc::channel(limits.event_queue_capacity.max(1));
        let aborted = Arc::new(AtomicBool::new(false));
        let (ea, aa) = (engine.clone(), Arc::clone(&aborted));
        ctx.fiber().signal().on_abort(move || {
          aa.store(true, Ordering::Release);
          ea.increment_epoch();
        });
        let handle_slot = WasmPluginHandleSlot::new();
        let resources = PluginResourceRegistry::new(&ctx, limits.max_subscriptions, limits.max_provided_services);
        let factory = InstanceFactory {
          engine,
          plugin_pre,
          plugin_name: Arc::clone(&plugin_name),
          ctx: ctx.clone(),
          inject: inject_exec,
          limits: limits.clone(),
          wasi_policy,
          fs_root,
          log_sink,
          capabilities,
          capability_source,
          event_tx,
          observer: observer.clone(),
          handle_slot: handle_slot.clone(),
          resources: Arc::clone(&resources),
          tick_epoch,
          aborted,
          config_bytes,
        };
        let initial = factory.instantiate_and_apply().await?;
        let max_instances = limits.max_concurrent_instances.max(1);
        let mut idle = Vec::with_capacity(max_instances);
        idle.push(initial);
        let (dispose_tx, _dispose_rx) = watch::channel(false);
        let pool = Arc::new(InstancePool { max_instances, permits: Arc::new(Semaphore::new(max_instances)), idle: Mutex::new(idle), disposed: AtomicBool::new(false), dispose_tx, resources, factory });
        let handle = WasmPluginHandle { plugin_name: Arc::clone(&plugin_name), pool: Arc::clone(&pool) };
        handle_slot.set(handle.clone());
        if let Some(obs) = &observer {
          obs.record_handle(handle.clone());
        }
        record_wasm_ledger_event(&ledger, if signer.is_some() { "wasm.load" } else { "wasm.load.unsigned" }, &plugin_name, digest, signer);
        let (dh, dc, dobs) = (handle.clone(), ctx.clone(), observer.clone());
        let delivery_stack = current_active_plugin_stack();
        let delivery_task = tokio::spawn(with_inherited_plugin_stack(delivery_stack, async move {
          if max_instances == 1 {
            while let Some(env) = event_rx.recv().await {
              if !dh.is_alive().await {
                break;
              }
              if let Err(err) = dh.call_event_with_hops(&env.topic, &env.payload, env.hops).await
                && !handle_delivery_err(dh.is_alive().await, &dobs, &dc, &err)
              {
                break;
              }
            }
            return;
          }
          enum Step {
            Event(Option<SharedWasmEvent>),
            Done(Result<Result<(), WasmHostError>, tokio::task::JoinError>),
          }
          let mut in_flight: tokio::task::JoinSet<Result<(), WasmHostError>> = tokio::task::JoinSet::new();
          let mut closed = false;
          while dh.is_alive().await {
            if closed || in_flight.len() >= max_instances {
              let Some(res) = in_flight.join_next().await else {
                break;
              };
              if !handle_pooled_delivery_result(dh.name(), dh.is_alive().await, &dobs, &dc, res) {
                break;
              }
              continue;
            }
            let step = std::future::poll_fn(|cx| {
              if !in_flight.is_empty()
                && let std::task::Poll::Ready(Some(r)) = in_flight.poll_join_next(cx)
              {
                return std::task::Poll::Ready(Step::Done(r));
              }
              match event_rx.poll_recv(cx) {
                std::task::Poll::Ready(ev) => std::task::Poll::Ready(Step::Event(ev)),
                std::task::Poll::Pending => std::task::Poll::Pending,
              }
            })
            .await;
            match step {
              Step::Event(Some(env)) if dh.is_alive().await => {
                let h = dh.clone();
                let inherited_stack = current_active_plugin_stack();
                in_flight.spawn(with_inherited_plugin_stack(inherited_stack, async move { h.call_event_with_hops(&env.topic, &env.payload, env.hops).await }));
              }
              Step::Event(Some(_)) => break,
              Step::Event(None) => closed = true,
              Step::Done(res) => {
                if !handle_pooled_delivery_result(dh.name(), dh.is_alive().await, &dobs, &dc, res) {
                  break;
                }
              }
            }
          }
        }));
        Ok(EffectOutput::async_disposer(move || {
          let (name, slot, ledger, pool) = (Arc::clone(&plugin_name), handle_slot.clone(), Arc::clone(&ledger), Arc::clone(&pool));
          Box::pin(async move {
            pool.disposed.store(true, Ordering::Release);
            let _ = pool.dispose_tx.send(true);
            pool.factory.aborted.store(true, Ordering::Release);
            pool.factory.engine.increment_epoch();
            slot.clear();
            pool.resources.close();
            delivery_task.abort();
            let _ = delivery_task.await;
            let max_p = u32::try_from(pool.max_instances).unwrap_or(u32::MAX);
            let drained = run_with_timeout(pool.factory.limits.max_call_duration, pool.permits.acquire_many(max_p)).await.ok().and_then(Result::ok);
            let all_drained = drained.is_some();
            pool.permits.close();
            drop(drained);
            let instances = std::mem::take(&mut *pool.lock_idle());
            if all_drained {
              pool.factory.aborted.store(false, Ordering::Release);
            }
            let futs = instances.into_iter().map(|mut live| {
              let name = Arc::clone(&name);
              async move {
                let mut err_out = None;
                if !live.disposed {
                  live.disposed = true;
                  if let Err(e) = live.store.set_fuel(live.limits.dispose_fuel.unwrap_or(u64::MAX)) {
                    err_out = Some(contextualize_wasmtime_error(&name, WasmLifecycleStage::Dispose, None, &live.limits, e, None));
                  } else {
                    live.arm_epoch_deadline();
                    live.store.data_mut().reset_host_call_budget(live.limits.dispose_fuel);
                    match run_with_timeout(live.limits.max_call_duration, live.bindings.cordis_plugin_guest().call_dispose(&mut live.store)).await {
                      Ok(Ok(())) => {
                        reconcile_host_fuel(&mut live.store);
                        live.store.data_mut().flush_stdio();
                      }
                      Ok(Err(e)) => {
                        let ex = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
                        err_out = Some(contextualize_wasmtime_error(&name, WasmLifecycleStage::Dispose, None, &live.limits, e, ex));
                      }
                      Err(timeout) => {
                        err_out =
                          Some(WasmHostError::CallTimedOut { timeout }.with_context(WasmErrorContext::new(&*name, WasmLifecycleStage::Dispose).with_trap(WasmTrapKind::CallTimedOut { timeout })));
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
}

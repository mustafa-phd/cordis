use super::WasmComponentWorld;
use super::bindings;
use super::engine::{LivePluginInstance, PluginInstanceHost, contextualize_wasmtime_error};
use super::store::WasmStoreState;
#[cfg(feature = "wasi-http")]
use super::wasi_http::{self, WasiHttpIncomingRequestData, WasiHttpOutgoingResponseData, WasiHttpStreamingIncomingRequest, WasiHttpStreamingOutgoingResponse};
use crate::abi::{WasmPluginAbiVersion, decode_postcard, encode_postcard};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
use cordis_core::lock::{lock, read, write};
use cordis_integrity::Blake3Hash;
use futures_util::future::{Either, select};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::borrow::Cow;
use std::collections::HashMap;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use wasmtime::Store;

pub(super) type WasmEventDropHook = Arc<dyn Fn(&str) + Send + Sync + 'static>;
pub(super) type WasmPluginErrorHook = Arc<dyn Fn(&WasmHostError) + Send + Sync + 'static>;

pub(super) const MAX_GUEST_ERROR_BYTES: usize = 4 * 1024;
const FALLBACK_CHECKIN_DISPOSE_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn truncate_guest_error(mut msg: String) -> String {
  if msg.len() > MAX_GUEST_ERROR_BYTES {
    let end = msg.floor_char_boundary(MAX_GUEST_ERROR_BYTES);
    msg.truncate(end);
  }
  msg
}

trait PermitSource: Send {
  type Permit: Send;
  fn try_acquire(&self) -> Result<Self::Permit, tokio::sync::TryAcquireError>;
  fn acquire(self) -> impl Future<Output = Result<Self::Permit, tokio::sync::AcquireError>> + Send;
}

struct BorrowedPermitSource<'b>(&'b tokio::sync::Semaphore);

impl<'b> PermitSource for BorrowedPermitSource<'b> {
  type Permit = tokio::sync::SemaphorePermit<'b>;
  fn try_acquire(&self) -> Result<Self::Permit, tokio::sync::TryAcquireError> {
    self.0.try_acquire()
  }
  fn acquire(self) -> impl Future<Output = Result<Self::Permit, tokio::sync::AcquireError>> + Send {
    self.0.acquire()
  }
}

#[cfg(feature = "wasi-http")]
struct OwnedPermitSource(Arc<tokio::sync::Semaphore>);

#[cfg(feature = "wasi-http")]
impl PermitSource for OwnedPermitSource {
  type Permit = tokio::sync::OwnedSemaphorePermit;
  fn try_acquire(&self) -> Result<Self::Permit, tokio::sync::TryAcquireError> {
    Arc::clone(&self.0).try_acquire_owned()
  }
  fn acquire(self) -> impl Future<Output = Result<Self::Permit, tokio::sync::AcquireError>> + Send {
    self.0.acquire_owned()
  }
}

struct CheckedOutInstance<P> {
  live: LivePluginInstance,
  permit: P,
  next_stack: ActivePluginStack,
  deadline: Option<Option<tokio::time::Instant>>,
  dispose_rx: Option<watch::Receiver<bool>>,
}

pub(super) enum PluginPre {
  CordisPlugin(bindings::PluginPre<WasmStoreState>),
  #[cfg(feature = "wasi-http")]
  WasiHttpProxy(wasi_http::ProxyPre<WasmStoreState>),
}

impl PluginPre {
  pub(super) fn world(&self) -> WasmComponentWorld {
    match self {
      Self::CordisPlugin(_) => WasmComponentWorld::CordisPlugin,
      #[cfg(feature = "wasi-http")]
      Self::WasiHttpProxy(_) => WasmComponentWorld::WasiHttpProxy,
    }
  }

  pub(super) async fn instantiate_async(&self, store: &mut Store<WasmStoreState>) -> wasmtime::Result<LiveBindings> {
    match self {
      Self::CordisPlugin(pre) => Ok(LiveBindings::CordisPlugin(pre.instantiate_async(store).await?)),
      #[cfg(feature = "wasi-http")]
      Self::WasiHttpProxy(pre) => Ok(LiveBindings::WasiHttpProxy(pre.instantiate_async(store).await?)),
    }
  }
}

pub(super) enum LiveBindings {
  CordisPlugin(bindings::Plugin),
  #[cfg(feature = "wasi-http")]
  WasiHttpProxy(wasi_http::Proxy),
}

#[derive(Clone)]
pub(super) struct CachedCompiledPlugin {
  pub(super) plugin_pre: Arc<PluginPre>,
}

pub(super) type InFlightCompileOutcome = Option<Result<CachedCompiledPlugin, String>>;
pub(super) type InFlightCompileSender = watch::Sender<InFlightCompileOutcome>;
pub(super) type InFlightCompileMap = Arc<Mutex<HashMap<Blake3Hash, InFlightCompileSender>>>;

#[derive(Clone)]
pub struct CompiledWasmPlugin {
  pub(super) name: String,
  pub(super) digest: Blake3Hash,
  pub(super) signer_key_id: Option<Blake3Hash>,
  pub(super) verified_manifest_digest: Option<Blake3Hash>,
  pub(super) verified_manifest_envelope: Option<Arc<crate::signature::WasmSignedEnvelope>>,
  pub(super) trust_store_gen: u64,
  pub(super) verified_validity_window: (Option<u64>, Option<u64>),
  pub(super) plugin_pre: Arc<PluginPre>,
}

impl CompiledWasmPlugin {
  pub fn name(&self) -> &str {
    &self.name
  }
  #[inline]
  pub fn abi_version(&self) -> WasmPluginAbiVersion {
    WasmPluginAbiVersion::V1_0_0
  }
  #[inline]
  pub fn world(&self) -> WasmComponentWorld {
    self.plugin_pre.world()
  }
  pub fn digest(&self) -> Blake3Hash {
    self.digest
  }
  pub fn signer_key_id(&self) -> Option<Blake3Hash> {
    self.signer_key_id
  }
  pub fn verified_manifest_digest(&self) -> Option<Blake3Hash> {
    self.verified_manifest_digest
  }
  #[doc(hidden)]
  pub fn same_pre(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.plugin_pre, &other.plugin_pre)
  }
}

#[derive(Clone)]
pub(super) enum ActivePluginStack {
  Inline { ids: [u64; 2], len: u8 },
  Heap(Vec<u64>),
}

impl ActivePluginStack {
  #[inline]
  pub(super) fn single(fiber_id: u64) -> Self {
    Self::Inline { ids: [fiber_id, 0], len: 1 }
  }
  #[inline]
  pub(super) fn push_cloned(&self, fiber_id: u64) -> Self {
    match self {
      Self::Inline { ids, len } => {
        let n = *len as usize;
        if n < ids.len() {
          let mut next = *ids;
          next[n] = fiber_id;
          Self::Inline { ids: next, len: *len + 1 }
        } else {
          let mut next = Vec::with_capacity(n + 1);
          next.extend_from_slice(ids);
          next.push(fiber_id);
          Self::Heap(next)
        }
      }
      Self::Heap(v) => {
        let mut next = Vec::with_capacity(v.len() + 1);
        next.extend_from_slice(v);
        next.push(fiber_id);
        Self::Heap(next)
      }
    }
  }
  #[inline]
  pub(super) fn count(&self, fiber_id: u64) -> usize {
    let slice = match self {
      Self::Inline { ids, len } => &ids[..*len as usize],
      Self::Heap(v) => v.as_slice(),
    };
    slice.iter().filter(|&&id| id == fiber_id).count()
  }
}

tokio::task_local! {
  static ACTIVE_PLUGIN_STACK: ActivePluginStack;
}

pub(super) fn active_plugin_fiber_depth(fiber_id: u64) -> usize {
  ACTIVE_PLUGIN_STACK.try_with(|s| s.count(fiber_id)).unwrap_or(0)
}

pub(super) fn try_push_active_plugin_fiber(fiber_id: u64) -> Result<ActivePluginStack, usize> {
  match ACTIVE_PLUGIN_STACK.try_with(|s| {
    let d = s.count(fiber_id);
    if d >= 1 { Err(d) } else { Ok(s.push_cloned(fiber_id)) }
  }) {
    Ok(res) => res,
    Err(_) => Ok(ActivePluginStack::single(fiber_id)),
  }
}

pub(super) async fn with_active_plugin_fiber<F, T>(fiber_id: u64, fut: F) -> T
where
  F: Future<Output = T>,
{
  let next = ACTIVE_PLUGIN_STACK.try_with(|s| s.push_cloned(fiber_id)).unwrap_or_else(|_| ActivePluginStack::single(fiber_id));
  ACTIVE_PLUGIN_STACK.scope(next, fut).await
}

pub(super) fn current_active_plugin_stack() -> Option<ActivePluginStack> {
  ACTIVE_PLUGIN_STACK.try_with(Clone::clone).ok()
}

pub(super) async fn with_inherited_plugin_stack<F, T>(stack: Option<ActivePluginStack>, fut: F) -> T
where
  F: Future<Output = T>,
{
  match stack {
    Some(stack) => ACTIVE_PLUGIN_STACK.scope(stack, fut).await,
    None => fut.await,
  }
}

#[inline]
pub(super) async fn run_with_timeout<T, F: Future<Output = T>>(timeout: Option<Duration>, fut: F) -> Result<T, Duration> {
  let Some(dur) = timeout else {
    return Ok(fut.await);
  };
  let mut fut = pin!(fut);
  if let Some(val) = std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
    std::task::Poll::Ready(val) => std::task::Poll::Ready(Some(val)),
    std::task::Poll::Pending => std::task::Poll::Ready(None),
  })
  .await
  {
    return Ok(val);
  }
  tokio::time::timeout(dur, fut).await.map_err(|_| dur)
}

#[cold]
async fn race_disposed_slow<T, F: Future<Output = T>>(
  disposed: &AtomicBool, dispose_tx: &watch::Sender<bool>, dispose_rx: &mut Option<watch::Receiver<bool>>, timeout: Option<(Duration, &mut Option<Option<tokio::time::Instant>>)>,
  fut: std::pin::Pin<&mut F>,
) -> Option<Result<T, Duration>> {
  let rx = dispose_rx.get_or_insert_with(|| dispose_tx.subscribe());
  if *rx.borrow() || disposed.load(Ordering::Acquire) {
    return None;
  }
  if let Some((dur, deadline)) = timeout
    && let Some(instant) = *deadline.get_or_insert_with(|| tokio::time::Instant::now().checked_add(dur))
  {
    return match select(pin!(rx.wait_for(|&d| d)), pin!(tokio::time::timeout_at(instant, fut))).await {
      Either::Left(_) => None,
      Either::Right((res, _)) => Some(res.map_err(|_| dur)),
    };
  }
  match select(pin!(rx.wait_for(|&d| d)), fut).await {
    Either::Left(_) => None,
    Either::Right((val, _)) => Some(Ok(val)),
  }
}

#[inline]
pub(super) async fn race_disposed_inner<T, F: Future<Output = T>>(
  disposed: &AtomicBool, dispose_tx: &watch::Sender<bool>, dispose_rx: &mut Option<watch::Receiver<bool>>, timeout: Option<(Duration, &mut Option<Option<tokio::time::Instant>>)>, fut: F,
) -> Option<Result<T, Duration>> {
  if disposed.load(Ordering::Acquire) {
    return None;
  }
  if let Some((dur, ref deadline)) = timeout
    && let Some(Some(dl)) = **deadline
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
  race_disposed_slow(disposed, dispose_tx, dispose_rx, timeout, fut).await
}

pub(super) struct InFlightCompileGuard {
  pub(super) map: InFlightCompileMap,
  pub(super) digest: Blake3Hash,
  pub(super) tx: InFlightCompileSender,
}

impl Drop for InFlightCompileGuard {
  fn drop(&mut self) {
    let mut map = lock(&self.map);
    if map.get(&self.digest).is_some_and(|e| e.same_channel(&self.tx)) {
      map.remove(&self.digest);
    }
  }
}

struct CallRaceState {
  timeout: Option<Duration>,
  deadline: Option<Option<tokio::time::Instant>>,
  dispose_rx: Option<watch::Receiver<bool>>,
}

#[cfg(feature = "wasi-http")]
struct CheckinContext<'a, P> {
  host: &'a PluginInstanceHost,
  plugin_name: &'a str,
  live: LivePluginInstance,
  permit: P,
  hops: u8,
  started: Option<Instant>,
  initial_fuel: u64,
  timeout: Option<Duration>,
  deadline: &'a mut Option<Option<tokio::time::Instant>>,
  dispose_rx: &'a mut Option<watch::Receiver<bool>>,
}

#[derive(Clone)]
pub struct WasmPluginHandle {
  pub(super) plugin_name: Arc<str>,
  pub(super) host: Arc<PluginInstanceHost>,
}

impl WasmPluginHandle {
  pub fn name(&self) -> &str {
    &self.plugin_name
  }
  #[inline]
  pub fn abi_version(&self) -> WasmPluginAbiVersion {
    WasmPluginAbiVersion::V1_0_0
  }
  #[inline]
  pub fn world(&self) -> WasmComponentWorld {
    self.host.factory.spec.plugin_pre.world()
  }

  pub(super) fn decode_ctx(&self, ev: Option<&str>) -> WasmErrorContext {
    let ctx = WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Decode);
    match ev {
      Some(e) => ctx.with_event(e),
      None => ctx,
    }
  }

  #[inline]
  fn try_checkout_fast<'a, 'b, L>(&'b self, stage: WasmLifecycleStage, label: &L) -> Result<Option<CheckedOutInstance<tokio::sync::SemaphorePermit<'b>>>, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
  {
    if self.host.factory.spec.limits.idle_ttl.is_some() {
      return Ok(None);
    }
    let fiber_id = self.host.resources.fiber_id();
    let next_stack = match try_push_active_plugin_fiber(fiber_id) {
      Ok(stack) => stack,
      Err(active_depth) => {
        let err_ctx = WasmErrorContext::new(&*self.plugin_name, stage).with_event(label().as_ref());
        return Err(
          WasmHostError::GuestError(format!("re-entrant call cycle detected for plugin \"{}\" (fiber #{fiber_id}, active depth {active_depth} >= 1)", self.plugin_name)).with_context(err_ctx),
        );
      }
    };
    let permit = match self.host.permits.try_acquire() {
      Ok(permit) => permit,
      Err(tokio::sync::TryAcquireError::Closed) => {
        let err_ctx = WasmErrorContext::new(&*self.plugin_name, stage).with_event(label().as_ref());
        return Err(WasmHostError::GuestError(format!("plugin \"{}\" has been disposed", self.plugin_name)).with_context(err_ctx));
      }
      Err(tokio::sync::TryAcquireError::NoPermits) => return Ok(None),
    };
    if self.host.disposing.load(Ordering::Acquire) {
      let err_ctx = WasmErrorContext::new(&*self.plugin_name, stage).with_event(label().as_ref());
      return Err(WasmHostError::GuestError(format!("plugin \"{}\" has been disposed", self.plugin_name)).with_context(err_ctx));
    }
    if self.host.factory.aborted.load(Ordering::Acquire) {
      let err_ctx = WasmErrorContext::new(&*self.plugin_name, stage).with_event(label().as_ref());
      return Err(WasmHostError::GuestError(format!("plugin \"{}\" has been aborted", self.plugin_name)).with_context(err_ctx));
    }
    let Some(live) = lock(&self.host.idle).pop_back() else {
      return Ok(None);
    };
    Ok(Some(CheckedOutInstance { live, permit, next_stack, deadline: None, dispose_rx: None }))
  }

  async fn checkout_instance_with_permit<'a, P, L>(&self, stage: WasmLifecycleStage, label: &L, permits: P) -> Result<CheckedOutInstance<P::Permit>, WasmHostError>
  where
    P: PermitSource,
    L: Fn() -> Cow<'a, str>,
  {
    let err_ctx = || WasmErrorContext::new(&*self.plugin_name, stage).with_event(label().as_ref());
    let disposed = || WasmHostError::GuestError(format!("plugin \"{}\" has been disposed", self.plugin_name)).with_context(err_ctx());
    let timed_out = |timeout| WasmHostError::CallTimedOut { timeout }.with_context(err_ctx().with_trap(WasmTrapKind::CallTimedOut { timeout }));
    if self.host.disposing.load(Ordering::Acquire) {
      return Err(disposed());
    }
    let fiber_id = self.host.resources.fiber_id();
    let next_stack = match try_push_active_plugin_fiber(fiber_id) {
      Ok(stack) => stack,
      Err(active_depth) => {
        return Err(
          WasmHostError::GuestError(format!("re-entrant call cycle detected for plugin \"{}\" (fiber #{fiber_id}, active depth {active_depth} >= 1)", self.plugin_name)).with_context(err_ctx()),
        );
      }
    };
    let timeout = self.host.factory.spec.limits.max_call_duration;
    let mut deadline: Option<Option<tokio::time::Instant>> = None;
    let mut dispose_rx: Option<watch::Receiver<bool>> = None;

    let permit = match permits.try_acquire() {
      Ok(permit) => permit,
      Err(tokio::sync::TryAcquireError::Closed) => return Err(disposed()),
      Err(tokio::sync::TryAcquireError::NoPermits) => {
        match race_disposed_inner(&self.host.disposing, &self.host.dispose_tx, &mut dispose_rx, timeout.map(|dur| (dur, &mut deadline)), permits.acquire()).await {
          None => return Err(disposed()),
          Some(Ok(Ok(permit))) => permit,
          Some(Ok(Err(_))) => return Err(disposed()),
          Some(Err(dur)) => return Err(timed_out(dur)),
        }
      }
    };
    self.finish_checkout(stage, label, permit, next_stack, CallRaceState { timeout, deadline, dispose_rx }).await
  }

  #[cold]
  async fn checkout_instance_slow<'a, 'b, L>(&'b self, stage: WasmLifecycleStage, label: &L) -> Result<CheckedOutInstance<tokio::sync::SemaphorePermit<'b>>, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
  {
    self.checkout_instance_with_permit(stage, label, BorrowedPermitSource(&self.host.permits)).await
  }

  #[cfg(feature = "wasi-http")]
  async fn checkout_instance_owned<'a, L>(&self, stage: WasmLifecycleStage, label: &L) -> Result<CheckedOutInstance<tokio::sync::OwnedSemaphorePermit>, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
  {
    self.checkout_instance_with_permit(stage, label, OwnedPermitSource(Arc::clone(&self.host.permits))).await
  }

  async fn finish_checkout<'a, P, L>(&self, stage: WasmLifecycleStage, label: &L, permit: P, next_stack: ActivePluginStack, race: CallRaceState) -> Result<CheckedOutInstance<P>, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
  {
    let CallRaceState { timeout, mut deadline, mut dispose_rx } = race;
    let err_ctx = || WasmErrorContext::new(&*self.plugin_name, stage).with_event(label().as_ref());
    let disposed = || WasmHostError::GuestError(format!("plugin \"{}\" has been disposed", self.plugin_name)).with_context(err_ctx());
    let aborted = || WasmHostError::GuestError(format!("plugin \"{}\" has been aborted", self.plugin_name)).with_context(err_ctx());
    let timed_out = |timeout| WasmHostError::CallTimedOut { timeout }.with_context(err_ctx().with_trap(WasmTrapKind::CallTimedOut { timeout }));
    if self.host.disposing.load(Ordering::Acquire) {
      return Err(disposed());
    }
    if self.host.factory.aborted.load(Ordering::Acquire) {
      return Err(aborted());
    }
    let (popped, expired) = if self.host.factory.spec.limits.idle_ttl.is_some() {
      let mut idle = lock(&self.host.idle);
      let mut expired = Vec::new();
      let now = tokio::time::Instant::now();
      while idle.front().is_some_and(|inst| inst.is_idle_expired(now)) {
        if let Some(inst) = idle.pop_front() {
          expired.push(inst);
        }
      }
      (idle.pop_back(), expired)
    } else {
      (lock(&self.host.idle).pop_back(), Vec::new())
    };
    if !expired.is_empty() {
      let dispose_dl = timeout.and_then(|dur| (*deadline.get_or_insert_with(|| tokio::time::Instant::now().checked_add(dur))).map(|dl| (dur, dl)));
      let dispose_fut = async {
        for mut inst in expired {
          if self.host.disposing.load(Ordering::Acquire) || self.host.factory.aborted.load(Ordering::Acquire) {
            drop(inst);
            break;
          }
          let _ = inst.dispose(&self.plugin_name, false, dispose_dl).await;
        }
      };
      match race_disposed_inner(&self.host.disposing, &self.host.dispose_tx, &mut dispose_rx, timeout.map(|dur| (dur, &mut deadline)), dispose_fut).await {
        None => return Err(disposed()),
        Some(Ok(())) => {}
        Some(Err(dur)) => return Err(timed_out(dur)),
      }
    }
    let live = match popped {
      Some(l) => l,
      None => {
        if let Some(dur) = timeout {
          deadline.get_or_insert_with(|| tokio::time::Instant::now().checked_add(dur));
        }
        let inst_fut = ACTIVE_PLUGIN_STACK.scope(next_stack.clone(), self.host.factory.instantiate_and_apply(true));
        match race_disposed_inner(&self.host.disposing, &self.host.dispose_tx, &mut dispose_rx, timeout.map(|dur| (dur, &mut deadline)), inst_fut).await {
          None => return Err(disposed()),
          Some(Ok(res)) => res?,
          Some(Err(dur)) => return Err(timed_out(dur)),
        }
      }
    };
    Ok(CheckedOutInstance { live, permit, next_stack, deadline, dispose_rx })
  }

  #[inline]
  fn checkin_sync<P>(
    host: &PluginInstanceHost, mut live: LivePluginInstance, permit: P, hops: u8, started: Option<Instant>, initial_fuel: u64,
  ) -> (Vec<LivePluginInstance>, Option<LivePluginInstance>) {
    if let (Some(obs), Some(started)) = (&host.factory.spec.observer, started) {
      let rem = live.store.get_fuel().unwrap_or(initial_fuel);
      obs.record_invocation(initial_fuel.saturating_sub(rem), u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
    }
    {
      let data = live.store.data_mut();
      data.flush_stdio();
      if hops != 0 {
        data.set_active_event_hops(0);
      }
      #[cfg(feature = "wasi-http")]
      {
        let peak = data.wasi_http_tasks.peak_tracked();
        if peak > 0 && peak > host.wasi_http_peak_tracked.load(Ordering::Relaxed) {
          host.wasi_http_peak_tracked.fetch_max(peak, Ordering::Relaxed);
        }
      }
      data.reset_transient_wasi_state();
    }
    live.invocations = live.invocations.saturating_add(1);
    let now = live.limits.idle_ttl.map(|_| tokio::time::Instant::now());
    if now.is_some() {
      live.last_used_at = now;
    }
    let keep_alive = !live.should_recycle_on_checkin() && !host.disposing.load(Ordering::Acquire) && !host.factory.aborted.load(Ordering::Acquire);
    let (discarded, expired_on_checkin) = if keep_alive {
      let mut idle = lock(&host.idle);
      let mut expired = Vec::new();
      if let Some(now) = now {
        while idle.front().is_some_and(|inst| inst.is_idle_expired(now)) {
          if let Some(inst) = idle.pop_front() {
            expired.push(inst);
          }
        }
      }
      let discarded = if idle.len() < host.max_concurrent {
        idle.push_back(live);
        None
      } else {
        Some(live)
      };
      (discarded, expired)
    } else {
      (Some(live), Vec::new())
    };
    drop(permit);
    (expired_on_checkin, discarded)
  }

  #[cfg(feature = "wasi-http")]
  async fn checkin_instance<P>(ctx: CheckinContext<'_, P>) {
    let (expired_on_checkin, discarded) = Self::checkin_sync(ctx.host, ctx.live, ctx.permit, ctx.hops, ctx.started, ctx.initial_fuel);
    if !expired_on_checkin.is_empty() || discarded.is_some() {
      Self::dispose_checked_in(ctx.host, ctx.plugin_name, expired_on_checkin, discarded, ctx.timeout, ctx.deadline, ctx.dispose_rx).await;
    }
  }

  fn record_timeout_invocation(host: &PluginInstanceHost, live: &LivePluginInstance, started: Option<Instant>, initial_fuel: u64) {
    if let (Some(obs), Some(started)) = (&host.factory.spec.observer, started) {
      let consumed = match live.store.get_fuel() {
        Ok(rem) => initial_fuel.saturating_sub(rem),
        Err(_) => live.limits.initial_fuel.unwrap_or(0),
      };
      obs.record_invocation(consumed, u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
    }
  }

  pub(super) async fn run_call<'a, T, L, F>(&self, stage: WasmLifecycleStage, label: L, hops: u8, f: F) -> Result<T, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
    F: AsyncFnOnce(&mut LivePluginInstance) -> Result<Result<T, String>, wasmtime::Error>,
  {
    let err_ctx = || WasmErrorContext::new(&*self.plugin_name, stage).with_event(label().as_ref());
    let disposed = || WasmHostError::GuestError(format!("plugin \"{}\" has been disposed", self.plugin_name)).with_context(err_ctx());
    let timed_out = |timeout| WasmHostError::CallTimedOut { timeout }.with_context(err_ctx().with_trap(WasmTrapKind::CallTimedOut { timeout }));
    let timeout = self.host.factory.spec.limits.max_call_duration;
    let CheckedOutInstance { mut live, permit, next_stack, mut deadline, mut dispose_rx } = match self.try_checkout_fast(stage, &label)? {
      Some(checked_out) => checked_out,
      None => self.checkout_instance_slow(stage, &label).await?,
    };

    let initial_fuel = match live.arm_invocation(live.limits.initial_fuel, hops) {
      Ok(fuel) => fuel,
      Err(err) => {
        let lbl = label();
        drop(live);
        return Err(contextualize_wasmtime_error(&self.plugin_name, stage, Some(lbl.as_ref()), &self.host.factory.spec.limits, err, None));
      }
    };
    let started = self.host.factory.spec.observer.as_ref().map(|_| Instant::now());
    let call_outcome =
      race_disposed_inner(&self.host.disposing, &self.host.dispose_tx, &mut dispose_rx, timeout.map(|dur| (dur, &mut deadline)), ACTIVE_PLUGIN_STACK.scope(next_stack, f(&mut live))).await;
    let result = match call_outcome {
      None => {
        drop(live);
        return Err(disposed());
      }
      Some(Ok(res)) => res,
      Some(Err(dur)) => {
        Self::record_timeout_invocation(&self.host, &live, started, initial_fuel);
        drop(live);
        return Err(timed_out(dur));
      }
    };
    match result {
      Ok(guest_res) => {
        let (expired_on_checkin, discarded) = Self::checkin_sync(&self.host, live, permit, hops, started, initial_fuel);
        if !expired_on_checkin.is_empty() || discarded.is_some() {
          Self::dispose_checked_in(&self.host, &self.plugin_name, expired_on_checkin, discarded, timeout, &mut deadline, &mut dispose_rx).await;
        }
        guest_res.map_err(|msg| WasmHostError::GuestError(truncate_guest_error(msg)).with_context(err_ctx()))
      }
      Err(err) => {
        if let (Some(obs), Some(started)) = (&self.host.factory.spec.observer, started) {
          let rem = live.store.get_fuel().unwrap_or(initial_fuel);
          obs.record_invocation(initial_fuel.saturating_sub(rem), u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
        }
        let lbl = label();
        let ex = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
        drop(live);
        Err(contextualize_wasmtime_error(&self.plugin_name, stage, Some(lbl.as_ref()), &self.host.factory.spec.limits, err, ex))
      }
    }
  }

  async fn dispose_checked_in(
    host: &PluginInstanceHost, plugin_name: &str, expired_on_checkin: Vec<LivePluginInstance>, discarded: Option<LivePluginInstance>, timeout: Option<Duration>,
    deadline: &mut Option<Option<tokio::time::Instant>>, dispose_rx: &mut Option<watch::Receiver<bool>>,
  ) {
    if host.disposing.load(Ordering::Acquire) || host.factory.aborted.load(Ordering::Acquire) {
      drop(expired_on_checkin);
      drop(discarded);
      return;
    }
    let mut fallback_deadline: Option<Option<tokio::time::Instant>>;
    let (dispose_timeout, effective_dl) = match timeout {
      Some(dur) => {
        let dl = *deadline.get_or_insert_with(|| tokio::time::Instant::now().checked_add(dur));
        (Some((dur, deadline)), dl.map(|i| (dur, i)))
      }
      None => {
        let dl = tokio::time::Instant::now().checked_add(FALLBACK_CHECKIN_DISPOSE_TIMEOUT);
        fallback_deadline = Some(dl);
        (Some((FALLBACK_CHECKIN_DISPOSE_TIMEOUT, &mut fallback_deadline)), dl.map(|i| (FALLBACK_CHECKIN_DISPOSE_TIMEOUT, i)))
      }
    };
    let dispose_fut = async {
      for mut inst in expired_on_checkin {
        if host.disposing.load(Ordering::Acquire) || host.factory.aborted.load(Ordering::Acquire) {
          drop(inst);
          break;
        }
        let _ = inst.dispose(plugin_name, false, effective_dl).await;
      }
      if let Some(mut inst) = discarded {
        if host.disposing.load(Ordering::Acquire) || host.factory.aborted.load(Ordering::Acquire) {
          drop(inst);
        } else {
          let _ = inst.dispose(plugin_name, false, effective_dl).await;
        }
      }
    };
    let _ = race_disposed_inner(&host.disposing, &host.dispose_tx, dispose_rx, dispose_timeout, dispose_fut).await;
  }

  pub(super) fn check_payload_size<'a, L>(&self, stage: WasmLifecycleStage, label: L, actual: usize, max: usize) -> Result<(), WasmHostError>
  where
    L: FnOnce() -> Cow<'a, str>,
  {
    if actual > max {
      let lbl = label();
      return Err(WasmHostError::PayloadTooLarge { actual_bytes: actual, max_bytes: max }.with_context(WasmErrorContext::new(&*self.plugin_name, stage).with_event(lbl.as_ref())));
    }
    Ok(())
  }

  pub(super) fn check_return_size<'a, L>(&self, label: L, actual: usize, max: usize) -> Result<(), WasmHostError>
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

  pub(super) async fn call_event_with_hops(&self, topic: &str, payload: &[u8], hops: u8) -> Result<(), WasmHostError> {
    self.check_payload_size(WasmLifecycleStage::Event, || Cow::Borrowed(topic), payload.len(), self.host.factory.spec.limits.max_payload_bytes)?;
    self
      .run_call(
        WasmLifecycleStage::Event,
        || Cow::Borrowed(topic),
        hops,
        async |live| match &live.bindings {
          LiveBindings::CordisPlugin(b) => b.cordis_plugin_guest().call_on_event(&mut live.store, topic, payload).await,
          #[cfg(feature = "wasi-http")]
          LiveBindings::WasiHttpProxy(_) => Ok(Err("component exports wasi:http/incoming-handler@0.2.0, not cordis:plugin/guest@1.0.0".to_owned())),
        },
      )
      .await
  }

  pub async fn call_service(&self, service: &str, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, WasmHostError> {
    self.call_service_bytes(service, method, &payload).await
  }

  pub async fn call_service_bytes(&self, service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, WasmHostError> {
    let label = || Cow::Owned(format!("{service}.{method}"));
    let max = self.host.factory.spec.limits.max_payload_bytes;
    self.check_payload_size(WasmLifecycleStage::Call, label, payload.len(), max)?;
    let bytes = self
      .run_call(WasmLifecycleStage::Call, label, 0, async |live| match &live.bindings {
        LiveBindings::CordisPlugin(b) => b.cordis_plugin_guest().call_on_call(&mut live.store, service, method, payload).await,
        #[cfg(feature = "wasi-http")]
        LiveBindings::WasiHttpProxy(_) => Ok(Err("component exports wasi:http/incoming-handler@0.2.0, not cordis:plugin/guest@1.0.0".to_owned())),
      })
      .await?;
    self.check_return_size(label, bytes.len(), max)?;
    Ok(bytes)
  }

  #[cfg(feature = "wasi-http")]
  pub async fn handle_wasi_http_request(&self, req: WasiHttpIncomingRequestData) -> Result<WasiHttpOutgoingResponseData, WasmHostError> {
    let label = || Cow::Borrowed("wasi:http/incoming-handler.handle");
    let max = self.host.factory.spec.limits.max_payload_bytes;
    self.check_payload_size(WasmLifecycleStage::Call, label, req.body.len(), max)?;
    let resp = self
      .run_call(WasmLifecycleStage::Call, label, 0, async |live| {
        let LiveBindings::WasiHttpProxy(proxy) = &live.bindings else {
          return Ok(Err("component exports cordis:plugin/guest@1.0.0, not wasi:http/incoming-handler@0.2.0".to_owned()));
        };
        let (req_res, out_res) = wasi_http::push_incoming_request_and_outparam(live.store.data_mut(), req)?;
        proxy.wasi_http_incoming_handler().call_handle(&mut live.store, req_res, out_res).await?;
        match live.store.data_mut().wasi_http_tasks.take_buffered_response() {
          Some(Ok(captured)) => Ok(wasi_http::finalize_captured_response(captured)),
          Some(Err(code)) => Ok(Err(format!("wasi:http response error: {code:?}"))),
          None => Ok(Err("wasi:http response-outparam dropped without setting response (http-response-incomplete)".to_owned())),
        }
      })
      .await?;
    self.check_return_size(label, resp.body.len(), max)?;
    Ok(resp)
  }

  #[cfg(feature = "wasi-http")]
  pub async fn handle_wasi_http_request_streaming(&self, req: WasiHttpStreamingIncomingRequest) -> Result<WasiHttpStreamingOutgoingResponse, WasmHostError> {
    let stage = WasmLifecycleStage::Call;
    let label_str = "wasi:http/incoming-handler.handle";
    let err_ctx = || WasmErrorContext::new(&*self.plugin_name, stage).with_event(label_str);
    let timeout = self.host.factory.spec.limits.max_call_duration;
    let CheckedOutInstance { mut live, permit, next_stack, deadline, dispose_rx } = self.checkout_instance_owned(stage, &|| Cow::Borrowed(label_str)).await?;
    if !matches!(live.bindings, LiveBindings::WasiHttpProxy(_)) {
      let mut idle = lock(&self.host.idle);
      if idle.len() < self.host.max_concurrent {
        idle.push_back(live);
      }
      return Err(WasmHostError::GuestError("component exports cordis:plugin/guest@1.0.0, not wasi:http/incoming-handler@0.2.0".to_owned()).with_context(err_ctx()));
    }
    let initial_fuel = match live.arm_invocation(live.limits.initial_fuel, 0) {
      Ok(fuel) => fuel,
      Err(err) => {
        drop(live);
        return Err(contextualize_wasmtime_error(&self.plugin_name, stage, Some(label_str), &self.host.factory.spec.limits, err, None));
      }
    };
    let inbound_cap = self.host.factory.spec.limits.max_inbound_stream_bytes;
    let effective_max_body = if req.max_body_bytes > 0 { req.max_body_bytes.min(inbound_cap) } else { self.host.factory.spec.limits.max_payload_bytes.min(inbound_cap) };
    let inbound_overflowed = Arc::new(AtomicBool::new(false));
    let (req_res, out_res, mut resp_rx) = match wasi_http::push_streaming_incoming_request_and_outparam(live.store.data_mut(), req, effective_max_body, Arc::clone(&inbound_overflowed)) {
      Ok(handles) => handles,
      Err(err) => {
        drop(live);
        return Err(contextualize_wasmtime_error(&self.plugin_name, stage, Some(label_str), &self.host.factory.spec.limits, err, None));
      }
    };

    let (client_drop_tx, client_drop_rx) = tokio::sync::oneshot::channel::<()>();
    let mut client_cancel = wasi_http::ClientCancelGuard::new(client_drop_tx);
    let (bg_done_tx, mut bg_done_rx) = tokio::sync::oneshot::channel::<Result<(), WasmHostError>>();
    let host = Arc::clone(&self.host);
    let plugin_name = Arc::clone(&self.plugin_name);
    let started = host.factory.spec.observer.as_ref().map(|_| Instant::now());
    let bg_overflow = Arc::clone(&inbound_overflowed);

    tokio::spawn(async move {
      struct StreamingInvocationGuard {
        observer: Option<WasmPluginObserver>,
        started: Option<Instant>,
        recorded: bool,
      }
      impl StreamingInvocationGuard {
        fn record(&mut self, live: &LivePluginInstance, initial_fuel: u64, err: Option<&WasmHostError>) {
          if self.recorded {
            return;
          }
          self.recorded = true;
          if let (Some(obs), Some(started)) = (&self.observer, self.started) {
            let rem = live.store.get_fuel().unwrap_or(initial_fuel);
            obs.record_invocation(initial_fuel.saturating_sub(rem), u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
            if let Some(e) = err {
              obs.record_error(e);
            }
          }
        }
        fn disarm(&mut self) {
          self.recorded = true;
        }
      }
      impl Drop for StreamingInvocationGuard {
        fn drop(&mut self) {
          if !self.recorded
            && let (Some(obs), Some(started)) = (&self.observer, self.started)
          {
            obs.record_invocation(0, u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
          }
        }
      }
      let mut inv_guard = StreamingInvocationGuard { observer: host.factory.spec.observer.clone(), started, recorded: false };
      let mut deadline = deadline;
      let mut dispose_rx = dispose_rx;
      let outcome = {
        let call_fut = async {
          let LiveBindings::WasiHttpProxy(proxy) = &live.bindings else {
            return Ok(());
          };
          proxy.wasi_http_incoming_handler().call_handle(&mut live.store, req_res, out_res).await
        };
        let client_cancelled = async {
          if client_drop_rx.await.is_err() {
            std::future::pending::<()>().await;
          }
        };
        match select(
          pin!(client_cancelled),
          pin!(race_disposed_inner(&host.disposing, &host.dispose_tx, &mut dispose_rx, timeout.map(|dur| (dur, &mut deadline)), ACTIVE_PLUGIN_STACK.scope(next_stack, call_fut))),
        )
        .await
        {
          Either::Left(_) => None,
          Either::Right((outcome, _)) => Some(outcome),
        }
      };
      let Some(outcome) = outcome else {
        inv_guard.record(&live, initial_fuel, None);
        drop(live);
        return;
      };
      let err_ctx = || WasmErrorContext::new(&*plugin_name, stage).with_event(label_str);
      match outcome {
        None => {
          let err = WasmHostError::GuestError(format!("plugin \"{plugin_name}\" has been disposed")).with_context(err_ctx());
          inv_guard.record(&live, initial_fuel, Some(&err));
          let _ = bg_done_tx.send(Err(err));
          drop(live);
        }
        Some(Err(dur)) => {
          let err = WasmHostError::CallTimedOut { timeout: dur }.with_context(err_ctx().with_trap(WasmTrapKind::CallTimedOut { timeout: dur }));
          inv_guard.record(&live, initial_fuel, Some(&err));
          let _ = bg_done_tx.send(Err(err));
          drop(live);
        }
        Some(Ok(Ok(()))) => {
          inv_guard.disarm();
          Self::checkin_instance(CheckinContext {
            host: &host,
            plugin_name: &plugin_name,
            live,
            permit,
            hops: 0,
            started,
            initial_fuel,
            timeout,
            deadline: &mut deadline,
            dispose_rx: &mut dispose_rx,
          })
          .await;
          let _ = bg_done_tx.send(Ok(()));
        }
        Some(Ok(Err(err))) => {
          let ex = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
          let mapped = if bg_overflow.load(Ordering::Acquire) {
            WasmHostError::PayloadTooLarge { actual_bytes: effective_max_body.saturating_add(1), max_bytes: effective_max_body }.with_context(err_ctx())
          } else {
            contextualize_wasmtime_error(&plugin_name, stage, Some(label_str), &host.factory.spec.limits, err, ex)
          };
          inv_guard.record(&live, initial_fuel, Some(&mapped));
          let _ = bg_done_tx.send(Err(mapped));
          drop(live);
        }
      }
    });

    match select(pin!(&mut resp_rx), pin!(&mut bg_done_rx)).await {
      Either::Left((Ok(Ok(captured)), _)) => wasi_http::into_streaming_response(captured, client_cancel).map_err(|msg| WasmHostError::GuestError(truncate_guest_error(msg)).with_context(err_ctx())),
      Either::Left((Ok(Err(code)), _)) => {
        client_cancel.disarm();
        if matches!(code, wasi_http::ErrorCode::HttpResponseIncomplete)
          && let Ok(Err(err)) = bg_done_rx.await
        {
          return Err(err);
        }
        if inbound_overflowed.load(Ordering::Acquire) {
          return Err(WasmHostError::PayloadTooLarge { actual_bytes: effective_max_body.saturating_add(1), max_bytes: effective_max_body }.with_context(err_ctx()));
        }
        Err(WasmHostError::GuestError(truncate_guest_error(format!("wasi:http response error: {code:?}"))).with_context(err_ctx()))
      }
      Either::Left((Err(_), _)) => {
        client_cancel.disarm();
        if let Ok(Err(err)) = bg_done_rx.await {
          return Err(err);
        }
        if inbound_overflowed.load(Ordering::Acquire) {
          return Err(WasmHostError::PayloadTooLarge { actual_bytes: effective_max_body.saturating_add(1), max_bytes: effective_max_body }.with_context(err_ctx()));
        }
        Err(WasmHostError::GuestError("wasi:http response-outparam dropped without setting response (http-response-incomplete)".to_owned()).with_context(err_ctx()))
      }
      Either::Right((Ok(Err(err)), _)) => {
        client_cancel.disarm();
        Err(err)
      }
      Either::Right((Ok(Ok(())), _)) | Either::Right((Err(_), _)) => match resp_rx.try_recv() {
        Ok(Ok(captured)) => wasi_http::into_streaming_response(captured, client_cancel).map_err(|msg| WasmHostError::GuestError(truncate_guest_error(msg)).with_context(err_ctx())),
        Ok(Err(code)) => {
          client_cancel.disarm();
          if inbound_overflowed.load(Ordering::Acquire) {
            return Err(WasmHostError::PayloadTooLarge { actual_bytes: effective_max_body.saturating_add(1), max_bytes: effective_max_body }.with_context(err_ctx()));
          }
          Err(WasmHostError::GuestError(truncate_guest_error(format!("wasi:http response error: {code:?}"))).with_context(err_ctx()))
        }
        Err(_) => {
          client_cancel.disarm();
          if inbound_overflowed.load(Ordering::Acquire) {
            return Err(WasmHostError::PayloadTooLarge { actual_bytes: effective_max_body.saturating_add(1), max_bytes: effective_max_body }.with_context(err_ctx()));
          }
          Err(WasmHostError::GuestError("wasi:http response-outparam dropped without setting response (http-response-incomplete)".to_owned()).with_context(err_ctx()))
        }
      },
    }
  }

  pub async fn call_service_typed<Req: Serialize + ?Sized, Res: DeserializeOwned>(&self, service: &str, method: &str, req: &Req) -> Result<Res, WasmHostError> {
    let payload = encode_postcard(req)?;
    let bytes = self.call_service_bytes(service, method, &payload).await?;
    decode_postcard(&bytes).map_err(|e| e.with_context(self.decode_ctx(Some(&format!("{service}.{method}")))))
  }

  #[cfg(feature = "wasi-http")]
  #[doc(hidden)]
  pub fn wasi_http_peak_tracked_resources(&self) -> usize {
    self.host.wasi_http_peak_tracked.load(Ordering::Relaxed)
  }

  pub async fn is_alive(&self) -> bool {
    !self.host.disposing.load(Ordering::Acquire) && !self.host.disposed.load(Ordering::Acquire)
  }

  pub fn health(&self) -> WasmPluginHealth {
    if self.host.disposed.load(Ordering::Acquire) {
      WasmPluginHealth::Disposed
    } else if self.host.disposing.load(Ordering::Acquire) || self.host.factory.aborted.load(Ordering::Acquire) {
      WasmPluginHealth::Aborted
    } else {
      WasmPluginHealth::Healthy
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WasmPluginHealth {
  Healthy,
  Aborted,
  Disposed,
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

#[derive(Clone, Default)]
pub struct WasmPluginHandleSlot {
  pub(super) inner: Arc<RwLock<Option<WasmPluginHandle>>>,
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

#[derive(Default)]
pub(super) struct ObserverInner {
  // Type-erased `WasmPluginHandle` to break auto-trait (`Send`/`Sync`) recursion
  // through `WasmPluginObserver -> WasmPluginHandle -> InstancePool -> Context`.
  pub(super) latest_handle: Mutex<Option<Box<dyn std::any::Any + Send + Sync>>>,
  pub(super) dropped_events: AtomicU64,
  pub(super) error_count: AtomicU64,
  pub(super) invocation_count: AtomicU64,
  pub(super) total_fuel_consumed: AtomicU64,
  pub(super) last_fuel_consumed: AtomicU64,
  pub(super) total_latency_us: AtomicU64,
  pub(super) max_latency_us: AtomicU64,
  pub(super) has_drop_hook: AtomicBool,
  pub(super) has_error_hook: AtomicBool,
  pub(super) on_event_dropped: Mutex<Option<WasmEventDropHook>>,
  pub(super) on_error: Mutex<Option<WasmPluginErrorHook>>,
}

#[derive(Clone, Default)]
pub struct WasmPluginObserver {
  pub(super) inner: Arc<ObserverInner>,
}

macro_rules! observer_atomic_getters {
  ($($fn:ident => $field:ident),+ $(,)?) => {
    impl WasmPluginObserver {
      $(
        pub fn $fn(&self) -> u64 {
          self.inner.$field.load(Ordering::Acquire)
        }
      )+
    }
  };
}
observer_atomic_getters!(
  dropped_event_count => dropped_events,
  error_count => error_count,
  invocation_count => invocation_count,
  total_fuel_consumed => total_fuel_consumed,
  last_fuel_consumed => last_fuel_consumed,
  total_latency_us => total_latency_us,
  max_latency_us => max_latency_us,
);

impl WasmPluginObserver {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn latest_handle(&self) -> Option<WasmPluginHandle> {
    lock(&self.inner.latest_handle).as_ref().and_then(|h| h.downcast_ref::<WasmPluginHandle>()).cloned()
  }
  pub fn snapshot(&self) -> WasmPluginMetricsSnapshot {
    let invocation_count = self.invocation_count();
    let total_latency_us = self.total_latency_us();
    WasmPluginMetricsSnapshot {
      dropped_events: self.dropped_event_count(),
      error_count: self.error_count(),
      invocation_count,
      total_fuel_consumed: self.total_fuel_consumed(),
      last_fuel_consumed: self.last_fuel_consumed(),
      total_latency_us,
      max_latency_us: self.max_latency_us(),
      avg_latency_us: total_latency_us.checked_div(invocation_count).unwrap_or(0),
    }
  }
  pub fn reset_metrics(&self) {
    for counter in [
      &self.inner.dropped_events, &self.inner.error_count, &self.inner.invocation_count, &self.inner.total_fuel_consumed, &self.inner.last_fuel_consumed, &self.inner.total_latency_us,
      &self.inner.max_latency_us,
    ] {
      counter.swap(0, Ordering::AcqRel);
    }
  }
  pub fn with_on_event_dropped<F: Fn(&str) + Send + Sync + 'static>(self, h: F) -> Self {
    *lock(&self.inner.on_event_dropped) = Some(Arc::new(h));
    self.inner.has_drop_hook.store(true, Ordering::Release);
    self
  }
  pub fn with_on_error<F: Fn(&WasmHostError) + Send + Sync + 'static>(self, h: F) -> Self {
    *lock(&self.inner.on_error) = Some(Arc::new(h));
    self.inner.has_error_hook.store(true, Ordering::Release);
    self
  }
  pub(super) fn record_handle(&self, h: WasmPluginHandle) {
    *lock(&self.inner.latest_handle) = Some(Box::new(h));
  }
  pub(super) fn record_dropped_event(&self, topic: &str) {
    self.inner.dropped_events.fetch_add(1, Ordering::Release);
    if self.inner.has_drop_hook.load(Ordering::Acquire)
      && let Some(h) = lock(&self.inner.on_event_dropped).clone()
    {
      h(topic);
    }
  }
  #[inline]
  pub(super) fn record_invocation(&self, fuel: u64, us: u64) {
    self.inner.invocation_count.fetch_add(1, Ordering::Relaxed);
    if fuel != 0 {
      self.inner.total_fuel_consumed.fetch_add(fuel, Ordering::Relaxed);
    }
    self.inner.last_fuel_consumed.store(fuel, Ordering::Relaxed);
    if us != 0 {
      self.inner.total_latency_us.fetch_add(us, Ordering::Relaxed);
      if us > self.inner.max_latency_us.load(Ordering::Relaxed) {
        self.inner.max_latency_us.fetch_max(us, Ordering::Relaxed);
      }
    }
  }
  pub(super) fn record_error(&self, err: &WasmHostError) {
    self.inner.error_count.fetch_add(1, Ordering::Release);
    if self.inner.has_error_hook.load(Ordering::Acquire)
      && let Some(h) = lock(&self.inner.on_error).clone()
    {
      h(err);
    }
  }
}

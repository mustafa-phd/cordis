#[cfg(feature = "wasi-http")]
use super::wasi_http::{self, WasiHttpIncomingRequestData, WasiHttpOutgoingResponseData, WasiHttpStreamingIncomingRequest, WasiHttpStreamingOutgoingResponse};
use super::{
  WasmComponentWorld, bindings,
  engine::{LivePluginInstance, PluginInstanceHost, contextualize_wasmtime_error},
  store::{WasmStoreState, reconcile_wasi_fuel},
};
use crate::{
  abi::{WasmPluginAbiVersion, decode_postcard, encode_postcard},
  error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind},
};
use cordis_core::lock::{lock, read, write};
use cordis_integrity::Blake3Hash;
use futures_util::future::{Either, select};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
  borrow::Cow,
  collections::{BTreeMap, HashMap},
  pin::pin,
  sync::atomic::{AtomicBool, AtomicU64, Ordering},
  sync::{Arc, Mutex, RwLock},
  time::{Duration, Instant},
};
use tokio::sync::watch;
use wasmtime::{AsContextMut, Store};
pub(super) type WasmEventDropHook = Arc<dyn Fn(&str) + Send + Sync + 'static>;
pub(super) type WasmPluginErrorHook = Arc<dyn Fn(&WasmHostError) + Send + Sync + 'static>;
pub(super) const MAX_GUEST_ERROR_BYTES: usize = 4 * 1024;
const FALLBACK_CHECKIN_DISPOSE_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) fn truncate_guest_error(msg: String) -> String {
  let mut msg = msg;
  if msg.len() > MAX_GUEST_ERROR_BYTES {
    msg.truncate(msg.floor_char_boundary(MAX_GUEST_ERROR_BYTES));
  }
  msg
}
struct CheckedOutInstance<P> {
  live: LivePluginInstance,
  permit: P,
  next_stack: ActivePluginStack,
  deadline: Option<Option<tokio::time::Instant>>,
  dispose_rx: Option<watch::Receiver<bool>>,
}
#[derive(Clone)]
pub(super) struct CachedCompiledPlugin {
  pub(super) plugin_pre: Arc<PluginPre>,
}
pub(super) enum PluginPre {
  CordisPlugin(bindings::PluginPre<WasmStoreState>),
  #[cfg(feature = "wasi-http")]
  WasiHttpProxy(wasi_http::WasiHttpProxyPre),
  WasiCliCommand(wasmtime_wasi::p2::bindings::CommandPre<WasmStoreState>),
}
impl PluginPre {
  pub(super) fn world(&self) -> WasmComponentWorld {
    match self {
      Self::CordisPlugin(_) => WasmComponentWorld::CordisPlugin,
      #[cfg(feature = "wasi-http")]
      Self::WasiHttpProxy(_) => WasmComponentWorld::WasiHttpProxy,
      Self::WasiCliCommand(_) => WasmComponentWorld::WasiCliCommand,
    }
  }
  pub(super) async fn instantiate_async(&self, store: &mut Store<WasmStoreState>) -> wasmtime::Result<LiveBindings> {
    match self {
      Self::CordisPlugin(pre) => Ok(LiveBindings::CordisPlugin(pre.instantiate_async(store).await?)),
      #[cfg(feature = "wasi-http")]
      Self::WasiHttpProxy(pre) => Ok(LiveBindings::WasiHttpProxy(pre.instantiate_async(store).await?)),
      Self::WasiCliCommand(pre) => Ok(LiveBindings::WasiCliCommand(pre.instantiate_async(store).await?)),
    }
  }
}
pub(super) enum LiveBindings {
  CordisPlugin(bindings::Plugin),
  #[cfg(feature = "wasi-http")]
  WasiHttpProxy(wasi_http::WasiHttpProxy),
  WasiCliCommand(wasmtime_wasi::p2::bindings::Command),
}
/// Per-invocation input overrides for [`WasmPluginHandle::run_wasi_command_with`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WasiCommandInput {
  pub stdin: Option<Vec<u8>>,
  pub args: Option<Vec<String>>,
  pub env: Option<BTreeMap<String, String>>,
}
impl WasiCommandInput {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_stdin(mut self, bytes: impl Into<Vec<u8>>) -> Self {
    self.stdin = Some(bytes.into());
    self
  }
  pub fn with_args(mut self, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.args = Some(args.into_iter().map(Into::into).collect());
    self
  }
  pub fn with_env(mut self, env: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>) -> Self {
    self.env = Some(env.into_iter().map(|(k, v)| (k.into(), v.into())).collect());
    self
  }
  pub(super) fn has_overrides(&self) -> bool {
    self.stdin.is_some() || self.args.is_some() || self.env.is_some()
  }
}
/// Captured result of executing a `wasi:cli/command` component via [`WasmPluginHandle::run_wasi_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasiCommandOutput {
  pub exit_code: i32,
  pub stdout: Vec<u8>,
  pub stderr: Vec<u8>,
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
pub(crate) struct ActivePluginStack(Vec<u64>);
impl ActivePluginStack {
  #[inline]
  pub(super) fn single(fiber_id: u64) -> Self {
    Self(vec![fiber_id])
  }
  #[inline]
  pub(super) fn push_cloned(&self, fiber_id: u64) -> Self {
    let mut next = Vec::with_capacity(self.0.len() + 1);
    next.extend_from_slice(&self.0);
    next.push(fiber_id);
    Self(next)
  }
  #[inline]
  pub(crate) fn count(&self, fiber_id: u64) -> usize {
    self.0.iter().filter(|&&id| id == fiber_id).count()
  }
}
tokio::task_local! { static ACTIVE_PLUGIN_STACK: ActivePluginStack; }
pub(super) fn active_plugin_fiber_depth(fiber_id: u64) -> usize {
  ACTIVE_PLUGIN_STACK.try_with(|s| s.count(fiber_id)).unwrap_or(0)
}
pub(super) fn try_push_active_plugin_fiber(fiber_id: u64) -> Result<ActivePluginStack, usize> {
  ACTIVE_PLUGIN_STACK
    .try_with(|s| {
      let d = s.count(fiber_id);
      if d >= 1 { Err(d) } else { Ok(s.push_cloned(fiber_id)) }
    })
    .unwrap_or_else(|_| Ok(ActivePluginStack::single(fiber_id)))
}
pub(crate) fn current_active_plugin_stack() -> Option<ActivePluginStack> {
  ACTIVE_PLUGIN_STACK.try_with(Clone::clone).ok()
}
pub(super) async fn with_active_plugin_fiber<F: Future<Output = T>, T>(fiber_id: u64, fut: F) -> T {
  let next = ACTIVE_PLUGIN_STACK.try_with(|s| s.push_cloned(fiber_id)).unwrap_or_else(|_| ActivePluginStack::single(fiber_id));
  ACTIVE_PLUGIN_STACK.scope(next, fut).await
}
pub(crate) async fn with_inherited_plugin_stack<F: Future<Output = T>, T>(stack: Option<ActivePluginStack>, fut: F) -> T {
  match stack {
    Some(stack) => ACTIVE_PLUGIN_STACK.scope(stack, fut).await,
    None => fut.await,
  }
}
#[inline]
async fn poll_once_ready<T, F: Future<Output = T>>(fut: &mut std::pin::Pin<&mut F>) -> Option<T> {
  std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
    std::task::Poll::Ready(val) => std::task::Poll::Ready(Some(val)),
    std::task::Poll::Pending => std::task::Poll::Ready(None),
  })
  .await
}
#[inline]
pub(super) async fn run_with_timeout<T, F: Future<Output = T>>(timeout: Option<Duration>, fut: F) -> Result<T, Duration> {
  let Some(dur) = timeout else {
    return Ok(fut.await);
  };
  let mut fut = pin!(fut);
  if let Some(val) = poll_once_ready(&mut fut).await {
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
  if let Some(val) = poll_once_ready(&mut fut).await {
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
#[derive(Clone)]
pub struct WasmPluginHandle {
  pub(super) plugin_name: Arc<str>,
  pub(super) host: Arc<PluginInstanceHost>,
}
impl WasmPluginHandle {
  pub fn name(&self) -> &str {
    &self.plugin_name
  }
  #[cfg(feature = "bridge-template")]
  #[inline]
  pub(crate) fn fiber_id(&self) -> u64 {
    self.host.resources.fiber_id()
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
    if let Some(e) = ev { ctx.with_event(e) } else { ctx }
  }
  fn call_err_ctx(&self, stage: WasmLifecycleStage, label: &str) -> WasmErrorContext {
    WasmErrorContext::new(&*self.plugin_name, stage).with_event(label)
  }
  fn state_err(&self, stage: WasmLifecycleStage, label: &str, state: &str) -> WasmHostError {
    WasmHostError::GuestError(format!("plugin \"{}\" has been {state}", self.plugin_name)).with_context(self.call_err_ctx(stage, label))
  }
  fn timeout_err(&self, stage: WasmLifecycleStage, label: &str, timeout: Duration) -> WasmHostError {
    WasmHostError::CallTimedOut { timeout }.with_context(self.call_err_ctx(stage, label).with_trap(WasmTrapKind::CallTimedOut { timeout }))
  }
  fn reentrant_err(&self, stage: WasmLifecycleStage, label: &str, fiber_id: u64, active_depth: usize) -> WasmHostError {
    WasmHostError::ReentrantCall { plugin_name: self.plugin_name.to_string(), fiber_id, active_depth }.with_context(self.call_err_ctx(stage, label))
  }
  fn map_race_err<'a, T, L>(&self, stage: WasmLifecycleStage, label: &L, outcome: Option<Result<T, Duration>>) -> Result<T, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
  {
    match outcome {
      None => Err(self.state_err(stage, label().as_ref(), "disposed")),
      Some(Ok(v)) => Ok(v),
      Some(Err(dur)) => Err(self.timeout_err(stage, label().as_ref(), dur)),
    }
  }
  fn map_wasmtime_call_err(host: &PluginInstanceHost, plugin_name: &str, stage: WasmLifecycleStage, label: &str, live: &mut LivePluginInstance, err: wasmtime::Error) -> WasmHostError {
    let ex = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
    contextualize_wasmtime_error(plugin_name, stage, Some(label), &host.factory.spec.limits, err, ex)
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
    let next_stack = try_push_active_plugin_fiber(fiber_id).map_err(|d| self.reentrant_err(stage, label().as_ref(), fiber_id, d))?;
    let permit = match self.host.permits.try_acquire() {
      Ok(permit) => permit,
      Err(tokio::sync::TryAcquireError::Closed) => return Err(self.state_err(stage, label().as_ref(), "disposed")),
      Err(tokio::sync::TryAcquireError::NoPermits) => return Ok(None),
    };
    if self.host.disposing.load(Ordering::Acquire) {
      return Err(self.state_err(stage, label().as_ref(), "disposed"));
    }
    if self.host.factory.aborted.load(Ordering::Acquire) {
      return Err(self.state_err(stage, label().as_ref(), "aborted"));
    }
    let Some(live) = lock(&self.host.idle).pop_back() else { return Ok(None) };
    Ok(Some(CheckedOutInstance { live, permit, next_stack, deadline: None, dispose_rx: None }))
  }
  async fn checkout_instance_with_permit<'a, P, F, L>(
    &self, stage: WasmLifecycleStage, label: &L, wasi_overrides: Option<WasiCommandInput>, try_acq: impl FnOnce() -> Result<P, tokio::sync::TryAcquireError>, acq: impl FnOnce() -> F,
  ) -> Result<CheckedOutInstance<P>, WasmHostError>
  where
    F: Future<Output = Result<P, tokio::sync::AcquireError>>,
    L: Fn() -> Cow<'a, str>,
  {
    let disposed = || self.state_err(stage, label().as_ref(), "disposed");
    if self.host.disposing.load(Ordering::Acquire) {
      return Err(disposed());
    }
    let fiber_id = self.host.resources.fiber_id();
    let (next_stack, timeout) = (try_push_active_plugin_fiber(fiber_id).map_err(|d| self.reentrant_err(stage, label().as_ref(), fiber_id, d))?, self.host.factory.spec.limits.max_call_duration);
    let (mut deadline, mut dispose_rx) = (None, None);
    let permit = match try_acq() {
      Ok(permit) => permit,
      Err(tokio::sync::TryAcquireError::Closed) => return Err(disposed()),
      Err(tokio::sync::TryAcquireError::NoPermits) => {
        let raced = race_disposed_inner(&self.host.disposing, &self.host.dispose_tx, &mut dispose_rx, timeout.map(|dur| (dur, &mut deadline)), acq()).await;
        self.map_race_err(stage, label, raced)?.map_err(|_| disposed())?
      }
    };
    self.finish_checkout(stage, label, permit, next_stack, CallRaceState { timeout, deadline, dispose_rx }, wasi_overrides).await
  }
  #[cold]
  async fn checkout_instance_slow<'a, 'b, L>(
    &'b self, stage: WasmLifecycleStage, label: &L, wasi_overrides: Option<WasiCommandInput>,
  ) -> Result<CheckedOutInstance<tokio::sync::SemaphorePermit<'b>>, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
  {
    self.checkout_instance_with_permit(stage, label, wasi_overrides, || self.host.permits.try_acquire(), || self.host.permits.acquire()).await
  }
  #[cfg(feature = "wasi-http")]
  async fn checkout_instance_owned<'a, L>(&self, stage: WasmLifecycleStage, label: &L) -> Result<CheckedOutInstance<tokio::sync::OwnedSemaphorePermit>, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
  {
    self.checkout_instance_with_permit(stage, label, None, || Arc::clone(&self.host.permits).try_acquire_owned(), || Arc::clone(&self.host.permits).acquire_owned()).await
  }
  fn drain_expired_idle(idle: &mut std::collections::VecDeque<LivePluginInstance>, now: tokio::time::Instant) -> Vec<LivePluginInstance> {
    let mut expired = Vec::new();
    while idle.front().is_some_and(|inst| inst.is_idle_expired(now)) {
      if let Some(inst) = idle.pop_front() {
        expired.push(inst);
      }
    }
    expired
  }
  async fn finish_checkout<'a, P, L>(
    &self, stage: WasmLifecycleStage, label: &L, permit: P, next_stack: ActivePluginStack, race: CallRaceState, wasi_overrides: Option<WasiCommandInput>,
  ) -> Result<CheckedOutInstance<P>, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
  {
    let CallRaceState { timeout, mut deadline, mut dispose_rx } = race;
    let disposed = || self.state_err(stage, label().as_ref(), "disposed");
    if self.host.disposing.load(Ordering::Acquire) {
      return Err(disposed());
    }
    if self.host.factory.aborted.load(Ordering::Acquire) {
      return Err(self.state_err(stage, label().as_ref(), "aborted"));
    }
    let (popped, expired) = if wasi_overrides.is_some() {
      (None, Vec::new())
    } else if self.host.factory.spec.limits.idle_ttl.is_some() {
      let mut idle = lock(&self.host.idle);
      let expired = Self::drain_expired_idle(&mut idle, tokio::time::Instant::now());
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
      let raced = race_disposed_inner(&self.host.disposing, &self.host.dispose_tx, &mut dispose_rx, timeout.map(|dur| (dur, &mut deadline)), dispose_fut).await;
      self.map_race_err(stage, label, raced)?;
    }
    let live = match popped {
      Some(l) => l,
      None => {
        if let Some(dur) = timeout {
          deadline.get_or_insert_with(|| tokio::time::Instant::now().checked_add(dur));
        }
        let inst_fut = ACTIVE_PLUGIN_STACK.scope(next_stack.clone(), self.host.factory.instantiate_and_apply_with(true, wasi_overrides));
        self.map_race_err(stage, label, race_disposed_inner(&self.host.disposing, &self.host.dispose_tx, &mut dispose_rx, timeout.map(|dur| (dur, &mut deadline)), inst_fut).await)??
      }
    };
    Ok(CheckedOutInstance { live, permit, next_stack, deadline, dispose_rx })
  }
  fn record_obs(host: &PluginInstanceHost, live: &LivePluginInstance, started: Option<Instant>, initial_fuel: u64, on_timeout: bool) {
    let (Some(obs), Some(started)) = (&host.factory.spec.observer, started) else {
      return;
    };
    let pending = live.store.data().pending_wasi_fuel.load(Ordering::Relaxed);
    let consumed = live.store.get_fuel().map_or_else(|_| if on_timeout { live.limits.initial_fuel.unwrap_or(0) } else { pending }, |rem| initial_fuel.saturating_sub(rem).saturating_add(pending));
    obs.record_invocation(consumed, u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
  }
  #[inline]
  fn checkin_sync<P>(
    host: &PluginInstanceHost, mut live: LivePluginInstance, permit: P, hops: u8, started: Option<Instant>, initial_fuel: u64,
  ) -> (Vec<LivePluginInstance>, Option<LivePluginInstance>) {
    Self::record_obs(host, &live, started, initial_fuel, false);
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
      let expired = now.map_or_else(Vec::new, |t| Self::drain_expired_idle(&mut idle, t));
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
  #[inline]
  async fn checkin_and_dispose<P>(
    host: &PluginInstanceHost, plugin_name: &str, live: LivePluginInstance, permit: P, meta: (u8, Option<Instant>, u64, Option<Duration>), deadline: &mut Option<Option<tokio::time::Instant>>,
    dispose_rx: &mut Option<watch::Receiver<bool>>,
  ) {
    let (hops, started, initial_fuel, timeout) = meta;
    let (expired, discarded) = Self::checkin_sync(host, live, permit, hops, started, initial_fuel);
    if !expired.is_empty() || discarded.is_some() {
      Self::dispose_checked_in(host, plugin_name, expired, discarded, timeout, deadline, dispose_rx).await;
    }
  }
  async fn run_invocation<'a, T, R, L, F, Post>(&self, stage: WasmLifecycleStage, label: L, hops: u8, f: F, post: Post) -> Result<R, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
    F: AsyncFnOnce(&mut LivePluginInstance) -> Result<T, wasmtime::Error>,
    Post: FnOnce(&mut LivePluginInstance, T) -> Result<R, WasmHostError>,
  {
    self.run_invocation_with_overrides(stage, label, hops, None, f, post).await
  }
  async fn run_invocation_with_overrides<'a, T, R, L, F, Post>(
    &self, stage: WasmLifecycleStage, label: L, hops: u8, wasi_overrides: Option<WasiCommandInput>, f: F, post: Post,
  ) -> Result<R, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
    F: AsyncFnOnce(&mut LivePluginInstance) -> Result<T, wasmtime::Error>,
    Post: FnOnce(&mut LivePluginInstance, T) -> Result<R, WasmHostError>,
  {
    let timeout = self.host.factory.spec.limits.max_call_duration;
    let CheckedOutInstance { mut live, permit, next_stack, mut deadline, mut dispose_rx } = if wasi_overrides.is_none() {
      match self.try_checkout_fast(stage, &label)? {
        Some(checked_out) => checked_out,
        None => self.checkout_instance_slow(stage, &label, None).await?,
      }
    } else {
      self.checkout_instance_slow(stage, &label, wasi_overrides).await?
    };
    let initial_fuel =
      live.arm_invocation(live.limits.initial_fuel, hops).map_err(|err| contextualize_wasmtime_error(&self.plugin_name, stage, Some(label().as_ref()), &self.host.factory.spec.limits, err, None))?;
    let started = self.host.factory.spec.observer.as_ref().map(|_| Instant::now());
    let call_outcome =
      race_disposed_inner(&self.host.disposing, &self.host.dispose_tx, &mut dispose_rx, timeout.map(|dur| (dur, &mut deadline)), ACTIVE_PLUGIN_STACK.scope(next_stack, f(&mut live))).await;
    let result = match call_outcome {
      None => return Err(self.state_err(stage, label().as_ref(), "disposed")),
      Some(Ok(res)) => res,
      Some(Err(dur)) => {
        let _ = reconcile_wasi_fuel(&mut live.store.as_context_mut());
        Self::record_obs(&self.host, &live, started, initial_fuel, true);
        return Err(self.timeout_err(stage, label().as_ref(), dur));
      }
    };
    let fuel_res = reconcile_wasi_fuel(&mut live.store.as_context_mut());
    match result.and_then(|val| fuel_res.map(|()| val)) {
      Ok(val) => {
        let out = post(&mut live, val);
        Self::checkin_and_dispose(&self.host, &self.plugin_name, live, permit, (hops, started, initial_fuel, timeout), &mut deadline, &mut dispose_rx).await;
        out
      }
      Err(err) => {
        Self::record_obs(&self.host, &live, started, initial_fuel, false);
        Err(Self::map_wasmtime_call_err(&self.host, &self.plugin_name, stage, label().as_ref(), &mut live, err))
      }
    }
  }
  pub(super) async fn run_call<'a, T, L, F>(&self, stage: WasmLifecycleStage, label: L, hops: u8, f: F) -> Result<T, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
    F: AsyncFnOnce(&mut LivePluginInstance) -> Result<Result<T, String>, wasmtime::Error>,
  {
    self
      .run_invocation(stage, &label, hops, f, |_, guest_res| guest_res.map_err(|msg| WasmHostError::GuestError(truncate_guest_error(msg)).with_context(self.call_err_ctx(stage, label().as_ref()))))
      .await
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
      for mut inst in expired_on_checkin.into_iter().chain(discarded) {
        if host.disposing.load(Ordering::Acquire) || host.factory.aborted.load(Ordering::Acquire) {
          drop(inst);
          break;
        }
        let _ = inst.dispose(plugin_name, false, effective_dl).await;
      }
    };
    let _ = race_disposed_inner(&host.disposing, &host.dispose_tx, dispose_rx, dispose_timeout, dispose_fut).await;
  }
  pub(super) fn check_payload_size<'a, L>(&self, stage: WasmLifecycleStage, label: L, actual: usize, max: usize) -> Result<(), WasmHostError>
  where
    L: FnOnce() -> Cow<'a, str>,
  {
    if actual > max {
      return Err(WasmHostError::PayloadTooLarge { actual_bytes: actual, max_bytes: max }.with_context(self.call_err_ctx(stage, label().as_ref())));
    }
    Ok(())
  }
  pub(super) fn check_return_size<'a, L>(&self, label: L, actual: usize, max: usize) -> Result<(), WasmHostError>
  where
    L: FnOnce() -> Cow<'a, str>,
  {
    self.check_payload_size(WasmLifecycleStage::Decode, label, actual, max)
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
          LiveBindings::WasiCliCommand(_) => Ok(Err("component exports wasi:cli/run@0.2.x, not cordis:plugin/guest@1.0.0".to_owned())),
        },
      )
      .await
  }
  pub async fn call_service(&self, service: &str, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, WasmHostError> {
    self.call_service_bytes(service, method, &payload).await
  }
  pub async fn call_service_bytes(&self, service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, WasmHostError> {
    let (label, max) = (|| Cow::Owned(format!("{service}.{method}")), self.host.factory.spec.limits.max_payload_bytes);
    self.check_payload_size(WasmLifecycleStage::Call, label, payload.len(), max)?;
    let bytes = self
      .run_call(WasmLifecycleStage::Call, label, 0, async |live| match &live.bindings {
        LiveBindings::CordisPlugin(b) => b.cordis_plugin_guest().call_on_call(&mut live.store, service, method, payload).await,
        #[cfg(feature = "wasi-http")]
        LiveBindings::WasiHttpProxy(_) => Ok(Err("component exports wasi:http/incoming-handler@0.2.0, not cordis:plugin/guest@1.0.0".to_owned())),
        LiveBindings::WasiCliCommand(_) => Ok(Err("component exports wasi:cli/run@0.2.x, not cordis:plugin/guest@1.0.0".to_owned())),
      })
      .await?;
    self.check_return_size(label, bytes.len(), max)?;
    Ok(bytes)
  }
  fn validate_wasi_command_input(&self, input: &WasiCommandInput, stage: WasmLifecycleStage, label: &str) -> Result<(), WasmHostError> {
    let spec = &self.host.factory.spec;
    let (limits, wp) = (&spec.limits, &spec.wasi_policy.policy);
    let err_ctx = || self.call_err_ctx(stage, label);
    let denied = |msg: String| WasmHostError::CapabilityDenied(msg).with_context(err_ctx());
    let invalid = |msg: String| WasmHostError::InvalidManifest(msg).with_context(err_ctx());
    if let Some(ref stdin) = input.stdin {
      if !wp.allow_stdin {
        return Err(denied(format!("plugin \"{}\" is not permitted to receive WASI stdin (wasi.allow_stdin is false)", self.plugin_name)));
      }
      self.check_payload_size(stage, || Cow::Borrowed(label), stdin.len(), limits.max_payload_bytes)?;
    }
    if let Some(ref args) = input.args {
      if !limits.wasi_allow_args {
        return Err(denied(format!("plugin \"{}\" is not permitted to receive WASI args (wasi_allow_args is false)", self.plugin_name)));
      }
      if args.len() > limits.max_wasi_args {
        return Err(denied(format!("plugin \"{}\" WASI args count ({}) exceeds max_wasi_args ({})", self.plugin_name, args.len(), limits.max_wasi_args)));
      }
      let mut total = 0usize;
      for arg in args {
        if arg.as_bytes().contains(&0) {
          return Err(invalid("wasi.args entry cannot contain NUL".to_owned()));
        }
        total = total.saturating_add(arg.len());
      }
      self.check_payload_size(stage, || Cow::Borrowed(label), total, limits.max_payload_bytes)?;
    }
    if let Some(ref env) = input.env {
      if !limits.wasi_allow_env {
        return Err(denied(format!("plugin \"{}\" is not permitted to receive WASI env (wasi_allow_env is false)", self.plugin_name)));
      }
      let merged_count = wp.env.len().saturating_add(env.keys().filter(|k| !wp.env.contains_key(*k)).count());
      if merged_count > limits.max_wasi_env_entries {
        return Err(denied(format!("plugin \"{}\" WASI env entry count ({merged_count}) exceeds max_wasi_env_entries ({})", self.plugin_name, limits.max_wasi_env_entries)));
      }
      let mut total = 0usize;
      for (k, v) in env {
        if k.trim().is_empty() {
          return Err(invalid("wasi.env key cannot be empty".to_owned()));
        }
        if k.as_bytes().iter().any(|&b| b == b'=' || b == 0) {
          return Err(invalid(format!("wasi.env key {k:?} cannot contain '=' or NUL")));
        }
        if v.as_bytes().contains(&0) {
          return Err(invalid(format!("wasi.env value for key {k:?} cannot contain NUL")));
        }
        total = total.saturating_add(k.len()).saturating_add(v.len());
      }
      self.check_payload_size(stage, || Cow::Borrowed(label), total, limits.max_payload_bytes)?;
    }
    Ok(())
  }
  pub async fn run_wasi_command(&self) -> Result<WasiCommandOutput, WasmHostError> {
    self.run_wasi_command_with(WasiCommandInput::default()).await
  }
  pub async fn run_wasi_command_with(&self, input: WasiCommandInput) -> Result<WasiCommandOutput, WasmHostError> {
    let (stage, label_str) = (WasmLifecycleStage::Call, "wasi:cli/run.run");
    self.validate_wasi_command_input(&input, stage, label_str)?;
    let overrides = input.has_overrides().then_some(input);
    self
      .run_invocation_with_overrides(
        stage,
        || Cow::Borrowed(label_str),
        0,
        overrides,
        async |live| {
          let LiveBindings::WasiCliCommand(cmd) = &live.bindings else {
            return Ok(None);
          };
          match cmd.wasi_cli_run().call_run(&mut live.store).await {
            Ok(Ok(())) => Ok(Some(0)),
            Ok(Err(())) => Ok(Some(1)),
            Err(err) => match err.downcast_ref::<wasmtime_wasi::I32Exit>() {
              Some(exit) => Ok(Some(exit.0)),
              None => Err(err),
            },
          }
        },
        |live, exit_code| {
          let Some(exit_code) = exit_code else {
            return Err(WasmHostError::GuestError("component does not export wasi:cli/run@0.2.x".to_owned()).with_context(self.call_err_ctx(stage, label_str)));
          };
          let (stdout, stderr) = live.store.data_mut().take_stdio_and_emit();
          Ok(WasiCommandOutput { exit_code, stdout, stderr })
        },
      )
      .await
  }
  #[cfg(feature = "wasi-http")]
  pub async fn handle_wasi_http_request(&self, req: WasiHttpIncomingRequestData) -> Result<WasiHttpOutgoingResponseData, WasmHostError> {
    let (label, max) = (|| Cow::Borrowed("wasi:http/incoming-handler.handle"), self.host.factory.spec.limits.max_payload_bytes);
    self.check_payload_size(WasmLifecycleStage::Call, label, req.body.len(), max)?;
    let resp = self
      .run_call(WasmLifecycleStage::Call, label, 0, async |live| {
        let LiveBindings::WasiHttpProxy(proxy) = &live.bindings else {
          return Ok(Err("component exports cordis:plugin/guest@1.0.0, not wasi:http/incoming-handler@0.2.0".to_owned()));
        };
        let (req_res, out_res) = wasi_http::push_incoming_request_and_outparam(live.store.data_mut(), req)?;
        proxy.call_handle(&mut live.store, req_res, out_res).await?;
        match live.store.data_mut().wasi_http_tasks.take_buffered_response() {
          Some(Ok(captured)) => Ok(wasi_http::finalize_captured_response(captured)),
          Some(Err(err)) => Ok(Err(err.into_message())),
          None => Ok(Err("wasi:http response-outparam dropped without setting response (http-response-incomplete)".to_owned())),
        }
      })
      .await?;
    self.check_return_size(label, resp.body.len(), max)?;
    Ok(resp)
  }
  #[cfg(feature = "wasi-http")]
  pub async fn handle_wasi_http_request_streaming(&self, req: WasiHttpStreamingIncomingRequest) -> Result<WasiHttpStreamingOutgoingResponse, WasmHostError> {
    let (stage, label_str) = (WasmLifecycleStage::Call, "wasi:http/incoming-handler.handle");
    let (err_ctx, timeout) = (|| WasmErrorContext::new(&*self.plugin_name, stage).with_event(label_str), self.host.factory.spec.limits.max_call_duration);
    let CheckedOutInstance { mut live, permit, next_stack, deadline, dispose_rx } = self.checkout_instance_owned(stage, &|| Cow::Borrowed(label_str)).await?;
    if !matches!(live.bindings, LiveBindings::WasiHttpProxy(_)) {
      let mut idle = lock(&self.host.idle);
      if idle.len() < self.host.max_concurrent {
        idle.push_back(live);
      }
      return Err(WasmHostError::GuestError("component exports cordis:plugin/guest@1.0.0, not wasi:http/incoming-handler@0.2.0".to_owned()).with_context(err_ctx()));
    }
    let (initial_fuel, req_res, out_res, outparam_slot, effective_max_body, inbound_overflowed) = {
      let inbound_cap = self.host.factory.spec.limits.max_inbound_stream_bytes;
      let effective_max_body = if req.max_body_bytes > 0 { req.max_body_bytes.min(inbound_cap) } else { self.host.factory.spec.limits.max_payload_bytes.min(inbound_cap) };
      let inbound_overflowed = Arc::new(AtomicBool::new(false));
      let init = live
        .arm_invocation(live.limits.initial_fuel, 0)
        .and_then(|fuel| wasi_http::push_streaming_incoming_request_and_outparam(live.store.data_mut(), req, effective_max_body, Arc::clone(&inbound_overflowed)).map(|(r, o, s)| (fuel, r, o, s)));
      match init {
        Ok((fuel, r, o, s)) => (fuel, r, o, s, effective_max_body, inbound_overflowed),
        Err(err) => {
          drop(live);
          return Err(contextualize_wasmtime_error(&self.plugin_name, stage, Some(label_str), &self.host.factory.spec.limits, err, None));
        }
      }
    };
    let (host, plugin_name, bg_overflow) = (Arc::clone(&self.host), Arc::clone(&self.plugin_name), Arc::clone(&inbound_overflowed));
    let started = host.factory.spec.observer.as_ref().map(|_| Instant::now());
    type StreamingCallFut = std::pin::Pin<Box<dyn Future<Output = Result<(), WasmHostError>> + Send + 'static>>;
    let mut call_fut: Option<StreamingCallFut> = Some(Box::pin(async move {
      struct StreamingInvocationGuard {
        observer: Option<WasmPluginObserver>,
        started: Option<Instant>,
        recorded: bool,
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
      let record_err = |guard: &mut StreamingInvocationGuard, live: &LivePluginInstance, err: &WasmHostError| {
        guard.recorded = true;
        Self::record_obs(&host, live, started, initial_fuel, false);
        if let Some(obs) = &guard.observer {
          obs.record_error(err);
        }
      };
      let (mut deadline, mut dispose_rx) = (deadline, dispose_rx);
      let outcome = {
        let call_fut = async {
          let LiveBindings::WasiHttpProxy(proxy) = &live.bindings else {
            return Ok(());
          };
          proxy.call_handle(&mut live.store, req_res, out_res).await
        };
        race_disposed_inner(&host.disposing, &host.dispose_tx, &mut dispose_rx, timeout.map(|dur| (dur, &mut deadline)), ACTIVE_PLUGIN_STACK.scope(next_stack, call_fut)).await
      };
      if let Some(Ok(Ok(()))) = outcome {
        if let Err(err) = reconcile_wasi_fuel(&mut live.store.as_context_mut()) {
          let mapped = Self::map_wasmtime_call_err(&host, &plugin_name, stage, label_str, &mut live, err);
          record_err(&mut inv_guard, &live, &mapped);
          return Err(mapped);
        }
        inv_guard.recorded = true;
        Self::checkin_and_dispose(&host, &plugin_name, live, permit, (0, started, initial_fuel, timeout), &mut deadline, &mut dispose_rx).await;
        return Ok(());
      }
      let _ = reconcile_wasi_fuel(&mut live.store.as_context_mut());
      let mapped = match outcome {
        None => WasmHostError::GuestError(format!("plugin \"{plugin_name}\" has been disposed")).with_context(WasmErrorContext::new(&*plugin_name, stage).with_event(label_str)),
        Some(Err(dur)) => {
          let ctx = WasmErrorContext::new(&*plugin_name, stage).with_event(label_str).with_trap(WasmTrapKind::CallTimedOut { timeout: dur });
          WasmHostError::CallTimedOut { timeout: dur }.with_context(ctx)
        }
        Some(Ok(Err(err))) => {
          if bg_overflow.load(Ordering::Acquire) {
            let _ = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
            WasmHostError::PayloadTooLarge { actual_bytes: effective_max_body.saturating_add(1), max_bytes: effective_max_body }
              .with_context(WasmErrorContext::new(&*plugin_name, stage).with_event(label_str))
          } else {
            Self::map_wasmtime_call_err(&host, &plugin_name, stage, label_str, &mut live, err)
          }
        }
        Some(Ok(Ok(()))) => return Ok(()),
      };
      record_err(&mut inv_guard, &live, &mapped);
      Err(mapped)
    }));
    enum PollOutcome {
      Finished(Result<(), WasmHostError>),
      StreamingReady(Result<wasi_http::CapturedOutgoingResponse, wasi_http::CapturedResponseError>),
    }
    let outcome = std::future::poll_fn(|cx| {
      let Some(fut) = call_fut.as_mut() else {
        return std::task::Poll::Ready(PollOutcome::Finished(Ok(())));
      };
      match fut.as_mut().poll(cx) {
        std::task::Poll::Ready(res) => {
          call_fut = None;
          std::task::Poll::Ready(PollOutcome::Finished(res))
        }
        std::task::Poll::Pending => outparam_slot.take().map_or(std::task::Poll::Pending, |c| std::task::Poll::Ready(PollOutcome::StreamingReady(c))),
      }
    })
    .await;
    let map_missing_or_code = |err: Option<wasi_http::CapturedResponseError>| -> WasmHostError {
      if inbound_overflowed.load(Ordering::Acquire) {
        return WasmHostError::PayloadTooLarge { actual_bytes: effective_max_body.saturating_add(1), max_bytes: effective_max_body }.with_context(err_ctx());
      }
      match err {
        Some(e) => WasmHostError::GuestError(e.into_message()).with_context(err_ctx()),
        None => WasmHostError::GuestError("wasi:http response-outparam dropped without setting response (http-response-incomplete)".to_owned()).with_context(err_ctx()),
      }
    };
    match outcome {
      PollOutcome::Finished(Err(err)) => Err(err),
      PollOutcome::Finished(Ok(())) => match outparam_slot.take() {
        Some(Ok(captured)) => wasi_http::into_streaming_response(captured, None).map_err(|msg| WasmHostError::GuestError(truncate_guest_error(msg)).with_context(err_ctx())),
        Some(Err(err)) => Err(map_missing_or_code(Some(err))),
        None => Err(map_missing_or_code(None)),
      },
      PollOutcome::StreamingReady(Ok(captured)) => {
        let cancel_guard = call_fut.take().map(|fut| {
          let (client_drop_tx, client_drop_rx) = tokio::sync::oneshot::channel::<()>();
          let guard = wasi_http::ClientCancelGuard::new(client_drop_tx);
          tokio::spawn(async move {
            let client_cancelled = async {
              if client_drop_rx.await.is_err() {
                std::future::pending::<()>().await;
              }
            };
            let _ = select(pin!(client_cancelled), fut).await;
          });
          guard
        });
        wasi_http::into_streaming_response(captured, cancel_guard).map_err(|msg| WasmHostError::GuestError(truncate_guest_error(msg)).with_context(err_ctx()))
      }
      PollOutcome::StreamingReady(Err(err)) => {
        if err.is_incomplete()
          && let Some(fut) = call_fut.take()
          && let Err(call_err) = fut.await
        {
          return Err(call_err);
        }
        drop(call_fut);
        Err(map_missing_or_code(Some(err)))
      }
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
  pub fn health(&self) -> WasmPluginHealth {
    if self.host.disposed.load(Ordering::Acquire) {
      WasmPluginHealth::Disposed
    } else if self.host.disposing.load(Ordering::Acquire) || self.host.factory.aborted.load(Ordering::Acquire) {
      WasmPluginHealth::Aborted
    } else {
      WasmPluginHealth::Healthy
    }
  }
  pub async fn is_alive(&self) -> bool {
    !self.host.disposing.load(Ordering::Acquire) && !self.host.disposed.load(Ordering::Acquire)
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
macro_rules! observer_atomic_getters { ($($fn:ident => $field:ident),+ $(,)?) => { impl WasmPluginObserver { $(pub fn $fn(&self) -> u64 { self.inner.$field.load(Ordering::Acquire) })+ } }; }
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
  pub(super) fn record_handle(&self, h: WasmPluginHandle) {
    *lock(&self.inner.latest_handle) = Some(Box::new(h));
  }
  pub fn snapshot(&self) -> WasmPluginMetricsSnapshot {
    let (invocation_count, total_latency_us) = (self.invocation_count(), self.total_latency_us());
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
    for c in [
      &self.inner.dropped_events, &self.inner.error_count, &self.inner.invocation_count, &self.inner.total_fuel_consumed, &self.inner.last_fuel_consumed, &self.inner.total_latency_us,
      &self.inner.max_latency_us,
    ] {
      c.swap(0, Ordering::AcqRel);
    }
  }
  pub(super) fn record_dropped_event(&self, topic: &str) {
    self.inner.dropped_events.fetch_add(1, Ordering::Release);
    if self.inner.has_drop_hook.load(Ordering::Acquire)
      && let Some(h) = lock(&self.inner.on_event_dropped).clone()
    {
      h(topic);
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
}

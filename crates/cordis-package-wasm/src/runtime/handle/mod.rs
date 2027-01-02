mod observer;
mod support;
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
type WasmEventDropHook = Arc<dyn Fn(&str) + Send + Sync + 'static>;
type WasmPluginErrorHook = Arc<dyn Fn(&WasmHostError) + Send + Sync + 'static>;
pub(super) const MAX_GUEST_ERROR_BYTES: usize = 4 * 1024;
const FALLBACK_CHECKIN_DISPOSE_TIMEOUT: Duration = Duration::from_secs(5);
pub use observer::{WasmPluginHandleSlot, WasmPluginHealth, WasmPluginMetricsSnapshot, WasmPluginObserver};
use support::{ACTIVE_PLUGIN_STACK, CallRaceState, CheckedOutInstance, ReentrantSlot, race_disposed_inner, record_active_reentrant_call, try_push_active_plugin_fiber};
pub(crate) use support::{ActivePluginStack, current_active_plugin_stack, with_inherited_plugin_stack};
pub(super) use support::{
  CachedCompiledPlugin, InFlightCompileGuard, InFlightCompileMap, InFlightCompileOutcome, InFlightCompileSender, LiveBindings, PluginPre, SinglePluginPre, VerifiedDependencyMeta, VerifiedTufMeta,
  active_plugin_fiber_depth, clear_active_reentrant_call, run_with_timeout, truncate_guest_error, with_active_plugin_fiber,
};
pub use support::{CompiledWasmPlugin, WasiCommandInput, WasiCommandOutput};
struct CheckinMeta {
  hops: u8,
  started: Option<Instant>,
  initial_fuel: u64,
  timeout: Option<Duration>,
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
  #[inline]
  pub fn exported_worlds(&self) -> &[WasmComponentWorld] {
    self.host.factory.spec.plugin_pre.exported_worlds()
  }
  #[inline]
  pub fn exports_world(&self, world: WasmComponentWorld) -> bool {
    self.host.factory.spec.plugin_pre.exports_world(world)
  }
  fn decode_ctx(&self, ev: Option<&str>) -> WasmErrorContext {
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
    record_active_reentrant_call(self.plugin_name.to_string(), fiber_id, active_depth);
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
  fn try_checkout_fast_with_permit<'a, P, L>(
    &self, stage: WasmLifecycleStage, label: &L, try_acq: impl FnOnce() -> Result<P, tokio::sync::TryAcquireError>,
  ) -> Result<Option<CheckedOutInstance<P>>, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
  {
    let fiber_id = self.host.resources.fiber_id();
    let next_stack = try_push_active_plugin_fiber(fiber_id).map_err(|d| self.reentrant_err(stage, label().as_ref(), fiber_id, d))?;
    let permit = match try_acq() {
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
    let live = {
      let mut idle = lock(&self.host.idle);
      if self.host.factory.spec.limits.idle_ttl.is_some() {
        let now = tokio::time::Instant::now();
        if idle.front().is_some_and(|inst| inst.is_idle_expired(now)) {
          return Ok(None);
        }
      }
      let Some(live) = idle.pop_back() else { return Ok(None) };
      live
    };
    Ok(Some(CheckedOutInstance { live, permit, next_stack, deadline: None, dispose_rx: None }))
  }
  #[inline]
  fn try_checkout_fast<'a, 'b, L>(&'b self, stage: WasmLifecycleStage, label: &L) -> Result<Option<CheckedOutInstance<tokio::sync::SemaphorePermit<'b>>>, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
  {
    self.try_checkout_fast_with_permit(stage, label, || self.host.permits.try_acquire())
  }
  #[cfg(feature = "wasi-http")]
  #[inline]
  fn try_checkout_fast_owned<'a, L>(&self, stage: WasmLifecycleStage, label: &L) -> Result<Option<CheckedOutInstance<tokio::sync::OwnedSemaphorePermit>>, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
  {
    self.try_checkout_fast_with_permit(stage, label, || Arc::clone(&self.host.permits).try_acquire_owned())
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
    let live = if let Some(l) = popped {
      l
    } else {
      if let Some(dur) = timeout {
        deadline.get_or_insert_with(|| tokio::time::Instant::now().checked_add(dur));
      }
      let inst_fut = ACTIVE_PLUGIN_STACK.scope(next_stack.clone(), self.host.factory.instantiate_and_apply_with(true, wasi_overrides));
      self.map_race_err(stage, label, race_disposed_inner(&self.host.disposing, &self.host.dispose_tx, &mut dispose_rx, timeout.map(|dur| (dur, &mut deadline)), inst_fut).await)??
    };
    Ok(CheckedOutInstance { live, permit, next_stack, deadline, dispose_rx })
  }
  fn record_obs(host: &PluginInstanceHost, live: &LivePluginInstance, started: Option<Instant>, initial_fuel: u64, on_timeout: bool) {
    let (Some(obs), Some(started)) = (&host.factory.spec.observer, started) else {
      return;
    };
    let pending = live.store.data().pending_wasi_fuel.load(Ordering::Relaxed);
    let consumed = match live.store.get_fuel() {
      Ok(rem) => {
        let used = initial_fuel.saturating_sub(rem).saturating_add(pending);
        if used == 0 && on_timeout { live.limits.initial_fuel.unwrap_or(0) } else { used }
      }
      Err(_) => {
        if on_timeout {
          live.limits.initial_fuel.unwrap_or(0)
        } else {
          pending
        }
      }
    };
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
    host: &PluginInstanceHost, plugin_name: &str, live: LivePluginInstance, permit: P, meta: CheckinMeta, deadline: &mut Option<Option<tokio::time::Instant>>,
    dispose_rx: &mut Option<watch::Receiver<bool>>,
  ) {
    let CheckinMeta { hops, started, initial_fuel, timeout } = meta;
    let (expired, discarded) = Self::checkin_sync(host, live, permit, hops, started, initial_fuel);
    if !expired.is_empty() || discarded.is_some() {
      Box::pin(Self::dispose_checked_in(host, plugin_name, expired, discarded, timeout, deadline, dispose_rx)).await;
    }
  }
  async fn run_invocation<'a, T, R, L, F, Post>(&self, stage: WasmLifecycleStage, label: L, hops: u8, f: F, post: Post) -> Result<R, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
    F: AsyncFnOnce(&mut LivePluginInstance) -> Result<T, wasmtime::Error>,
    Post: FnOnce(&mut LivePluginInstance, T, &ReentrantSlot) -> Result<R, WasmHostError>,
  {
    self.run_invocation_with_overrides(stage, label, hops, None, f, post).await
  }
  async fn run_invocation_with_overrides<'a, T, R, L, F, Post>(
    &self, stage: WasmLifecycleStage, label: L, hops: u8, wasi_overrides: Option<WasiCommandInput>, f: F, post: Post,
  ) -> Result<R, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
    F: AsyncFnOnce(&mut LivePluginInstance) -> Result<T, wasmtime::Error>,
    Post: FnOnce(&mut LivePluginInstance, T, &ReentrantSlot) -> Result<R, WasmHostError>,
  {
    let timeout = self.host.factory.spec.limits.max_call_duration;
    let CheckedOutInstance { mut live, permit, next_stack, mut deadline, mut dispose_rx } = if wasi_overrides.is_none() {
      match self.try_checkout_fast(stage, &label)? {
        Some(checked_out) => checked_out,
        None => Box::pin(self.checkout_instance_slow(stage, &label, None)).await?,
      }
    } else {
      Box::pin(self.checkout_instance_slow(stage, &label, wasi_overrides)).await?
    };
    let initial_fuel =
      live.arm_invocation(live.limits.initial_fuel, hops).map_err(|err| contextualize_wasmtime_error(&self.plugin_name, stage, Some(label().as_ref()), &self.host.factory.spec.limits, err, None))?;
    let started = self.host.factory.spec.observer.as_ref().map(|_| Instant::now());
    let reentrant_slot = next_stack.reentrant_slot();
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
        let out = post(&mut live, val, &reentrant_slot);
        Self::checkin_and_dispose(&self.host, &self.plugin_name, live, permit, CheckinMeta { hops, started, initial_fuel, timeout }, &mut deadline, &mut dispose_rx).await;
        out
      }
      Err(err) => {
        Self::record_obs(&self.host, &live, started, initial_fuel, false);
        Err(Self::map_wasmtime_call_err(&self.host, &self.plugin_name, stage, label().as_ref(), &mut live, err))
      }
    }
  }
  async fn run_call<'a, T, L, F>(&self, stage: WasmLifecycleStage, label: L, hops: u8, f: F) -> Result<T, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
    F: AsyncFnOnce(&mut LivePluginInstance) -> Result<Result<T, String>, wasmtime::Error>,
  {
    self
      .run_invocation(stage, &label, hops, f, |_, guest_res, reentrant| {
        guest_res.map_err(|msg| {
          if let Some(info) = reentrant.get() {
            WasmHostError::ReentrantCall { plugin_name: info.plugin_name, fiber_id: info.fiber_id, active_depth: info.active_depth }.with_context(self.call_err_ctx(stage, label().as_ref()))
          } else {
            WasmHostError::GuestError(truncate_guest_error(msg)).with_context(self.call_err_ctx(stage, label().as_ref()))
          }
        })
      })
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
    let (dispose_timeout, effective_dl) = if let Some(dur) = timeout {
      let dl = *deadline.get_or_insert_with(|| tokio::time::Instant::now().checked_add(dur));
      (Some((dur, deadline)), dl.map(|i| (dur, i)))
    } else {
      let dl = tokio::time::Instant::now().checked_add(FALLBACK_CHECKIN_DISPOSE_TIMEOUT);
      fallback_deadline = Some(dl);
      (Some((FALLBACK_CHECKIN_DISPOSE_TIMEOUT, &mut fallback_deadline)), dl.map(|i| (FALLBACK_CHECKIN_DISPOSE_TIMEOUT, i)))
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
  fn check_return_size<'a, L>(&self, label: L, actual: usize, max: usize) -> Result<(), WasmHostError>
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
  fn missing_export_err(&self, expected: &str) -> String {
    let primary = match self.world() {
      WasmComponentWorld::CordisPlugin => "cordis:plugin/guest@1.0.0",
      #[cfg(feature = "wasi-http")]
      WasmComponentWorld::WasiHttpProxy => "wasi:http/incoming-handler@0.2.0",
      #[cfg(feature = "wasi-messaging")]
      WasmComponentWorld::WasiMessagingHandler => "wasi:messaging/incoming-handler@0.2.0-draft",
      WasmComponentWorld::WasiCliCommand => "wasi:cli/run@0.2.x",
    };
    format!("component exports {primary}, not {expected}")
  }
  async fn with_recorded_span<'a, T, L, Fut>(&self, trace_ctx: crate::runtime::trace::WasmTraceContext, label: L, fut: Fut) -> Result<T, WasmHostError>
  where
    L: FnOnce() -> Cow<'a, str>,
    Fut: Future<Output = Result<T, WasmHostError>>,
  {
    let obs = self.host.factory.spec.observer.as_ref().filter(|o| o.has_span_hook());
    let started = obs.map(|_| Instant::now());
    let res = crate::runtime::trace::with_trace_context(trace_ctx.clone(), fut).await;
    if let (Some(obs), Some(started)) = (obs, started) {
      let dur = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
      obs.record_span(&trace_ctx.to_span_record(label().as_ref(), dur, res.is_err()));
    }
    res
  }
  async fn run_traced_guest_call<'a, T, L, F>(&self, stage: WasmLifecycleStage, label: L, hops: u8, f: F) -> Result<T, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
    F: AsyncFnOnce(&mut LivePluginInstance) -> Result<Result<T, String>, wasmtime::Error>,
  {
    let trace_ctx = crate::runtime::trace::current_trace_context().map_or_else(crate::runtime::trace::WasmTraceContext::new_root, |existing| existing.child());
    self.with_recorded_span(trace_ctx, &label, self.run_call(stage, &label, hops, f)).await
  }
  pub(super) async fn call_event_with_hops(&self, topic: &str, payload: &[u8], hops: u8) -> Result<(), WasmHostError> {
    self.check_payload_size(WasmLifecycleStage::Event, || Cow::Borrowed(topic), payload.len(), self.host.factory.spec.limits.max_payload_bytes)?;
    self
      .run_traced_guest_call(
        WasmLifecycleStage::Event,
        || Cow::Borrowed(topic),
        hops,
        async |live| match &live.bindings.cordis_plugin {
          Some(b) => b.cordis_plugin_guest().call_on_event(&mut live.store, topic, payload).await,
          None => Ok(Err(self.missing_export_err("cordis:plugin/guest@1.0.0"))),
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
      .run_traced_guest_call(WasmLifecycleStage::Call, label, 0, async |live| match &live.bindings.cordis_plugin {
        Some(b) => b.cordis_plugin_guest().call_on_call(&mut live.store, service, method, payload).await,
        None => Ok(Err(self.missing_export_err("cordis:plugin/guest@1.0.0"))),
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
      for (k, v) in &wp.env {
        if !env.contains_key(k) {
          total = total.saturating_add(k.len()).saturating_add(v.len());
        }
      }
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
        if !spec.capabilities.allowed_env().contains(k.as_str()) {
          return Err(denied(crate::runtime::capability::format_capability_denial_with_source(Some(&self.plugin_name), "env key", k, "allowed_env", spec.capability_source)));
        }
        total = total.saturating_add(k.len()).saturating_add(v.len());
      }
      self.check_payload_size(stage, || Cow::Borrowed(label), total, limits.max_payload_bytes)?;
    }
    Ok(())
  }
  #[cfg(feature = "wasi-messaging")]
  pub async fn handle_wasi_messaging_message(&self, message: crate::stores::BrokerMessage) -> Result<Vec<crate::stores::BrokerMessage>, WasmHostError> {
    let (stage, label_str) = (WasmLifecycleStage::Call, "wasi:messaging/incoming-handler.handle");
    let max = self.host.factory.spec.limits.max_payload_bytes;
    self.check_payload_size(stage, || Cow::Borrowed(label_str), message.encoded_byte_len(), max)?;
    if let Some(ref topic) = message.topic {
      crate::stores::validate_messaging_topic(topic).map_err(|msg| WasmHostError::GuestError(msg).with_context(self.call_err_ctx(stage, label_str)))?;
      if !self.host.factory.spec.capabilities.allowed_messaging_topics().is_allowed(topic) {
        let msg =
          crate::runtime::capability::format_capability_denial_with_source(Some(&self.plugin_name), "messaging topic", topic, "allowed_messaging_topics", self.host.factory.spec.capability_source);
        return Err(WasmHostError::CapabilityDenied(msg).with_context(self.call_err_ctx(stage, label_str)));
      }
    }
    let trace_ctx = crate::runtime::trace::WasmTraceContext::extract_or_new_from_bytes(message.metadata.iter().map(|(k, v)| (k.as_str(), v.as_bytes())));
    let replies = self
      .with_recorded_span(
        trace_ctx,
        || Cow::Borrowed(label_str),
        self.run_invocation(
          stage,
          || Cow::Borrowed(label_str),
          0,
          async |live| {
            let Some(handler) = &live.bindings.wasi_messaging_handler else {
              return Ok(Err("component does not export wasi:messaging/incoming-handler@0.2.0-draft".to_owned()));
            };
            let (msg_res, mut reply_rx) = super::wasi_cloud_messaging::push_incoming_message(live.store.data_mut(), message)?;
            let outcome = handler.call_handle(&mut live.store, msg_res).await?;
            match outcome {
              Ok(()) => {
                let mut replies = Vec::new();
                while let Ok(reply) = reply_rx.try_recv() {
                  replies.push(reply);
                }
                Ok(Ok(replies))
              }
              Err(err) => Ok(Err(super::wasi_cloud_messaging::format_wit_messaging_err(err))),
            }
          },
          |_, guest_res, _| guest_res.map_err(|msg| WasmHostError::GuestError(truncate_guest_error(msg)).with_context(self.call_err_ctx(stage, label_str))),
        ),
      )
      .await?;
    for reply in &replies {
      self.check_return_size(|| Cow::Borrowed(label_str), reply.encoded_byte_len(), max)?;
    }
    Ok(replies)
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
          let Some(cmd) = &live.bindings.wasi_cli_command else {
            return Ok(None);
          };
          match cmd.wasi_cli_run().call_run(&mut live.store).await {
            Ok(Ok(())) => Ok(Some(0)),
            Ok(Err(())) => Ok(Some(1)),
            Err(err) => match err.downcast_ref::<wasmtime_wasi::I32Exit>() {
              Some(exit) => {
                live.unwound = true;
                Ok(Some(exit.0))
              }
              None => Err(err),
            },
          }
        },
        |live, exit_code, _| {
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
    let trace_ctx = crate::runtime::trace::WasmTraceContext::extract_or_new_from_bytes(req.headers.iter().map(|(k, v)| (k.as_str(), v.as_slice())));
    let resp = self
      .with_recorded_span(
        trace_ctx,
        label,
        self.run_invocation(
          WasmLifecycleStage::Call,
          label,
          0,
          async |live| {
            let Some(proxy) = &live.bindings.wasi_http_proxy else {
              return Ok(Err(self.missing_export_err("wasi:http/incoming-handler@0.2.0")));
            };
            let (req_res, out_res) = wasi_http::push_incoming_request_and_outparam(live.store.data_mut(), req)?;
            proxy.call_handle(&mut live.store, req_res, out_res).await?;
            match live.store.data_mut().wasi_http_tasks.take_buffered_response() {
              Some(Ok(captured)) => Ok(wasi_http::finalize_captured_response(captured)),
              Some(Err(err)) => Ok(Err(err.into_message())),
              None => Ok(Err("wasi:http response-outparam dropped without setting response (http-response-incomplete)".to_owned())),
            }
          },
          |_, guest_res, _| guest_res.map_err(|msg| WasmHostError::GuestError(truncate_guest_error(msg)).with_context(self.call_err_ctx(WasmLifecycleStage::Call, label().as_ref()))),
        ),
      )
      .await?;
    self.check_return_size(label, resp.body.len(), max)?;
    Ok(resp)
  }
  #[cfg(feature = "wasi-http")]
  pub async fn handle_wasi_http_request_streaming(&self, req: WasiHttpStreamingIncomingRequest) -> Result<WasiHttpStreamingOutgoingResponse, WasmHostError> {
    let (stage, label_str) = (WasmLifecycleStage::Call, "wasi:http/incoming-handler.handle");
    let (err_ctx, timeout) = (|| WasmErrorContext::new(&*self.plugin_name, stage).with_event(label_str), self.host.factory.spec.limits.max_call_duration);
    let trace_ctx = crate::runtime::trace::WasmTraceContext::extract_or_new_from_bytes(req.headers.iter().map(|(k, v)| (k.as_str(), v.as_slice())));
    let label = || Cow::Borrowed(label_str);
    let CheckedOutInstance { mut live, permit, next_stack, deadline, dispose_rx } = match self.try_checkout_fast_owned(stage, &label)? {
      Some(checked_out) => checked_out,
      None => self.checkout_instance_owned(stage, &label).await?,
    };
    if live.bindings.wasi_http_proxy.is_none() {
      let mut idle = lock(&self.host.idle);
      if idle.len() < self.host.max_concurrent {
        idle.push_back(live);
      }
      return Err(WasmHostError::GuestError(self.missing_export_err("wasi:http/incoming-handler@0.2.0")).with_context(err_ctx()));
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
    let span_deferred = Arc::new(AtomicBool::new(true));
    let span_deferred_inner = Arc::clone(&span_deferred);
    let outer_trace_ctx = trace_ctx.clone();
    type StreamingCallFut = std::pin::Pin<Box<dyn Future<Output = Result<(), WasmHostError>> + Send + 'static>>;
    let mut call_fut: Option<StreamingCallFut> = Some(Box::pin(async move {
      struct StreamingInvocationGuard {
        observer: Option<WasmPluginObserver>,
        started: Option<Instant>,
        trace_ctx: crate::runtime::trace::WasmTraceContext,
        span_deferred: Arc<AtomicBool>,
        recorded: bool,
      }
      impl Drop for StreamingInvocationGuard {
        fn drop(&mut self) {
          if let (Some(obs), Some(started)) = (&self.observer, self.started) {
            let dur = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            if !self.recorded {
              obs.record_invocation(0, dur);
            }
            if !self.span_deferred.load(Ordering::Acquire) && obs.has_span_hook() {
              obs.record_span(&self.trace_ctx.to_span_record("wasi:http/incoming-handler.handle", dur, false));
            }
          }
        }
      }
      let mut inv_guard = StreamingInvocationGuard { observer: host.factory.spec.observer.clone(), started, trace_ctx: trace_ctx.clone(), span_deferred: span_deferred_inner, recorded: false };
      let record_err = |guard: &mut StreamingInvocationGuard, live: &LivePluginInstance, err: &WasmHostError, on_timeout: bool| {
        guard.recorded = true;
        Self::record_obs(&host, live, started, initial_fuel, on_timeout);
        if let Some(obs) = &guard.observer {
          obs.record_error(err);
          if obs.has_span_hook()
            && let Some(s) = started
          {
            let dur = u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX);
            obs.record_span(&guard.trace_ctx.to_span_record(label_str, dur, true));
          }
        }
        guard.observer = None;
      };
      let (mut deadline, mut dispose_rx) = (deadline, dispose_rx);
      let outcome = {
        let call_fut = async {
          let Some(proxy) = &live.bindings.wasi_http_proxy else {
            return Ok(());
          };
          proxy.call_handle(&mut live.store, req_res, out_res).await
        };
        race_disposed_inner(
          &host.disposing,
          &host.dispose_tx,
          &mut dispose_rx,
          timeout.map(|dur| (dur, &mut deadline)),
          crate::runtime::trace::with_trace_context(trace_ctx, ACTIVE_PLUGIN_STACK.scope(next_stack, call_fut)),
        )
        .await
      };
      let fuel_res = reconcile_wasi_fuel(&mut live.store.as_context_mut());
      let (mapped, is_timeout) = match outcome {
        Some(Ok(Ok(()))) => match fuel_res {
          Ok(()) => {
            inv_guard.recorded = true;
            Self::checkin_and_dispose(&host, &plugin_name, live, permit, CheckinMeta { hops: 0, started, initial_fuel, timeout }, &mut deadline, &mut dispose_rx).await;
            return Ok(());
          }
          Err(err) => (Self::map_wasmtime_call_err(&host, &plugin_name, stage, label_str, &mut live, err), false),
        },
        None => (WasmHostError::GuestError(format!("plugin \"{plugin_name}\" has been disposed")).with_context(WasmErrorContext::new(&*plugin_name, stage).with_event(label_str)), false),
        Some(Err(dur)) => {
          let ctx = WasmErrorContext::new(&*plugin_name, stage).with_event(label_str).with_trap(WasmTrapKind::CallTimedOut { timeout: dur });
          (WasmHostError::CallTimedOut { timeout: dur }.with_context(ctx), true)
        }
        Some(Ok(Err(err))) => {
          let mapped = if bg_overflow.load(Ordering::Acquire) {
            let _ = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
            WasmHostError::PayloadTooLarge { actual_bytes: effective_max_body.saturating_add(1), max_bytes: effective_max_body }
              .with_context(WasmErrorContext::new(&*plugin_name, stage).with_event(label_str))
          } else {
            Self::map_wasmtime_call_err(&host, &plugin_name, stage, label_str, &mut live, err)
          };
          (mapped, false)
        }
      };
      record_err(&mut inv_guard, &live, &mapped, is_timeout);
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
    let emit_outer = |err: Option<&WasmHostError>| {
      if let (Some(obs), Some(s)) = (&self.host.factory.spec.observer, started) {
        if let Some(e) = err {
          obs.record_error(e);
        }
        if obs.has_span_hook() {
          let dur = u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX);
          obs.record_span(&outer_trace_ctx.to_span_record(label_str, dur, err.is_some()));
        }
      }
    };
    match outcome {
      PollOutcome::Finished(Err(err)) => Err(err),
      PollOutcome::Finished(Ok(())) => {
        let res = match outparam_slot.take() {
          Some(Ok(captured)) => wasi_http::into_streaming_response(captured, None).map_err(|msg| WasmHostError::GuestError(truncate_guest_error(msg)).with_context(err_ctx())),
          Some(Err(err)) => Err(map_missing_or_code(Some(err))),
          None => Err(map_missing_or_code(None)),
        };
        emit_outer(res.as_ref().err());
        res
      }
      PollOutcome::StreamingReady(Ok(captured)) => {
        let (cancel_guard, bg_pair) = match call_fut.take() {
          Some(fut) => {
            let (client_drop_tx, client_drop_rx) = tokio::sync::oneshot::channel::<()>();
            (Some(wasi_http::ClientCancelGuard::new(client_drop_tx)), Some((client_drop_rx, fut)))
          }
          None => (None, None),
        };
        match wasi_http::into_streaming_response(captured, cancel_guard) {
          Ok(resp) => {
            span_deferred.store(false, Ordering::Release);
            if let Some((client_drop_rx, fut)) = bg_pair {
              tokio::spawn(async move {
                let client_cancelled = async {
                  if client_drop_rx.await.is_err() {
                    std::future::pending::<()>().await;
                  }
                };
                let _ = select(pin!(client_cancelled), fut).await;
              });
            }
            Ok(resp)
          }
          Err(msg) => {
            drop(bg_pair);
            let e = WasmHostError::GuestError(truncate_guest_error(msg)).with_context(err_ctx());
            emit_outer(Some(&e));
            Err(e)
          }
        }
      }
      PollOutcome::StreamingReady(Err(err)) => {
        if err.is_incomplete()
          && let Some(fut) = call_fut.take()
          && let Err(call_err) = fut.await
        {
          return Err(call_err);
        }
        drop(call_fut);
        let e = map_missing_or_code(Some(err));
        emit_outer(Some(&e));
        Err(e)
      }
    }
  }
  pub async fn call_service_typed<Req: Serialize + ?Sized, Res: DeserializeOwned>(&self, service: &str, method: &str, req: &Req) -> Result<Res, WasmHostError> {
    let payload = encode_postcard(req)?;
    let bytes = self.call_service_bytes(service, method, &payload).await?;
    decode_postcard(&bytes).map_err(|e| e.with_context(self.decode_ctx(Some(&format!("{service}.{method}")))))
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

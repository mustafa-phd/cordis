use super::{
  async_dispatch::{poll_async_box_err, poll_async_res, poll_async_unit},
  bail::{wait_when, wait_with},
  bus::EventBus,
  store::*,
  sync_dispatch::pack_fast_sync,
  trace::TraceOutput,
  types::*,
  wildcard::*,
};
use crate::{
  context::{Context, RootHandle},
  fiber::{Disposable, EffectOutput},
  utils::{AbortSignal, AggregateError, CoreError, EffectLabel, IdPath, catch_async_call, catch_sync, hash_str_const, lock::lock},
};
use arc_swap::ArcSwapOption;
use futures_util::future::{BoxFuture, ready};
use std::{
  any::{TypeId, type_name},
  future::Future,
  sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicU64, AtomicUsize, Ordering},
  },
  task::Context as TaskContext,
};

macro_rules! impl_ctx_inspect {
  (of_common) => {
    #[must_use]
    pub fn has_hooks_of<E: EventKey>(&self) -> bool {
      self.has_hooks(E::NAME)
    }
    #[must_use]
    pub fn listener_count_of<E: EventKey>(&self) -> usize {
      self.listener_count(E::NAME)
    }
    #[must_use]
    pub fn listeners_of<E: EventKey>(&self) -> Vec<ListenerInfo> {
      self.listeners(E::NAME)
    }
    pub fn remove_all_listeners_of<E: EventKey>(&self) -> usize {
      self.remove_all_listeners(Some(E::NAME))
    }
  };
}

impl RootHandle {
  impl_ctx_inspect!(of_common);
  impl_ctx_fwd!(must_use:
    trace_events() -> EventTraceSession => |s| s.ctx.inner.root.events.start_trace_session(s.ctx.inner.scope.clone());
    has_any_hooks() -> bool => |s| s.ctx.inner.root.events.has_any_live_hooks();
    has_hooks(name: &str) -> bool => |s| s.ctx.inner.root.events.has_any_for_hashed(hash_str_const(name), name, None, false, None);
    listener_count(name: &str) -> usize => |s| s.ctx.inner.root.events.count_hashed(hash_str_const(name), name, None, None);
    event_names() -> Vec<String> => |s| s.ctx.inner.root.events.event_names(None, None);
    listeners(name: &str) -> Vec<ListenerInfo> => |s| s.ctx.inner.root.events.listeners(name, &s.ctx.inner.scope, false, None);
    all_listeners() -> Vec<ListenerInfo> => |s| s.ctx.inner.root.events.all_live_listeners(None, &s.ctx.inner.scope, false, true, None);
  );
  impl_ctx_fwd!(sync:
    remove_all_listeners(name: Option<&str>) -> usize => |s| s.ctx.inner.root.events.remove_all_listeners(name, &s.ctx.inner.scope, false, None);
    set_max_listeners_hook[F: Fn(&MaxListenersWarning) + Send + Sync + 'static](hook: F) -> () => |s| s.ctx.inner.root.events.max_listeners_hook.store(Some(Arc::new(Box::new(hook))));
    clear_max_listeners_hook() -> () => |s| s.ctx.inner.root.events.max_listeners_hook.store(None);
    set_event_trace_limit(limit: usize) -> () => |s| { let mut st = lock(&s.ctx.inner.root.events.trace_state); st.max_dispatches = limit; st.trim_to(limit); };
    clear_event_trace() -> () => |s| { let mut st = lock(&s.ctx.inner.root.events.trace_state); if st.sessions == 0 { st.reset_buf(); } else { let (seq, ep) = st.advance_epoch(); (st.manual_start_seq, st.manual_start_epoch) = (seq, ep); } };
    set_max_listeners(max: usize) -> () => |s| { let b = &s.ctx.inner.root.events; if b.max_listeners.swap(max, Ordering::Relaxed) != max { b.max_listeners_gen.fetch_add(1, Ordering::Relaxed); } };
    set_event_tracing(enabled: bool) -> () => |s| s.ctx.inner.root.events.set_tracing(enabled);
    set_event_listener_observer[O: EventListenerObserver](observer: O) -> () => |s| s.ctx.inner.root.events.set_listener_observer(Some(Arc::new(Box::new(observer))));
    clear_event_listener_observer() -> () => |s| s.ctx.inner.root.events.set_listener_observer(None);
  );
}
impl Context {
  #[inline(always)]
  pub(crate) fn emit_internal_with<E: EventKey<Mode = SyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) {
    self.inner.root.events.emit_exact_only_with::<E>(&self.inner.scope, self.fiber().ancestor_ids(), make_payload);
  }
  impl_ctx_inspect!(of_common);
  impl_ctx_fwd!(must_use:
    has_hooks(name: &str) -> bool => |s| s.inner.root.events.has_any_for_hashed(hash_str_const(name), name, Some(&s.inner.scope), false, s.caller_fiber());
    listener_count(name: &str) -> usize => |s| s.inner.root.events.count_hashed(hash_str_const(name), name, Some(&s.inner.scope), s.caller_fiber());
    event_names() -> Vec<String> => |s| s.inner.root.events.event_names(Some(&s.inner.scope), s.caller_fiber());
    listeners(name: &str) -> Vec<ListenerInfo> => |s| s.inner.root.events.listeners(name, &s.inner.scope, true, s.caller_fiber());
    all_listeners() -> Vec<ListenerInfo> => |s| s.inner.root.events.all_live_listeners(None, &s.inner.scope, true, true, s.caller_fiber());
    listener_priority(name: &str, handle: &Disposable) -> Option<i32> => |s| s.inner.root.events.listener_priority(name, handle);
    listener_priority_of[E: EventKey](handle: &Disposable) -> Option<i32> => |s| s.listener_priority(E::NAME, handle);
    event_trace_report() -> EventTraceReport => |s| s.inner.root.events.build_trace_report(None, &s.inner.scope, s.caller_fiber());
    has_any_hooks() -> bool => |s| s.inner.root.events.has_any_hooks_in_scope(&s.inner.scope, s.caller_fiber());
    is_event_tracing_enabled() -> bool => |s| s.inner.root.events.trace_active.load(Ordering::Acquire);
    max_listeners() -> usize => |s| s.inner.root.events.max_listeners.load(Ordering::Relaxed);
    has_event_listener_observer() -> bool => |s| s.inner.root.events.observer_active.load(Ordering::Acquire);
    event_trace_limit() -> usize => |s| lock(&s.inner.root.events.trace_state).max_dispatches;
  );
  impl_ctx_fwd!(sync:
    remove_all_listeners(name: Option<&str>) -> usize => |s| s.inner.root.events.remove_all_listeners(name, &s.inner.scope, true, s.caller_fiber());
    emit_traced[E: EventKey<Mode = SyncMode>](payload: &E::Payload) -> DispatchReport => |s| {
      if s.check_can_emit::<E>().is_err() { return DispatchReport::empty(E::NAME); }
      let Some(_depth) = SyncDepthGuard::enter() else { return s.record_if_tracing(s.depth_limit_trace(E::NAME, EventListenerKind::Sync)) };
      let mut p = payload;
      s.record_if_tracing(s.inner.root.events.run_traced_sync_with::<E, _>(EventListenerKind::Sync, &s.inner.scope, &mut p, |p| *p, |h, w, p, _| EventBus::dispatch_sync::<E>(h, w, *p)))
    };
    emit_mut_traced[E: EventKey<Mode = MutSyncMode>](payload: &mut E::Payload) -> DispatchReport => |s| {
      if s.check_can_emit::<E>().is_err() { return DispatchReport::empty(E::NAME); }
      let Some(_depth) = SyncDepthGuard::enter() else { return s.record_if_tracing(s.depth_limit_trace(E::NAME, EventListenerKind::MutSync)) };
      s.record_if_tracing(s.inner.root.events.run_traced_sync_with::<E, _>(EventListenerKind::MutSync, &s.inner.scope, payload, |p| p, |h, w, p, c| EventBus::dispatch_mut_sync::<E>(h, w, p, c)))
    };
    wait_for[E: EventKey<Mode = SyncMode>](o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>> where [E::Payload: Clone, E::Output: Default] => |s| wait_with(signal, |tx| s.once::<E, _>(move |p| Ok((_ = lock(&tx).take().map(|tx| tx.send(Ok(p.clone()))), E::Output::default()).1), o));
    wait_for_async[E: EventKey<Mode = AsyncMode>](o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>> where [E::Output: Default] => |s| wait_with(signal, |tx| s.once_async::<E, _, _>(move |p| ready(Ok((_ = lock(&tx).take().map(|tx| tx.send(Ok(p))), E::Output::default()).1)), o));
    wait_for_when[E: EventKey<Mode = SyncMode>, P: Fn(&E::Payload) -> bool + Send + Sync + 'static](predicate: P, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>> where [E::Payload: Clone, E::Output: Default] => |s| wait_when(E::NAME, predicate, signal, |st| s.on::<E, _>(move |p| st.handle(p, |p| *p, Clone::clone).map(|()| E::Output::default()), o));
    wait_for_async_when[E: EventKey<Mode = AsyncMode>, P: Fn(&E::Payload) -> bool + Send + Sync + 'static](predicate: P, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>> where [E::Output: Default] => |s| wait_when(E::NAME, predicate, signal, |st| s.on_async::<E, _, _>(move |p| ready(st.handle(p, |p| p.as_ref(), |p| p).map(|()| E::Output::default())), o));
    wait_for_default[E: EventKey<Mode = SyncMode>]() -> BoxFuture<'static, Result<E::Payload, CoreError>> where [E::Payload: Clone, E::Output: Default] => |s| s.wait_for::<E>(EventOptions::default(), None);
    wait_for_async_default[E: EventKey<Mode = AsyncMode>]() -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>> where [E::Output: Default] => |s| s.wait_for_async::<E>(EventOptions::default(), None);
    on_error[F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static](l: F) -> Result<Disposable, CoreError> => |s| s.on_default::<ErrorEvent, F>(l);
    on_new_listener[F: Fn(&ListenerInfo) -> Result<(), CoreError> + Send + Sync + 'static](l: F) -> Result<Disposable, CoreError> => |s| s.on_default::<NewListenerEvent, F>(l);
    on_remove_listener[F: Fn(&ListenerInfo) -> Result<(), CoreError> + Send + Sync + 'static](l: F) -> Result<Disposable, CoreError> => |s| s.on_default::<RemoveListenerEvent, F>(l);
    bail_traced[E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: &E::Payload) -> (Result<Option<R>, CoreError>, DispatchReport) => |s| { if let Err(e) = s.check_can_emit::<E>() { return (Err(e), DispatchReport::empty(E::NAME)); } let (r, rep) = s.bail_inner::<true, E, R>(payload); (r, s.finish_traced_report(E::NAME, rep)) };
    emit_with[E: EventKey<Mode = SyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> => |s| { s.check_can_emit_agg::<E>()?; if s.has_lazy::<E>(true) { s.emit::<E>(&make_payload()) } else { Ok(()) } };
    emit_mut_with[E: EventKey<Mode = MutSyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, AggregateError> => |s| { s.check_can_emit_agg::<E>()?; if !s.has_lazy::<E>(true) { Ok(None) } else { let mut p = make_payload(); s.emit_mut::<E>(&mut p).map(|st| Some((p, st))) } };
    bail[E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: &E::Payload) -> Result<Option<R>, CoreError> => |s| s.bail_fast::<E, R>(payload);
    bail_with[E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static](make_payload: impl FnOnce() -> E::Payload) -> Result<Option<R>, CoreError> => |s| { s.check_can_emit::<E>()?; if s.has_lazy_exact::<E>() { s.bail_fast::<E, R>(&make_payload()) } else { Ok(None) } };
  );
  impl_ctx_fwd!(async:
    bail_async_traced[E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: Arc<E::Payload>) -> (Result<Option<R>, CoreError>, DispatchReport) => |s| { if let Err(e) = s.check_can_emit::<E>() { return (Err(e), DispatchReport::empty(E::NAME)); } let (r, rep) = s.bail_async_inner::<true, E, R>(payload).await; (r, s.finish_traced_report(E::NAME, rep)) };
    emit_async_traced[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>) -> DispatchReport => |s| s.emit_async_parallel_traced::<E>(payload, 1).await;
    emit_mut_async_with[E: EventKey<Mode = MutAsyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, CoreError> => |s| { s.check_can_emit::<E>()?; if s.has_lazy::<E>(true) { s.emit_mut_async::<E>(make_payload()).await.map(Some) } else { Ok(None) } };
    emit_async_with[E: EventKey<Mode = AsyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> => |s| { s.check_can_emit_agg::<E>()?; if s.has_lazy::<E>(false) { s.emit_async::<E>(Arc::new(make_payload())).await } else { Ok(()) } };
    emit_async_parallel_with[E: EventKey<Mode = AsyncMode>](make_payload: impl FnOnce() -> E::Payload, concurrency: usize) -> Result<(), AggregateError> => |s| { s.check_can_emit_agg::<E>()?; if s.has_lazy::<E>(false) { s.emit_async_parallel::<E>(Arc::new(make_payload()), concurrency).await } else { Ok(()) } };
    cascade_async_traced[E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static](payload: Arc<E::Payload>, inner: F) -> (Result<E::Output, CoreError>, DispatchReport) => |s| { if let Err(e) = s.check_can_emit::<E>() { return (Err(e), DispatchReport::empty(E::NAME)); } let (res, rep) = s.cascade_async_slow::<true, E, F>(None, payload, inner).await; (res, s.finish_traced_report(E::NAME, rep)) };
    emit_async_parallel_traced[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>, concurrency: usize) -> DispatchReport => |s| { if s.check_can_emit::<E>().is_err() { return DispatchReport::empty(E::NAME); } let (b, e) = (&s.inner.root.events, s.inner.root.events.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME)); s.finish_traced_report(E::NAME, b.run_async_entries::<true, E>(e.as_deref(), &s.inner.scope, payload, concurrency).await.1) };
    emit_mut_async_traced[E: EventKey<Mode = MutAsyncMode>](payload: E::Payload) -> (Option<E::Payload>, DispatchReport) => |s| { if s.check_can_emit::<E>().is_err() { return (None, DispatchReport::empty(E::NAME)); } let (b, e) = (&s.inner.root.events, s.inner.root.events.merged_entries_hashed_for(const { hash_str_const(E::NAME) }, E::NAME, true)); let (r, rep) = b.run_mut_async_entries::<true, E>(e.as_deref(), &s.inner.scope, payload).await; (r.ok().map(|(p, _)| p), s.finish_traced_report(E::NAME, rep)) };
  );
  pub fn subscribe<S: EventSubscriber>(&self, subscriber: S) -> Result<Disposable, CoreError> {
    self.effect(
      move || {
        let mut reg = EventSubscriptions { ctx: self, handles: Vec::new(), defaults: None };
        subscriber.subscribe(&mut reg)?;
        Ok(EffectOutput::children(std::mem::take(&mut reg.handles)))
      },
      Some("subscribe"),
    )
  }
  impl_ctx_fwd!(priv:
    caller_fiber() -> Option<&IdPath> => |s| (!s.inner.is_root_admin).then(|| s.fiber().ancestor_ids());
    finish_traced_report(name: &str, rep: Option<TraceOutput>) -> DispatchReport => |s| s.record_if_tracing(rep.unwrap_or_else(|| (DispatchReport::empty(name), Vec::new(), Vec::new())));
    has_lazy[E: EventKey](sync_only: bool) -> bool => |s| {
      let (bus, nh) = (&s.inner.root.events, const { hash_str_const(E::NAME) });
      let has = bus.has_any_for_hashed(nh, E::NAME, Some(&s.inner.scope), sync_only, None);
      (!has && bus.trace_active.load(Ordering::Acquire)).then(|| bus.record_skipped_trace(nh, E::NAME, &s.inner.scope, s.fiber().ancestor_ids(), sync_only, false));
      has
    };
    has_lazy_exact[E: EventKey]() -> bool => |s| {
      let (bus, nh) = (&s.inner.root.events, const { hash_str_const(E::NAME) });
      let has = bus.has_exact_for_hashed(nh, E::NAME, Some(&s.inner.scope), None);
      (!has && bus.trace_active.load(Ordering::Acquire)).then(|| bus.record_skipped_trace(nh, E::NAME, &s.inner.scope, s.fiber().ancestor_ids(), true, true));
      has
    };
  );
  #[cold]
  #[inline(never)]
  pub(super) fn depth_limit_trace(&self, name: &'static str, kind: EventListenerKind) -> TraceOutput {
    let fiber = self.fiber();
    let trace = ListenerTrace {
      id: 0,
      event: name.to_owned(),
      label: None,
      priority: 0,
      fiber_id: fiber.id(),
      fiber_name: fiber.name(),
      kind,
      wildcard: false,
      duration: std::time::Duration::ZERO,
      stopped_propagation: false,
      error: Some(SyncDepthGuard::depth_err(name)),
    };
    (
      DispatchReport { event: name.to_owned(), called: vec![trace], skipped: Vec::new(), stopped_by: None, total_duration: std::time::Duration::ZERO, inner_error: None },
      vec![fiber.ancestor_ids().clone()],
      Vec::new(),
    )
  }
  fn record_if_tracing(&self, trace: TraceOutput) -> DispatchReport {
    let tracing = self.inner.root.events.trace_active.load(Ordering::Acquire);
    let ret = if !self.inner.is_root_admin {
      EventBus::filter_dispatch_report(&trace.0, &trace.1, &trace.2, self.fiber().ancestor_ids())
    } else if tracing {
      trace.0.clone()
    } else {
      return trace.0;
    };
    tracing.then(|| self.inner.root.events.record_trace(&self.inner.scope, self.fiber().ancestor_ids(), trace));
    ret
  }
  impl_ctx_fwd!(priv:
    reg_exact[E: EventKey](handler: HookHandler, options: EventOptions, once: bool) -> Result<Disposable, CoreError> => |s| {
      s.register_entry(EffectLabel::Borrowed(E::NAME), Ok((const { hash_str_const(E::NAME) }, E::NAME)), (TypeId::of::<E::Payload>(), type_name::<E::Payload>(), type_name::<E::Output>()), once, handler, options)
    };
    reg_typed[E: EventKey, T: Clone + Send + Sync + 'static](kind: EventListenerKind, typed: T, bail: Option<AnyBox>, options: EventOptions, once: bool) -> Result<Disposable, CoreError> => |s| {
      s.reg_exact::<E>(HookHandler::Typed { kind, typed: Box::new(typed), pack: pack_fast_slice::<T>, bail }, options, once)
    };
    reg_wild(wk: WildcardKey, payload_name: &'static str, once: bool, handler: HookHandler, options: EventOptions) -> Result<Disposable, CoreError> => |s| {
      s.register_entry(wk.effect_label(), Err(wk), (TypeId::of::<()>(), payload_name, "()"), once, handler, options)
    };
    reg_sync_mut[E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static](l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_typed::<E, TypedMutSyncEmit<E::Payload>>(EventListenerKind::MutSync, Arc::new(move |p, c| Context::err_to_msg(l(p, c))), None, o, once);
    reg_async_mut[E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static](l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_typed::<E, TypedAsyncMut<E::Payload>>(EventListenerKind::MutAsync, Arc::new(move |p, c, cx| poll_async_box_err(E::NAME, cx, || l(p, c))), None, o, once);
    reg_cascade[E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static](l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_typed::<E, TypedAsyncCascade<E::Payload, E::Output>>(EventListenerKind::Cascade, Arc::new(move |p, n| catch_sync(E::NAME, || Ok(l(p, n))).unwrap_or_else(|e| Box::pin(ready(Err(e))))), None, o, once);
    reg_wildcard[F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static](wk: WildcardKey, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_wild(wk, "WildcardEvent", once, HookHandler::Wildcard(ArcSwapOption::from_pointee(Box::new(l) as WildcardFn)), o);
    reg_wildcard_async[F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static](wk: WildcardKey, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_wild(wk, "AsyncWildcardEvent", once, HookHandler::AsyncWildcard(ArcSwapOption::from_pointee(Box::new(move |ev: AsyncWildcardEvent| catch_async_call(ev.name, || l(ev))) as AsyncWildcardFn)), o);
  );
  #[inline(always)]
  pub(super) fn check_can_emit<E: EventKey>(&self) -> Result<(), CoreError> {
    if const { is_internal_event_name(E::NAME) } && !self.inner.is_root_admin {
      return Err(Self::internal_emit_err(E::NAME));
    }
    Ok(())
  }
  #[inline(always)]
  fn check_can_emit_agg<E: EventKey>(&self) -> Result<(), AggregateError> {
    if const { is_internal_event_name(E::NAME) } && !self.inner.is_root_admin {
      return Err(AggregateError::new(E::NAME, vec![Self::internal_emit_err(E::NAME).to_string()]));
    }
    Ok(())
  }
  #[cold]
  #[inline(never)]
  fn internal_emit_err(name: &'static str) -> CoreError {
    CoreError::custom(format!("emitting internal event \"{name}\" requires a root context"))
  }
  impl_ctx_fwd!(pub_inline:
    emit[E: EventKey<Mode = SyncMode>](payload: &E::Payload) -> Result<(), AggregateError> => |s| { s.check_can_emit_agg::<E>()?; s.inner.root.events.emit_sync::<E>(s, payload).map(|_| ()).map_err(|e| *e) };
    emit_collect[E: EventKey<Mode = SyncMode>](payload: &E::Payload) -> Result<Vec<E::Output>, AggregateError> => |s| { s.check_can_emit_agg::<E>()?; s.inner.root.events.emit_collect_sync::<E>(s, payload) };
    serial_collect[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>) -> impl Future<Output = Result<Vec<E::Output>, AggregateError>> + Send + '_ => |s| EventBus::parallel_collect_fast::<E>(s, payload, 1);
    parallel_collect[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>, concurrency: usize) -> impl Future<Output = Result<Vec<E::Output>, AggregateError>> + Send + '_ => |s| EventBus::parallel_collect_fast::<E>(s, payload, concurrency);
    emit_mut[E: EventKey<Mode = MutSyncMode>](payload: &mut E::Payload) -> Result<bool, AggregateError> => |s| { s.check_can_emit_agg::<E>()?; s.inner.root.events.emit_mut_sync::<E>(s, payload).map(|v| v != 0).map_err(|e| *e) };
    emit_async[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>) -> impl Future<Output = Result<(), AggregateError>> + Send + '_ => |s| EventBus::emit_async_seq::<E>(s, payload);
    emit_async_parallel[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>, concurrency: usize) -> impl Future<Output = Result<(), AggregateError>> + Send + '_ => |s| EventBus::emit_async_parallel_fast::<E>(s, payload, concurrency);
    emit_mut_async[E: EventKey<Mode = MutAsyncMode>](payload: E::Payload) -> impl Future<Output = Result<(E::Payload, bool), CoreError>> + Send + '_ => |s| EventBus::emit_mut_async_in_scope::<E>(s, payload);
    bail_async[E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: Arc<E::Payload>) -> impl Future<Output = Result<Option<R>, CoreError>> + Send + '_ => |s| s.bail_async_fast::<E, R>(payload);
  );
  pub(crate) fn report_error_in_scope(&self, scope: &Scope, err: CoreError) {
    if self.inner.scope == *scope {
      self.report_error(err);
    } else {
      self.map_inner(|i| i.scope = scope.clone()).report_error(err);
    }
  }
  pub fn report_error(&self, err: CoreError) {
    let (fiber, err) = (self.fiber(), err.with_fiber(&self.fiber().name()));
    let extra = if SyncDepthGuard::is_at_limit() {
      String::new()
    } else {
      match self
        .inner
        .root
        .events
        .has_any_for_hashed(const { hash_str_const(ErrorEvent::NAME) }, ErrorEvent::NAME, Some(&self.inner.scope), true, None)
        .then(|| self.inner.root.events.emit_sync::<ErrorEvent>(self, &FiberErrorReport::new(self, err.clone())))
      {
        Some(Ok(n)) if n > 0 => return,
        Some(Err(le)) => format!(" (on_error listener failed: {le})"),
        _ => String::new(),
      }
    };
    eprintln!("[cordis] error in {} (fiber #{}): {err}{extra}", fiber.name(), fiber.id());
  }
  #[cold]
  #[inline(never)]
  fn box_err_msg(e: &CoreError) -> ErrMsg {
    e.to_string().into_boxed_str()
  }
  #[inline(always)]
  pub(super) fn err_to_msg<T>(res: Result<T, CoreError>) -> Option<ErrMsg> {
    match res {
      Ok(_) => None,
      Err(e) => Some(Self::box_err_msg(&e)),
    }
  }
  pub(super) fn reg_sync<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let listener = Arc::new(SyncListener::<F, E::Output>(l, std::marker::PhantomData));
    let bail = if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      None
    } else {
      let b = Arc::clone(&listener);
      Some(Box::new(Arc::new(move |p: &E::Payload| (b.0)(p)) as TypedSync<E::Payload, E::Output>) as AnyBox)
    };
    let typed: TypedSyncEmit<E::Payload> = listener;
    let handler = HookHandler::Typed { kind: EventListenerKind::Sync, typed: Box::new(typed), pack: pack_fast_sync::<E::Payload, E::Output, F>, bail };
    self.reg_exact::<E>(handler, o, once)
  }
  pub(super) fn reg_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    let (typed, bail): (TypedAsyncEmit<E::Payload>, Option<AnyBox>) = if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      (Arc::new(move |p: Arc<E::Payload>, cx: &mut TaskContext<'_>| poll_async_unit(E::NAME, cx, || l(p))), None)
    } else {
      let a = Arc::new(l);
      let le = Arc::clone(&a);
      (
        Arc::new(move |p: Arc<E::Payload>, cx: &mut TaskContext<'_>| poll_async_unit(E::NAME, cx, || le(p))),
        Some(Box::new(Arc::new(move |p: Arc<E::Payload>, cx: &mut TaskContext<'_>| poll_async_res(E::NAME, cx, || a(p))) as TypedAsync<E::Payload, E::Output>)),
      )
    };
    self.reg_typed::<E, _>(EventListenerKind::Async, typed, bail, o, once)
  }
  fn validate_internal_registration(&self, target: &Result<(u64, &'static str), WildcardKey>, payload_ty: TypeId, kind: EventListenerKind) -> Result<(), CoreError> {
    match target {
      Ok((_, name)) if is_internal_event_name(name) => {
        let expected_ty = match *name {
          InternalFiberEvent::NAME => Some(TypeId::of::<InternalFiberPayload>()),
          InternalReplaceEvent::NAME => Some(TypeId::of::<InternalReplacePayload>()),
          InternalStatusEvent::NAME => Some(TypeId::of::<InternalStatusPayload>()),
          crate::service::InternalServiceEvent::NAME => Some(TypeId::of::<crate::service::InternalServicePayload>()),
          _ => None,
        };
        match expected_ty {
          Some(ty) if ty == payload_ty && kind == EventListenerKind::Sync => Ok(()),
          Some(_) => Err(CoreError::custom(format!("event \"{name}\" is a reserved internal lifecycle event"))),
          None if self.inner.is_root_admin => Ok(()),
          None => Err(CoreError::custom(format!("registering custom internal event \"{name}\" requires a root context"))),
        }
      }
      Err(wk) if !self.inner.is_root_admin && wk.as_str().starts_with("internal/") => {
        Err(CoreError::custom(format!("wildcard listener \"{}\" on internal events requires a root context", wk.as_str())))
      }
      _ => Ok(()),
    }
  }
  fn register_entry(
    &self, effect_label: EffectLabel, target: Result<(u64, &'static str), WildcardKey>, (payload_ty, payload_name, output_name): (TypeId, &'static str, &'static str), once: bool,
    handler: HookHandler, options: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.validate_internal_registration(&target, payload_ty, handler.kind())?;
    let (is_global, priority, is_prepend) = (options.is_global(), options.get_priority(), options.is_prepend());
    if is_global && !self.inner.is_root_admin {
      return Err(CoreError::custom("global event listener registration requires a root context"));
    }
    let effective_max = if once { Some(options.max_calls.map_or(1, |n| n.min(1))) } else { options.max_calls };
    if effective_max == Some(0) || options.signal.as_ref().is_some_and(AbortSignal::is_aborted) {
      drop(handler);
      let disp = self.effect(|| Ok(EffectOutput::None), Some(&effect_label))?;
      return (_ = disp.dispose_sync(), Ok(disp)).1;
    }
    let (bus, fiber) = (&self.inner.root.events, self.fiber());
    let slot = match &target {
      Ok((nh, name)) => HookSlot::Exact(*nh, name, priority),
      Err(wk) => HookSlot::Wildcard(Box::new(wk.clone()), priority),
    };
    let fiber_name = fiber.inherited_name();
    let entry = Arc::new(HookEntry {
      state: AtomicUsize::new(effective_max.map_or(STATE_UNBOUNDED, |n| n.min(STATE_UNBOUNDED - 1))),
      chain_key: AtomicU64::new(u64::MAX),
      id: next_hook_id(),
      slot,
      disposable: OnceLock::new(),
      abort_sub: OnceLock::new(),
      scope: self.inner.scope.clone(),
      global: is_global,
      is_root: self.inner.is_root_admin,
      once: effective_max == Some(1),
      capped: effective_max.is_some(),
      priority,
      fiber_id: fiber.id(),
      fiber_path: (!fiber.is_root()).then(|| fiber.ancestor_ids().clone()),
      fiber_name,
      label: options.label,
      payload_ty,
      payload_name,
      output_name,
      handler,
    });
    let disp = fiber.attach_event_hook(self, Arc::clone(bus), Arc::clone(&entry), effect_label).inspect_err(|_| {
      entry.state.swap(STATE_DEAD, Ordering::SeqCst);
    })?;
    let disp_weak = disp.downgrade_with_fiber(fiber);
    if let Some(sig) = options.signal {
      _ = entry.disposable.set(disp_weak.clone());
      let sub = sig.on_abort_scoped(move || disp_weak.dispose_sync());
      _ = entry.abort_sub.set(Box::new(Mutex::new(Some(sub))));
      std::sync::atomic::fence(Ordering::SeqCst);
      (!entry.is_alive()).then(|| entry.abort_sub.get().map(|slot| lock(slot).take()));
    } else {
      _ = entry.disposable.set(disp_weak);
    }
    let needs_new_meta = bus.has_meta_targets(0);
    if needs_new_meta && entry.state.try_update(Ordering::AcqRel, Ordering::Acquire, |s| (s != STATE_DEAD).then_some(s | STATE_ANNOUNCED_BIT)).is_ok() {
      bus.emit_meta_event::<NewListenerEvent>(&entry, Some(self));
    }
    if entry.is_alive() {
      bus.delta_live(&entry, true);
      let add_bits = if needs_new_meta { STATE_LIVE_BIT } else { STATE_LIVE_BIT | STATE_ANNOUNCED_BIT };
      if entry.state.try_update(Ordering::AcqRel, Ordering::Acquire, |s| (s != STATE_DEAD).then_some(s | add_bits)).is_ok() {
        let max = bus.max_listeners.load(Ordering::Relaxed);
        let max_guard = (max != 0).then(|| (max, bus.max_listeners_gen.load(Ordering::Relaxed)));
        match target {
          Ok((nh, name)) => _ = bus.shard_hashed(nh).insert(name, priority, Arc::clone(&entry), is_prepend, max_guard).map(|c| bus.warn_max_listeners(name, c, max, fiber)),
          Err(wk) => {
            let pat = max_guard.map(|_| wk.as_str().to_owned());
            bus.wildcards_init().insert(wk, priority, Arc::clone(&entry), is_prepend, max_guard).zip(pat).into_iter().for_each(|(c, p)| bus.warn_max_listeners(&p, c, max, fiber));
          }
        }
        if !entry.is_alive() {
          bus.remove_entry(&entry, false);
        }
      } else {
        bus.delta_live(&entry, false);
      }
    }
    Ok(disp)
  }
  impl_event_registrations!(ctx);
}

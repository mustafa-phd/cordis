use super::{bail::wait_when, dispatch::*, store::*, trace::TraceOutput, types::*, wildcard::*};
use crate::{
  context::{Context, RootHandle},
  fiber::{Disposable, EffectOutput},
  utils::{AbortSignal, AggregateError, CoreError, EffectLabel, IdPath, catch_async_call, catch_sync, chain::Key, hash_str_const, lock::lock, poll_async_box_err, poll_async_unit, wait_with},
};
use arc_swap::ArcSwapOption;
use futures_util::future::{BoxFuture, ready};
use std::{
  any::{Any, TypeId, type_name},
  future::Future,
  panic::AssertUnwindSafe,
  sync::{
    Arc, Mutex, OnceLock, Weak,
    atomic::{AtomicU64, AtomicUsize, Ordering},
  },
  task::Context as TaskContext,
};

macro_rules! impl_ctx_inspect {
  (root: $(($m:ident ($($arg:ident: $ty:ty),*) -> $ret:ty, |$s:ident| $body:expr)),+ $(,)?) => {
    $(pub fn $m(&self, $($arg: $ty),*) -> $ret { let $s = self; $body })+
  };
  (of_common) => {
    pub fn has_hooks_of<E: EventKey>(&self) -> bool { self.has_hooks(E::NAME) }
    pub fn listener_count_of<E: EventKey>(&self) -> usize { self.listener_count(E::NAME) }
    pub fn listeners_of<E: EventKey>(&self) -> Vec<ListenerInfo> { self.listeners(E::NAME) }
    pub fn remove_all_listeners_of<E: EventKey>(&self) -> usize { self.remove_all_listeners(Some(E::NAME)) }
  };
}

impl RootHandle {
  impl_ctx_inspect!(root:
    (trace_events() -> EventTraceSession, |s| s.ctx.inner.root.events.start_trace_session(s.ctx.inner.scope.clone())),
    (has_any_hooks() -> bool, |s| s.ctx.inner.root.events.live_hooks.load(Ordering::Acquire) > 0),
    (has_hooks(name: &str) -> bool, |s| s.ctx.inner.root.events.has_any_for_hashed(hash_str_const(name), name, None, false, None)),
    (listener_count(name: &str) -> usize, |s| s.ctx.inner.root.events.count_hashed(hash_str_const(name), name, None, None)),
    (event_names() -> Vec<String>, |s| s.ctx.inner.root.events.event_names(None, None)),
    (listeners(name: &str) -> Vec<ListenerInfo>, |s| s.ctx.inner.root.events.listeners(name, &s.ctx.inner.scope, false, None)),
    (all_listeners() -> Vec<ListenerInfo>, |s| s.ctx.inner.root.events.all_live_listeners(None, &s.ctx.inner.scope, false, true, None)),
    (remove_all_listeners(name: Option<&str>) -> usize, |s| s.ctx.inner.root.events.remove_all_listeners(name, &s.ctx.inner.scope, false, None)),
  );
  impl_ctx_inspect!(of_common);
  impl_ctx_fwd!(sync:
    set_max_listeners_hook[F: Fn(&MaxListenersWarning) + Send + Sync + 'static](hook: F) -> () => |s| s.ctx.inner.root.events.max_listeners_hook.store(Some(Arc::new(Box::new(hook))));
    clear_max_listeners_hook() -> () => |s| s.ctx.inner.root.events.max_listeners_hook.store(None);
    set_event_trace_limit(limit: usize) -> () => |s| { let mut st = lock(&s.ctx.inner.root.events.trace_state); st.max_dispatches = limit; st.trim_to(limit); };
    clear_event_trace() -> () => |s| { let mut st = lock(&s.ctx.inner.root.events.trace_state); if st.sessions == 0 { st.reset_buf(); } else { st.manual_start_seq = st.next_seq(); } };
    set_max_listeners(max: usize) -> () => |s| { let b = &s.ctx.inner.root.events; if b.max_listeners.swap(max, Ordering::Relaxed) != max { b.max_listeners_gen.fetch_add(1, Ordering::Relaxed); } };
    set_event_tracing(enabled: bool) -> () => |s| s.ctx.inner.root.events.set_tracing(enabled);
    set_event_listener_observer[O: EventListenerObserver](observer: O) -> () => |s| s.ctx.inner.root.events.set_listener_observer(Some(Arc::new(Box::new(observer))));
    clear_event_listener_observer() -> () => |s| s.ctx.inner.root.events.set_listener_observer(None);
  );
}
impl Context {
  impl_ctx_inspect!(root:
    (has_hooks(name: &str) -> bool, |s| s.inner.root.events.has_any_for_hashed(hash_str_const(name), name, Some(&s.inner.scope), false, s.caller_fiber())),
    (listener_count(name: &str) -> usize, |s| s.inner.root.events.count_hashed(hash_str_const(name), name, Some(&s.inner.scope), s.caller_fiber())),
    (event_names() -> Vec<String>, |s| s.inner.root.events.event_names(Some(&s.inner.scope), s.caller_fiber())),
    (listeners(name: &str) -> Vec<ListenerInfo>, |s| s.inner.root.events.listeners(name, &s.inner.scope, true, s.caller_fiber())),
    (all_listeners() -> Vec<ListenerInfo>, |s| s.inner.root.events.all_live_listeners(None, &s.inner.scope, true, true, s.caller_fiber())),
    (remove_all_listeners(name: Option<&str>) -> usize, |s| s.inner.root.events.remove_all_listeners(name, &s.inner.scope, true, s.caller_fiber())),
  );
  impl_ctx_inspect!(of_common);
  impl_ctx_fwd!(sync:
    listener_priority(name: &str, handle: &Disposable) -> Option<i32> => |s| s.inner.root.events.listener_priority(name, handle);
    listener_priority_of[E: EventKey](handle: &Disposable) -> Option<i32> => |s| s.listener_priority(E::NAME, handle);
    event_trace_report() -> EventTraceReport => |s| s.inner.root.events.build_trace_report(None, &s.inner.scope, s.caller_fiber());
    has_any_hooks() -> bool => |s| s.inner.root.events.has_any_hooks_in_scope(&s.inner.scope, s.caller_fiber());
    is_event_tracing_enabled() -> bool => |s| s.inner.root.events.trace_active.load(Ordering::Acquire);
    max_listeners() -> usize => |s| s.inner.root.events.max_listeners.load(Ordering::Relaxed);
    has_event_listener_observer() -> bool => |s| s.inner.root.events.observer_active.load(Ordering::Acquire);
    emit_traced[E: EventKey<Mode = SyncMode>](payload: &E::Payload) -> DispatchReport => |s| {
      let Some(_depth) = SyncDepthGuard::enter() else { return DispatchReport::empty(E::NAME) };
      let mut p = payload;
      s.record_if_tracing(s.inner.root.events.run_traced_sync_with::<E, _>(EventListenerKind::Sync, &s.inner.scope, &mut p, |p| *p, |h, p, _| EventBus::dispatch_sync::<E>(h, *p)))
    };
    emit_mut_traced[E: EventKey<Mode = MutSyncMode>](payload: &mut E::Payload) -> DispatchReport => |s| {
      let Some(_depth) = SyncDepthGuard::enter() else { return DispatchReport::empty(E::NAME) };
      s.record_if_tracing(s.inner.root.events.run_traced_sync_with::<E, _>(EventListenerKind::MutSync, &s.inner.scope, payload, |p| p, |h, p, c| EventBus::dispatch_mut_sync::<E>(h, p, c)))
    };
    wait_for[E: EventKey<Mode = SyncMode>](o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>> where [E::Payload: Clone, E::Output: Default] => |s| wait_with(signal, |tx| s.once::<E, _>(move |p| Ok((_ = lock(&tx).take().map(|tx| tx.send(p.clone())), E::Output::default()).1), o));
    wait_for_async[E: EventKey<Mode = AsyncMode>](o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>> where [E::Output: Default] => |s| wait_with(signal, |tx| s.once_async::<E, _, _>(move |p| ready(Ok((_ = lock(&tx).take().map(|tx| tx.send(p)), E::Output::default()).1)), o));
    wait_for_when[E: EventKey<Mode = SyncMode>, P: Fn(&E::Payload) -> bool + Send + Sync + 'static](predicate: P, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>> where [E::Payload: Clone, E::Output: Default] => |s| wait_when(E::NAME, predicate, signal, |st| s.on::<E, _>(move |p| st.handle(p, |p| *p, Clone::clone).map(|()| E::Output::default()), o));
    wait_for_async_when[E: EventKey<Mode = AsyncMode>, P: Fn(&E::Payload) -> bool + Send + Sync + 'static](predicate: P, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>> where [E::Output: Default] => |s| wait_when(E::NAME, predicate, signal, |st| s.on_async::<E, _, _>(move |p| ready(st.handle(p, |p| p.as_ref(), |p| p).map(|()| E::Output::default())), o));
    wait_for_default[E: EventKey<Mode = SyncMode>]() -> BoxFuture<'static, Result<E::Payload, CoreError>> where [E::Payload: Clone, E::Output: Default] => |s| s.wait_for::<E>(EventOptions::default(), None);
    wait_for_async_default[E: EventKey<Mode = AsyncMode>]() -> BoxFuture<'static, Result<Arc<E::Payload>, CoreError>> where [E::Output: Default] => |s| s.wait_for_async::<E>(EventOptions::default(), None);
    on_error[F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static](l: F) -> Result<Disposable, CoreError> => |s| s.on_default::<ErrorEvent, F>(l);
    bail_traced[E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: &E::Payload) -> (Result<Option<R>, CoreError>, DispatchReport) => |s| { let (r, rep) = s.bail_inner::<true, E, R>(payload); (r, s.finish_traced_report(E::NAME, rep)) };
    event_trace_limit() -> usize => |s| lock(&s.inner.root.events.trace_state).max_dispatches;
    emit_with[E: EventKey<Mode = SyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> => |s| if s.has_lazy::<E>(true) { s.emit::<E>(&make_payload()) } else { Ok(()) };
    emit_mut_with[E: EventKey<Mode = MutSyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, AggregateError> => |s| if !s.has_lazy::<E>(true) { Ok(None) } else { let mut p = make_payload(); s.emit_mut::<E>(&mut p).map(|st| Some((p, st))) };
    bail[E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: &E::Payload) -> Result<Option<R>, CoreError> => |s| if s.inner.root.events.is_traced() { let (r, rep) = s.bail_inner::<true, E, R>(payload); (_ = s.finish_traced_report(E::NAME, rep), r).1 } else { s.bail_inner::<false, E, R>(payload).0 };
  );
  impl_ctx_fwd!(async:
    bail_async_traced[E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: Arc<E::Payload>) -> (Result<Option<R>, CoreError>, DispatchReport) => |s| { let (r, rep) = s.bail_async_inner::<true, E, R>(payload).await; (r, s.finish_traced_report(E::NAME, rep)) };
    emit_async_traced[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>) -> DispatchReport => |s| s.emit_async_parallel_traced::<E>(payload, 1).await;
    bail_async[E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static](payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> => |s| if s.inner.root.events.is_traced() { let (r, rep) = s.bail_async_inner::<true, E, R>(payload).await; (_ = s.finish_traced_report(E::NAME, rep), r).1 } else { s.bail_async_inner::<false, E, R>(payload).await.0 };
    emit_mut_async_with[E: EventKey<Mode = MutAsyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<Option<(E::Payload, bool)>, CoreError> => |s| if s.has_lazy::<E>(true) { s.emit_mut_async::<E>(make_payload()).await.map(Some) } else { Ok(None) };
    emit_async_with[E: EventKey<Mode = AsyncMode>](make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError> => |s| if s.has_lazy::<E>(false) { s.emit_async::<E>(Arc::new(make_payload())).await } else { Ok(()) };
    emit_async_parallel_with[E: EventKey<Mode = AsyncMode>](make_payload: impl FnOnce() -> E::Payload, concurrency: usize) -> Result<(), AggregateError> => |s| if s.has_lazy::<E>(false) { s.emit_async_parallel::<E>(Arc::new(make_payload()), concurrency).await } else { Ok(()) };
    cascade_async_traced[E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static](payload: Arc<E::Payload>, inner: F) -> (Result<E::Output, CoreError>, DispatchReport) => |s| { let (res, rep) = s.cascade_async_slow::<true, E, F>(None, payload, inner).await; (res, s.finish_traced_report(E::NAME, rep)) };
    emit_async_parallel_traced[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>, concurrency: usize) -> DispatchReport => |s| { let (b, e) = (&s.inner.root.events, s.inner.root.events.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME)); s.finish_traced_report(E::NAME, b.run_async_entries::<true, E>(e.as_deref(), &s.inner.scope, payload, concurrency).await.1) };
    emit_mut_async_traced[E: EventKey<Mode = MutAsyncMode>](payload: E::Payload) -> (Option<E::Payload>, DispatchReport) => |s| { let (b, e) = (&s.inner.root.events, s.inner.root.events.merged_entries_hashed_for(const { hash_str_const(E::NAME) }, E::NAME, true)); let (r, rep) = b.run_mut_async_entries::<true, E>(e.as_deref(), &s.inner.scope, payload).await; (r.ok().map(|(p, _)| p), s.finish_traced_report(E::NAME, rep)) };
    emit_async_parallel[E: EventKey<Mode = AsyncMode>](payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError> => |s| if concurrency <= 1 { EventBus::emit_async_seq::<E>(s, payload).await } else { s.inner.root.events.emit_async_slow::<E>(s, payload, concurrency).await };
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
      (!has && bus.trace_active.load(Ordering::Acquire)).then(|| bus.record_skipped_trace(nh, E::NAME, &s.inner.scope, s.fiber().ancestor_ids(), sync_only));
      has
    };
  );
  pub(super) fn record_if_tracing(&self, trace: TraceOutput) -> DispatchReport {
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
    reg_typed[E: EventKey, T: Clone + Send + Sync + 'static](kind: EventListenerKind, typed: T, bail: Option<AnyBox>, options: EventOptions, once: bool) -> Result<Disposable, CoreError> => |s| {
      let handler = HookHandler::Typed { kind, typed: Box::new(typed), pack: pack_fast_slice::<T>, bail };
      s.register_entry(RegisterEntrySpec { effect_label: EffectLabel::Borrowed(E::NAME), target: Ok((const { hash_str_const(E::NAME) }, E::NAME)), payload_ty: TypeId::of::<E::Payload>(), payload_name: type_name::<E::Payload>(), output_name: type_name::<E::Output>(), once, handler, options })
    };
    reg_wild(wk: WildcardKey, payload_name: &'static str, once: bool, handler: HookHandler, options: EventOptions) -> Result<Disposable, CoreError> => |s| s.register_entry(RegisterEntrySpec { effect_label: wk.effect_label(), target: Err(wk), payload_ty: TypeId::of::<()>(), payload_name, output_name: "()", once, handler, options });
    reg_sync_mut[E: EventKey<Mode = MutSyncMode>, F: Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError> + Send + Sync + 'static](l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_typed::<E, TypedMutSyncEmit<E::Payload>>(EventListenerKind::MutSync, Arc::new(move |p, c| Context::err_to_msg(l(p, c))), None, o, once);
    reg_async_mut[E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static](l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_typed::<E, TypedAsyncMut<E::Payload>>(EventListenerKind::MutAsync, Arc::new(move |p, c, cx| poll_async_box_err(E::NAME, cx, || l(p, c))), None, o, once);
    reg_cascade[E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static](l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_typed::<E, TypedAsyncCascade<E::Payload, E::Output>>(EventListenerKind::Cascade, Arc::new(move |p, n| catch_sync(E::NAME, || Ok(l(p, n))).unwrap_or_else(|e| Box::pin(ready(Err(e))))), None, o, once);
    reg_wildcard[F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static](wk: WildcardKey, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_wild(wk, "WildcardEvent", once, HookHandler::Wildcard(ArcSwapOption::from_pointee(Box::new(move |ev: &WildcardEvent<'_>| catch_sync(ev.name, || l(ev))) as WildcardFn)), o);
    reg_wildcard_async[F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static](wk: WildcardKey, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_wild(wk, "AsyncWildcardEvent", once, HookHandler::AsyncWildcard(ArcSwapOption::from_pointee(Box::new(move |ev: AsyncWildcardEvent| catch_async_call(ev.name, || l(ev))) as AsyncWildcardFn)), o);
  );
  #[inline(always)]
  pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
    self.inner.root.events.emit_sync::<E>(self, payload).map(|_| ()).map_err(|e| *e)
  }
  pub fn emit_collect<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<Vec<E::Output>, AggregateError> {
    let Some(_depth) = SyncDepthGuard::enter() else {
      return Err(AggregateError::new(E::NAME, vec![SyncDepthGuard::depth_err(E::NAME)]));
    };
    let (bus, scope) = (&self.inner.root.events, &self.inner.scope);
    let entries = bus.load_sync_entries::<E>();
    if bus.is_traced() {
      bus.finish_traced_opt(scope, self.fiber().ancestor_ids(), bus.run_sync_collect::<true, E>(entries.as_deref(), scope, payload))
    } else {
      bus.run_sync_collect::<false, E>(entries.as_deref(), scope, payload).0
    }
  }
  pub async fn serial_collect<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<Vec<E::Output>, AggregateError> {
    self.parallel_collect::<E>(payload, 1).await
  }
  pub async fn parallel_collect<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>, concurrency: usize) -> Result<Vec<E::Output>, AggregateError> {
    let (bus, scope) = (&self.inner.root.events, &self.inner.scope);
    let entries = bus.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME);
    if bus.is_traced() {
      bus.finish_traced_opt(scope, self.fiber().ancestor_ids(), bus.run_async_collect::<true, E>(entries.as_deref(), scope, payload, concurrency).await)
    } else {
      bus.run_async_collect::<false, E>(entries.as_deref(), scope, payload, concurrency).await.0
    }
  }
  #[inline(always)]
  pub fn emit_mut<E: EventKey<Mode = MutSyncMode>>(&self, mut payload: &mut E::Payload) -> Result<bool, AggregateError> {
    self.inner.root.events.emit_sync_core::<E, MutSyncModeDispatch>(self, &mut payload).map(|v| v != 0).map_err(|e| *e)
  }
  #[inline(always)]
  pub fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> impl Future<Output = Result<(), AggregateError>> + Send + '_ {
    EventBus::emit_async_seq::<E>(self, payload)
  }
  #[inline(always)]
  pub fn emit_mut_async<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> impl Future<Output = Result<(E::Payload, bool), CoreError>> + Send + '_ {
    EventBus::emit_mut_async_in_scope::<E>(self, payload)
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
  pub(super) fn box_err_msg(e: CoreError) -> Box<ErrMsg> {
    Box::new(e.to_string())
  }
  #[inline(always)]
  pub(super) fn err_to_msg<T>(res: Result<T, CoreError>) -> Option<Box<ErrMsg>> {
    match res {
      Ok(_) => None,
      Err(e) => Some(Self::box_err_msg(e)),
    }
  }
  #[inline(always)]
  pub(super) fn reg_with_bail<E: EventKey, T: Clone + Send + Sync + 'static, F: Send + Sync + 'static>(
    &self, kind: EventListenerKind, l: F, once: bool, o: EventOptions, mk_unit: impl FnOnce(F) -> T, mk_shared: impl FnOnce(Arc<F>) -> (T, AnyBox),
  ) -> Result<Disposable, CoreError> {
    let (typed, bail) = if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      (mk_unit(l), None)
    } else {
      let (t, b) = mk_shared(Arc::new(l));
      (t, Some(b))
    };
    self.reg_typed::<E, _>(kind, typed, bail, o, once)
  }
  pub(super) fn reg_sync<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.reg_with_bail::<E, TypedSyncEmit<E::Payload>, _>(
      EventListenerKind::Sync,
      l,
      once,
      o,
      |l| Arc::new(move |p: &E::Payload| Context::err_to_msg(l(p))),
      |l| {
        let b = Arc::clone(&l);
        (Arc::new(move |p: &E::Payload| Context::err_to_msg(l(p))), Box::new(Arc::new(move |p: &E::Payload| b(p)) as TypedSync<E::Payload, E::Output>))
      },
    )
  }
  pub(super) fn reg_async<E: EventKey<Mode = AsyncMode>, F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static>(
    &self, l: F, once: bool, o: EventOptions,
  ) -> Result<Disposable, CoreError> {
    self.reg_with_bail::<E, TypedAsyncEmit<E::Payload>, _>(
      EventListenerKind::Async,
      l,
      once,
      o,
      |l| Arc::new(move |p: Arc<E::Payload>, cx: &mut TaskContext<'_>| poll_async_unit(E::NAME, cx, || l(p))),
      |a| {
        let le = Arc::clone(&a);
        (
          Arc::new(move |p: Arc<E::Payload>, cx: &mut TaskContext<'_>| poll_async_unit(E::NAME, cx, || le(p))),
          Box::new(Arc::new(move |p| catch_async_call(E::NAME, || a(p))) as TypedAsync<E::Payload, E::Output>),
        )
      },
    )
  }
  pub(super) fn register_entry(&self, spec: RegisterEntrySpec) -> Result<Disposable, CoreError> {
    let RegisterEntrySpec { effect_label, target, payload_ty, payload_name, output_name, once, handler, options } = spec;
    if options.global && !self.inner.is_root_admin {
      return Err(CoreError::custom("global event listener registration requires a root context"));
    }
    let effective_max = if once { Some(options.max_calls.map_or(1, |n| n.min(1))) } else { options.max_calls };
    if effective_max == Some(0) || options.signal.as_ref().is_some_and(AbortSignal::is_aborted) {
      drop(handler);
      let disp = self.effect(|| Ok(EffectOutput::None), Some(&effect_label))?;
      return (_ = disp.dispose_sync(), Ok(disp)).1;
    }
    let (bus, fiber, priority, wild_bits) = (&self.inner.root.events, self.fiber(), options.priority, handler.wild_bits());
    let slot = match &target {
      Ok((nh, name)) => HookSlot::Exact(*nh, name, priority),
      Err(wk) => HookSlot::Wildcard(Box::new(wk.clone()), priority),
    };
    let fiber_name = OnceLock::new();
    if let Some(n) = fiber.explicit_name() {
      _ = fiber_name.set(n);
    }
    let entry = Arc::new(HookEntry {
      state: AtomicUsize::new(effective_max.map_or(STATE_UNBOUNDED, |n| n.min(STATE_UNBOUNDED - 1))),
      chain_key: AtomicU64::new(Key::NONE_RAW),
      id: NEXT_HOOK_ID.fetch_add(1, Ordering::Relaxed),
      slot,
      disposable: OnceLock::new(),
      abort_sub: OnceLock::new(),
      scope: self.inner.scope.clone(),
      global: options.global,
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
    bus.delta_live(wild_bits, true);
    let disp = fiber.attach_event_hook(self, Arc::clone(bus), Arc::clone(&entry), effect_label).inspect_err(|_| {
      (entry.state.swap(STATE_DEAD, Ordering::SeqCst) != STATE_DEAD).then(|| bus.delta_live(wild_bits, false));
    })?;
    if let Some(sig) = options.signal {
      let disp_weak = Arc::downgrade(&disp.entry);
      _ = entry.disposable.set(Weak::clone(&disp_weak));
      let sub = sig.on_abort_scoped(move || _ = disp_weak.upgrade().map(|entry| Disposable { entry }.dispose_sync()));
      _ = entry.abort_sub.set(Box::new(Mutex::new(Some(sub))));
      std::sync::atomic::fence(Ordering::SeqCst);
      (!entry.is_alive()).then(|| entry.abort_sub.get().map(|slot| lock(slot).take()));
    } else {
      _ = entry.disposable.set(Arc::downgrade(&disp.entry));
    }
    if entry.is_alive() {
      let max = bus.max_listeners.load(Ordering::Relaxed);
      let max_guard = (max != 0).then(|| (max, bus.max_listeners_gen.load(Ordering::Relaxed)));
      match target {
        Ok((nh, name)) => _ = bus.shard_hashed(nh).insert(name, priority, Arc::clone(&entry), options.prepend, max_guard).map(|c| bus.warn_max_listeners(name, c, max, fiber)),
        Err(wk) => {
          let pat = max_guard.map(|_| wk.as_str().to_owned());
          bus.wildcards.insert(wk, priority, Arc::clone(&entry), options.prepend, max_guard).zip(pat).into_iter().for_each(|(c, p)| bus.warn_max_listeners(&p, c, max, fiber));
        }
      }
    }
    Ok(disp)
  }
  impl_event_registrations!(ctx);
}

pub(super) trait SyncDispatch<E: EventKey> {
  type Arg<'a>
  where
    E::Payload: 'a;
  fn run_fast(shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut Self::Arg<'_>) -> Option<Result<usize, Box<AggregateError>>>;
  fn run_entries(bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, arg: &mut Self::Arg<'_>) -> Result<usize, Box<AggregateError>>;
  fn run_traced(bus: &EventBus, scope: &Scope, emitter: &IdPath, arg: &mut Self::Arg<'_>) -> Result<usize, Box<AggregateError>>;
}
pub(super) struct SyncModeDispatch;
impl SyncModeDispatch {
  #[cold]
  #[inline(never)]
  pub(super) fn fast_one_err(name: &'static str, err: Result<Box<ErrMsg>, Box<dyn Any + Send>>) -> Box<AggregateError> {
    EventBus::make_agg_err(name, vec![err.map_or_else(|p| CoreError::from_panic(p, name).to_string(), |e| *e)])
  }
  #[inline(always)]
  pub(super) fn run_fast_one(name: &'static str, f: impl FnOnce() -> Option<Box<ErrMsg>>, ok_val: impl FnOnce() -> usize) -> Result<usize, Box<AggregateError>> {
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
      Ok(None) => Ok(ok_val()),
      Ok(Some(err)) => Err(Self::fast_one_err(name, Ok(err))),
      Err(e) => Err(Self::fast_one_err(name, Err(e))),
    }
  }
}
impl<E: EventKey<Mode = SyncMode>> SyncDispatch<E> for SyncModeDispatch {
  type Arg<'a> = &'a E::Payload;
  #[inline(always)]
  fn run_fast(shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut &E::Payload) -> Option<Result<usize, Box<AggregateError>>> {
    let (fast, payload) = (snap.fast.as_ref()?.downcast_ref::<FastSync<E::Payload>>()?, *arg);
    if (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
      match fast {
        FastSlice::One(f) => {
          if TypeId::of::<E::Payload>() == TypeId::of::<FiberErrorReport>() && !snap.entries[0].allows_payload(payload) {
            return Some(Ok(0));
          }
          return Some(Self::run_fast_one(E::NAME, || f(payload), || 1));
        }
        FastSlice::Two(pair) if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() => {
          return Some(EventBus::run_fast_two::<false, _, _>(E::NAME, snap.dispose_epoch, &snap.entries, &shard.dispose_epoch, pair, &mut (), |f, _| f(payload), |_| false));
        }
        FastSlice::Many(slice) if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() => {
          return Some(EventBus::run_fast_sync_unscoped(E::NAME, snap.dispose_epoch, &snap.entries, &shard.dispose_epoch, slice, payload));
        }
        _ => {}
      }
    }
    let ctx = FastDispatchCtx { name: E::NAME, snap, dispose_epoch: &shard.dispose_epoch, scope };
    Some(EventBus::run_fast_auto::<false, E::Payload, _, _>(ctx, fast.as_slice(), &mut (), |h, _| h.allows_payload(payload), |f, _| f(payload), |_| false))
  }
  #[cold]
  #[inline(never)]
  fn run_entries(bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    let mut n = 0usize;
    bus.run_sync_entries::<false, E, _>(Some(entries), EventListenerKind::Sync, scope, arg, |p| *p, |h, p, _| (n += 1, EventBus::dispatch_sync::<E>(h, *p)).1).0.map(|_| n).map_err(Box::new)
  }
  #[cold]
  #[inline(never)]
  fn run_traced(bus: &EventBus, scope: &Scope, emitter: &IdPath, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    bus.finish_traced_sync(scope, emitter, bus.run_traced_sync_with::<E, _>(EventListenerKind::Sync, scope, arg, |p| *p, |h, p, _| EventBus::dispatch_sync::<E>(h, *p)), |r| r.called.len())
  }
}
pub(super) struct MutSyncModeDispatch;
impl<E: EventKey<Mode = MutSyncMode>> SyncDispatch<E> for MutSyncModeDispatch {
  type Arg<'a> = &'a mut E::Payload;
  #[inline(always)]
  fn run_fast(shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut &mut E::Payload) -> Option<Result<usize, Box<AggregateError>>> {
    let fast = snap.fast.as_ref()?.downcast_ref::<FastMutSync<E::Payload>>()?;
    let mut state = (&mut **arg, EventControl::default());
    if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
      match fast {
        FastSlice::One(f) => return Some(SyncModeDispatch::run_fast_one(E::NAME, || f(state.0, &mut state.1), || 0).map(|_| usize::from(state.1.is_propagation_stopped()))),
        FastSlice::Two(pair) => {
          let res = EventBus::run_fast_two::<true, _, _>(E::NAME, snap.dispose_epoch, &snap.entries, &shard.dispose_epoch, pair, &mut state, |f, s| f(s.0, &mut s.1), |s| s.1.is_propagation_stopped());
          return Some(res.map(|_| usize::from(state.1.is_propagation_stopped())));
        }
        FastSlice::Many(_) => {}
      }
    }
    let ctx = FastDispatchCtx { name: E::NAME, snap, dispose_epoch: &shard.dispose_epoch, scope };
    let res = EventBus::run_fast_auto::<true, E::Payload, _, _>(ctx, fast.as_slice(), &mut state, |h, s| h.allows_payload(&*s.0), |f, s| f(s.0, &mut s.1), |s| s.1.is_propagation_stopped());
    Some(res.map(|_| usize::from(state.1.is_propagation_stopped())))
  }
  #[cold]
  #[inline(never)]
  fn run_entries(bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, arg: &mut &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    bus
      .run_sync_entries::<false, E, _>(Some(entries), EventListenerKind::MutSync, scope, arg, |p| &**p, |h, p, c| EventBus::dispatch_mut_sync::<E>(h, p, c))
      .0
      .map(|c| usize::from(c.is_propagation_stopped()))
      .map_err(Box::new)
  }
  #[cold]
  #[inline(never)]
  fn run_traced(bus: &EventBus, scope: &Scope, emitter: &IdPath, arg: &mut &mut E::Payload) -> Result<usize, Box<AggregateError>> {
    bus.finish_traced_sync(scope, emitter, bus.run_traced_sync_with::<E, _>(EventListenerKind::MutSync, scope, arg, |p| &**p, |h, p, c| EventBus::dispatch_mut_sync::<E>(h, p, c)), |r| {
      usize::from(r.is_propagation_stopped())
    })
  }
}

pub(super) enum FastFut<'a, In, Out, Pending> {
  Start(Option<In>),
  Pending(Pending),
  Slow(BoxFuture<'a, Out>),
}
pub(super) type MutPending<P> = (Arc<HookSnap>, usize, BoxFuture<'static, Result<(P, EventControl), Box<CoreError>>>);
pub(super) type FastMutAsyncPoll<P> = Result<Result<(P, bool), CoreError>, Box<MutPending<P>>>;
pub(super) type SeqPending<P> = (Arc<HookSnap>, usize, Option<Arc<P>>, BoxFuture<'static, Option<Box<str>>>, Option<Box<ErrList>>);

pub(super) struct FastDispatchCtx<'a> {
  pub(super) name: &'a str,
  pub(super) snap: &'a HookSnap,
  pub(super) dispose_epoch: &'a AtomicU64,
  pub(super) scope: &'a Scope,
}
pub(super) struct AsyncFastCtx<'a> {
  pub(super) snap: &'a Arc<HookSnap>,
  pub(super) shard_ep: &'a AtomicU64,
  pub(super) scope: &'a Scope,
  pub(super) start_idx: usize,
}
pub(super) struct RegisterEntrySpec {
  pub(super) effect_label: EffectLabel,
  pub(super) target: Result<(u64, &'static str), WildcardKey>,
  pub(super) payload_ty: TypeId,
  pub(super) payload_name: &'static str,
  pub(super) output_name: &'static str,
  pub(super) once: bool,
  pub(super) handler: HookHandler,
  pub(super) options: EventOptions,
}

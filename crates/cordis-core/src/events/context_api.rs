use super::{dispatch::*, store::*, types::*, wildcard::*};
use crate::{
  context::{Context, RootHandle},
  fiber::{Disposable, EffectOutput},
  utils::{
    AbortSignal, AggregateError, CoreError, EffectLabel, IdPath, catch_async_call, catch_async_res, catch_future_panic, catch_sync, chain::Key, hash_str_const, lock::lock, poll_async_map, wait_with,
  },
};
use arc_swap::ArcSwapOption;
use futures_util::{
  FutureExt,
  future::{BoxFuture, ready},
};
use std::{
  any::{Any, TypeId, type_name},
  future::Future,
  panic::AssertUnwindSafe,
  sync::{
    Arc, Mutex, OnceLock, Weak,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
  task::Context as TaskContext,
  time::Duration,
};

macro_rules! run_bail_loop {
  ($self:expr, $traced:ident, $e:ident, $r:ident, $entries:expr, $kind:expr, $ty:ty, $p_ref:expr, |$f:ident, $idx:ident| $call:expr) => {{
    let bus = &$self.inner.root.events;
    let (mut acc, mut guard, mut out, mut prior_err) = (TraceAcc::new::<$traced>($e::NAME, bus, &$self.inner.scope), OnceGuard(bus, Vec::new()), Ok(None), false);
    for ($idx, h) in $entries.iter().enumerate() {
      if let Some(($f, t)) = acc.bail_prepare::<$traced, $e, $ty, $r>(h, $p_ref, &mut guard.1, $kind, &mut out, &mut prior_err) {
        if let Some(early) = acc.bail_step::<$traced, $r>(h, t, $call, &mut out, &mut prior_err) {
          out = early;
          break;
        }
      } else if !$traced && prior_err {
        break;
      }
    }
    drop(guard);
    (out, acc.finish())
  }};
}
macro_rules! impl_ctx_inspect {
  (root: $(($m:ident ($($arg:ident: $ty:ty),*) -> $ret:ty, |$s:ident| $body:expr)),+ $(,)?) => {
    $(pub fn $m(&self, $($arg: $ty),*) -> $ret { let $s = self; $body })+
  };
  (of_name: $(($m:ident => $target:ident -> $ret:ty)),+ $(,)?) => {
    $(pub fn $m<E: EventKey>(&self) -> $ret { self.$target(E::NAME) })+
  };
  (of_some: $(($m:ident => $target:ident -> $ret:ty)),+ $(,)?) => {
    $(pub fn $m<E: EventKey>(&self) -> $ret { self.$target(Some(E::NAME)) })+
  };
}

impl RootHandle {
  impl_ctx_inspect!(root:
    (trace_events() -> EventTraceSession, |s| s.ctx.inner.root.events.start_trace_session(s.ctx.inner.scope.clone())),
    (has_any_hooks() -> bool, |s| s.ctx.inner.root.events.live_hooks.load(Ordering::Acquire) > 0),
    (has_hooks(name: &str) -> bool, |s| s.ctx.inner.root.events.has_any_for_hashed(hash_str_const(name), name, None, false)),
    (listener_count(name: &str) -> usize, |s| s.ctx.inner.root.events.count_hashed(hash_str_const(name), name, None)),
    (event_names() -> Vec<String>, |s| s.ctx.inner.root.events.event_names(None)),
    (listeners(name: &str) -> Vec<ListenerInfo>, |s| s.ctx.inner.root.events.listeners(name, &s.ctx.inner.scope, false)),
    (all_listeners() -> Vec<ListenerInfo>, |s| s.ctx.inner.root.events.all_live_listeners(None, &s.ctx.inner.scope, false, true, None)),
    (remove_all_listeners(name: Option<&str>) -> usize, |s| s.ctx.inner.root.events.remove_all_listeners(name, &s.ctx.inner.scope, false, None)),
  );
  impl_ctx_inspect!(of_name:
    (has_hooks_of => has_hooks -> bool),
    (listener_count_of => listener_count -> usize),
    (listeners_of => listeners -> Vec<ListenerInfo>),
  );
  impl_ctx_inspect!(of_some:
    (remove_all_listeners_of => remove_all_listeners -> usize),
  );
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
    (has_hooks(name: &str) -> bool, |s| s.inner.root.events.has_any_for_hashed(hash_str_const(name), name, Some(&s.inner.scope), false)),
    (listener_count(name: &str) -> usize, |s| s.inner.root.events.count_hashed(hash_str_const(name), name, Some(&s.inner.scope))),
    (event_names() -> Vec<String>, |s| s.inner.root.events.event_names(Some(&s.inner.scope))),
    (listeners(name: &str) -> Vec<ListenerInfo>, |s| s.inner.root.events.listeners(name, &s.inner.scope, true)),
    (all_listeners() -> Vec<ListenerInfo>, |s| s.inner.root.events.all_live_listeners(None, &s.inner.scope, true, true, None)),
    (remove_all_listeners(name: Option<&str>) -> usize, |s| {
      let caller = (!s.inner.is_root_admin).then(|| s.fiber().ancestor_ids());
      s.inner.root.events.remove_all_listeners(name, &s.inner.scope, true, caller)
    }),
  );
  impl_ctx_inspect!(of_name:
    (has_hooks_of => has_hooks -> bool),
    (listener_count_of => listener_count -> usize),
    (listeners_of => listeners -> Vec<ListenerInfo>),
  );
  impl_ctx_inspect!(of_some:
    (remove_all_listeners_of => remove_all_listeners -> usize),
  );
  impl_ctx_fwd!(sync:
    listener_priority(name: &str, handle: &Disposable) -> Option<i32> => |s| s.inner.root.events.listener_priority(name, handle);
    listener_priority_of[E: EventKey](handle: &Disposable) -> Option<i32> => |s| s.listener_priority(E::NAME, handle);
    event_trace_report() -> EventTraceReport => |s| s.inner.root.events.build_trace_report(None, &s.inner.scope, (!s.inner.is_root_admin).then(|| s.fiber().ancestor_ids()));
    has_any_hooks() -> bool => |s| s.inner.root.events.has_any_hooks_in_scope(&s.inner.scope);
    is_event_tracing_enabled() -> bool => |s| s.inner.root.events.trace_active.load(Ordering::Acquire);
    max_listeners() -> usize => |s| s.inner.root.events.max_listeners.load(Ordering::Relaxed);
    has_event_listener_observer() -> bool => |s| s.inner.root.events.observer_active.load(Ordering::Acquire);
    emit_traced[E: EventKey<Mode = SyncMode>](payload: &E::Payload) -> DispatchReport => |s| { let mut p = payload; s.record_if_tracing(s.inner.root.events.run_traced_sync_with::<E, _>(EventListenerKind::Sync, &s.inner.scope, &mut p, |p| *p, |h, p, _| EventBus::dispatch_sync::<E>(h, *p))) };
    emit_mut_traced[E: EventKey<Mode = MutSyncMode>](payload: &mut E::Payload) -> DispatchReport => |s| s.record_if_tracing(s.inner.root.events.run_traced_sync_with::<E, _>(EventListenerKind::MutSync, &s.inner.scope, payload, |p| p, |h, p, c| EventBus::dispatch_mut_sync::<E>(h, p, c)));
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
  pub async fn cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &self, payload: Arc<E::Payload>, inner: F,
  ) -> Result<E::Output, CoreError> {
    let bus = &self.inner.root.events;
    let shard = &bus.shards[const { EventBus::shard_idx(hash_str_const(E::NAME)) }];
    let scope = &self.inner.scope;
    let mut args = Some((payload, inner));
    let built = bus.try_fast_snap(shard, E::NAME, TRACE_ACTIVE_BIT, (), |snap, ()| {
      let fast = snap.fast.as_ref().and_then(|a| a.downcast_ref::<FastCascade<E::Payload, E::Output>>()).ok_or(())?;
      let (payload, inner) = args.take().ok_or(())?;
      match fast {
        FastSlice::One(f) => {
          if !EventBus::fast_entry_eligible(snap, &shard.dispose_epoch, snap.all_unscoped(), scope.0.as_slice(), snap.dispose_epoch(), 0, payload.as_ref()) {
            args = Some((payload, inner));
            return Ok(None);
          }
          let (inner_slot, called) = (Mutex::new(Some(inner)), new_cascade_called(1));
          let next: AsyncNext<E::Output> = Arc::new(move || cascade_mark_dup(&called, 1, E::NAME).unwrap_or_else(|| cascade_invoke_inner(E::NAME, lock(&inner_slot).take())));
          Ok(Some(f(payload, next)))
        }
        FastSlice::Two([f0, f1]) => {
          let (all_unscoped, target_scope, snap_ep) = (snap.all_unscoped(), scope.0.as_slice(), snap.dispose_epoch());
          let ok0 = EventBus::fast_entry_eligible(snap, &shard.dispose_epoch, all_unscoped, target_scope, snap_ep, 0, payload.as_ref());
          let ok1 = EventBus::fast_entry_eligible(snap, &shard.dispose_epoch, all_unscoped, target_scope, snap_ep, 1, payload.as_ref());
          match (ok0, ok1) {
            (false, false) => {
              args = Some((payload, inner));
              Ok(None)
            }
            (true, false) | (false, true) => {
              let f = if ok0 { f0 } else { f1 };
              let (inner_slot, called) = (Mutex::new(Some(inner)), AtomicU64::new(0));
              let next: AsyncNext<E::Output> = Arc::new(move || {
                if (called.fetch_or(1, Ordering::AcqRel) & 1) != 0 {
                  return Box::pin(ready(Err(CoreError::custom(format!("{} next() called multiple times", E::NAME)))));
                }
                cascade_invoke_inner(E::NAME, lock(&inner_slot).take())
              });
              Ok(Some(f(payload, next)))
            }
            (true, true) => {
              let shared = Arc::new((AtomicU64::new(0), Mutex::new(Some(inner))));
              let (shared_0, payload_1, f1_cl, entry1) = (Arc::clone(&shared), Arc::clone(&payload), Arc::clone(f1), Arc::clone(&snap.entries[1]));
              let next0: AsyncNext<E::Output> = Arc::new(move || {
                if (shared_0.0.fetch_or(1, Ordering::AcqRel) & 1) != 0 {
                  return Box::pin(ready(Err(CoreError::custom(format!("{} next() called multiple times", E::NAME)))));
                }
                if !entry1.is_alive() {
                  return cascade_invoke_inner(E::NAME, lock(&shared_0.1).take());
                }
                let shared_1 = Arc::clone(&shared_0);
                let next1: AsyncNext<E::Output> = Arc::new(move || {
                  if (shared_1.0.fetch_or(2, Ordering::AcqRel) & 2) != 0 {
                    return Box::pin(ready(Err(CoreError::custom(format!("{} next() called multiple times", E::NAME)))));
                  }
                  cascade_invoke_inner(E::NAME, lock(&shared_1.1).take())
                });
                f1_cl(Arc::clone(&payload_1), next1)
              });
              Ok(Some(f0(payload, next0)))
            }
          }
        }
        FastSlice::Many(slice) => {
          let all_unscoped = snap.all_unscoped();
          let called = new_cascade_called(slice.len());
          let state = Arc::new(FastCascadeState {
            slice: Arc::clone(slice),
            snap: Arc::clone(snap),
            payload,
            scope: (!all_unscoped).then(|| scope.clone()),
            name: E::NAME,
            inner: Mutex::new(Some(inner)),
            called,
          });
          Ok(Some(fast_cascade_step(state, 0)))
        }
      }
    });
    match built {
      Ok(Some(Some(fut))) => catch_future_panic(E::NAME, fut).await,
      Ok(_) => match args {
        Some((_, inner)) => catch_async_res(E::NAME, inner).await,
        None => unreachable!(),
      },
      Err(()) => {
        let (payload, inner) = args.unwrap();
        if bus.is_traced() {
          return self.cascade_async_traced::<E, F>(payload, inner).await.0;
        }
        let Some(snap) = shard.load_topic_snap(E::NAME) else {
          return catch_async_res(E::NAME, inner).await;
        };
        self.cascade_async_slow::<false, E, F>(Some(snap), payload, inner).await.0
      }
    }
  }
  pub(super) fn has_lazy<E: EventKey>(&self, sync_only: bool) -> bool {
    let (bus, nh) = (&self.inner.root.events, const { hash_str_const(E::NAME) });
    let has = bus.has_any_for_hashed(nh, E::NAME, Some(&self.inner.scope), sync_only);
    (!has && bus.trace_active.load(Ordering::Acquire)).then(|| bus.record_skipped_trace(nh, E::NAME, &self.inner.scope, self.fiber().ancestor_ids(), sync_only));
    has
  }
  pub(super) fn finish_traced_report(&self, name: &str, rep: Option<TraceOutput>) -> DispatchReport {
    self.record_if_tracing(rep.unwrap_or_else(|| (DispatchReport::empty(name), Vec::new(), Vec::new())))
  }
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
    reg_async_mut[E: EventKey<Mode = MutAsyncMode>, F: Fn(E::Payload, EventControl) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(E::Payload, EventControl), CoreError>> + Send + 'static](l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_typed::<E, TypedAsyncMut<E::Payload>>(EventListenerKind::MutAsync, Arc::new(move |p, c, cx| poll_async_map(E::NAME, cx, || l(p, c), std::convert::identity)), None, o, once);
    reg_cascade[E: EventKey<Mode = AsyncCascadeMode>, F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + Sync + 'static](l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_typed::<E, TypedAsyncCascade<E::Payload, E::Output>>(EventListenerKind::Cascade, Arc::new(move |p, n| catch_sync(E::NAME, || Ok(l(p, n))).unwrap_or_else(|e| Box::pin(ready(Err(e))))), None, o, once);
    reg_wildcard[F: Fn(&WildcardEvent<'_>) -> Result<(), CoreError> + Send + Sync + 'static](wk: WildcardKey, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_wild(wk, "WildcardEvent", once, HookHandler::Wildcard(ArcSwapOption::from_pointee(Box::new(move |ev: &WildcardEvent<'_>| catch_sync(ev.name, || l(ev))) as WildcardFn)), o);
    reg_wildcard_async[F: Fn(AsyncWildcardEvent) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<(), CoreError>> + Send + 'static](wk: WildcardKey, l: F, once: bool, o: EventOptions) -> Result<Disposable, CoreError> => |s| s.reg_wild(wk, "AsyncWildcardEvent", once, HookHandler::AsyncWildcard(ArcSwapOption::from_pointee(Box::new(move |ev: AsyncWildcardEvent| catch_async_call(ev.name, || l(ev))) as AsyncWildcardFn)), o);
  );
  #[inline(always)]
  pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
    self.inner.root.events.emit_sync::<E>(self, payload).map(|_| ()).map_err(|e| *e)
  }
  pub fn emit_collect<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<Vec<E::Output>, AggregateError> {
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
    let extra = match self.has_hooks_of::<ErrorEvent>().then(|| self.inner.root.events.emit_sync::<ErrorEvent>(self, &FiberErrorReport::new(self, err.clone()))) {
      Some(Ok(n)) if n > 0 => return,
      Some(Err(le)) => format!(" (on_error listener failed: {le})"),
      _ => String::new(),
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
      |l| Arc::new(move |p: Arc<E::Payload>, cx: &mut TaskContext<'_>| poll_async_map(E::NAME, cx, || l(p), |_| ())),
      |a| {
        let le = Arc::clone(&a);
        (
          Arc::new(move |p: Arc<E::Payload>, cx: &mut TaskContext<'_>| poll_async_map(E::NAME, cx, || le(p), |_| ())),
          Box::new(Arc::new(move |p| catch_async_call(E::NAME, || a(p))) as TypedAsync<E::Payload, E::Output>),
        )
      },
    )
  }
  pub(super) fn run_bail_sync_entries<const TRACED: bool, E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    &self, entries: &[Arc<HookEntry>], payload: &E::Payload,
  ) -> (Result<Option<R>, CoreError>, Option<TraceOutput>) {
    run_bail_loop!(self, TRACED, E, R, entries, EventListenerKind::Sync, TypedSync<E::Payload, Option<R>>, payload, |f, _idx| catch_sync(E::NAME, || f(payload)))
  }
  pub(super) fn bail_inner<const TRACED: bool, E: EventKey<Mode = SyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    &self, payload: &E::Payload,
  ) -> (Result<Option<R>, CoreError>, Option<TraceOutput>) {
    let bus = &self.inner.root.events;
    let shard = &bus.shards[const { EventBus::shard_idx(hash_str_const(E::NAME)) }];
    if !TRACED && let Ok(opt) = bus.try_fast_snap(shard, E::NAME, TRACE_ACTIVE_BIT, (), |snap, ()| Ok(self.run_bail_sync_entries::<false, E, R>(&snap.entries, payload).0)) {
      return (opt.unwrap_or(Ok(None)), None);
    }
    shard.load_topic_snap(E::NAME).map_or((Ok(None), None), |s| self.run_bail_sync_entries::<TRACED, E, R>(&s.entries, payload))
  }
  pub(super) async fn bail_async_inner<const TRACED: bool, E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(
    &self, payload: Arc<E::Payload>,
  ) -> (Result<Option<R>, CoreError>, Option<TraceOutput>) {
    let Some(s) = self.inner.root.events.shard_hashed(const { hash_str_const(E::NAME) }).load_topic_snap(E::NAME) else {
      return (Ok(None), None);
    };
    let (mut payload, last_idx) = (Some(payload), s.entries.len().saturating_sub(1));
    run_bail_loop!(self, TRACED, E, R, &s.entries, EventListenerKind::Async, TypedAsync<E::Payload, Option<R>>, payload.as_deref().unwrap(), |f, idx| {
      let p_arg = if idx == last_idx { payload.take().unwrap() } else { Arc::clone(payload.as_ref().unwrap()) };
      f(p_arg).await
    })
  }
  #[cold]
  pub(super) fn cascade_async_slow<'a, const TRACED: bool, E: EventKey<Mode = AsyncCascadeMode>, F: FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>> + Send + 'static>(
    &'a self, preloaded: Option<Arc<HookSnap>>, payload: Arc<E::Payload>, inner: F,
  ) -> TracedCascadeFuture<'a, E::Output> {
    Box::pin(async move {
      let (bus, scope) = (Arc::clone(&self.inner.root.events), &self.inner.scope);
      let mut acc = TraceAcc::new::<TRACED>(E::NAME, &bus, scope);
      let Some(snap) = preloaded.or_else(|| bus.shard_hashed(const { hash_str_const(E::NAME) }).load_topic_snap(E::NAME)) else {
        return (catch_async_res(E::NAME, inner).await, acc.finish());
      };
      let mut layers: Vec<TracedCascadeLayer<E::Payload, E::Output>> = Vec::with_capacity(snap.entries.len());
      for (idx, h) in snap.entries.iter().enumerate() {
        if h.check_eligible_for(scope, payload.as_ref()).is_err() {
          TRACED.then(|| layers.push((idx, Arc::clone(h), None)));
        } else if let Some(f) = h.handler.downcast::<TypedAsyncCascade<E::Payload, E::Output>>(EventListenerKind::Cascade, false).cloned() {
          layers.push((idx, Arc::clone(h), Some(f)));
        } else {
          let err = mismatch_err::<E>(h, EventListenerKind::Cascade, "cascade output");
          acc.record_mismatch::<TRACED>(h, err.to_string());
          if TRACED {
            snap.entries.iter().enumerate().filter(|&(i, _)| i != idx).for_each(|(_, e)| _ = acc.check_skip::<true, _>(e, payload.as_ref(), Some(SkipReason::PriorError)));
          }
          return (Err(err), acc.finish());
        }
      }
      if !TRACED && layers.is_empty() {
        return (catch_async_res(E::NAME, inner).await, None);
      }
      let layers_arc: Arc<[TracedCascadeLayer<E::Payload, E::Output>]> = Arc::from(layers);
      let (layers_tail, scope_cb, payload_tail) = (Arc::clone(&layers_arc), scope.clone(), Arc::clone(&payload));
      let fired = snap.entries.iter().any(|h| h.capped).then(|| Arc::new(Mutex::new(Vec::<Arc<HookEntry>>::new())));
      let _cleanup = fired.as_ref().map(|f| {
        let (fired_drop, bus_drop) = (Arc::clone(f), Arc::clone(&bus));
        crate::utils::DropGuard(Some(move || _ = OnceGuard(&bus_drop, std::mem::take(&mut *lock(&fired_drop)))))
      });
      let trace_st = TRACED.then(|| (Arc::new(Mutex::new((Vec::with_capacity(layers_arc.len()), Vec::new(), 0usize, None::<u64>, false))), acc.observer.clone()));
      let (fired_cb, bus_cb, trace_cb) = (fired, Arc::clone(&bus), trace_st.clone());
      let fut = run_cascade(
        layers_arc,
        E::NAME,
        move |(idx, e, f_opt), make_next| {
          if let Some((st, _)) = &trace_cb {
            let mut s = lock(st);
            s.2 = s.2.max(*idx + 1);
          }
          let claimed = match (e.capped, &fired_cb) {
            (true, Some(fired_mu)) => e.claim_traced(&bus_cb, &mut lock(fired_mu), &scope_cb, payload.as_ref()),
            _ => e.check_eligible_for(&scope_cb, payload.as_ref()),
          };
          match (claimed, f_opt) {
            (Ok(()), Some(f)) => Some(match &trace_cb {
              None => f(Arc::clone(&payload), make_next()),
              Some((st, obs)) => {
                let (next_called, raw_next, slot_idx) = (Arc::new(AtomicBool::new(false)), make_next(), {
                  let mut s = lock(st);
                  (s.0.push((Arc::clone(e), None)), s.0.len() - 1).1
                });
                let nf = Arc::clone(&next_called);
                let tracked: AsyncNext<E::Output> = Arc::new(move || {
                  let (nf, rn) = (Arc::clone(&nf), Arc::clone(&raw_next));
                  Box::pin(async move { (nf.store(true, Ordering::Release), rn().await).1 })
                });
                let (span, fut, e, st_fut) = (TraceSpan::start(obs, e, E::NAME), f(Arc::clone(&payload), tracked), Arc::clone(e), Arc::clone(st));
                Box::pin(async move {
                  let res = match AssertUnwindSafe(fut).catch_unwind().await {
                    Ok(res) => res,
                    Err(p) => {
                      let msg = p.downcast_ref::<&str>().copied().or_else(|| p.downcast_ref::<String>().map(String::as_str)).unwrap_or("non-string panic payload").to_owned();
                      let err_str = CoreError::from_panic(Box::new(msg), E::NAME).to_string();
                      let mut s = lock(&st_fut);
                      (s.4, s.0[slot_idx].1) = (true, span.finish(false, Some(err_str)));
                      drop(s);
                      std::panic::resume_unwind(p);
                    }
                  };
                  let (stopped, mut s) = (!next_called.load(Ordering::Acquire) && res.is_ok(), lock(&st_fut));
                  ((stopped && s.3.is_none()).then(|| s.3 = Some(e.id)), s.4 |= res.is_err(), s.0[slot_idx].1 = span.finish(stopped, res.as_ref().err().map(ToString::to_string)), res).3
                })
              }
            }),
            (res, _) => (trace_cb.as_ref().map(|(st, _)| lock(st).1.push((e.to_skipped(E::NAME, res.err().unwrap_or(SkipReason::OutOfScope)), e.clone_fiber_path()))), None).1,
          }
        },
        inner,
      );
      let res = catch_future_panic(E::NAME, fut).await;
      let rep = trace_st.and_then(|(st, _)| {
        let mut s = lock(&st);
        let reason = if s.4 || res.is_err() { SkipReason::PriorError } else { SkipReason::PropagationStopped };
        layers_tail[s.2..].iter().for_each(|(_, e, _)| _ = acc.check_skip::<TRACED, _>(e, payload_tail.as_ref(), Some(reason)));
        let panic_err = res.as_ref().err().map(ToString::to_string);
        std::mem::take(&mut s.0).into_iter().for_each(|(e, tr)| acc.push_called(tr.unwrap_or_else(|| e.to_trace(E::NAME, Duration::ZERO, false, panic_err.clone())), e.clone_fiber_path()));
        std::mem::take(&mut s.1).into_iter().for_each(|(sk, fp)| acc.push_skipped(sk, fp));
        acc.stopped_by = s.3;
        acc.finish()
      });
      (res, rep)
    })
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
    let entry = Arc::new(HookEntry {
      state: AtomicUsize::new(effective_max.map_or(STATE_UNBOUNDED, |n| n.min(STATE_UNBOUNDED - 1))),
      chain_key: AtomicU64::new(Key::NONE_RAW),
      id: NEXT_HOOK_ID.fetch_add(1, Ordering::Relaxed),
      slot: OnceLock::new(),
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
      fiber_name: (!fiber.is_root()).then(|| fiber.name_arc()),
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
    let disp_weak = Arc::downgrade(&disp.entry);
    _ = entry.disposable.set(Weak::clone(&disp_weak));
    if let Some(sig) = options.signal {
      let sub = sig.on_abort_scoped(move || _ = disp_weak.upgrade().map(|entry| Disposable { entry }.dispose_sync()));
      _ = entry.abort_sub.set(Box::new(Mutex::new(Some(sub))));
      (!entry.is_alive()).then(|| entry.abort_sub.get().map(|slot| lock(slot).take()));
    }
    if entry.is_alive() {
      let max = bus.max_listeners.load(Ordering::Relaxed);
      let max_guard = (max != 0).then(|| (max, bus.max_listeners_gen.load(Ordering::Relaxed)));
      match target {
        Ok((nh, name)) => _ = bus.shard_hashed(nh).insert(nh, name, priority, Arc::clone(&entry), options.prepend, max_guard).map(|c| bus.warn_max_listeners(name, c, max, fiber)),
        Err(wk) => {
          let pat = max_guard.map(|_| wk.as_str().to_owned());
          bus.wildcards.insert(wk, priority, Arc::clone(&entry), options.prepend, max_guard).zip(pat).into_iter().for_each(|(c, p)| bus.warn_max_listeners(&p, c, max, fiber));
        }
      }
      (!entry.is_alive()).then(|| bus.remove_entry(&entry));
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
    let msg = match err {
      Ok(e) => *e,
      Err(p) => CoreError::from_panic(p, name).to_string(),
    };
    EventBus::make_agg_err(name, vec![msg])
  }
}
impl<E: EventKey<Mode = SyncMode>> SyncDispatch<E> for SyncModeDispatch {
  type Arg<'a> = &'a E::Payload;
  #[inline(always)]
  fn run_fast(shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut &E::Payload) -> Option<Result<usize, Box<AggregateError>>> {
    let fast = snap.fast.as_ref()?.downcast_ref::<FastSync<E::Payload>>()?;
    let payload = *arg;
    if (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
      match fast {
        FastSlice::One(f) => {
          if TypeId::of::<E::Payload>() == TypeId::of::<FiberErrorReport>() && !snap.entries[0].allows_payload(payload) {
            return Some(Ok(0));
          }
          return Some(match std::panic::catch_unwind(AssertUnwindSafe(|| f(payload))) {
            Ok(None) => Ok(1),
            Ok(Some(err)) => Err(Self::fast_one_err(E::NAME, Ok(err))),
            Err(e) => Err(Self::fast_one_err(E::NAME, Err(e))),
          });
        }
        FastSlice::Two([f0, f1]) if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() => {
          let snap_ep = snap.dispose_epoch & DISPOSE_EPOCH_MASK;
          let (mut errs, mut ran, mut second_started): (Option<Box<ErrList>>, usize, bool) = (None, 1, false);
          let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
            if let Some(err) = f0(payload) {
              EventBus::push_err(&mut errs, err);
            }
            if shard.dispose_epoch.load(Ordering::Relaxed) == snap_ep || EventBus::check_entry_alive_cold(&snap.entries, 1) {
              second_started = true;
              ran = 2;
              if let Some(err) = f1(payload) {
                EventBus::push_err(&mut errs, err);
              }
            }
          }));
          if let Err(p) = res {
            EventBus::push_err(&mut errs, CoreError::from_panic(p, E::NAME));
            if !second_started && (shard.dispose_epoch.load(Ordering::Relaxed) == snap_ep || EventBus::check_entry_alive_cold(&snap.entries, 1)) {
              ran = 2;
              match std::panic::catch_unwind(AssertUnwindSafe(|| f1(payload))) {
                Ok(Some(err)) => EventBus::push_err(&mut errs, err),
                Ok(None) => {}
                Err(p2) => EventBus::push_err(&mut errs, CoreError::from_panic(p2, E::NAME)),
              }
            }
          }
          return Some(errs.map_or(Ok(ran), |e| Err(EventBus::make_agg_err(E::NAME, *e))));
        }
        _ => {}
      }
    }
    let allows = |h: &HookEntry, _: &()| h.allows_payload(payload);
    let call = |f: &TypedSyncEmit<E::Payload>, _: &mut ()| f(payload);
    let ctx = FastDispatchCtx { name: E::NAME, snap, dispose_epoch: &shard.dispose_epoch, scope };
    Some(EventBus::run_fast_auto::<false, E::Payload, _, _>(ctx, fast.as_slice(), &mut (), allows, call, |_| false))
  }
  #[cold]
  #[inline(never)]
  fn run_entries(bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    let mut n = 0usize;
    bus
      .run_sync_entries::<false, E, _>(
        Some(entries),
        EventListenerKind::Sync,
        scope,
        arg,
        |p| *p,
        |h, p, _| {
          n += 1;
          EventBus::dispatch_sync::<E>(h, *p)
        },
      )
      .0
      .map(|_| n)
      .map_err(Box::new)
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
    if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
      match fast {
        FastSlice::One(f) => {
          let mut ctrl = EventControl::default();
          return Some(match std::panic::catch_unwind(AssertUnwindSafe(|| f(*arg, &mut ctrl))) {
            Ok(None) => Ok(usize::from(ctrl.is_propagation_stopped())),
            Ok(Some(err)) => Err(SyncModeDispatch::fast_one_err(E::NAME, Ok(err))),
            Err(e) => Err(SyncModeDispatch::fast_one_err(E::NAME, Err(e))),
          });
        }
        FastSlice::Two([f0, f1]) => {
          let snap_ep = snap.dispose_epoch & DISPOSE_EPOCH_MASK;
          let (mut ctrl, mut errs, mut second_started) = (EventControl::default(), None::<Box<ErrList>>, false);
          let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
            if let Some(err) = f0(*arg, &mut ctrl) {
              EventBus::push_err(&mut errs, err);
            }
            if !ctrl.is_propagation_stopped() && (shard.dispose_epoch.load(Ordering::Relaxed) == snap_ep || EventBus::check_entry_alive_cold(&snap.entries, 1)) {
              second_started = true;
              if let Some(err) = f1(*arg, &mut ctrl) {
                EventBus::push_err(&mut errs, err);
              }
            }
          }));
          if let Err(p) = res {
            EventBus::push_err(&mut errs, CoreError::from_panic(p, E::NAME));
            if !second_started && !ctrl.is_propagation_stopped() && (shard.dispose_epoch.load(Ordering::Relaxed) == snap_ep || EventBus::check_entry_alive_cold(&snap.entries, 1)) {
              match std::panic::catch_unwind(AssertUnwindSafe(|| f1(*arg, &mut ctrl))) {
                Ok(Some(err)) => EventBus::push_err(&mut errs, err),
                Ok(None) => {}
                Err(p2) => EventBus::push_err(&mut errs, CoreError::from_panic(p2, E::NAME)),
              }
            }
          }
          return Some(errs.map_or_else(|| Ok(usize::from(ctrl.is_propagation_stopped())), |e| Err(EventBus::make_agg_err(E::NAME, *e))));
        }
        FastSlice::Many(_) => {}
      }
    }
    let mut state = (&mut **arg, EventControl::default());
    let allows = |h: &HookEntry, s: &(&mut E::Payload, EventControl)| h.allows_payload(&*s.0);
    let call = |f: &TypedMutSyncEmit<E::Payload>, s: &mut (&mut E::Payload, EventControl)| f(s.0, &mut s.1);
    let stopped = |s: &(&mut E::Payload, EventControl)| s.1.is_propagation_stopped();
    let ctx = FastDispatchCtx { name: E::NAME, snap, dispose_epoch: &shard.dispose_epoch, scope };
    let res = EventBus::run_fast_auto::<true, E::Payload, _, _>(ctx, fast.as_slice(), &mut state, allows, call, stopped);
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
    let trace = bus.run_traced_sync_with::<E, _>(EventListenerKind::MutSync, scope, arg, |p| &**p, |h, p, c| EventBus::dispatch_mut_sync::<E>(h, p, c));
    bus.finish_traced_sync(scope, emitter, trace, |r| usize::from(r.is_propagation_stopped()))
  }
}

pub(super) enum FastFut<'a, In, Out, Pending> {
  Start(Option<In>),
  Pending(Pending),
  Slow(BoxFuture<'a, Out>),
}
pub(super) type MutPending<P> = (Arc<HookSnap>, usize, BoxFuture<'static, Result<(P, EventControl), CoreError>>);
pub(super) type FastMutAsyncPoll<P> = Result<Result<(P, bool), CoreError>, Box<MutPending<P>>>;
pub(super) type SeqPending<P> = (Arc<HookSnap>, usize, Option<Arc<P>>, BoxFuture<'static, Result<(), CoreError>>, Option<Box<ErrList>>);
pub(super) type TracedCascadeLayer<P, O> = (usize, Arc<HookEntry>, Option<TypedAsyncCascade<P, O>>);
pub(super) type TraceOutput = (DispatchReport, Vec<IdPath>, Vec<IdPath>);
pub(super) type TracedCascadeFuture<'a, O> = BoxFuture<'a, (Result<O, CoreError>, Option<TraceOutput>)>;

pub(super) struct FastDispatchCtx<'a> {
  pub(crate) name: &'a str,
  pub(crate) snap: &'a HookSnap,
  pub(crate) dispose_epoch: &'a AtomicU64,
  pub(crate) scope: &'a Scope,
}
pub(super) struct AsyncFastCtx<'a> {
  pub(crate) snap: &'a Arc<HookSnap>,
  pub(crate) shard_ep: &'a AtomicU64,
  pub(crate) scope: &'a Scope,
  pub(crate) start_idx: usize,
}
pub(super) struct RegisterEntrySpec {
  pub(crate) effect_label: EffectLabel,
  pub(crate) target: Result<(u64, &'static str), WildcardKey>,
  pub(crate) payload_ty: TypeId,
  pub(crate) payload_name: &'static str,
  pub(crate) output_name: &'static str,
  pub(crate) once: bool,
  pub(crate) handler: HookHandler,
  pub(crate) options: EventOptions,
}

pub(super) struct TraceAcc<'a> {
  pub(crate) event: &'static str,
  pub(crate) bus: &'a EventBus,
  pub(crate) scope: &'a Scope,
  pub(crate) total_t: Option<TraceTimer>,
  pub(crate) called: Vec<ListenerTrace>,
  pub(crate) called_fibers: Vec<IdPath>,
  pub(crate) skipped: Vec<SkippedListener>,
  pub(crate) skipped_fibers: Vec<IdPath>,
  pub(crate) stopped_by: Option<u64>,
  pub(crate) observer: Option<Arc<ListenerObserverHook>>,
}
impl<'a> TraceAcc<'a> {
  pub(super) fn new<const TRACED: bool>(event: &'static str, bus: &'a EventBus, scope: &'a Scope) -> Self {
    let observer = (TRACED && bus.observer_active.load(Ordering::Acquire)).then(|| bus.listener_observer.load_full()).flatten();
    Self { event, bus, scope, total_t: TRACED.then(TraceTimer::now), called: Vec::new(), called_fibers: Vec::new(), skipped: Vec::new(), skipped_fibers: Vec::new(), stopped_by: None, observer }
  }
  pub(super) fn finish(self) -> Option<TraceOutput> {
    self.total_t.map(|t| {
      (DispatchReport { event: self.event.to_owned(), called: self.called, skipped: self.skipped, stopped_by: self.stopped_by, total_duration: t.elapsed() }, self.called_fibers, self.skipped_fibers)
    })
  }
  pub(super) fn enter<const TRACED: bool>(&self, h: &Arc<HookEntry>) -> Option<TraceSpan> {
    TRACED.then(|| TraceSpan::start(&self.observer, h, self.event))
  }
  pub(super) fn check_skip<const TRACED: bool, P: 'static>(&mut self, h: &HookEntry, payload: &P, override_skip: Option<SkipReason>) -> bool {
    h.check_eligible_for(self.scope, payload).err().or(override_skip).is_none_or(|r| (self.skip::<TRACED>(h, r), false).1)
  }
  pub(super) fn claim_or_skip<const TRACED: bool, P: 'static>(&mut self, h: &Arc<HookEntry>, payload: &P, fired: &mut Vec<Arc<HookEntry>>) -> bool {
    h.claim_traced(self.bus, fired, self.scope, payload).map_or_else(|r| (self.skip::<TRACED>(h, r), false).1, |()| true)
  }
  pub(super) fn push_called(&mut self, tr: ListenerTrace, fp: IdPath) {
    self.called.push(tr);
    self.called_fibers.push(fp);
  }
  pub(super) fn push_skipped(&mut self, sk: SkippedListener, fp: IdPath) {
    self.skipped.push(sk);
    self.skipped_fibers.push(fp);
  }
  pub(super) fn skip<const TRACED: bool>(&mut self, h: &HookEntry, reason: SkipReason) {
    TRACED.then(|| self.push_skipped(h.to_skipped(self.event, reason), h.clone_fiber_path()));
  }
  pub(super) fn exit<const TRACED: bool>(&mut self, h: &HookEntry, enter: Option<TraceSpan>, stopped: bool, err: Option<String>) {
    TRACED.then(|| {
      (stopped && self.stopped_by.is_none()).then(|| self.stopped_by = Some(h.id));
      self.push_called(enter.and_then(|sp| sp.finish(stopped, err.clone())).unwrap_or_else(|| h.to_trace(self.event, Duration::ZERO, stopped, err)), h.clone_fiber_path());
    });
  }
  pub(super) fn record_mismatch<const TRACED: bool>(&mut self, h: &HookEntry, err: String) {
    TRACED.then(|| {
      self.observer.as_ref().into_iter().for_each(|obs| obs_mismatch(obs, h, self.event, err.as_str()));
      self.push_called(h.to_trace(self.event, Duration::ZERO, false, Some(err)), h.clone_fiber_path());
    });
  }
  pub(super) fn bail_step<const TRACED: bool, R>(
    &mut self, h: &HookEntry, t: Option<TraceSpan>, res: Result<Option<R>, CoreError>, out: &mut Result<Option<R>, CoreError>, prior_err: &mut bool,
  ) -> Option<Result<Option<R>, CoreError>> {
    if !TRACED {
      return (!matches!(res, Ok(None))).then_some(res);
    }
    match res {
      Ok(None) => self.exit::<TRACED>(h, t, false, None),
      Ok(Some(v)) => (self.exit::<TRACED>(h, t, true, None), *out = Ok(Some(v))).0,
      Err(err) => (self.exit::<TRACED>(h, t, false, Some(err.to_string())), *out = Err(err), *prior_err = true).0,
    }
    None
  }
  pub(super) fn prepare_entry<const TRACED: bool, const ALLOW_ASYNC_WILD: bool, E: EventKey>(
    &mut self, h: &Arc<HookEntry>, payload: &E::Payload, once_list: &mut Vec<Arc<HookEntry>>, expected: EventListenerKind, override_skip: Option<SkipReason>, errors: &mut Vec<String>,
  ) -> bool {
    if !self.check_skip::<TRACED, E::Payload>(h, payload, override_skip) {
      return false;
    }
    let wb = h.handler.wild_bits();
    let compat = (if ALLOW_ASYNC_WILD { wb != 0 } else { (wb & 1) != 0 }) || (h.handler.kind() == expected && h.payload_ty == TypeId::of::<E::Payload>());
    if !compat {
      let msg = mismatch_err::<E>(h, expected, "output").to_string();
      self.record_mismatch::<TRACED>(h, msg.clone());
      (!TRACED || ALLOW_ASYNC_WILD).then(|| errors.push(msg));
      return false;
    }
    self.claim_or_skip::<TRACED, E::Payload>(h, payload, once_list)
  }
  pub(super) fn bail_prepare<'h, const TRACED: bool, E: EventKey, T: 'static, R>(
    &mut self, h: &'h Arc<HookEntry>, payload: &E::Payload, fired: &mut Vec<Arc<HookEntry>>, expected: EventListenerKind, out: &mut Result<Option<R>, CoreError>, prior_err: &mut bool,
  ) -> Option<(&'h T, Option<TraceSpan>)> {
    let ov = (TRACED && (*prior_err || self.stopped_by.is_some())).then_some(if *prior_err { SkipReason::PriorError } else { SkipReason::PropagationStopped });
    if !self.check_skip::<TRACED, E::Payload>(h, payload, ov) {
      return None;
    }
    let Some(f) = h.handler.downcast::<T>(expected, true) else {
      let err = mismatch_err::<E>(h, expected, "bail output");
      self.record_mismatch::<TRACED>(h, err.to_string());
      (*out, *prior_err) = (Err(err), true);
      return None;
    };
    self.claim_or_skip::<TRACED, E::Payload>(h, payload, fired).then(|| (f, self.enter::<TRACED>(h)))
  }
}

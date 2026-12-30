use super::{
  store::*,
  trace::{TraceAcc, TraceOutput},
  types::*,
  wildcard::*,
};
use crate::{
  context::Context,
  utils::{AggregateError, AnyArc, CachePadded, CoreError, FastMap, HASH_GOLDEN_RATIO, IdPath, PollStep, await_poll_step, catch_sync, finish_agg, hash_str_const, lock::lock},
};
use arc_swap::ArcSwapOption;
use futures_util::{future::BoxFuture, stream::StreamExt};
use std::{
  any::{Any, TypeId},
  fmt,
  future::Future,
  panic::AssertUnwindSafe,
  sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
  task::{Context as TaskContext, Poll},
};

#[inline(always)]
fn event_tls_idx(bus_id: u64, shard_idx: usize) -> usize {
  ((bus_id.wrapping_mul(HASH_GOLDEN_RATIO) as usize) ^ shard_idx) & (EVENT_TLS_SIZE - 1)
}

struct MonoSyncBatch<P, O, F> {
  fns: Box<[Arc<SyncListener<F, O>>]>,
  _p: std::marker::PhantomData<fn(&P)>,
}
impl<P: 'static, O: 'static, F: Fn(&P) -> Result<O, CoreError> + Send + Sync + 'static> MonoSyncBatch<P, O, F> {
  #[cold]
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn run_resume(
    &self, name: &'static str, snap_ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, payload: &P, mut next_i: usize, mut skipped: usize, mut errs: Option<Box<ErrList>>,
    first_panic: Box<dyn Any + Send>,
  ) -> Result<usize, Box<AggregateError>> {
    EventBus::push_err(&mut errs, CoreError::from_panic(first_panic, name));
    while next_i < self.fns.len() {
      let start = next_i;
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        for (off, f) in self.fns[start..].iter().enumerate() {
          let idx = start.wrapping_add(off);
          next_i = idx.wrapping_add(1);
          if disp_ep.load(Ordering::Relaxed) != snap_ep && !EventBus::check_entry_alive_cold(entries, idx) {
            skipped = skipped.wrapping_add(1);
          } else if let Err(err) = (f.0)(payload) {
            EventBus::push_err(&mut errs, err);
          }
        }
      }));
      if let Err(p) = res {
        EventBus::push_err(&mut errs, CoreError::from_panic(p, name));
      }
    }
    errs.map_or(Ok(self.fns.len().wrapping_sub(skipped)), |e| Err(EventBus::make_agg_err(name, *e)))
  }
}
impl<P: 'static, O: 'static, F: Fn(&P) -> Result<O, CoreError> + Send + Sync + 'static> SyncBatch<P> for MonoSyncBatch<P, O, F> {
  fn run_unscoped(&self, name: &'static str, snap_disp_ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, payload: &P) -> Result<usize, Box<AggregateError>> {
    struct Progress<'a> {
      out: &'a mut usize,
      next: usize,
    }
    impl Drop for Progress<'_> {
      #[inline(always)]
      fn drop(&mut self) {
        *self.out = self.next;
      }
    }
    let (snap_ep, mut next_i, mut skipped, mut errs): (u64, usize, usize, Option<Box<ErrList>>) = (snap_disp_ep & DISPOSE_EPOCH_MASK, 0, 0, None);
    let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
      let ep = snap_ep;
      let mut progress = Progress { out: &mut next_i, next: 0 };
      if let Some((first, rest)) = self.fns.split_first() {
        progress.next = 1;
        if let Err(err) = (first.0)(payload) {
          EventBus::push_err(&mut errs, err);
        }
        let mut idx = 1usize;
        let (chunks, rem) = rest.as_chunks::<8>();
        for chunk in chunks {
          for (off, f) in chunk.iter().enumerate() {
            let cur = idx.wrapping_add(off);
            progress.next = cur.wrapping_add(1);
            if disp_ep.load(Ordering::Relaxed) != ep && !EventBus::check_entry_alive_cold(entries, cur) {
              skipped = skipped.wrapping_add(1);
            } else if let Err(err) = (f.0)(payload) {
              EventBus::push_err(&mut errs, err);
            }
          }
          idx = idx.wrapping_add(8);
        }
        for f in rem {
          progress.next = idx.wrapping_add(1);
          if disp_ep.load(Ordering::Relaxed) != ep && !EventBus::check_entry_alive_cold(entries, idx) {
            skipped = skipped.wrapping_add(1);
          } else if let Err(err) = (f.0)(payload) {
            EventBus::push_err(&mut errs, err);
          }
          idx = idx.wrapping_add(1);
        }
      }
    }));
    if let Err(p) = res {
      return self.run_resume(name, snap_ep, entries, disp_ep, payload, next_i, skipped, errs, p);
    }
    errs.map_or(Ok(self.fns.len().wrapping_sub(skipped)), |e| Err(EventBus::make_agg_err(name, *e)))
  }
  fn run_auto(&self, ctx: FastDispatchCtx<'_>, payload: &P) -> Result<usize, Box<AggregateError>> {
    EventBus::run_fast_auto::<false, P, _, _>(ctx, &self.fns, &mut (), |h, _| h.allows_payload(payload), |f, _| Context::err_to_msg((f.0)(payload)), |_| false)
  }
}

pub(super) fn pack_fast_sync<P: Send + Sync + 'static, O: 'static, F: Fn(&P) -> Result<O, CoreError> + Send + Sync + 'static>(entries: &[Arc<HookEntry>]) -> Option<AnyBox> {
  let get = |h: &Arc<HookEntry>| if let HookHandler::Typed { typed, .. } = &h.handler { typed.downcast_ref::<TypedSyncEmit<P>>().cloned() } else { None };
  match entries {
    [h] => get(h).map(|f| Box::new(FastSync::One(f)) as AnyBox),
    [h0, h1] => get(h0).zip(get(h1)).map(|(f0, f1)| Box::new(FastSync::Two([f0, f1])) as AnyBox),
    _ => {
      let mut mono = Vec::with_capacity(entries.len());
      let mut all_mono = true;
      for h in entries {
        let f = get(h)?;
        match f.into_any_arc().downcast::<SyncListener<F, O>>() {
          Ok(m) => mono.push(m),
          Err(_) => {
            all_mono = false;
            break;
          }
        }
      }
      if all_mono {
        let batch: Arc<dyn SyncBatch<P>> = Arc::new(MonoSyncBatch::<P, O, F> { fns: mono.into_boxed_slice(), _p: std::marker::PhantomData });
        Some(Box::new(FastSync::Mono(batch)) as AnyBox)
      } else {
        entries.iter().map(get).collect::<Option<Arc<[_]>>>().map(|b| Box::new(FastSync::Many(b)) as AnyBox)
      }
    }
  }
}

pub(super) trait SyncDispatch<E: EventKey> {
  type Arg<'a>
  where
    E::Payload: 'a;
  fn run_fast(shard: &EventShard, snap: &HookSnap, scope: &Scope, arg: &mut Self::Arg<'_>) -> Option<Result<usize, Box<AggregateError>>>;
  fn run_merged_fast(_bus: &EventBus, _wc: &WildSnapCache, _scope: &Scope, _arg: &mut Self::Arg<'_>) -> Option<Result<usize, Box<AggregateError>>> {
    None
  }
  fn run_wild_fast(_bus: &EventBus, _cached: &WildCachedEntry, _scope: &Scope, _arg: &mut Self::Arg<'_>) -> Option<Result<usize, Box<AggregateError>>> {
    None
  }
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
  pub(super) fn run_fast_one(name: &'static str, f: impl FnOnce() -> Option<Box<ErrMsg>>) -> Result<(), Box<AggregateError>> {
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
      Ok(None) => Ok(()),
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
        FastSync::One(f) => {
          if TypeId::of::<E::Payload>() == TypeId::of::<FiberErrorReport>() && !snap.entries[0].allows_payload(payload) {
            return Some(Ok(0));
          }
          return Some(Self::run_fast_one(E::NAME, || f.call(payload)).map(|()| 1));
        }
        FastSync::Two(pair) if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() => {
          return Some(EventBus::run_fast_two::<false, _, _>(E::NAME, snap.dispose_epoch, &snap.entries, &shard.dispose_epoch, pair, &mut (), |f, _| f.call(payload), |_| false));
        }
        FastSync::Many(slice) if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() => {
          return Some(EventBus::run_fast_sync_unscoped(E::NAME, snap.dispose_epoch, &snap.entries, &shard.dispose_epoch, slice, payload));
        }
        FastSync::Mono(batch) if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() => {
          return Some(batch.run_unscoped(E::NAME, snap.dispose_epoch, &snap.entries, &shard.dispose_epoch, payload));
        }
        _ => {}
      }
    }
    let ctx = FastDispatchCtx { name: E::NAME, snap, dispose_epoch: &shard.dispose_epoch, scope };
    match fast {
      FastSync::One(f) => Some(EventBus::run_fast_auto::<false, E::Payload, _, _>(ctx, std::slice::from_ref(f), &mut (), |h, _| h.allows_payload(payload), |f, _| f.call(payload), |_| false)),
      FastSync::Two(pair) => Some(EventBus::run_fast_auto::<false, E::Payload, _, _>(ctx, pair.as_slice(), &mut (), |h, _| h.allows_payload(payload), |f, _| f.call(payload), |_| false)),
      FastSync::Many(slice) => Some(EventBus::run_fast_auto::<false, E::Payload, _, _>(ctx, slice, &mut (), |h, _| h.allows_payload(payload), |f, _| f.call(payload), |_| false)),
      FastSync::Mono(batch) => Some(batch.run_auto(ctx, payload)),
    }
  }
  #[inline]
  fn run_merged_fast(_bus: &EventBus, wc: &WildSnapCache, scope: &Scope, arg: &mut &E::Payload) -> Option<Result<usize, Box<AggregateError>>> {
    let fast = wc.sync_fast_for::<E::Payload>()?;
    let entries = wc.sync_entries.as_deref()?;
    Some(EventBus::run_packed_merged_sync::<E>(entries, fast, scope, *arg))
  }
  #[inline]
  fn run_wild_fast(_bus: &EventBus, cached: &WildCachedEntry, scope: &Scope, arg: &mut &E::Payload) -> Option<Result<usize, Box<AggregateError>>> {
    let fast = cached.sync_fast.as_ref()?;
    Some(EventBus::run_packed_wild_sync::<E>(&cached.entries, fast, scope, *arg))
  }
  #[cold]
  #[inline(never)]
  fn run_entries(bus: &EventBus, entries: &[Arc<HookEntry>], scope: &Scope, arg: &mut &E::Payload) -> Result<usize, Box<AggregateError>> {
    let mut n = 0usize;
    bus.run_sync_entries::<false, E, _>(Some(entries), EventListenerKind::Sync, scope, arg, |p| *p, |_| true, |h, p, _| (n += 1, EventBus::dispatch_sync::<E>(h, *p)).1).0.map(|_| n).map_err(Box::new)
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
        FastSlice::One(f) => return Some(SyncModeDispatch::run_fast_one(E::NAME, || f(state.0, &mut state.1)).map(|()| usize::from(state.1.is_propagation_stopped()))),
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
      .run_sync_entries::<false, E, _>(Some(entries), EventListenerKind::MutSync, scope, arg, |p| &**p, |_| true, |h, p, c| EventBus::dispatch_mut_sync::<E>(h, p, c))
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

pub(super) struct OnceGuard<'a>(pub(super) &'a EventBus, pub(super) Vec<Arc<HookEntry>>);
impl Drop for OnceGuard<'_> {
  fn drop(&mut self) {
    if !self.1.is_empty() {
      self.0.cleanup_once(&self.1);
      self.1.iter().for_each(|h| h.teardown(true));
    }
  }
}

pub(crate) struct EventBus {
  pub(super) id: u64,
  pub(super) wildcards: WildcardRegistry,
  pub(super) live_hooks: CachePadded<AtomicUsize>,
  pub(super) max_listeners: AtomicUsize,
  pub(super) max_listeners_gen: AtomicU64,
  pub(super) max_listeners_hook: ArcSwapOption<MaxListenersHook>,
  pub(super) listener_observer: ArcSwapOption<ListenerObserverHook>,
  pub(super) observer_active: AtomicBool,
  pub(super) trace_active: CachePadded<AtomicBool>,
  pub(super) trace_state: Mutex<TracerState>,
  pub(super) shards: [EventShard; EVENT_SHARDS],
}
impl Default for EventBus {
  fn default() -> Self {
    Self {
      id: NEXT_BUS_ID.fetch_add(1, Ordering::Relaxed),
      wildcards: WildcardRegistry::default(),
      live_hooks: CachePadded(AtomicUsize::new(0)),
      max_listeners: AtomicUsize::new(0),
      max_listeners_gen: AtomicU64::new(1),
      max_listeners_hook: ArcSwapOption::empty(),
      listener_observer: ArcSwapOption::empty(),
      observer_active: AtomicBool::new(false),
      trace_active: CachePadded(AtomicBool::new(false)),
      trace_state: Mutex::default(),
      shards: std::array::from_fn(|_| EventShard::new()),
    }
  }
}
impl Drop for EventBus {
  fn drop(&mut self) {
    EVENT_TLS_DROP_GEN.fetch_add(1, Ordering::Release);
  }
}
impl EventBus {
  impl_ctx_fwd!(priv_inline:
    shard_hashed(name_hash: u64) -> &EventShard => |s| &s.shards[Self::shard_idx(name_hash)];
  );
  impl_ctx_fwd!(priv:
    is_traced() -> bool => |s| s.trace_active.load(Ordering::Acquire) || s.observer_active.load(Ordering::Acquire);
    sync_trace_flag(enabled: bool) -> () => |s| { s.trace_active.store(enabled, Ordering::Release); s.set_shards_bit(TRACE_ACTIVE_BIT, enabled || s.observer_active.load(Ordering::Acquire)); };
    set_shards_bit(bit: u64, active: bool) -> () => |s| s.shards.iter().for_each(|sh| sh.set_version_bit(bit, active));
    has_any_hooks_in_scope(scope: &Scope, caller_fiber: Option<&IdPath>) -> bool => |s| s.visit_buckets(|_, es| es.iter().any(|h| h.is_eligible(Some(scope)) && h.visible_to(caller_fiber)));
    merged_entries_hashed(name_hash: u64, name: &str) -> Option<Arc<[Arc<HookEntry>]>> => |s| s.merged_entries_hashed_for(name_hash, name, false);
    finish_traced_opt[R](scope: &Scope, emitter: &IdPath, pair: (R, Option<TraceOutput>)) -> R => |s| { if let Some(r) = pair.1 { s.record_trace(scope, emitter, r); } pair.0 };
    load_sync_entries[E: EventKey]() -> Option<Arc<[Arc<HookEntry>]>> => |s| {
      let nh = const { hash_str_const(E::NAME) };
      if s.wildcards.counts[0].load(Ordering::Acquire) == 0 { s.shard_hashed(nh).load_topic_snap(E::NAME).map(|sn| Arc::clone(&sn.entries)) } else { s.merged_entries_hashed_for(nh, E::NAME, true) }
    };
    visit_buckets[F: FnMut(&str, &[Arc<HookEntry>]) -> bool](f: F) -> bool => |s| { let mut f = f; s.live_hooks.load(Ordering::Acquire) != 0 && (s.shards.iter().any(|sh| sh.visit_topics(&mut f)) || (s.wildcards.has_any_for(false) && s.wildcards.visit_all(f))) };
    set_listener_observer(hook: Option<Arc<ListenerObserverHook>>) -> () => |s| { let (st, has_obs) = (lock(&s.trace_state), hook.is_some()); s.listener_observer.store(hook); s.observer_active.store(has_obs, Ordering::Release); s.set_shards_bit(TRACE_ACTIVE_BIT, st.active() || has_obs); };
    set_tracing(enabled: bool) -> () => |s| { let mut st = lock(&s.trace_state); let was = st.active(); st.manual_enabled = enabled; (was != st.active()).then(|| s.sync_trace_flag(st.active())); };
    remove_entry(entry: &HookEntry) -> () => |s| match &entry.slot { HookSlot::Exact(nh, name, prio) => _ = s.shard_hashed(*nh).remove_items(&[(name, *prio, entry)]), HookSlot::Wildcard(wk, prio) => _ = s.wildcards.remove_items(&[(wk.as_ref(), *prio, entry)]) };
    has_any_for_hashed(nh: u64, name: &str, scope: Option<&Scope>, sync_only: bool, caller_fiber: Option<&IdPath>) -> bool => |s| { let mut hit = false; if s.live_hooks.load(Ordering::Acquire) != 0 { s.visit_named(nh, name, sync_only, |es| { hit = es.iter().any(|h| (!sync_only || h.handler.wild_bits() != 2) && h.is_eligible(scope) && h.visible_to(caller_fiber)); hit }); } hit };
    count_hashed(nh: u64, name: &str, scope: Option<&Scope>, caller_fiber: Option<&IdPath>) -> usize => |s| { let mut n = 0; s.visit_named(nh, name, false, |es| { n += es.iter().filter(|h| h.is_eligible(scope) && h.visible_to(caller_fiber)).count(); false }); n };
    event_names(scope: Option<&Scope>, caller_fiber: Option<&IdPath>) -> Vec<String> => |s| { let mut names = Vec::new(); s.visit_buckets(|name, es| { if es.iter().any(|h| h.is_eligible(scope) && h.visible_to(caller_fiber)) { names.push(name.to_owned()); } false }); names.sort_unstable(); names.dedup(); names };
    merged_entries_hashed_for(name_hash: u64, name: &str, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> => |s| match s.shard_hashed(name_hash).load_topic_snap(name) { Some(snap) => snap.load_wild_merged(name, &s.wildcards, sync_only).or_else(|| (!snap.entries.is_empty()).then(|| Arc::clone(&snap.entries))), None => s.wildcards.has_any_for(sync_only).then(|| s.wildcards.lookup_resolved(name_hash, name, sync_only, |h| h.map(|c| Arc::clone(&c.entries)))).flatten() };
    run_traced_sync_with[E: EventKey, A](expected: EventListenerKind, scope: &Scope, arg: &mut A, payload_ref: impl Fn(&A) -> &E::Payload, dispatch: impl FnMut(&HookEntry, &mut A, &mut EventControl) -> Result<(), CoreError>) -> TraceOutput => |s| { let entries = s.load_sync_entries::<E>(); s.run_sync_entries::<true, E, A>(entries.as_deref(), expected, scope, arg, payload_ref, |_| true, dispatch).1.unwrap_or_else(|| (DispatchReport::empty(E::NAME), Vec::new(), Vec::new())) };
    visit_named(nh: u64, name: &str, sync_only: bool, f: impl FnMut(&[Arc<HookEntry>]) -> bool) -> () => |s| { let mut f = f; if let Some(wk) = Self::parse_wild_name(name) { if s.wildcards.has_any_for(sync_only) && let Some(es) = s.wildcards.bucket(&wk) { f(&es); } } else if !s.shard_hashed(nh).load_topic_snap(name).is_some_and(|sn| f(&sn.entries)) && s.wildcards.has_any_for(sync_only) { s.wildcards.visit_matching(name, |_, _, es| f(es)); } };
    finish_traced_sync(scope: &Scope, emitter: &IdPath, trace: TraceOutput, val: impl FnOnce(&DispatchReport) -> usize) -> Result<usize, Box<AggregateError>> => |s| { let (out, errs): (_, Vec<_>) = (val(&trace.0), trace.0.called.iter().filter_map(|t| t.error.clone()).collect()); let res = if errs.is_empty() { Ok(out) } else { Err(Box::new(AggregateError::new(&trace.0.event, errs))) }; s.record_trace(scope, emitter, trace); res };
  );
  #[inline(always)]
  pub(super) fn delta_live(&self, wild_bits: u8, add: bool) {
    _ = if add { self.live_hooks.fetch_add(1, Ordering::AcqRel) } else { self.live_hooks.fetch_sub(1, Ordering::AcqRel) };
    if (wild_bits & 1) != 0 {
      self.delta_wild_count(0, add);
    }
    if (wild_bits & 2) != 0 {
      self.delta_wild_count(1, add);
    }
  }
  pub(super) fn cleanup_once(&self, fired: &[Arc<HookEntry>]) {
    if let [h] = fired {
      return self.remove_entry(h);
    }
    let (mut by_shard, mut wild_items) = (FastMap::<usize, Vec<_>>::default(), Vec::new());
    fired.iter().for_each(|h| match &h.slot {
      HookSlot::Exact(nh, name, prio) => by_shard.entry(Self::shard_idx(*nh)).or_default().push((*name, *prio, h.as_ref())),
      HookSlot::Wildcard(wk, prio) => wild_items.push((wk.as_ref(), *prio, h.as_ref())),
    });
    by_shard.into_iter().for_each(|(i, items)| _ = self.shards[i].remove_items(&items));
    (!wild_items.is_empty()).then(|| self.wildcards.remove_items(&wild_items));
  }
  #[cold]
  #[inline(never)]
  pub(super) fn push_err(errors: &mut Option<Box<ErrList>>, msg: impl fmt::Display) {
    errors.get_or_insert_with(|| Box::new(Vec::new())).push(msg.to_string());
  }
  #[cold]
  #[inline(never)]
  pub(super) fn make_agg_err(name: &str, errs: ErrList) -> Box<AggregateError> {
    Box::new(AggregateError::new(name, errs))
  }
  #[cold]
  #[inline(never)]
  pub(super) fn check_entry_alive_cold(entries: &[Arc<HookEntry>], i: usize) -> bool {
    entries.get(i).is_some_and(|e| e.is_alive())
  }
  #[inline(always)]
  pub(super) const fn shard_idx(name_hash: u64) -> usize {
    ((name_hash ^ (name_hash >> 32)) as usize) & (EVENT_SHARDS - 1)
  }
  pub(super) fn parse_wild_name(name: &str) -> Option<WildcardKey> {
    name.contains('*').then(|| parse_wildcard_pattern(name).ok()).flatten()
  }
  #[inline]
  pub(super) fn dispatch_wild_or_err<E: EventKey>(h: &HookEntry, payload: &E::Payload, expected: EventListenerKind) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::Wildcard(slot) => slot.load().as_deref().map_or(Ok(()), |f| catch_sync(E::NAME, || f(&WildcardEvent { name: E::NAME, payload }))),
      _ => Err(mismatch_err::<E>(h, expected, "output")),
    }
  }
  #[inline]
  pub(super) fn dispatch_sync<E: EventKey>(h: &HookEntry, payload: &E::Payload) -> Result<(), CoreError> {
    h.handler
      .downcast::<TypedSyncEmit<E::Payload>>(EventListenerKind::Sync, false)
      .map_or_else(|| Self::dispatch_wild_or_err::<E>(h, payload, EventListenerKind::Sync), |f| catch_sync(E::NAME, || f.call(payload).map_or(Ok(()), |e| Err(CoreError::custom(*e)))))
  }
  #[inline]
  pub(super) fn dispatch_mut_sync<E: EventKey>(h: &HookEntry, payload: &mut E::Payload, control: &mut EventControl) -> Result<(), CoreError> {
    match h.handler.downcast::<TypedMutSyncEmit<E::Payload>>(EventListenerKind::MutSync, false) {
      Some(f) => catch_sync(E::NAME, || f(payload, control).map_or(Ok(()), |e| Err(CoreError::custom(*e)))),
      None => Self::dispatch_wild_or_err::<E>(h, payload, EventListenerKind::MutSync),
    }
  }
  #[cold]
  #[inline(never)]
  fn str_eq_cold(a: &str, b: &str) -> bool {
    a == b
  }
  #[inline(always)]
  pub(super) fn str_eq_fast(a: &str, b: &str) -> bool {
    (std::ptr::eq(a.as_ptr(), b.as_ptr()) && a.len() == b.len()) || Self::str_eq_cold(a, b)
  }
  #[inline(always)]
  fn wild_snap_clean(&self, snap: &HookSnap, wild_sync_only: Option<bool>) -> bool {
    let Some(sync_only) = wild_sync_only else { return true };
    !self.wildcards.has_any_for(sync_only) || snap.cold.clean_ep[usize::from(!sync_only)].load(Ordering::Acquire) == self.wildcards.epoch_for(sync_only)
  }
  #[cold]
  #[inline(never)]
  pub(super) fn try_fast_snap_miss<Ctx, R>(
    &self, shard: &EventShard, name: &'static str, flag_mask: u64, wild_sync_only: Option<bool>, ctx: Ctx, on_hit: impl FnOnce(&Arc<HookSnap>, Ctx) -> Result<R, Ctx>,
  ) -> Result<Option<R>, Ctx> {
    let ver = shard.version.load(Ordering::Acquire);
    if (ver & flag_mask) != 0 {
      return Err(ctx);
    }
    if (ver & SHARD_NONEMPTY_BIT) == 0 {
      return if wild_sync_only.is_some_and(|s| self.wildcards.has_any_for(s)) { Err(ctx) } else { Ok(None) };
    }
    let guard = shard.snap.load();
    match &**guard {
      ShardSnap::Single(single) if Self::str_eq_fast(single.topic, name) => {
        if shard.pending_inserts.load(Ordering::Acquire) {
          return Err(ctx);
        }
        ((ver & ALL_FLAG_BITS) == 0 && single.fast.is_some()).then(|| shard.repopulate_fast_snap());
        if !self.wild_snap_clean(single, wild_sync_only) {
          return Err(ctx);
        }
        return on_hit(single, ctx).map(Some);
      }
      ShardSnap::Map(map) => match map.get(name) {
        Some(slot) if !slot.dirty.load(Ordering::Acquire) => {
          return match slot.snap.load().as_ref() {
            Some(h) => {
              if (ver & ALL_FLAG_BITS) == 0 && !shard.pending_inserts.load(Ordering::Acquire) {
                shard.repopulate_fast_snap();
              }
              if !self.wild_snap_clean(h, wild_sync_only) {
                return Err(ctx);
              }
              on_hit(h, ctx).map(Some)
            }
            None => Err(ctx),
          };
        }
        Some(_) => return Err(ctx),
        None => {}
      },
      ShardSnap::Dirty => return Err(ctx),
      ShardSnap::Empty | ShardSnap::Single(..) => {}
    }
    if !shard.pending_inserts.load(Ordering::Acquire) {
      drop(guard);
      if shard.version.load(Ordering::Acquire) == ver {
        return if wild_sync_only.is_some_and(|s| self.wildcards.has_any_for(s)) { Err(ctx) } else { Ok(None) };
      }
    }
    Err(ctx)
  }
  #[cold]
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn try_fast_snap_tls_miss<Ctx, R>(
    &self, tls: &EventTlsState, shard_idx: usize, name_hash: u64, name: &'static str, flag_mask: u64, wild_sync_only: Option<bool>, ctx: Ctx,
    on_hit: impl FnOnce(&Arc<HookSnap>, Ctx) -> Result<R, Ctx>,
  ) -> Result<Option<R>, Ctx> {
    let shard = &self.shards[shard_idx];
    let ver1 = shard.version.load(Ordering::Acquire);
    let fs_guard = shard.fast_snap.load();
    if let Some(fs) = fs_guard.as_ref().and_then(|s| s.lookup(name_hash, name)) {
      if (ver1 & flag_mask) == 0 && shard.version.load(Ordering::Acquire) == ver1 {
        let slot = &tls.slots[event_tls_idx(self.id, shard_idx)];
        slot.bus_and_shard.set((self.id << 6) | (shard_idx as u64));
        slot.drop_gen.set(EVENT_TLS_DROP_GEN.load(Ordering::Relaxed));
        slot.version.set(ver1);
        slot.topic.set(fs.snap.topic);
        slot.weak.set(Some(fs.weak_lease(tls.lease_shard())));
      }
      if !self.wild_snap_clean(&fs.snap, wild_sync_only) {
        return Err(ctx);
      }
      return on_hit(&fs.snap, ctx).map(Some);
    }
    drop(fs_guard);
    self.try_fast_snap_miss(shard, name, flag_mask, wild_sync_only, ctx, on_hit)
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments)]
  pub(super) fn try_fast_snap_tls<Ctx, R>(
    &self, tls: &EventTlsState, shard_idx: usize, name_hash: u64, name: &'static str, flag_mask: u64, wild_sync_only: Option<bool>, ctx: Ctx,
    on_hit: impl FnOnce(&Arc<HookSnap>, Ctx) -> Result<R, Ctx>,
  ) -> Result<Option<R>, Ctx> {
    let shard = &self.shards[shard_idx];
    let ver = shard.version.load(Ordering::Acquire);
    if (ver & flag_mask) == 0 {
      let slot = &tls.slots[event_tls_idx(self.id, shard_idx)];
      let key = (self.id << 6) | (shard_idx as u64);
      if slot.version.get() == ver && slot.bus_and_shard.get() == key && Self::str_eq_fast(slot.topic.get(), name) {
        let w = slot.weak.take();
        if let Some(lease) = w.as_ref().and_then(Weak::upgrade) {
          slot.weak.set(w);
          if self.wild_snap_clean(&lease.0, wild_sync_only) {
            return on_hit(&lease.0, ctx).map(Some);
          }
          return Err(ctx);
        }
        slot.bus_and_shard.set(0);
      } else if slot.drop_gen.get() != EVENT_TLS_DROP_GEN.load(Ordering::Relaxed) {
        slot.weak.set(None);
        slot.bus_and_shard.set(0);
      }
    }
    self.try_fast_snap_tls_miss(tls, shard_idx, name_hash, name, flag_mask, wild_sync_only, ctx, on_hit)
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments)]
  pub(super) fn try_fast_snap<Ctx, R>(
    &self, shard: &EventShard, name_hash: u64, name: &'static str, flag_mask: u64, wild_sync_only: Option<bool>, ctx: Ctx, on_hit: impl FnOnce(&Arc<HookSnap>, Ctx) -> Result<R, Ctx>,
  ) -> Result<Option<R>, Ctx> {
    let fs_guard = shard.fast_snap.load();
    if let Some(fs) = fs_guard.as_ref().and_then(|s| s.lookup(name_hash, name))
      && (shard.version.load(Ordering::Acquire) & flag_mask) == 0
    {
      if !self.wild_snap_clean(&fs.snap, wild_sync_only) {
        return Err(ctx);
      }
      return on_hit(&fs.snap, ctx).map(Some);
    }
    drop(fs_guard);
    self.try_fast_snap_miss(shard, name, flag_mask, wild_sync_only, ctx, on_hit)
  }
  #[inline(always)]
  pub(super) fn delta_wild_count(&self, idx: usize, add: bool) {
    if add {
      self.wildcards.counts[idx].fetch_add(1, Ordering::AcqRel);
    } else {
      self.wildcards.counts[idx].fetch_sub(1, Ordering::AcqRel);
    }
  }
  pub(crate) fn dispose_hook(&self, entry: &HookEntry) -> bool {
    (entry.state.swap(STATE_DEAD, Ordering::AcqRel) != STATE_DEAD).then(|| (entry.teardown(false), self.delta_live(entry.handler.wild_bits(), false), self.remove_entry(entry))).is_some()
  }
  pub(super) fn remove_all_listeners(&self, name: Option<&str>, scope: &Scope, only_matching: bool, caller_fiber: Option<&IdPath>) -> usize {
    if self.live_hooks.load(Ordering::Acquire) == 0 {
      return 0;
    }
    let pred = |h: &HookEntry| match caller_fiber {
      None => !only_matching || h.scope == *scope,
      Some(cf) => !h.is_root && !h.global && h.scope == *scope && h.matches_ancestor(cf),
    };
    let (mut removed, mut had_wild) = (Vec::new(), false);
    let mut rm_wild = |wk: Option<&WildcardKey>, out: &mut Vec<Arc<HookEntry>>| {
      if self.wildcards.has_any_for(false) {
        let r = self.wildcards.remove_matching(wk, pred);
        had_wild = !r.is_empty();
        out.extend(r);
      }
    };
    match name.map(|n| (n, Self::parse_wild_name(n))) {
      Some((_, Some(wk))) => rm_wild(Some(&wk), &mut removed),
      Some((n, None)) => removed.extend(self.shard_hashed(hash_str_const(n)).remove_matching(Some(n), pred)),
      None => (self.shards.iter().for_each(|sh| removed.extend(sh.remove_matching(None, pred))), rm_wild(None, &mut removed)).0,
    }
    let count = removed.iter().filter(|h| h.state.swap(STATE_DEAD, Ordering::SeqCst) != STATE_DEAD).inspect(|h| (h.teardown(true), self.delta_live(h.handler.wild_bits(), false)).0).count();
    (had_wild.then(|| self.wildcards.ensure_clean()), count).1
  }
  pub(super) async fn dispatch_async<E: EventKey<Mode = AsyncMode>>(h: &HookEntry, payload: Arc<E::Payload>, payload_any: AnyArc) -> Result<(), CoreError> {
    match &h.handler {
      HookHandler::Wildcard(_) => Self::dispatch_wild_or_err::<E>(h, payload.as_ref(), EventListenerKind::Async),
      HookHandler::AsyncWildcard(slot) => match slot.load_full() {
        Some(f) => f(AsyncWildcardEvent { name: E::NAME, payload: payload_any }).await,
        None => Ok(()),
      },
      _ => match h.handler.downcast::<TypedAsyncEmit<E::Payload>>(EventListenerKind::Async, false) {
        Some(f) => await_poll_step(|cx| f(payload, cx)).await.map_or(Ok(()), |e| Err(CoreError::custom(e.into_string()))),
        None => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
      },
    }
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments)]
  pub(super) fn run_fast_two<const STOPPABLE: bool, F, S>(
    name: &'static str, snap_disp_ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, [f0, f1]: &[F; 2], state: &mut S, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>,
    stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    let snap_ep = snap_disp_ep & DISPOSE_EPOCH_MASK;
    let (mut errs, mut ran, mut second_started): (Option<Box<ErrList>>, usize, bool) = (None, 1, false);
    let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
      if let Some(err) = call(f0, state) {
        Self::push_err(&mut errs, err);
      }
      if (!STOPPABLE || !stopped(state)) && (disp_ep.load(Ordering::Relaxed) == snap_ep || Self::check_entry_alive_cold(entries, 1)) {
        (second_started, ran) = (true, 2);
        if let Some(err) = call(f1, state) {
          Self::push_err(&mut errs, err);
        }
      }
    }));
    if let Err(p) = res {
      Self::push_err(&mut errs, CoreError::from_panic(p, name));
      if !second_started && (!STOPPABLE || !stopped(state)) && (disp_ep.load(Ordering::Relaxed) == snap_ep || Self::check_entry_alive_cold(entries, 1)) {
        ran = 2;
        match std::panic::catch_unwind(AssertUnwindSafe(|| call(f1, state))) {
          Ok(Some(err)) => Self::push_err(&mut errs, err),
          Ok(None) => {}
          Err(p2) => Self::push_err(&mut errs, CoreError::from_panic(p2, name)),
        }
      }
    }
    errs.map_or(Ok(ran), |e| Err(Self::make_agg_err(name, *e)))
  }
  #[inline(always)]
  pub(super) fn run_fast_auto<const STOPPABLE: bool, P: 'static, F, S>(
    ctx: FastDispatchCtx<'_>, fns: &[F], state: &mut S, allows: impl FnMut(&HookEntry, &S) -> bool, call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    if ctx.snap.all_unscoped() {
      Self::run_fast_many::<false, STOPPABLE, P, _, _>(ctx, fns, state, allows, call, stopped)
    } else {
      Self::run_fast_many::<true, STOPPABLE, P, _, _>(ctx, fns, state, allows, call, stopped)
    }
  }
  #[cold]
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn run_fast_sync_unscoped_resume<P: 'static>(
    name: &'static str, snap_ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, fns: &[TypedSyncEmit<P>], payload: &P, mut next_i: usize, mut skipped: usize, mut errs: Option<Box<ErrList>>,
    first_panic: Box<dyn Any + Send>,
  ) -> Result<usize, Box<AggregateError>> {
    Self::push_err(&mut errs, CoreError::from_panic(first_panic, name));
    while next_i < fns.len() {
      let start = next_i;
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        for (off, f) in fns[start..].iter().enumerate() {
          let idx = start.wrapping_add(off);
          next_i = idx.wrapping_add(1);
          if disp_ep.load(Ordering::Relaxed) != snap_ep && !Self::check_entry_alive_cold(entries, idx) {
            skipped = skipped.wrapping_add(1);
          } else if let Some(err) = f.call(payload) {
            Self::push_err(&mut errs, err);
          }
        }
      }));
      if let Err(p) = res {
        Self::push_err(&mut errs, CoreError::from_panic(p, name));
      }
    }
    errs.map_or(Ok(fns.len().wrapping_sub(skipped)), |e| Err(Self::make_agg_err(name, *e)))
  }
  #[inline(always)]
  pub(super) fn run_fast_sync_unscoped<P: 'static>(
    name: &'static str, snap_disp_ep: u64, entries: &[Arc<HookEntry>], disp_ep: &AtomicU64, fns: &[TypedSyncEmit<P>], payload: &P,
  ) -> Result<usize, Box<AggregateError>> {
    struct Progress<'a> {
      out: &'a mut usize,
      next: usize,
    }
    impl Drop for Progress<'_> {
      #[inline(always)]
      fn drop(&mut self) {
        *self.out = self.next;
      }
    }
    let (snap_ep, mut next_i, mut skipped, mut errs): (u64, usize, usize, Option<Box<ErrList>>) = (snap_disp_ep & DISPOSE_EPOCH_MASK, 0, 0, None);
    let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
      let ep = snap_ep;
      let mut progress = Progress { out: &mut next_i, next: 0 };
      if let Some((first, rest)) = fns.split_first() {
        progress.next = 1;
        if let Some(err) = first.call(payload) {
          Self::push_err(&mut errs, err);
        }
        for (off, f) in rest.iter().enumerate() {
          let idx = off.wrapping_add(1);
          progress.next = idx.wrapping_add(1);
          if disp_ep.load(Ordering::Relaxed) != ep && !Self::check_entry_alive_cold(entries, idx) {
            skipped = skipped.wrapping_add(1);
          } else if let Some(err) = f.call(payload) {
            Self::push_err(&mut errs, err);
          }
        }
      }
    }));
    if let Err(p) = res {
      return Self::run_fast_sync_unscoped_resume(name, snap_ep, entries, disp_ep, fns, payload, next_i, skipped, errs, p);
    }
    errs.map_or(Ok(fns.len().wrapping_sub(skipped)), |e| Err(Self::make_agg_err(name, *e)))
  }
  #[inline(never)]
  pub(super) fn run_fast_many<const SCOPED: bool, const STOPPABLE: bool, P: 'static, F, S>(
    ctx: FastDispatchCtx<'_>, fns: &[F], state: &mut S, mut allows: impl FnMut(&HookEntry, &S) -> bool, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    let FastDispatchCtx { name, snap, dispose_epoch: bus_disp_ep, scope } = ctx;
    let (snap_disp_ep, is_err_rep) = (snap.dispose_epoch(), TypeId::of::<P>() == TypeId::of::<FiberErrorReport>());
    let (scopes, target_scope) = if SCOPED { (&snap.cold.scopes[..], scope.0.as_slice()) } else { (&[][..], &[][..]) };
    let len = if SCOPED {
      fns.len().min(scopes.len())
    } else if is_err_rep {
      fns.len().min(snap.entries.len())
    } else {
      fns.len()
    };
    let (mut next_i, mut skipped, mut errs): (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
    while next_i < len && (!STOPPABLE || !stopped(state)) {
      let start = next_i;
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        if !SCOPED && !is_err_rep {
          for (off, f) in fns[start..len].iter().enumerate() {
            let idx = start.wrapping_add(off);
            next_i = idx.wrapping_add(1);
            if bus_disp_ep.load(Ordering::Relaxed) != snap_disp_ep && !Self::check_entry_alive_cold(&snap.entries, idx) {
              skipped = skipped.wrapping_add(1);
              continue;
            }
            if let Some(err) = call(f, state) {
              Self::push_err(&mut errs, err);
            }
            if STOPPABLE && stopped(state) {
              return;
            }
          }
        } else {
          for (off, f) in fns[start..len].iter().enumerate() {
            let idx = start.wrapping_add(off);
            next_i = idx.wrapping_add(1);
            if (SCOPED && !scope_tag_matches(scopes[idx], target_scope))
              || (is_err_rep && !allows(&snap.entries[idx], state))
              || (bus_disp_ep.load(Ordering::Relaxed) != snap_disp_ep && !Self::check_entry_alive_cold(&snap.entries, idx))
            {
              skipped = skipped.wrapping_add(1);
              continue;
            }
            if let Some(err) = call(f, state) {
              Self::push_err(&mut errs, err);
            }
            if STOPPABLE && stopped(state) {
              return;
            }
          }
        }
      }));
      if let Err(p) = res {
        Self::push_err(&mut errs, CoreError::from_panic(p, name));
      }
    }
    errs.map_or(Ok(len.wrapping_sub(skipped)), |e| Err(Self::make_agg_err(name, *e)))
  }
  #[inline]
  pub(super) fn run_packed_wild_sync<E: EventKey<Mode = SyncMode>>(entries: &[Arc<HookEntry>], fast: &WildSyncFast, scope: &Scope, payload: &E::Payload) -> Result<usize, Box<AggregateError>> {
    let is_err_rep = TypeId::of::<E::Payload>() == TypeId::of::<FiberErrorReport>();
    let target_scope = scope.0.as_slice();
    let len = entries.len();
    let ev = WildcardEvent { name: E::NAME, payload };
    let (mut next_i, mut skipped, mut errs): (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
    while next_i < len {
      let start = next_i;
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        for (off, h) in entries[start..len].iter().enumerate() {
          let idx = start.wrapping_add(off);
          next_i = idx.wrapping_add(1);
          if (!fast.all_unscoped && !scope_tag_matches(fast.scopes[idx], target_scope)) || (is_err_rep && !h.allows_payload(payload)) || !h.is_alive() {
            skipped = skipped.wrapping_add(1);
            continue;
          }
          if let HookHandler::Wildcard(slot) = &h.handler
            && let Some(f) = slot.load().as_deref()
          {
            if let Err(err) = f(&ev) {
              Self::push_err(&mut errs, err);
            }
          } else {
            skipped = skipped.wrapping_add(1);
          }
        }
      }));
      if let Err(p) = res {
        Self::push_err(&mut errs, CoreError::from_panic(p, E::NAME));
      }
    }
    errs.map_or(Ok(len.wrapping_sub(skipped)), |e| Err(Self::make_agg_err(E::NAME, *e)))
  }
  #[inline]
  pub(super) fn run_packed_merged_sync<E: EventKey<Mode = SyncMode>>(
    entries: &[Arc<HookEntry>], fast: &MergedSyncFast<E::Payload>, scope: &Scope, payload: &E::Payload,
  ) -> Result<usize, Box<AggregateError>> {
    let is_err_rep = TypeId::of::<E::Payload>() == TypeId::of::<FiberErrorReport>();
    let target_scope = scope.0.as_slice();
    let len = fast.steps.len().min(entries.len());
    let ev = WildcardEvent { name: E::NAME, payload };
    let (mut next_i, mut skipped, mut errs): (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
    while next_i < len {
      let start = next_i;
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        for (off, step) in fast.steps[start..len].iter().enumerate() {
          let idx = start.wrapping_add(off);
          next_i = idx.wrapping_add(1);
          if (!fast.all_unscoped && !scope_tag_matches(fast.scopes[idx], target_scope)) || (is_err_rep && !entries[idx].allows_payload(payload)) || !entries[idx].is_alive() {
            skipped = skipped.wrapping_add(1);
            continue;
          }
          match step {
            MergedSyncStep::Exact(f) => {
              if let Some(err) = f.call(payload) {
                Self::push_err(&mut errs, err);
              }
            }
            MergedSyncStep::Wild => {
              if let HookHandler::Wildcard(slot) = &entries[idx].handler
                && let Some(f) = slot.load().as_deref()
              {
                if let Err(err) = f(&ev) {
                  Self::push_err(&mut errs, err);
                }
              } else {
                skipped = skipped.wrapping_add(1);
              }
            }
          }
        }
      }));
      if let Err(p) = res {
        Self::push_err(&mut errs, CoreError::from_panic(p, E::NAME));
      }
    }
    errs.map_or(Ok(len.wrapping_sub(skipped)), |e| Err(Self::make_agg_err(E::NAME, *e)))
  }
  #[inline(always)]
  pub(super) fn emit_sync_core<E: EventKey, D: SyncDispatch<E>>(&self, ctx: &Context, arg: &mut D::Arg<'_>) -> Result<usize, Box<AggregateError>> {
    let nh = const { hash_str_const(E::NAME) };
    let shard_idx = Self::shard_idx(nh);
    let shard = &self.shards[shard_idx];
    let scope = &ctx.inner.scope;
    EVENT_TLS.with(|tls| {
      let prev = tls.depth.get();
      if prev >= MAX_SYNC_EMIT_DEPTH {
        return Err(Self::make_agg_err(E::NAME, vec![SyncDepthGuard::depth_err(E::NAME)]));
      }
      tls.depth.set(prev.wrapping_add(1));
      let _reset = ResetDepth(&tls.depth, prev);
      match self.try_fast_snap_tls(tls, shard_idx, nh, E::NAME, FLAG_BITS, Some(true), (), |snap, ()| {
        Ok(D::run_fast(shard, snap, scope, arg).unwrap_or_else(|| D::run_entries(self, &snap.entries, scope, arg)))
      }) {
        Ok(Some(res)) => res,
        Ok(None) => Ok(0),
        Err(()) => self.emit_sync_miss::<E, D>(shard, ctx, arg),
      }
    })
  }
  #[cold]
  #[inline(never)]
  fn emit_sync_miss_fast<E: EventKey, D: SyncDispatch<E>>(&self, shard: &EventShard, ctx: &Context, arg: &mut D::Arg<'_>) -> Result<usize, Box<AggregateError>> {
    let scope = &ctx.inner.scope;
    match self.try_fast_snap_miss(shard, E::NAME, FLAG_BITS, Some(true), (), |snap, ()| Ok(D::run_fast(shard, snap, scope, arg).unwrap_or_else(|| D::run_entries(self, &snap.entries, scope, arg)))) {
      Ok(Some(res)) => res,
      Ok(None) => Ok(0),
      Err(()) => self.emit_sync_miss::<E, D>(shard, ctx, arg),
    }
  }
  #[cold]
  #[inline(never)]
  pub(super) fn emit_sync_miss<E: EventKey, D: SyncDispatch<E>>(&self, shard: &EventShard, ctx: &Context, arg: &mut D::Arg<'_>) -> Result<usize, Box<AggregateError>> {
    let scope = &ctx.inner.scope;
    if self.is_traced() {
      return D::run_traced(self, scope, ctx.fiber().ancestor_ids(), arg);
    }
    let nh = const { hash_str_const(E::NAME) };
    let wild_active = self.wildcards.counts[0].load(Ordering::Acquire) != 0;
    if let Some(snap) = shard.load_topic_snap(E::NAME) {
      if wild_active
        && let Some(res) = snap.with_wild_merged_sync(E::NAME, &self.wildcards, |wc| {
          wc.map(|w| D::run_merged_fast(self, w, scope, arg).unwrap_or_else(|| w.sync_entries.as_deref().map_or(Ok(0), |m| D::run_entries(self, m, scope, arg))))
        })
      {
        return res;
      }
      return D::run_fast(shard, &snap, scope, arg).unwrap_or_else(|| D::run_entries(self, &snap.entries, scope, arg));
    }
    if !wild_active {
      return Ok(0);
    }
    self
      .wildcards
      .lookup_resolved(nh, E::NAME, true, |matched| matched.map_or(Ok(0), |cached| D::run_wild_fast(self, cached, scope, arg).unwrap_or_else(|| D::run_entries(self, &cached.entries, scope, arg))))
  }
  #[cold]
  #[inline(never)]
  fn emit_sync_tls_miss<E: EventKey<Mode = SyncMode>>(&self, c: &EventTlsState, shard: &EventShard, ctx: &Context, mut payload: &E::Payload) -> Result<usize, Box<AggregateError>> {
    let nh = const { hash_str_const(E::NAME) };
    let fs_guard = shard.fast_snap.load();
    if let Some(fs) = fs_guard.as_ref().and_then(|s| s.lookup(nh, E::NAME)) {
      let snap = &fs.snap;
      let ver = shard.version.load(Ordering::Acquire);
      if (ver & FLAG_BITS) == 0 {
        let wild_active = self.wildcards.counts[0].load(Ordering::Acquire) != 0;
        let wild_ep = if !wild_active {
          0
        } else {
          let ep = self.wildcards.epoch_for(true);
          if snap.cold.clean_ep[0].load(Ordering::Acquire) != ep {
            let scope = &ctx.inner.scope;
            if let Some(res) = snap.with_wild_merged_sync(E::NAME, &self.wildcards, |wc| {
              wc.map(|w| {
                <SyncModeDispatch as SyncDispatch<E>>::run_merged_fast(self, w, scope, &mut payload)
                  .unwrap_or_else(|| w.sync_entries.as_deref().map_or(Ok(0), |m| <SyncModeDispatch as SyncDispatch<E>>::run_entries(self, m, scope, &mut payload)))
              })
            }) {
              return res;
            }
          }
          ep
        };
        if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>()
          && snap.all_unscoped()
          && let Some(weak) = snap.sync_lease_weak::<E::Payload>(c.lease_shard())
        {
          let sl = &c.sync_slots[evt_tls_idx(self.id, nh)];
          sl.bus_id.set(self.id);
          sl.ver.set(ver);
          sl.wild_ep.set(wild_ep);
          sl.tid.set(TypeId::of::<E>());
          sl.weak.set(Some(weak));
        }
        let scope = &ctx.inner.scope;
        return <SyncModeDispatch as SyncDispatch<E>>::run_fast(shard, snap, scope, &mut payload)
          .unwrap_or_else(|| <SyncModeDispatch as SyncDispatch<E>>::run_entries(self, &snap.entries, scope, &mut payload));
      }
    }
    drop(fs_guard);
    self.emit_sync_miss_fast::<E, SyncModeDispatch>(shard, ctx, &mut payload)
  }
  #[inline(always)]
  pub(super) fn emit_sync<E: EventKey<Mode = SyncMode>>(&self, ctx: &Context, payload: &E::Payload) -> Result<usize, Box<AggregateError>> {
    SyncDepthGuard::with_depth(E::NAME, |c| {
      let nh = const { hash_str_const(E::NAME) };
      let shard = self.shard_hashed(nh);
      let sl = &c.sync_slots[evt_tls_idx(self.id, nh)];
      let wild_ok = self.wildcards.counts[0].load(Ordering::Acquire) == 0 || sl.wild_ep.get() == self.wildcards.epoch_for(true);
      let upgraded = if wild_ok && sl.bus_id.get() == self.id && sl.tid.get() == TypeId::of::<E>() && shard.version.load(Ordering::Acquire) == sl.ver.get() {
        let w = sl.weak.take();
        if let Some(up) = w.as_ref().and_then(Weak::upgrade) {
          sl.weak.set(w);
          Some(up)
        } else {
          sl.bus_id.set(0);
          None
        }
      } else {
        None
      };
      if let Some(Ok(lease)) = upgraded.map(|a| a.downcast::<crate::context::PaddedLease<TypedFastSync<E::Payload>>>())
        && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == lease.0.dispose_epoch
      {
        return match &lease.0.fast {
          FastSync::One(f) => SyncModeDispatch::run_fast_one(E::NAME, || f.call(payload)).map(|()| 1),
          FastSync::Two(pair) => Self::run_fast_two::<false, _, _>(E::NAME, lease.0.dispose_epoch, &lease.0.entries, &shard.dispose_epoch, pair, &mut (), |f, _| f.call(payload), |_| false),
          FastSync::Many(slice) => Self::run_fast_sync_unscoped(E::NAME, lease.0.dispose_epoch, &lease.0.entries, &shard.dispose_epoch, slice, payload),
          FastSync::Mono(batch) => batch.run_unscoped(E::NAME, lease.0.dispose_epoch, &lease.0.entries, &shard.dispose_epoch, payload),
        };
      }
      self.emit_sync_tls_miss::<E>(c, shard, ctx, payload)
    })
  }
  #[allow(clippy::too_many_arguments)]
  pub(super) fn run_sync_entries<const TRACED: bool, E: EventKey, A>(
    &self, entries: Option<&[Arc<HookEntry>]>, expected: EventListenerKind, scope: &Scope, arg: &mut A, payload_ref: impl Fn(&A) -> &E::Payload, extra_compat: impl Fn(&HookEntry) -> bool,
    mut dispatch: impl FnMut(&HookEntry, &mut A, &mut EventControl) -> Result<(), CoreError>,
  ) -> (Result<EventControl, AggregateError>, Option<TraceOutput>) {
    let (mut acc, mut control, mut errors, mut guard) = (TraceAcc::new::<TRACED>(E::NAME, self, scope), EventControl::default(), Vec::new(), OnceGuard(self, Vec::new()));
    if let Some(entries) = entries {
      for h in entries.iter().filter(|h| h.handler.wild_bits() != 2) {
        if !TRACED && control.is_propagation_stopped() {
          break;
        }
        if !acc.prepare_entry::<TRACED, false, E>(h, payload_ref(arg), &mut guard.1, expected, control.is_propagation_stopped().then_some(SkipReason::PropagationStopped), &mut errors, &extra_compat) {
          continue;
        }
        let t = acc.enter::<TRACED>(h);
        let err = dispatch(h, arg, &mut control).err().map(|e| e.to_string());
        acc.exit::<TRACED>(h, t, control.is_propagation_stopped() && acc.stopped_by.is_none(), err.clone());
        errors.extend(err);
      }
    }
    drop(guard);
    (finish_agg(E::NAME, control, errors), acc.finish())
  }
  pub(super) async fn run_mut_async_entries<const TRACED: bool, E: EventKey<Mode = MutAsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: E::Payload,
  ) -> (Result<(E::Payload, bool), CoreError>, Option<TraceOutput>) {
    let (mut cur, mut control, mut acc, mut guard, mut out_err) =
      (Some(payload), EventControl::default(), TraceAcc::new::<TRACED>(E::NAME, self, scope), OnceGuard(self, Vec::new()), None::<CoreError>);
    for h in entries.into_iter().flatten().filter(|h| h.handler.wild_bits() != 2) {
      if !TRACED && control.is_propagation_stopped() {
        break;
      }
      let ov = (TRACED && out_err.is_some()).then_some(SkipReason::PriorError).or_else(|| control.is_propagation_stopped().then_some(SkipReason::PropagationStopped));
      let elig = cur.as_ref().map_or_else(|| h.check_eligible(scope), |p| h.check_eligible_for(scope, p));
      if let Some(r) = elig.err().or(ov) {
        acc.skip::<TRACED>(h, r);
        continue;
      }
      let typed = ((h.handler.wild_bits() & 1) == 0).then(|| h.handler.downcast::<TypedAsyncMut<E::Payload>>(EventListenerKind::MutAsync, false));
      if matches!(typed, Some(None)) {
        let err = mismatch_err::<E>(h, EventListenerKind::MutAsync, "output");
        if !TRACED {
          return (Err(err), None);
        }
        acc.record_mismatch::<TRACED>(h, err.to_string());
        (cur, out_err) = (None, Some(err));
        continue;
      }
      if let Some(p_ref) = cur.as_ref() {
        if !acc.claim_capped_or_skip::<TRACED>(h, &mut guard.1) {
          continue;
        }
        let t = acc.enter::<TRACED>(h);
        let (stopped_now, step_err) = if let Some(f) = typed.flatten() {
          if let Some(p) = cur.take() {
            match await_poll_step(|cx| f(p, control, cx)).await {
              Ok((nc, nctrl)) => ((cur, control) = (Some(nc), nctrl), (control.is_propagation_stopped() && acc.stopped_by.is_none(), None)).1,
              Err(e) => (false, Some(*e)),
            }
          } else {
            (false, Some(CoreError::custom(format!("event \"{}\" payload missing", E::NAME))))
          }
        } else {
          (false, Self::dispatch_wild_or_err::<E>(h, p_ref, EventListenerKind::MutAsync).err())
        };
        if let Some(err) = step_err {
          if !TRACED {
            return (Err(err), None);
          }
          acc.exit::<TRACED>(h, t, false, Some(err.to_string()));
          (cur, out_err) = (None, Some(err));
        } else {
          acc.exit::<TRACED>(h, t, stopped_now, None);
        }
      }
    }
    drop(guard);
    (out_err.map_or_else(|| cur.map(|p| (p, control.is_propagation_stopped())).ok_or_else(|| CoreError::custom(format!("event \"{}\" payload missing", E::NAME))), Err), acc.finish())
  }
  #[inline(always)]
  pub(super) fn fast_entry_eligible<P: 'static>(snap: &HookSnap, shard_ep: &AtomicU64, all_unscoped: bool, target_scope: &[u64], snap_ep: u64, i: usize, payload: &P) -> bool {
    (all_unscoped || scope_tag_matches(snap.cold.scopes[i], target_scope))
      && (TypeId::of::<P>() != TypeId::of::<FiberErrorReport>() || snap.entries[i].allows_payload(payload))
      && (shard_ep.load(Ordering::Relaxed) == snap_ep || Self::check_entry_alive_cold(&snap.entries, i))
  }
  #[cold]
  #[inline(never)]
  pub(super) fn start_slow_fut<'a, In, Out, Pend>(
    st: &mut FastFut<'a, In, Out, Box<Pend>>, ctx: &'a Context, inp: Option<In>, on_empty: &mut impl FnMut(Option<In>) -> Out, make_slow: &mut impl FnMut(&'a Context, In) -> BoxFuture<'a, Out>,
    cx: &mut TaskContext<'_>,
  ) -> Poll<Out> {
    let Some(p) = inp else { return Poll::Ready(on_empty(None)) };
    *st = FastFut::Slow(make_slow(ctx, p));
    if let FastFut::Slow(f) = st { f.as_mut().poll(cx) } else { Poll::Pending }
  }
  #[inline(always)]
  pub(super) fn drive_fast_fut<'a, const FLAG_MASK: u64, const WILD_SYNC_ONLY: bool, E: EventKey, In: 'a, Out: 'a, Step: 'a, Pend: 'a>(
    ctx: &'a Context, input: In, mut on_empty: impl FnMut(Option<In>) -> Out + 'a,
    mut try_fast: impl FnMut(&'a Context, &'a EventShard, &mut TaskContext<'_>, &Arc<HookSnap>, &mut Option<In>) -> Option<Result<Out, Box<Pend>>> + 'a,
    mut poll_step: impl FnMut(&mut Pend, &mut TaskContext<'_>) -> Poll<Step> + 'a,
    mut resume: impl FnMut(&'a Context, &'a EventShard, &mut Pend, Step, &mut TaskContext<'_>) -> Result<Out, Box<Pend>> + 'a, mut make_slow: impl FnMut(&'a Context, In) -> BoxFuture<'a, Out> + 'a,
  ) -> impl Future<Output = Out> + 'a {
    let (bus, mut st): (_, FastFut<'a, In, Out, Box<Pend>>) = (&ctx.inner.root.events, FastFut::Start(Some(input)));
    let nh = const { hash_str_const(E::NAME) };
    let shard_idx = Self::shard_idx(nh);
    let shard = &bus.shards[shard_idx];
    std::future::poll_fn(move |cx| match &mut st {
      FastFut::Start(slot) => {
        let mut inp = slot.take();
        let hit = EVENT_TLS.with(|tls| bus.try_fast_snap_tls(tls, shard_idx, nh, E::NAME, FLAG_MASK, Some(WILD_SYNC_ONLY), (), |snap, ()| try_fast(ctx, shard, cx, snap, &mut inp).ok_or(())).ok());
        match hit {
          Some(None) => Poll::Ready(on_empty(inp)),
          Some(Some(Ok(done))) => Poll::Ready(done),
          Some(Some(Err(pm))) => (st = FastFut::Pending(pm), Poll::Pending).1,
          None => Self::start_slow_fut(&mut st, ctx, inp, &mut on_empty, &mut make_slow, cx),
        }
      }
      FastFut::Pending(pm) => {
        let Poll::Ready(step) = poll_step(pm, cx) else { return Poll::Pending };
        match resume(ctx, shard, pm, step, cx) {
          Ok(done) => Poll::Ready(done),
          Err(next) => (*pm = next, Poll::Pending).1,
        }
      }
      FastFut::Slow(f) => f.as_mut().poll(cx),
    })
  }
  #[inline(always)]
  pub(super) fn poll_fast_mut_async<P: 'static>(cx: &mut TaskContext<'_>, fast_ctx: AsyncFastCtx<'_>, slice: &[TypedAsyncMut<P>], mut cur: P, mut control: EventControl) -> FastMutAsyncPoll<P> {
    let AsyncFastCtx { snap, shard_ep, scope, start_idx } = fast_ctx;
    let (all_unscoped, target_scope, snap_ep) = (snap.all_unscoped(), scope.0.as_slice(), snap.dispose_epoch());
    for (off, f) in slice[start_idx..].iter().enumerate() {
      if control.is_propagation_stopped() {
        break;
      }
      let i = start_idx + off;
      if !Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, i, &cur) {
        continue;
      }
      match f(cur, control, cx) {
        PollStep::Ready(Ok((nc, nctrl))) => (cur, control) = (nc, nctrl),
        PollStep::Ready(Err(e)) => return Ok(Err(*e)),
        PollStep::Pending(fut) => return Err(Box::new((Arc::clone(snap), i + 1, fut))),
      }
    }
    Ok(Ok((cur, control.is_propagation_stopped())))
  }
  #[inline(always)]
  pub(super) fn emit_mut_async_in_scope<'a, E: EventKey<Mode = MutAsyncMode>>(ctx: &'a Context, payload: E::Payload) -> impl Future<Output = Result<(E::Payload, bool), CoreError>> + 'a {
    Self::drive_fast_fut::<FLAG_BITS, true, E, _, _, _, _>(
      ctx,
      payload,
      |inp| inp.map_or_else(|| Err(CoreError::custom(format!("event \"{}\" payload missing", E::NAME))), |p| Ok((p, false))),
      |ctx, shard, cx, snap, inp| {
        let slice = snap.fast.as_ref()?.downcast_ref::<FastMutAsync<E::Payload>>()?;
        if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
          match slice {
            FastSlice::One(f) => {
              return Some(match f(inp.take()?, EventControl::default(), cx) {
                PollStep::Ready(Ok((nc, ctrl))) => Ok(Ok((nc, ctrl.is_propagation_stopped()))),
                PollStep::Ready(Err(e)) => Ok(Err(*e)),
                PollStep::Pending(fut) => Err(Box::new((Arc::clone(snap), 1, fut))),
              });
            }
            FastSlice::Two([f0, f1]) => {
              return Some(match f0(inp.take()?, EventControl::default(), cx) {
                PollStep::Ready(Ok((nc, ctrl))) => {
                  if ctrl.is_propagation_stopped() {
                    Ok(Ok((nc, true)))
                  } else if shard.dispose_epoch.load(Ordering::Relaxed) == snap.dispose_epoch() || Self::check_entry_alive_cold(&snap.entries, 1) {
                    match f1(nc, ctrl, cx) {
                      PollStep::Ready(Ok((nc2, ctrl2))) => Ok(Ok((nc2, ctrl2.is_propagation_stopped()))),
                      PollStep::Ready(Err(e)) => Ok(Err(*e)),
                      PollStep::Pending(fut) => Err(Box::new((Arc::clone(snap), 2, fut))),
                    }
                  } else {
                    Ok(Ok((nc, false)))
                  }
                }
                PollStep::Ready(Err(e)) => Ok(Err(*e)),
                PollStep::Pending(fut) => Err(Box::new((Arc::clone(snap), 1, fut))),
              });
            }
            FastSlice::Many(_) => {}
          }
        }
        Some(Self::poll_fast_mut_async(cx, AsyncFastCtx { snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: 0 }, slice.as_slice(), inp.take()?, EventControl::default()))
      },
      |pm, cx| pm.2.as_mut().poll(cx),
      |ctx, shard, pm, res, cx| match res {
        Err(e) => Ok(Err(*e)),
        Ok((cur, ctrl)) if ctrl.is_propagation_stopped() => Ok(Ok((cur, true))),
        Ok((cur, ctrl)) => match pm.0.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<E::Payload>>()) {
          Some(slice) => Self::poll_fast_mut_async(cx, AsyncFastCtx { snap: &pm.0, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: pm.1 }, slice.as_slice(), cur, ctrl),
          None => Ok(Ok((cur, false))),
        },
      },
      |ctx, p| ctx.inner.root.events.emit_mut_async_slow::<E>(ctx, p),
    )
  }
  #[inline(always)]
  pub(super) fn poll_fast_async_seq<P: 'static>(
    cx: &mut TaskContext<'_>, name: &'static str, fast_ctx: AsyncFastCtx<'_>, fast: &[TypedAsyncEmit<P>], payload: Arc<P>, mut errors: Option<Box<ErrList>>,
  ) -> Result<Result<(), AggregateError>, Box<SeqPending<P>>> {
    let AsyncFastCtx { snap, shard_ep, scope, start_idx } = fast_ctx;
    let (all_unscoped, target_scope, snap_ep, len) = (snap.all_unscoped(), scope.0.as_slice(), snap.dispose_epoch(), fast.len());
    if start_idx < len {
      let last = len - 1;
      for (off, f) in fast[start_idx..last].iter().enumerate() {
        let i = start_idx + off;
        if Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, i, payload.as_ref()) {
          match f(Arc::clone(&payload), cx) {
            PollStep::Ready(None) => {}
            PollStep::Ready(Some(e)) => Self::push_err(&mut errors, e),
            PollStep::Pending(fut) => return Err(Box::new((Arc::clone(snap), i + 1, Some(payload), fut, errors))),
          }
        }
      }
      if Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, last, payload.as_ref()) {
        match fast[last](payload, cx) {
          PollStep::Ready(None) => {}
          PollStep::Ready(Some(e)) => Self::push_err(&mut errors, e),
          PollStep::Pending(fut) => return Err(Box::new((Arc::clone(snap), len, None, fut, errors))),
        }
      }
    }
    Ok(errors.map_or(Ok(()), |e| Err(*Self::make_agg_err(name, *e))))
  }
  #[inline(always)]
  pub(super) fn emit_async_seq<'a, E: EventKey<Mode = AsyncMode>>(ctx: &'a Context, payload: Arc<E::Payload>) -> impl Future<Output = Result<(), AggregateError>> + 'a {
    Self::drive_fast_fut::<ALL_FLAG_BITS, false, E, _, _, _, _>(
      ctx,
      payload,
      |_| Ok(()),
      |ctx, shard, cx, snap, inp| {
        let fast = snap.fast.as_ref()?.downcast_ref::<FastAsync<E::Payload>>()?;
        if TypeId::of::<E::Payload>() != TypeId::of::<FiberErrorReport>() && (shard.dispose_epoch.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch {
          match fast {
            FastSlice::One(f) => {
              return Some(match f(inp.take()?, cx) {
                PollStep::Ready(None) => Ok(Ok(())),
                PollStep::Ready(Some(e)) => Ok(Err(*Self::make_agg_err(E::NAME, vec![e.into_string()]))),
                PollStep::Pending(fut) => Err(Box::new((Arc::clone(snap), 1, None, fut, None))),
              });
            }
            FastSlice::Two([f0, f1]) => {
              let p = inp.take()?;
              let mut errs: Option<Box<ErrList>> = None;
              match f0(Arc::clone(&p), cx) {
                PollStep::Ready(None) => {}
                PollStep::Ready(Some(e)) => Self::push_err(&mut errs, e),
                PollStep::Pending(fut) => return Some(Err(Box::new((Arc::clone(snap), 1, Some(p), fut, errs)))),
              }
              if shard.dispose_epoch.load(Ordering::Relaxed) == snap.dispose_epoch() || Self::check_entry_alive_cold(&snap.entries, 1) {
                match f1(p, cx) {
                  PollStep::Ready(None) => {}
                  PollStep::Ready(Some(e)) => Self::push_err(&mut errs, e),
                  PollStep::Pending(fut) => return Some(Err(Box::new((Arc::clone(snap), 2, None, fut, errs)))),
                }
              }
              return Some(Ok(errs.map_or(Ok(()), |e| Err(*Self::make_agg_err(E::NAME, *e)))));
            }
            FastSlice::Many(_) => {}
          }
        }
        let fast_ctx = AsyncFastCtx { snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: 0 };
        Some(Self::poll_fast_async_seq(cx, E::NAME, fast_ctx, fast.as_slice(), inp.take()?, None))
      },
      |pm, cx| pm.3.as_mut().poll(cx),
      |ctx, shard, pm, res, cx| {
        if let Some(e) = res {
          Self::push_err(&mut pm.4, e);
        }
        match (pm.2.take(), pm.0.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<E::Payload>>())) {
          (Some(p), Some(fast)) => {
            let fast_ctx = AsyncFastCtx { snap: &pm.0, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: pm.1 };
            Self::poll_fast_async_seq(cx, E::NAME, fast_ctx, fast.as_slice(), p, pm.4.take())
          }
          _ => Ok(pm.4.take().map_or(Ok(()), |e| Err(*Self::make_agg_err(E::NAME, *e)))),
        }
      },
      |ctx, p| ctx.inner.root.events.emit_async_slow::<E>(ctx, p, 1),
    )
  }
  #[allow(clippy::too_many_arguments)]
  async fn run_async_loop<const TRACED: bool, E: EventKey<Mode = AsyncMode>, R, S, Fut: Future<Output = Result<R, CoreError>>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize, state: &mut S, extra_compat: impl Fn(&HookEntry) -> bool,
    dispatch: impl Fn(Arc<HookEntry>, Arc<E::Payload>, AnyArc) -> Fut, mut on_accept: impl FnMut(&mut S) -> usize, on_ok: impl Fn(&mut S, usize, R),
  ) -> (Result<(), AggregateError>, Option<TraceOutput>) {
    let (limit, payload_any, mut acc, mut errors, mut guard): (usize, AnyArc, _, _, _) =
      (concurrency.max(1), Arc::clone(&payload) as AnyArc, TraceAcc::new::<TRACED>(E::NAME, self, scope), Vec::new(), OnceGuard(self, Vec::new()));
    if let Some(entries) = entries {
      let mut futs = futures_util::stream::FuturesUnordered::new();
      let record_done = |acc: &mut TraceAcc, state: &mut S, errors: &mut Vec<String>, (slot, res, tr): (usize, Result<R, String>, Option<(ListenerTrace, IdPath)>)| {
        match res {
          Ok(v) => on_ok(state, slot, v),
          Err(e) => errors.push(e),
        }
        if let Some((tr, fp)) = tr {
          acc.push_called(tr, fp);
        }
      };
      for h in entries {
        while limit > 1 && futs.len() >= limit {
          if let Some(done) = futs.next().await {
            record_done(&mut acc, state, &mut errors, done);
          }
        }
        if !acc.prepare_entry::<TRACED, true, E>(h, payload.as_ref(), &mut guard.1, EventListenerKind::Async, None, &mut errors, &extra_compat) {
          continue;
        }
        let slot = on_accept(state);
        if limit <= 1 {
          let (t, res) = (acc.enter::<TRACED>(h), dispatch(Arc::clone(h), Arc::clone(&payload), Arc::clone(&payload_any)).await);
          acc.exit::<TRACED>(h, t, false, res.as_ref().err().map(ToString::to_string));
          match res {
            Ok(v) => on_ok(state, slot, v),
            Err(e) => errors.push(e.to_string()),
          }
        } else {
          let (h, pr, pa, obs) = (Arc::clone(h), Arc::clone(&payload), Arc::clone(&payload_any), acc.observer.clone());
          let fut = dispatch(Arc::clone(&h), pr, pa);
          futs.push(async move {
            let (span, res) = (TRACED.then(|| TraceSpan::start(&obs, &h, E::NAME)), fut.await.map_err(|e| e.to_string()));
            let err = res.as_ref().err().cloned();
            (slot, res, span.map(|s| (s.finish(false, err), h.clone_fiber_path())))
          });
        }
      }
      while let Some(done) = futs.next().await {
        record_done(&mut acc, state, &mut errors, done);
      }
    }
    drop(guard);
    (finish_agg(E::NAME, (), errors), acc.finish())
  }
  pub(super) async fn run_async_entries<const TRACED: bool, E: EventKey<Mode = AsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize,
  ) -> (Result<(), AggregateError>, Option<TraceOutput>) {
    self
      .run_async_loop::<TRACED, E, (), _, _>(entries, scope, payload, concurrency, &mut (), |_| true, |h, p, pa| async move { Self::dispatch_async::<E>(&h, p, pa).await }, |_| 0, |_, _, ()| {})
      .await
  }
  pub(super) fn run_sync_collect<const TRACED: bool, E: EventKey<Mode = SyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: &E::Payload,
  ) -> (Result<Vec<E::Output>, AggregateError>, Option<TraceOutput>) {
    let (mut outputs, is_unit) = (Vec::new(), TypeId::of::<E::Output>() == TypeId::of::<()>());
    let mut arg = (payload, &mut outputs);
    let (res, trace) = self.run_sync_entries::<TRACED, E, _>(
      entries,
      EventListenerKind::Sync,
      scope,
      &mut arg,
      |a| a.0,
      |h| is_unit || h.handler.downcast::<TypedSync<E::Payload, E::Output>>(EventListenerKind::Sync, true).is_some(),
      |h, (p, outs), _| {
        let out: Option<E::Output> = if h.handler.wild_bits() != 0 {
          Self::dispatch_wild_or_err::<E>(h, p, EventListenerKind::Sync)?;
          None
        } else if is_unit {
          Self::dispatch_sync::<E>(h, p)?;
          (Box::new(()) as Box<dyn Any>).downcast::<E::Output>().ok().map(|b| *b)
        } else if let Some(f) = h.handler.downcast::<TypedSync<E::Payload, E::Output>>(EventListenerKind::Sync, true) {
          Some(catch_sync(E::NAME, || f(p))?)
        } else {
          return Err(mismatch_err::<E>(h, EventListenerKind::Sync, "output"));
        };
        outs.extend(out);
        Ok(())
      },
    );
    (res.map(|_| outputs), trace)
  }
  pub(super) async fn dispatch_async_collect<E: EventKey<Mode = AsyncMode>>(h: &HookEntry, payload: Arc<E::Payload>, payload_any: AnyArc) -> Result<Option<E::Output>, CoreError> {
    if h.handler.wild_bits() != 0 {
      return Self::dispatch_async::<E>(h, payload, payload_any).await.map(|()| None);
    }
    if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      return Self::dispatch_async::<E>(h, payload, payload_any).await.map(|()| (Box::new(()) as Box<dyn Any>).downcast::<E::Output>().ok().map(|b| *b));
    }
    match h.handler.downcast::<TypedAsync<E::Payload, E::Output>>(EventListenerKind::Async, true) {
      Some(f) => f(payload).await.map(Some),
      None => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
    }
  }
  pub(super) async fn run_async_collect<const TRACED: bool, E: EventKey<Mode = AsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize,
  ) -> (Result<Vec<E::Output>, AggregateError>, Option<TraceOutput>) {
    let (mut ordered, is_unit) = (Vec::<Option<E::Output>>::new(), TypeId::of::<E::Output>() == TypeId::of::<()>());
    let (res, trace) = self
      .run_async_loop::<TRACED, E, Option<E::Output>, _, _>(
        entries,
        scope,
        payload,
        concurrency,
        &mut ordered,
        |h| is_unit || h.handler.downcast::<TypedAsync<E::Payload, E::Output>>(EventListenerKind::Async, true).is_some(),
        |h, p, pa| async move { Self::dispatch_async_collect::<E>(&h, p, pa).await },
        |o| (o.push(None), o.len() - 1).1,
        |o, i, v| {
          if v.is_some() {
            o[i] = v;
          }
        },
      )
      .await;
    (res.map(|()| ordered.into_iter().flatten().collect()), trace)
  }
  #[cold]
  pub(super) fn emit_mut_async_slow<'a, E: EventKey<Mode = MutAsyncMode>>(&'a self, ctx: &'a Context, payload: E::Payload) -> BoxFuture<'a, Result<(E::Payload, bool), CoreError>> {
    Box::pin(async move {
      let (scope, e) = (&ctx.inner.scope, self.merged_entries_hashed_for(const { hash_str_const(E::NAME) }, E::NAME, true));
      dispatch_traced!(self, scope, ctx.fiber().ancestor_ids(), |T| self.run_mut_async_entries::<T, E>(e.as_deref(), scope, payload).await)
    })
  }
  #[cold]
  pub(super) fn emit_async_slow<'a, E: EventKey<Mode = AsyncMode>>(&'a self, ctx: &'a Context, payload: Arc<E::Payload>, concurrency: usize) -> BoxFuture<'a, Result<(), AggregateError>> {
    Box::pin(async move {
      let (scope, e) = (&ctx.inner.scope, self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME));
      dispatch_traced!(self, scope, ctx.fiber().ancestor_ids(), |T| self.run_async_entries::<T, E>(e.as_deref(), scope, payload, concurrency).await)
    })
  }
}

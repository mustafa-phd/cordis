use super::{
  context_api::{AsyncFastCtx, FastDispatchCtx, FastFut, FastMutAsyncPoll, SeqPending, SyncDispatch, SyncModeDispatch, TraceAcc, TraceOutput},
  store::*,
  types::*,
  wildcard::*,
};
use crate::{
  context::Context,
  fiber::{Disposable, EffectEntry, Fiber},
  utils::{AbortSignal, AggregateError, AnyArc, CachePadded, CoreError, FastMap, FastSet, IdPath, PollStep, await_poll_step, catch_sync, finish_agg, hash_str_const, lock::lock, wait_with},
};
use arc_swap::ArcSwapOption;
use futures_util::{FutureExt, future::BoxFuture, stream::StreamExt};
use std::{
  any::{Any, TypeId},
  fmt,
  future::Future,
  panic::AssertUnwindSafe,
  sync::{
    Arc, Mutex, OnceLock, Weak,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
  task::{Context as TaskContext, Poll},
  time::Duration,
};

pub(super) struct OnceGuard<'a>(pub(super) &'a EventBus, pub(super) Vec<Arc<HookEntry>>);
impl Drop for OnceGuard<'_> {
  fn drop(&mut self) {
    if !self.1.is_empty() {
      self.0.cleanup_once(&self.1);
      self.1.iter().for_each(|h| h.teardown(true));
    }
  }
}

pub(super) struct WaitWhenState<T, P>(
  pub(super) &'static str,
  pub(super) P,
  pub(super) Mutex<Option<tokio::sync::oneshot::Sender<T>>>,
  pub(super) Arc<OnceLock<Weak<EffectEntry>>>,
  pub(super) Arc<AtomicBool>,
);
impl<T, P> WaitWhenState<T, P> {
  pub(super) fn handle<V, R: ?Sized>(&self, val: V, pred_ref: impl FnOnce(&V) -> &R, into_val: impl FnOnce(V) -> T) -> Result<(), CoreError>
  where
    P: Fn(&R) -> bool,
  {
    if self.4.load(Ordering::Acquire) {
      return Ok(());
    }
    let res = catch_sync(self.0, || Ok((self.1)(pred_ref(&val))));
    let send_val = match &res {
      Ok(true) => Some(into_val(val)),
      Ok(false) => return Ok(()),
      Err(_) => None,
    };
    let sender = lock(&self.2).take();
    if sender.is_some() || send_val.is_none() {
      self.4.store(true, Ordering::SeqCst);
      _ = sender.zip(send_val).map(|(s, v)| s.send(v));
      if let Some(entry) = self.3.get().and_then(Weak::upgrade) {
        _ = Disposable { entry }.dispose_sync();
      }
    }
    res.map(|_| ())
  }
}
pub(super) fn wait_when<T: Send + 'static, P: Send + Sync + 'static>(
  name: &'static str, predicate: P, signal: Option<AbortSignal>, register: impl FnOnce(WaitWhenState<T, P>) -> Result<Disposable, CoreError>,
) -> BoxFuture<'static, Result<T, CoreError>> {
  wait_with(signal, |tx| {
    let (disp, matched) = (Arc::new(OnceLock::new()), Arc::new(AtomicBool::new(false)));
    let d = register(WaitWhenState(name, predicate, tx, Arc::clone(&disp), Arc::clone(&matched)))?;
    _ = disp.set(Arc::downgrade(&d.entry));
    std::sync::atomic::fence(Ordering::SeqCst);
    matched.load(Ordering::SeqCst).then(|| _ = d.dispose_sync());
    Ok(d)
  })
}

pub(crate) struct EventBus {
  pub(crate) id: u64,
  pub(super) wildcards: WildcardRegistry,
  pub(crate) live_hooks: CachePadded<AtomicUsize>,
  pub(crate) max_listeners: AtomicUsize,
  pub(crate) max_listeners_gen: AtomicU64,
  pub(crate) max_listeners_hook: ArcSwapOption<MaxListenersHook>,
  pub(crate) listener_observer: ArcSwapOption<ListenerObserverHook>,
  pub(crate) observer_active: AtomicBool,
  pub(crate) trace_active: CachePadded<AtomicBool>,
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
impl EventBus {
  impl_ctx_fwd!(priv:
    is_traced() -> bool => |s| s.trace_active.load(Ordering::Acquire) || s.observer_active.load(Ordering::Acquire);
    sync_trace_flag(enabled: bool) -> () => |s| { s.trace_active.store(enabled, Ordering::Release); s.set_shards_bit(TRACE_ACTIVE_BIT, enabled || s.observer_active.load(Ordering::Acquire)); };
    set_shards_bit(bit: u64, active: bool) -> () => |s| s.shards.iter().for_each(|sh| sh.set_version_bit(bit, active));
    has_any_hooks_in_scope(scope: &Scope) -> bool => |s| s.visit_buckets(|_, es| es.iter().any(|h| h.is_eligible(Some(scope))));
    merged_entries_hashed(name_hash: u64, name: &str) -> Option<Arc<[Arc<HookEntry>]>> => |s| s.merged_entries_hashed_for(name_hash, name, false);
    finish_traced_opt[R](scope: &Scope, emitter: &IdPath, pair: (R, Option<TraceOutput>)) -> R => |s| { if let Some(r) = pair.1 { s.record_trace(scope, emitter, r); } pair.0 };
    load_sync_entries[E: EventKey]() -> Option<Arc<[Arc<HookEntry>]>> => |s| {
      let nh = const { hash_str_const(E::NAME) };
      if s.wildcards.counts[0].load(Ordering::Acquire) == 0 { s.shard_hashed(nh).load_topic_snap(E::NAME).map(|sn| Arc::clone(&sn.entries)) } else { s.merged_entries_hashed_for(nh, E::NAME, true) }
    };
  );
  pub(super) fn set_listener_observer(&self, hook: Option<Arc<ListenerObserverHook>>) {
    let (st, has_obs) = (lock(&self.trace_state), hook.is_some());
    self.listener_observer.store(hook);
    self.observer_active.store(has_obs, Ordering::Release);
    self.set_shards_bit(TRACE_ACTIVE_BIT, st.active() || has_obs);
  }
  pub(super) fn set_tracing(&self, enabled: bool) {
    let mut st = lock(&self.trace_state);
    let was = st.active();
    st.manual_enabled = enabled;
    (was != st.active()).then(|| self.sync_trace_flag(st.active()));
  }
  #[inline(always)]
  pub(super) fn shard_hashed(&self, name_hash: u64) -> &EventShard {
    &self.shards[Self::shard_idx(name_hash)]
  }
  pub(super) fn visit_buckets(&self, mut f: impl FnMut(&str, &[Arc<HookEntry>]) -> bool) -> bool {
    self.live_hooks.load(Ordering::Acquire) != 0 && (self.shards.iter().any(|sh| sh.visit_topics(&mut f)) || (self.wildcards.has_any_for(false) && self.wildcards.visit_all(f)))
  }
  pub(super) fn has_any_for_hashed(&self, nh: u64, name: &str, scope: Option<&Scope>, sync_only: bool) -> bool {
    if self.live_hooks.load(Ordering::Acquire) == 0 {
      return false;
    }
    let mut hit = false;
    self.visit_named(nh, name, sync_only, |es| {
      hit = es.iter().any(|h| (!sync_only || h.handler.wild_bits() != 2) && h.is_eligible(scope));
      hit
    });
    hit
  }
  pub(super) fn count_hashed(&self, nh: u64, name: &str, scope: Option<&Scope>) -> usize {
    let mut n = 0;
    self.visit_named(nh, name, false, |es| {
      n += es.iter().filter(|h| h.is_eligible(scope)).count();
      false
    });
    n
  }
  pub(super) fn remove_entry(&self, entry: &HookEntry) {
    match entry.slot.get() {
      Some(HookSlot::Exact(nh, name, prio)) => _ = self.shard_hashed(*nh).remove_items(&[(name, *prio, entry)]),
      Some(HookSlot::Wildcard(wk, prio)) => _ = self.wildcards.remove_items(&[(wk, *prio, entry)]),
      None => {}
    }
  }
  #[inline(always)]
  pub(super) fn delta_live(&self, wild_bits: u8, add: bool) {
    if add {
      self.live_hooks.fetch_add(1, Ordering::AcqRel);
    } else {
      self.live_hooks.fetch_sub(1, Ordering::AcqRel);
    }
    if (wild_bits & 1) != 0 {
      self.delta_wild_count(0, WILD_ACTIVE_BIT, add);
    }
    if (wild_bits & 2) != 0 {
      self.delta_wild_count(1, ASYNC_WILD_ACTIVE_BIT, add);
    }
  }
  pub(super) fn event_names(&self, scope: Option<&Scope>) -> Vec<String> {
    let mut names = Vec::new();
    self.visit_buckets(|name, entries| {
      if entries.iter().any(|h| h.is_eligible(scope)) {
        names.push(name.to_owned());
      }
      false
    });
    names.sort_unstable();
    names.dedup();
    names
  }
  #[cold]
  pub(super) fn record_skipped_trace(&self, event_hash: u64, event: &str, scope: &Scope, emitter: &IdPath, sync_only: bool) {
    let (mut skipped, mut skipped_fibers) = (Vec::new(), Vec::new());
    if let Some(es) = self.merged_entries_hashed(event_hash, event) {
      for h in es.iter().filter(|h| !(sync_only && h.handler.wild_bits() == 2)) {
        if let Err(r) = h.check_eligible(scope) {
          skipped.push(h.to_skipped(event, r));
          skipped_fibers.push(h.clone_fiber_path());
        }
      }
    }
    self.record_trace(scope, emitter, (DispatchReport { event: event.to_owned(), called: Vec::new(), skipped, stopped_by: None, total_duration: Duration::ZERO }, Vec::new(), skipped_fibers));
  }
  pub(super) fn visit_named(&self, nh: u64, name: &str, sync_only: bool, mut f: impl FnMut(&[Arc<HookEntry>]) -> bool) {
    if let Some(wk) = Self::parse_wild_name(name) {
      if self.wildcards.has_any_for(sync_only)
        && let Some(es) = self.wildcards.bucket(&wk)
      {
        f(&es);
      }
    } else if !self.shard_hashed(nh).load_topic_snap(name).is_some_and(|sn| f(&sn.entries)) && self.wildcards.has_any_for(sync_only) {
      self.wildcards.visit_matching(name, |_, _, es| f(es));
    }
  }
  pub(super) fn listeners(&self, name: &str, scope: &Scope, only_matching: bool) -> Vec<ListenerInfo> {
    match Self::parse_wild_name(name) {
      Some(wk) if self.wildcards.has_any_for(false) => self.wildcards.bucket(&wk),
      Some(_) => None,
      None => self.merged_entries_hashed(hash_str_const(name), name),
    }
    .iter()
    .flat_map(|e| e.iter())
    .filter(|h| h.is_alive())
    .filter_map(|h| {
      let m = h.matches(scope);
      (!only_matching || m).then(|| h.to_info(name, m))
    })
    .collect()
  }
  #[cold]
  pub(super) fn finish_traced_sync(&self, scope: &Scope, emitter: &IdPath, trace: TraceOutput, val: impl FnOnce(&DispatchReport) -> usize) -> Result<usize, Box<AggregateError>> {
    let (out, errs): (_, Vec<_>) = (val(&trace.0), trace.0.called.iter().filter_map(|t| t.error.clone()).collect());
    let res = if errs.is_empty() { Ok(out) } else { Err(Box::new(AggregateError::new(&trace.0.event, errs))) };
    self.record_trace(scope, emitter, trace);
    res
  }
  #[cold]
  #[inline(never)]
  pub(super) fn warn_max_listeners(&self, event: &str, count: usize, max: usize, fiber: &Fiber) {
    let w = MaxListenersWarning { event: event.to_owned(), count, max, fiber_id: fiber.id(), fiber_name: fiber.name() };
    if let Some(hook) = self.max_listeners_hook.load().as_deref() {
      _ = std::panic::catch_unwind(AssertUnwindSafe(|| hook(&w)));
    } else {
      eprintln!("[cordis] max listeners ({max}) exceeded for event \"{}\" ({count} listeners, fiber #{} <{}>)", w.event, w.fiber_id, w.fiber_name);
    }
  }
  #[cold]
  pub(super) fn record_trace(&self, scope: &Scope, emitter: &IdPath, (report, called_fibers, skipped_fibers): TraceOutput) {
    if !self.trace_active.load(Ordering::Acquire) {
      return;
    }
    let mut st = lock(&self.trace_state);
    if !st.active() {
      return;
    }
    if st.max_dispatches == 0 {
      st.base_seq += 1;
    } else {
      let cap = st.max_dispatches - 1;
      st.trim_to(cap);
      st.dispatches.push_back(TracedDispatch { scope: scope.clone(), emitter: emitter.clone(), report, called_fibers, skipped_fibers });
    }
  }
  pub(super) fn merged_entries_hashed_for(&self, name_hash: u64, name: &str, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
    if let Some(snap) = self.shard_hashed(name_hash).load_topic_snap(name) {
      snap.load_wild_merged(name, &self.wildcards, sync_only).or_else(|| (!snap.entries.is_empty()).then(|| Arc::clone(&snap.entries)))
    } else if self.wildcards.has_any_for(sync_only) {
      self.wildcards.lookup_resolved(name_hash, name, sync_only, |h| h.cloned())
    } else {
      None
    }
  }
  pub(super) fn listener_priority(&self, name: &str, handle: &Disposable) -> Option<i32> {
    handle.entry.with_event_hook(|bus, h| {
      (bus.id == self.id && h.is_alive())
        .then(|| match h.slot.get()? {
          HookSlot::Exact(_, en, prio) => (*en == name).then_some(*prio),
          HookSlot::Wildcard(wk, prio) => Self::parse_wild_name(name).map_or_else(|| wk.matches_event(name), |q| *wk == q).then_some(*prio),
        })
        .flatten()
    })?
  }
  pub(super) fn cleanup_once(&self, fired: &[Arc<HookEntry>]) {
    if let [h] = fired {
      return self.remove_entry(h);
    }
    let (mut by_shard, mut wild_items) = (FastMap::<usize, Vec<_>>::default(), Vec::new());
    fired.iter().for_each(|h| match h.slot.get() {
      Some(HookSlot::Exact(nh, name, prio)) => by_shard.entry(Self::shard_idx(*nh)).or_default().push((*name, *prio, h.as_ref())),
      Some(HookSlot::Wildcard(wk, prio)) => wild_items.push((wk, *prio, h.as_ref())),
      None => {}
    });
    by_shard.into_iter().for_each(|(i, items)| _ = self.shards[i].remove_items(&items));
    (!wild_items.is_empty()).then(|| self.wildcards.remove_items(&wild_items));
  }
  pub(super) fn run_traced_sync_with<E: EventKey, A>(
    &self, expected: EventListenerKind, scope: &Scope, arg: &mut A, payload_ref: impl Fn(&A) -> &E::Payload, dispatch: impl FnMut(&HookEntry, &mut A, &mut EventControl) -> Result<(), CoreError>,
  ) -> TraceOutput {
    let entries = self.load_sync_entries::<E>();
    self.run_sync_entries::<true, E, A>(entries.as_deref(), expected, scope, arg, payload_ref, dispatch).1.unwrap_or_else(|| (DispatchReport::empty(E::NAME), Vec::new(), Vec::new()))
  }
  pub(super) fn all_live_listeners(&self, called_ids: Option<&FastSet<u64>>, scope: &Scope, only_matching: bool, include_all_scopes: bool, caller_fiber: Option<&IdPath>) -> Vec<ListenerInfo> {
    let mut groups: Vec<(String, Vec<ListenerInfo>)> = Vec::new();
    self.visit_buckets(|name, entries| {
      let g: Vec<_> = entries
        .iter()
        .filter(|h| h.is_alive() && called_ids.is_none_or(|ids| !ids.contains(&h.id)) && caller_fiber.is_none_or(|cf| h.matches_ancestor(cf)))
        .filter_map(|h| {
          let m = h.matches(scope);
          ((!only_matching || m) && (include_all_scopes || m || scope.hears(&h.scope))).then(|| h.to_info(name, m))
        })
        .collect();
      if !g.is_empty() {
        groups.push((name.to_owned(), g));
      }
      false
    });
    groups.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    groups.into_iter().flat_map(|(_, g)| g).collect()
  }
  pub(super) fn filter_dispatch_report(report: &DispatchReport, called_fibers: &[IdPath], skipped_fibers: &[IdPath], cf: &IdPath) -> DispatchReport {
    let called: Vec<_> = report.called.iter().zip(called_fibers).filter(|(_, fp)| cf.is_ancestor_of(fp)).map(|(c, _)| c.clone()).collect();
    let skipped: Vec<_> = report.skipped.iter().zip(skipped_fibers).filter(|(_, fp)| cf.is_ancestor_of(fp)).map(|(s, _)| s.clone()).collect();
    let stopped_by = report.stopped_by.filter(|id| called.iter().any(|c| c.id == *id));
    DispatchReport { event: report.event.clone(), called, skipped, stopped_by, total_duration: report.total_duration }
  }
  pub(super) fn build_trace_report(&self, start_seq: Option<u64>, scope: &Scope, caller_fiber: Option<&IdPath>) -> EventTraceReport {
    let (dispatches, dropped_dispatches): (Vec<DispatchReport>, u64) = {
      let st = lock(&self.trace_state);
      let eff = start_seq.unwrap_or(st.manual_start_seq);
      let dispatches = st
        .dispatches
        .iter()
        .skip(eff.saturating_sub(st.base_seq) as usize)
        .filter(|td| scope.hears(&td.scope) && caller_fiber.is_none_or(|cf| cf.is_ancestor_of(&td.emitter)))
        .map(|td| match caller_fiber {
          None => td.report.clone(),
          Some(cf) => Self::filter_dispatch_report(&td.report, &td.called_fibers, &td.skipped_fibers, cf),
        })
        .collect();
      (dispatches, st.base_seq.saturating_sub(eff))
    };
    let (mut called, mut skipped, mut orphaned_events, mut orphaned_seen, mut called_ids, mut total_duration) =
      (Vec::new(), Vec::new(), Vec::new(), FastSet::default(), FastSet::default(), Duration::ZERO);
    for d in &dispatches {
      total_duration += d.total_duration;
      if d.called.is_empty() && orphaned_seen.insert(d.event.clone()) {
        orphaned_events.push(d.event.clone());
      }
      for c in &d.called {
        called_ids.insert(c.id);
        called.push(c.clone());
      }
      skipped.extend(d.skipped.iter().cloned());
    }
    EventTraceReport { dispatches, called, not_called: self.all_live_listeners(Some(&called_ids), scope, false, false, caller_fiber), skipped, orphaned_events, total_duration, dropped_dispatches }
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
      HookHandler::Wildcard(slot) => slot.load().as_deref().map_or(Ok(()), |f| f(&WildcardEvent { name: E::NAME, payload })),
      _ => Err(mismatch_err::<E>(h, expected, "output")),
    }
  }
  #[inline]
  pub(super) fn dispatch_sync<E: EventKey>(h: &HookEntry, payload: &E::Payload) -> Result<(), CoreError> {
    if let Some(f) = h.handler.downcast::<TypedSyncEmit<E::Payload>>(EventListenerKind::Sync, false) {
      catch_sync(E::NAME, || f(payload).map_or(Ok(()), |e| Err(CoreError::custom(*e))))
    } else {
      Self::dispatch_wild_or_err::<E>(h, payload, EventListenerKind::Sync)
    }
  }
  #[inline]
  pub(super) fn dispatch_mut_sync<E: EventKey>(h: &HookEntry, payload: &mut E::Payload, control: &mut EventControl) -> Result<(), CoreError> {
    if let Some(f) = h.handler.downcast::<TypedMutSyncEmit<E::Payload>>(EventListenerKind::MutSync, false) {
      catch_sync(E::NAME, || f(payload, control).map_or(Ok(()), |e| Err(CoreError::custom(*e))))
    } else {
      Self::dispatch_wild_or_err::<E>(h, payload, EventListenerKind::MutSync)
    }
  }
  #[inline(always)]
  pub(super) fn str_eq_fast(a: &str, b: &str) -> bool {
    (std::ptr::eq(a.as_ptr(), b.as_ptr()) && a.len() == b.len()) || a == b
  }
  #[cold]
  #[inline(never)]
  pub(super) fn try_fast_snap_miss<Ctx, R>(
    &self, shard: &EventShard, name: &'static str, flag_mask: u64, ctx: Ctx, on_hit: impl FnOnce(&Arc<HookSnap>, Ctx) -> Result<R, Ctx>,
  ) -> Result<Option<R>, Ctx> {
    let ver = shard.version.load(Ordering::Acquire);
    if (ver & flag_mask) != 0 {
      return Err(ctx);
    }
    if (ver & SHARD_NONEMPTY_BIT) == 0 {
      return Ok(None);
    }
    let guard = shard.snap.load();
    match &**guard {
      ShardSnap::Single(single) if Self::str_eq_fast(single.topic, name) => {
        if shard.pending_inserts.load(Ordering::Acquire) {
          return Err(ctx);
        }
        if (ver & ALL_FLAG_BITS) == 0 && single.fast.is_some() {
          shard.repopulate_fast_single(single);
        }
        return on_hit(single, ctx).map(Some);
      }
      ShardSnap::Map(map) => match map.get(name) {
        Some(slot) if !slot.dirty.load(Ordering::Acquire) => match slot.snap.load().as_ref() {
          Some(h) => return on_hit(h, ctx).map(Some),
          None => return Err(ctx),
        },
        Some(_) => return Err(ctx),
        None => {}
      },
      ShardSnap::Dirty => return Err(ctx),
      ShardSnap::Empty | ShardSnap::Single(..) => {}
    }
    if !shard.pending_inserts.load(Ordering::Acquire) {
      drop(guard);
      if shard.version.load(Ordering::Acquire) == ver {
        return Ok(None);
      }
    }
    Err(ctx)
  }
  #[inline(always)]
  pub(super) fn try_fast_snap<Ctx, R>(&self, shard: &EventShard, name: &'static str, flag_mask: u64, ctx: Ctx, on_hit: impl FnOnce(&Arc<HookSnap>, Ctx) -> Result<R, Ctx>) -> Result<Option<R>, Ctx> {
    {
      let fs_guard = shard.fast_single.load();
      if let Some(snap) = fs_guard.as_ref()
        && Self::str_eq_fast(snap.topic, name)
        && (shard.version.load(Ordering::Acquire) & flag_mask) == 0
      {
        return on_hit(snap, ctx).map(Some);
      }
    }
    self.try_fast_snap_miss(shard, name, flag_mask, ctx, on_hit)
  }
  pub(super) fn start_trace_session(self: &Arc<Self>, scope: Scope) -> EventTraceSession {
    let mut st = lock(&self.trace_state);
    let was = st.active();
    st.sessions += 1;
    let start_seq = st.next_seq();
    (!was).then(|| self.sync_trace_flag(true));
    EventTraceSession { bus: Arc::clone(self), start_seq: AtomicU64::new(start_seq), scope }
  }
  #[inline(always)]
  pub(super) fn delta_wild_count(&self, idx: usize, bit: u64, add: bool) {
    let (count, lock_mu) = (&self.wildcards.counts[idx], &self.wildcards.locks[idx]);
    let fast =
      if add { count.try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n > 0).then_some(n + 1)) } else { count.try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n > 1).then_some(n - 1)) };
    if fast.is_err() {
      let _lk = lock(lock_mu);
      if add {
        (count.load(Ordering::Acquire) == 0).then(|| self.set_shards_bit(bit, true));
        count.fetch_add(1, Ordering::AcqRel);
      } else if count.fetch_sub(1, Ordering::AcqRel) == 1 {
        self.set_shards_bit(bit, false);
      }
    }
  }
  pub(crate) fn dispose_hook(&self, entry: &HookEntry) -> bool {
    if entry.state.swap(STATE_DEAD, Ordering::AcqRel) == STATE_DEAD {
      return false;
    }
    entry.teardown(false);
    self.delta_live(entry.handler.wild_bits(), false);
    self.remove_entry(entry);
    true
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
    let rm_shard = |sh: &EventShard, key: Option<&str>, out: &mut Vec<Arc<HookEntry>>| {
      out.extend(sh.remove_matching(key, pred));
    };
    let mut rm_wild = |wk: Option<&WildcardKey>, out: &mut Vec<Arc<HookEntry>>| {
      if self.wildcards.has_any_for(false) {
        let r = self.wildcards.remove_matching(wk, pred);
        had_wild = !r.is_empty();
        out.extend(r);
      }
    };
    match name.map(|n| (n, Self::parse_wild_name(n))) {
      Some((_, Some(wk))) => rm_wild(Some(&wk), &mut removed),
      Some((n, None)) => rm_shard(self.shard_hashed(hash_str_const(n)), Some(n), &mut removed),
      None => (self.shards.iter().for_each(|sh| rm_shard(sh, None, &mut removed)), rm_wild(None, &mut removed)).0,
    }
    let count = removed.iter().filter(|h| h.state.swap(STATE_DEAD, Ordering::AcqRel) != STATE_DEAD).inspect(|h| (h.teardown(true), self.delta_live(h.handler.wild_bits(), false)).0).count();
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
        Some(f) if h.payload_ty == TypeId::of::<E::Payload>() => await_poll_step(|cx| f(payload, cx)).await,
        _ => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
      },
    }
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
  #[inline(never)]
  pub(super) fn run_fast_many<const SCOPED: bool, const STOPPABLE: bool, P: 'static, F, S>(
    ctx: FastDispatchCtx<'_>, fns: &[F], state: &mut S, mut allows: impl FnMut(&HookEntry, &S) -> bool, mut call: impl FnMut(&F, &mut S) -> Option<Box<ErrMsg>>, stopped: impl Fn(&S) -> bool,
  ) -> Result<usize, Box<AggregateError>> {
    let FastDispatchCtx { name, snap, dispose_epoch: bus_disp_ep, scope } = ctx;
    let snap_disp_ep = snap.dispose_epoch();
    if !SCOPED && TypeId::of::<P>() != TypeId::of::<FiberErrorReport>() {
      let len = fns.len();
      let (mut next_i, mut skipped, mut errs): (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
      while next_i < len && (!STOPPABLE || !stopped(state)) {
        let start = next_i;
        let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
          for (off, f) in fns[start..len].iter().enumerate() {
            let idx = start + off;
            next_i = idx + 1;
            if bus_disp_ep.load(Ordering::Relaxed) != snap_disp_ep && !Self::check_entry_alive_cold(&snap.entries, idx) {
              skipped += 1;
              continue;
            }
            if let Some(err) = call(f, state) {
              Self::push_err(&mut errs, err);
            }
            if STOPPABLE && stopped(state) {
              return;
            }
          }
        }));
        if let Err(p) = res {
          Self::push_err(&mut errs, CoreError::from_panic(p, name));
        }
      }
      return errs.map_or(Ok(len - skipped), |e| Err(Self::make_agg_err(name, *e)));
    }
    let (scopes, target_scope) = if SCOPED { (&snap.cold.scopes[..], scope.0.as_slice()) } else { (&[][..], &[][..]) };
    let len = if SCOPED { fns.len().min(scopes.len()) } else { fns.len().min(snap.entries.len()) };
    let (mut next_i, mut skipped, mut errs): (usize, usize, Option<Box<ErrList>>) = (0, 0, None);
    while next_i < len && (!STOPPABLE || !stopped(state)) {
      let start = next_i;
      let res = std::panic::catch_unwind(AssertUnwindSafe(|| {
        for (off, f) in fns[start..len].iter().enumerate() {
          let idx = start + off;
          next_i = idx + 1;
          if (SCOPED && !scope_tag_matches(scopes[idx], target_scope))
            || (TypeId::of::<P>() == TypeId::of::<FiberErrorReport>() && !allows(&snap.entries[idx], state))
            || (bus_disp_ep.load(Ordering::Relaxed) != snap_disp_ep && !Self::check_entry_alive_cold(&snap.entries, idx))
          {
            skipped += 1;
            continue;
          }
          if let Some(err) = call(f, state) {
            Self::push_err(&mut errs, err);
          }
          if STOPPABLE && stopped(state) {
            return;
          }
        }
      }));
      if let Err(p) = res {
        Self::push_err(&mut errs, CoreError::from_panic(p, name));
      }
    }
    errs.map_or(Ok(len - skipped), |e| Err(Self::make_agg_err(name, *e)))
  }
  #[inline(always)]
  pub(super) fn emit_sync_core<E: EventKey, D: SyncDispatch<E>>(&self, ctx: &Context, arg: &mut D::Arg<'_>) -> Result<usize, Box<AggregateError>> {
    let shard = &self.shards[const { Self::shard_idx(hash_str_const(E::NAME)) }];
    let scope = &ctx.inner.scope;
    match self.try_fast_snap(shard, E::NAME, FLAG_BITS, (), |snap, ()| Ok(D::run_fast(shard, snap, scope, arg).unwrap_or_else(|| D::run_entries(self, &snap.entries, scope, arg)))) {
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
    let wild_active = (shard.version.load(Ordering::Acquire) & WILD_ACTIVE_BIT) != 0 || self.wildcards.counts[0].load(Ordering::Acquire) != 0;
    if let Some(snap) = shard.load_topic_snap(E::NAME) {
      if wild_active && let Some(res) = snap.with_wild_merged(E::NAME, &self.wildcards, true, |merged| merged.map(|m| D::run_entries(self, m, scope, arg))) {
        return res;
      }
      return D::run_fast(shard, &snap, scope, arg).unwrap_or_else(|| D::run_entries(self, &snap.entries, scope, arg));
    }
    if !wild_active {
      return Ok(0);
    }
    self.wildcards.lookup_resolved(nh, E::NAME, true, |matched| matched.map_or(Ok(0), |es| D::run_entries(self, es, scope, arg)))
  }
  #[inline(always)]
  pub(super) fn emit_sync<E: EventKey<Mode = SyncMode>>(&self, ctx: &Context, mut payload: &E::Payload) -> Result<usize, Box<AggregateError>> {
    self.emit_sync_core::<E, SyncModeDispatch>(ctx, &mut payload)
  }
  pub(super) fn run_sync_entries<const TRACED: bool, E: EventKey, A>(
    &self, entries: Option<&[Arc<HookEntry>]>, expected: EventListenerKind, scope: &Scope, arg: &mut A, payload_ref: impl Fn(&A) -> &E::Payload,
    mut dispatch: impl FnMut(&HookEntry, &mut A, &mut EventControl) -> Result<(), CoreError>,
  ) -> (Result<EventControl, AggregateError>, Option<TraceOutput>) {
    let (mut acc, mut control, mut errors, mut guard) = (TraceAcc::new::<TRACED>(E::NAME, self, scope), EventControl::default(), Vec::new(), OnceGuard(self, Vec::new()));
    if let Some(entries) = entries {
      for h in entries.iter().filter(|h| h.handler.wild_bits() != 2) {
        if !TRACED && control.is_propagation_stopped() {
          break;
        }
        if !acc.prepare_entry::<TRACED, false, E>(h, payload_ref(arg), &mut guard.1, expected, control.is_propagation_stopped().then_some(SkipReason::PropagationStopped), &mut errors) {
          continue;
        }
        let t = acc.enter::<TRACED>(h);
        let err = dispatch(h, arg, &mut control).err().map(|e| e.to_string());
        acc.exit::<TRACED>(h, t, control.is_propagation_stopped() && acc.stopped_by.is_none(), err.clone());
        if !TRACED {
          errors.extend(err);
        }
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
      let elig = match cur.as_ref() {
        Some(p) => h.check_eligible_for(scope, p),
        None => h.check_eligible(scope),
      };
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
        if !acc.claim_or_skip::<TRACED, E::Payload>(h, p_ref, &mut guard.1) {
          continue;
        }
        let t = acc.enter::<TRACED>(h);
        let (stopped_now, step_err) = if let Some(f) = typed.flatten() {
          let p = cur.take().unwrap();
          match await_poll_step(|cx| f(p, control, cx)).await {
            Ok((nc, nctrl)) => ((cur, control) = (Some(nc), nctrl), (control.is_propagation_stopped() && acc.stopped_by.is_none(), None)).1,
            Err(e) => (false, Some(e)),
          }
        } else {
          (false, Self::dispatch_wild_or_err::<E>(h, p_ref, EventListenerKind::Wildcard).err())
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
    let res = out_err.map_or_else(|| cur.map(|p| (p, control.is_propagation_stopped())).ok_or_else(|| CoreError::custom(format!("event \"{}\" payload missing", E::NAME))), Err);
    (res, acc.finish())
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
    match inp {
      Some(p) => {
        *st = FastFut::Slow(make_slow(ctx, p));
        match st {
          FastFut::Slow(f) => f.as_mut().poll(cx),
          _ => Poll::Pending,
        }
      }
      None => Poll::Ready(on_empty(None)),
    }
  }
  #[inline(always)]
  pub(super) fn drive_fast_fut<'a, const FLAG_MASK: u64, E: EventKey, In: 'a, Out: 'a, Step: 'a, Pend: 'a>(
    ctx: &'a Context, input: In, mut on_empty: impl FnMut(Option<In>) -> Out + 'a,
    mut try_fast: impl FnMut(&'a Context, &'a EventShard, &mut TaskContext<'_>, &Arc<HookSnap>, &mut Option<In>) -> Option<Result<Out, Box<Pend>>> + 'a,
    mut poll_step: impl FnMut(&mut Pend, &mut TaskContext<'_>) -> Poll<Step> + 'a,
    mut resume: impl FnMut(&'a Context, &'a EventShard, &mut Pend, Step, &mut TaskContext<'_>) -> Result<Out, Box<Pend>> + 'a, mut make_slow: impl FnMut(&'a Context, In) -> BoxFuture<'a, Out> + 'a,
  ) -> impl Future<Output = Out> + 'a {
    let bus = &ctx.inner.root.events;
    let shard = &bus.shards[const { Self::shard_idx(hash_str_const(E::NAME)) }];
    let mut st: FastFut<'a, In, Out, Box<Pend>> = FastFut::Start(Some(input));
    std::future::poll_fn(move |cx| match &mut st {
      FastFut::Start(slot) => {
        let mut inp = slot.take();
        match bus.try_fast_snap(shard, E::NAME, FLAG_MASK, (), |snap, ()| try_fast(ctx, shard, cx, snap, &mut inp).ok_or(())).ok() {
          Some(None) => Poll::Ready(on_empty(inp)),
          Some(Some(Ok(done))) => Poll::Ready(done),
          Some(Some(Err(pm))) => {
            st = FastFut::Pending(pm);
            Poll::Pending
          }
          None => Self::start_slow_fut(&mut st, ctx, inp, &mut on_empty, &mut make_slow, cx),
        }
      }
      FastFut::Pending(pm) => {
        let Poll::Ready(step) = poll_step(pm, cx) else { return Poll::Pending };
        match resume(ctx, shard, pm, step, cx) {
          Ok(done) => Poll::Ready(done),
          Err(next) => {
            *pm = next;
            Poll::Pending
          }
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
        PollStep::Ready(Err(e)) => return Ok(Err(e)),
        PollStep::Pending(fut) => return Err(Box::new((Arc::clone(snap), i + 1, fut))),
      }
    }
    Ok(Ok((cur, !slice.is_empty() && control.is_propagation_stopped())))
  }
  #[inline(always)]
  pub(super) fn emit_mut_async_in_scope<'a, E: EventKey<Mode = MutAsyncMode>>(ctx: &'a Context, payload: E::Payload) -> impl Future<Output = Result<(E::Payload, bool), CoreError>> + 'a {
    Self::drive_fast_fut::<FLAG_BITS, E, _, _, _, _>(
      ctx,
      payload,
      |inp| inp.map_or_else(|| Err(CoreError::custom(format!("event \"{}\" payload missing", E::NAME))), |p| Ok((p, false))),
      |ctx, shard, cx, snap, inp| {
        let slice = snap.fast.as_ref()?.downcast_ref::<FastMutAsync<E::Payload>>()?;
        let fast_ctx = AsyncFastCtx { snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: 0 };
        Some(Self::poll_fast_mut_async(cx, fast_ctx, slice.as_slice(), inp.take()?, EventControl::default()))
      },
      |pm, cx| pm.2.as_mut().poll(cx),
      |ctx, shard, pm, res, cx| match res {
        Err(e) => Ok(Err(e)),
        Ok((cur, ctrl)) if ctrl.is_propagation_stopped() => Ok(Ok((cur, true))),
        Ok((cur, ctrl)) => match pm.0.fast.as_ref().and_then(|a| a.downcast_ref::<FastMutAsync<E::Payload>>()) {
          Some(slice) => {
            let fast_ctx = AsyncFastCtx { snap: &pm.0, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: pm.1 };
            Self::poll_fast_mut_async(cx, fast_ctx, slice.as_slice(), cur, ctrl)
          }
          None => Ok(Ok((cur, false))),
        },
      },
      |ctx, p| ctx.inner.root.events.emit_mut_async_slow::<E>(ctx, p),
    )
  }
  #[inline(always)]
  pub(super) fn poll_fast_async_seq<P: 'static>(
    cx: &mut TaskContext<'_>, name: &'static str, fast_ctx: AsyncFastCtx<'_>, fast: &[TypedAsyncEmit<P>], payload: Arc<P>, mut errors: Option<Box<ErrList>>,
  ) -> Result<Result<(), Box<AggregateError>>, Box<SeqPending<P>>> {
    let AsyncFastCtx { snap, shard_ep, scope, start_idx } = fast_ctx;
    let (all_unscoped, target_scope, snap_ep, len) = (snap.all_unscoped(), scope.0.as_slice(), snap.dispose_epoch(), fast.len());
    if start_idx < len {
      let last = len - 1;
      for (off, f) in fast[start_idx..last].iter().enumerate() {
        let i = start_idx + off;
        if Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, i, payload.as_ref()) {
          match f(Arc::clone(&payload), cx) {
            PollStep::Ready(Ok(())) => {}
            PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e),
            PollStep::Pending(fut) => return Err(Box::new((Arc::clone(snap), i + 1, Some(payload), fut, errors))),
          }
        }
      }
      if Self::fast_entry_eligible(snap, shard_ep, all_unscoped, target_scope, snap_ep, last, payload.as_ref()) {
        match fast[last](payload, cx) {
          PollStep::Ready(Ok(())) => {}
          PollStep::Ready(Err(e)) => Self::push_err(&mut errors, e),
          PollStep::Pending(fut) => return Err(Box::new((Arc::clone(snap), len, None, fut, errors))),
        }
      }
    }
    Ok(errors.map_or(Ok(()), |e| Err(Self::make_agg_err(name, *e))))
  }
  #[inline(always)]
  pub(super) fn emit_async_seq<'a, E: EventKey<Mode = AsyncMode>>(ctx: &'a Context, payload: Arc<E::Payload>) -> impl Future<Output = Result<(), AggregateError>> + 'a {
    Self::drive_fast_fut::<ALL_FLAG_BITS, E, _, _, _, _>(
      ctx,
      payload,
      |_| Ok(()),
      |ctx, shard, cx, snap, inp| {
        let fast = snap.fast.as_ref()?.downcast_ref::<FastAsync<E::Payload>>()?;
        let fast_ctx = AsyncFastCtx { snap, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: 0 };
        Some(Self::poll_fast_async_seq(cx, E::NAME, fast_ctx, fast.as_slice(), inp.take()?, None))
      },
      |pm, cx| pm.3.as_mut().poll(cx),
      |ctx, shard, pm, res, cx| {
        if let Err(e) = res {
          Self::push_err(&mut pm.4, e.to_string());
        }
        match (pm.2.take(), pm.0.fast.as_ref().and_then(|a| a.downcast_ref::<FastAsync<E::Payload>>())) {
          (Some(p), Some(fast)) => {
            let fast_ctx = AsyncFastCtx { snap: &pm.0, shard_ep: &shard.dispose_epoch, scope: &ctx.inner.scope, start_idx: pm.1 };
            Self::poll_fast_async_seq(cx, E::NAME, fast_ctx, fast.as_slice(), p, pm.4.take())
          }
          _ => Ok(pm.4.take().map_or(Ok(()), |e| Err(Self::make_agg_err(E::NAME, *e)))),
        }
      },
      |ctx, p| Box::pin(ctx.inner.root.events.emit_async_slow::<E>(ctx, p, 1).map(|r| r.map_err(Box::new))),
    )
    .map(|r| r.map_err(|e| *e))
  }
  pub(super) async fn run_async_entries<const TRACED: bool, E: EventKey<Mode = AsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize,
  ) -> (Result<(), AggregateError>, Option<TraceOutput>) {
    let (limit, payload_any, mut acc, mut errors, mut guard): (usize, AnyArc, _, _, _) =
      (concurrency.max(1), Arc::clone(&payload) as AnyArc, TraceAcc::new::<TRACED>(E::NAME, self, scope), Vec::new(), OnceGuard(self, Vec::new()));
    if let Some(entries) = entries {
      let mut futs = futures_util::stream::FuturesUnordered::new();
      let record_done = |acc: &mut TraceAcc, errors: &mut Vec<String>, (tr, err): (Option<(ListenerTrace, IdPath)>, Option<String>)| {
        errors.extend(err);
        if let Some((tr, fp)) = tr {
          acc.push_called(tr, fp);
        }
      };
      for h in entries.iter() {
        while limit > 1 && futs.len() >= limit {
          if let Some(done) = futs.next().await {
            record_done(&mut acc, &mut errors, done);
          }
        }
        if !acc.prepare_entry::<TRACED, true, E>(h, payload.as_ref(), &mut guard.1, EventListenerKind::Async, None, &mut errors) {
          continue;
        }
        if limit <= 1 {
          let t = acc.enter::<TRACED>(h);
          let err = Self::dispatch_async::<E>(h, Arc::clone(&payload), Arc::clone(&payload_any)).await.err().map(|e| e.to_string());
          acc.exit::<TRACED>(h, t, false, err.clone());
          errors.extend(err);
        } else {
          let (h, pr, pa, obs) = (Arc::clone(h), Arc::clone(&payload), Arc::clone(&payload_any), acc.observer.clone());
          futs.push(async move {
            let span = TRACED.then(|| TraceSpan::start(&obs, &h, E::NAME));
            let err = Self::dispatch_async::<E>(&h, pr, pa).await.err().map(|e| e.to_string());
            (span.and_then(|s| s.finish(false, err.clone())).map(|tr| (tr, h.clone_fiber_path())), err)
          });
        }
      }
      while let Some(done) = futs.next().await {
        record_done(&mut acc, &mut errors, done);
      }
    }
    drop(guard);
    (finish_agg(E::NAME, (), errors), acc.finish())
  }
  pub(super) fn run_sync_collect<const TRACED: bool, E: EventKey<Mode = SyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: &E::Payload,
  ) -> (Result<Vec<E::Output>, AggregateError>, Option<TraceOutput>) {
    let (mut acc, mut outputs, mut errors, mut guard) = (TraceAcc::new::<TRACED>(E::NAME, self, scope), Vec::new(), Vec::new(), OnceGuard(self, Vec::new()));
    let is_unit = TypeId::of::<E::Output>() == TypeId::of::<()>();
    if let Some(entries) = entries {
      for h in entries.iter().filter(|h| h.handler.wild_bits() != 2) {
        if !acc.prepare_entry::<TRACED, false, E>(h, payload, &mut guard.1, EventListenerKind::Sync, None, &mut errors) {
          continue;
        }
        let t = acc.enter::<TRACED>(h);
        let err = if h.handler.wild_bits() != 0 {
          Self::dispatch_wild_or_err::<E>(h, payload, EventListenerKind::Sync).err().map(|e| e.to_string())
        } else if is_unit {
          match Self::dispatch_sync::<E>(h, payload) {
            Ok(()) => {
              outputs.push(*(Box::new(()) as Box<dyn Any>).downcast::<E::Output>().unwrap());
              None
            }
            Err(e) => Some(e.to_string()),
          }
        } else if let Some(f) = h.handler.downcast::<TypedSync<E::Payload, E::Output>>(EventListenerKind::Sync, true) {
          match catch_sync(E::NAME, || f(payload)) {
            Ok(v) => {
              outputs.push(v);
              None
            }
            Err(e) => Some(e.to_string()),
          }
        } else {
          Some(mismatch_err::<E>(h, EventListenerKind::Sync, "output").to_string())
        };
        acc.exit::<TRACED>(h, t, false, err.clone());
        errors.extend(err);
      }
    }
    drop(guard);
    (finish_agg(E::NAME, outputs, errors), acc.finish())
  }
  pub(super) async fn dispatch_async_collect<E: EventKey<Mode = AsyncMode>>(h: &HookEntry, payload: Arc<E::Payload>, payload_any: AnyArc) -> Result<Option<E::Output>, CoreError> {
    if h.handler.wild_bits() != 0 {
      return Self::dispatch_async::<E>(h, payload, payload_any).await.map(|()| None);
    }
    if TypeId::of::<E::Output>() == TypeId::of::<()>() {
      return Self::dispatch_async::<E>(h, payload, payload_any).await.map(|()| Some(*(Box::new(()) as Box<dyn Any>).downcast::<E::Output>().unwrap()));
    }
    match h.handler.downcast::<TypedAsync<E::Payload, E::Output>>(EventListenerKind::Async, true) {
      Some(f) if h.payload_ty == TypeId::of::<E::Payload>() => f(payload).await.map(Some),
      _ => Err(mismatch_err::<E>(h, EventListenerKind::Async, "output")),
    }
  }
  pub(super) async fn run_async_collect<const TRACED: bool, E: EventKey<Mode = AsyncMode>>(
    &self, entries: Option<&[Arc<HookEntry>]>, scope: &Scope, payload: Arc<E::Payload>, concurrency: usize,
  ) -> (Result<Vec<E::Output>, AggregateError>, Option<TraceOutput>) {
    let (limit, payload_any, mut acc, mut errors, mut guard): (usize, AnyArc, _, _, _) =
      (concurrency.max(1), Arc::clone(&payload) as AnyArc, TraceAcc::new::<TRACED>(E::NAME, self, scope), Vec::new(), OnceGuard(self, Vec::new()));
    let mut ordered: Vec<Option<E::Output>> = Vec::new();
    if let Some(entries) = entries {
      type CollectDone<O> = (usize, Result<Option<O>, String>, Option<(ListenerTrace, IdPath)>);
      let mut futs = futures_util::stream::FuturesUnordered::new();
      let record_done = |acc: &mut TraceAcc, ordered: &mut Vec<Option<E::Output>>, errors: &mut Vec<String>, (slot, res, tr): CollectDone<E::Output>| {
        match res {
          Ok(Some(v)) => ordered[slot] = Some(v),
          Ok(None) => {}
          Err(e) => errors.push(e),
        }
        if let Some((tr, fp)) = tr {
          acc.push_called(tr, fp);
        }
      };
      for h in entries.iter() {
        while limit > 1 && futs.len() >= limit {
          if let Some(done) = futs.next().await {
            record_done(&mut acc, &mut ordered, &mut errors, done);
          }
        }
        if !acc.prepare_entry::<TRACED, true, E>(h, payload.as_ref(), &mut guard.1, EventListenerKind::Async, None, &mut errors) {
          continue;
        }
        let slot = ordered.len();
        ordered.push(None);
        if limit <= 1 {
          let t = acc.enter::<TRACED>(h);
          let res = Self::dispatch_async_collect::<E>(h, Arc::clone(&payload), Arc::clone(&payload_any)).await;
          let err = res.as_ref().err().map(ToString::to_string);
          acc.exit::<TRACED>(h, t, false, err.clone());
          match res {
            Ok(Some(v)) => ordered[slot] = Some(v),
            Ok(None) => {}
            Err(e) => errors.push(e.to_string()),
          }
        } else {
          let (h, pr, pa, obs) = (Arc::clone(h), Arc::clone(&payload), Arc::clone(&payload_any), acc.observer.clone());
          futs.push(async move {
            let span = TRACED.then(|| TraceSpan::start(&obs, &h, E::NAME));
            let res = Self::dispatch_async_collect::<E>(&h, pr, pa).await.map_err(|e| e.to_string());
            let err = res.as_ref().err().cloned();
            (slot, res, span.and_then(|s| s.finish(false, err)).map(|tr| (tr, h.clone_fiber_path())))
          });
        }
      }
      while let Some(done) = futs.next().await {
        record_done(&mut acc, &mut ordered, &mut errors, done);
      }
    }
    drop(guard);
    let outputs: Vec<E::Output> = ordered.into_iter().flatten().collect();
    (finish_agg(E::NAME, outputs, errors), acc.finish())
  }
  #[cold]
  pub(super) fn emit_mut_async_slow<'a, E: EventKey<Mode = MutAsyncMode>>(&'a self, ctx: &'a Context, payload: E::Payload) -> BoxFuture<'a, Result<(E::Payload, bool), CoreError>> {
    Box::pin(async move {
      let (scope, e) = (&ctx.inner.scope, self.merged_entries_hashed_for(const { hash_str_const(E::NAME) }, E::NAME, true));
      if self.is_traced() {
        self.finish_traced_opt(scope, ctx.fiber().ancestor_ids(), self.run_mut_async_entries::<true, E>(e.as_deref(), scope, payload).await)
      } else {
        self.run_mut_async_entries::<false, E>(e.as_deref(), scope, payload).await.0
      }
    })
  }
  #[cold]
  pub(super) fn emit_async_slow<'a, E: EventKey<Mode = AsyncMode>>(&'a self, ctx: &'a Context, payload: Arc<E::Payload>, concurrency: usize) -> BoxFuture<'a, Result<(), AggregateError>> {
    Box::pin(async move {
      let (scope, e) = (&ctx.inner.scope, self.merged_entries_hashed(const { hash_str_const(E::NAME) }, E::NAME));
      if self.is_traced() {
        self.finish_traced_opt(scope, ctx.fiber().ancestor_ids(), self.run_async_entries::<true, E>(e.as_deref(), scope, payload, concurrency).await)
      } else {
        self.run_async_entries::<false, E>(e.as_deref(), scope, payload, concurrency).await.0
      }
    })
  }
}

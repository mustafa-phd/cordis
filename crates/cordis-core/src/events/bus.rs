use super::{store::*, trace::TraceOutput, types::*, wildcard::*};
use crate::utils::{AggregateError, CachePadded, FastMap, IdPath, hash_str_const, lock::lock};
use arc_swap::ArcSwapOption;
use std::{
  any::TypeId,
  fmt,
  sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
};

pub(super) struct OnceGuard<'a>(pub(super) &'a EventBus, pub(super) Vec<Arc<HookEntry>>);
impl Drop for OnceGuard<'_> {
  fn drop(&mut self) {
    if !self.1.is_empty() {
      self.0.cleanup_once(&self.1);
      self.1.iter().for_each(|h| h.teardown(true));
      self.1.iter().for_each(|h| self.0.emit_meta_event::<RemoveListenerEvent>(h));
    }
  }
}

pub(super) enum FastSnapOutcome<R> {
  Hit(R),
  Empty,
  WildOnly,
  Miss,
}

pub(crate) struct EventBus {
  pub(super) bus_id: u64,
  pub(super) wild_counts: [CachePadded<AtomicUsize>; 2],
  pub(super) wild_locks: [Mutex<()>; 2],
  pub(super) wildcards: OnceLock<Box<WildcardRegistry>>,
  pub(super) wild_cache_mask: AtomicU64,
  pub(super) meta_counts: [CachePadded<AtomicUsize>; 2],
  pub(crate) live_hooks: CachePadded<AtomicUsize>,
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
      bus_id: NEXT_BUS_ID.fetch_add(1, Ordering::Relaxed),
      wild_counts: [CachePadded(AtomicUsize::new(0)), CachePadded(AtomicUsize::new(0))],
      wild_locks: [Mutex::new(()), Mutex::new(())],
      wildcards: OnceLock::new(),
      wild_cache_mask: AtomicU64::new(0),
      meta_counts: [CachePadded(AtomicUsize::new(0)), CachePadded(AtomicUsize::new(0))],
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
  impl_ctx_fwd!(priv_inline:
    shard_hashed(name_hash: u64) -> &EventShard => |s| &s.shards[Self::shard_idx(name_hash)];
    has_wild_for(sync_only: bool) -> bool => |s| s.wild_counts[0].load(Ordering::Acquire) > 0 || (!sync_only && s.wild_counts[1].load(Ordering::Acquire) > 0);
    wildcards_opt() -> Option<&WildcardRegistry> => |s| s.wildcards.get().map(Box::as_ref);
    wildcards_init() -> &WildcardRegistry => |s| s.wildcards.get_or_init(|| Box::new(WildcardRegistry::default()));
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
      if s.wild_counts[0].load(Ordering::Acquire) == 0 { s.shard_hashed(nh).load_topic_snap(E::NAME).map(|sn| Arc::clone(&sn.entries)) } else { s.merged_entries_hashed_for(nh, E::NAME, true) }
    };
    visit_buckets[F: FnMut(&str, &[Arc<HookEntry>]) -> bool](f: F) -> bool => |s| { let mut f = f; s.live_hooks.load(Ordering::Acquire) != 0 && (s.shards.iter().any(|sh| sh.visit_topics(&mut f)) || (s.has_wild_for(false) && s.wildcards_opt().is_some_and(|w| w.visit_all(f)))) };
    set_listener_observer(hook: Option<Arc<ListenerObserverHook>>) -> () => |s| { let (st, has_obs) = (lock(&s.trace_state), hook.is_some()); s.listener_observer.store(hook); s.observer_active.store(has_obs, Ordering::Release); s.set_shards_bit(TRACE_ACTIVE_BIT, st.active() || has_obs); };
    set_tracing(enabled: bool) -> () => |s| { let mut st = lock(&s.trace_state); let was = st.active(); st.manual_enabled = enabled; (was != st.active()).then(|| s.sync_trace_flag(st.active())); };
    remove_entry(entry: &HookEntry, already_bumped: bool) -> () => |s| match &entry.slot { HookSlot::Exact(nh, name, prio) => _ = s.shard_hashed(*nh).remove_items(&[(name, *prio, entry)], already_bumped), HookSlot::Wildcard(wk, prio) => _ = s.wildcards_opt().map(|w| w.remove_items(&[(wk.as_ref(), *prio, entry)])) };
    has_any_for_hashed(nh: u64, name: &str, scope: Option<&Scope>, sync_only: bool, caller_fiber: Option<&IdPath>) -> bool => |s| { let mut hit = false; if s.live_hooks.load(Ordering::Acquire) != 0 { s.visit_named(nh, name, sync_only, |es| { hit = es.iter().any(|h| (!sync_only || h.handler.wild_bits() != 2) && h.is_eligible(scope) && h.visible_to(caller_fiber)); hit }); } hit };
    count_hashed(nh: u64, name: &str, scope: Option<&Scope>, caller_fiber: Option<&IdPath>) -> usize => |s| { let mut n = 0; s.visit_named(nh, name, false, |es| { n += es.iter().filter(|h| h.is_eligible(scope) && h.visible_to(caller_fiber)).count(); false }); n };
    event_names(scope: Option<&Scope>, caller_fiber: Option<&IdPath>) -> Vec<String> => |s| { let mut names = Vec::new(); s.visit_buckets(|name, es| { if es.iter().any(|h| h.is_eligible(scope) && h.visible_to(caller_fiber)) { names.push(name.to_owned()); } false }); names.sort_unstable(); names.dedup(); names };
    merged_entries_hashed_for(name_hash: u64, name: &str, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> => |s| { let si = Self::shard_idx(name_hash); match s.shards[si].load_topic_snap(name) { Some(snap) => (s.has_wild_for(sync_only).then(|| s.wildcards_opt()).flatten().and_then(|w| snap.load_wild_merged(name, w, sync_only, &s.wild_cache_mask, si))).or_else(|| (!snap.entries.is_empty()).then(|| Arc::clone(&snap.entries))), None => s.has_wild_for(sync_only).then(|| s.wildcards_opt().and_then(|w| w.lookup_resolved(name_hash, name, sync_only, |h| h.map(|c| Arc::clone(&c.entries))))).flatten() } };
    visit_named(nh: u64, name: &str, sync_only: bool, f: impl FnMut(&[Arc<HookEntry>]) -> bool) -> () => |s| { let mut f = f; if let Some(wk) = Self::parse_wild_name(name) { if s.has_wild_for(sync_only) && let Some(es) = s.wildcards_opt().and_then(|w| w.bucket(&wk)) { f(&es); } } else if !s.shard_hashed(nh).load_topic_snap(name).is_some_and(|sn| f(&sn.entries)) && s.has_wild_for(sync_only) && let Some(w) = s.wildcards_opt() { w.visit_matching(name, |_, _, es| f(es)); } };
  );
  #[inline(always)]
  fn meta_index(name_hash: u64, name: &str) -> Option<usize> {
    const NEW_HASH: u64 = hash_str_const(NewListenerEvent::NAME);
    const REM_HASH: u64 = hash_str_const(RemoveListenerEvent::NAME);
    if name_hash == NEW_HASH && Self::str_eq_fast(name, NewListenerEvent::NAME) {
      Some(0)
    } else if name_hash == REM_HASH && Self::str_eq_fast(name, RemoveListenerEvent::NAME) {
      Some(1)
    } else {
      None
    }
  }
  #[inline(always)]
  pub(super) fn delta_live(&self, entry: &HookEntry, add: bool) {
    let wild_bits = entry.handler.wild_bits();
    _ = if add { self.live_hooks.fetch_add(1, Ordering::AcqRel) } else { self.live_hooks.fetch_sub(1, Ordering::AcqRel) };
    if (wild_bits & 1) != 0 {
      self.delta_wild_count(0, WILD_ACTIVE_BIT, add);
    }
    if (wild_bits & 2) != 0 {
      self.delta_wild_count(1, ASYNC_WILD_ACTIVE_BIT, add);
    }
    if let HookSlot::Exact(nh, name, _) = &entry.slot
      && entry.handler.kind() == EventListenerKind::Sync
      && entry.payload_ty == TypeId::of::<ListenerInfo>()
      && let Some(idx) = Self::meta_index(*nh, name)
    {
      _ = if add { self.meta_counts[idx].fetch_add(1, Ordering::AcqRel) } else { self.meta_counts[idx].fetch_sub(1, Ordering::AcqRel) };
    }
  }
  #[inline(always)]
  pub(super) fn has_meta_targets(&self, idx: usize) -> bool {
    self.meta_counts[idx].load(Ordering::Acquire) != 0
  }
  #[inline(always)]
  pub(crate) fn emit_exact_only_with<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, emitter: &IdPath, make_payload: impl FnOnce() -> E::Payload) {
    if self.live_hooks.load(Ordering::Acquire) == 0 {
      return;
    }
    let Some(snap) = self.shard_hashed(const { hash_str_const(E::NAME) }).load_topic_snap(E::NAME) else {
      return;
    };
    if snap.entries.is_empty() {
      return;
    }
    self.emit_exact_only_slow::<E>(scope, emitter, &snap.entries, make_payload());
  }
  #[cold]
  #[inline(never)]
  fn emit_exact_only_slow<E: EventKey<Mode = SyncMode>>(&self, scope: &Scope, emitter: &IdPath, entries: &[Arc<HookEntry>], payload: E::Payload) {
    let Some(_depth) = SyncDepthGuard::enter() else {
      return;
    };
    let mut p = &payload;
    let eligible = |h: &HookEntry, p: &&E::Payload| h.check_eligible_for(scope, *p);
    let dispatch = |h: &HookEntry, wild: Option<&WildcardFn>, p: &mut &E::Payload, _: &mut EventControl| Self::dispatch_sync::<E>(h, wild, *p);
    if self.is_traced() {
      let pair = self.run_sync_entries_with::<true, E, _>((Some(entries), EventListenerKind::Sync, scope), &mut p, eligible, |_| true, dispatch);
      _ = self.finish_traced_opt(scope, emitter, pair);
    } else {
      _ = self.run_sync_entries_with::<false, E, _>((Some(entries), EventListenerKind::Sync, scope), &mut p, eligible, |_| true, dispatch);
    }
  }
  #[inline(always)]
  pub(super) fn emit_meta_event<E: EventKey<Mode = SyncMode, Payload = ListenerInfo>>(&self, entry: &HookEntry) {
    let idx = usize::from(TypeId::of::<E>() != TypeId::of::<NewListenerEvent>());
    if !self.has_meta_targets(idx) {
      return;
    }
    self.emit_meta_event_slow::<E>(entry);
  }
  #[cold]
  #[inline(never)]
  fn emit_meta_event_slow<E: EventKey<Mode = SyncMode, Payload = ListenerInfo>>(&self, entry: &HookEntry) {
    let Some(_depth) = SyncDepthGuard::enter() else {
      return;
    };
    let Some(snap) = self.shard_hashed(const { hash_str_const(E::NAME) }).load_topic_snap(E::NAME) else {
      return;
    };
    if snap.entries.is_empty() {
      return;
    }
    let event_name = match &entry.slot {
      HookSlot::Exact(_, name, _) => *name,
      HookSlot::Wildcard(wk, _) => wk.as_str(),
    };
    let mut info: Option<ListenerInfo> = None;
    let eligible = |h: &HookEntry, _: &Option<ListenerInfo>| {
      if !h.matches(&entry.scope) || !(h.is_root || entry.visible_to(h.fiber_path.as_ref())) {
        Err(SkipReason::OutOfScope)
      } else {
        h.is_alive().then_some(()).ok_or(SkipReason::AlreadyFiredOrDisposed)
      }
    };
    let dispatch = |h: &HookEntry, wild: Option<&WildcardFn>, info_opt: &mut Option<ListenerInfo>, _: &mut EventControl| {
      let info = info_opt.get_or_insert_with(|| entry.to_info(event_name, true));
      Self::dispatch_sync::<E>(h, wild, info)
    };
    let res = if self.is_traced() {
      let pair = self.run_sync_entries_with::<true, E, _>((Some(&snap.entries), EventListenerKind::Sync, &entry.scope), &mut info, eligible, |_| true, dispatch);
      self.finish_traced_opt(&entry.scope, &entry.clone_fiber_path(), pair)
    } else {
      self.run_sync_entries_with::<false, E, _>((Some(&snap.entries), EventListenerKind::Sync, &entry.scope), &mut info, eligible, |_| true, dispatch).0
    };
    if let Err(err) = res {
      eprintln!("[cordis] meta-event \"{}\" listener failed (fiber #{} <{}>): {err}", E::NAME, entry.fiber_id, entry.fiber_name_str());
    }
  }
  fn clear_wild_caches(&self) {
    let mut mask = self.wild_cache_mask.swap(0, Ordering::AcqRel);
    while mask != 0 {
      let si = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      self.shards[si].clear_wild_caches();
    }
  }
  fn cleanup_once(&self, fired: &[Arc<HookEntry>]) {
    if let [h] = fired {
      self.remove_entry(h, false);
      if matches!(h.slot, HookSlot::Wildcard(..)) {
        self.clear_wild_caches();
      }
      return;
    }
    let (mut by_shard, mut wild_items) = (FastMap::<usize, Vec<_>>::default(), Vec::new());
    fired.iter().for_each(|h| match &h.slot {
      HookSlot::Exact(nh, name, prio) => by_shard.entry(Self::shard_idx(*nh)).or_default().push((*name, *prio, h.as_ref())),
      HookSlot::Wildcard(wk, prio) => wild_items.push((wk.as_ref(), *prio, h.as_ref())),
    });
    by_shard.into_iter().for_each(|(i, items)| _ = self.shards[i].remove_items(&items, false));
    if !wild_items.is_empty()
      && let Some(w) = self.wildcards_opt()
    {
      _ = w.remove_items(&wild_items);
      self.clear_wild_caches();
    }
  }
  #[cold]
  #[inline(never)]
  pub(super) fn push_err(errors: &mut Option<Box<ErrList>>, msg: impl fmt::Display) {
    errors.get_or_insert_with(|| Box::new(Vec::new())).push(msg.to_string());
  }
  #[cold]
  #[inline(never)]
  pub(super) fn make_agg_err(name: &str, errs: ErrList) -> AggregateError {
    AggregateError::new(name, errs)
  }
  #[cold]
  #[inline(never)]
  pub(super) fn check_entry_alive_cold(entries: &[Arc<HookEntry>], i: usize) -> bool {
    std::sync::atomic::fence(Ordering::Acquire);
    entries.get(i).is_some_and(|e| e.is_alive())
  }
  #[inline(always)]
  pub(super) const fn shard_idx(name_hash: u64) -> usize {
    ((name_hash ^ (name_hash >> 32)) as usize) & (EVENT_SHARDS - 1)
  }
  pub(super) fn parse_wild_name(name: &str) -> Option<WildcardKey> {
    name.contains('*').then(|| parse_wildcard_pattern(name).ok()).flatten()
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
  fn snap_wild_clean_ep(&self, snap: &HookSnap, sync_only: bool) -> bool {
    self.wildcards_opt().is_none_or(|w| snap.clean_ep(sync_only) == w.epoch_for(sync_only))
  }
  #[inline(always)]
  fn wild_snap_clean(&self, snap: &HookSnap, wild_sync_only: Option<bool>) -> bool {
    wild_sync_only.is_none_or(|sync_only| !self.has_wild_for(sync_only) || self.snap_wild_clean_ep(snap, sync_only))
  }
  #[inline(always)]
  fn wild_snap_clean_fast(&self, ver: u64, snap: &HookSnap, wild_sync_only: Option<bool>) -> bool {
    wild_sync_only.is_none_or(|sync_only| {
      let wild_bit = if sync_only { WILD_ACTIVE_BIT } else { ALL_WILD_BITS };
      (ver & wild_bit) == 0 || self.snap_wild_clean_ep(snap, sync_only)
    })
  }
  #[cold]
  #[inline(never)]
  fn try_fast_snap_miss<R>(&self, shard: &EventShard, name: &'static str, wild_sync_only: Option<bool>, on_hit: impl FnOnce(&Arc<HookSnap>, bool) -> Result<R, ()>) -> FastSnapOutcome<R> {
    let ver = shard.version.load(Ordering::Acquire);
    if (ver & TRACE_ACTIVE_BIT) != 0 {
      return FastSnapOutcome::Miss;
    }
    if (ver & SHARD_NONEMPTY_BIT) == 0 {
      return if wild_sync_only == Some(true) && self.has_wild_for(true) {
        FastSnapOutcome::WildOnly
      } else if wild_sync_only.is_some_and(|s| self.has_wild_for(s)) {
        FastSnapOutcome::Miss
      } else {
        FastSnapOutcome::Empty
      };
    }
    match shard.lookup_clean_snap(name) {
      Ok(Some(snap)) => {
        if !shard.pending_inserts.load(Ordering::Acquire) && snap.fast.is_some() {
          shard.repopulate_fast_snap();
        }
        let clean = self.wild_snap_clean(&snap, wild_sync_only);
        if !clean && wild_sync_only != Some(true) {
          return FastSnapOutcome::Miss;
        }
        on_hit(&snap, !clean).map_or(FastSnapOutcome::Miss, FastSnapOutcome::Hit)
      }
      Ok(None) => {
        if !shard.pending_inserts.load(Ordering::Acquire) && shard.version.load(Ordering::Acquire) == ver {
          return if wild_sync_only == Some(true) && self.has_wild_for(true) {
            FastSnapOutcome::WildOnly
          } else if wild_sync_only.is_some_and(|s| self.has_wild_for(s)) {
            FastSnapOutcome::Miss
          } else {
            FastSnapOutcome::Empty
          };
        }
        FastSnapOutcome::Miss
      }
      Err(()) => FastSnapOutcome::Miss,
    }
  }
  #[inline(always)]
  fn try_fast_snap_wild<E: EventKey, R>(&self, shard: &EventShard, name_hash: u64, wild_sync_only: Option<bool>, on_hit: impl FnOnce(&Arc<HookSnap>, bool) -> Result<R, ()>) -> FastSnapOutcome<R> {
    let ver = shard.version.load(Ordering::Acquire);
    if (ver & (TRACE_ACTIVE_BIT | SHARD_NONEMPTY_BIT)) != SHARD_NONEMPTY_BIT {
      if (ver & TRACE_ACTIVE_BIT) != 0 {
        return FastSnapOutcome::Miss;
      }
      return if wild_sync_only == Some(true) && (ver & WILD_ACTIVE_BIT) != 0 {
        FastSnapOutcome::WildOnly
      } else if wild_sync_only.is_some_and(|s| (ver & if s { WILD_ACTIVE_BIT } else { ALL_WILD_BITS }) != 0) {
        FastSnapOutcome::Miss
      } else {
        FastSnapOutcome::Empty
      };
    }
    let guard = shard.load_fast_snap();
    if let Some(snap) = guard.as_ref().and_then(|s| s.lookup_snap(name_hash, E::NAME)) {
      let clean = self.wild_snap_clean_fast(ver, snap, wild_sync_only);
      if clean || wild_sync_only == Some(true) {
        return on_hit(snap, !clean).map_or(FastSnapOutcome::Miss, FastSnapOutcome::Hit);
      }
      return FastSnapOutcome::Miss;
    }
    drop(guard);
    self.try_fast_snap_miss(shard, E::NAME, wild_sync_only, on_hit)
  }
  #[cold]
  #[inline(never)]
  fn try_fast_snap_tls_miss<R>(
    &self, tls: &EventTlsState, shard: &EventShard, key: (u64, &'static str), ver: u64, wild_sync_only: Option<bool>, on_hit: impl FnOnce(&Arc<HookSnap>, bool) -> Result<R, ()>,
  ) -> FastSnapOutcome<R> {
    let (name_hash, name) = key;
    let slot = &tls.slots[event_tls_idx(self.bus_id, name_hash)];
    let guard = shard.load_fast_snap();
    if let Some(entry) = guard.as_ref().and_then(|s| s.lookup_entry(name_hash, name)) {
      let clean = self.wild_snap_clean_fast(ver, &entry.snap, wild_sync_only);
      if clean || wild_sync_only == Some(true) {
        if shard.version.load(Ordering::Acquire) == ver {
          slot.set(self.bus_id, ver, name_hash, entry.lease_weak(tls.lease_shard()));
        }
        return on_hit(&entry.snap, !clean).map_or(FastSnapOutcome::Miss, FastSnapOutcome::Hit);
      }
      slot.clear();
      return FastSnapOutcome::Miss;
    }
    drop(guard);
    self.try_fast_snap_miss(shard, name, wild_sync_only, on_hit)
  }
  #[inline(always)]
  pub(super) fn try_fast_snap_tls_wild<E: EventKey, R>(
    &self, tls: &EventTlsState, shard: &EventShard, name_hash: u64, wild_sync_only: Option<bool>, on_hit: impl FnOnce(&Arc<HookSnap>, bool) -> Result<R, ()>,
  ) -> FastSnapOutcome<R> {
    let ver = shard.version.load(Ordering::Acquire);
    if (ver & (TRACE_ACTIVE_BIT | SHARD_NONEMPTY_BIT)) != SHARD_NONEMPTY_BIT {
      if (ver & TRACE_ACTIVE_BIT) != 0 {
        return FastSnapOutcome::Miss;
      }
      return if wild_sync_only == Some(true) && (ver & WILD_ACTIVE_BIT) != 0 {
        FastSnapOutcome::WildOnly
      } else if wild_sync_only.is_some_and(|s| (ver & if s { WILD_ACTIVE_BIT } else { ALL_WILD_BITS }) != 0) {
        FastSnapOutcome::Miss
      } else {
        FastSnapOutcome::Empty
      };
    }
    let slot = &tls.slots[event_tls_idx(self.bus_id, name_hash)];
    if slot.ver.get() == ver
      && slot.bus_id.get() == self.bus_id
      && slot.topic_hash.get() == name_hash
      && let Some(lease) = slot.upgrade()
      && Self::str_eq_fast(lease.topic, E::NAME)
    {
      let clean = self.wild_snap_clean_fast(ver, &lease.snap, wild_sync_only);
      if clean || wild_sync_only == Some(true) {
        return on_hit(&lease.snap, !clean).map_or(FastSnapOutcome::Miss, FastSnapOutcome::Hit);
      }
      drop(lease);
      slot.clear();
      return FastSnapOutcome::Miss;
    }
    self.try_fast_snap_tls_miss(tls, shard, (name_hash, E::NAME), ver, wild_sync_only, on_hit)
  }
  #[inline(always)]
  pub(super) fn try_fast_snap_tls<E: EventKey, R>(
    &self, tls: &EventTlsState, shard: &EventShard, name_hash: u64, wild_sync_only: Option<bool>, on_hit: impl FnOnce(&Arc<HookSnap>) -> Result<R, ()>,
  ) -> Result<Option<R>, ()> {
    match self.try_fast_snap_tls_wild::<E, R>(tls, shard, name_hash, wild_sync_only, |snap, has_wild| if has_wild { Err(()) } else { on_hit(snap) }) {
      FastSnapOutcome::Hit(r) => Ok(Some(r)),
      FastSnapOutcome::Empty => Ok(None),
      FastSnapOutcome::WildOnly | FastSnapOutcome::Miss => Err(()),
    }
  }
  #[inline(always)]
  pub(super) fn try_fast_lease_tls<E: EventKey>(&self, tls: &EventTlsState, shard: &EventShard, name_hash: u64) -> Result<Option<Arc<EventTlsLease>>, ()> {
    let ver = shard.version.load(Ordering::Acquire);
    if (ver & (TRACE_ACTIVE_BIT | SHARD_NONEMPTY_BIT)) != SHARD_NONEMPTY_BIT {
      return if (ver & TRACE_ACTIVE_BIT) != 0 { Err(()) } else { Ok(None) };
    }
    let slot = &tls.slots[event_tls_idx(self.bus_id, name_hash)];
    if slot.ver.get() == ver
      && slot.bus_id.get() == self.bus_id
      && slot.topic_hash.get() == name_hash
      && let Some(lease) = slot.upgrade()
      && Self::str_eq_fast(lease.topic, E::NAME)
    {
      return Ok(Some(lease));
    }
    self.try_fast_lease_tls_miss(tls, slot, shard, name_hash, E::NAME, ver)
  }
  #[cold]
  #[inline(never)]
  fn try_fast_lease_tls_miss(&self, tls: &EventTlsState, slot: &EventTlsSlot, shard: &EventShard, name_hash: u64, name: &'static str, ver: u64) -> Result<Option<Arc<EventTlsLease>>, ()> {
    let guard = shard.load_fast_snap();
    if let Some(entry) = guard.as_ref().and_then(|s| s.lookup_entry(name_hash, name)) {
      let weak = entry.lease_weak(tls.lease_shard());
      if let Some(lease) = weak.upgrade() {
        if shard.version.load(Ordering::Acquire) == ver {
          slot.set(self.bus_id, ver, name_hash, weak);
        }
        return Ok(Some(lease));
      }
    }
    Err(())
  }
  #[inline(always)]
  pub(super) fn try_fast_snap<E: EventKey, R>(&self, shard: &EventShard, name_hash: u64, wild_sync_only: Option<bool>, on_hit: impl FnOnce(&Arc<HookSnap>) -> Result<R, ()>) -> Result<Option<R>, ()> {
    match self.try_fast_snap_wild::<E, R>(shard, name_hash, wild_sync_only, |snap, has_wild| if has_wild { Err(()) } else { on_hit(snap) }) {
      FastSnapOutcome::Hit(r) => Ok(Some(r)),
      FastSnapOutcome::Empty => Ok(None),
      FastSnapOutcome::WildOnly | FastSnapOutcome::Miss => Err(()),
    }
  }
  #[inline(always)]
  pub(super) fn fast_entry_eligible<P: 'static>(snap: &HookSnap, shard_ep: &AtomicU64, all_unscoped: bool, target_scope: &[u64], snap_ep: u64, i: usize, payload: &P) -> bool {
    (all_unscoped || scope_tag_matches(snap.scopes()[i], target_scope))
      && (TypeId::of::<P>() != TypeId::of::<FiberErrorReport>() || snap.entries[i].allows_payload(payload))
      && (shard_ep.load(Ordering::Relaxed) == snap_ep || Self::check_entry_alive_cold(&snap.entries, i))
  }
  #[inline(always)]
  fn delta_wild_count(&self, idx: usize, bit: u64, add: bool) {
    let (count, lock_mu) = (&self.wild_counts[idx], &self.wild_locks[idx]);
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
    let prev = entry.state.swap(STATE_DEAD, Ordering::AcqRel);
    if prev == STATE_DEAD {
      return false;
    }
    if (prev & STATE_LIVE_BIT) != 0 {
      if let HookSlot::Exact(nh, _, _) = &entry.slot {
        self.shard_hashed(*nh).dispose_epoch.fetch_add(1, Ordering::AcqRel);
      }
      entry.teardown(false);
      self.delta_live(entry, false);
      self.remove_entry(entry, true);
      if matches!(entry.slot, HookSlot::Wildcard(..)) {
        self.clear_wild_caches();
      }
    } else {
      entry.teardown(false);
    }
    if (prev & STATE_ANNOUNCED_BIT) != 0 {
      self.emit_meta_event::<RemoveListenerEvent>(entry);
    }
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
    let mut rm_wild = |wk: Option<&WildcardKey>, out: &mut Vec<Arc<HookEntry>>| {
      if self.has_wild_for(false)
        && let Some(w) = self.wildcards_opt()
      {
        let r = w.remove_matching(wk, pred);
        had_wild = !r.is_empty();
        out.extend(r);
      }
    };
    match name.map(|n| (n, Self::parse_wild_name(n))) {
      Some((_, Some(wk))) => rm_wild(Some(&wk), &mut removed),
      Some((n, None)) => removed.extend(self.shard_hashed(hash_str_const(n)).remove_matching(Some(n), pred)),
      None => (self.shards.iter().for_each(|sh| removed.extend(sh.remove_matching(None, pred))), rm_wild(None, &mut removed)).0,
    }
    removed.retain(|h| {
      let prev = h.state.swap(STATE_DEAD, Ordering::SeqCst);
      if prev != STATE_DEAD {
        h.teardown(true);
        if (prev & STATE_LIVE_BIT) != 0 {
          self.delta_live(h, false);
        }
        (prev & STATE_ANNOUNCED_BIT) != 0
      } else {
        false
      }
    });
    if had_wild {
      _ = self.wildcards_opt().map(WildcardRegistry::ensure_clean);
      self.clear_wild_caches();
    }
    if !removed.is_empty() && self.has_meta_targets(1) {
      for h in &removed {
        self.emit_meta_event::<RemoveListenerEvent>(h);
      }
    }
    removed.len()
  }
}

pub(super) struct FastEntryGate<'a> {
  snap: &'a HookSnap,
  shard_ep: &'a AtomicU64,
  target_scope: &'a [u64],
  snap_ep: u64,
  all_unscoped: bool,
  unscoped_fast: bool,
}
impl<'a> FastEntryGate<'a> {
  #[inline(always)]
  pub(super) fn is_unscoped_fast_for<P: 'static>(shard_ep: &AtomicU64, snap: &HookSnap) -> bool {
    TypeId::of::<P>() != TypeId::of::<FiberErrorReport>() && (shard_ep.load(Ordering::Relaxed) | UNSCOPED_BIT) == snap.dispose_epoch
  }
  #[inline(always)]
  pub(super) fn new<P: 'static>(snap: &'a HookSnap, shard_ep: &'a AtomicU64, scope: &'a Scope) -> Self {
    Self { snap, shard_ep, target_scope: &scope.0, snap_ep: snap.dispose_epoch(), all_unscoped: snap.all_unscoped(), unscoped_fast: Self::is_unscoped_fast_for::<P>(shard_ep, snap) }
  }
  #[inline(always)]
  pub(super) fn eligible<P: 'static>(&self, i: usize, payload: &P) -> bool {
    if self.unscoped_fast {
      i == 0 || self.shard_ep.load(Ordering::Relaxed) == self.snap_ep || EventBus::check_entry_alive_cold(&self.snap.entries, i)
    } else {
      EventBus::fast_entry_eligible(self.snap, self.shard_ep, self.all_unscoped, self.target_scope, self.snap_ep, i, payload)
    }
  }
  #[inline(always)]
  pub(super) fn take_payload<P>(payload: &mut Option<Arc<P>>, i: usize, len: usize) -> Option<Arc<P>> {
    if i + 1 == len { payload.take() } else { payload.clone() }
  }
}

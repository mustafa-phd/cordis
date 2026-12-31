use super::{store::*, trace::TraceOutput, types::*, wildcard::*};
use crate::utils::{AggregateError, CachePadded, FastMap, IdPath, hash_str_const, lock::lock};
use arc_swap::ArcSwapOption;
use std::{
  any::TypeId,
  fmt,
  sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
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
    EVENT_TLS_DROP_GEN.fetch_add(1, Ordering::Relaxed);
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
    visit_named(nh: u64, name: &str, sync_only: bool, f: impl FnMut(&[Arc<HookEntry>]) -> bool) -> () => |s| { let mut f = f; if let Some(wk) = Self::parse_wild_name(name) { if s.wildcards.has_any_for(sync_only) && let Some(es) = s.wildcards.bucket(&wk) { f(&es); } } else if !s.shard_hashed(nh).load_topic_snap(name).is_some_and(|sn| f(&sn.entries)) && s.wildcards.has_any_for(sync_only) { s.wildcards.visit_matching(name, |_, _, es| f(es)); } };
  );
  #[inline(always)]
  pub(super) fn delta_live(&self, wild_bits: u8, add: bool) {
    _ = if add { self.live_hooks.fetch_add(1, Ordering::AcqRel) } else { self.live_hooks.fetch_sub(1, Ordering::AcqRel) };
    if (wild_bits & 1) != 0 {
      self.delta_wild_count(0, WILD_ACTIVE_BIT, add);
    }
    if (wild_bits & 2) != 0 {
      self.delta_wild_count(1, ASYNC_WILD_ACTIVE_BIT, add);
    }
  }
  fn cleanup_once(&self, fired: &[Arc<HookEntry>]) {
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
  pub(super) fn try_fast_snap_miss<R>(&self, shard: &EventShard, name: &'static str, wild_sync_only: Option<bool>, on_hit: impl FnOnce(&Arc<HookSnap>) -> Result<R, ()>) -> Result<Option<R>, ()> {
    let ver = shard.version.load(Ordering::Acquire);
    if (ver & TRACE_ACTIVE_BIT) != 0 {
      return Err(());
    }
    if (ver & SHARD_NONEMPTY_BIT) == 0 {
      return if wild_sync_only.is_some_and(|s| self.wildcards.has_any_for(s)) { Err(()) } else { Ok(None) };
    }
    let guard = shard.snap.load();
    match &**guard {
      ShardSnap::Single(single) if Self::str_eq_fast(single.topic, name) => {
        if shard.pending_inserts.load(Ordering::Acquire) {
          return Err(());
        }
        ((ver & TRACE_ACTIVE_BIT) == 0 && single.fast.is_some()).then(|| shard.repopulate_fast_snap());
        if !self.wild_snap_clean(single, wild_sync_only) {
          return Err(());
        }
        return on_hit(single).map(Some);
      }
      ShardSnap::Map(map) => match map.get(name) {
        Some(slot) if !slot.dirty.load(Ordering::Acquire) => {
          return match slot.snap.load().as_ref() {
            Some(h) => {
              if (ver & TRACE_ACTIVE_BIT) == 0 && !shard.pending_inserts.load(Ordering::Acquire) {
                shard.repopulate_fast_snap();
              }
              if !self.wild_snap_clean(h, wild_sync_only) {
                return Err(());
              }
              on_hit(h).map(Some)
            }
            None => Err(()),
          };
        }
        Some(_) => return Err(()),
        None => {}
      },
      ShardSnap::Dirty => return Err(()),
      ShardSnap::Empty | ShardSnap::Single(..) => {}
    }
    if !shard.pending_inserts.load(Ordering::Acquire) {
      drop(guard);
      if shard.version.load(Ordering::Acquire) == ver {
        return if wild_sync_only.is_some_and(|s| self.wildcards.has_any_for(s)) { Err(()) } else { Ok(None) };
      }
    }
    Err(())
  }
  #[inline(always)]
  fn wild_snap_clean_fast(&self, ver: u64, snap: &HookSnap, wild_sync_only: Option<bool>) -> bool {
    match wild_sync_only {
      Some(sync_only) => {
        let wild_bit = if sync_only { WILD_ACTIVE_BIT } else { ALL_WILD_BITS };
        (ver & wild_bit) == 0 || snap.cold.clean_ep[usize::from(!sync_only)].load(Ordering::Acquire) == self.wildcards.epoch_for(sync_only)
      }
      None => true,
    }
  }
  #[inline(always)]
  pub(super) fn try_fast_snap<E: EventKey, R>(&self, shard: &EventShard, name_hash: u64, wild_sync_only: Option<bool>, on_hit: impl FnOnce(&Arc<HookSnap>) -> Result<R, ()>) -> Result<Option<R>, ()> {
    let fs_guard = shard.fast_snap.load();
    if let Some(fs) = fs_guard.as_ref().and_then(|s| s.lookup(name_hash, E::NAME)) {
      let ver = shard.version.load(Ordering::Acquire);
      if (ver & TRACE_ACTIVE_BIT) == 0 && self.wild_snap_clean_fast(ver, &fs.snap, wild_sync_only) {
        return on_hit(&fs.snap).map(Some);
      }
      return Err(());
    }
    drop(fs_guard);
    self.try_fast_snap_miss(shard, E::NAME, wild_sync_only, on_hit)
  }
  #[cold]
  #[inline(never)]
  fn try_fast_snap_tls_miss<E: EventKey, R>(
    &self, tls: &EventTlsState, shard_idx: usize, name_hash: u64, wild_sync_only: Option<bool>, on_hit: impl FnOnce(&Arc<HookSnap>) -> Result<R, ()>,
  ) -> Result<Option<R>, ()> {
    let cur_gen = EVENT_TLS_DROP_GEN.load(Ordering::Relaxed);
    if tls.drop_gen.get() != cur_gen {
      tls.sweep_dropped(cur_gen);
    }
    let shard = &self.shards[shard_idx];
    let ver1 = shard.version.load(Ordering::Acquire);
    if (ver1 & TRACE_ACTIVE_BIT) != 0 {
      return Err(());
    }
    let fs_guard = shard.fast_snap.load();
    if let Some(fs) = fs_guard.as_ref().and_then(|s| s.lookup(name_hash, E::NAME)) {
      let ver2 = shard.version.load(Ordering::Acquire);
      if (ver2 & TRACE_ACTIVE_BIT) != 0 {
        return Err(());
      }
      let wild_ep = match wild_sync_only {
        Some(sync_only) => {
          let (wild_bit, tag) = if sync_only { (WILD_ACTIVE_BIT, WILD_EP_SYNC_TAG) } else { (ALL_WILD_BITS, 0) };
          if (ver2 & wild_bit) == 0 {
            0
          } else {
            let ep = self.wildcards.epoch_for(sync_only);
            if fs.snap.cold.clean_ep[usize::from(!sync_only)].load(Ordering::Acquire) != ep {
              return Err(());
            }
            ep | tag
          }
        }
        None => 0,
      };
      if ver2 == ver1 {
        let slot = &tls.slots[evt_tls_idx(self.id, name_hash)];
        slot.bus_and_shard.set((self.id << 6) | (shard_idx as u64));
        slot.version.set(ver1);
        slot.name_hash.set(name_hash);
        slot.wild_ep.set(wild_ep);
        slot.weak.set(Some(fs.weak_lease(tls.lease_shard())));
      }
      return on_hit(&fs.snap).map(Some);
    }
    drop(fs_guard);
    self.try_fast_snap_miss(shard, E::NAME, wild_sync_only, on_hit)
  }
  #[inline(always)]
  pub(super) fn try_fast_snap_tls<E: EventKey, R>(
    &self, tls: &EventTlsState, shard_idx: usize, name_hash: u64, wild_sync_only: Option<bool>, on_hit: impl FnOnce(&Arc<HookSnap>) -> Result<R, ()>,
  ) -> Result<Option<R>, ()> {
    let shard = &self.shards[shard_idx];
    let ver = shard.version.load(Ordering::Acquire);
    if (ver & TRACE_ACTIVE_BIT) != 0 {
      return Err(());
    }
    let slot = &tls.slots[evt_tls_idx(self.id, name_hash)];
    let key = (self.id << 6) | (shard_idx as u64);
    if slot.version.get() == ver && slot.bus_and_shard.get() == key && slot.name_hash.get() == name_hash {
      let wild_ok = match wild_sync_only {
        Some(sync_only) => {
          let (wild_bit, tag) = if sync_only { (WILD_ACTIVE_BIT, WILD_EP_SYNC_TAG) } else { (ALL_WILD_BITS, 0) };
          (ver & wild_bit) == 0 || slot.wild_ep.get() == (self.wildcards.epoch_for(sync_only) | tag)
        }
        None => true,
      };
      if wild_ok {
        let w = slot.weak.take();
        if let Some(lease) = w.as_ref().and_then(Weak::upgrade) {
          slot.weak.set(w);
          if Self::str_eq_fast(lease.0.topic, E::NAME) {
            return on_hit(&lease.0).map(Some);
          }
        } else {
          slot.bus_and_shard.set(0);
        }
      }
    }
    self.try_fast_snap_tls_miss::<E, _>(tls, shard_idx, name_hash, wild_sync_only, on_hit)
  }
  #[inline(always)]
  pub(super) fn fast_entry_eligible<P: 'static>(snap: &HookSnap, shard_ep: &AtomicU64, all_unscoped: bool, target_scope: &[u64], snap_ep: u64, i: usize, payload: &P) -> bool {
    (all_unscoped || scope_tag_matches(snap.cold.scopes[i], target_scope))
      && (TypeId::of::<P>() != TypeId::of::<FiberErrorReport>() || snap.entries[i].allows_payload(payload))
      && (shard_ep.load(Ordering::Relaxed) == snap_ep || Self::check_entry_alive_cold(&snap.entries, i))
  }
  #[inline(always)]
  fn delta_wild_count(&self, idx: usize, bit: u64, add: bool) {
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
}

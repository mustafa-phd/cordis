use super::{
  bus::EventBus,
  types::*,
  wildcard::{WildcardKey, WildcardRegistry},
};
use crate::{
  fiber::WeakDisposable,
  utils::{AbortSubscription, CachePadded, Chain, CoreError, FastBuildHasher, FastMap, IdPath, Key, SingleOrMap, hash_str_const, lock::lock},
};
use arc_swap::{ArcSwap, ArcSwapOption};
use std::{
  any::{Any, TypeId, type_name},
  collections::BTreeMap,
  sync::{
    Arc, LazyLock, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
  time::Duration,
};

pub(super) type DirtyKeys<K> = SingleOrMap<K, ()>;
#[inline(always)]
pub(super) fn payload_needs_auth<P: 'static>() -> bool {
  let tid = TypeId::of::<P>();
  tid == TypeId::of::<FiberErrorReport>() || tid == TypeId::of::<InternalFiberPayload>() || tid == TypeId::of::<InternalReplacePayload>() || tid == TypeId::of::<InternalStatusPayload>()
}
pub(super) const fn is_internal_event_name(name: &str) -> bool {
  let b = name.as_bytes();
  b.len() >= 9 && b[0] == b'i' && b[1] == b'n' && b[2] == b't' && b[3] == b'e' && b[4] == b'r' && b[5] == b'n' && b[6] == b'a' && b[7] == b'l' && b[8] == b'/'
}
#[inline]
pub(super) fn clear_keep_cap<K>(keys: &mut DirtyKeys<K>) {
  if let SingleOrMap::Map(m) = keys { m.clear() } else { *keys = SingleOrMap::Empty }
}
#[inline]
pub(super) fn drain_keys<K>(keys: &mut DirtyKeys<K>, mut f: impl FnMut(K)) {
  match std::mem::replace(keys, SingleOrMap::Empty) {
    SingleOrMap::Empty => {}
    SingleOrMap::Single(k, _) => f(k),
    SingleOrMap::Map(mut m) => (m.drain().for_each(|(k, _)| f(k)), *keys = SingleOrMap::Map(m)).0,
  }
}

pub(super) enum HookSlot {
  Exact(u64, &'static str, i32),
  Wildcard(Box<WildcardKey>, i32),
}

pub(super) enum HookHandler {
  Typed { kind: EventListenerKind, typed: AnyBox, pack: PackFastFn, bail: Option<AnyBox> },
  Wildcard(ArcSwapOption<WildcardFn>),
  AsyncWildcard(ArcSwapOption<AsyncWildcardFn>),
}
impl HookHandler {
  impl_ctx_fwd!(priv:
    kind() -> EventListenerKind => |s| match s { Self::Typed { kind, .. } => *kind, Self::Wildcard(_) => EventListenerKind::Wildcard, Self::AsyncWildcard(_) => EventListenerKind::AsyncWildcard };
    wild_bits() -> u8 => |s| match s { Self::Typed { .. } => 0, Self::Wildcard(_) => 1, Self::AsyncWildcard(_) => 2 };
    is_unit_output(expected: EventListenerKind) -> bool => |s| matches!(s, Self::Typed { kind, bail: None, .. } if *kind == expected);
    downcast[T: 'static](expected: EventListenerKind, bail: bool) -> Option<&T> => |s| match s {
      Self::Typed { kind, bail: Some(b), .. } if bail && *kind == expected => b.downcast_ref::<T>(),
      Self::Typed { kind, typed, .. } if !bail && *kind == expected => typed.downcast_ref::<T>(),
      _ => None,
    };
  );
}

pub(crate) struct HookEntry {
  pub(super) state: AtomicUsize,
  pub(super) chain_key: AtomicU64,
  pub(super) is_root: bool,
  pub(super) global: bool,
  pub(super) once: bool,
  pub(super) capped: bool,
  pub(super) priority: i32,
  pub(super) id: u64,
  pub(super) fiber_id: u64,
  pub(super) slot: HookSlot,
  pub(super) disposable: OnceLock<WeakDisposable>,
  pub(super) abort_sub: OnceLock<Box<Mutex<Option<AbortSubscription>>>>,
  pub(super) scope: Scope,
  pub(super) fiber_path: Option<IdPath>,
  pub(super) fiber_name: Option<Arc<str>>,
  pub(super) label: Option<Arc<str>>,
  pub(super) payload_ty: TypeId,
  pub(super) payload_name: &'static str,
  pub(super) output_name: &'static str,
  pub(super) handler: HookHandler,
}
macro_rules! hook_meta {
  ($s:expr, $ev:expr => $ty:ident { $($extra:tt)* }) => {
    $ty {
      id: $s.id,
      event: $ev.to_owned(),
      label: $s.label.as_deref().map(str::to_owned),
      priority: $s.priority,
      fiber_id: $s.fiber_id,
      fiber_name: $s.fiber_name_str().to_owned(),
      kind: $s.handler.kind(),
      wildcard: $s.handler.wild_bits() != 0,
      $($extra)*
    }
  };
  (ref $s:expr, $ev:expr => $ty:ident) => {
    $ty { id: $s.id, event: $ev, label: $s.label.as_deref(), priority: $s.priority, fiber_id: $s.fiber_id, fiber_name: $s.fiber_name_str(), kind: $s.handler.kind(), wildcard: $s.handler.wild_bits() != 0 }
  };
}
impl HookEntry {
  impl_ctx_fwd!(priv:
    fiber_name_str() -> &str => |s| s.fiber_name.as_deref().unwrap_or("root");
    matches(scope: &Scope) -> bool => |s| s.global || s.scope.hears(scope);
    clone_fiber_path() -> IdPath => |s| s.fiber_path.clone().unwrap_or_else(|| IdPath::from(s.fiber_id));
    is_eligible(scope: Option<&Scope>) -> bool => |s| scope.map_or_else(|| s.is_alive(), |sc| s.check_eligible(sc).is_ok());
    check_eligible(scope: &Scope) -> Result<(), SkipReason> => |s| if !s.matches(scope) { Err(SkipReason::OutOfScope) } else { s.is_alive().then_some(()).ok_or(SkipReason::AlreadyFiredOrDisposed) };
    matches_ancestor(ancestor: &IdPath) -> bool => |s| s.fiber_path.as_ref().map_or_else(|| **ancestor == [s.fiber_id], |p| ancestor.is_ancestor_of(p));
    visible_to(caller_fiber: Option<&IdPath>) -> bool => |s| caller_fiber.is_none_or(|cf| s.matches_ancestor(cf));
    is_alive() -> bool => |s| s.state.load(Ordering::Acquire) != STATE_DEAD;
    to_skipped(event: &str, reason: SkipReason) -> SkippedListener => |s| hook_meta!(s, event => SkippedListener { reason });
    to_trace(event: &str, duration: Duration, stopped_propagation: bool, error: Option<String>) -> ListenerTrace => |s| hook_meta!(s, event => ListenerTrace { duration, stopped_propagation, error });
    to_info(fallback_name: &str, matches_scope: bool) -> ListenerInfo => |s| { let ev = match &s.slot { HookSlot::Wildcard(wk, _) => wk.as_str(), _ => fallback_name }; hook_meta!(s, ev => ListenerInfo { global: s.global, once: s.once, remaining_calls: s.capped.then(|| s.state.load(Ordering::Acquire) & STATE_COUNT_MASK), matches_scope, payload_type: s.payload_name.to_owned(), output_type: s.output_name.to_owned() }) };
  );
  #[inline(always)]
  pub(super) fn allows_payload<P: 'static>(&self, payload: &P) -> bool {
    !payload_needs_auth::<P>() || self.is_root || self.allows_auth_payload(payload)
  }
  #[cold]
  #[inline(never)]
  fn allows_auth_payload(&self, payload: &dyn Any) -> bool {
    let target_path = if let Some(rep) = payload.downcast_ref::<FiberErrorReport>() {
      rep.fiber_path()
    } else if let Some(p) = payload.downcast_ref::<InternalFiberPayload>() {
      p.fiber.ancestor_ids()
    } else if let Some(p) = payload.downcast_ref::<InternalReplacePayload>() {
      p.fiber.ancestor_ids()
    } else if let Some(p) = payload.downcast_ref::<InternalStatusPayload>() {
      p.fiber.ancestor_ids()
    } else {
      return true;
    };
    self.fiber_path.as_ref().is_some_and(|p| p.is_ancestor_of(target_path))
  }
  #[inline(always)]
  pub(super) fn check_eligible_for<P: 'static>(&self, scope: &Scope, payload: &P) -> Result<(), SkipReason> {
    if !self.matches(scope) || !self.allows_payload(payload) { Err(SkipReason::OutOfScope) } else { self.is_alive().then_some(()).ok_or(SkipReason::AlreadyFiredOrDisposed) }
  }
  #[inline]
  pub(super) fn teardown(&self, dispose_effect: bool) {
    _ = self.abort_sub.get().map(|slot| lock(slot).take());
    match &self.handler {
      HookHandler::Wildcard(x) => x.store(None),
      HookHandler::AsyncWildcard(x) => x.store(None),
      HookHandler::Typed { .. } => {}
    }
    if dispose_effect && let Some(disp) = self.disposable.get() {
      disp.dispose_sync();
    }
  }
  pub(super) fn to_listener_event<'a>(&'a self, event: &'a str) -> ListenerEvent<'a> {
    hook_meta!(ref self, event => ListenerEvent)
  }
  #[inline]
  pub(super) fn claim_capped(self: &Arc<Self>, bus: &EventBus, once_list: &mut Vec<Arc<HookEntry>>) -> Result<(), SkipReason> {
    if self.capped {
      let Ok(prev) = self.state.try_update(Ordering::AcqRel, Ordering::Acquire, |s| {
        let n = s & STATE_COUNT_MASK;
        (n != 0).then(|| if n == 1 { STATE_DEAD } else { (s & !STATE_COUNT_MASK) | (n - 1) })
      }) else {
        return Err(SkipReason::AlreadyFiredOrDisposed);
      };
      if (prev & STATE_COUNT_MASK) == 1 {
        if (prev & STATE_LIVE_BIT) != 0 {
          bus.delta_live(self, false);
        }
        once_list.push(Arc::clone(self));
      }
    }
    Ok(())
  }
  pub(super) fn claim_traced<P: 'static>(self: &Arc<Self>, bus: &EventBus, once_list: &mut Vec<Arc<HookEntry>>, scope: &Scope, payload: &P) -> Result<(), SkipReason> {
    self.check_eligible_for(scope, payload)?;
    self.claim_capped(bus, once_list)
  }
}

fn pack_slice_with<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>], get: impl Fn(&Arc<HookEntry>) -> Option<T>) -> Option<AnyBox> {
  match entries {
    [h] => get(h).map(|f| Box::new(FastSlice::One(f)) as AnyBox),
    [h0, h1] => get(h0).zip(get(h1)).map(|(f0, f1)| Box::new(FastSlice::Two([f0, f1])) as AnyBox),
    _ => entries.iter().map(get).collect::<Option<Arc<[_]>>>().map(|b| Box::new(FastSlice::Many(b)) as AnyBox),
  }
}
pub(super) fn pack_fast_slice<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>]) -> Option<AnyBox> {
  pack_slice_with(entries, |h| if let HookHandler::Typed { typed, .. } = &h.handler { typed.downcast_ref::<T>().cloned() } else { None })
}
fn pack_fast_bail<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>], expected: EventListenerKind) -> Option<AnyBox> {
  pack_slice_with(entries, |h| h.handler.downcast::<T>(expected, true).cloned())
}
pub(super) fn mismatch_err<E: EventKey>(h: &HookEntry, expected: EventListenerKind, role: &str) -> CoreError {
  let a = h.handler.kind();
  if a != expected {
    let ks = ["sync", "async", "cascade", "mut-sync", "mut-async", "wildcard", "async-wildcard"][a as usize];
    CoreError::custom(format!("event \"{}\" has incompatible {ks} listener", E::NAME))
  } else if h.payload_ty != TypeId::of::<E::Payload>() {
    CoreError::custom(format!("event \"{}\" payload type mismatch: expected {}", E::NAME, h.payload_name))
  } else {
    CoreError::custom(format!("event \"{}\" {role} type mismatch: expected {} (got {})", E::NAME, type_name::<E::Output>(), h.output_name))
  }
}
fn merge_by_priority_filtered(exact: &[Arc<HookEntry>], wild: &[Arc<HookEntry>], sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
  if sync_only && !wild.iter().any(|h| (h.handler.wild_bits() & 1) != 0) {
    return None;
  }
  let (mut merged, mut i, mut j) = (Vec::with_capacity(exact.len() + wild.len()), 0, 0);
  while j < wild.len() {
    if sync_only && (wild[j].handler.wild_bits() & 1) == 0 {
      j += 1;
      continue;
    }
    while i < exact.len() && exact[i].priority <= wild[j].priority {
      merged.push(Arc::clone(&exact[i]));
      i += 1;
    }
    merged.push(Arc::clone(&wild[j]));
    j += 1;
  }
  merged.extend(exact[i..].iter().cloned());
  Some(Arc::from(merged))
}

#[derive(Default)]
pub(super) enum TopicBuckets {
  #[default]
  Empty,
  One(i32, Arc<HookEntry>),
  OnePrio(i32, Chain<Arc<HookEntry>>),
  Multi(usize, BTreeMap<i32, Chain<Arc<HookEntry>>>),
}
impl TopicBuckets {
  impl_ctx_fwd!(priv:
    len() -> usize => |s| match s { Self::Empty => 0, Self::One(..) => 1, Self::OnePrio(_, c) => c.len(), Self::Multi(n, _) => *n };
    is_empty() -> bool => |s| matches!(s, Self::Empty);
  );
  pub(super) fn flatten(&self) -> Arc<[Arc<HookEntry>]> {
    match self {
      Self::Empty => Arc::clone(&EMPTY_HOOK_SLICE),
      Self::One(_, e) => Arc::from([Arc::clone(e)]),
      Self::OnePrio(_, c) => {
        let mut v = Vec::with_capacity(c.len());
        v.extend(c.iter().map(|(_, e)| Arc::clone(e)));
        Arc::from(v)
      }
      Self::Multi(n, m) => {
        let mut v = Vec::with_capacity(*n);
        m.values().for_each(|c| v.extend(c.iter().map(|(_, e)| Arc::clone(e))));
        Arc::from(v)
      }
    }
  }
  #[inline]
  fn push_chain(c: &mut Chain<Arc<HookEntry>>, entry: Arc<HookEntry>, prepend: bool) {
    let key = if prepend { c.push_front(entry) } else { c.push_back(entry) };
    if let Some(e) = c.get(key) {
      e.chain_key.store(u64::from(key), Ordering::Release);
    }
  }
  pub(super) fn insert(&mut self, priority: i32, entry: Arc<HookEntry>, prepend: bool) {
    match self {
      Self::Empty => *self = Self::One(priority, entry),
      Self::One(p0, _) if *p0 == priority => {
        if let Self::One(p0, e0) = std::mem::take(self) {
          let mut c = Chain::default();
          Self::push_chain(&mut c, e0, false);
          Self::push_chain(&mut c, entry, prepend);
          *self = Self::OnePrio(p0, c);
        }
      }
      Self::One(..) => {
        if let Self::One(p0, e0) = std::mem::take(self) {
          let mut m = BTreeMap::<i32, Chain<Arc<HookEntry>>>::new();
          Self::push_chain(m.entry(p0).or_default(), e0, false);
          Self::push_chain(m.entry(priority).or_default(), entry, prepend);
          *self = Self::Multi(2, m);
        }
      }
      Self::OnePrio(p0, c) if *p0 == priority => Self::push_chain(c, entry, prepend),
      Self::OnePrio(..) => {
        if let Self::OnePrio(p0, c0) = std::mem::take(self) {
          let n = c0.len();
          let mut m = BTreeMap::<i32, Chain<Arc<HookEntry>>>::new();
          m.insert(p0, c0);
          Self::push_chain(m.entry(priority).or_default(), entry, prepend);
          *self = Self::Multi(n + 1, m);
        }
      }
      Self::Multi(n, m) => {
        Self::push_chain(m.entry(priority).or_default(), entry, prepend);
        *n += 1;
      }
    }
  }
  #[inline]
  fn take_one(&mut self) -> Option<Arc<HookEntry>> {
    match std::mem::take(self) {
      Self::One(_, e) => Some(e),
      _ => None,
    }
  }
  pub(super) fn remove(&mut self, priority: i32, entry: &HookEntry) -> Option<Arc<HookEntry>> {
    match self {
      Self::One(p, e) if *p == priority && std::ptr::eq(e.as_ref(), entry) => self.take_one(),
      Self::OnePrio(p, c) if *p == priority => {
        let key = Key::try_from(entry.chain_key.swap(u64::MAX, Ordering::AcqRel)).ok()?;
        let r = c.remove(key)?;
        c.is_empty().then(|| *self = Self::Empty);
        Some(r)
      }
      Self::Multi(n, m) => {
        let key = Key::try_from(entry.chain_key.swap(u64::MAX, Ordering::AcqRel)).ok()?;
        let c = m.get_mut(&priority)?;
        let r = c.remove(key)?;
        (*n = n.saturating_sub(1), c.is_empty().then(|| m.remove(&priority)), (*n == 0).then(|| *self = Self::Empty), Some(r)).3
      }
      _ => None,
    }
  }
  fn drain_chain_where(c: &mut Chain<Arc<HookEntry>>, pred: &mut impl FnMut(&HookEntry) -> bool, out: &mut Vec<Arc<HookEntry>>) -> usize {
    let keys: Vec<_> = c.iter().filter(|(_, e)| pred(e)).map(|(k, _)| k).collect();
    let mut removed = 0usize;
    for k in keys {
      if let Some(e) = c.remove(k) {
        e.chain_key.store(u64::MAX, Ordering::Release);
        out.push(e);
        removed += 1;
      }
    }
    removed
  }
  pub(super) fn remove_where(&mut self, mut pred: impl FnMut(&HookEntry) -> bool, out: &mut Vec<Arc<HookEntry>>) -> bool {
    let before = out.len();
    match self {
      Self::One(_, e) if pred(e) => {
        if let Some(e) = self.take_one() {
          out.push(e);
        }
      }
      Self::OnePrio(_, c) => {
        Self::drain_chain_where(c, &mut pred, out);
        c.is_empty().then(|| *self = Self::Empty);
      }
      Self::Multi(n, m) => {
        m.retain(|_, c| {
          *n = n.saturating_sub(Self::drain_chain_where(c, &mut pred, out));
          !c.is_empty()
        });
        (*n == 0).then(|| *self = Self::Empty);
      }
      _ => {}
    }
    out.len() > before
  }
}
pub(super) type TopicBucket = (u64, TopicBuckets);

pub(super) fn pack_scope_tags(entries: &[Arc<HookEntry>]) -> (bool, Box<[ScopeTag]>) {
  let all_unscoped = entries.iter().all(|h| h.global || h.scope.0.is_empty());
  let scopes: Box<[ScopeTag]> =
    if all_unscoped { Box::from([]) } else { entries.iter().map(|h| if h.global || h.scope.0.is_empty() { (0, 0) } else { (h.scope.0.len() as u32, *h.scope.0.last().unwrap_or(&0)) }).collect() };
  (all_unscoped, scopes)
}

pub(super) enum MergedSyncStep<P> {
  Exact(TypedSyncEmit<P>),
  Wild(Arc<WildcardFn>),
}
pub(super) struct MergedSyncFast<P> {
  pub(super) steps: Box<[MergedSyncStep<P>]>,
  pub(super) scopes: Box<[ScopeTag]>,
  pub(super) all_unscoped: bool,
}
pub(super) struct WildModeCache {
  ep: u64,
  pub(super) entries: Arc<[Arc<HookEntry>]>,
  seen: AtomicBool,
  fast: OnceLock<AnyBox>,
}
impl WildModeCache {
  #[inline]
  pub(super) fn sync_fast_for<P: Send + Sync + 'static>(&self) -> Option<&MergedSyncFast<P>> {
    if !self.seen.load(Ordering::Relaxed) {
      self.seen.store(true, Ordering::Relaxed);
      return None;
    }
    let boxed = self.fast.get_or_init(|| {
      let entries = &self.entries;
      let packed: Option<MergedSyncFast<P>> = (!entries.is_empty() && !entries.iter().any(|h| h.capped))
        .then(|| {
          let steps: Box<[MergedSyncStep<P>]> = entries
            .iter()
            .map(|h| match &h.handler {
              HookHandler::Wildcard(slot) => slot.load_full().map(MergedSyncStep::Wild),
              HookHandler::Typed { kind: EventListenerKind::Sync, typed, .. } if h.payload_ty == TypeId::of::<P>() => typed.downcast_ref::<TypedSyncEmit<P>>().cloned().map(MergedSyncStep::Exact),
              _ => None,
            })
            .collect::<Option<Box<[_]>>>()?;
          let (all_unscoped, scopes) = pack_scope_tags(entries);
          Some(MergedSyncFast { steps, scopes, all_unscoped })
        })
        .flatten();
      Box::new(packed) as AnyBox
    });
    boxed.downcast_ref::<Option<MergedSyncFast<P>>>()?.as_ref()
  }
}

struct HookSnapCold {
  scopes: Box<[ScopeTag]>,
  clean_ep: [AtomicU64; 2],
  all_unit_output: bool,
  wild_cache: [ArcSwapOption<WildModeCache>; 2],
  output_fast: OnceLock<AnyBox>,
}

pub(super) struct HookSnap {
  pub(super) topic: &'static str,
  pub(super) dispose_epoch: u64,
  pub(super) fast: Option<AnyBox>,
  pub(super) entries: Arc<[Arc<HookEntry>]>,
  cold: Box<HookSnapCold>,
}
const _: () = assert!(size_of::<HookSnap>() <= 64);

impl HookSnap {
  impl_ctx_fwd!(priv_inline:
    all_unscoped() -> bool => |s| (s.dispose_epoch & UNSCOPED_BIT) != 0;
    dispose_epoch() -> u64 => |s| s.dispose_epoch & DISPOSE_EPOCH_MASK;
    scopes() -> &[ScopeTag] => |s| &s.cold.scopes;
    all_unit_output() -> bool => |s| s.cold.all_unit_output;
    clean_ep(sync_only: bool) -> u64 => |s| s.cold.clean_ep[usize::from(!sync_only)].load(Ordering::Acquire);
    clear_wild_cache() -> () => |s| { _ = s.cold.wild_cache[0].swap(None); _ = s.cold.wild_cache[1].swap(None); };
  );
  impl_ctx_fwd!(priv:
    load_wild_merged(name: &str, wildcards: &WildcardRegistry, sync_only: bool, wild_mask: &AtomicU64, shard_idx: usize) -> Option<Arc<[Arc<HookEntry>]>> => |s| s.with_wild_cache(name, wildcards, sync_only, wild_mask, shard_idx, |wc| wc.map(|w| Arc::clone(&w.entries)));
  );
  #[inline(always)]
  pub(super) fn output_fast<T: Clone + Send + Sync + 'static>(&self, expected: EventListenerKind) -> Option<&FastSlice<T>> {
    self.fast.as_ref()?;
    if let Some(cached) = self.cold.output_fast.get() {
      return cached.downcast_ref::<FastSlice<T>>();
    }
    let packed = pack_fast_bail::<T>(&self.entries, expected)?;
    let _ = self.cold.output_fast.set(packed);
    self.cold.output_fast.get()?.downcast_ref::<FastSlice<T>>()
  }
  #[inline(always)]
  fn with_wild_cache<R>(&self, name: &str, wildcards: &WildcardRegistry, sync_only: bool, wild_mask: &AtomicU64, shard_idx: usize, f: impl FnOnce(Option<&WildModeCache>) -> R) -> R {
    let (mode, ep) = (usize::from(!sync_only), wildcards.epoch_for(sync_only));
    if self.cold.clean_ep[mode].load(Ordering::Acquire) == ep {
      return f(None);
    }
    let wc_guard = self.cold.wild_cache[mode].load();
    if let Some(wc) = wc_guard.as_deref()
      && wc.ep == ep
    {
      return f(Some(wc));
    }
    drop(wc_guard);
    let cached = self.compute_and_cache_wild_merged_snap(name, wildcards, sync_only, ep, wild_mask, shard_idx);
    f(cached.as_deref())
  }
  #[inline]
  pub(super) fn with_wild_merged_sync<R>(&self, name: &str, wildcards: &WildcardRegistry, wild_mask: &AtomicU64, shard_idx: usize, f: impl FnOnce(Option<&WildModeCache>) -> R) -> R {
    self.with_wild_cache(name, wildcards, true, wild_mask, shard_idx, f)
  }
  #[cold]
  #[inline(never)]
  fn compute_and_cache_wild_merged_snap(&self, name: &str, wildcards: &WildcardRegistry, sync_only: bool, ep: u64, wild_mask: &AtomicU64, shard_idx: usize) -> Option<Arc<WildModeCache>> {
    let mode = usize::from(!sync_only);
    let Some(merged) = wildcards.matching_entries(name).and_then(|matched| merge_by_priority_filtered(&self.entries, &matched, sync_only)) else {
      if wildcards.epoch_for(sync_only) == ep {
        self.cold.clean_ep[mode].store(ep, Ordering::Release);
      }
      return None;
    };
    let next = Arc::new(WildModeCache { ep, entries: merged, seen: AtomicBool::new(false), fast: OnceLock::new() });
    if wildcards.epoch_for(sync_only) == ep {
      self.cold.wild_cache[mode].store(Some(Arc::clone(&next)));
      wild_mask.fetch_or(1u64 << shard_idx, Ordering::SeqCst);
      if wildcards.epoch_for(sync_only) != ep {
        self.cold.wild_cache[mode].store(None);
      }
    }
    Some(next)
  }
}

static EMPTY_HOOK_SLICE: LazyLock<Arc<[Arc<HookEntry>]>> = LazyLock::new(|| Arc::from([]));

fn build_hook_snap(topic: &'static str, by_prio: &TopicBuckets, shard_dispose_epoch: &AtomicU64) -> HookSnap {
  let (disp_ep, v) = (shard_dispose_epoch.load(Ordering::Acquire) & DISPOSE_EPOCH_MASK, by_prio.flatten());
  let (ep, has_capped) = (if v.iter().all(|h| h.is_alive()) { disp_ep } else { DISPOSE_EPOCH_MASK }, v.iter().any(|h| h.capped));
  let (all_unscoped, scopes) = pack_scope_tags(&v);
  let fast = (!v.is_empty() && !has_capped)
    .then(|| match &v[0].handler {
      HookHandler::Typed { pack, kind, .. } if v.iter().all(|h| h.payload_ty == v[0].payload_ty && h.handler.kind() == *kind) => pack(&v),
      _ => None,
    })
    .flatten();
  let all_unit_output = v.iter().all(|h| matches!(h.handler, HookHandler::Typed { bail: None, .. }));
  let cold =
    Box::new(HookSnapCold { scopes, clean_ep: [AtomicU64::new(0), AtomicU64::new(0)], all_unit_output, wild_cache: [ArcSwapOption::empty(), ArcSwapOption::empty()], output_fast: OnceLock::new() });
  HookSnap { topic, dispose_epoch: ep | if all_unscoped { UNSCOPED_BIT } else { 0 }, fast, entries: v, cold }
}

struct TopicSlot {
  dirty: AtomicBool,
  snap: ArcSwapOption<HookSnap>,
}

#[derive(Clone)]
enum ShardSnap {
  Empty,
  Dirty,
  Single(Arc<HookSnap>),
  Map(Box<FastMap<&'static str, Arc<TopicSlot>>>),
}
static EMPTY_SHARD_SNAP: LazyLock<Arc<ShardSnap>> = LazyLock::new(|| Arc::new(ShardSnap::Empty));
static DIRTY_SHARD_SNAP: LazyLock<Arc<ShardSnap>> = LazyLock::new(|| Arc::new(ShardSnap::Dirty));

struct ExactBucket {
  topic: &'static str,
  warn_gen: u64,
  in_snap: bool,
  buckets: TopicBuckets,
  slot: Option<Arc<TopicSlot>>,
}
type FastSnapEntry = (u64, Arc<HookSnap>);
pub(super) struct FastTable(Box<[Option<FastSnapEntry>]>);
impl FastTable {
  fn build(entries: Vec<(u64, Arc<HookSnap>)>) -> Option<Arc<Self>> {
    let cap = entries.len().checked_mul(2)?.next_power_of_two().max(4);
    let mask = cap - 1;
    let mut slots: Vec<Option<FastSnapEntry>> = (0..cap).map(|_| None).collect();
    for (h, snap) in entries {
      let mut idx = ((h >> 6) as usize) & mask;
      while slots[idx].is_some() {
        idx = (idx + 1) & mask;
      }
      slots[idx] = Some((h, snap));
    }
    Some(Arc::new(Self(slots.into_boxed_slice())))
  }
  #[inline(always)]
  pub(super) fn lookup_snap(&self, name_hash: u64, name: &str) -> Option<&Arc<HookSnap>> {
    let mask = self.0.len() - 1;
    let mut idx = ((name_hash >> 6) as usize) & mask;
    loop {
      match &self.0[idx] {
        Some((h, snap)) if *h == name_hash && EventBus::str_eq_fast(snap.topic, name) => return Some(snap),
        Some(_) => idx = (idx + 1) & mask,
        None => return None,
      }
    }
  }
}

#[derive(Default)]
struct ShardDrops(Vec<Arc<HookSnap>>, Vec<Arc<ShardSnap>>, Vec<Arc<FastTable>>);
struct BucketRemoveCtx<'a> {
  pending_keys: &'a mut DirtyKeys<&'static str>,
  has_snap: &'a mut bool,
  drops: &'a mut ShardDrops,
  rem: &'a mut Vec<&'static str>,
}
struct ShardState {
  buckets: SingleOrMap<&'static str, ExactBucket>,
  pending_keys: DirtyKeys<&'static str>,
  has_snap: bool,
}

pub(super) fn bump_even_version(atom: &AtomicU64, mask: u64, flag_mask: u64) {
  _ = atom.try_update(Ordering::Release, Ordering::Relaxed, |v| {
    let next = (v & mask).wrapping_add(2) & (mask & !1);
    Some((v & flag_mask) | if next == 0 { 2 } else { next })
  });
}
fn bump_shard_version(atom: &AtomicU64, set_nonempty: Option<bool>, set_has_snap: Option<bool>) {
  _ = atom.try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
    let next = (v & VERSION_MASK).wrapping_add(2) & VERSION_MASK;
    let mut flags = v & (ALL_FLAG_BITS | SHARD_NONEMPTY_BIT | SHARD_HAS_SNAP_BIT);
    if let Some(ne) = set_nonempty {
      if ne {
        flags |= SHARD_NONEMPTY_BIT;
      } else {
        flags &= !SHARD_NONEMPTY_BIT;
      }
    }
    if let Some(hs) = set_has_snap {
      if hs {
        flags |= SHARD_HAS_SNAP_BIT;
      } else {
        flags &= !SHARD_HAS_SNAP_BIT;
      }
    }
    Some(flags | if next == 0 { 2 } else { next })
  });
}

#[repr(align(64))]
#[repr(C)]
pub(super) struct EventShard {
  fast_single: ArcSwapOption<HookSnap>,
  pub(super) version: AtomicU64,
  pub(super) dispose_epoch: AtomicU64,
  fast_table: ArcSwapOption<FastTable>,
  pub(super) live_hooks: CachePadded<AtomicUsize>,
  snap: CachePadded<ArcSwap<ShardSnap>>,
  pub(super) pending_inserts: CachePadded<AtomicBool>,
  state: CachePadded<Mutex<ShardState>>,
}
impl EventShard {
  pub(super) fn new() -> Self {
    Self {
      fast_single: ArcSwapOption::empty(),
      version: AtomicU64::new(0),
      dispose_epoch: AtomicU64::new(0),
      fast_table: ArcSwapOption::empty(),
      live_hooks: CachePadded(AtomicUsize::new(0)),
      snap: CachePadded(ArcSwap::new(Arc::clone(&EMPTY_SHARD_SNAP))),
      pending_inserts: CachePadded(AtomicBool::new(false)),
      state: CachePadded(Mutex::new(ShardState { buckets: SingleOrMap::Empty, pending_keys: DirtyKeys::default(), has_snap: false })),
    }
  }
  #[inline(always)]
  pub(super) fn load_fast_single(&self) -> arc_swap::Guard<Option<Arc<HookSnap>>> {
    self.fast_single.load()
  }
  #[inline(always)]
  pub(super) fn load_fast_table(&self) -> arc_swap::Guard<Option<Arc<FastTable>>> {
    self.fast_table.load()
  }
  pub(super) fn clear_wild_caches(&self) {
    match &**self.snap.load() {
      ShardSnap::Single(s) => s.clear_wild_cache(),
      ShardSnap::Map(m) => {
        for slot in m.values() {
          if let Some(s) = slot.snap.load().as_ref() {
            s.clear_wild_cache();
          }
        }
      }
      ShardSnap::Empty | ShardSnap::Dirty => {}
    }
  }
  #[inline]
  pub(super) fn lookup_clean_snap(&self, name: &str) -> Result<Option<Arc<HookSnap>>, ()> {
    let guard = self.snap.load();
    match &**guard {
      ShardSnap::Single(single) if EventBus::str_eq_fast(single.topic, name) => {
        if self.pending_inserts.load(Ordering::Acquire) {
          return Err(());
        }
        Ok(Some(Arc::clone(single)))
      }
      ShardSnap::Map(map) => match map.get(name) {
        Some(slot) if !slot.dirty.load(Ordering::Acquire) => slot.snap.load_full().map(Some).ok_or(()),
        Some(_) => Err(()),
        None => Ok(None),
      },
      ShardSnap::Dirty => Err(()),
      ShardSnap::Empty | ShardSnap::Single(..) => Ok(None),
    }
  }
  fn rebuild_topic_slot(&self, st: &ShardState, name: &str, slot: &TopicSlot) -> (Option<Arc<HookSnap>>, Option<Arc<HookSnap>>) {
    let next = match st.buckets.get(name) {
      Some(b) if b.slot.as_deref().is_some_and(|s| std::ptr::eq(s, slot)) && !b.buckets.is_empty() => {
        if (self.version.load(Ordering::Relaxed) & SHARD_HAS_SNAP_BIT) == 0 {
          self.version.fetch_or(SHARD_HAS_SNAP_BIT, Ordering::SeqCst);
        }
        Some(Arc::new(build_hook_snap(b.topic, &b.buckets, &self.dispose_epoch)))
      }
      _ => None,
    };
    let old = slot.snap.swap(next.clone());
    slot.dirty.store(false, Ordering::Release);
    (next, old)
  }
  fn clear_fast(&self) -> (Option<Arc<HookSnap>>, Option<Arc<FastTable>>) {
    (self.fast_single.swap(None), self.fast_table.swap(None))
  }
  fn publish_fast_single(&self, single: Option<Arc<HookSnap>>) -> (Option<Arc<HookSnap>>, Option<Arc<FastTable>>) {
    let old_tbl = self.fast_table.swap(None);
    let old_s = match single.filter(|s| s.fast.is_some()) {
      Some(s) if (self.version.load(Ordering::SeqCst) & TRACE_ACTIVE_BIT) == 0 => {
        let old = self.fast_single.swap(Some(s));
        if (self.version.load(Ordering::SeqCst) & TRACE_ACTIVE_BIT) != 0 {
          drop(self.fast_single.swap(None));
        }
        old
      }
      _ => self.fast_single.swap(None),
    };
    (old_s, old_tbl)
  }
  fn publish_fast_table(&self, table: Option<Arc<FastTable>>) -> (Option<Arc<HookSnap>>, Option<Arc<FastTable>>) {
    let old_s = self.fast_single.swap(None);
    let old_tbl = match table {
      Some(tbl) if (self.version.load(Ordering::SeqCst) & TRACE_ACTIVE_BIT) == 0 => {
        let old = self.fast_table.swap(Some(tbl));
        if (self.version.load(Ordering::SeqCst) & TRACE_ACTIVE_BIT) != 0 {
          drop(self.fast_table.swap(None));
        }
        old
      }
      _ => self.fast_table.swap(None),
    };
    (old_s, old_tbl)
  }
  #[cold]
  #[inline(never)]
  pub(super) fn repopulate_fast_snap(&self) {
    let (old_fast, old_hooks) = {
      let st = lock(&self.state);
      if self.fast_single.load().is_some() || self.fast_table.load().is_some() || self.pending_inserts.load(Ordering::Acquire) || (self.version.load(Ordering::Acquire) & TRACE_ACTIVE_BIT) != 0 {
        return;
      }
      let cur = self.snap.load();
      match &**cur {
        ShardSnap::Single(s) if s.fast.is_some() => (self.publish_fast_single(Some(Arc::clone(s))), Vec::new()),
        ShardSnap::Map(m) if !m.is_empty() => {
          let mut items = Vec::with_capacity(m.len());
          let mut old_hooks = Vec::new();
          for (&k, slot) in m.iter() {
            let h = if slot.dirty.load(Ordering::Acquire) {
              let (next, old) = self.rebuild_topic_slot(&st, k, slot);
              old_hooks.extend(old);
              next
            } else {
              slot.snap.load_full()
            };
            if let Some(h) = h.filter(|h| !h.entries.is_empty()) {
              items.push((hash_str_const(k), h));
            }
          }
          let fast = if items.is_empty() { None } else { FastTable::build(items) };
          (self.publish_fast_table(fast), old_hooks)
        }
        _ => ((None, None), Vec::new()),
      }
    };
    drop((old_fast, old_hooks));
  }
  impl_ctx_fwd!(priv:
    bump_version() -> () => |s| bump_shard_version(&s.version, None, None);
    set_version_bit(bit: u64, active: bool) -> () => |s| if active { s.version.fetch_or(bit, Ordering::SeqCst); if bit == TRACE_ACTIVE_BIT { drop(s.clear_fast()); } } else { s.version.fetch_and(!bit, Ordering::SeqCst); };
  );
  #[cold]
  #[inline(never)]
  fn flush_pending(&self) -> Arc<ShardSnap> {
    let (out, old, old_fast) = {
      let mut st = lock(&self.state);
      if !self.pending_inserts.load(Ordering::Acquire) {
        return self.snap.load_full();
      }
      let ShardState { buckets, pending_keys, has_snap } = &mut *st;
      let mut pending = Vec::new();
      drain_keys(pending_keys, |t| {
        if buckets.get(t).is_some_and(|b| !b.in_snap && !b.buckets.is_empty()) {
          pending.push(t);
        }
      });
      let (out, old, old_fast) = if !pending.is_empty() {
        let cur = self.snap.load_full();
        let (next, next_fast) = match &*cur {
          ShardSnap::Empty | ShardSnap::Dirty | ShardSnap::Single(..) if pending.len() == 1 && buckets.len() == 1 => {
            if let Some(b) = buckets.get_mut(pending[0]) {
              if (self.version.load(Ordering::Relaxed) & SHARD_HAS_SNAP_BIT) == 0 {
                self.version.fetch_or(SHARD_HAS_SNAP_BIT, Ordering::SeqCst);
              }
              let single = Arc::new(build_hook_snap(pending[0], &b.buckets, &self.dispose_epoch));
              (b.in_snap = true, b.slot = None, (Arc::new(ShardSnap::Single(Arc::clone(&single))), Some(single))).2
            } else {
              (Arc::clone(&EMPTY_SHARD_SNAP), None)
            }
          }
          _ => {
            let mut map = match &*cur {
              ShardSnap::Empty | ShardSnap::Dirty => FastMap::with_capacity_and_hasher(pending.len().max(4), FastBuildHasher::default()),
              ShardSnap::Single(s0) => {
                let mut m = FastMap::with_capacity_and_hasher((1 + pending.len()).max(4), FastBuildHasher::default());
                if let Some(b0) = buckets.get_mut(s0.topic) {
                  let slot0 = Arc::new(TopicSlot { dirty: AtomicBool::new(!b0.in_snap), snap: ArcSwapOption::from(Some(Arc::clone(s0))) });
                  b0.slot = Some(Arc::clone(&slot0));
                  m.insert(s0.topic, slot0);
                }
                m
              }
              ShardSnap::Map(m) => (**m).clone(),
            };
            for topic in pending {
              if let Some(b) = buckets.get_mut(topic)
                && !b.in_snap
                && !b.buckets.is_empty()
              {
                let slot = Arc::clone(b.slot.get_or_insert_with(|| Arc::new(TopicSlot { dirty: AtomicBool::new(true), snap: ArcSwapOption::empty() })));
                map.insert(topic, slot);
                b.in_snap = true;
              }
            }
            (Arc::new(ShardSnap::Map(Box::new(map))), None)
          }
        };
        let (out, old, old_fast) = (Arc::clone(&next), self.snap.swap(next), self.publish_fast_single(next_fast));
        *has_snap = true;
        bump_shard_version(&self.version, None, Some(true));
        (out, Some(old), old_fast)
      } else {
        (self.snap.load_full(), None, (None, None))
      };
      self.pending_inserts.store(false, Ordering::Release);
      (out, old, old_fast)
    };
    drop((old, old_fast));
    out
  }
  #[cold]
  #[inline(never)]
  fn flush_topic(&self, name: &str, slot: &TopicSlot) -> Option<Arc<HookSnap>> {
    let (out, old_hook) = {
      let st = lock(&self.state);
      if !slot.dirty.load(Ordering::Acquire)
        && let Some(cur) = slot.snap.load_full()
      {
        return (!cur.entries.is_empty()).then_some(cur);
      }
      let (out, old_hook) = self.rebuild_topic_slot(&st, name, slot);
      (out, old_hook)
    };
    (drop(old_hook), out).1
  }
  #[inline]
  fn load_clean_snap(&self) -> Arc<ShardSnap> {
    let snap = if self.pending_inserts.load(Ordering::Acquire) { self.flush_pending() } else { self.snap.load_full() };
    if matches!(&*snap, ShardSnap::Dirty) { self.flush_pending() } else { snap }
  }
  #[inline]
  fn load_slot(&self, name: &str, slot: &TopicSlot) -> Option<Arc<HookSnap>> {
    if slot.dirty.load(Ordering::Acquire) {
      return self.flush_topic(name, slot);
    }
    slot.snap.load_full().map_or_else(|| self.flush_topic(name, slot), |h| (!h.entries.is_empty()).then_some(h))
  }
  #[inline]
  pub(super) fn load_topic_snap(&self, name: &str) -> Option<Arc<HookSnap>> {
    let snap = self.load_clean_snap();
    let slot = match &*snap {
      ShardSnap::Single(s) if EventBus::str_eq_fast(s.topic, name) => return (!s.entries.is_empty()).then(|| Arc::clone(s)),
      ShardSnap::Map(m) => m.get(name).cloned()?,
      _ => return None,
    };
    self.load_slot(name, &slot)
  }
  pub(super) fn visit_topics(&self, mut f: impl FnMut(&str, &[Arc<HookEntry>]) -> bool) -> bool {
    if (self.version.load(Ordering::Acquire) & SHARD_NONEMPTY_BIT) == 0 {
      return false;
    }
    match &*self.load_clean_snap() {
      ShardSnap::Empty | ShardSnap::Dirty => false,
      ShardSnap::Single(s) => !s.entries.is_empty() && f(s.topic, &s.entries),
      ShardSnap::Map(m) => m.iter().any(|(&k, slot)| self.load_slot(k, slot).is_some_and(|h| f(k, &h.entries))),
    }
  }
  pub(super) fn insert(&self, name: &'static str, priority: i32, entry: Arc<HookEntry>, prepend: bool, max_guard: Option<(usize, u64)>) -> Option<usize> {
    let (warn, old_fast) = {
      let mut st = lock(&self.state);
      if !entry.is_alive() {
        return None;
      }
      if let Some(b) = st.buckets.get_mut(name) {
        b.buckets.insert(priority, entry, prepend);
        let warn = max_guard.and_then(|(max, gen_id)| {
          let n = b.buckets.len();
          (n > max && b.warn_gen != gen_id).then(|| (b.warn_gen = gen_id, n).1)
        });
        let old = if let Some(slot) = &b.slot {
          slot.dirty.store(true, Ordering::Release);
          let old_fast = self.clear_fast();
          (self.bump_version(), old_fast).1
        } else if b.in_snap {
          b.in_snap = false;
          _ = st.pending_keys.insert(name, ());
          self.pending_inserts.store(true, Ordering::Release);
          let old_fast = self.clear_fast();
          (self.bump_version(), old_fast).1
        } else {
          (None, None)
        };
        (warn, old)
      } else {
        let mut buckets = TopicBuckets::Empty;
        buckets.insert(priority, entry, prepend);
        st.buckets.insert(name, ExactBucket { topic: name, warn_gen: 0, in_snap: false, buckets, slot: None });
        _ = st.pending_keys.insert(name, ());
        self.pending_inserts.store(true, Ordering::Release);
        let old_fast = if st.buckets.len() == 1 {
          bump_shard_version(&self.version, Some(true), None);
          (None, None)
        } else {
          self.clear_fast()
        };
        (None, old_fast)
      }
    };
    drop(old_fast);
    warn
  }
  fn after_bucket_remove(&self, name: &'static str, b: &mut ExactBucket, ctx: &mut BucketRemoveCtx<'_>, already_bumped: bool) -> bool {
    let empty = b.buckets.is_empty();
    let live_snap = b.slot.is_some() || b.in_snap || *ctx.has_snap;
    if live_snap && !already_bumped {
      self.dispose_epoch.fetch_add(1, Ordering::AcqRel);
    }
    if let Some(slot) = &b.slot {
      let (os, ot) = self.clear_fast();
      ctx.drops.0.extend(os);
      ctx.drops.2.extend(ot);
      if empty {
        ctx.drops.0.extend(slot.snap.swap(None));
        slot.dirty.store(false, Ordering::Release);
        if b.in_snap {
          ctx.rem.push(name);
        }
      } else {
        slot.dirty.store(true, Ordering::Release);
        ctx.drops.0.extend(slot.snap.swap(None));
        self.bump_version();
      }
    } else if b.in_snap || (*ctx.has_snap && matches!(&**self.snap.load(), ShardSnap::Single(s) if s.topic == name)) {
      if empty {
        ctx.rem.push(name);
      } else {
        b.in_snap = false;
        *ctx.has_snap = false;
        _ = ctx.pending_keys.insert(name, ());
        self.pending_inserts.store(true, Ordering::Release);
        let (os, ot) = self.clear_fast();
        ctx.drops.0.extend(os);
        ctx.drops.2.extend(ot);
        ctx.drops.1.push(self.snap.swap(Arc::clone(&DIRTY_SHARD_SNAP)));
        bump_shard_version(&self.version, None, Some(false));
      }
    }
    empty
  }
  fn prune_shard_snap(&self, st: &mut ShardState, rem: &[&'static str], drops: &mut ShardDrops) {
    if st.buckets.is_empty() {
      clear_keep_cap(&mut st.pending_keys);
      self.pending_inserts.store(false, Ordering::Release);
      if st.has_snap {
        drops.1.push(self.snap.swap(Arc::clone(&EMPTY_SHARD_SNAP)));
        let (os, ot) = self.clear_fast();
        drops.0.extend(os);
        drops.2.extend(ot);
        st.has_snap = false;
      }
      return bump_shard_version(&self.version, Some(false), Some(false));
    }
    if rem.is_empty() {
      return;
    }
    let (next, next_fast) = match &*self.snap.load_full() {
      ShardSnap::Empty | ShardSnap::Dirty | ShardSnap::Single(..) => (Arc::clone(&DIRTY_SHARD_SNAP), None),
      ShardSnap::Map(m) => {
        let mut next_map = (**m).clone();
        rem.iter().for_each(|k| _ = next_map.remove(*k));
        if next_map.is_empty() {
          (Arc::clone(&DIRTY_SHARD_SNAP), None)
        } else if next_map.len() == 1
          && let Some((&rem_k, rem_slot)) = next_map.iter().next()
          && !rem_slot.dirty.load(Ordering::Acquire)
          && let Some(rem_snap) = rem_slot.snap.load_full()
          && !rem_snap.entries.is_empty()
        {
          (_ = st.buckets.get_mut(rem_k).map(|b| b.slot = None), (Arc::new(ShardSnap::Single(Arc::clone(&rem_snap))), Some(rem_snap))).1
        } else {
          (Arc::new(ShardSnap::Map(Box::new(next_map))), None)
        }
      }
    };
    st.has_snap = !matches!(&*next, ShardSnap::Empty | ShardSnap::Dirty);
    drops.1.push(self.snap.swap(next));
    let (os, ot) = self.publish_fast_single(next_fast);
    drops.0.extend(os);
    drops.2.extend(ot);
    bump_shard_version(&self.version, None, Some(st.has_snap));
  }
  fn remove_with<R>(&self, f: impl FnOnce(&mut ShardState, &mut ShardDrops, &mut Vec<&'static str>) -> (R, bool)) -> R {
    let (res, drops) = {
      let (mut st, mut drops, mut rem) = (lock(&self.state), ShardDrops::default(), Vec::new());
      let (res, changed) = f(&mut st, &mut drops, &mut rem);
      changed.then(|| self.prune_shard_snap(&mut st, &rem, &mut drops));
      (res, drops)
    };
    drop(drops);
    res
  }
  pub(super) fn remove_items(&self, items: &[(&'static str, i32, &HookEntry)], already_bumped: bool) -> bool {
    self.remove_with(|st, drops, rem| {
      let ShardState { buckets, pending_keys, has_snap } = st;
      let mut rctx = BucketRemoveCtx { pending_keys, has_snap, drops, rem };
      let mut hit = false;
      for &(name, prio, entry) in items {
        if let Some(b) = buckets.get_mut(name)
          && b.buckets.remove(prio, entry).is_some()
        {
          hit = true;
          self.after_bucket_remove(name, b, &mut rctx, already_bumped).then(|| buckets.remove(name));
        }
      }
      (hit, hit)
    })
  }
  pub(super) fn remove_matching(&self, name: Option<&str>, mut pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    self.remove_with(|st, drops, rem| {
      let ShardState { buckets, pending_keys, has_snap } = st;
      let mut rctx = BucketRemoveCtx { pending_keys, has_snap, drops, rem };
      let mut removed = Vec::new();
      if let Some(k) = name {
        if let Some(b) = buckets.get_mut(k)
          && b.buckets.remove_where(&mut pred, &mut removed)
        {
          let dk = b.topic;
          self.after_bucket_remove(dk, b, &mut rctx, false).then(|| buckets.remove(k));
        }
      } else {
        buckets.retain_kv_mut(|&k, b| !(b.buckets.remove_where(&mut pred, &mut removed) && self.after_bucket_remove(k, b, &mut rctx, false)) && !b.buckets.is_empty());
      }
      let changed = !removed.is_empty();
      (removed, changed)
    })
  }
}

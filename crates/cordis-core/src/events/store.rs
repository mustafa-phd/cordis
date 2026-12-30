use super::{
  dispatch::EventBus,
  types::*,
  wildcard::{WildcardKey, WildcardRegistry},
};
use crate::{
  fiber::{Disposable, EffectEntry},
  utils::{
    AbortSubscription, CachePadded, CoreError, DirtyKeys, FastBuildHasher, FastMap, IdPath, SingleOrMap, catch_sync,
    chain::{Chain, Key},
    lock::lock,
  },
};
use arc_swap::{ArcSwap, ArcSwapOption};
use futures_util::future::{BoxFuture, ready};
use std::{
  any::{Any, TypeId, type_name},
  collections::BTreeMap,
  sync::{
    Arc, LazyLock, Mutex, OnceLock, Weak,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
  time::Duration,
};

pub(super) enum HookSlot {
  Exact(u64, &'static str, i32),
  Wildcard(WildcardKey, i32),
}

pub(super) enum HookHandler {
  Typed { kind: EventListenerKind, typed: AnyBox, pack: PackFastFn, bail: Option<AnyBox> },
  Wildcard(ArcSwapOption<WildcardFn>),
  AsyncWildcard(ArcSwapOption<AsyncWildcardFn>),
}
impl HookHandler {
  pub(super) fn kind(&self) -> EventListenerKind {
    match self {
      Self::Typed { kind, .. } => *kind,
      Self::Wildcard(_) => EventListenerKind::Wildcard,
      Self::AsyncWildcard(_) => EventListenerKind::AsyncWildcard,
    }
  }
  #[inline(always)]
  pub(super) fn wild_bits(&self) -> u8 {
    match self {
      Self::Typed { .. } => 0,
      Self::Wildcard(_) => 1,
      Self::AsyncWildcard(_) => 2,
    }
  }
  pub(super) fn downcast<T: 'static>(&self, expected: EventListenerKind, bail: bool) -> Option<&T> {
    match self {
      Self::Typed { kind, bail: Some(b), .. } if bail && *kind == expected => b.downcast_ref::<T>(),
      Self::Typed { kind, typed, .. } if !bail && *kind == expected => typed.downcast_ref::<T>(),
      _ => None,
    }
  }
}

pub(crate) struct HookEntry {
  pub(crate) state: AtomicUsize,
  pub(crate) chain_key: AtomicU64,
  pub(crate) is_root: bool,
  pub(crate) global: bool,
  pub(crate) once: bool,
  pub(crate) capped: bool,
  pub(crate) priority: i32,
  pub(crate) id: u64,
  pub(crate) fiber_id: u64,
  pub(super) slot: OnceLock<HookSlot>,
  pub(crate) disposable: OnceLock<Weak<EffectEntry>>,
  pub(crate) abort_sub: OnceLock<Box<Mutex<Option<AbortSubscription>>>>,
  pub(crate) scope: Scope,
  pub(crate) fiber_path: Option<IdPath>,
  pub(crate) fiber_name: Option<Arc<str>>,
  pub(crate) label: Option<Arc<str>>,
  pub(crate) payload_ty: TypeId,
  pub(crate) payload_name: &'static str,
  pub(crate) output_name: &'static str,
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
    clone_fiber_path() -> IdPath => |s| s.fiber_path.clone().unwrap_or_else(|| IdPath::single(s.fiber_id));
    is_eligible(scope: Option<&Scope>) -> bool => |s| scope.map_or_else(|| s.is_alive(), |sc| s.check_eligible(sc).is_ok());
    check_eligible(scope: &Scope) -> Result<(), SkipReason> => |s| if !s.matches(scope) { Err(SkipReason::OutOfScope) } else { s.is_alive().then_some(()).ok_or(SkipReason::AlreadyFiredOrDisposed) };
  );
  #[inline(always)]
  pub(super) fn allows_payload<P: 'static>(&self, payload: &P) -> bool {
    TypeId::of::<P>() != TypeId::of::<FiberErrorReport>()
      || self.is_root
      || (payload as &dyn Any)
        .downcast_ref::<FiberErrorReport>()
        .is_none_or(|rep| self.fiber_path.as_ref().map_or_else(|| rep.fiber_path().as_slice().first() == Some(&self.fiber_id), |p| p.is_ancestor_of(rep.fiber_path())))
  }
  #[inline(always)]
  pub(super) fn matches_ancestor(&self, ancestor: &IdPath) -> bool {
    self.fiber_path.as_ref().map_or_else(|| ancestor.as_slice() == [self.fiber_id], |p| ancestor.is_ancestor_of(p))
  }
  #[inline(always)]
  pub(super) fn is_alive(&self) -> bool {
    self.state.load(Ordering::Acquire) != STATE_DEAD
  }
  #[inline(always)]
  pub(super) fn check_eligible_for<P: 'static>(&self, scope: &Scope, payload: &P) -> Result<(), SkipReason> {
    if !self.matches(scope) || !self.allows_payload(payload) { Err(SkipReason::OutOfScope) } else { self.is_alive().then_some(()).ok_or(SkipReason::AlreadyFiredOrDisposed) }
  }
  pub(super) fn to_skipped(&self, event: &str, reason: SkipReason) -> SkippedListener {
    hook_meta!(self, event => SkippedListener { reason })
  }
  pub(super) fn to_trace(&self, event: &str, duration: Duration, stopped_propagation: bool, error: Option<String>) -> ListenerTrace {
    hook_meta!(self, event => ListenerTrace { duration, stopped_propagation, error })
  }
  pub(super) fn to_info(&self, fallback_name: &str, matches_scope: bool) -> ListenerInfo {
    let ev = match self.slot.get() {
      Some(HookSlot::Wildcard(wk, _)) => wk.as_str(),
      _ => fallback_name,
    };
    hook_meta!(self, ev => ListenerInfo {
      global: self.global,
      once: self.once,
      remaining_calls: self.capped.then(|| self.state.load(Ordering::Acquire)),
      matches_scope,
      payload_type: self.payload_name.to_owned(),
      output_type: self.output_name.to_owned(),
    })
  }
  #[inline]
  pub(super) fn teardown(&self, dispose_effect: bool) {
    _ = self.abort_sub.get().map(|slot| lock(slot).take());
    match &self.handler {
      HookHandler::Wildcard(x) => x.store(None),
      HookHandler::AsyncWildcard(x) => x.store(None),
      HookHandler::Typed { .. } => {}
    }
    if dispose_effect && let Some(entry) = self.disposable.get().and_then(Weak::upgrade) {
      _ = Disposable { entry }.dispose_sync();
    }
  }
  pub(super) fn to_listener_event<'a>(&'a self, event: &'a str) -> ListenerEvent<'a> {
    hook_meta!(ref self, event => ListenerEvent)
  }
  pub(super) fn claim_traced<P: 'static>(self: &Arc<Self>, bus: &EventBus, once_list: &mut Vec<Arc<HookEntry>>, scope: &Scope, payload: &P) -> Result<(), SkipReason> {
    self.check_eligible_for(scope, payload)?;
    if self.capped {
      let Ok(prev) = self.state.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)) else { return Err(SkipReason::AlreadyFiredOrDisposed) };
      (prev == 1).then(|| (bus.delta_live(self.handler.wild_bits(), false), once_list.push(Arc::clone(self))));
    }
    Ok(())
  }
}

pub(super) fn pack_fast_slice<T: Clone + Send + Sync + 'static>(entries: &[Arc<HookEntry>]) -> Option<AnyBox> {
  let get = |h: &Arc<HookEntry>| if let HookHandler::Typed { typed, .. } = &h.handler { typed.downcast_ref::<T>().cloned() } else { None };
  match entries {
    [h] => get(h).map(|f| Box::new(FastSlice::One(f)) as AnyBox),
    [h0, h1] => get(h0).zip(get(h1)).map(|(f0, f1)| Box::new(FastSlice::Two([f0, f1])) as AnyBox),
    _ => entries.iter().map(get).collect::<Option<Arc<[_]>>>().map(|b| Box::new(FastSlice::Many(b)) as AnyBox),
  }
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
pub(super) fn merge_by_priority_filtered(exact: &[Arc<HookEntry>], wild: &[Arc<HookEntry>], sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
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
pub(super) type CascadeCalled = Result<AtomicU64, Box<[AtomicBool]>>;
#[inline]
pub(super) fn new_cascade_called(len: usize) -> CascadeCalled {
  if len <= 64 { Ok(AtomicU64::new(0)) } else { Err((0..len).map(|_| AtomicBool::new(false)).collect()) }
}
#[inline]
pub(super) fn cascade_mark_dup<O: Send + 'static>(called: &CascadeCalled, idx: usize, name: &'static str) -> Option<BoxFuture<'static, Result<O, CoreError>>> {
  let dup = idx > 0
    && match called {
      Ok(b) => (b.fetch_or(1u64 << (idx - 1), Ordering::AcqRel) & (1u64 << (idx - 1))) != 0,
      Err(a) => a[idx - 1].swap(true, Ordering::AcqRel),
    };
  dup.then(|| Box::pin(ready(Err(CoreError::custom(format!("{name} next() called multiple times"))))) as BoxFuture<'static, _>)
}
#[inline]
pub(super) fn cascade_invoke_inner<O: Send + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(
  name: &'static str, inner_fn: Option<F>,
) -> BoxFuture<'static, Result<O, CoreError>> {
  inner_fn.map_or_else(
    || Box::pin(ready(Err(CoreError::custom(format!("{name} inner already consumed"))))) as BoxFuture<'static, _>,
    |f| catch_sync(name, || Ok(f())).unwrap_or_else(|e| Box::pin(ready(Err(e)))),
  )
}
pub(super) struct CascadeState<L, O, R, F>(
  pub(super) Arc<[L]>,
  pub(super) &'static str,
  pub(super) R,
  pub(super) Mutex<Option<F>>,
  pub(super) CascadeCalled,
  pub(super) std::marker::PhantomData<fn() -> O>,
);
pub(super) fn cascade_step<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, &dyn Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
>(
  state: Arc<CascadeState<L, O, R, F>>, idx: usize,
) -> BoxFuture<'static, Result<O, CoreError>> {
  if let Some(err) = cascade_mark_dup(&state.4, idx, state.1) {
    return err;
  }
  for (off, layer) in state.0[idx..].iter().enumerate() {
    let next_idx = idx + off + 1;
    let make_next = || -> AsyncNext<O> {
      let st = Arc::clone(&state);
      Arc::new(move || cascade_step(Arc::clone(&st), next_idx))
    };
    if let Some(fut) = (state.2)(layer, &make_next) {
      return fut;
    }
  }
  let name = state.1;
  let inner_fn = Arc::try_unwrap(state).map_or_else(|s| lock(&s.3).take(), |o| crate::utils::lock::into_inner(o.3));
  cascade_invoke_inner(name, inner_fn)
}
pub(crate) fn run_cascade<
  L: Send + Sync + 'static,
  O: Send + 'static,
  R: Fn(&L, &dyn Fn() -> AsyncNext<O>) -> Option<BoxFuture<'static, Result<O, CoreError>>> + Send + Sync + 'static,
  F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static,
>(
  layers: Arc<[L]>, name: &'static str, run: R, inner: F,
) -> BoxFuture<'static, Result<O, CoreError>> {
  let called = new_cascade_called(layers.len());
  cascade_step(Arc::new(CascadeState(layers, name, run, Mutex::new(Some(inner)), called, std::marker::PhantomData)), 0)
}
pub(super) struct FastCascadeState<P, O, F> {
  pub(crate) snap: Arc<HookSnap>,
  pub(crate) slice: Arc<[TypedAsyncCascade<P, O>]>,
  pub(crate) payload: Arc<P>,
  pub(crate) scope: Option<Scope>,
  pub(crate) name: &'static str,
  pub(crate) inner: Mutex<Option<F>>,
  pub(crate) called: CascadeCalled,
}
fn fast_cascade_step_inner<P: Send + Sync + 'static, O: Send + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(
  state: &Arc<FastCascadeState<P, O, F>>, idx: usize,
) -> Option<BoxFuture<'static, Result<O, CoreError>>> {
  if let Some(err) = cascade_mark_dup(&state.called, idx, state.name) {
    return Some(err);
  }
  let target_scope = state.scope.as_ref().map(|sc| sc.0.as_slice());
  let check_err_report = TypeId::of::<P>() == TypeId::of::<FiberErrorReport>();
  let entries = &state.snap.entries;
  for (off, f) in state.slice[idx..].iter().enumerate() {
    let cur_idx = idx + off;
    if let Some(sc) = target_scope
      && !scope_tag_matches(state.snap.cold.scopes[cur_idx], sc)
    {
      continue;
    }
    if (check_err_report && !entries[cur_idx].allows_payload(&*state.payload)) || !entries[cur_idx].is_alive() {
      continue;
    }
    let next_idx = cur_idx + 1;
    let st = Arc::clone(state);
    let next: AsyncNext<O> = Arc::new(move || fast_cascade_step_inner(&st, next_idx).unwrap_or_else(|| cascade_invoke_inner(st.name, lock(&st.inner).take())));
    return Some(f(Arc::clone(&state.payload), next));
  }
  None
}
pub(super) fn fast_cascade_step<P: Send + Sync + 'static, O: Send + 'static, F: FnOnce() -> BoxFuture<'static, Result<O, CoreError>> + Send + 'static>(
  state: Arc<FastCascadeState<P, O, F>>, idx: usize,
) -> BoxFuture<'static, Result<O, CoreError>> {
  fast_cascade_step_inner(&state, idx).unwrap_or_else(|| {
    let name = state.name;
    let inner_fn = Arc::try_unwrap(state).map_or_else(|s| lock(&s.inner).take(), |o| crate::utils::lock::into_inner(o.inner));
    cascade_invoke_inner(name, inner_fn)
  })
}

#[derive(Default)]
pub(super) enum TopicBuckets {
  #[default]
  Empty,
  One(i32, Arc<HookEntry>),
  Multi(usize, BTreeMap<i32, Chain<Arc<HookEntry>>>),
}
impl TopicBuckets {
  #[inline]
  pub(super) fn len(&self) -> usize {
    match self {
      Self::Empty => 0,
      Self::One(..) => 1,
      Self::Multi(n, _) => *n,
    }
  }
  #[inline]
  pub(super) fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }
  pub(super) fn flatten(&self) -> Arc<[Arc<HookEntry>]> {
    match self {
      Self::Empty => Arc::clone(&EMPTY_HOOK_SLICE),
      Self::One(_, e) => Arc::from([Arc::clone(e)]),
      Self::Multi(n, m) => {
        let mut v = Vec::with_capacity(*n);
        m.values().for_each(|c| v.extend(c.iter().map(|(_, e)| Arc::clone(e))));
        Arc::from(v)
      }
    }
  }
  pub(super) fn insert(&mut self, priority: i32, entry: Arc<HookEntry>, prepend: bool) {
    match self {
      Self::Empty => *self = Self::One(priority, entry),
      Self::One(..) => {
        if let Self::One(p0, e0) = std::mem::take(self) {
          let mut m = BTreeMap::<i32, Chain<Arc<HookEntry>>>::new();
          let k0 = m.entry(p0).or_default().push_back(Arc::clone(&e0));
          e0.chain_key.store(k0.to_raw(), Ordering::Release);
          *self = Self::Multi(1, m);
          self.insert(priority, entry, prepend);
        }
      }
      Self::Multi(n, m) => {
        let (c, e_ref) = (m.entry(priority).or_default(), Arc::clone(&entry));
        let key = if prepend { c.push_front(entry) } else { c.push_back(entry) };
        e_ref.chain_key.store(key.to_raw(), Ordering::Release);
        *n += 1;
      }
    }
  }
  pub(super) fn remove(&mut self, priority: i32, entry: &HookEntry) -> Option<Arc<HookEntry>> {
    match self {
      Self::One(p, e) if *p == priority && std::ptr::eq(e.as_ref(), entry) => match std::mem::take(self) {
        Self::One(_, e) => Some(e),
        _ => None,
      },
      Self::Multi(n, m) => {
        let key = Key::from_raw(entry.chain_key.swap(Key::NONE_RAW, Ordering::AcqRel))?;
        let c = m.get_mut(&priority)?;
        let r = c.remove(key)?;
        (*n = n.saturating_sub(1), c.is_empty().then(|| m.remove(&priority)), (*n == 0).then(|| *self = Self::Empty), Some(r)).3
      }
      _ => None,
    }
  }
  pub(super) fn remove_where(&mut self, mut pred: impl FnMut(&HookEntry) -> bool, out: &mut Vec<Arc<HookEntry>>) -> bool {
    let before = out.len();
    match self {
      Self::One(_, e) if pred(e) => {
        if let Self::One(_, e) = std::mem::take(self) {
          out.push(e);
        }
      }
      Self::Multi(n, m) => {
        m.retain(|_, c| {
          c.iter()
            .filter(|(_, e)| pred(e))
            .map(|(k, _)| k)
            .collect::<Vec<_>>()
            .into_iter()
            .for_each(|k| _ = c.remove(k).map(|e| (e.chain_key.store(Key::NONE_RAW, Ordering::Release), out.push(e), *n = n.saturating_sub(1))));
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

pub(super) struct WildSnapCache {
  pub(crate) sync_ep: u64,
  pub(crate) sync_entries: Option<Arc<[Arc<HookEntry>]>>,
  pub(crate) all_ep: u64,
  pub(crate) all_entries: Option<Arc<[Arc<HookEntry>]>>,
}

pub(super) struct HookSnapCold {
  pub(crate) scopes: Box<[ScopeTag]>,
  pub(crate) clean_ep: [AtomicU64; 2],
  pub(crate) wild_cache: ArcSwapOption<WildSnapCache>,
}

pub(super) struct HookSnap {
  pub(crate) topic: &'static str,
  pub(crate) dispose_epoch: u64,
  pub(crate) fast: Option<AnyBox>,
  pub(crate) entries: Arc<[Arc<HookEntry>]>,
  pub(crate) cold: Box<HookSnapCold>,
}
const _: () = assert!(size_of::<HookSnap>() <= 64);

impl HookSnap {
  #[inline(always)]
  pub(super) fn all_unscoped(&self) -> bool {
    (self.dispose_epoch & UNSCOPED_BIT) != 0
  }
  #[inline(always)]
  pub(super) fn dispose_epoch(&self) -> u64 {
    self.dispose_epoch & DISPOSE_EPOCH_MASK
  }
  #[inline]
  pub(super) fn with_wild_merged<R>(&self, name: &str, wildcards: &WildcardRegistry, sync_only: bool, f: impl FnOnce(Option<&Arc<[Arc<HookEntry>]>>) -> R) -> R {
    if !wildcards.has_any_for(sync_only) {
      return f(None);
    }
    let (mode, ep) = (usize::from(!sync_only), wildcards.epoch_for(sync_only));
    if self.cold.clean_ep[mode].load(Ordering::Acquire) == ep {
      return f(None);
    }
    let wc_guard = self.cold.wild_cache.load();
    if let Some(wc) = wc_guard.as_deref() {
      let (cached_ep, cached_entries) = if sync_only { (wc.sync_ep, &wc.sync_entries) } else { (wc.all_ep, &wc.all_entries) };
      if cached_ep == ep {
        return f(cached_entries.as_ref());
      }
    }
    drop(wc_guard);
    let merged = self.compute_and_cache_wild_merged(name, wildcards, sync_only, mode, ep);
    f(merged.as_ref())
  }
  #[cold]
  #[inline(never)]
  pub(super) fn compute_and_cache_wild_merged(&self, name: &str, wildcards: &WildcardRegistry, sync_only: bool, mode: usize, ep: u64) -> Option<Arc<[Arc<HookEntry>]>> {
    let merged = wildcards.matching_entries(name).and_then(|matched| merge_by_priority_filtered(&self.entries, &matched, sync_only));
    if wildcards.epoch_for(sync_only) == ep {
      if merged.is_none() {
        self.cold.clean_ep[mode].store(ep, Ordering::Release);
      } else {
        let prev = self.cold.wild_cache.load();
        let (se, s_ent, ae, a_ent) = prev.as_deref().map_or((0, None, 0, None), |w| (w.sync_ep, w.sync_entries.clone(), w.all_ep, w.all_entries.clone()));
        let next = if sync_only {
          WildSnapCache { sync_ep: ep, sync_entries: merged.clone(), all_ep: ae, all_entries: a_ent }
        } else {
          WildSnapCache { sync_ep: se, sync_entries: s_ent, all_ep: ep, all_entries: merged.clone() }
        };
        drop(prev);
        self.cold.wild_cache.store(Some(Arc::new(next)));
      }
    }
    merged
  }
  #[inline]
  pub(super) fn load_wild_merged(&self, name: &str, wildcards: &WildcardRegistry, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
    self.with_wild_merged(name, wildcards, sync_only, |m| m.cloned())
  }
}

pub(super) static EMPTY_HOOK_SLICE: LazyLock<Arc<[Arc<HookEntry>]>> = LazyLock::new(|| Arc::from([]));

pub(super) fn build_hook_snap(topic: &'static str, by_prio: &TopicBuckets, shard_dispose_epoch: &AtomicU64) -> HookSnap {
  let (disp_ep, v) = (shard_dispose_epoch.load(Ordering::Acquire) & DISPOSE_EPOCH_MASK, by_prio.flatten());
  let (ep, has_capped, all_unscoped) = (if v.iter().all(|h| h.is_alive()) { disp_ep } else { DISPOSE_EPOCH_MASK }, v.iter().any(|h| h.capped), v.iter().all(|h| h.global || h.scope.0.is_empty()));
  let scopes: Box<[ScopeTag]> = if all_unscoped {
    Box::from([])
  } else {
    v.iter().map(|h| if h.global || h.scope.0.is_empty() { (0, 0) } else { (h.scope.0.as_slice().len() as u32, *h.scope.0.as_slice().last().unwrap_or(&0)) }).collect()
  };
  let fast = (!v.is_empty() && !has_capped)
    .then(|| match &v[0].handler {
      HookHandler::Typed { pack, kind, .. } if v.iter().all(|h| h.payload_ty == v[0].payload_ty && h.handler.kind() == *kind) => pack(&v),
      _ => None,
    })
    .flatten();
  let cold = Box::new(HookSnapCold { scopes, clean_ep: [AtomicU64::new(0), AtomicU64::new(0)], wild_cache: ArcSwapOption::empty() });
  HookSnap { topic, dispose_epoch: ep | if all_unscoped { UNSCOPED_BIT } else { 0 }, fast, entries: v, cold }
}

pub(super) struct TopicSlot {
  pub(crate) dirty: AtomicBool,
  pub(crate) snap: ArcSwapOption<HookSnap>,
}

#[derive(Clone)]
pub(super) enum ShardSnap {
  Empty,
  Dirty,
  Single(Arc<HookSnap>),
  Map(Box<FastMap<&'static str, Arc<TopicSlot>>>),
}
pub(super) static EMPTY_SHARD_SNAP: LazyLock<Arc<ShardSnap>> = LazyLock::new(|| Arc::new(ShardSnap::Empty));
pub(super) static DIRTY_SHARD_SNAP: LazyLock<Arc<ShardSnap>> = LazyLock::new(|| Arc::new(ShardSnap::Dirty));

pub(super) struct ExactBucket {
  pub(crate) topic: &'static str,
  pub(crate) warn_gen: u64,
  pub(crate) in_snap: bool,
  pub(crate) buckets: TopicBuckets,
  pub(crate) slot: Option<Arc<TopicSlot>>,
}
#[derive(Default)]
pub(super) struct ShardDrops(pub(super) Vec<Arc<HookSnap>>, pub(super) Vec<Arc<ShardSnap>>);
pub(super) struct ShardState {
  pub(crate) buckets: SingleOrMap<&'static str, ExactBucket>,
  pub(crate) pending_keys: DirtyKeys<&'static str>,
  pub(crate) has_snap: bool,
}

pub(super) fn bump_even_version(atom: &AtomicU64, mask: u64, flag_mask: u64) {
  _ = atom.try_update(Ordering::Release, Ordering::Relaxed, |v| {
    let next = (v & mask).wrapping_add(2) & (mask & !1);
    Some((v & flag_mask) | if next == 0 { 2 } else { next })
  });
}
pub(super) fn bump_shard_version(atom: &AtomicU64, set_nonempty: Option<bool>) {
  _ = atom.try_update(Ordering::Release, Ordering::Relaxed, |v| {
    let next = (v & VERSION_MASK).wrapping_add(2) & VERSION_MASK;
    let flags = match set_nonempty {
      Some(true) => (v & ALL_FLAG_BITS) | SHARD_NONEMPTY_BIT,
      Some(false) => v & ALL_FLAG_BITS,
      None => v & (ALL_FLAG_BITS | SHARD_NONEMPTY_BIT),
    };
    Some(flags | if next == 0 { 2 } else { next })
  });
}

#[repr(align(64))]
#[repr(C)]
pub(super) struct EventShard {
  pub(crate) fast_single: ArcSwapOption<HookSnap>,
  pub(crate) version: AtomicU64,
  pub(crate) dispose_epoch: AtomicU64,
  pub(crate) snap: ArcSwap<ShardSnap>,
  pub(crate) pending_inserts: CachePadded<AtomicBool>,
  pub(crate) state: Mutex<ShardState>,
}
impl EventShard {
  pub(super) fn new() -> Self {
    Self {
      fast_single: ArcSwapOption::empty(),
      version: AtomicU64::new(0),
      dispose_epoch: AtomicU64::new(0),
      snap: ArcSwap::new(Arc::clone(&EMPTY_SHARD_SNAP)),
      pending_inserts: CachePadded(AtomicBool::new(false)),
      state: Mutex::new(ShardState { buckets: SingleOrMap::Empty, pending_keys: DirtyKeys::default(), has_snap: false }),
    }
  }
  pub(super) fn publish_fast_single(&self, single: Option<Arc<HookSnap>>) -> Option<Arc<HookSnap>> {
    match single {
      Some(s) if s.fast.is_some() && (self.version.load(Ordering::SeqCst) & ALL_FLAG_BITS) == 0 => {
        let old = self.fast_single.swap(Some(s));
        if (self.version.load(Ordering::SeqCst) & ALL_FLAG_BITS) != 0 {
          drop(self.fast_single.swap(None));
        }
        old
      }
      _ => self.fast_single.swap(None),
    }
  }
  #[cold]
  #[inline(never)]
  pub(super) fn repopulate_fast_single(&self, expected: &Arc<HookSnap>) {
    let old = {
      let _st = lock(&self.state);
      if self.fast_single.load().is_some() || self.pending_inserts.load(Ordering::Acquire) || (self.version.load(Ordering::Acquire) & ALL_FLAG_BITS) != 0 {
        return;
      }
      let cur = self.snap.load();
      match &**cur {
        ShardSnap::Single(s) if Arc::ptr_eq(s, expected) && s.fast.is_some() => self.publish_fast_single(Some(Arc::clone(s))),
        _ => None,
      }
    };
    drop(old);
  }
  impl_ctx_fwd!(priv:
    bump_version() -> () => |s| bump_shard_version(&s.version, None);
    set_version_bit(bit: u64, active: bool) -> () => |s| if active { s.version.fetch_or(bit, Ordering::SeqCst); drop(s.fast_single.swap(None)); } else { s.version.fetch_and(!bit, Ordering::SeqCst); };
  );
  #[cold]
  #[inline(never)]
  pub(super) fn flush_pending(&self) -> Arc<ShardSnap> {
    let (out, old, old_fast) = {
      let mut st = lock(&self.state);
      if !self.pending_inserts.load(Ordering::Acquire) {
        return self.snap.load_full();
      }
      let ShardState { buckets, pending_keys, has_snap } = &mut *st;
      let mut pending = Vec::new();
      pending_keys.drain_keys(|topic| {
        if let Some(b) = buckets.get(topic)
          && !b.in_snap
          && !b.buckets.is_empty()
        {
          pending.push(topic);
        }
      });
      let (out, old, old_fast) = if !pending.is_empty() {
        let cur = self.snap.load_full();
        let (next, next_fast) = match &*cur {
          ShardSnap::Empty | ShardSnap::Dirty | ShardSnap::Single(..) if pending.len() == 1 && buckets.len() == 1 => {
            let topic = pending[0];
            let b = buckets.get_mut(topic).unwrap();
            let single = Arc::new(build_hook_snap(topic, &b.buckets, &self.dispose_epoch));
            b.in_snap = true;
            b.slot = None;
            (Arc::new(ShardSnap::Single(Arc::clone(&single))), Some(single))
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
        let out = Arc::clone(&next);
        let old = self.snap.swap(next);
        let old_fast = self.publish_fast_single(next_fast);
        *has_snap = true;
        self.bump_version();
        (out, Some(old), old_fast)
      } else {
        (self.snap.load_full(), None, None)
      };
      self.pending_inserts.store(false, Ordering::Release);
      (out, old, old_fast)
    };
    drop((old, old_fast));
    out
  }
  #[cold]
  #[inline(never)]
  pub(super) fn flush_topic(&self, name: &str, slot: &TopicSlot) -> Option<Arc<HookSnap>> {
    let (out, old_hook) = {
      let st = lock(&self.state);
      if !slot.dirty.load(Ordering::Acquire)
        && let Some(cur) = slot.snap.load_full()
      {
        return (!cur.entries.is_empty()).then_some(cur);
      }
      let next = match st.buckets.get(name) {
        Some(b) if b.slot.as_deref().is_some_and(|s| std::ptr::eq(s, slot)) && !b.buckets.is_empty() => Some(Arc::new(build_hook_snap(b.topic, &b.buckets, &self.dispose_epoch))),
        _ => None,
      };
      let out = next.clone();
      let old_hook = slot.snap.swap(next);
      slot.dirty.store(false, Ordering::Release);
      (out, old_hook)
    };
    drop(old_hook);
    out
  }
  #[inline]
  pub(super) fn load_topic_snap(&self, name: &str) -> Option<Arc<HookSnap>> {
    let mut snap = if self.pending_inserts.load(Ordering::Acquire) { self.flush_pending() } else { self.snap.load_full() };
    if matches!(&*snap, ShardSnap::Dirty) {
      snap = self.flush_pending();
    }
    let slot = match &*snap {
      ShardSnap::Single(s) if EventBus::str_eq_fast(s.topic, name) => return (!s.entries.is_empty()).then(|| Arc::clone(s)),
      ShardSnap::Map(m) => m.get(name).cloned()?,
      ShardSnap::Empty | ShardSnap::Dirty | ShardSnap::Single(..) => return None,
    };
    if slot.dirty.load(Ordering::Acquire) {
      return self.flush_topic(name, &slot);
    }
    match slot.snap.load_full() {
      Some(h) => (!h.entries.is_empty()).then_some(h),
      None => self.flush_topic(name, &slot),
    }
  }
  pub(super) fn visit_topics(&self, mut f: impl FnMut(&str, &[Arc<HookEntry>]) -> bool) -> bool {
    if (self.version.load(Ordering::Acquire) & SHARD_NONEMPTY_BIT) == 0 {
      return false;
    }
    let mut snap = if self.pending_inserts.load(Ordering::Acquire) { self.flush_pending() } else { self.snap.load_full() };
    if matches!(&*snap, ShardSnap::Dirty) {
      snap = self.flush_pending();
    }
    match &*snap {
      ShardSnap::Empty | ShardSnap::Dirty => false,
      ShardSnap::Single(s) => !s.entries.is_empty() && f(s.topic, &s.entries),
      ShardSnap::Map(m) => m.iter().any(|(&k, slot)| {
        let h = if slot.dirty.load(Ordering::Acquire) { self.flush_topic(k, slot) } else { slot.snap.load_full().or_else(|| self.flush_topic(k, slot)) };
        h.is_some_and(|h| !h.entries.is_empty() && f(k, &h.entries))
      }),
    }
  }
  pub(super) fn insert(&self, nh: u64, name: &'static str, priority: i32, entry: Arc<HookEntry>, prepend: bool, max_guard: Option<(usize, u64)>) -> Option<usize> {
    _ = entry.slot.set(HookSlot::Exact(nh, name, priority));
    let (warn, old_fast) = {
      let mut st = lock(&self.state);
      if let Some(b) = st.buckets.get_mut(name) {
        b.buckets.insert(priority, entry, prepend);
        let warn = max_guard.and_then(|(max, gen_id)| {
          let n = b.buckets.len();
          (n > max && b.warn_gen != gen_id).then(|| (b.warn_gen = gen_id, n).1)
        });
        let old = if let Some(slot) = &b.slot {
          slot.dirty.store(true, Ordering::Release);
          None
        } else if b.in_snap {
          b.in_snap = false;
          _ = st.pending_keys.insert(name, ());
          self.pending_inserts.store(true, Ordering::Release);
          let old_fast = self.fast_single.swap(None);
          self.bump_version();
          old_fast
        } else {
          None
        };
        (warn, old)
      } else {
        let mut buckets = TopicBuckets::Empty;
        buckets.insert(priority, entry, prepend);
        st.buckets.insert(name, ExactBucket { topic: name, warn_gen: 0, in_snap: false, buckets, slot: None });
        _ = st.pending_keys.insert(name, ());
        self.pending_inserts.store(true, Ordering::Release);
        (st.buckets.len() == 1).then(|| bump_shard_version(&self.version, Some(true)));
        (None, None)
      }
    };
    drop(old_fast);
    warn
  }
  pub(super) fn after_bucket_remove(
    &self, name: &'static str, b: &mut ExactBucket, pending_keys: &mut DirtyKeys<&'static str>, has_snap: &mut bool, drops: &mut ShardDrops, rem: &mut Vec<&'static str>,
  ) -> bool {
    let empty = b.buckets.is_empty();
    let live_snap = b.slot.is_some() || b.in_snap || *has_snap;
    if live_snap {
      self.dispose_epoch.fetch_add(1, Ordering::AcqRel);
    }
    if let Some(slot) = &b.slot {
      if empty {
        drops.0.extend(slot.snap.swap(None));
        slot.dirty.store(false, Ordering::Release);
        if b.in_snap {
          rem.push(name);
        }
      } else {
        slot.dirty.store(true, Ordering::Release);
        drops.0.extend(slot.snap.swap(None));
      }
    } else if b.in_snap || (*has_snap && matches!(&**self.snap.load(), ShardSnap::Single(s) if s.topic == name)) {
      if empty {
        rem.push(name);
      } else {
        b.in_snap = false;
        _ = pending_keys.insert(name, ());
        self.pending_inserts.store(true, Ordering::Release);
        drops.0.extend(self.fast_single.swap(None));
        drops.1.push(self.snap.swap(Arc::clone(&DIRTY_SHARD_SNAP)));
        self.bump_version();
      }
    }
    empty
  }
  pub(super) fn prune_shard_snap(&self, st: &mut ShardState, rem: &[&'static str], drops: &mut ShardDrops) {
    if st.buckets.is_empty() {
      st.pending_keys.clear_keep_cap();
      self.pending_inserts.store(false, Ordering::Release);
      if st.has_snap {
        drops.1.push(self.snap.swap(Arc::clone(&EMPTY_SHARD_SNAP)));
        drops.0.extend(self.fast_single.swap(None));
        st.has_snap = false;
      }
      bump_shard_version(&self.version, Some(false));
      return;
    }
    if rem.is_empty() {
      return;
    }
    let cur = self.snap.load_full();
    let (next, next_fast) = match &*cur {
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
          _ = st.buckets.get_mut(rem_k).map(|b| b.slot = None);
          (Arc::new(ShardSnap::Single(Arc::clone(&rem_snap))), Some(rem_snap))
        } else {
          (Arc::new(ShardSnap::Map(Box::new(next_map))), None)
        }
      }
    };
    st.has_snap = !matches!(&*next, ShardSnap::Empty | ShardSnap::Dirty);
    drops.1.push(self.snap.swap(next));
    drops.0.extend(self.publish_fast_single(next_fast));
    self.bump_version();
  }
  pub(super) fn remove_with<R>(&self, f: impl FnOnce(&mut ShardState, &mut ShardDrops, &mut Vec<&'static str>) -> (R, bool)) -> R {
    let (res, drops) = {
      let (mut st, mut drops, mut rem) = (lock(&self.state), ShardDrops::default(), Vec::new());
      let (res, changed) = f(&mut st, &mut drops, &mut rem);
      changed.then(|| self.prune_shard_snap(&mut st, &rem, &mut drops));
      (res, drops)
    };
    drop(drops);
    res
  }
  pub(super) fn remove_items(&self, items: &[(&'static str, i32, &HookEntry)]) -> bool {
    self.remove_with(|st, drops, rem| {
      let ShardState { buckets, pending_keys, has_snap } = st;
      let mut hit = false;
      for &(name, prio, entry) in items {
        if let Some(b) = buckets.get_mut(name)
          && b.buckets.remove(prio, entry).is_some()
        {
          hit = true;
          self.after_bucket_remove(name, b, pending_keys, has_snap, drops, rem).then(|| buckets.remove(name));
        }
      }
      (hit, hit)
    })
  }
  pub(super) fn remove_matching(&self, name: Option<&str>, mut pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    self.remove_with(|st, drops, rem| {
      let ShardState { buckets, pending_keys, has_snap } = st;
      let mut removed = Vec::new();
      if let Some(k) = name {
        if let Some(b) = buckets.get_mut(k)
          && b.buckets.remove_where(&mut pred, &mut removed)
        {
          let dk = b.topic;
          self.after_bucket_remove(dk, b, pending_keys, has_snap, drops, rem).then(|| buckets.remove(k));
        }
      } else {
        buckets.retain_kv_mut(|&k, b| !(b.buckets.remove_where(&mut pred, &mut removed) && self.after_bucket_remove(k, b, pending_keys, has_snap, drops, rem)) && !b.buckets.is_empty());
      }
      let changed = !removed.is_empty();
      (removed, changed)
    })
  }
}

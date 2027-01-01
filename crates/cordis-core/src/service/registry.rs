use super::{
  CombinedLease, MultiLifetime, NEXT_BINDING_ID, NEXT_REG_ID, Scoped, Service, ServiceChangePayload, ServiceEvent, ServiceVisibility, ValueCheckFn,
  init::{AsyncFactoryFn, AsyncInitCoordinator, FactorySlot, InitCoordinator, LazyFactoryFn, LazySlot},
  typed_check,
};
use crate::{
  context::{Context, LEASE_SHARDS},
  fiber::{Disposable, Fiber, WeakFiber},
  inspect::{ServiceInfo, ServiceKind, ServiceTarget},
  reflect::{AdmResolution, RealmId},
  utils::{
    AnyArc, CachePadded, CoreError, EffectLabel, FAST_HASH_K, FastBuildHasher, FastMap, HASH_GOLDEN_RATIO, RealmMap, SingleOrMap, hash_str_const,
    lock::{lock, read, write},
    wait_notify_until,
  },
};
use arc_swap::{ArcSwap, ArcSwapOption};
use std::{
  any::{Any, TypeId},
  borrow::Cow,
  cell::{Cell, RefCell},
  future::Future,
  hash::BuildHasher,
  sync::{
    Arc, LazyLock, Mutex, OnceLock, RwLock, Weak,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
};
use tokio::sync::Notify;

pub(crate) const MAX_ALIAS_HOPS: usize = 8;

#[derive(Clone, Copy)]
pub(super) struct CopyInlineVec<T: Copy, const N: usize> {
  len: u8,
  buf: [T; N],
}
impl<T: Copy, const N: usize> CopyInlineVec<T, N> {
  #[inline(always)]
  pub(super) const fn new(fill: T) -> Self {
    Self { len: 0, buf: [fill; N] }
  }
  #[inline(always)]
  pub(super) fn as_slice(&self) -> &[T] {
    &self.buf[..self.len as usize]
  }
  #[inline(always)]
  pub(super) fn is_empty(&self) -> bool {
    self.len == 0
  }
  #[inline(always)]
  pub(super) fn push(&mut self, val: T) {
    let i = self.len as usize;
    if i < N {
      self.buf[i] = val;
      self.len += 1;
    }
  }
  #[inline(always)]
  pub(super) fn iter(&self) -> std::slice::Iter<'_, T> {
    self.as_slice().iter()
  }
}
impl<T: Copy + PartialEq, const N: usize> PartialEq for CopyInlineVec<T, N> {
  #[inline(always)]
  fn eq(&self, other: &Self) -> bool {
    self.as_slice() == other.as_slice()
  }
}
impl<T: Copy + Eq, const N: usize> Eq for CopyInlineVec<T, N> {}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct BindingChainIds(CopyInlineVec<u64, { MAX_ALIAS_HOPS + 1 }>);

#[derive(Clone)]
pub(crate) struct BindingChain {
  pub(super) terminal: Arc<ServiceBinding>,
  pub(super) intermediates: [Option<Arc<ServiceBinding>>; MAX_ALIAS_HOPS],
  pub(super) inter_len: u8,
}
impl BindingChain {
  pub(super) fn single(terminal: Arc<ServiceBinding>) -> Self {
    Self { terminal, intermediates: [const { None }; MAX_ALIAS_HOPS], inter_len: 0 }
  }
  #[inline]
  pub(super) fn terminal(&self) -> &Arc<ServiceBinding> {
    &self.terminal
  }
  #[inline]
  pub(super) fn iter(&self) -> impl Iterator<Item = &Arc<ServiceBinding>> {
    self.intermediates[..self.inter_len as usize].iter().flatten().chain(std::iter::once(&self.terminal))
  }
  #[inline]
  pub(crate) fn remove_dependent(&self, fiber_id: u64) {
    self.iter().for_each(|b| b.remove_dependent(fiber_id));
  }
  #[inline]
  pub(crate) fn ids(&self) -> BindingChainIds {
    let mut out = CopyInlineVec::new(0);
    for b in self.iter() {
      out.push(b.id);
    }
    BindingChainIds(out)
  }
}

#[derive(Clone)]
pub(super) enum SlotData {
  Reserved,
  Eager(AnyArc),
  StaleEager,
  Lazy(Arc<LazySlot<LazyFactoryFn>>),
  Transient(Arc<FactorySlot<LazyFactoryFn>>),
  Scoped(Arc<FactorySlot<LazyFactoryFn>>),
  AsyncLazy(Arc<LazySlot<AsyncFactoryFn>>),
  AsyncTransient(Arc<FactorySlot<AsyncFactoryFn>>),
  AsyncScoped(Arc<FactorySlot<AsyncFactoryFn>>),
  Alias { target: Arc<str>, target_hash: u64, target_realm: RealmId },
}
impl SlotData {
  #[inline(always)]
  pub(super) fn is_deferred(&self) -> bool {
    matches!(self, Self::Lazy(_) | Self::Transient(_) | Self::Scoped(_) | Self::AsyncLazy(_) | Self::AsyncTransient(_) | Self::AsyncScoped(_))
  }
  #[inline(always)]
  pub(super) fn defers_check(&self) -> bool {
    matches!(self, Self::Scoped(_) | Self::AsyncLazy(_) | Self::AsyncTransient(_) | Self::AsyncScoped(_))
  }
  fn kind(&self) -> ServiceKind {
    match self {
      Self::Eager(_) | Self::StaleEager | Self::Reserved => ServiceKind::Eager,
      Self::Lazy(_) => ServiceKind::Lazy,
      Self::Transient(_) => ServiceKind::Transient,
      Self::Scoped(_) => ServiceKind::Scoped,
      Self::AsyncLazy(_) => ServiceKind::AsyncLazy,
      Self::AsyncTransient(_) => ServiceKind::AsyncTransient,
      Self::AsyncScoped(_) => ServiceKind::AsyncScoped,
      Self::Alias { .. } => ServiceKind::Alias,
    }
  }
  fn alias_target(&self) -> Option<ServiceTarget> {
    match self {
      Self::Alias { target, target_realm, .. } => Some(ServiceTarget { name: target.as_ref().to_owned(), realm: *target_realm }),
      _ => None,
    }
  }
}
enum SlotSource {
  Data(SlotData),
  Lazy(Box<LazyFactoryFn>),
  Transient(Box<LazyFactoryFn>),
  Scoped(Box<LazyFactoryFn>),
  TaggedScoped(Arc<str>, Box<LazyFactoryFn>),
  AsyncLazy(Box<AsyncFactoryFn>),
  AsyncTransient(Box<AsyncFactoryFn>),
  AsyncScoped(Box<AsyncFactoryFn>),
  AsyncTaggedScoped(Arc<str>, Box<AsyncFactoryFn>),
}
fn noop_value_check(_: &(dyn Any + Send + Sync), _: &Context) -> bool {
  true
}
pub(super) type HopChecks = CopyInlineVec<ValueCheckFn, { MAX_ALIAS_HOPS + 1 }>;
#[inline(always)]
pub(super) fn empty_hop_checks() -> HopChecks {
  CopyInlineVec::new(noop_value_check)
}
pub(super) type SlotValue = (SlotData, Option<TypeId>, Option<ValueCheckFn>);
pub(super) type ServiceDependents = (bool, SingleOrMap<u64, Fiber>);

pub(crate) type ReservedSlot = (Arc<str>, RealmId, u64);

pub(crate) struct ServiceBinding {
  pub(super) id: u64,
  pub(super) name_hash: u64,
  pub(super) name: Arc<str>,
  pub(super) ctx: Context,
  pub(super) realm: RealmId,
  pub(super) visibility: ServiceVisibility,
  pub(super) is_override: bool,
  pub(super) val: RwLock<SlotValue>,
  pub(super) base_ver: AtomicU64,
  pub(super) closing: AtomicBool,
  pub(super) dependents: Mutex<ServiceDependents>,
  release_notify: Notify,
}
impl ServiceBinding {
  fn new(id: u64, name_hash: u64, name: Arc<str>, ctx: Context, realm: RealmId, visibility: ServiceVisibility, val: SlotValue) -> Arc<Self> {
    Self::new_inner(id, name_hash, name, ctx, realm, visibility, false, val)
  }
  fn new_override(id: u64, name_hash: u64, name: Arc<str>, ctx: Context, realm: RealmId, val: SlotValue) -> Arc<Self> {
    Self::new_inner(id, name_hash, name, ctx, realm, ServiceVisibility::Private, true, val)
  }
  #[allow(clippy::too_many_arguments)]
  fn new_inner(id: u64, name_hash: u64, name: Arc<str>, ctx: Context, realm: RealmId, visibility: ServiceVisibility, is_override: bool, val: SlotValue) -> Arc<Self> {
    Arc::new(Self {
      id,
      name_hash,
      name,
      ctx,
      realm,
      visibility,
      is_override,
      val: RwLock::new(val),
      base_ver: AtomicU64::new(0),
      closing: AtomicBool::new(false),
      dependents: Mutex::new((false, SingleOrMap::Empty)),
      release_notify: Notify::new(),
    })
  }
  #[inline(always)]
  pub(super) fn is_closing(&self) -> bool {
    self.closing.load(Ordering::Acquire)
  }
  #[cold]
  pub(super) fn has_dependent_ancestor(&self, fiber: &Fiber) -> bool {
    let d = lock(&self.dependents);
    !d.1.is_empty() && fiber.ancestor_ids().iter().any(|id| d.1.get(id).is_some())
  }
  pub(super) fn try_add_dependent(&self, fiber: &Fiber, svcs: &ServiceRegistryInner) -> bool {
    let mut d = lock(&self.dependents);
    let active = if self.is_override { svcs.has_override_id(&self.name, self.name_hash, self.realm, self.id) } else { svcs.has_binding_id(&self.name, self.realm, self.id) };
    !d.0 && self.ctx.fiber().is_ready() && active && {
      d.1.get(&fiber.id()).is_none().then(|| d.1.insert(fiber.id(), fiber.clone()));
      true
    }
  }
  #[inline]
  pub(crate) fn has_dependents(&self) -> bool {
    !lock(&self.dependents).1.is_empty()
  }
  pub(super) fn remove_dependent(&self, fiber_id: u64) {
    let empty = {
      let mut d = lock(&self.dependents);
      d.1.remove(&fiber_id).is_some() && d.1.is_empty()
    };
    empty.then(|| self.release_notify.notify_waiters());
  }
  #[inline]
  pub(crate) async fn wait_dependents_empty(&self) {
    if !lock(&self.dependents).1.is_empty() {
      wait_notify_until(&self.release_notify, || lock(&self.dependents).1.is_empty()).await;
    }
  }
}

#[inline(always)]
pub(super) fn provider_visible_to(provider_is_root: bool, visibility: ServiceVisibility, provider: &Fiber, ctx: &Context) -> bool {
  match visibility {
    ServiceVisibility::Public => provider_is_root || provider.is_ready() || provider.is_ancestor_of(ctx.fiber()),
    ServiceVisibility::Private => provider.is_ancestor_of(ctx.fiber()),
  }
}
#[inline(always)]
pub(super) fn entry_visible_to(provider_is_root: bool, visibility: ServiceVisibility, provider: &Fiber, binding: &ServiceBinding, ctx: &Context) -> bool {
  if !binding.is_closing() {
    if provider_visible_to(provider_is_root, visibility, provider, ctx) {
      return true;
    }
  } else if !provider_is_root && provider.is_ancestor_of(ctx.fiber()) {
    return true;
  }
  !ctx.inner.is_root_fiber && binding.has_dependent_ancestor(ctx.fiber()) && (visibility == ServiceVisibility::Public || provider.is_ancestor_of(ctx.fiber()))
}
#[inline(always)]
pub(super) fn binding_visible_to(e: &SlotEntry, ctx: &Context) -> bool {
  entry_visible_to(e.provider_is_root, e.visibility, &e.provider, &e.binding, ctx)
}
pub(super) fn prune_realm_map<V>(map: &mut RealmMap<FastMap<u64, V>>, name: &str, realm: RealmId, rm_id: Option<u64>, keep: Option<fn(&V) -> bool>) {
  if map.get_mut(name, realm).is_some_and(|b| {
    rm_id.into_iter().for_each(|id| _ = b.remove(&id));
    keep.into_iter().for_each(|f| b.retain(|_, v| f(v)));
    b.is_empty()
  }) {
    map.remove(name, realm);
  }
}
pub(super) fn weak_alive(w: &WeakFiber) -> bool {
  w.is_alive()
}
#[inline(always)]
pub(super) fn svc_tls_set(reg_id: u64, name_hash: u64, ctx_ptr: usize) -> usize {
  let h = reg_id.wrapping_mul(HASH_GOLDEN_RATIO) ^ name_hash ^ ((ctx_ptr as u64) >> 4).wrapping_mul(FAST_HASH_K);
  ((h ^ (h >> 32)) as usize) & (SVC_TLS_SETS - 1)
}

#[derive(Clone)]
pub(super) struct SlotEntry {
  pub(super) provider_is_root: bool,
  pub(super) visibility: ServiceVisibility,
  pub(super) data: SlotData,
  pub(super) typed_key: Option<TypeId>,
  pub(super) check: Option<ValueCheckFn>,
  pub(super) binding: Arc<ServiceBinding>,
  pub(super) provider: Fiber,
}
pub(super) type WeakFiberBuckets = RealmMap<FastMap<u64, WeakFiber>>;

pub(super) const SVC_SHARDS: usize = 128;
pub(super) const SVC_TLS_SETS: usize = 16;
const SVC_TLS_WAYS: usize = 2;
pub(super) static SVC_TLS_DROP_GEN: AtomicU64 = AtomicU64::new(0);

pub(super) const SVC_TLS_FAST_WEAK: u32 = 1 << 30;
pub(super) const SVC_TLS_COMBINED: u32 = 1 << 29;
pub(super) const SVC_TLS_SKIP_ADM: u32 = 1 << 28;
pub(super) const SVC_TLS_ANCESTOR_ADM: u32 = 1 << 27;
pub(super) struct SvcTlsHot {
  pub(super) ctx_ptr: Cell<usize>,
  pub(super) tid: Cell<TypeId>,
  pub(super) shard_ver: Cell<u64>,
  pub(super) shard_and_flags: Cell<u32>,
  pub(super) weak: RefCell<Option<Weak<dyn Any + Send + Sync>>>,
}
const _: () = assert!(size_of::<SvcTlsHot>() <= 64);
impl SvcTlsHot {
  const fn empty() -> Self {
    Self { ctx_ptr: Cell::new(0), tid: Cell::new(TypeId::of::<()>()), shard_ver: Cell::new(0), shard_and_flags: Cell::new(0), weak: RefCell::new(None) }
  }
}
pub(super) struct SvcTlsCold {
  pub(super) reg_id: Cell<u64>,
  pub(super) iso_id: Cell<u64>,
  pub(super) realm: Cell<RealmId>,
  pub(super) adm_fiber_id: Cell<u64>,
  pub(super) adm_ep_tag: Cell<u64>,
  pub(super) adm_ancestor: RefCell<Option<WeakFiber>>,
}
impl SvcTlsCold {
  const fn empty() -> Self {
    Self { reg_id: Cell::new(0), iso_id: Cell::new(0), realm: Cell::new(RealmId::SHARED), adm_fiber_id: Cell::new(u64::MAX), adm_ep_tag: Cell::new(0), adm_ancestor: RefCell::new(None) }
  }
}
pub(super) struct SvcTlsCache {
  lease_shard: Cell<u8>,
  pub(super) drop_gen: Cell<u64>,
  pub(super) next_way: [Cell<u8>; SVC_TLS_SETS],
  pub(super) hot: [[SvcTlsHot; SVC_TLS_WAYS]; SVC_TLS_SETS],
  pub(super) cold: [[SvcTlsCold; SVC_TLS_WAYS]; SVC_TLS_SETS],
}
impl SvcTlsCache {
  const fn empty() -> Self {
    Self {
      lease_shard: Cell::new(u8::MAX),
      drop_gen: Cell::new(0),
      next_way: [const { Cell::new(0) }; SVC_TLS_SETS],
      hot: [const { [const { SvcTlsHot::empty() }; SVC_TLS_WAYS] }; SVC_TLS_SETS],
      cold: [const { [const { SvcTlsCold::empty() }; SVC_TLS_WAYS] }; SVC_TLS_SETS],
    }
  }
  #[cold]
  #[inline(never)]
  fn clear_registry(&self, reg_id: u64) {
    for si in 0..SVC_TLS_SETS {
      for wi in 0..SVC_TLS_WAYS {
        if self.cold[si][wi].reg_id.get() == reg_id
          && let Ok(mut g) = self.hot[si][wi].weak.try_borrow_mut()
        {
          *g = None;
          self.hot[si][wi].ctx_ptr.set(0);
          self.hot[si][wi].shard_and_flags.set(0);
          self.cold[si][wi].reg_id.set(0);
          self.cold[si][wi].adm_fiber_id.set(u64::MAX);
          _ = self.cold[si][wi].adm_ancestor.try_borrow_mut().map(|mut a| *a = None);
        }
      }
    }
  }
  #[cold]
  #[inline(never)]
  pub(super) fn sweep_other_registries(&self, keep_reg_id: u64) {
    let gen_now = SVC_TLS_DROP_GEN.load(Ordering::Acquire);
    let mut all_swept = true;
    for si in 0..SVC_TLS_SETS {
      for wi in 0..SVC_TLS_WAYS {
        let rid = self.cold[si][wi].reg_id.get();
        if rid != 0 && rid != keep_reg_id {
          if let Ok(mut g) = self.hot[si][wi].weak.try_borrow_mut() {
            *g = None;
            self.hot[si][wi].ctx_ptr.set(0);
            self.hot[si][wi].shard_and_flags.set(0);
            self.cold[si][wi].reg_id.set(0);
            self.cold[si][wi].adm_fiber_id.set(u64::MAX);
            _ = self.cold[si][wi].adm_ancestor.try_borrow_mut().map(|mut a| *a = None);
          } else {
            all_swept = false;
          }
        }
      }
    }
    if all_swept {
      self.drop_gen.set(gen_now);
    }
  }
  #[cold]
  #[inline(never)]
  pub(super) fn promote_way1(&self, set_idx: usize) {
    let [h0, h1] = &self.hot[set_idx];
    h0.ctx_ptr.swap(&h1.ctx_ptr);
    h0.tid.swap(&h1.tid);
    h0.shard_ver.swap(&h1.shard_ver);
    h0.shard_and_flags.swap(&h1.shard_and_flags);
    h0.weak.swap(&h1.weak);
    let [c0, c1] = &self.cold[set_idx];
    c0.reg_id.swap(&c1.reg_id);
    c0.iso_id.swap(&c1.iso_id);
    c0.realm.swap(&c1.realm);
    c0.adm_fiber_id.swap(&c1.adm_fiber_id);
    c0.adm_ep_tag.swap(&c1.adm_ep_tag);
    c0.adm_ancestor.swap(&c1.adm_ancestor);
  }
  #[inline(always)]
  pub(super) fn lease_shard(&self) -> usize {
    let s = self.lease_shard.get();
    if s != u8::MAX { s as usize } else { self.init_lease_shard() }
  }
  #[cold]
  #[inline(never)]
  fn init_lease_shard(&self) -> usize {
    let s = crate::context::next_lease_shard();
    self.lease_shard.set(s as u8);
    s
  }
}
thread_local! { pub(super) static SVC_TLS_CACHE: SvcTlsCache = const { SvcTlsCache::empty() }; }

const MAX_DERIVED_COMBINED_LEASES: usize = 64;
#[derive(Default)]
struct ChildCombinedState {
  map: FastMap<usize, Arc<dyn Any + Send + Sync>>,
  derived_ring: std::collections::VecDeque<usize>,
}
type ChildCombinedMap = RwLock<ChildCombinedState>;
type ChildCombinedTable<S> = Box<[OnceLock<Arc<CachePadded<CombinedLease<S>>>>; LEASE_SHARDS]>;
pub(super) type NamedCell = Arc<ArcSwapOption<SlotEntry>>;
pub(super) type NamedShard = RealmMap<NamedCell>;
pub(super) struct TypedEntry {
  pub(super) tid: TypeId,
  pub(super) realm: RealmId,
  pub(super) provider_is_root: bool,
  pub(super) visibility: ServiceVisibility,
  pub(super) value: AnyArc,
  pub(super) check: Option<ValueCheckFn>,
  pub(super) binding: Arc<ServiceBinding>,
  pub(super) provider: Fiber,
  pub(super) provider_ctx: Context,
  leases: OnceLock<Box<dyn Any + Send + Sync>>,
  combined_leases: OnceLock<Box<dyn Any + Send + Sync>>,
  child_combined: OnceLock<Arc<ChildCombinedMap>>,
}
type LeaseTable<T> = Option<Box<[OnceLock<Arc<CachePadded<T>>>; LEASE_SHARDS]>>;
impl TypedEntry {
  pub(super) fn from_slot(tid: TypeId, realm: RealmId, entry: &SlotEntry, value: AnyArc) -> Self {
    Self {
      tid,
      realm,
      provider_is_root: entry.provider_is_root,
      visibility: entry.visibility,
      value,
      check: entry.check,
      binding: Arc::clone(&entry.binding),
      provider: entry.provider.clone(),
      provider_ctx: entry.binding.ctx.clone(),
      leases: OnceLock::new(),
      combined_leases: OnceLock::new(),
      child_combined: OnceLock::new(),
    }
  }
  #[inline]
  fn get_or_init_lease<'a, S: Service, T: Send + Sync + 'static>(
    cell: &'a OnceLock<Box<dyn Any + Send + Sync>>, value: &AnyArc, shard: usize, build: impl FnOnce(Arc<S>) -> T,
  ) -> Option<&'a Arc<CachePadded<T>>> {
    let table = cell.get_or_init(|| {
      let boxed: LeaseTable<T> = value.is::<S>().then(|| Box::new(std::array::from_fn(|_| OnceLock::new())));
      Box::new(boxed) as Box<dyn Any + Send + Sync>
    });
    let arr = table.downcast_ref::<LeaseTable<T>>()?.as_deref()?;
    let slot = &arr[shard];
    if let Some(a) = slot.get() {
      return Some(a);
    }
    let svc = Arc::clone(value).downcast::<S>().ok()?;
    Some(slot.get_or_init(|| Arc::new(CachePadded(build(svc)))))
  }
  #[inline]
  pub(super) fn lease_for<S: Service>(&self, shard: usize) -> Option<&Arc<CachePadded<Arc<S>>>> {
    Self::get_or_init_lease::<S, Arc<S>>(&self.leases, &self.value, shard, |svc| svc)
  }
  #[inline]
  fn combined_lease_for<S: Service>(&self, shard: usize) -> Option<&Arc<CachePadded<CombinedLease<S>>>> {
    Self::get_or_init_lease::<S, CombinedLease<S>>(&self.combined_leases, &self.value, shard, |service| CombinedLease { service, use_site: self.provider_ctx.clone() })
  }
  fn downgrade_any<T: Send + Sync + 'static>(a: &Arc<T>) -> Weak<dyn Any + Send + Sync> {
    Arc::downgrade(a) as Weak<dyn Any + Send + Sync>
  }
  fn child_combined_weak<S: Service>(slot: &OnceLock<Arc<CachePadded<CombinedLease<S>>>>, svc: Arc<S>, ctx: &Context) -> Weak<dyn Any + Send + Sync> {
    Self::downgrade_any(slot.get_or_init(|| Arc::new(CachePadded(CombinedLease { service: svc, use_site: ctx.clone() }))))
  }
  pub(super) fn weak_lease_for<S: Service>(&self, shard: usize, ctx: &Context) -> Option<(Weak<dyn Any + Send + Sync>, bool)> {
    if ctx.ptr_eq(&self.provider_ctx) {
      return self.combined_lease_for::<S>(shard).map(|a| (Self::downgrade_any(a), true));
    }
    if !ctx.inner.is_root_fiber && (!ctx.inner.is_derived_root || ctx.can_cache_derived_combined_lease()) {
      let ctx_ptr = ctx.inner_ptr();
      if let Some(map) = self.child_combined.get() {
        let guard = read(map);
        if let Some(arr) = guard.map.get(&ctx_ptr).and_then(|t| t.downcast_ref::<ChildCombinedTable<S>>()) {
          let weak = match arr[shard].get() {
            Some(existing) => Self::downgrade_any(existing),
            None => Self::child_combined_weak(&arr[shard], Arc::clone(&self.value).downcast::<S>().ok()?, ctx),
          };
          return Some((weak, true));
        }
      }
      let is_derived = ctx.inner.is_derived_root;
      let weak = ctx.fiber().attach_child_lease(ctx, || {
        let Ok(svc) = Arc::clone(&self.value).downcast::<S>() else { return (None, None) };
        let map = self.child_combined.get_or_init(|| Arc::new(RwLock::new(ChildCombinedState::default())));
        let mut mg = write(map);
        if let Some(existing) = mg.map.get(&ctx_ptr).and_then(|t| t.downcast_ref::<ChildCombinedTable<S>>()) {
          (Some(Self::child_combined_weak(&existing[shard], svc, ctx)), None)
        } else {
          let mut evicted = None;
          if is_derived {
            while mg.derived_ring.len() >= MAX_DERIVED_COMBINED_LEASES {
              let Some(old_ptr) = mg.derived_ring.pop_front() else { break };
              if let Some(old_table) = mg.map.remove(&old_ptr) {
                evicted = Some(old_table);
                break;
              }
            }
            mg.derived_ring.push_back(ctx_ptr);
          }
          let arr: ChildCombinedTable<S> = Box::new(std::array::from_fn(|_| OnceLock::new()));
          let new_weak = Self::child_combined_weak(&arr[shard], svc, ctx);
          let entry_arc: Arc<dyn Any + Send + Sync> = Arc::new(arr);
          let alive: Weak<dyn Any + Send + Sync> = Arc::downgrade(&entry_arc);
          let entry_weak = alive.clone();
          mg.map.insert(ctx_ptr, entry_arc);
          drop(mg);
          drop(evicted);
          let weak_map = Arc::downgrade(map);
          let cleanup: Box<dyn FnOnce() + Send + Sync> = Box::new(move || {
            if let Some(orig) = entry_weak.upgrade()
              && let Some(m) = weak_map.upgrade()
            {
              let removed = {
                let mut g = write(&m);
                if g.map.get(&ctx_ptr).is_some_and(|cur| Arc::ptr_eq(cur, &orig)) { g.map.remove(&ctx_ptr) } else { None }
              };
              drop(removed);
            }
          });
          (Some(new_weak), Some((alive, cleanup)))
        }
      });
      if let Some(w) = weak.flatten() {
        return Some((w, true));
      }
    }
    self.lease_for::<S>(shard).map(|a| (Self::downgrade_any(a), false))
  }
}
pub(super) type MakeLeaseFn = fn(&TypedEntry, usize, &Context) -> Option<(Weak<dyn Any + Send + Sync>, bool)>;
pub(super) type TypedCell = Arc<ArcSwapOption<TypedEntry>>;
pub(super) type TypedShard = SingleOrMap<(TypeId, RealmId), TypedCell>;
pub(super) type OldTypedSlot = (Option<Arc<TypedShard>>, Option<Arc<TypedEntry>>, Option<Arc<TypedEntry>>);
pub(super) type RemovedTypedSlot = (Option<Arc<TypedEntry>>, Option<Arc<TypedEntry>>);
static EMPTY_NAMED_SHARD: LazyLock<Arc<NamedShard>> = LazyLock::new(|| Arc::new(NamedShard::default()));
static EMPTY_TYPED_SHARD: LazyLock<Arc<TypedShard>> = LazyLock::new(|| Arc::new(TypedShard::Empty));
pub(super) struct TlsCacheMeta {
  pub(super) adm_fiber_id: u64,
  pub(super) struct_ep: u64,
  pub(super) svc_ep: u64,
  pub(super) require_active: bool,
  pub(super) adm_ancestor: Option<WeakFiber>,
}
impl TlsCacheMeta {
  #[inline]
  pub(super) fn from_admission(adm: &AdmResolution, fiber_id: u64, struct_ep: u64, svc_ep: u64) -> Self {
    match adm {
      AdmResolution::None(_) => Self { adm_fiber_id: fiber_id, struct_ep, svc_ep, require_active: false, adm_ancestor: None },
      AdmResolution::SelfFiber(opt) => Self { adm_fiber_id: fiber_id, struct_ep, svc_ep, require_active: !*opt, adm_ancestor: None },
      AdmResolution::Ancestor(f_adm, opt) => Self { adm_fiber_id: fiber_id, struct_ep, svc_ep, require_active: !*opt, adm_ancestor: Some(f_adm.downgrade()) },
      AdmResolution::Denied => Self { adm_fiber_id: u64::MAX, struct_ep: 0, svc_ep: 0, require_active: false, adm_ancestor: None },
    }
  }
}
pub(super) type PreparedSlotLookup = (RealmId, TlsCacheMeta, Option<Fiber>);
pub(super) struct SlotLookup<'a> {
  pub(super) name: &'a str,
  pub(super) name_hash: u64,
  pub(super) typed: Option<TypeId>,
  pub(super) make_lease: Option<MakeLeaseFn>,
  pub(super) realm: RealmId,
  pub(super) isolate_id: u64,
  pub(super) tls_meta: TlsCacheMeta,
}

#[derive(Clone, Copy)]
pub(super) enum OverrideMode {
  Normal,
  StrictAncestor { require_ready: bool },
}

#[derive(Clone, Copy)]
pub(super) struct NamedSlotLookup<'a> {
  pub(super) shard_idx: usize,
  pub(super) name: &'a str,
  pub(super) realm: RealmId,
  pub(super) allow_unmaterialized_lazy: bool,
  pub(super) override_mode: OverrideMode,
}

pub(super) struct TypedBucket {
  pub(super) single: ArcSwapOption<TypedEntry>,
  pub(super) map: ArcSwap<TypedShard>,
  pub(super) ver: AtomicU64,
  pub(super) override_count: AtomicUsize,
}
pub(crate) struct ServiceRegistryInner {
  pub(super) id: u64,
  pub(super) seed: u64,
  pub(super) shard_locks: [CachePadded<Mutex<()>>; SVC_SHARDS],
  pub(super) by_name: [CachePadded<ArcSwap<NamedShard>>; SVC_SHARDS],
  pub(super) by_type: [CachePadded<TypedBucket>; SVC_SHARDS],
  pub(super) watcher_count: CachePadded<AtomicUsize>,
  pub(super) watchers: RwLock<WeakFiberBuckets>,
  pub(super) contender_count: AtomicUsize,
  pub(super) contenders: Mutex<WeakFiberBuckets>,
  pub(super) alias_count: CachePadded<AtomicUsize>,
  pub(super) reverse_aliases: RwLock<RealmMap<FastMap<u64, Arc<SlotEntry>>>>,
  pub(super) lazy_coord: InitCoordinator,
  pub(super) async_coord: AsyncInitCoordinator,
  pub(super) multi: OnceLock<Box<super::multi::MultiRegistry>>,
  pub(super) keyed: OnceLock<Box<super::keyed::KeyedRegistry>>,
  pub(super) decorators: OnceLock<Box<super::decorator::DecoratorRegistry>>,
  overrides: OnceLock<Box<OverrideRegistry>>,
}
#[derive(Clone)]
pub(super) struct OverrideEntry {
  pub(super) id: u64,
  pub(super) scope_path: crate::utils::IdPath,
  pub(super) value: AnyArc,
  pub(super) check: Option<ValueCheckFn>,
  pub(super) binding: Arc<ServiceBinding>,
}
type OverrideShardMap = RealmMap<Arc<[OverrideEntry]>>;
static EMPTY_OVERRIDE_SHARD: LazyLock<Arc<OverrideShardMap>> = LazyLock::new(|| Arc::new(OverrideShardMap::default()));
struct OverrideShard {
  write_lock: Mutex<()>,
  entries: ArcSwap<OverrideShardMap>,
}
struct OverrideRegistry {
  shards: [CachePadded<OverrideShard>; SVC_SHARDS],
}
impl Default for OverrideRegistry {
  fn default() -> Self {
    Self { shards: std::array::from_fn(|_| CachePadded(OverrideShard { write_lock: Mutex::new(()), entries: ArcSwap::new(Arc::clone(&EMPTY_OVERRIDE_SHARD)) })) }
  }
}
impl OverrideRegistry {
  fn insert(&self, si: usize, name: Arc<str>, realm: RealmId, entry: OverrideEntry) {
    let shard = &self.shards[si & (SVC_SHARDS - 1)];
    let old = {
      let _w = lock(&shard.write_lock);
      let mut next_map = (**shard.entries.load()).clone();
      let mut next = next_map.get(&name, realm).map(|v| v.to_vec()).unwrap_or_default();
      let key = (entry.scope_path.len(), entry.id);
      let pos = next.partition_point(|e| (e.scope_path.len(), e.id) > key);
      next.insert(pos, entry);
      next_map.insert(name, realm, Arc::from(next));
      shard.entries.swap(Arc::new(next_map))
    };
    drop(old);
  }
  fn remove(&self, si: usize, name: &str, realm: RealmId, id: u64) -> bool {
    let shard = &self.shards[si & (SVC_SHARDS - 1)];
    let (removed, old) = {
      let _w = lock(&shard.write_lock);
      let cur = shard.entries.load();
      let Some(list) = cur.get(name, realm) else { return false };
      let Some(pos) = list.iter().position(|e| e.id == id) else { return false };
      let mut next_map = (**cur).clone();
      let mut next = list.to_vec();
      next.remove(pos);
      if next.is_empty() {
        next_map.remove(name, realm);
      } else {
        next_map.insert(Arc::from(name), realm, Arc::from(next));
      }
      (true, shard.entries.swap(Arc::new(next_map)))
    };
    drop(old);
    removed
  }
  #[inline]
  fn lookup(&self, ctx: &Context, (si, name, realm): (usize, &str, RealmId), mode: OverrideMode, (slot_check, extra_check): (Option<ValueCheckFn>, Option<ValueCheckFn>)) -> Option<OverrideEntry> {
    let guard = self.shards[si & (SVC_SHARDS - 1)].entries.load();
    let list = guard.get(name, realm)?;
    let caller_path = ctx.fiber().ancestor_ids();
    let (strict_ancestor, require_ready) = match mode {
      OverrideMode::Normal => (false, false),
      OverrideMode::StrictAncestor { require_ready } => (true, require_ready),
    };
    list
      .iter()
      .find(|e| {
        (!strict_ancestor || (e.scope_path.len() < caller_path.len() && !e.binding.is_closing()))
          && e.scope_path.is_ancestor_of(caller_path)
          && (!require_ready || e.binding.ctx.fiber().is_ready())
          && e.check.or_else(|| extra_check.is_none().then_some(slot_check).flatten()).is_none_or(|c| c(e.value.as_ref(), ctx))
          && extra_check.is_none_or(|c| c(e.value.as_ref(), ctx))
      })
      .cloned()
  }
  #[inline]
  fn has_id(&self, si: usize, name: &str, realm: RealmId, id: u64) -> bool {
    self.shards[si & (SVC_SHARDS - 1)].entries.load().get(name, realm).is_some_and(|list| list.iter().any(|e| e.id == id))
  }
}
impl ServiceRegistryInner {
  #[inline]
  pub(super) fn multi_registry(&self) -> &super::multi::MultiRegistry {
    self.multi.get_or_init(|| Box::new(super::multi::MultiRegistry::default()))
  }
  #[inline]
  pub(super) fn keyed_registry(&self) -> &super::keyed::KeyedRegistry {
    self.keyed.get_or_init(|| Box::new(super::keyed::KeyedRegistry::default()))
  }
  #[inline]
  pub(super) fn decorator_registry(&self) -> &super::decorator::DecoratorRegistry {
    self.decorators.get_or_init(|| Box::new(super::decorator::DecoratorRegistry::default()))
  }
  #[inline]
  fn override_registry(&self) -> &OverrideRegistry {
    self.overrides.get_or_init(|| Box::new(OverrideRegistry::default()))
  }
  #[inline(always)]
  pub(super) fn has_any_overrides(&self) -> bool {
    self.overrides.get().is_some()
  }
  #[inline(always)]
  pub(super) fn has_shard_overrides(&self, si: usize) -> bool {
    self.by_type[si & (SVC_SHARDS - 1)].override_count.load(Ordering::Acquire) != 0
  }
  #[inline]
  fn slot_check_in_realm(&self, name: &str, si: usize, realm: RealmId) -> Option<ValueCheckFn> {
    let guard = self.by_name[si & (SVC_SHARDS - 1)].load();
    let cell = guard.get(name, realm)?;
    let e_guard = cell.load();
    e_guard.as_deref().filter(|e| !matches!(e.data, SlotData::Reserved)).and_then(|e| e.check)
  }
  #[inline]
  pub(super) fn lookup_override_in_realm(&self, ctx: &Context, name: &str, si: usize, realm: RealmId, mode: OverrideMode, extra_check: Option<ValueCheckFn>) -> Option<OverrideEntry> {
    let reg = self.overrides.get()?;
    let slot_check = self.slot_check_in_realm(name, si, realm);
    reg.lookup(ctx, (si, name, realm), mode, (slot_check, extra_check))
  }
  #[inline]
  pub(super) fn has_ready_override_in_realm(&self, name: &str, si: usize, realm: RealmId) -> bool {
    self
      .overrides
      .get()
      .is_some_and(|reg| reg.shards[si & (SVC_SHARDS - 1)].entries.load().get(name, realm).is_some_and(|list| list.iter().any(|e| !e.binding.is_closing() && e.binding.ctx.fiber().is_ready())))
  }
  #[inline]
  pub(super) fn has_override_id(&self, name: &str, name_hash: u64, realm: RealmId, id: u64) -> bool {
    let si = self.shard_idx(name_hash, realm);
    self.has_shard_overrides(si) && self.overrides.get().is_some_and(|reg| reg.has_id(si, name, realm, id))
  }
  fn remove_override(&self, name: &str, name_hash: u64, realm: RealmId, id: u64) -> bool {
    let si = self.shard_idx(name_hash, realm);
    if let Some(reg) = self.overrides.get()
      && reg.remove(si, name, realm, id)
    {
      let bucket = &self.by_type[si];
      bucket.override_count.fetch_sub(1, Ordering::AcqRel);
      bucket.ver.fetch_add(1, Ordering::Release);
      true
    } else {
      false
    }
  }
  #[inline]
  pub(crate) fn notify_if_active_override(&self, binding: &ServiceBinding) {
    if self.has_override_id(&binding.name, binding.name_hash, binding.realm, binding.id) {
      self.notify_service_change(&binding.ctx, &binding.name, binding.realm, ServiceVisibility::Private);
    }
  }
  #[inline]
  pub(crate) fn unregister_override(&self, binding: &Arc<ServiceBinding>, notify: bool) -> (bool, bool) {
    let removed = self.remove_override(&binding.name, binding.name_hash, binding.realm, binding.id);
    binding.ctx.fiber().remove_override_binding(binding.id);
    if !removed {
      return (false, false);
    }
    let (first_dep, rest_deps) = {
      let mut d = lock(&binding.dependents);
      d.0 = true;
      match &d.1 {
        SingleOrMap::Empty => (None, Vec::new()),
        SingleOrMap::Single(_, v) => (Some(v.clone()), Vec::new()),
        SingleOrMap::Map(m) => (None, m.values().cloned().collect()),
      }
    };
    let had_deps = first_dep.is_some() || !rest_deps.is_empty();
    if notify {
      self.notify_service_change_with_deps(&binding.ctx, &binding.name, binding.realm, ServiceVisibility::Private, first_dep, rest_deps);
    } else {
      first_dep.into_iter().chain(rest_deps).for_each(|f| f.wake_for_service(false));
    }
    (true, had_deps)
  }
}
impl Drop for ServiceRegistryInner {
  fn drop(&mut self) {
    SVC_TLS_DROP_GEN.fetch_add(1, Ordering::Release);
    let id = self.id;
    _ = SVC_TLS_CACHE.try_with(|c| c.clear_registry(id));
  }
}
impl Default for ServiceRegistryInner {
  fn default() -> Self {
    let (id, seed, shard_locks) = (NEXT_REG_ID.fetch_add(1, Ordering::Relaxed), FastBuildHasher::default().hash_one(HASH_GOLDEN_RATIO), std::array::from_fn(|_| CachePadded(Mutex::new(()))));
    let by_name = std::array::from_fn(|_| CachePadded(ArcSwap::new(Arc::clone(&EMPTY_NAMED_SHARD))));
    let by_type = std::array::from_fn(|_| {
      CachePadded(TypedBucket { single: ArcSwapOption::empty(), map: ArcSwap::new(Arc::clone(&EMPTY_TYPED_SHARD)), ver: AtomicU64::new(0), override_count: AtomicUsize::new(0) })
    });
    let (watcher_count, watchers, contender_count, contenders) = (CachePadded(AtomicUsize::new(0)), RwLock::default(), AtomicUsize::new(0), Mutex::default());
    let (alias_count, reverse_aliases, lazy_coord, async_coord) = (CachePadded(AtomicUsize::new(0)), RwLock::default(), InitCoordinator::default(), AsyncInitCoordinator::default());
    Self {
      id,
      seed,
      shard_locks,
      by_name,
      by_type,
      watcher_count,
      watchers,
      contender_count,
      contenders,
      alias_count,
      reverse_aliases,
      lazy_coord,
      async_coord,
      multi: OnceLock::new(),
      keyed: OnceLock::new(),
      decorators: OnceLock::new(),
      overrides: OnceLock::new(),
    }
  }
}
pub(super) fn box_sync_factory<T: Any + Send + Sync + 'static, F: Fn(&Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(factory: F) -> Box<LazyFactoryFn> {
  Box::new(move |ctx| factory(ctx).map(|v| v as AnyArc))
}
pub(super) fn box_async_factory<T: Any + Send + Sync + 'static, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<T>, CoreError>> + Send + 'static>(
  factory: F,
) -> Box<AsyncFactoryFn> {
  Box::new(move |ctx| {
    let fut = factory(ctx);
    Box::pin(async move { fut.await.map(|v| v as AnyArc) })
  })
}

macro_rules! impl_provide_factory {
  ($(($typed:ident, $named:ident, $variant:ident)),+ $(,)?) => {
    $(
      pub fn $typed<S: Service, F: Fn(&Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(&self, factory: F) -> Result<Disposable, CoreError> {
        self.provide_typed::<S>(SlotSource::$variant(box_sync_factory(factory)), ServiceVisibility::Public)
      }
      pub fn $named<T: Any + Send + Sync + 'static, F: Fn(&Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(
        &self, name: impl Into<String>, factory: F,
      ) -> Result<Disposable, CoreError> {
        self.provide_slot(Arc::from(name.into()), None, SlotSource::$variant(box_sync_factory(factory)), None, true, ServiceVisibility::Public)
      }
    )+
  };
  (async: $(($typed:ident, $named:ident, $variant:ident)),+ $(,)?) => {
    $(
      pub fn $typed<S: Service, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<S>, CoreError>> + Send + 'static>(&self, factory: F) -> Result<Disposable, CoreError> {
        self.provide_typed::<S>(SlotSource::$variant(box_async_factory(factory)), ServiceVisibility::Public)
      }
      pub fn $named<T: Any + Send + Sync + 'static, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<T>, CoreError>> + Send + 'static>(
        &self, name: impl Into<String>, factory: F,
      ) -> Result<Disposable, CoreError> {
        self.provide_slot(Arc::from(name.into()), None, SlotSource::$variant(box_async_factory(factory)), None, true, ServiceVisibility::Public)
      }
    )+
  };
  (tagged: $typed:ident, $named:ident, $variant:ident; async_tagged: $atyped:ident, $anamed:ident, $avariant:ident) => {
    pub fn $typed<S: Service, F: Fn(&Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(&self, tag: impl Into<String>, factory: F) -> Result<Disposable, CoreError> {
      self.provide_typed::<S>(SlotSource::$variant(Arc::from(tag.into()), box_sync_factory(factory)), ServiceVisibility::Public)
    }
    pub fn $named<T: Any + Send + Sync + 'static, F: Fn(&Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(
      &self, name: impl Into<String>, tag: impl Into<String>, factory: F,
    ) -> Result<Disposable, CoreError> {
      self.provide_slot(Arc::from(name.into()), None, SlotSource::$variant(Arc::from(tag.into()), box_sync_factory(factory)), None, true, ServiceVisibility::Public)
    }
    pub fn $atyped<S: Service, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<S>, CoreError>> + Send + 'static>(
      &self, tag: impl Into<String>, factory: F,
    ) -> Result<Disposable, CoreError> {
      self.provide_typed::<S>(SlotSource::$avariant(Arc::from(tag.into()), box_async_factory(factory)), ServiceVisibility::Public)
    }
    pub fn $anamed<T: Any + Send + Sync + 'static, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<T>, CoreError>> + Send + 'static>(
      &self, name: impl Into<String>, tag: impl Into<String>, factory: F,
    ) -> Result<Disposable, CoreError> {
      self.provide_slot(Arc::from(name.into()), None, SlotSource::$avariant(Arc::from(tag.into()), box_async_factory(factory)), None, true, ServiceVisibility::Public)
    }
  };
}

impl Context {
  pub fn service_provider(&self, name: &str) -> Option<Fiber> {
    let reg = &self.inner.root.services;
    let r = self.realm_id(name);
    let si = reg.shard_idx(hash_str_const(name), r);
    if reg.has_shard_overrides(si)
      && let Some(ov) = reg.lookup_override_in_realm(self, name, si, r, OverrideMode::Normal, None)
    {
      return Some(ov.binding.ctx.fiber().clone());
    }
    reg.by_name[si].load().get(name, r).and_then(|c| c.load_full()).filter(|e| !matches!(e.data, SlotData::Reserved) && binding_visible_to(e, self)).map(|e| e.provider.clone())
  }
  #[inline(always)]
  pub fn service<S: Service>(&self) -> Result<Scoped<S>, CoreError> {
    self.inner.root.services.resolve_typed::<S>(self)
  }
  pub fn service_named<S: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<S>, CoreError> {
    self.inner.root.services.resolve_named_scoped::<S>(self, name, hash_str_const(name))
  }
  #[inline(always)]
  pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
    self.service::<S>().ok()
  }
  pub fn get_named<S: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<S>> {
    self.service_named::<S>(name).ok()
  }
  pub async fn service_async<S: Service>(&self) -> Result<Scoped<S>, CoreError> {
    self.inner.root.services.resolve_typed_async::<S>(self).await
  }
  pub async fn service_named_async<S: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<S>, CoreError> {
    self.inner.root.services.resolve_named_scoped_async::<S>(self, name, hash_str_const(name)).await
  }
  pub async fn get_service_async<S: Service>(&self) -> Option<Scoped<S>> {
    self.service_async::<S>().await.ok()
  }
  pub async fn get_named_async<S: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<S>> {
    self.service_named_async::<S>(name).await.ok()
  }
  #[inline(always)]
  pub fn with_service<S: Service, R>(&self, f: impl FnOnce(&S) -> R) -> Result<R, CoreError> {
    self.inner.root.services.checked_resolve_typed::<S, R>(self, |_, v| f(v))
  }
  pub fn with_service_named<T: Any + Send + Sync + 'static, R>(&self, name: &str, f: impl FnOnce(&T) -> R) -> Result<R, CoreError> {
    self.inner.root.services.checked_resolve_hashed::<T, R>(self, (name, hash_str_const(name)), (None, None, None), |_, v| f(v))
  }
  pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    self.provide_with_visibility(service, ServiceVisibility::Public)
  }
  pub fn provide_private<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    self.provide_with_visibility(service, ServiceVisibility::Private)
  }
  pub fn provide_with_visibility<S: Service>(&self, service: Arc<S>, visibility: ServiceVisibility) -> Result<Disposable, CoreError> {
    self.provide_typed::<S>(SlotSource::Data(SlotData::Eager(service)), visibility)
  }
  pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.provide_named_with_visibility(name, value, ServiceVisibility::Public)
  }
  pub fn provide_named_private<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.provide_named_with_visibility(name, value, ServiceVisibility::Private)
  }
  pub fn provide_named_with_visibility<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>, visibility: ServiceVisibility) -> Result<Disposable, CoreError> {
    self.provide_slot(Arc::from(name.into()), None, SlotSource::Data(SlotData::Eager(value)), None, true, visibility)
  }
  fn override_inner(&self, name: Arc<str>, value: AnyArc, check: Option<ValueCheckFn>) -> Result<Disposable, CoreError> {
    let fiber = self.fiber();
    fiber.assert_running_generation(self.generation())?;
    let realm = self.realm_id(&name);
    let id = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
    let name_hash = hash_str_const(&name);
    let reg = Arc::clone(&self.inner.root.services);
    let si = reg.shard_idx(name_hash, realm);
    let binding = ServiceBinding::new_override(id, name_hash, Arc::clone(&name), self.clone(), realm, (SlotData::Eager(Arc::clone(&value)), None, check));
    reg.override_registry().insert(si, name, realm, OverrideEntry { id, scope_path: fiber.ancestor_ids().clone(), value, check, binding: Arc::clone(&binding) });
    let bucket = &reg.by_type[si];
    bucket.override_count.fetch_add(1, Ordering::AcqRel);
    bucket.ver.fetch_add(1, Ordering::Release);
    fiber
      .attach_override(self, Arc::clone(&reg), Arc::clone(&binding))
      .map(|disp| (fiber.is_ready().then(|| reg.notify_service_change(self, &binding.name, realm, ServiceVisibility::Private)), disp).1)
      .inspect_err(|_| _ = reg.unregister_override(&binding, false))
  }
  pub fn override_service<S: Service>(&self, value: Arc<S>) -> Result<Disposable, CoreError> {
    self.override_inner(Arc::from(S::NAME), value as AnyArc, S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn))
  }
  pub fn override_service_named<S: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<S>) -> Result<Disposable, CoreError> {
    self.override_inner(Arc::from(name.into()), value as AnyArc, None)
  }
  impl_provide_factory!((provide_lazy, provide_named_lazy, Lazy), (provide_transient, provide_named_transient, Transient), (provide_scoped, provide_named_scoped, Scoped),);
  impl_provide_factory!(
    async:
    (provide_lazy_async, provide_named_lazy_async, AsyncLazy),
    (provide_transient_async, provide_named_transient_async, AsyncTransient),
    (provide_scoped_async, provide_named_scoped_async, AsyncScoped),
  );
  impl_provide_factory!(
    tagged: provide_tagged_scoped, provide_named_tagged_scoped, TaggedScoped;
    async_tagged: provide_tagged_scoped_async, provide_named_tagged_scoped_async, AsyncTaggedScoped
  );
  pub fn provide_private_factory<S: Service, F: Fn(&Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(&self, lifetime: MultiLifetime, factory: F) -> Result<Disposable, CoreError> {
    let f = box_sync_factory(factory);
    let src = match lifetime {
      MultiLifetime::Lazy => SlotSource::Lazy(f),
      MultiLifetime::Transient => SlotSource::Transient(f),
      MultiLifetime::Scoped => SlotSource::Scoped(f),
    };
    self.provide_typed::<S>(src, ServiceVisibility::Private)
  }
  pub fn provide_private_factory_async<S: Service, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<S>, CoreError>> + Send + 'static>(
    &self, lifetime: MultiLifetime, factory: F,
  ) -> Result<Disposable, CoreError> {
    let f = box_async_factory(factory);
    let src = match lifetime {
      MultiLifetime::Lazy => SlotSource::AsyncLazy(f),
      MultiLifetime::Transient => SlotSource::AsyncTransient(f),
      MultiLifetime::Scoped => SlotSource::AsyncScoped(f),
    };
    self.provide_typed::<S>(src, ServiceVisibility::Private)
  }
  pub fn provide_alias<S: Service>(&self, target: impl AsRef<str>) -> Result<Disposable, CoreError> {
    self.provide_typed::<S>(SlotSource::Data(self.alias_data(target.as_ref())), ServiceVisibility::Public)
  }
  pub fn provide_private_alias<S: Service>(&self, target: impl AsRef<str>) -> Result<Disposable, CoreError> {
    self.provide_typed::<S>(SlotSource::Data(self.alias_data(target.as_ref())), ServiceVisibility::Private)
  }
  pub fn provide_named_alias(&self, alias: impl AsRef<str>, target: impl AsRef<str>) -> Result<Disposable, CoreError> {
    self.provide_slot(Arc::from(alias.as_ref()), None, SlotSource::Data(self.alias_data(target.as_ref())), None, true, ServiceVisibility::Public)
  }
  pub fn provide_named_private_alias(&self, alias: impl AsRef<str>, target: impl AsRef<str>) -> Result<Disposable, CoreError> {
    self.provide_slot(Arc::from(alias.as_ref()), None, SlotSource::Data(self.alias_data(target.as_ref())), None, true, ServiceVisibility::Private)
  }
  pub fn set_service<S: Service>(&self, value: Arc<S>) -> Result<(), CoreError> {
    self.set_inner(S::NAME, Some(TypeId::of::<S>()), &(value as AnyArc), S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn))
  }
  pub fn on_service<F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.on_default::<ServiceEvent, _>(l)
  }
  fn provide_typed<S: Service>(&self, src: SlotSource, visibility: ServiceVisibility) -> Result<Disposable, CoreError> {
    self.provide_slot(Arc::from(S::NAME), Some(TypeId::of::<S>()), src, S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn), true, visibility)
  }
  fn alias_data(&self, target: &str) -> SlotData {
    let target: Arc<str> = Arc::from(target);
    SlotData::Alias { target_hash: hash_str_const(&target), target_realm: self.realm_id(&target), target }
  }
  pub fn set_named<T: Any + Send + Sync + 'static>(&self, name: impl AsRef<str>, value: Arc<T>) -> Result<(), CoreError> {
    let (nr, val): (&str, AnyArc) = (name.as_ref(), value);
    match self.set_inner(nr, None, &val, None) {
      Err(CoreError::CannotSetWithoutProvide(_)) => match self.provide_slot(Arc::from(nr), None, SlotSource::Data(SlotData::Eager(Arc::clone(&val))), None, false, ServiceVisibility::Public) {
        Ok(_) => Ok(()),
        Err(CoreError::AlreadyRegistered { .. }) => self.set_inner(nr, None, &val, None),
        Err(e) => Err(e),
      },
      res => res,
    }
  }
  fn set_inner(&self, name: &str, typed_key: Option<TypeId>, value: &AnyArc, check: Option<ValueCheckFn>) -> Result<(), CoreError> {
    self.fiber().assert_running_generation(self.generation()).map_err(|_| CoreError::InactiveContext(name.to_owned()))?;
    let (inner, realm) = (&self.inner.root.services, self.realm_id(name));
    let si = inner.shard_idx(hash_str_const(name), realm);
    let check_owner = |entry: &SlotEntry| -> Result<(), CoreError> {
      let binding = &entry.binding;
      if binding.ctx.fiber().id() != self.fiber().id() {
        Err(CoreError::CannotSetInMultipleFibers(name.to_owned()))
      } else if binding.ctx.generation() != self.generation() || self.fiber().assert_running_generation(self.generation()).is_err() {
        Err(CoreError::InactiveContext(name.to_owned()))
      } else {
        Ok(())
      }
    };
    let old = loop {
      let (published, dec_ver) = if inner.decorators.get().is_some() {
        let Some(entry) = inner.by_name[si].load().get(name, realm).and_then(|c| c.load_full()).filter(|e| !matches!(e.data, SlotData::Reserved)) else {
          return Err(CoreError::CannotSetWithoutProvide(name.to_owned()));
        };
        check_owner(&entry)?;
        inner.compose_for_slot(name, realm, Arc::clone(value), &entry.binding.ctx, entry.binding.visibility)?
      } else {
        (Arc::clone(value), 0)
      };
      let (_w, guard) = (lock(&inner.shard_locks[si]), inner.by_name[si].load());
      let Some(entry) = guard.get(name, realm).and_then(|c| c.load_full()).filter(|e| !matches!(e.data, SlotData::Reserved)) else {
        return Err(CoreError::CannotSetWithoutProvide(name.to_owned()));
      };
      check_owner(&entry)?;
      if inner.decorator_version(name, realm) != dec_ver {
        continue;
      }
      let binding = &entry.binding;
      let old_val = std::mem::replace(&mut *write(&binding.val), (SlotData::Eager(Arc::clone(value)), typed_key, check));
      binding.base_ver.fetch_add(1, Ordering::Release);
      let removed_old = (old_val.1 != typed_key).then(|| old_val.1.and_then(|t| inner.remove_type_slot(si, t, realm, binding.id))).flatten();
      let new_entry = Arc::new(SlotEntry { data: SlotData::Eager(published), typed_key, check, ..(*entry).clone() });
      break (binding.id, binding.visibility, old_val, removed_old, inner.write_slot(si, &guard, &binding.name, realm, typed_key, new_entry));
    };
    if let SlotData::Alias { target, target_realm, .. } = &old.2.0 {
      inner.remove_reverse_alias(target, *target_realm, old.0);
    }
    let visibility = old.1;
    drop(old);
    self.fiber().is_ready().then(|| inner.notify_service_change(self, name, realm, visibility));
    Ok(())
  }
  fn provide_slot(
    &self, name: Arc<str>, typed_key: Option<TypeId>, src: SlotSource, check: Option<ValueCheckFn>, register_contender: bool, visibility: ServiceVisibility,
  ) -> Result<Disposable, CoreError> {
    let (inner, realm, fiber) = (&self.inner.root.services, self.realm_id(&name), self.fiber());
    if let SlotSource::Data(SlotData::Alias { target, target_hash, target_realm }) = &src {
      inner.check_alias_cycle(&name, realm, target, *target_hash, *target_realm, Some(fiber.name()))?;
    }
    fiber.assert_running_generation(self.generation())?;
    let binding_id = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
    let data = match src {
      SlotSource::Data(d) => d,
      SlotSource::Lazy(f) => SlotData::Lazy(Arc::new(LazySlot::new(f, binding_id, Arc::clone(&name), self.clone()))),
      SlotSource::Transient(f) => SlotData::Transient(Arc::new(FactorySlot::new(f, binding_id, Arc::clone(&name), self.clone()))),
      SlotSource::Scoped(f) => SlotData::Scoped(Arc::new(FactorySlot::new(f, binding_id, Arc::clone(&name), self.clone()))),
      SlotSource::TaggedScoped(tag, f) => SlotData::Scoped(Arc::new(FactorySlot::new_tagged(f, binding_id, Arc::clone(&name), self.clone(), tag))),
      SlotSource::AsyncLazy(f) => SlotData::AsyncLazy(Arc::new(LazySlot::new(f, binding_id, Arc::clone(&name), self.clone()))),
      SlotSource::AsyncTransient(f) => SlotData::AsyncTransient(Arc::new(FactorySlot::new(f, binding_id, Arc::clone(&name), self.clone()))),
      SlotSource::AsyncScoped(f) => SlotData::AsyncScoped(Arc::new(FactorySlot::new(f, binding_id, Arc::clone(&name), self.clone()))),
      SlotSource::AsyncTaggedScoped(tag, f) => SlotData::AsyncScoped(Arc::new(FactorySlot::new_tagged(f, binding_id, Arc::clone(&name), self.clone(), tag))),
    };
    if !fiber.is_root() {
      fiber.validate_provide(&name, realm)?;
    }
    let name_hash = hash_str_const(&name);
    let (si, binding) = (inner.shard_idx(name_hash, realm), ServiceBinding::new(binding_id, name_hash, Arc::clone(&name), self.clone(), realm, visibility, (data.clone(), typed_key, check)));
    let alias_info = match &data {
      SlotData::Alias { target, target_hash, target_realm } => Some((Arc::clone(target), *target_hash, *target_realm)),
      _ => None,
    };
    let (conflict, old_slot, slot_entry) = loop {
      let (pub_data, dec_ver) = match &data {
        SlotData::Eager(base)
          if inner.decorators.get().is_some()
            && inner.by_name[si].load().get(&name, realm).and_then(|c| c.load_full()).is_none_or(|e| matches!(e.data, SlotData::Reserved) && e.provider.id() == fiber.id()) =>
        {
          let (published, ver) = inner.compose_for_slot(&name, realm, Arc::clone(base), self, visibility)?;
          (SlotData::Eager(published), ver)
        }
        _ => (data.clone(), 0),
      };
      let slot_entry = Arc::new(SlotEntry { provider_is_root: fiber.is_root(), visibility, data: pub_data, typed_key, check, binding: Arc::clone(&binding), provider: fiber.clone() });
      let (_w, guard) = (lock(&inner.shard_locks[si]), inner.by_name[si].load());
      if let Some(ex) = guard.get(&name, realm).and_then(|c| c.load_full()).filter(|e| !(matches!(e.data, SlotData::Reserved) && e.provider.id() == fiber.id())) {
        let ex = &ex.binding;
        let registered = register_contender && !fiber.is_root() && ex.ctx.fiber().id() != fiber.id();
        if registered {
          inner.register_contenders(fiber, [(&name, realm)]);
        }
        break (Some((ex.ctx.fiber().name(), registered)), None, slot_entry);
      }
      if matches!(&data, SlotData::Eager(_)) && inner.decorator_version(&name, realm) != dec_ver {
        continue;
      }
      break (None, Some(inner.write_slot(si, &guard, &name, realm, typed_key, Arc::clone(&slot_entry))), slot_entry);
    };
    drop(old_slot);
    if let Some((owner_name, registered)) = conflict {
      if registered && !fiber.record_contender_key(&name, realm) {
        inner.remove_contender(fiber.id(), &[(Arc::clone(&name), realm)]);
      }
      return Err(CoreError::AlreadyRegistered { service: name.as_ref().to_owned(), owner: owner_name });
    }
    let rollback = || (_ = inner.unregister_binding(&binding, false, None), inner.wake_contenders(&binding.name, binding.realm)).0;
    if let Some((target, target_hash, target_realm)) = alias_info {
      let mut rev = write(&inner.reverse_aliases);
      rev.with_entry_or_default(Arc::clone(&target), target_realm, |m| m.insert(slot_entry.binding.id, slot_entry));
      inner.alias_count.store(rev.len(), Ordering::Release);
      drop(rev);
      if let Err(err) = inner.check_alias_cycle(&name, realm, &target, target_hash, target_realm, Some(fiber.name())) {
        return Err((rollback(), err).1);
      }
    }
    fiber
      .attach_provider(self, Arc::clone(inner), Arc::clone(&binding), EffectLabel::Shared(name))
      .map(|disp| (fiber.is_ready().then(|| inner.notify_service_change(self, &binding.name, realm, visibility)), disp).1)
      .inspect_err(|_| rollback())
  }
}

impl ServiceRegistryInner {
  fn register_contenders<'a>(&self, fiber: &Fiber, keys: impl IntoIterator<Item = (&'a Arc<str>, RealmId)>) {
    let (mut cs, weak) = (lock(&self.contenders), fiber.downgrade());
    for (name, realm) in keys {
      prune_realm_map(&mut cs, name, realm, None, Some(weak_alive));
      cs.with_entry_or_default(Arc::clone(name), realm, |m| m.insert(fiber.id(), weak.clone()));
    }
    self.contender_count.store(cs.len(), Ordering::Release);
  }
  #[inline]
  pub(crate) fn is_slot_occupied_by_other(&self, name: &str, realm: RealmId, fiber_id: u64) -> bool {
    self.by_name[self.shard_idx(hash_str_const(name), realm)].load().get(name, realm).and_then(|c| c.load_full()).is_some_and(|e| e.provider.id() != fiber_id)
  }
  #[inline]
  pub(crate) fn reserve_slots(&self, fiber: &Fiber, ctx: &Context, provide: &[String]) -> Result<Vec<ReservedSlot>, Vec<String>> {
    struct ReserveTarget {
      name: Arc<str>,
      name_hash: u64,
      realm: RealmId,
      shard_idx: usize,
    }
    let mut targets: Vec<ReserveTarget> = Vec::with_capacity(provide.len());
    for name in provide {
      let realm = ctx.realm_id(name);
      if !targets.iter().any(|t| t.realm == realm && t.name.as_ref() == name.as_str()) {
        let name_hash = hash_str_const(name);
        targets.push(ReserveTarget { name: Arc::from(name.as_str()), name_hash, realm, shard_idx: self.shard_idx(name_hash, realm) });
      }
    }
    let mut shards: Vec<usize> = targets.iter().map(|t| t.shard_idx).collect();
    shards.sort_unstable();
    shards.dedup();
    let (res, contender_keys) = {
      let _guards: Vec<_> = shards.iter().map(|&si| lock(&self.shard_locks[si])).collect();
      let mut contended_keys: Vec<(Arc<str>, RealmId)> = Vec::new();
      for target in &targets {
        if self.by_name[target.shard_idx].load().get(&target.name, target.realm).and_then(|c| c.load_full()).is_some_and(|ex| ex.provider.id() != fiber.id()) {
          contended_keys.push((Arc::clone(&target.name), target.realm));
        }
      }
      if !contended_keys.is_empty() {
        self.register_contenders(fiber, contended_keys.iter().map(|(n, r)| (n, *r)));
        let names = contended_keys.iter().map(|(n, _)| n.as_ref().to_owned()).collect();
        (Err(names), contended_keys)
      } else {
        let mut reserved = Vec::with_capacity(targets.len());
        for ReserveTarget { name, name_hash, realm, shard_idx: si } in targets {
          let guard = self.by_name[si].load();
          if let Some(ex) = guard.get(&name, realm).and_then(|c| c.load_full()) {
            if matches!(ex.data, SlotData::Reserved) && ex.provider.id() == fiber.id() {
              reserved.push((name, realm, ex.binding.id));
            }
            continue;
          }
          let bid = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
          let binding = ServiceBinding::new(bid, name_hash, Arc::clone(&name), ctx.clone(), realm, ServiceVisibility::Public, (SlotData::Reserved, None, None));
          let entry =
            Arc::new(SlotEntry { provider_is_root: fiber.is_root(), visibility: ServiceVisibility::Public, data: SlotData::Reserved, typed_key: None, check: None, binding, provider: fiber.clone() });
          drop(self.write_slot(si, &guard, &name, realm, None, entry));
          reserved.push((name, realm, bid));
        }
        (Ok(reserved), Vec::new())
      }
    };
    if !contender_keys.is_empty() && !fiber.record_contender_keys(&contender_keys) {
      self.remove_contender(fiber.id(), &contender_keys);
    }
    res
  }
  #[inline]
  pub(crate) fn release_reservations(&self, reserved: &[ReservedSlot], wake: bool) -> Vec<(Arc<str>, RealmId)> {
    let mut released = Vec::new();
    for (name, realm, bid) in reserved {
      let si = self.shard_idx(hash_str_const(name), *realm);
      let removed = {
        let (_w, cur) = (lock(&self.shard_locks[si]), self.by_name[si].load());
        cur.get(name, *realm).and_then(|cell| {
          let e = cell.load_full().filter(|e| matches!(e.data, SlotData::Reserved) && e.binding.id == *bid)?;
          Some((e, cell.swap(None)))
        })
      };
      if removed.is_some() {
        released.push((Arc::clone(name), *realm));
      }
    }
    if wake {
      for (name, realm) in &released {
        self.wake_contenders(name, *realm);
      }
    }
    released
  }
  #[inline]
  pub(crate) fn snapshot_services(&self) -> Vec<ServiceInfo> {
    let mut entries = Vec::new();
    for shard in &self.by_name {
      let map = shard.load();
      for cell in map.values() {
        if let Some(entry) = cell.load_full().filter(|e| !matches!(e.data, SlotData::Reserved)) {
          entries.push(entry);
        }
      }
    }
    let decorators = self.decorators.get();
    let mut out: Vec<ServiceInfo> = entries
      .iter()
      .map(|e| ServiceInfo {
        name: e.binding.name.as_ref().to_owned(),
        realm: e.binding.realm,
        provider_fiber_id: e.provider.id(),
        kind: e.data.kind(),
        visibility: e.visibility,
        alias_target: e.data.alias_target(),
        aliases: Vec::new(),
        contenders: Vec::new(),
        decorators: decorators.map_or_else(Vec::new, |d| d.inspect_info(&e.binding.name, e.binding.realm)),
      })
      .collect();
    if self.alias_count.load(Ordering::Acquire) > 0 {
      let rev = read(&self.reverse_aliases);
      for info in &mut out {
        if let Some(bucket) = rev.get(&info.name, info.realm) {
          info.aliases = bucket.values().map(|a| ServiceTarget { name: a.binding.name.as_ref().to_owned(), realm: a.binding.realm }).collect();
          info.aliases.sort_unstable();
          info.aliases.dedup();
        }
      }
    }
    if self.contender_count.load(Ordering::Acquire) > 0 {
      let cs = lock(&self.contenders);
      for info in &mut out {
        if let Some(bucket) = cs.get(&info.name, info.realm) {
          info.contenders = bucket.iter().filter(|(_, w)| w.is_alive()).map(|(&id, _)| id).collect();
          info.contenders.sort_unstable();
          info.contenders.dedup();
        }
      }
    }
    out.sort_unstable_by(|a, b| a.name.cmp(&b.name).then_with(|| a.realm.cmp(&b.realm)).then_with(|| a.provider_fiber_id.cmp(&b.provider_fiber_id)));
    out
  }
  #[inline]
  pub(crate) fn resolve_provider_fiber_id(&self, name: &str, realm: RealmId) -> Option<u64> {
    let (mut cur_name, mut cur_hash, mut cur_realm) = (Cow::Borrowed(name), hash_str_const(name), realm);
    for _ in 0..=MAX_ALIAS_HOPS {
      let entry = self.by_name[self.shard_idx(cur_hash, cur_realm)].load().get(cur_name.as_ref(), cur_realm).and_then(|c| c.load_full())?;
      if matches!(entry.data, SlotData::Reserved) || !entry.provider.is_ready() {
        return None;
      }
      match &entry.data {
        SlotData::Alias { target, target_hash, target_realm } => (cur_name, cur_hash, cur_realm) = (Cow::Owned(target.as_ref().to_owned()), *target_hash, *target_realm),
        _ => return Some(entry.provider.id()),
      }
    }
    None
  }
}

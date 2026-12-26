use crate::{
  context::Context,
  fiber::{Disposable, Fiber, FiberInner},
  reflect::{Inject, RealmId, check_admission_hashed, declared_provisions, resolve_admission_hashed},
  utils::{
    AnyArc, CachePadded, CoreError, EffectLabel, FastMap, RealmMap, SingleOrMap, hash_seed, hash_str_const,
    lock::{lock, read, write},
    pack_short_name,
  },
};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::{
  any::{Any, TypeId, type_name},
  cell::{Cell, RefCell},
  fmt,
  ops::Deref,
  panic::AssertUnwindSafe,
  sync::{
    Arc, LazyLock, Mutex, OnceLock, RwLock, Weak,
    atomic::{AtomicU64, AtomicUsize, Ordering},
  },
};
use tokio::sync::Notify;

type ValueCheckFn = fn(&(dyn Any + Send + Sync), &Context) -> bool;
static NEXT_BINDING_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_REG_ID: AtomicU64 = AtomicU64::new(1);

#[macro_export]
macro_rules! impl_service {
  ($ty:ty => $name:expr $(,)?) => { $crate::impl_service!($ty => $name, ()); };
  ($ty:ty => $name:expr, $meta:ty $(,)?) => { impl $crate::Service for $ty { const NAME: &'static str = $name; type Metadata = $meta; } };
}
fn typed_check<S: Service>(value: &(dyn Any + Send + Sync), ctx: &Context) -> bool {
  value.downcast_ref::<S>().is_some_and(|s| s.check(ctx))
}

pub trait Service: Any + Send + Sync + 'static {
  const NAME: &'static str;
  const HAS_CHECK: bool = false;
  type Metadata: Clone + Default + Send + Sync + 'static;
  #[inline]
  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    values.last().cloned().unwrap_or_default()
  }
  #[inline]
  fn resolve_intercept(&self, ctx: &Context) -> Self::Metadata {
    self.resolve_intercept_with_caller(ctx, None)
  }
  #[inline]
  fn resolve_intercept_with_caller(&self, use_site: &Context, caller: Option<&Context>) -> Self::Metadata {
    let target = caller.unwrap_or(use_site);
    let leading = (!target.is_root())
      .then(|| {
        let (f, _) = check_admission_hashed(target, Self::NAME, const { hash_str_const(Self::NAME) }, const { pack_short_name(Self::NAME) })?;
        let f = f?;
        let d = read(&f.inner.data);
        (!d.provisions.contains(Self::NAME, target.realm_id(Self::NAME))).then(|| d.inject.get_metadata::<Self::Metadata>(Self::NAME))?
      })
      .flatten();
    use_site.with_intercepts::<Self::Metadata, _>(Self::NAME, leading, |vals| self.merge_intercept(vals))
  }
  fn filter(&self, service_ctx: &Context, target: &Context) -> bool {
    service_ctx.realm_id(Self::NAME) == target.realm_id(Self::NAME)
  }
  fn check(&self, _dependent_ctx: &Context) -> bool {
    true
  }
}

pub trait CallableService: Service {
  type Input;
  type Output;
  fn invoke(&self, scope: &Scoped<Self>, input: Self::Input) -> Self::Output;
}

pub struct Scoped<T: ?Sized> {
  service: Arc<T>,
  use_site: Context,
  caller: Option<Context>,
}
impl<T: ?Sized> Clone for Scoped<T> {
  fn clone(&self) -> Self {
    self.extend(Arc::clone(&self.service))
  }
}
impl<T: Service> Scoped<T> {
  getters! { |s| pub fn resolve_intercept(&self) -> T::Metadata => s.service.resolve_intercept_with_caller(&s.use_site, Some(s.caller())); }
}
impl<T: CallableService> Scoped<T> {
  getters! { |s| pub fn call(&self, input: T::Input) -> T::Output => s.service.invoke(s, input); }
}
impl<T: ?Sized> Deref for Scoped<T> {
  type Target = T;
  #[inline(always)]
  fn deref(&self) -> &Self::Target {
    &self.service
  }
}
impl<T: ?Sized> fmt::Debug for Scoped<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Scoped").field("service", &type_name::<T>()).field("use_site", &self.use_site).field("caller", self.caller()).finish()
  }
}
impl<T: ?Sized> Scoped<T> {
  pub fn into_inner(self) -> Arc<T> {
    self.service
  }
  getters! { |s|
    pub fn inner(&self) -> &Arc<T> => &s.service;
    pub fn caller(&self) -> &Context => s.caller.as_ref().unwrap_or(&s.use_site);
    pub fn extend[U: ?Sized](&self, derived: Arc<U>) -> Scoped<U> => Scoped { service: derived, use_site: s.use_site.clone(), caller: s.caller.clone() };
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceChangePayload {
  pub name: String,
  pub realm: RealmId,
}
crate::event_key!(pub ServiceEvent => "service", ServiceChangePayload);

type LazyFactoryFn = dyn Fn(&Context) -> Result<AnyArc, CoreError> + Send + Sync;

thread_local! {
  static ACTIVE_LAZY_INITS: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

struct LazyInitGuard {
  binding_id: u64,
}
impl Drop for LazyInitGuard {
  fn drop(&mut self) {
    let _ = ACTIVE_LAZY_INITS.try_with(|active| {
      let mut stack = active.borrow_mut();
      if let Some(pos) = stack.iter().rposition(|&id| id == self.binding_id) {
        stack.remove(pos);
      }
    });
  }
}

struct LazySlot {
  value: OnceLock<AnyArc>,
  init_lock: Mutex<()>,
  factory: Box<LazyFactoryFn>,
  binding_id: u64,
  name: Arc<str>,
  provider_ctx: Context,
}
impl LazySlot {
  fn get_or_init(&self) -> Result<AnyArc, CoreError> {
    if let Some(val) = self.value.get() {
      return Ok(Arc::clone(val));
    }
    let reentrant = ACTIVE_LAZY_INITS.try_with(|active| active.borrow().contains(&self.binding_id)).unwrap_or(false);
    if reentrant {
      return Err(CoreError::CircularDependency { component: Some(self.provider_ctx.fiber().name()), cycle: vec![self.name.as_ref().to_owned(), self.name.as_ref().to_owned()] });
    }
    let _init_guard = lock(&self.init_lock);
    if let Some(val) = self.value.get() {
      return Ok(Arc::clone(val));
    }
    let _ = ACTIVE_LAZY_INITS.try_with(|active| active.borrow_mut().push(self.binding_id));
    let _reentry = LazyInitGuard { binding_id: self.binding_id };
    match std::panic::catch_unwind(AssertUnwindSafe(|| (self.factory)(&self.provider_ctx))) {
      Ok(Ok(val)) => {
        let _ = self.value.set(Arc::clone(&val));
        Ok(val)
      }
      Ok(Err(err)) => Err(err),
      Err(payload) => Err(CoreError::from_panic(payload, &self.name)),
    }
  }
}

#[derive(Clone)]
enum SlotData {
  Eager(AnyArc),
  Lazy(Arc<LazySlot>),
}
impl SlotData {
  #[inline]
  fn as_eager(&self) -> Option<&AnyArc> {
    match self {
      Self::Eager(v) => Some(v),
      Self::Lazy(_) => None,
    }
  }
}

struct SlotValue {
  data: SlotData,
  typed_key: Option<TypeId>,
  check: Option<ValueCheckFn>,
}
#[derive(Default)]
pub(super) struct ServiceDependents {
  unregistered: bool,
  pub(super) map: SingleOrMap<u64, Fiber>,
}
pub(super) struct ServiceBinding {
  pub(super) id: u64,
  pub(super) name_hash: u64,
  pub(super) name: Arc<str>,
  pub(super) ctx: Context,
  pub(super) realm: RealmId,
  val: RwLock<SlotValue>,
  pub(super) dependents: Mutex<ServiceDependents>,
  pub(super) release_notify: Notify,
}
impl ServiceBinding {
  getters! { |s|
    pub(super) fn try_add_dependent(&self, fiber: &Fiber, svcs: &ServiceRegistryInner) -> bool => {
      let mut d = lock(&s.dependents);
      !d.unregistered && s.ctx.fiber().is_ready() && svcs.has_binding_id(&s.name, s.realm, s.id) && { if d.map.get(&fiber.id()).is_none() { d.map.insert(fiber.id(), fiber.clone()); } true }
    };
    pub(super) fn remove_dependent(&self, fiber_id: u64) => { let empty = { let mut d = lock(&s.dependents); d.map.remove(&fiber_id).is_some() && d.map.is_empty() }; if empty { s.release_notify.notify_waiters(); } };
  }
  async_getters! { |s| pub(super) async fn wait_dependents_empty(&self) => if !lock(&s.dependents).map.is_empty() { s.ctx.inner.root.runtime.wait_until(&s.release_notify, || lock(&s.dependents).map.is_empty()).await; }; }
}

fns! {
  #[inline(always)] fn provider_visible_to(provider_is_root: bool, provider: &Fiber, ctx: &Context) -> bool => provider_is_root || provider.is_ready() || provider.is_ancestor_of(ctx.fiber());
  fn prune_weak_bucket(map: &mut WeakFiberBuckets, name: &str, realm: RealmId, remove_fid: Option<u64>, drop_dead: bool) => if map.get_mut(name, realm).is_some_and(|b| { if let Some(fid) = remove_fid { b.remove(&fid); }; if drop_dead { b.retain(|_, w| w.strong_count() > 0); } b.is_empty() }) { map.remove(name, realm); };
  #[inline(always)] fn svc_tls_idx(reg_id: u64, name_hash: u64, iso_id: u64) -> usize => { let h = reg_id.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ name_hash ^ iso_id.wrapping_mul(0x517c_c1b7_2722_0a95); ((h ^ (h >> 32)) as usize) & (SVC_TLS_SIZE - 1) };
}

#[derive(Clone)]
struct SlotEntry {
  provider_is_root: bool,
  data: SlotData,
  typed_key: Option<TypeId>,
  check: Option<ValueCheckFn>,
  binding: Arc<ServiceBinding>,
  provider: Fiber,
}
type WeakFiberBuckets = RealmMap<FastMap<u64, Weak<FiberInner>>>;
impl SlotEntry {
  fns! { #[inline] fn new(binding: Arc<ServiceBinding>, provider: Fiber, data: SlotData, typed_key: Option<TypeId>, check: Option<ValueCheckFn>) -> Self => Self { provider_is_root: provider.is_root(), data, typed_key, check, binding, provider }; }
  getters! { |s| #[inline] fn visible_to(&self, ctx: &Context) -> bool => provider_visible_to(s.provider_is_root, &s.provider, ctx); }
}

const SVC_SHARDS: usize = 128;
const SVC_TLS_SIZE: usize = 16;

struct SvcTlsSlot {
  reg_id: Cell<u64>,
  iso_id: Cell<u64>,
  tid: Cell<TypeId>,
  realm: Cell<RealmId>,
  adm_fiber_id: Cell<u64>,
  adm_ep_tag: Cell<u64>,
  shard_and_flags: Cell<u32>,
}
impl SvcTlsSlot {
  const fn empty() -> Self {
    Self {
      reg_id: Cell::new(0),
      iso_id: Cell::new(0),
      tid: Cell::new(TypeId::of::<()>()),
      realm: Cell::new(RealmId::SHARED),
      adm_fiber_id: Cell::new(u64::MAX),
      adm_ep_tag: Cell::new(0),
      shard_and_flags: Cell::new(0),
    }
  }
  fns! {
    #[inline(always)] fn pack_ep(struct_ep: u64, svc_ep: u64) -> u64 => struct_ep ^ svc_ep.rotate_left(32);
    #[inline(always)] fn pack_sf(shard_idx: usize, need_active: bool) -> u32 => (shard_idx as u32) | ((need_active as u32) << 31);
  }
}
thread_local! {
  static SVC_TLS_CACHE: [SvcTlsSlot; SVC_TLS_SIZE] = const { [const { SvcTlsSlot::empty() }; SVC_TLS_SIZE] };
}

#[derive(Clone, Default)]
struct NamedShard(SingleOrMap<Arc<str>, SingleOrMap<RealmId, Arc<SlotEntry>>>);
impl NamedShard {
  getters! { |s| #[inline(always)] fn get(&self, name: &str, realm: RealmId) -> Option<&Arc<SlotEntry>> => s.0.get(name)?.get(&realm); }
  mut_methods! { |s|
    fn insert(&mut self, name: Arc<str>, realm: RealmId, entry: Arc<SlotEntry>) => match s.0.get_mut(name.as_ref()) { Some(slot) => _ = slot.insert(realm, entry), None => _ = s.0.insert(name, SingleOrMap::Single(realm, entry)) };
    fn remove(&mut self, name: &str, realm: RealmId) => if s.0.get_mut(name).is_some_and(|slot| { slot.remove(&realm); slot.is_empty() }) { s.0.remove(name); };
  }
}

#[derive(Clone)]
struct TypedEntry {
  provider_is_root: bool,
  value: AnyArc,
  check: Option<ValueCheckFn>,
  binding_id: u64,
  provider: Fiber,
}
impl TypedEntry {
  fns! { #[inline] fn from_eager(e: &SlotEntry, value: &AnyArc) -> Self => Self { provider_is_root: e.provider_is_root, value: Arc::clone(value), check: e.check, binding_id: e.binding.id, provider: e.provider.clone() }; }
  getters! { |s| #[inline(always)] fn visible_to(&self, ctx: &Context) -> bool => provider_visible_to(s.provider_is_root, &s.provider, ctx); }
}

type TypedShard = SingleOrMap<(TypeId, RealmId), TypedEntry>;
static EMPTY_NAMED_SHARD: LazyLock<Arc<NamedShard>> = LazyLock::new(|| Arc::new(NamedShard::default()));
static EMPTY_TYPED_SHARD: LazyLock<Arc<TypedShard>> = LazyLock::new(|| Arc::new(TypedShard::Empty));

#[derive(Clone, Copy)]
struct SlotLookup<'a> {
  name: &'a str,
  name_hash: u64,
  typed: Option<TypeId>,
  realm: RealmId,
  iso_id: u64,
  adm_cache: (u64, u64, u64, bool),
}

pub(super) struct ServiceRegistryInner {
  id: u64,
  seed: u64,
  shard_locks: [CachePadded<Mutex<()>>; SVC_SHARDS],
  by_name: [CachePadded<ArcSwap<NamedShard>>; SVC_SHARDS],
  by_type: [CachePadded<ArcSwap<TypedShard>>; SVC_SHARDS],
  watcher_count: CachePadded<AtomicUsize>,
  watchers: RwLock<WeakFiberBuckets>,
  contender_count: AtomicUsize,
  contenders: Mutex<WeakFiberBuckets>,
}
impl Default for ServiceRegistryInner {
  fn default() -> Self {
    Self {
      id: NEXT_REG_ID.fetch_add(1, Ordering::Relaxed),
      seed: hash_seed(),
      shard_locks: std::array::from_fn(|_| CachePadded(Mutex::new(()))),
      by_name: std::array::from_fn(|_| CachePadded(ArcSwap::new(Arc::clone(&EMPTY_NAMED_SHARD)))),
      by_type: std::array::from_fn(|_| CachePadded(ArcSwap::new(Arc::clone(&EMPTY_TYPED_SHARD)))),
      watcher_count: CachePadded(AtomicUsize::new(0)),
      watchers: RwLock::new(RealmMap::default()),
      contender_count: AtomicUsize::new(0),
      contenders: Mutex::new(RealmMap::default()),
    }
  }
}
impl ServiceRegistryInner {
  fns! {
    #[inline] fn check_and_apply[T: Any + Send + Sync + 'static, R](ctx: &Context, name: &str, value: &AnyArc, check: Option<ValueCheckFn>, f: impl FnOnce(&AnyArc, &T) -> R) -> Result<R, CoreError> => if check.is_some_and(|c| !c(value.as_ref(), ctx)) { Err(CoreError::NotProvided(name.to_owned())) } else { value.downcast_ref::<T>().map(|s| f(value, s)).ok_or_else(|| CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() }) };
    #[inline(always)] fn downcast_scoped[T: Any + Send + Sync + 'static](name: &str, res: Result<Option<Scoped<T>>, CoreError>) -> Result<Scoped<T>, CoreError> => res?.ok_or_else(|| CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() });
    fn reevaluate_all(first: Option<Fiber>, rest: Vec<Fiber>) => first.into_iter().chain(rest).for_each(|f| f.trigger_reevaluate());
  }
  getters! { |s|
    #[inline(always)] fn shard_idx(&self, name_hash: u64, realm: RealmId) -> usize => { let h = if realm.raw() == 0 { name_hash ^ s.seed } else { (name_hash ^ s.seed ^ realm.raw().wrapping_mul(0x517c_c1b7_2722_0a95)).wrapping_mul(0x517c_c1b7_2722_0a95) }; ((h ^ (h >> 32)) as usize) & (SVC_SHARDS - 1) };
    #[inline] fn name_shard(&self, name: &str, realm: RealmId) -> (u64, usize) => { let h = hash_str_const(name); (h, s.shard_idx(h, realm)) };
    #[inline(always)] fn lookup_tls_shard(&self, name_hash: u64, tid: TypeId, iso_id: u64, adm: Option<(u64, u64, &Fiber)>) -> Option<(usize, RealmId)> => {
      let tls_idx = svc_tls_idx(s.id, name_hash, iso_id);
      SVC_TLS_CACHE.with(|c| {
        let sl = &c[tls_idx];
        if sl.reg_id.get() == s.id && sl.iso_id.get() == iso_id && sl.tid.get() == tid {
          let sf = sl.shard_and_flags.get();
          if adm.is_none_or(|(fid, ep_tag, fiber)| sl.adm_fiber_id.get() == fid && sl.adm_ep_tag.get() == ep_tag && ((sf >> 31) == 0 || fiber.is_active_or_unloading())) {
            return Some(((sf as usize) & (SVC_SHARDS - 1), sl.realm.get()));
          }
        }
        None
      })
    };
    #[inline(always)] fn fast_typed_slot[S: Service](&self, ctx: &Context) -> Option<(usize, TypeId, RealmId)> => {
      let (name_hash, tid, iso_id) = (const { hash_str_const(S::NAME) }, TypeId::of::<S>(), ctx.isolate_id());
      let (shard_idx, realm) = if ctx.is_root() { if iso_id == 0 { (s.shard_idx(name_hash, RealmId::SHARED), RealmId::SHARED) } else { s.lookup_tls_shard(name_hash, tid, iso_id, None)? } } else { let (fiber, (se, ve)) = (ctx.fiber(), ctx.inner.root.adm_epochs(name_hash)); s.lookup_tls_shard(name_hash, tid, iso_id, Some((fiber.id(), SvcTlsSlot::pack_ep(se, ve), fiber)))? };
      Some((shard_idx & (SVC_SHARDS - 1), tid, realm))
    };
    pub(super) fn has_binding_id(&self, name: &str, realm: RealmId, id: u64) -> bool => s.by_name[s.name_shard(name, realm).1].load().get(name, realm).is_some_and(|e| e.binding.id == id);
    fn notify_if_ready(&self, ctx: &Context, name: &str, realm: RealmId) => if ctx.fiber().is_ready() { s.notify_service_change(ctx, name, realm); };
    pub(super) fn notify_service_change(&self, ctx: &Context, name: &str, realm: RealmId) => s.notify_service_change_with_deps(ctx, name, realm, None, Vec::new());
    fn checked_resolve[T: Any + Send + Sync + 'static, R](&self, ctx: &Context, name: &str, typed: Option<TypeId>, f: impl FnOnce(&AnyArc, &T) -> R) -> Result<R, CoreError> => s.resolve_slot_hashed(ctx, name, hash_str_const(name), (!ctx.is_root()).then(|| pack_short_name(name)).flatten(), typed, |val, chk| Self::check_and_apply(ctx, name, val, chk, f));
    #[inline(always)] fn checked_resolve_typed[S: Service, R](&self, ctx: &Context, f: impl FnOnce(&AnyArc, &S) -> R) -> Result<R, CoreError> => {
      if let Some((si, tid, realm)) = s.fast_typed_slot::<S>(ctx) && let Some(e) = s.by_type[si & (SVC_SHARDS - 1)].load().get(&(tid, realm)) && e.visible_to(ctx) && let Some(svc) = e.value.downcast_ref::<S>() && (!S::HAS_CHECK || e.check.is_none() || svc.check(ctx)) { return Ok(f(&e.value, svc)); }
      s.checked_resolve_typed_slow::<S, R>(ctx, f)
    };
    #[cold] fn checked_resolve_typed_slow[S: Service, R](&self, ctx: &Context, f: impl FnOnce(&AnyArc, &S) -> R) -> Result<R, CoreError> => s.resolve_slot_hashed(ctx, S::NAME, const { hash_str_const(S::NAME) }, const { pack_short_name(S::NAME) }, Some(TypeId::of::<S>()), |val, chk| Self::check_and_apply(ctx, S::NAME, val, chk, f));
    #[inline(always)] fn resolve_typed[S: Service](&self, ctx: &Context) -> Result<Scoped<S>, CoreError> => {
      if let Some((si, tid, realm)) = s.fast_typed_slot::<S>(ctx)
        && let Some(e) = s.by_type[si & (SVC_SHARDS - 1)].load().get(&(tid, realm))
        && e.visible_to(ctx)
        && let Ok(service) = Arc::clone(&e.value).downcast::<S>()
        && (!S::HAS_CHECK || e.check.is_none() || service.check(ctx))
      {
        return Ok(Scoped { service, use_site: ctx.clone(), caller: None });
      }
      Self::downcast_scoped(S::NAME, s.checked_resolve_typed_slow::<S, _>(ctx, |v, _| Arc::clone(v).downcast::<S>().ok().map(|service| Scoped { service, use_site: ctx.clone(), caller: None })))
    };
    fn resolve[T: Any + Send + Sync + 'static](&self, ctx: &Context, name: &str, typed: Option<TypeId>) -> Result<Scoped<T>, CoreError> => Self::downcast_scoped(name, s.checked_resolve::<T, _>(ctx, name, typed, |v, _| Arc::clone(v).downcast::<T>().ok().map(|service| Scoped { service, use_site: ctx.clone(), caller: None })));
    #[inline] fn try_get[T: Any + Send + Sync + 'static](&self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>) -> Option<Scoped<T>> => {
      let (realm, si) = (ctx.realm_id(name), s.shard_idx(name_hash, ctx.realm_id(name)));
      let (val, check) = if let Some(tid) = typed && let Some(e) = s.by_type[si].load().get(&(tid, realm)) {
        e.visible_to(ctx).then(|| (Arc::clone(&e.value), e.check))?
      } else {
        let fetched = s.by_name[si].load().get(name, realm).and_then(|e| e.visible_to(ctx).then(|| (e.data.clone(), Arc::clone(&e.binding), e.check)))?;
        match fetched.0 {
          SlotData::Eager(v) => (v, fetched.2),
          SlotData::Lazy(lazy) => (s.materialize_slot(&fetched.1, &lazy).ok()?, fetched.2),
        }
      };
      let service = val.downcast::<T>().ok()?;
      check.is_none_or(|c| c(service.as_ref(), ctx)).then(|| Scoped { service, use_site: ctx.clone(), caller: None })
    };
    pub(super) fn remove_contender(&self, fid: u64, keys: &[(Arc<str>, RealmId)]) => if s.contender_count.load(Ordering::Acquire) != 0 { let mut cs = lock(&s.contenders); keys.iter().for_each(|(n, r)| prune_weak_bucket(&mut cs, n, *r, Some(fid), true)); s.contender_count.store(cs.len(), Ordering::Release); };
    pub(super) fn lookup_slot(&self, name: &str, realm: RealmId, check_ctx: &Context, strict: bool) -> Option<Arc<ServiceBinding>> => {
      let (b, data, c) = s.by_name[s.name_shard(name, realm).1].load().get(name, realm).and_then(|e| (e.provider.is_ready() || (!strict && e.provider.is_ancestor_of(check_ctx.fiber()))).then(|| (Arc::clone(&e.binding), e.data.clone(), e.check)))?;
      let v = match data {
        SlotData::Eager(v) => v,
        SlotData::Lazy(lazy) => s.materialize_slot(&b, &lazy).ok()?,
      };
      c.is_none_or(|f| f(v.as_ref(), check_ctx)).then_some(b)
    };
    pub(super) fn wake_contenders(&self, name: &str, realm: RealmId) => if s.contender_count.load(Ordering::Acquire) != 0 && s.by_name[s.name_shard(name, realm).1].load().get(name, realm).is_none() {
      let fibers: Vec<Fiber> = { let mut cs = lock(&s.contenders); let rm = cs.remove(name, realm); s.contender_count.store(cs.len(), Ordering::Release); rm.into_iter().flat_map(FastMap::into_values).filter_map(|w| w.upgrade().map(|inner| Fiber { inner })).collect() };
      fibers.into_iter().for_each(|f| f.retry_contender());
    };
    fn remove_type_slot(&self, shard_idx: usize, tid: TypeId, realm: RealmId, binding_id: u64) -> Option<Arc<TypedShard>> => { let (slot, cur) = (&s.by_type[shard_idx], s.by_type[shard_idx].load()); cur.get(&(tid, realm)).is_some_and(|e| e.binding_id == binding_id).then(|| { let mut next = (**cur).clone(); next.remove(&(tid, realm)); slot.swap(if next.is_empty() { Arc::clone(&EMPTY_TYPED_SHARD) } else { Arc::new(next) }) }) };
    fn write_slot(&self, shard_idx: usize, cur: &NamedShard, name: &Arc<str>, realm: RealmId, typed_key: Option<TypeId>, entry: Arc<SlotEntry>) -> (Arc<NamedShard>, Option<Arc<TypedShard>>) => {
      let old_typed = typed_key.and_then(|tid| entry.data.as_eager().map(|val| { let mut next = (**s.by_type[shard_idx].load()).clone(); next.insert((tid, realm), TypedEntry::from_eager(&entry, val)); s.by_type[shard_idx].swap(Arc::new(next)) }));
      let mut next = cur.clone(); next.insert(Arc::clone(name), realm, entry);
      (s.by_name[shard_idx].swap(Arc::new(next)), old_typed)
    };
    fn remove_from_table(&self, binding: &ServiceBinding) -> bool => {
      let si = s.shard_idx(binding.name_hash, binding.realm);
      let old = { let _w = lock(&s.shard_locks[si]); let cur = s.by_name[si].load(); cur.get(&binding.name, binding.realm).filter(|e| e.binding.id == binding.id).map(|e| { let ot = e.typed_key.and_then(|t| s.remove_type_slot(si, t, binding.realm, binding.id)); let mut next = (**cur).clone(); next.remove(&binding.name, binding.realm); let na = if next.0.is_empty() { Arc::clone(&EMPTY_NAMED_SHARD) } else { Arc::new(next) }; (s.by_name[si].swap(na), ot) }) };
      old.is_some()
    };
    pub(super) fn update_watchers(&self, fiber: &Fiber, ctx: &Context, old_inject: &Inject, new_inject: &Inject) => if !old_inject.is_empty() || !new_inject.is_empty() {
      let (mut w, fid, weak) = (write(&s.watchers), fiber.id(), Arc::downgrade(&fiber.inner));
      old_inject.keys().filter(|n| !new_inject.contains(n)).for_each(|name| prune_weak_bucket(&mut w, name, ctx.realm_id(name), Some(fid), false));
      new_inject.keys().filter(|n| !old_inject.contains(n)).for_each(|name| _ = w.entry_or_default(Arc::from(name), ctx.realm_id(name)).insert(fid, Weak::clone(&weak)));
      s.watcher_count.store(w.len(), Ordering::Release);
    };
  }
  #[cold]
  fn materialize_slot(&self, binding: &Arc<ServiceBinding>, lazy: &LazySlot) -> Result<AnyArc, CoreError> {
    let val = lazy.get_or_init()?;
    self.promote_lazy(binding, &val);
    Ok(val)
  }
  #[cold]
  fn promote_lazy(&self, binding: &Arc<ServiceBinding>, val: &AnyArc) {
    let si = self.shard_idx(binding.name_hash, binding.realm);
    let old = {
      let _w = lock(&self.shard_locks[si]);
      let cur = self.by_name[si].load();
      cur.get(&binding.name, binding.realm).filter(|e| e.binding.id == binding.id && matches!(e.data, SlotData::Lazy(_))).map(|e| {
        let old_val = {
          let mut bv = write(&binding.val);
          matches!(bv.data, SlotData::Lazy(_)).then(|| std::mem::replace(&mut bv.data, SlotData::Eager(Arc::clone(val))))
        };
        let new_entry = Arc::new(SlotEntry::new(Arc::clone(&e.binding), e.provider.clone(), SlotData::Eager(Arc::clone(val)), e.typed_key, e.check));
        (old_val, self.write_slot(si, &cur, &binding.name, binding.realm, e.typed_key, new_entry))
      })
    };
    drop(old);
  }
  #[inline]
  fn populate_tls_cache(&self, l: SlotLookup<'_>, tid: TypeId, shard_idx: usize) {
    let tls_idx = svc_tls_idx(self.id, l.name_hash, l.iso_id);
    SVC_TLS_CACHE.with(|c| {
      let sl = &c[tls_idx];
      sl.reg_id.set(self.id);
      sl.iso_id.set(l.iso_id);
      sl.tid.set(tid);
      sl.realm.set(l.realm);
      sl.adm_fiber_id.set(l.adm_cache.0);
      sl.adm_ep_tag.set(SvcTlsSlot::pack_ep(l.adm_cache.1, l.adm_cache.2));
      sl.shard_and_flags.set(SvcTlsSlot::pack_sf(shard_idx, l.adm_cache.3));
    });
  }
  #[inline]
  fn with_slot_and_cache<R>(&self, ctx: &Context, l: SlotLookup<'_>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>) -> Result<Option<R>, CoreError> {
    let shard_idx = self.shard_idx(l.name_hash, l.realm);
    if let Some(tid) = l.typed
      && let Some(entry) = self.by_type[shard_idx].load().get(&(tid, l.realm))
    {
      if !entry.visible_to(ctx) {
        return Ok(None);
      }
      self.populate_tls_cache(l, tid, shard_idx);
      return f(&entry.value, entry.check).map(Some);
    }
    let lazy_item = {
      let guard = self.by_name[shard_idx].load();
      let Some(e) = guard.get(l.name, l.realm) else {
        return Ok(None);
      };
      if !e.visible_to(ctx) {
        return Ok(None);
      }
      match &e.data {
        SlotData::Eager(val) => return f(val, e.check).map(Some),
        SlotData::Lazy(lazy) => (Arc::clone(lazy), Arc::clone(&e.binding), e.check, e.typed_key),
      }
    };
    let val = self.materialize_slot(&lazy_item.1, &lazy_item.0)?;
    if let Some(tid) = l.typed.filter(|&t| lazy_item.3 == Some(t)) {
      self.populate_tls_cache(l, tid, shard_idx);
    }
    f(&val, lazy_item.2).map(Some)
  }
  #[inline]
  fn resolve_slot_hashed<R>(
    &self, ctx: &Context, name: &str, name_hash: u64, packed: Option<(u8, [u64; 3])>, typed: Option<TypeId>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>,
  ) -> Result<R, CoreError> {
    let iso_id = ctx.isolate_id();
    if ctx.is_root() {
      if iso_id == 0 && typed.is_none() {
        let lazy_item = {
          let guard = self.by_name[self.shard_idx(name_hash, RealmId::SHARED)].load();
          match guard.get(name, RealmId::SHARED) {
            Some(e) if e.visible_to(ctx) => match &e.data {
              SlotData::Eager(val) => return f(val, e.check),
              SlotData::Lazy(lazy) => (Arc::clone(lazy), Arc::clone(&e.binding), e.check),
            },
            _ => return Err(CoreError::NotProvided(name.to_owned())),
          }
        };
        let val = self.materialize_slot(&lazy_item.1, &lazy_item.0)?;
        return f(&val, lazy_item.2);
      }
      let realm = ctx.realm_and_version(name).0;
      return self.with_slot_and_cache(ctx, SlotLookup { name, name_hash, typed, realm, iso_id, adm_cache: (0, 0, 0, false) }, f)?.ok_or_else(|| CoreError::NotProvided(name.to_owned()));
    }
    let ((realm, iso_ver), (struct_ep, svc_ep)) = (ctx.realm_and_version(name), ctx.inner.root.adm_epochs(name_hash));
    let adm = resolve_admission_hashed(ctx, name, name_hash, packed, realm, iso_ver);
    let (af, opt) = adm.as_ref(ctx.fiber()).ok_or_else(|| CoreError::NotInjected(name.to_owned()))?;
    if af.is_some_and(|f_adm| !opt && !f_adm.is_active_or_unloading()) {
      return Err(CoreError::InactiveContext(name.to_owned()));
    }
    let adm_cache = adm.tls_cache_meta(ctx.fiber().id(), struct_ep, svc_ep);
    let mut f = Some(f);
    if let Some(res) = self.with_slot_and_cache(ctx, SlotLookup { name, name_hash, typed, realm, iso_id, adm_cache }, |val, chk| match f.take() {
      Some(func) => func(val, chk),
      None => Err(CoreError::NotProvided(name.to_owned())),
    })? {
      return Ok(res);
    }
    let bound = af.and_then(|af| read(&af.inner.data).dependencies.get(name, realm).cloned()).ok_or_else(|| CoreError::NotProvided(name.to_owned()))?;
    let lazy_item = {
      let val = read(&bound.val);
      match &val.data {
        SlotData::Eager(v) => return f.map_or_else(|| Err(CoreError::NotProvided(name.to_owned())), |f| f(v, val.check)),
        SlotData::Lazy(lazy) => (Arc::clone(lazy), val.check),
      }
    };
    let materialized = self.materialize_slot(&bound, &lazy_item.0)?;
    f.map_or_else(|| Err(CoreError::NotProvided(name.to_owned())), |f| f(&materialized, lazy_item.1))
  }
  fn notify_service_change_with_deps(&self, ctx: &Context, name: &str, realm: RealmId, mut extra_first: Option<Fiber>, extra_rest: Vec<Fiber>) {
    if self.watcher_count.load(Ordering::Acquire) != 0 {
      let (mut first, mut rest, mut has_dead) = (None::<Fiber>, Vec::new(), false);
      if let Some(bucket) = read(&self.watchers).get(name, realm) {
        for w in bucket.values() {
          match w.upgrade() {
            Some(inner) => {
              let f = Fiber { inner };
              if extra_first.as_ref().is_some_and(|e| e.id() == f.id()) {
                extra_first = None;
              }
              if first.is_none() {
                first = Some(f);
              } else {
                rest.push(f);
              }
            }
            None => has_dead = true,
          }
        }
      }
      if has_dead {
        let mut w = write(&self.watchers);
        prune_weak_bucket(&mut w, name, realm, None, true);
        self.watcher_count.store(w.len(), Ordering::Release);
      }
      Self::reevaluate_all(first, rest);
    }
    if ctx.has_any_hooks() && ctx.has_hooks_of::<ServiceEvent>() {
      let _ = ctx.emit::<ServiceEvent>(&ServiceChangePayload { name: name.to_owned(), realm });
    }
    Self::reevaluate_all(extra_first, extra_rest);
  }
  pub(super) fn unregister_binding(&self, binding: &Arc<ServiceBinding>, notify: bool) -> (bool, bool) {
    self.unregister_binding_with_detach(binding, notify, None)
  }
  pub(super) fn unregister_binding_with_detach(&self, binding: &Arc<ServiceBinding>, notify: bool, detach: Option<(crate::utils::chain::Key, u64)>) -> (bool, bool) {
    let removed = self.remove_from_table(binding);
    binding.ctx.fiber().remove_provision(binding, detach);
    if !removed {
      return (false, false);
    }
    let (first_dep, rest_deps) = {
      let mut d = lock(&binding.dependents);
      d.unregistered = true;
      match &d.map {
        SingleOrMap::Empty => (None, Vec::new()),
        SingleOrMap::Single(_, v) => (Some(v.clone()), Vec::new()),
        SingleOrMap::Map(m) => (None, m.values().cloned().collect()),
      }
    };
    let had_deps = first_dep.is_some() || !rest_deps.is_empty();
    if notify {
      self.notify_service_change_with_deps(&binding.ctx, &binding.name, binding.realm, first_dep, rest_deps);
    } else {
      Self::reevaluate_all(first_dep, rest_deps);
    }
    (true, had_deps)
  }
}

impl Context {
  getters! { |s|
    #[inline(always)] pub fn service[S: Service](&self) -> Result<Scoped<S>, CoreError> => s.inner.root.services.resolve_typed::<S>(s);
    pub fn service_named[S: Any + Send + Sync + 'static](&self, name: &str) -> Result<Scoped<S>, CoreError> => s.inner.root.services.resolve::<S>(s, name, None);
    #[inline(always)] pub fn get_service[S: Service](&self) -> Option<Scoped<S>> => s.inner.root.services.try_get::<S>(s, S::NAME, const { hash_str_const(S::NAME) }, Some(TypeId::of::<S>()));
    pub fn get_named[S: Any + Send + Sync + 'static](&self, name: &str) -> Option<Scoped<S>> => s.inner.root.services.try_get::<S>(s, name, hash_str_const(name), None);
    #[inline(always)] pub fn with_service[S: Service, R](&self, f: impl FnOnce(&S) -> R) -> Result<R, CoreError> => s.inner.root.services.checked_resolve_typed::<S, R>(s, |_, v| f(v));
    pub fn with_service_named[T: Any + Send + Sync + 'static, R](&self, name: &str, f: impl FnOnce(&T) -> R) -> Result<R, CoreError> => s.inner.root.services.checked_resolve::<T, R>(s, name, None, |_, v| f(v));
    pub fn provide[S: Service](&self, service: Arc<S>) -> Result<Disposable, CoreError> => s.provide_inner(Arc::from(S::NAME), Some(TypeId::of::<S>()), SlotData::Eager(service), S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn), true);
    pub fn provide_named[T: Any + Send + Sync + 'static](&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> => s.provide_inner(Arc::from(name.into()), None, SlotData::Eager(value), None, true);
    pub fn provide_lazy[S: Service, F: Fn(&Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static](&self, factory: F) -> Result<Disposable, CoreError> => s.provide_lazy_inner(Arc::from(S::NAME), Some(TypeId::of::<S>()), Box::new(move |ctx| factory(ctx).map(|v| v as AnyArc)), S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn));
    pub fn provide_named_lazy[T: Any + Send + Sync + 'static, F: Fn(&Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static](&self, name: impl Into<String>, factory: F) -> Result<Disposable, CoreError> => s.provide_lazy_inner(Arc::from(name.into()), None, Box::new(move |ctx| factory(ctx).map(|v| v as AnyArc)), None);
    pub fn set_service[S: Service](&self, value: Arc<S>) -> Result<(), CoreError> => s.set_inner(S::NAME, Some(TypeId::of::<S>()), &(value as AnyArc), S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn));
    pub fn on_service[F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static](&self, l: F) -> Result<Disposable, CoreError> => s.on_default::<ServiceEvent, _>(l);
    pub fn set_named[T: Any + Send + Sync + 'static](&self, name: impl AsRef<str>, value: Arc<T>) -> Result<(), CoreError> => {
      let (nr, val): (&str, AnyArc) = (name.as_ref(), value);
      match s.set_inner(nr, None, &val, None) { Err(CoreError::CannotSetWithoutProvide(_)) => match s.provide_inner(Arc::from(nr), None, SlotData::Eager(Arc::clone(&val)), None, false) { Ok(_) => Ok(()), Err(CoreError::AlreadyRegistered { .. }) => s.set_inner(nr, None, &val, None), Err(e) => Err(e) }, res => res }
    };
    fn validate_provide(&self, owner: &Context, name: &str) -> Result<(), CoreError> => {
      let (fiber, rt) = (owner.fiber(), read(&owner.fiber().inner.data).runtime.clone());
      if rt.as_ref().is_some_and(|rt| !rt.provide_set.is_empty() && !rt.provide_set.contains(name)) { return Err(CoreError::custom(format!("component `{}` attempted to provide undeclared service `{name}`", fiber.name()))); }
      let inject = fiber.inject();
      if !inject.has_required() { return Ok(()); }
      let mut provs: Vec<_> = read(&fiber.inner.data).provisions.values().map(|p| (p.name.as_ref().to_owned(), p.realm)).collect();
      if let Some(rt) = &rt { provs.extend(declared_provisions(&fiber.ctx(), &rt.provide)); }
      provs.push((name.to_owned(), owner.realm_id(name)));
      s.inner.root.components.detect_cycle_for(fiber.id(), &fiber.name(), &fiber.ctx(), &inject, &provs)
    };
  }
  fn set_inner(&self, name: &str, typed_key: Option<TypeId>, value: &AnyArc, check: Option<ValueCheckFn>) -> Result<(), CoreError> {
    self.fiber().assert_running_generation(self.generation()).map_err(|_| CoreError::InactiveContext(name.to_owned()))?;
    let (inner, realm) = (&self.inner.root.services, self.realm_id(name));
    let (_, shard_idx) = inner.name_shard(name, realm);
    let old = {
      let _w = lock(&inner.shard_locks[shard_idx]);
      let guard = inner.by_name[shard_idx].load();
      let Some(entry) = guard.get(name, realm) else { return Err(CoreError::CannotSetWithoutProvide(name.to_owned())) };
      let binding = &entry.binding;
      if binding.ctx.fiber().id() != self.fiber().id() {
        return Err(CoreError::CannotSetInMultipleFibers(name.to_owned()));
      }
      if binding.ctx.generation() != self.generation() || self.fiber().assert_running_generation(self.generation()).is_err() {
        return Err(CoreError::InactiveContext(name.to_owned()));
      }
      let old_val = std::mem::replace(&mut *write(&binding.val), SlotValue { data: SlotData::Eager(Arc::clone(value)), typed_key, check });
      let removed_old = (old_val.typed_key != typed_key).then(|| old_val.typed_key.and_then(|t| inner.remove_type_slot(shard_idx, t, realm, binding.id))).flatten();
      let new_entry = Arc::new(SlotEntry::new(Arc::clone(binding), entry.provider.clone(), SlotData::Eager(Arc::clone(value)), typed_key, check));
      (old_val, removed_old, inner.write_slot(shard_idx, &guard, &binding.name, realm, typed_key, new_entry))
    };
    drop(old);
    inner.notify_if_ready(self, name, realm);
    Ok(())
  }
  fn provide_lazy_inner(&self, name: Arc<str>, typed_key: Option<TypeId>, factory: Box<LazyFactoryFn>, check: Option<ValueCheckFn>) -> Result<Disposable, CoreError> {
    let binding_id = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
    let lazy = Arc::new(LazySlot { value: OnceLock::new(), init_lock: Mutex::new(()), factory, binding_id, name: Arc::clone(&name), provider_ctx: self.clone() });
    self.provide_with_id(binding_id, name, typed_key, SlotData::Lazy(lazy), check, true)
  }
  fn provide_inner(&self, name: Arc<str>, typed_key: Option<TypeId>, data: SlotData, check: Option<ValueCheckFn>, register_contender: bool) -> Result<Disposable, CoreError> {
    let binding_id = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
    self.provide_with_id(binding_id, name, typed_key, data, check, register_contender)
  }
  fn provide_with_id(&self, binding_id: u64, name: Arc<str>, typed_key: Option<TypeId>, data: SlotData, check: Option<ValueCheckFn>, register_contender: bool) -> Result<Disposable, CoreError> {
    self.fiber().assert_running_generation(self.generation())?;
    let (inner, realm) = (&self.inner.root.services, self.realm_id(&name));
    if !self.fiber().is_root() {
      self.root().validate_provide(self, &name)?;
    }
    let (name_hash, shard_idx) = inner.name_shard(&name, realm);
    let binding = Arc::new(ServiceBinding {
      id: binding_id,
      name_hash,
      name: Arc::clone(&name),
      ctx: self.clone(),
      realm,
      val: RwLock::new(SlotValue { data: data.clone(), typed_key, check }),
      dependents: Mutex::new(ServiceDependents::default()),
      release_notify: Notify::new(),
    });
    let (conflict, old_slot) = {
      let _w = lock(&inner.shard_locks[shard_idx]);
      let guard = inner.by_name[shard_idx].load();
      if let Some(ex) = guard.get(&name, realm).map(|e| &e.binding) {
        let registered = register_contender && !self.fiber().is_root() && ex.ctx.fiber().id() != self.fiber().id() && {
          let mut cs = lock(&inner.contenders);
          prune_weak_bucket(&mut cs, &name, realm, None, true);
          cs.entry_or_default(Arc::clone(&name), realm).insert(self.fiber().id(), Arc::downgrade(&self.fiber().inner));
          inner.contender_count.store(cs.len(), Ordering::Release);
          true
        };
        (Some((ex.ctx.fiber().name(), registered)), None)
      } else {
        (None, Some(inner.write_slot(shard_idx, &guard, &name, realm, typed_key, Arc::new(SlotEntry::new(Arc::clone(&binding), self.fiber().clone(), data, typed_key, check)))))
      }
    };
    drop(old_slot);
    if let Some((owner_name, registered)) = conflict {
      if registered {
        let disposed = {
          let mut d = write(&self.fiber().inner.data);
          d.disposed || {
            if !d.contender_keys.iter().any(|(n, r)| *r == realm && n.as_ref() == name.as_ref()) {
              d.contender_keys.push((Arc::clone(&name), realm));
            }
            false
          }
        };
        if disposed {
          inner.remove_contender(self.fiber().id(), &[(Arc::clone(&name), realm)]);
        }
      }
      return Err(CoreError::AlreadyRegistered { service: name.as_ref().to_owned(), owner: owner_name });
    }
    match self.fiber().attach_provider(self, Arc::clone(inner), Arc::clone(&binding), EffectLabel::Shared(Arc::clone(&name))) {
      Ok(disp) => {
        inner.notify_if_ready(self, &name, realm);
        Ok(disp)
      }
      Err(e) => {
        let _ = inner.unregister_binding(&binding, false);
        inner.wake_contenders(&binding.name, binding.realm);
        Err(e)
      }
    }
  }
}

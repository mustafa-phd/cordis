use crate::{
  context::Context,
  fiber::{Disposable, Fiber, FiberInner},
  reflect::{Inject, RealmId, check_admission, declared_provisions, resolve_admission_hashed},
  utils::{
    AnyArc, CachePadded, CoreError, EffectLabel, FastBuildHasher, FastMap, RealmMap, RealmSlot, SingleOrMap, hash_seed, hash_str_const,
    lock::{lock, read, write},
    pack_short_name,
  },
};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::{
  any::{Any, TypeId, type_name},
  cell::Cell,
  fmt,
  ops::Deref,
  sync::{
    Arc, LazyLock, Mutex, RwLock, Weak,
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
  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    values.last().cloned().unwrap_or_default()
  }
  fn resolve_intercept(&self, ctx: &Context) -> Self::Metadata {
    self.resolve_intercept_with_caller(ctx, None)
  }
  fn resolve_intercept_with_caller(&self, use_site: &Context, caller: Option<&Context>) -> Self::Metadata {
    let target = caller.unwrap_or(use_site);
    let leading = check_admission(target, Self::NAME).and_then(|(f, _)| {
      let f = f?;
      let d = read(&f.inner.data);
      (!d.provisions.contains(Self::NAME, target.realm_id(Self::NAME))).then(|| d.inject.get_metadata::<Self::Metadata>(Self::NAME))?
    });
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
  pub fn resolve_intercept(&self) -> T::Metadata {
    self.service.resolve_intercept_with_caller(&self.use_site, Some(self.caller()))
  }
}
impl<T: CallableService> Scoped<T> {
  pub fn call(&self, input: T::Input) -> T::Output {
    self.service.invoke(self, input)
  }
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
  }
  pub fn extend<U: ?Sized>(&self, derived: Arc<U>) -> Scoped<U> {
    Scoped { service: derived, use_site: self.use_site.clone(), caller: self.caller.clone() }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceChangePayload {
  pub name: String,
  pub realm: RealmId,
}
crate::event_key!(pub ServiceEvent => "service", ServiceChangePayload);

struct SlotValue {
  value: AnyArc,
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
  pub(super) fn try_add_dependent(&self, fiber: &Fiber, svcs: &ServiceRegistryInner) -> bool {
    let mut d = lock(&self.dependents);
    if d.unregistered || !self.ctx.fiber().is_ready() || !svcs.has_binding_id(&self.name, self.realm, self.id) {
      return false;
    }
    if d.map.get(&fiber.id()).is_none() {
      d.map.insert(fiber.id(), fiber.clone());
    }
    true
  }
  pub(super) fn remove_dependent(&self, fiber_id: u64) {
    let empty = {
      let mut d = lock(&self.dependents);
      d.map.remove(&fiber_id).is_some() && d.map.is_empty()
    };
    if empty {
      self.release_notify.notify_waiters();
    }
  }
  pub(super) async fn wait_dependents_empty(&self) {
    if !lock(&self.dependents).map.is_empty() {
      self.ctx.inner.root.runtime.wait_until(&self.release_notify, || lock(&self.dependents).map.is_empty()).await;
    }
  }
}

#[derive(Clone)]
struct SlotEntry {
  provider_is_root: bool,
  value: AnyArc,
  typed_key: Option<TypeId>,
  check: Option<ValueCheckFn>,
  binding: Arc<ServiceBinding>,
  provider: Fiber,
}
type WeakFiberBuckets = RealmMap<FastMap<u64, Weak<FiberInner>>>;
impl SlotEntry {
  #[inline]
  fn new(binding: Arc<ServiceBinding>, provider: Fiber, value: AnyArc, typed_key: Option<TypeId>, check: Option<ValueCheckFn>) -> Self {
    Self { provider_is_root: provider.is_root(), value, typed_key, check, binding, provider }
  }
  #[inline]
  fn visible_to(&self, ctx: &Context) -> bool {
    self.provider_is_root || self.provider.is_ready() || self.provider.is_ancestor_of(ctx.fiber())
  }
}
fn prune_weak_bucket(map: &mut WeakFiberBuckets, name: &str, realm: RealmId, remove_fid: Option<u64>, drop_dead: bool) {
  if map.get_mut(name, realm).is_some_and(|b| {
    if let Some(fid) = remove_fid {
      b.remove(&fid);
    }
    if drop_dead {
      b.retain(|_, w| w.strong_count() > 0);
    }
    b.is_empty()
  }) {
    map.remove(name, realm);
  }
}

const SVC_SHARDS: usize = 128;
const SVC_TLS_SIZE: usize = 16;

#[derive(Clone, Copy)]
struct SvcTlsSlot {
  reg_id: u64,
  iso_id: u64,
  tid: TypeId,
  realm: RealmId,
  adm_fiber_id: u64,
  adm_ep_tag: u64,
  shard_and_flags: u32,
}
impl SvcTlsSlot {
  const fn empty() -> Self {
    Self { reg_id: 0, iso_id: 0, tid: TypeId::of::<()>(), realm: RealmId::SHARED, adm_fiber_id: u64::MAX, adm_ep_tag: 0, shard_and_flags: 0 }
  }
  #[inline(always)]
  const fn pack_ep(struct_ep: u64, svc_ep: u64) -> u64 {
    struct_ep ^ svc_ep.rotate_left(32)
  }
  #[inline(always)]
  const fn pack_sf(shard_idx: usize, need_active: bool) -> u32 {
    (shard_idx as u32) | (if need_active { 1u32 << 31 } else { 0 })
  }
  #[inline(always)]
  const fn shard_idx(self) -> usize {
    (self.shard_and_flags as usize) & (SVC_SHARDS - 1)
  }
  #[inline(always)]
  const fn need_active(self) -> bool {
    (self.shard_and_flags >> 31) != 0
  }
}
thread_local! {
  static SVC_TLS_CACHE: [Cell<SvcTlsSlot>; SVC_TLS_SIZE] = const { [const { Cell::new(SvcTlsSlot::empty()) }; SVC_TLS_SIZE] };
}
#[inline]
const fn svc_tls_idx(reg_id: u64, name_hash: u64, iso_id: u64) -> usize {
  let h = reg_id.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ name_hash ^ iso_id.wrapping_mul(0x517c_c1b7_2722_0a95);
  ((h ^ (h >> 32)) as usize) & (SVC_TLS_SIZE - 1)
}

#[derive(Clone, Default)]
struct NamedShard(SingleOrMap<Arc<str>, RealmSlot<Arc<SlotEntry>>>);
impl NamedShard {
  #[inline(always)]
  fn get(&self, _name_hash: u64, name: &str, realm: RealmId) -> Option<&Arc<SlotEntry>> {
    self.0.get(name)?.get(realm)
  }
  #[inline]
  fn contains(&self, name_hash: u64, name: &str, realm: RealmId) -> bool {
    self.get(name_hash, name, realm).is_some()
  }
  fn insert(&mut self, _name_hash: u64, name: Arc<str>, realm: RealmId, entry: Arc<SlotEntry>) {
    if let Some(slot) = self.0.get_mut(name.as_ref()) {
      slot.insert(realm, entry);
    } else {
      self.0.insert(name, RealmSlot::One(realm, entry));
    }
  }
  fn remove(&mut self, _name_hash: u64, name: &str, realm: RealmId) {
    if let Some(slot) = self.0.get_mut(name)
      && slot.remove(realm).1
    {
      self.0.remove(name);
    }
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
  #[inline]
  fn from_slot(e: &SlotEntry) -> Self {
    Self { provider_is_root: e.provider_is_root, value: Arc::clone(&e.value), check: e.check, binding_id: e.binding.id, provider: e.provider.clone() }
  }
  #[inline(always)]
  fn visible_to(&self, ctx: &Context) -> bool {
    self.provider_is_root || self.provider.is_ready() || self.provider.is_ancestor_of(ctx.fiber())
  }
}

#[derive(Clone, Default)]
enum TypedShard {
  #[default]
  Empty,
  Single(TypeId, RealmId, TypedEntry),
  Map(FastMap<(TypeId, RealmId), TypedEntry>),
}
impl TypedShard {
  #[inline(always)]
  fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }
  #[inline(always)]
  fn get(&self, tid: TypeId, realm: RealmId) -> Option<&TypedEntry> {
    match self {
      Self::Single(t, r, e) if *t == tid && *r == realm => Some(e),
      Self::Map(m) => Self::get_map(m, tid, realm),
      _ => None,
    }
  }
  #[inline(never)]
  fn get_map(m: &FastMap<(TypeId, RealmId), TypedEntry>, tid: TypeId, realm: RealmId) -> Option<&TypedEntry> {
    m.get(&(tid, realm))
  }
  fn insert(&mut self, tid: TypeId, realm: RealmId, entry: TypedEntry) {
    match self {
      Self::Empty => *self = Self::Single(tid, realm, entry),
      Self::Single(t, r, e) if *t == tid && *r == realm => *e = entry,
      Self::Single(..) => {
        if let Self::Single(t0, r0, e0) = std::mem::replace(self, Self::Empty) {
          let mut m = FastMap::with_capacity_and_hasher(4, FastBuildHasher::default());
          m.insert((t0, r0), e0);
          m.insert((tid, realm), entry);
          *self = Self::Map(m);
        }
      }
      Self::Map(m) => {
        let _ = m.insert((tid, realm), entry);
      }
    }
  }
  fn remove(&mut self, tid: TypeId, realm: RealmId) {
    match self {
      Self::Empty => {}
      Self::Single(t, r, _) if *t == tid && *r == realm => *self = Self::Empty,
      Self::Single(..) => {}
      Self::Map(m) => {
        let _ = m.remove(&(tid, realm));
        if m.is_empty() {
          *self = Self::Empty;
        }
      }
    }
  }
}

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
  #[inline(always)]
  fn shard_idx(&self, name_hash: u64, realm: RealmId) -> usize {
    let h = if realm.raw() == 0 { name_hash ^ self.seed } else { (name_hash ^ self.seed ^ realm.raw().wrapping_mul(0x517c_c1b7_2722_0a95)).wrapping_mul(0x517c_c1b7_2722_0a95) };
    ((h ^ (h >> 32)) as usize) & (SVC_SHARDS - 1)
  }
  #[inline]
  fn name_shard(&self, name: &str, realm: RealmId) -> (u64, usize) {
    let h = hash_str_const(name);
    (h, self.shard_idx(h, realm))
  }
  #[inline]
  fn with_slot_and_cache<R>(&self, ctx: &Context, lookup: SlotLookup<'_>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> R) -> Option<R> {
    let shard_idx = self.shard_idx(lookup.name_hash, lookup.realm);
    if let Some(tid) = lookup.typed {
      let guard = self.by_type[shard_idx].load();
      if let Some(entry) = guard.get(tid, lookup.realm) {
        if !entry.visible_to(ctx) {
          return None;
        }
        let tls_idx = svc_tls_idx(self.id, lookup.name_hash, lookup.iso_id);
        let _ = SVC_TLS_CACHE.try_with(|c| {
          c[tls_idx].set(SvcTlsSlot {
            reg_id: self.id,
            iso_id: lookup.iso_id,
            tid,
            realm: lookup.realm,
            adm_fiber_id: lookup.adm_cache.0,
            adm_ep_tag: SvcTlsSlot::pack_ep(lookup.adm_cache.1, lookup.adm_cache.2),
            shard_and_flags: SvcTlsSlot::pack_sf(shard_idx, lookup.adm_cache.3),
          });
        });
        return Some(f(&entry.value, entry.check));
      }
    }
    self.by_name[shard_idx].load().get(lookup.name_hash, lookup.name, lookup.realm).and_then(|e| e.visible_to(ctx).then(|| f(&e.value, e.check)))
  }
  #[inline(always)]
  fn lookup_tls_shard(&self, name_hash: u64, tid: TypeId, iso_id: u64, adm: Option<(u64, u64, &Fiber)>) -> Option<(usize, RealmId)> {
    let tls_idx = svc_tls_idx(self.id, name_hash, iso_id);
    SVC_TLS_CACHE
      .try_with(|c| {
        let slot = c[tls_idx].get();
        let base_ok = slot.reg_id == self.id && slot.iso_id == iso_id && slot.tid == tid;
        let adm_ok = match adm {
          None => true,
          Some((fid, ep_tag, fiber)) => slot.adm_fiber_id == fid && slot.adm_ep_tag == ep_tag && (!slot.need_active() || fiber.is_active_or_unloading()),
        };
        (base_ok && adm_ok).then_some((slot.shard_idx(), slot.realm))
      })
      .ok()
      .flatten()
  }
  #[inline(always)]
  fn fast_typed_slot<S: Service>(&self, ctx: &Context) -> Option<(usize, TypeId, RealmId)> {
    let name_hash = const { hash_str_const(S::NAME) };
    let tid = TypeId::of::<S>();
    let iso_id = ctx.isolate_id();
    let (shard_idx, realm) = if ctx.is_root() {
      if iso_id == 0 { (self.shard_idx(name_hash, RealmId::SHARED), RealmId::SHARED) } else { self.lookup_tls_shard(name_hash, tid, iso_id, None)? }
    } else {
      let fiber = ctx.fiber();
      let (struct_ep, svc_ep) = ctx.inner.root.adm_epochs(name_hash);
      self.lookup_tls_shard(name_hash, tid, iso_id, Some((fiber.id(), SvcTlsSlot::pack_ep(struct_ep, svc_ep), fiber)))?
    };
    Some((shard_idx & (SVC_SHARDS - 1), tid, realm))
  }
  getters! { |s|
    fn get_named_binding(&self, name_hash: u64, shard_idx: usize, name: &str, realm: RealmId) -> Option<Arc<ServiceBinding>> => s.by_name[shard_idx].load().get(name_hash, name, realm).map(|e| Arc::clone(&e.binding));
    pub(super) fn has_binding_id(&self, name: &str, realm: RealmId, id: u64) -> bool => { let (h, idx) = s.name_shard(name, realm); s.by_name[idx].load().get(h, name, realm).is_some_and(|e| e.binding.id == id) };
  }
  fn notify_if_ready(&self, ctx: &Context, name: &str, realm: RealmId) {
    if ctx.fiber().is_ready() {
      self.notify_service_change(ctx, name, realm);
    }
  }
  #[inline]
  fn check_and_apply<T: Any + Send + Sync + 'static, R>(ctx: &Context, name: &str, value: &AnyArc, check: Option<ValueCheckFn>, f: impl FnOnce(&AnyArc, &T) -> R) -> Result<R, CoreError> {
    if check.is_some_and(|c| !c(value.as_ref(), ctx)) {
      return Err(CoreError::NotProvided(name.to_owned()));
    }
    value.downcast_ref::<T>().map(|s| f(value, s)).ok_or_else(|| CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() })
  }
  #[inline]
  fn checked_resolve<T: Any + Send + Sync + 'static, R>(&self, ctx: &Context, name: &str, typed: Option<TypeId>, f: impl FnOnce(&AnyArc, &T) -> R) -> Result<R, CoreError> {
    let packed = (!ctx.is_root()).then(|| pack_short_name(name)).flatten();
    self.resolve_slot_hashed(ctx, name, hash_str_const(name), packed, typed, |val, chk| Self::check_and_apply(ctx, name, val, chk, f))
  }
  #[inline(always)]
  fn checked_resolve_typed<S: Service, R>(&self, ctx: &Context, f: impl FnOnce(&AnyArc, &S) -> R) -> Result<R, CoreError> {
    if let Some((shard_idx, tid, realm)) = self.fast_typed_slot::<S>(ctx) {
      let guard = self.by_type[shard_idx & (SVC_SHARDS - 1)].load();
      if let Some(entry) = guard.get(tid, realm)
        && entry.visible_to(ctx)
        && let Some(s) = entry.value.downcast_ref::<S>()
        && (!S::HAS_CHECK || entry.check.is_none() || s.check(ctx))
      {
        return Ok(f(&entry.value, s));
      }
    }
    self.checked_resolve_typed_slow::<S, R>(ctx, f)
  }
  #[cold]
  fn checked_resolve_typed_slow<S: Service, R>(&self, ctx: &Context, f: impl FnOnce(&AnyArc, &S) -> R) -> Result<R, CoreError> {
    self.resolve_slot_hashed(ctx, S::NAME, const { hash_str_const(S::NAME) }, const { pack_short_name(S::NAME) }, Some(TypeId::of::<S>()), |val, chk| {
      if let Some(s) = val.downcast_ref::<S>() {
        if S::HAS_CHECK && chk.is_some() && !s.check(ctx) {
          return Err(CoreError::NotProvided(S::NAME.to_owned()));
        }
        Ok(f(val, s))
      } else if chk.is_some_and(|c| !c(val.as_ref(), ctx)) {
        Err(CoreError::NotProvided(S::NAME.to_owned()))
      } else {
        Err(CoreError::TypeMismatch { service: S::NAME.to_owned(), expected: type_name::<S>().to_owned() })
      }
    })
  }
  #[inline]
  fn try_get<T: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>) -> Option<Scoped<T>> {
    let shard_idx = self.shard_idx(name_hash, ctx.realm_id(name));
    let realm = ctx.realm_id(name);
    let (val, check) = if let Some(tid) = typed
      && let Some(e) = self.by_type[shard_idx].load().get(tid, realm)
    {
      e.visible_to(ctx).then(|| (Arc::clone(&e.value), e.check))?
    } else {
      self.by_name[shard_idx].load().get(name_hash, name, realm).and_then(|e| e.visible_to(ctx).then(|| (Arc::clone(&e.value), e.check)))?
    };
    let service = val.downcast::<T>().ok()?;
    check.is_none_or(|c| c(service.as_ref(), ctx)).then(|| Scoped { service, use_site: ctx.clone(), caller: None })
  }
  #[inline(always)]
  fn resolve_typed<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, CoreError> {
    if let Some((shard_idx, tid, realm)) = self.fast_typed_slot::<S>(ctx) {
      let guard = self.by_type[shard_idx & (SVC_SHARDS - 1)].load();
      if let Some(entry) = guard.get(tid, realm)
        && entry.visible_to(ctx)
        && let Ok(service) = Arc::clone(&entry.value).downcast::<S>()
        && (!S::HAS_CHECK || entry.check.is_none() || service.check(ctx))
      {
        return Ok(Scoped { service, use_site: ctx.clone(), caller: None });
      }
    }
    self
      .checked_resolve_typed_slow::<S, Option<Scoped<S>>>(ctx, |val, _| Arc::clone(val).downcast::<S>().ok().map(|service| Scoped { service, use_site: ctx.clone(), caller: None }))?
      .ok_or_else(|| CoreError::TypeMismatch { service: S::NAME.to_owned(), expected: type_name::<S>().to_owned() })
  }
  #[inline]
  fn resolve<T: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, typed: Option<TypeId>) -> Result<Scoped<T>, CoreError> {
    self
      .checked_resolve::<T, Option<Scoped<T>>>(ctx, name, typed, |val, _| Arc::clone(val).downcast::<T>().ok().map(|service| Scoped { service, use_site: ctx.clone(), caller: None }))?
      .ok_or_else(|| CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() })
  }
  pub(super) fn remove_contender(&self, fid: u64, keys: &[(Arc<str>, RealmId)]) {
    if self.contender_count.load(Ordering::Acquire) == 0 {
      return;
    }
    let mut cs = lock(&self.contenders);
    keys.iter().for_each(|(n, r)| prune_weak_bucket(&mut cs, n, *r, Some(fid), true));
    self.contender_count.store(cs.len(), Ordering::Release);
  }
  pub(super) fn lookup_slot(&self, name: &str, realm: RealmId, check_ctx: &Context, strict: bool) -> Option<Arc<ServiceBinding>> {
    let (h, idx) = self.name_shard(name, realm);
    let (b, v, c) = self.by_name[idx]
      .load()
      .get(h, name, realm)
      .and_then(|e| (e.provider.is_ready() || (!strict && e.provider.is_ancestor_of(check_ctx.fiber()))).then(|| (Arc::clone(&e.binding), Arc::clone(&e.value), e.check)))?;
    c.is_none_or(|f| f(v.as_ref(), check_ctx)).then_some(b)
  }
  #[inline]
  fn resolve_slot_hashed<R>(
    &self, ctx: &Context, name: &str, name_hash: u64, packed: Option<(u8, [u64; 3])>, typed: Option<TypeId>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>,
  ) -> Result<R, CoreError> {
    let iso_id = ctx.isolate_id();
    if ctx.is_root() {
      if iso_id == 0 && typed.is_none() {
        let shard_idx = self.shard_idx(name_hash, RealmId::SHARED);
        return match self.by_name[shard_idx].load().get(name_hash, name, RealmId::SHARED) {
          Some(e) if e.visible_to(ctx) => f(&e.value, e.check),
          _ => Err(CoreError::NotProvided(name.to_owned())),
        };
      }
      let (realm, _) = ctx.realm_and_version(name);
      return match self.with_slot_and_cache(ctx, SlotLookup { name, name_hash, typed, realm, iso_id, adm_cache: (0, 0, 0, false) }, |val, chk| f(val, chk)) {
        Some(res) => res,
        None => Err(CoreError::NotProvided(name.to_owned())),
      };
    }
    let (realm, iso_ver) = ctx.realm_and_version(name);
    let (struct_ep, svc_ep) = ctx.inner.root.adm_epochs(name_hash);
    let adm = resolve_admission_hashed(ctx, name, name_hash, packed, realm, iso_ver);
    let (af, opt) = adm.as_ref(ctx.fiber()).ok_or_else(|| CoreError::NotInjected(name.to_owned()))?;
    if let Some(f_adm) = af
      && !opt
      && !f_adm.is_active_or_unloading()
    {
      return Err(CoreError::InactiveContext(name.to_owned()));
    }
    let adm_cache = adm.tls_cache_meta(ctx.fiber().id(), struct_ep, svc_ep);
    let mut f = Some(f);
    if let Some(res) = self.with_slot_and_cache(ctx, SlotLookup { name, name_hash, typed, realm, iso_id, adm_cache }, |val, chk| f.take().map(|f| f(val, chk))).flatten() {
      return res;
    }
    let bound = af.and_then(|af| read(&af.inner.data).dependencies.get(name, realm).cloned()).ok_or_else(|| CoreError::NotProvided(name.to_owned()))?;
    let val = read(&bound.val);
    f.map_or_else(|| Err(CoreError::NotProvided(name.to_owned())), |f| f(&val.value, val.check))
  }
  pub(super) fn wake_contenders(&self, name: &str, realm: RealmId) {
    if self.contender_count.load(Ordering::Acquire) == 0 {
      return;
    }
    let (h, idx) = self.name_shard(name, realm);
    if !self.by_name[idx].load().contains(h, name, realm) {
      let fibers: Vec<Fiber> = {
        let mut cs = lock(&self.contenders);
        let removed = cs.remove(name, realm);
        self.contender_count.store(cs.len(), Ordering::Release);
        removed.into_iter().flat_map(FastMap::into_values).filter_map(|w| w.upgrade().map(|inner| Fiber { inner })).collect()
      };
      fibers.into_iter().for_each(|f| f.retry_contender());
    }
  }
  fn remove_type_slot(&self, shard_idx: usize, tid: TypeId, realm: RealmId, binding_id: u64) -> Option<Arc<TypedShard>> {
    let slot = &self.by_type[shard_idx];
    let cur = slot.load();
    cur.get(tid, realm).is_some_and(|e| e.binding_id == binding_id).then(|| {
      let mut next = (**cur).clone();
      next.remove(tid, realm);
      slot.swap(if next.is_empty() { Arc::clone(&EMPTY_TYPED_SHARD) } else { Arc::new(next) })
    })
  }
  fn insert_type_slot(&self, shard_idx: usize, tid: TypeId, realm: RealmId, entry: TypedEntry) -> Arc<TypedShard> {
    let t_slot = &self.by_type[shard_idx];
    let mut next_typed = (**t_slot.load()).clone();
    next_typed.insert(tid, realm, entry);
    t_slot.swap(Arc::new(next_typed))
  }
  fn write_slot(&self, name_hash: u64, shard_idx: usize, name: &Arc<str>, realm: RealmId, typed_key: Option<TypeId>, entry: Arc<SlotEntry>) -> (Arc<NamedShard>, Option<Arc<TypedShard>>) {
    let n_slot = &self.by_name[shard_idx];
    let mut next_name = (**n_slot.load()).clone();
    let old_typed = if let Some(tid) = typed_key {
      let old = self.insert_type_slot(shard_idx, tid, realm, TypedEntry::from_slot(&entry));
      next_name.insert(name_hash, Arc::clone(name), realm, entry);
      Some(old)
    } else {
      next_name.insert(name_hash, Arc::clone(name), realm, entry);
      None
    };
    let old_name = n_slot.swap(Arc::new(next_name));
    (old_name, old_typed)
  }
  fn remove_from_table(&self, binding: &ServiceBinding) -> bool {
    let (h, shard_idx) = (binding.name_hash, self.shard_idx(binding.name_hash, binding.realm));
    let (removed, old) = {
      let _w = lock(&self.shard_locks[shard_idx]);
      let n_slot = &self.by_name[shard_idx];
      let cur = n_slot.load();
      if let Some(entry) = cur.get(h, &binding.name, binding.realm).filter(|e| e.binding.id == binding.id) {
        let old_typed = entry.typed_key.and_then(|t| self.remove_type_slot(shard_idx, t, binding.realm, binding.id));
        let mut next = (**cur).clone();
        next.remove(h, &binding.name, binding.realm);
        let next_arc = if next.0.is_empty() { Arc::clone(&EMPTY_NAMED_SHARD) } else { Arc::new(next) };
        (true, Some((n_slot.swap(next_arc), old_typed)))
      } else {
        (false, None)
      }
    };
    drop(old);
    removed
  }
  pub(super) fn update_watchers(&self, fiber: &Fiber, ctx: &Context, old_inject: &Inject, new_inject: &Inject) {
    if old_inject.is_empty() && new_inject.is_empty() {
      return;
    }
    let (mut watchers, fid, weak) = (write(&self.watchers), fiber.id(), Arc::downgrade(&fiber.inner));
    old_inject.keys().filter(|n| !new_inject.contains(n)).for_each(|name| prune_weak_bucket(&mut watchers, name, ctx.realm_id(name), Some(fid), false));
    new_inject.keys().filter(|n| !old_inject.contains(n)).for_each(|name| _ = watchers.entry_or_default(Arc::from(name), ctx.realm_id(name)).insert(fid, Weak::clone(&weak)));
    self.watcher_count.store(watchers.len(), Ordering::Release);
  }
  pub(super) fn notify_service_change(&self, ctx: &Context, name: &str, realm: RealmId) {
    self.notify_service_change_with_deps(ctx, name, realm, None, Vec::new());
  }
  fn notify_service_change_with_deps(&self, ctx: &Context, name: &str, realm: RealmId, mut extra_first: Option<Fiber>, extra_rest: Vec<Fiber>) {
    if self.watcher_count.load(Ordering::Acquire) != 0 {
      let (mut first, mut rest, mut has_dead): (Option<Fiber>, Vec<Fiber>, bool) = (None, Vec::new(), false);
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
      if let Some(f) = first {
        f.trigger_reevaluate();
      }
      rest.into_iter().for_each(|f| f.trigger_reevaluate());
    }
    if ctx.has_any_hooks() && ctx.has_hooks_of::<ServiceEvent>() {
      let _ = ctx.emit::<ServiceEvent>(&ServiceChangePayload { name: name.to_owned(), realm });
    }
    if let Some(dep) = extra_first {
      dep.trigger_reevaluate();
    }
    extra_rest.into_iter().for_each(|dep| dep.trigger_reevaluate());
  }
  pub(super) fn unregister_binding(&self, binding: &Arc<ServiceBinding>, notify: bool) -> (bool, bool) {
    let removed = self.remove_from_table(binding);
    binding.ctx.fiber().remove_provision(binding);
    if removed {
      let (first_dep, rest_deps): (Option<Fiber>, Vec<Fiber>) = {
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
        if let Some(dep) = first_dep {
          dep.trigger_reevaluate();
        }
        rest_deps.into_iter().for_each(|dep| dep.trigger_reevaluate());
      }
      (true, had_deps)
    } else {
      (false, false)
    }
  }
}

impl Context {
  #[inline(always)]
  pub fn service<S: Service>(&self) -> Result<Scoped<S>, CoreError> {
    self.inner.root.services.resolve_typed::<S>(self)
  }
  #[inline]
  pub fn service_named<S: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<S>, CoreError> {
    self.inner.root.services.resolve::<S>(self, name, None)
  }
  #[inline(always)]
  pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
    self.inner.root.services.try_get::<S>(self, S::NAME, const { hash_str_const(S::NAME) }, Some(TypeId::of::<S>()))
  }
  #[inline]
  pub fn get_named<S: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<S>> {
    self.inner.root.services.try_get::<S>(self, name, hash_str_const(name), None)
  }
  #[inline(always)]
  pub fn with_service<S: Service, R>(&self, f: impl FnOnce(&S) -> R) -> Result<R, CoreError> {
    self.inner.root.services.checked_resolve_typed::<S, R>(self, |_, s| f(s))
  }
  #[inline]
  pub fn with_service_named<T: Any + Send + Sync + 'static, R>(&self, name: &str, f: impl FnOnce(&T) -> R) -> Result<R, CoreError> {
    self.inner.root.services.checked_resolve::<T, R>(self, name, None, |_, s| f(s))
  }
  pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    let check = S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn);
    self.provide_inner(Arc::from(S::NAME), Some(TypeId::of::<S>()), service, check, true)
  }
  pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.provide_inner(Arc::from(name.into()), None, value, None, true)
  }
  pub fn set_service<S: Service>(&self, value: Arc<S>) -> Result<(), CoreError> {
    let check = S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn);
    let val: AnyArc = value;
    self.set_inner(S::NAME, Some(TypeId::of::<S>()), &val, check)
  }
  pub fn on_service<F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.on_default::<ServiceEvent, _>(l)
  }
  pub fn set_named<T: Any + Send + Sync + 'static>(&self, name: impl AsRef<str>, value: Arc<T>) -> Result<(), CoreError> {
    let (name_ref, val): (&str, AnyArc) = (name.as_ref(), value);
    match self.set_inner(name_ref, None, &val, None) {
      Ok(()) => Ok(()),
      Err(CoreError::CannotSetWithoutProvide(_)) => match self.provide_inner(Arc::from(name_ref), None, Arc::clone(&val), None, false) {
        Ok(_) => Ok(()),
        Err(CoreError::AlreadyRegistered { .. }) => self.set_inner(name_ref, None, &val, None),
        Err(e) => Err(e),
      },
      Err(e) => Err(e),
    }
  }
  fn set_inner(&self, name: &str, typed_key: Option<TypeId>, value: &AnyArc, check: Option<ValueCheckFn>) -> Result<(), CoreError> {
    self.fiber().assert_running_generation(self.generation()).map_err(|_| CoreError::InactiveContext(name.to_owned()))?;
    let (inner, realm) = (&self.inner.root.services, self.realm_id(name));
    let (name_hash, shard_idx) = inner.name_shard(name, realm);
    let old = {
      let _w = lock(&inner.shard_locks[shard_idx]);
      let guard = inner.by_name[shard_idx].load();
      let Some(entry) = guard.get(name_hash, name, realm) else { return Err(CoreError::CannotSetWithoutProvide(name.to_owned())) };
      let binding = &entry.binding;
      if binding.ctx.fiber().id() != self.fiber().id() {
        return Err(CoreError::CannotSetInMultipleFibers(name.to_owned()));
      }
      if binding.ctx.generation() != self.generation() || self.fiber().assert_running_generation(self.generation()).is_err() {
        return Err(CoreError::InactiveContext(name.to_owned()));
      }
      let old_val = std::mem::replace(&mut *write(&binding.val), SlotValue { value: Arc::clone(value), typed_key, check });
      let removed_old = (old_val.typed_key != typed_key).then(|| old_val.typed_key.and_then(|t| inner.remove_type_slot(shard_idx, t, realm, binding.id))).flatten();
      let new_entry = Arc::new(SlotEntry::new(Arc::clone(binding), entry.provider.clone(), Arc::clone(value), typed_key, check));
      let (old_name, old_typed) = inner.write_slot(name_hash, shard_idx, &binding.name, realm, typed_key, new_entry);
      (old_val, removed_old, old_name, old_typed)
    };
    drop(old);
    inner.notify_if_ready(self, name, realm);
    Ok(())
  }
  fn validate_provide(&self, owner: &Context, name: &str) -> Result<(), CoreError> {
    let (fiber, rt) = (owner.fiber(), read(&owner.fiber().inner.data).runtime.clone());
    if rt.as_ref().is_some_and(|rt| !rt.provide_set.is_empty() && !rt.provide_set.contains(name)) {
      return Err(CoreError::custom(format!("component `{}` attempted to provide undeclared service `{name}`", fiber.name())));
    }
    let inject = fiber.inject();
    if !inject.has_required() {
      return Ok(());
    }
    let mut provs: Vec<_> = read(&fiber.inner.data).provisions.values().map(|p| (p.name.as_ref().to_owned(), p.realm)).collect();
    if let Some(rt) = &rt {
      provs.extend(declared_provisions(&fiber.ctx(), &rt.provide));
    }
    provs.push((name.to_owned(), owner.realm_id(name)));
    self.inner.root.components.detect_cycle_for(fiber.id(), &fiber.name(), &fiber.ctx(), &inject, &provs)
  }
  fn provide_inner(&self, name: Arc<str>, typed_key: Option<TypeId>, value: AnyArc, check: Option<ValueCheckFn>, register_contender: bool) -> Result<Disposable, CoreError> {
    self.fiber().assert_running_generation(self.generation())?;
    let (inner, realm) = (&self.inner.root.services, self.realm_id(&name));
    if !self.fiber().is_root() {
      self.root().validate_provide(self, &name)?;
    }
    let (name_hash, shard_idx) = inner.name_shard(&name, realm);
    let binding = Arc::new(ServiceBinding {
      id: NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed),
      name_hash,
      name: Arc::clone(&name),
      ctx: self.clone(),
      realm,
      val: RwLock::new(SlotValue { value: Arc::clone(&value), typed_key, check }),
      dependents: Mutex::new(ServiceDependents::default()),
      release_notify: Notify::new(),
    });
    let (conflict, old_slot) = {
      let _w = lock(&inner.shard_locks[shard_idx]);
      if let Some(ex) = inner.get_named_binding(name_hash, shard_idx, &name, realm) {
        let registered = register_contender && !self.fiber().is_root() && ex.ctx.fiber().id() != self.fiber().id() && {
          let mut cs = lock(&inner.contenders);
          prune_weak_bucket(&mut cs, &name, realm, None, true);
          cs.entry_or_default(Arc::clone(&name), realm).insert(self.fiber().id(), Arc::downgrade(&self.fiber().inner));
          inner.contender_count.store(cs.len(), Ordering::Release);
          true
        };
        (Some((ex.ctx.fiber().name(), registered)), None)
      } else {
        let old = inner.write_slot(name_hash, shard_idx, &name, realm, typed_key, Arc::new(SlotEntry::new(Arc::clone(&binding), self.fiber().clone(), value, typed_key, check)));
        (None, Some(old))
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
    let label = EffectLabel::Shared(Arc::clone(&name));
    match self.fiber().attach_provider(self, Arc::clone(inner), Arc::clone(&binding), label) {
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

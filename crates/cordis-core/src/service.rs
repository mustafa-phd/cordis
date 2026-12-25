use crate::{
  context::Context,
  fiber::{Disposable, EffectEntry, Fiber, FiberInner, InternalDisposer},
  reflect::{Inject, RealmId, check_admission, declared_provisions, resolve_admission_hashed},
  utils::{
    AnyArc, CachePadded, CoreError, FastBuildHasher, FastMap, RealmMap, hash_seed, hash_str_const,
    lock::{lock, read, write},
    pack_short_name,
  },
};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::{
  any::{Any, TypeId, type_name},
  borrow::Cow,
  cell::RefCell,
  fmt,
  ops::Deref,
  sync::{
    Arc, Mutex, RwLock, Weak,
    atomic::{AtomicU64, AtomicUsize, Ordering},
  },
  thread::LocalKey,
};
use tokio::sync::Notify;

type ValueCheckFn = fn(&(dyn Any + Send + Sync), &Context) -> bool;
static NEXT_BINDING_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_SVC_REG_ID: AtomicU64 = AtomicU64::new(1);

#[macro_export]
macro_rules! impl_service {
  ($ty:ty => $name:expr $(,)?) => { $crate::impl_service!($ty => $name, ()); };
  ($ty:ty => $name:expr, $meta:ty $(,)?) => { impl $crate::Service for $ty { const NAME: &'static str = $name; type Metadata = $meta; } };
}
fn typed_check<S: Service>(value: &(dyn Any + Send + Sync), ctx: &Context) -> bool {
  value.downcast_ref::<S>().is_some_and(|s| s.check(ctx))
}
#[cold]
#[inline(never)]
fn err_not_provided(name: &str) -> CoreError {
  CoreError::NotProvided(name.to_owned())
}
#[cold]
#[inline(never)]
fn err_not_injected(name: &str) -> CoreError {
  CoreError::NotInjected(name.to_owned())
}
#[cold]
#[inline(never)]
fn err_inactive(name: &str) -> CoreError {
  CoreError::InactiveContext(name.to_owned())
}

pub trait Service: Any + Send + Sync + 'static {
  const NAME: &'static str;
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
    self.merge_intercept(&use_site.collect_intercepts::<Self::Metadata>(Self::NAME, leading))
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

struct BindingValue {
  value: AnyArc,
  typed_key: Option<TypeId>,
  check: Option<ValueCheckFn>,
}
#[derive(Default)]
pub(super) struct ServiceDependents {
  unregistered: bool,
  pub(super) map: FastMap<u64, Fiber>,
}
pub(super) struct ServiceBinding {
  pub(super) id: u64,
  pub(super) name: Arc<str>,
  pub(super) ctx: Context,
  pub(super) realm: RealmId,
  val: RwLock<BindingValue>,
  pub(super) dependents: Mutex<ServiceDependents>,
  pub(super) release_notify: Notify,
}
impl ServiceBinding {
  pub(super) fn try_add_dependent(&self, fiber: &Fiber, svcs: &ServiceRegistryInner) -> bool {
    let mut d = lock(&self.dependents);
    if d.unregistered || !self.ctx.fiber().is_ready() || !svcs.has_binding_id(&self.name, self.realm, self.id) {
      return false;
    }
    d.map.entry(fiber.id()).or_insert_with(|| fiber.clone());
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
  value: AnyArc,
  provider_is_root: bool,
  check: Option<ValueCheckFn>,
  binding: Arc<ServiceBinding>,
  provider: Fiber,
}
type WeakFiberBuckets = RealmMap<FastMap<u64, Weak<FiberInner>>>;
impl SlotEntry {
  #[inline]
  fn new(binding: Arc<ServiceBinding>, provider: Fiber, value: AnyArc, check: Option<ValueCheckFn>) -> Self {
    let provider_is_root = provider.is_root();
    Self { value, provider_is_root, check, binding, provider }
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
const TLS_SVC_SLOTS: usize = 8;

struct TlsShardEntry<T> {
  reg_id: u64,
  shard_idx: usize,
  version: u64,
  snap: Option<Arc<T>>,
}
impl<T> TlsShardEntry<T> {
  const fn empty() -> Self {
    Self { reg_id: 0, shard_idx: 0, version: 0, snap: None }
  }
}

thread_local! {
  static TYPE_SHARD_CACHE: RefCell<[TlsShardEntry<TypedShard>; TLS_SVC_SLOTS]> = const { RefCell::new([const { TlsShardEntry::empty() }; TLS_SVC_SLOTS]) };
  static NAME_SHARD_CACHE: RefCell<[TlsShardEntry<NamedShard>; TLS_SVC_SLOTS]> = const { RefCell::new([const { TlsShardEntry::empty() }; TLS_SVC_SLOTS]) };
}

fn clear_tls_slot<T: 'static>(tls: &'static LocalKey<RefCell<[TlsShardEntry<T>; TLS_SVC_SLOTS]>>, reg_id: u64, shard_idx: usize) {
  let _ = tls.try_with(|cell| {
    if let Ok(mut cache) = cell.try_borrow_mut() {
      let e = &mut cache[shard_idx & (TLS_SVC_SLOTS - 1)];
      if e.reg_id == reg_id && e.shard_idx == shard_idx {
        e.snap = None;
        e.reg_id = 0;
      }
    }
  });
}

fn clear_tls_reg<T: 'static>(tls: &'static LocalKey<RefCell<[TlsShardEntry<T>; TLS_SVC_SLOTS]>>, reg_id: u64) {
  let _ = tls.try_with(|cell| {
    if let Ok(mut cache) = cell.try_borrow_mut() {
      for e in cache.iter_mut() {
        if e.reg_id == reg_id {
          e.snap = None;
          e.reg_id = 0;
        }
      }
    }
  });
}

#[repr(align(64))]
struct ShardSlot<T> {
  version: AtomicU64,
  snap: ArcSwap<T>,
}
impl<T: Default + 'static> ShardSlot<T> {
  fn new() -> Self {
    Self { version: AtomicU64::new(0), snap: ArcSwap::from_pointee(T::default()) }
  }
  #[inline]
  fn load(&self) -> arc_swap::Guard<Arc<T>> {
    self.snap.load()
  }
  fn swap_under_lock(&self, tls: &'static LocalKey<RefCell<[TlsShardEntry<T>; TLS_SVC_SLOTS]>>, reg_id: u64, shard_idx: usize, next: Arc<T>) -> Arc<T> {
    self.version.fetch_add(1, Ordering::AcqRel);
    let old = self.snap.swap(next);
    self.version.fetch_add(1, Ordering::Release);
    clear_tls_slot(tls, reg_id, shard_idx);
    old
  }
  #[cold]
  #[inline(never)]
  fn load_and_cache(&self, tls: &'static LocalKey<RefCell<[TlsShardEntry<T>; TLS_SVC_SLOTS]>>, reg_id: u64, shard_idx: usize, ver: u64) -> arc_swap::Guard<Arc<T>> {
    let guard = self.snap.load();
    if (ver & 1) == 0 && self.version.load(Ordering::Acquire) == ver {
      let tls_idx = shard_idx & (TLS_SVC_SLOTS - 1);
      let _ = tls.try_with(|cell| {
        if let Ok(mut cache) = cell.try_borrow_mut() {
          cache[tls_idx] = TlsShardEntry { reg_id, shard_idx, version: ver, snap: Some(Arc::clone(&guard)) };
        }
      });
    }
    guard
  }
  #[inline(always)]
  fn try_with_cached<R>(&self, tls: &'static LocalKey<RefCell<[TlsShardEntry<T>; TLS_SVC_SLOTS]>>, reg_id: u64, shard_idx: usize, f: impl FnOnce(&T) -> R) -> Option<R> {
    let ver = self.version.load(Ordering::Acquire);
    if (ver & 1) == 0 {
      let tls_idx = shard_idx & (TLS_SVC_SLOTS - 1);
      return tls
        .try_with(|cell| {
          if let Ok(cache) = cell.try_borrow() {
            let e = &cache[tls_idx];
            if e.reg_id == reg_id
              && e.shard_idx == shard_idx
              && e.version == ver
              && let Some(snap) = e.snap.as_deref()
            {
              return Some(f(snap));
            }
          }
          None
        })
        .ok()
        .flatten();
    }
    None
  }
  #[inline(always)]
  fn with_cached<R>(&self, tls: &'static LocalKey<RefCell<[TlsShardEntry<T>; TLS_SVC_SLOTS]>>, reg_id: u64, shard_idx: usize, f: impl FnOnce(&T) -> R) -> R {
    let mut f = Some(f);
    let ver = self.version.load(Ordering::Acquire);
    if (ver & 1) == 0 {
      let tls_idx = shard_idx & (TLS_SVC_SLOTS - 1);
      let hit = tls
        .try_with(|cell| {
          if let Ok(cache) = cell.try_borrow() {
            let e = &cache[tls_idx];
            if e.reg_id == reg_id
              && e.shard_idx == shard_idx
              && e.version == ver
              && let Some(snap) = e.snap.as_deref()
            {
              return f.take().map(|cb| cb(snap));
            }
          }
          None
        })
        .ok()
        .flatten();
      if let Some(res) = hit {
        return res;
      }
    }
    let guard = self.load_and_cache(tls, reg_id, shard_idx, ver);
    f.expect("callback present")(&guard)
  }
}

#[derive(Clone, Default)]
enum NamedShard {
  #[default]
  Empty,
  Single(Arc<str>, RealmId, SlotEntry),
  Map(RealmMap<SlotEntry>),
}
impl NamedShard {
  #[inline(always)]
  fn get(&self, name: &str, realm: RealmId) -> Option<&SlotEntry> {
    match self {
      Self::Empty => None,
      Self::Single(n, r, e) => (*r == realm && n.as_ref() == name).then_some(e),
      Self::Map(m) => Self::get_map(m, name, realm),
    }
  }
  #[inline(never)]
  fn get_map<'a>(m: &'a RealmMap<SlotEntry>, name: &str, realm: RealmId) -> Option<&'a SlotEntry> {
    m.get(name, realm)
  }
  #[inline]
  fn contains(&self, name: &str, realm: RealmId) -> bool {
    self.get(name, realm).is_some()
  }
  fn insert(&mut self, name: Arc<str>, realm: RealmId, entry: SlotEntry) {
    match self {
      Self::Empty => *self = Self::Single(name, realm, entry),
      Self::Single(n, r, e) if *r == realm && n.as_ref() == name.as_ref() => *e = entry,
      Self::Single(..) => {
        let mut m = RealmMap::default();
        let prev = std::mem::replace(self, Self::Empty);
        if let Self::Single(n0, r0, e0) = prev {
          m.insert(n0, r0, e0);
        }
        m.insert(name, realm, entry);
        *self = Self::Map(m);
      }
      Self::Map(m) => {
        m.insert(name, realm, entry);
      }
    }
  }
  fn remove(&mut self, name: &str, realm: RealmId) {
    match self {
      Self::Empty => {}
      Self::Single(n, r, _) if *r == realm && n.as_ref() == name => *self = Self::Empty,
      Self::Single(..) => {}
      Self::Map(m) => {
        m.remove(name, realm);
        if m.is_empty() {
          *self = Self::Empty;
        }
      }
    }
  }
}

#[derive(Clone, Default)]
enum TypedShard {
  #[default]
  Empty,
  Single(TypeId, RealmId, SlotEntry),
  Map(FastMap<(TypeId, RealmId), SlotEntry>),
}
impl TypedShard {
  #[inline(always)]
  fn get(&self, tid: TypeId, realm: RealmId) -> Option<&SlotEntry> {
    match self {
      Self::Empty => None,
      Self::Single(t, r, e) => (*t == tid && *r == realm).then_some(e),
      Self::Map(m) => Self::get_map(m, tid, realm),
    }
  }
  #[inline(never)]
  fn get_map(m: &FastMap<(TypeId, RealmId), SlotEntry>, tid: TypeId, realm: RealmId) -> Option<&SlotEntry> {
    m.get(&(tid, realm))
  }
  fn insert(&mut self, tid: TypeId, realm: RealmId, entry: SlotEntry) {
    match self {
      Self::Empty => *self = Self::Single(tid, realm, entry),
      Self::Single(t, r, e) if *t == tid && *r == realm => *e = entry,
      Self::Single(t, r, e) => {
        let mut m = FastMap::default();
        m.insert((*t, *r), e.clone());
        m.insert((tid, realm), entry);
        *self = Self::Map(m);
      }
      Self::Map(m) => {
        m.insert((tid, realm), entry);
      }
    }
  }
  fn remove(&mut self, tid: TypeId, realm: RealmId) {
    match self {
      Self::Empty => {}
      Self::Single(t, r, _) if *t == tid && *r == realm => *self = Self::Empty,
      Self::Single(..) => {}
      Self::Map(m) => {
        m.remove(&(tid, realm));
        if m.is_empty() {
          *self = Self::Empty;
        }
      }
    }
  }
}

pub(super) struct ServiceRegistryInner {
  id: u64,
  seed: FastBuildHasher,
  by_name: [ShardSlot<NamedShard>; SVC_SHARDS],
  by_type: [ShardSlot<TypedShard>; SVC_SHARDS],
  write_mu: CachePadded<Mutex<()>>,
  watcher_count: CachePadded<AtomicUsize>,
  watchers: CachePadded<RwLock<WeakFiberBuckets>>,
  contender_count: CachePadded<AtomicUsize>,
  contenders: CachePadded<Mutex<WeakFiberBuckets>>,
}
impl Drop for ServiceRegistryInner {
  fn drop(&mut self) {
    clear_tls_reg(&TYPE_SHARD_CACHE, self.id);
    clear_tls_reg(&NAME_SHARD_CACHE, self.id);
  }
}
impl Default for ServiceRegistryInner {
  fn default() -> Self {
    Self {
      id: NEXT_SVC_REG_ID.fetch_add(1, Ordering::Relaxed),
      seed: FastBuildHasher(hash_seed()),
      by_name: std::array::from_fn(|_| ShardSlot::new()),
      by_type: std::array::from_fn(|_| ShardSlot::new()),
      write_mu: CachePadded(Mutex::new(())),
      watcher_count: CachePadded(AtomicUsize::new(0)),
      watchers: CachePadded(RwLock::new(RealmMap::default())),
      contender_count: CachePadded(AtomicUsize::new(0)),
      contenders: CachePadded(Mutex::new(RealmMap::default())),
    }
  }
}
impl ServiceRegistryInner {
  #[inline(always)]
  fn name_shard_hashed(&self, name_hash: u64, realm: RealmId) -> usize {
    let h = if realm.is_shared() { name_hash ^ self.seed.0 } else { (name_hash ^ self.seed.0 ^ realm.raw().wrapping_mul(0x517c_c1b7_2722_0a95)).wrapping_mul(0x517c_c1b7_2722_0a95) };
    ((h ^ (h >> 32)) as usize) & (SVC_SHARDS - 1)
  }
  #[inline]
  fn name_shard(&self, name: &str, realm: RealmId) -> usize {
    self.name_shard_hashed(hash_str_const(name), realm)
  }
  #[inline(always)]
  fn with_typed_slot<R>(&self, name: &str, name_hash: u64, tid: TypeId, realm: RealmId, f: impl FnOnce(&SlotEntry) -> R) -> Option<R> {
    let mut f = Some(f);
    let idx = self.name_shard_hashed(name_hash, realm);
    if let Some(res) = self.by_type[idx].with_cached(&TYPE_SHARD_CACHE, self.id, idx, |shard| shard.get(tid, realm).and_then(|e| f.take().map(|f| f(e)))) {
      return Some(res);
    }
    self.with_name_slot_cold(name, name_hash, realm, f.expect("callback present"))
  }
  #[cold]
  #[inline(never)]
  fn with_name_slot_cold<R>(&self, name: &str, name_hash: u64, realm: RealmId, f: impl FnOnce(&SlotEntry) -> R) -> Option<R> {
    let nidx = self.name_shard_hashed(name_hash, realm);
    self.by_name[nidx].with_cached(&NAME_SHARD_CACHE, self.id, nidx, |shard| shard.get(name, realm).map(f))
  }
  #[inline]
  fn with_slot<R>(&self, name: &str, name_hash: u64, typed: Option<TypeId>, realm: RealmId, f: impl FnOnce(&SlotEntry) -> R) -> Option<R> {
    if let Some(tid) = typed {
      return self.with_typed_slot(name, name_hash, tid, realm, f);
    }
    let nidx = self.name_shard_hashed(name_hash, realm);
    self.by_name[nidx].with_cached(&NAME_SHARD_CACHE, self.id, nidx, |shard| shard.get(name, realm).map(f))
  }
  getters! { |s|
    fn get_named_binding(&self, name: &str, realm: RealmId) -> Option<Arc<ServiceBinding>> => s.by_name[s.name_shard(name, realm)].load().get(name, realm).map(|e| Arc::clone(&e.binding));
    pub(super) fn has_binding_id(&self, name: &str, realm: RealmId, id: u64) -> bool => s.by_name[s.name_shard(name, realm)].load().get(name, realm).is_some_and(|e| e.binding.id == id);
  }
  fn notify_if_ready(&self, ctx: &Context, name: &str, realm: RealmId) {
    if ctx.fiber().is_ready() {
      self.notify_service_change(ctx, name, realm);
    }
  }
  #[inline]
  fn checked_resolve<T: Any + Send + Sync + 'static, R>(&self, ctx: &Context, name: &str, typed: Option<TypeId>, f: impl FnOnce(&AnyArc, &T) -> R) -> Result<R, CoreError> {
    self.resolve_slot_hashed(ctx, name, hash_str_const(name), pack_short_name(name), typed, |val, check| {
      if check.is_some_and(|c| !c(val.as_ref(), ctx)) {
        return Err(CoreError::NotProvided(name.to_owned()));
      }
      val.downcast_ref::<T>().map(|s| f(val, s)).ok_or_else(|| CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() })
    })
  }
  #[inline]
  fn checked_resolve_typed<S: Service, R>(&self, ctx: &Context, f: impl FnOnce(&AnyArc, &S) -> R) -> Result<R, CoreError> {
    let name_hash = const { hash_str_const(S::NAME) };
    let (realm, iso_ver) = ctx.realm_and_version_hashed(S::NAME, name_hash);
    let adm = if ctx.is_root() {
      None
    } else {
      let adm = resolve_admission_hashed(ctx, S::NAME, name_hash, const { pack_short_name(S::NAME) }, realm, iso_ver);
      let Some((af, opt)) = adm.as_ref(ctx.fiber()) else { return Err(err_not_injected(S::NAME)) };
      if let Some(f_adm) = af
        && !opt
        && !f_adm.is_active_or_unloading()
      {
        return Err(err_inactive(S::NAME));
      }
      Some(adm)
    };
    let mut f = Some(f);
    let idx = self.name_shard_hashed(name_hash, realm);
    enum Hit<R> {
      Ok(R),
      Err(Box<CoreError>),
      Miss,
    }
    let hit = self.by_type[idx].try_with_cached(&TYPE_SHARD_CACHE, self.id, idx, |shard| match shard.get(TypeId::of::<S>(), realm) {
      Some(e) if e.visible_to(ctx) => {
        if let Some(s) = e.value.downcast_ref::<S>() {
          if e.check.is_some() && !s.check(ctx) {
            return Hit::Err(Box::new(err_not_provided(S::NAME)));
          }
          Hit::Ok(f.take().expect("callback present")(&e.value, s))
        } else {
          Hit::Err(Box::new(Self::typed_mismatch_err::<S>(ctx, &e.value, e.check).unwrap_err()))
        }
      }
      _ => Hit::Miss,
    });
    match hit {
      Some(Hit::Ok(r)) => Ok(r),
      Some(Hit::Err(e)) => Err(*e),
      Some(Hit::Miss) => self.checked_resolve_typed_miss::<S, R>(ctx, adm.as_ref(), name_hash, realm, f.expect("callback present")),
      None => self.checked_resolve_typed_cache_miss::<S, R>(ctx, adm.as_ref(), idx, name_hash, realm, f.expect("callback present")),
    }
  }
  #[cold]
  #[inline(never)]
  fn checked_resolve_typed_cache_miss<S: Service, R>(
    &self, ctx: &Context, adm: Option<&crate::reflect::AdmResolution>, idx: usize, name_hash: u64, realm: RealmId, f: impl FnOnce(&AnyArc, &S) -> R,
  ) -> Result<R, CoreError> {
    let slot = &self.by_type[idx];
    let ver = slot.version.load(Ordering::Acquire);
    let guard = slot.load_and_cache(&TYPE_SHARD_CACHE, self.id, idx, ver);
    if let Some(e) = guard.get(TypeId::of::<S>(), realm)
      && e.visible_to(ctx)
    {
      if let Some(s) = e.value.downcast_ref::<S>() {
        if e.check.is_some() && !s.check(ctx) {
          return Err(err_not_provided(S::NAME));
        }
        return Ok(f(&e.value, s));
      }
      return Self::typed_mismatch_err::<S>(ctx, &e.value, e.check).map(|x| match x {});
    }
    drop(guard);
    self.checked_resolve_typed_miss::<S, R>(ctx, adm, name_hash, realm, f)
  }
  #[cold]
  #[inline(never)]
  fn checked_resolve_typed_miss<S: Service, R>(
    &self, ctx: &Context, adm: Option<&crate::reflect::AdmResolution>, name_hash: u64, realm: RealmId, f: impl FnOnce(&AnyArc, &S) -> R,
  ) -> Result<R, CoreError> {
    let (val, check) = self.resolve_typed_miss(ctx, adm, S::NAME, name_hash, realm)?;
    if let Some(s) = val.downcast_ref::<S>() {
      if check.is_some() && !s.check(ctx) {
        return Err(err_not_provided(S::NAME));
      }
      Ok(f(&val, s))
    } else {
      Self::typed_mismatch_err::<S>(ctx, &val, check).map(|x| match x {})
    }
  }
  #[cold]
  #[inline(never)]
  fn typed_mismatch_err<S: Service>(ctx: &Context, val: &AnyArc, check: Option<ValueCheckFn>) -> Result<std::convert::Infallible, CoreError> {
    if check.is_some_and(|c| !c(val.as_ref(), ctx)) {
      Err(CoreError::NotProvided(S::NAME.to_owned()))
    } else {
      Err(CoreError::TypeMismatch { service: S::NAME.to_owned(), expected: type_name::<S>().to_owned() })
    }
  }
  #[inline]
  fn try_get<T: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>) -> Option<Scoped<T>> {
    let (val, check) = self.with_slot(name, name_hash, typed, ctx.realm_id(name), |e| e.visible_to(ctx).then(|| (Arc::clone(&e.value), e.check)))??;
    let service = val.downcast::<T>().ok()?;
    check.is_none_or(|c| c(service.as_ref(), ctx)).then(|| Scoped { service, use_site: ctx.clone(), caller: None })
  }
  #[inline]
  fn resolve_typed<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, CoreError> {
    let name_hash = const { hash_str_const(S::NAME) };
    let (realm, iso_ver) = ctx.realm_and_version_hashed(S::NAME, name_hash);
    let adm = if ctx.is_root() {
      None
    } else {
      let adm = resolve_admission_hashed(ctx, S::NAME, name_hash, const { pack_short_name(S::NAME) }, realm, iso_ver);
      let Some((af, opt)) = adm.as_ref(ctx.fiber()) else { return Err(err_not_injected(S::NAME)) };
      if let Some(f_adm) = af
        && !opt
        && !f_adm.is_active_or_unloading()
      {
        return Err(err_inactive(S::NAME));
      }
      Some(adm)
    };
    let idx = self.name_shard_hashed(name_hash, realm);
    let found =
      self.by_type[idx].try_with_cached(&TYPE_SHARD_CACHE, self.id, idx, |shard| shard.get(TypeId::of::<S>(), realm).and_then(|e| e.visible_to(ctx).then(|| (Arc::clone(&e.value), e.check))));
    let (val, check) = match found {
      Some(Some(pair)) => pair,
      Some(None) => self.resolve_typed_miss(ctx, adm.as_ref(), S::NAME, name_hash, realm)?,
      None => self.resolve_typed_cache_miss(ctx, adm.as_ref(), idx, TypeId::of::<S>(), S::NAME, name_hash, realm)?,
    };
    match val.downcast::<S>() {
      Ok(service) => {
        if check.is_some() && !service.check(ctx) {
          return Err(err_not_provided(S::NAME));
        }
        Ok(Scoped { service, use_site: ctx.clone(), caller: None })
      }
      Err(val) => Self::typed_mismatch_err::<S>(ctx, &val, check).map(|x| match x {}),
    }
  }
  #[cold]
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn resolve_typed_cache_miss(
    &self, ctx: &Context, adm: Option<&crate::reflect::AdmResolution>, idx: usize, tid: TypeId, name: &str, name_hash: u64, realm: RealmId,
  ) -> Result<(AnyArc, Option<ValueCheckFn>), CoreError> {
    let slot = &self.by_type[idx];
    let ver = slot.version.load(Ordering::Acquire);
    let guard = slot.load_and_cache(&TYPE_SHARD_CACHE, self.id, idx, ver);
    if let Some(e) = guard.get(tid, realm)
      && e.visible_to(ctx)
    {
      return Ok((Arc::clone(&e.value), e.check));
    }
    drop(guard);
    self.resolve_typed_miss(ctx, adm, name, name_hash, realm)
  }
  #[cold]
  #[inline(never)]
  fn resolve_typed_miss(&self, ctx: &Context, adm: Option<&crate::reflect::AdmResolution>, name: &str, name_hash: u64, realm: RealmId) -> Result<(AnyArc, Option<ValueCheckFn>), CoreError> {
    if let Some(Some(pair)) = self.with_name_slot_cold(name, name_hash, realm, |e| e.visible_to(ctx).then(|| (Arc::clone(&e.value), e.check))) {
      return Ok(pair);
    }
    let af = adm.and_then(|a| a.as_ref(ctx.fiber()).and_then(|(af, _)| af));
    let bound = af.and_then(|af| read(&af.inner.data).dependencies.get(name, realm).cloned()).ok_or_else(|| err_not_provided(name))?;
    let v = read(&bound.val);
    Ok((Arc::clone(&v.value), v.check))
  }
  #[inline]
  fn resolve<T: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, typed: Option<TypeId>) -> Result<Scoped<T>, CoreError> {
    self.resolve_slot_hashed(ctx, name, hash_str_const(name), pack_short_name(name), typed, |val, check| {
      if check.is_some_and(|c| !c(val.as_ref(), ctx)) {
        return Err(CoreError::NotProvided(name.to_owned()));
      }
      Arc::clone(val)
        .downcast::<T>()
        .map(|service| Scoped { service, use_site: ctx.clone(), caller: None })
        .map_err(|_| CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() })
    })
  }
  pub(super) fn remove_contender(&self, fid: u64, keys: &[(Arc<str>, RealmId)]) {
    if self.contender_count.load(Ordering::Acquire) == 0 {
      return;
    }
    let mut cs = lock(&self.contenders);
    keys.iter().for_each(|(n, r)| prune_weak_bucket(&mut cs, n, *r, Some(fid), true));
    self.contender_count.store(usize::from(!cs.is_empty()), Ordering::Release);
  }
  pub(super) fn lookup_slot(&self, name: &str, realm: RealmId, check_ctx: &Context, strict: bool) -> Option<Arc<ServiceBinding>> {
    let (b, v, c) = self.by_name[self.name_shard(name, realm)]
      .load()
      .get(name, realm)
      .and_then(|e| (e.provider.is_ready() || (!strict && e.provider.is_ancestor_of(check_ctx.fiber()))).then(|| (Arc::clone(&e.binding), Arc::clone(&e.value), e.check)))?;
    c.is_none_or(|f| f(v.as_ref(), check_ctx)).then_some(b)
  }
  #[cold]
  #[inline(never)]
  fn resolve_bound_fallback<R>(af: Option<&Fiber>, name: &str, realm: RealmId, f: Option<impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>>) -> Result<R, CoreError> {
    let bound = af.and_then(|af| read(&af.inner.data).dependencies.get(name, realm).cloned()).ok_or_else(|| CoreError::NotProvided(name.to_owned()))?;
    let (val, check) = {
      let v = read(&bound.val);
      (Arc::clone(&v.value), v.check)
    };
    f.map_or_else(|| Err(CoreError::NotProvided(name.to_owned())), |f| f(&val, check))
  }
  #[inline]
  fn resolve_slot_hashed<R>(
    &self, ctx: &Context, name: &str, name_hash: u64, packed: Option<(u8, [u64; 3])>, typed: Option<TypeId>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>,
  ) -> Result<R, CoreError> {
    let (realm, iso_ver) = ctx.realm_and_version_hashed(name, name_hash);
    if ctx.is_root() {
      return match self.with_slot(name, name_hash, typed, realm, |e| e.visible_to(ctx).then(|| f(&e.value, e.check))) {
        Some(Some(res)) => res,
        _ => Err(CoreError::NotProvided(name.to_owned())),
      };
    }
    let adm = resolve_admission_hashed(ctx, name, name_hash, packed, realm, iso_ver);
    let (af, opt) = adm.as_ref(ctx.fiber()).ok_or_else(|| CoreError::NotInjected(name.to_owned()))?;
    if let Some(f_adm) = af
      && !opt
      && !f_adm.is_active_or_unloading()
    {
      return Err(CoreError::InactiveContext(name.to_owned()));
    }
    let mut f = Some(f);
    if let Some(res) = self.with_slot(name, name_hash, typed, realm, |e| e.visible_to(ctx).then(|| f.take().map(|f| f(&e.value, e.check))).flatten()).flatten() {
      return res;
    }
    Self::resolve_bound_fallback(af, name, realm, f)
  }
  pub(super) fn wake_contenders(&self, name: &str, realm: RealmId) {
    if self.contender_count.load(Ordering::Acquire) == 0 {
      return;
    }
    if !self.by_name[self.name_shard(name, realm)].load().contains(name, realm) {
      let fibers: Vec<Fiber> = {
        let mut cs = lock(&self.contenders);
        let removed = cs.remove(name, realm);
        self.contender_count.store(usize::from(!cs.is_empty()), Ordering::Release);
        removed.into_iter().flat_map(FastMap::into_values).filter_map(|w| w.upgrade().map(|inner| Fiber { inner })).collect()
      };
      fibers.into_iter().for_each(|f| f.retry_contender());
    }
  }
  fn remove_type_slot(&self, name: &str, tid: TypeId, realm: RealmId, binding_id: u64) -> Option<Arc<TypedShard>> {
    let idx = self.name_shard(name, realm);
    let slot = &self.by_type[idx];
    let cur = slot.load();
    cur.get(tid, realm).is_some_and(|e| e.binding.id == binding_id).then(|| {
      let mut next = (**cur).clone();
      next.remove(tid, realm);
      slot.swap_under_lock(&TYPE_SHARD_CACHE, self.id, idx, Arc::new(next))
    })
  }
  fn write_slot(
    &self, name: &Arc<str>, realm: RealmId, binding_id: u64, old_tid: Option<TypeId>, typed_key: Option<TypeId>, entry: SlotEntry,
  ) -> (Arc<NamedShard>, Option<Arc<TypedShard>>, Option<Arc<TypedShard>>) {
    let nidx = self.name_shard(name, realm);
    let n_slot = &self.by_name[nidx];
    let mut next_name = (**n_slot.load()).clone();
    next_name.insert(Arc::clone(name), realm, entry.clone());
    let old_name = n_slot.swap_under_lock(&NAME_SHARD_CACHE, self.id, nidx, Arc::new(next_name));
    let removed_old = old_tid.filter(|&t| Some(t) != typed_key).and_then(|t| self.remove_type_slot(name, t, realm, binding_id));
    let old_typed = typed_key.map(|tid| {
      let t_slot = &self.by_type[nidx];
      let mut next_typed = (**t_slot.load()).clone();
      next_typed.insert(tid, realm, entry);
      t_slot.swap_under_lock(&TYPE_SHARD_CACHE, self.id, nidx, Arc::new(next_typed))
    });
    (old_name, removed_old, old_typed)
  }
  fn remove_from_table(&self, binding: &ServiceBinding) -> bool {
    let (removed, old) = {
      let _w = lock(&self.write_mu);
      let nidx = self.name_shard(&binding.name, binding.realm);
      let n_slot = &self.by_name[nidx];
      let cur = n_slot.load();
      if cur.get(&binding.name, binding.realm).is_some_and(|e| e.binding.id == binding.id) {
        let old_typed = read(&binding.val).typed_key.and_then(|t| self.remove_type_slot(&binding.name, t, binding.realm, binding.id));
        let mut next = (**cur).clone();
        next.remove(&binding.name, binding.realm);
        (true, Some((n_slot.swap_under_lock(&NAME_SHARD_CACHE, self.id, nidx, Arc::new(next)), old_typed)))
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
    self.watcher_count.store(usize::from(!watchers.is_empty()), Ordering::Release);
  }
  pub(super) fn notify_service_change(&self, ctx: &Context, name: &str, realm: RealmId) {
    if self.watcher_count.load(Ordering::Acquire) != 0 {
      let (mut candidates, mut has_dead) = (Vec::new(), false);
      if let Some(bucket) = read(&self.watchers).get(name, realm) {
        for w in bucket.values() {
          match w.upgrade() {
            Some(inner) => candidates.push(Fiber { inner }),
            None => has_dead = true,
          }
        }
      }
      if has_dead {
        let mut watchers = write(&self.watchers);
        prune_weak_bucket(&mut watchers, name, realm, None, true);
        self.watcher_count.store(usize::from(!watchers.is_empty()), Ordering::Release);
      }
      candidates.into_iter().for_each(|f| f.trigger_reevaluate());
    }
    if ctx.has_hooks_of::<ServiceEvent>() {
      let _ = ctx.emit::<ServiceEvent>(&ServiceChangePayload { name: name.to_owned(), realm });
    }
  }
  pub(super) fn unregister_binding(&self, binding: &Arc<ServiceBinding>, notify: bool) -> (bool, bool) {
    let removed = self.remove_from_table(binding);
    binding.ctx.fiber().remove_provision(binding);
    if removed {
      let deps: Vec<Fiber> = {
        let mut d = lock(&binding.dependents);
        d.unregistered = true;
        if d.map.is_empty() { Vec::new() } else { d.map.values().cloned().collect() }
      };
      let has_deps = !deps.is_empty();
      if notify {
        self.notify_service_change(&binding.ctx, &binding.name, binding.realm);
      }
      deps.into_iter().for_each(|dep| dep.trigger_reevaluate());
      (true, has_deps)
    } else {
      (false, false)
    }
  }
}

impl Context {
  #[inline]
  pub fn service<S: Service>(&self) -> Result<Scoped<S>, CoreError> {
    self.inner.root.services.resolve_typed::<S>(self)
  }
  #[inline]
  pub fn service_named<S: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<S>, CoreError> {
    self.inner.root.services.resolve::<S>(self, name, None)
  }
  #[inline]
  pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
    self.inner.root.services.try_get::<S>(self, S::NAME, const { hash_str_const(S::NAME) }, Some(TypeId::of::<S>()))
  }
  #[inline]
  pub fn get_named<S: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<S>> {
    self.inner.root.services.try_get::<S>(self, name, hash_str_const(name), None)
  }
  #[inline]
  pub fn with_service<S: Service, R>(&self, f: impl FnOnce(&S) -> R) -> Result<R, CoreError> {
    self.inner.root.services.checked_resolve_typed::<S, R>(self, |_, s| f(s))
  }
  #[inline]
  pub fn with_service_named<T: Any + Send + Sync + 'static, R>(&self, name: &str, f: impl FnOnce(&T) -> R) -> Result<R, CoreError> {
    self.inner.root.services.checked_resolve::<T, R>(self, name, None, |_, s| f(s))
  }
  pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    self.provide_inner(Arc::from(S::NAME), Some(TypeId::of::<S>()), service, Some(typed_check::<S>), true)
  }
  pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.provide_inner(Arc::from(name.into()), None, value, None, true)
  }
  pub fn set_service<S: Service>(&self, value: Arc<S>) -> Result<(), CoreError> {
    self.set_inner(S::NAME, Some(TypeId::of::<S>()), value, Some(typed_check::<S>))
  }
  pub fn on_service<F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.on_default::<ServiceEvent, _>(l)
  }
  pub fn set_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<(), CoreError> {
    let (name, val): (String, AnyArc) = (name.into(), value);
    match self.set_inner(&name, None, Arc::clone(&val), None) {
      Ok(()) => Ok(()),
      Err(CoreError::CannotSetWithoutProvide(_)) => {
        let arc_name: Arc<str> = Arc::from(name);
        match self.provide_inner(Arc::clone(&arc_name), None, Arc::clone(&val), None, false) {
          Ok(_) => Ok(()),
          Err(CoreError::AlreadyRegistered { .. }) => self.set_inner(&arc_name, None, val, None),
          Err(e) => Err(e),
        }
      }
      Err(e) => Err(e),
    }
  }
  fn set_inner(&self, name: &str, typed_key: Option<TypeId>, value: AnyArc, check: Option<ValueCheckFn>) -> Result<(), CoreError> {
    self.fiber().assert_running_generation(self.generation()).map_err(|_| CoreError::InactiveContext(name.to_owned()))?;
    let (inner, realm) = (&self.inner.root.services, self.realm_id(name));
    let old = {
      let _w = lock(&inner.write_mu);
      let Some(binding) = inner.get_named_binding(name, realm) else { return Err(CoreError::CannotSetWithoutProvide(name.to_owned())) };
      if binding.ctx.fiber().id() != self.fiber().id() {
        return Err(CoreError::CannotSetInMultipleFibers(name.to_owned()));
      }
      if binding.ctx.generation() != self.generation() || self.fiber().assert_running_generation(self.generation()).is_err() {
        return Err(CoreError::InactiveContext(name.to_owned()));
      }
      let (old_val, old_tid) = {
        let mut v = write(&binding.val);
        let r = (std::mem::replace(&mut v.value, Arc::clone(&value)), v.typed_key);
        (v.typed_key, v.check) = (typed_key, check);
        r
      };
      (old_val, inner.write_slot(&binding.name, realm, binding.id, old_tid, typed_key, SlotEntry::new(Arc::clone(&binding), binding.ctx.fiber().clone(), value, check)))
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
    let (inner, owner, realm) = (Arc::clone(&self.inner.root.services), self.clone(), self.realm_id(&name));
    if !owner.fiber().is_root() {
      owner.root().validate_provide(&owner, &name)?;
    }
    let binding = Arc::new(ServiceBinding {
      id: NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed),
      name: Arc::clone(&name),
      ctx: owner.clone(),
      realm,
      val: RwLock::new(BindingValue { value: Arc::clone(&value), typed_key, check }),
      dependents: Mutex::new(ServiceDependents::default()),
      release_notify: Notify::new(),
    });
    let (owner_e, label) = (owner.clone(), Arc::clone(&name));
    owner.fiber().effect_with_entry(&owner, move || {
      let (conflict, old_slots) = {
        let _w = lock(&inner.write_mu);
        if let Some(ex) = inner.get_named_binding(&name, realm) {
          let registered = register_contender && !owner_e.fiber().is_root() && ex.ctx.fiber().id() != owner_e.fiber().id() && {
            let mut cs = lock(&inner.contenders);
            prune_weak_bucket(&mut cs, &name, realm, None, true);
            cs.entry_or_default(Arc::clone(&name), realm).insert(owner_e.fiber().id(), Arc::downgrade(&owner_e.fiber().inner));
            inner.contender_count.store(1, Ordering::Release);
            true
          };
          (Some((ex.ctx.fiber().name(), registered)), None)
        } else {
          let old = inner.write_slot(&name, realm, binding.id, None, typed_key, SlotEntry::new(Arc::clone(&binding), binding.ctx.fiber().clone(), value, check));
          (None, Some(old))
        }
      };
      drop(old_slots);
      if let Some((owner_name, registered)) = conflict {
        if registered {
          let disposed = {
            let mut d = write(&owner_e.fiber().inner.data);
            d.disposed || {
              if !d.contender_keys.iter().any(|(n, r)| *r == realm && n.as_ref() == name.as_ref()) {
                d.contender_keys.push((Arc::clone(&name), realm));
              }
              false
            }
          };
          if disposed {
            inner.remove_contender(owner_e.fiber().id(), &[(Arc::clone(&name), realm)]);
          }
        }
        return Err(CoreError::AlreadyRegistered { service: name.as_ref().to_owned(), owner: owner_name });
      }
      owner_e.fiber().add_provision(Arc::clone(&binding));
      inner.notify_if_ready(&owner_e, &name, realm);
      Ok(EffectEntry::from_internal(
        InternalDisposer::Provider { svcs: Arc::clone(&inner), binding: Arc::clone(&binding) },
        Some(Cow::Owned(label.as_ref().to_owned())),
        Some(Arc::downgrade(&owner_e.fiber().inner)),
      ))
    })
  }
}

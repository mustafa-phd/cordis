use crate::{
  context::Context,
  fiber::{Disposable, Fiber, FiberInner},
  reflect::{Inject, RealmId, check_admission_hashed, declared_provisions, resolve_admission_hashed},
  utils::{
    AnyArc, CachePadded, CoreError, EffectLabel, FastMap, RealmMap, SingleOrMap, hash_seed, hash_str_const,
    lock::{lock, read, write},
  },
};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::{
  any::{Any, TypeId, type_name},
  cell::Cell,
  fmt,
  ops::Deref,
  panic::AssertUnwindSafe,
  sync::{
    Arc, Condvar, LazyLock, Mutex, OnceLock, RwLock, Weak,
    atomic::{AtomicU64, AtomicUsize, Ordering},
  },
  thread::ThreadId,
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
        let (f, _) = check_admission_hashed(target, Self::NAME, const { hash_str_const(Self::NAME) })?;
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
  pub fn inner(&self) -> &Arc<T> {
    &self.service
  }
  pub fn caller(&self) -> &Context {
    self.caller.as_ref().unwrap_or(&self.use_site)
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

type LazyFactoryFn = dyn Fn(&Context) -> Result<AnyArc, CoreError> + Send + Sync;

#[derive(Default)]
struct LazyWaitGraph {
  owners: FastMap<u64, (ThreadId, Arc<str>)>,
  waiting: FastMap<ThreadId, u64>,
}

#[derive(Default)]
struct LazyInitCoordinator {
  state: Mutex<LazyWaitGraph>,
  condvar: Condvar,
}

struct LazyOwnerGuard<'a> {
  coord: &'a LazyInitCoordinator,
  binding_id: u64,
}
impl Drop for LazyOwnerGuard<'_> {
  fn drop(&mut self) {
    let mut g = lock(&self.coord.state);
    g.owners.remove(&self.binding_id);
    self.coord.condvar.notify_all();
  }
}

struct LazySlot {
  value: OnceLock<AnyArc>,
  factory: Box<LazyFactoryFn>,
  binding_id: u64,
  name: Arc<str>,
  provider_ctx: Context,
}
impl LazySlot {
  fn detect_cycle(graph: &LazyWaitGraph, me: ThreadId, owner: ThreadId, first_name: &str) -> Option<Vec<String>> {
    if owner == me {
      return Some(vec![first_name.to_owned(), first_name.to_owned()]);
    }
    let mut cycle = vec![first_name.to_owned()];
    let mut cur = owner;
    for _ in 0..=graph.waiting.len() {
      let &waited_binding = graph.waiting.get(&cur)?;
      let (next_owner, next_name) = graph.owners.get(&waited_binding)?;
      cycle.push(next_name.as_ref().to_owned());
      if *next_owner == me {
        cycle.push(first_name.to_owned());
        return Some(cycle);
      }
      cur = *next_owner;
    }
    None
  }
  fn get_or_init(&self, coord: &LazyInitCoordinator) -> Result<AnyArc, CoreError> {
    if let Some(val) = self.value.get() {
      return Ok(Arc::clone(val));
    }
    let me = std::thread::current().id();
    {
      let mut g = lock(&coord.state);
      loop {
        if let Some(val) = self.value.get() {
          return Ok(Arc::clone(val));
        }
        match g.owners.get(&self.binding_id) {
          None => {
            g.owners.insert(self.binding_id, (me, Arc::clone(&self.name)));
            break;
          }
          Some((owner, _)) => {
            if let Some(cycle) = Self::detect_cycle(&g, me, *owner, &self.name) {
              return Err(CoreError::CircularDependency { component: Some(self.provider_ctx.fiber().name()), cycle });
            }
            g.waiting.insert(me, self.binding_id);
            g = coord.condvar.wait(g).unwrap_or_else(std::sync::PoisonError::into_inner);
            g.waiting.remove(&me);
          }
        }
      }
    }
    let _owner_guard = LazyOwnerGuard { coord, binding_id: self.binding_id };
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

const MAX_ALIAS_HOPS: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct BindingChainIds {
  ids: [u64; MAX_ALIAS_HOPS + 1],
  len: usize,
}

#[derive(Clone)]
pub(super) struct BindingChain {
  terminal: Arc<ServiceBinding>,
  intermediates: [Option<Arc<ServiceBinding>>; MAX_ALIAS_HOPS],
  intermediate_len: usize,
}
impl BindingChain {
  fn single(terminal: Arc<ServiceBinding>) -> Self {
    Self { terminal, intermediates: [const { None }; MAX_ALIAS_HOPS], intermediate_len: 0 }
  }
  #[inline]
  pub(super) fn terminal(&self) -> &Arc<ServiceBinding> {
    &self.terminal
  }
  #[inline]
  pub(super) fn iter(&self) -> impl Iterator<Item = &Arc<ServiceBinding>> {
    self.intermediates[..self.intermediate_len].iter().flatten().chain(std::iter::once(&self.terminal))
  }
  pub(super) fn ids(&self) -> BindingChainIds {
    let mut ids = [0u64; MAX_ALIAS_HOPS + 1];
    let mut len = 0usize;
    for b in self.iter() {
      ids[len] = b.id;
      len += 1;
    }
    BindingChainIds { ids, len }
  }
  pub(super) fn same_ids(&self, other: &Self) -> bool {
    self.terminal.id == other.terminal.id
      && self.intermediate_len == other.intermediate_len
      && self.intermediates[..self.intermediate_len].iter().zip(&other.intermediates[..other.intermediate_len]).all(|(a, b)| a.as_ref().map(|x| x.id) == b.as_ref().map(|x| x.id))
  }
  pub(super) fn remove_dependent(&self, fiber_id: u64) {
    for b in self.iter() {
      b.remove_dependent(fiber_id);
    }
  }
}

#[derive(Clone)]
enum SlotData {
  Eager(AnyArc),
  Lazy(Arc<LazySlot>),
  Alias { target: Arc<str>, target_hash: u64, target_realm: RealmId },
}
impl SlotData {
  #[inline]
  fn as_eager(&self) -> Option<&AnyArc> {
    match self {
      Self::Eager(v) => Some(v),
      Self::Lazy(_) | Self::Alias { .. } => None,
    }
  }
}

#[derive(Clone)]
struct AliasLink {
  name: Arc<str>,
  name_hash: u64,
  realm: RealmId,
  binding_id: u64,
  typed_key: Option<TypeId>,
  check: Option<ValueCheckFn>,
  provider: Fiber,
  provider_is_root: bool,
  ctx: Context,
}

struct MirrorTarget {
  value: AnyArc,
  provider: Fiber,
  provider_is_root: bool,
  hop_ids: [u64; MAX_ALIAS_HOPS],
  hop_len: usize,
}

enum AliasResolveError {
  NotFound,
  Cycle(Vec<String>),
}

type HopChecks = ([Option<ValueCheckFn>; MAX_ALIAS_HOPS + 1], usize);

#[inline]
fn run_hop_checks(checks: &HopChecks, value: &AnyArc, ctx: &Context) -> bool {
  checks.0[..checks.1].iter().all(|c| c.is_none_or(|f| f(value.as_ref(), ctx)))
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
  pub(super) fn try_add_dependent(&self, fiber: &Fiber, svcs: &ServiceRegistryInner) -> bool {
    let mut d = lock(&self.dependents);
    !d.unregistered && self.ctx.fiber().is_ready() && svcs.has_binding_id(&self.name, self.realm, self.id) && {
      if d.map.get(&fiber.id()).is_none() {
        d.map.insert(fiber.id(), fiber.clone());
      }
      true
    }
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

#[inline(always)]
fn provider_visible_to(provider_is_root: bool, provider: &Fiber, ctx: &Context) -> bool {
  provider_is_root || provider.is_ready() || provider.is_ancestor_of(ctx.fiber())
}
fn prune_weak_bucket(map: &mut WeakFiberBuckets, name: &str, realm: RealmId, remove_fid: Option<u64>, drop_dead: bool) {
  if map.get_mut(name, realm).is_some_and(|b| {
    if let Some(fid) = remove_fid {
      b.remove(&fid);
    };
    if drop_dead {
      b.retain(|_, w| w.strong_count() > 0);
    }
    b.is_empty()
  }) {
    map.remove(name, realm);
  }
}
#[inline(always)]
fn svc_tls_idx(reg_id: u64, name_hash: u64, iso_id: u64) -> usize {
  let h = reg_id.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ name_hash ^ iso_id.wrapping_mul(0x517c_c1b7_2722_0a95);
  ((h ^ (h >> 32)) as usize) & (SVC_TLS_SIZE - 1)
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
  #[inline]
  fn new(binding: Arc<ServiceBinding>, provider: Fiber, data: SlotData, typed_key: Option<TypeId>, check: Option<ValueCheckFn>) -> Self {
    Self { provider_is_root: provider.is_root(), data, typed_key, check, binding, provider }
  }
  #[inline]
  fn visible_to(&self, ctx: &Context) -> bool {
    provider_visible_to(self.provider_is_root, &self.provider, ctx)
  }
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
  #[inline(always)]
  fn pack_ep(struct_ep: u64, svc_ep: u64) -> u64 {
    struct_ep ^ svc_ep.rotate_left(32)
  }
  #[inline(always)]
  fn pack_sf(shard_idx: usize, need_active: bool) -> u32 {
    (shard_idx as u32) | ((need_active as u32) << 31)
  }
}
thread_local! {
  static SVC_TLS_CACHE: [SvcTlsSlot; SVC_TLS_SIZE] = const { [const { SvcTlsSlot::empty() }; SVC_TLS_SIZE] };
}

#[derive(Clone, Default)]
struct NamedShard(SingleOrMap<Arc<str>, SingleOrMap<RealmId, Arc<SlotEntry>>>);
impl NamedShard {
  #[inline(always)]
  fn get(&self, name: &str, realm: RealmId) -> Option<&Arc<SlotEntry>> {
    self.0.get(name)?.get(&realm)
  }
  fn insert(&mut self, name: Arc<str>, realm: RealmId, entry: Arc<SlotEntry>) {
    match self.0.get_mut(name.as_ref()) {
      Some(slot) => _ = slot.insert(realm, entry),
      None => _ = self.0.insert(name, SingleOrMap::Single(realm, entry)),
    }
  }
  fn remove(&mut self, name: &str, realm: RealmId) {
    if self.0.get_mut(name).is_some_and(|slot| {
      slot.remove(&realm);
      slot.is_empty()
    }) {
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
  fn from_eager(e: &SlotEntry, value: &AnyArc) -> Self {
    Self { provider_is_root: e.provider_is_root, value: Arc::clone(value), check: e.check, binding_id: e.binding.id, provider: e.provider.clone() }
  }
  #[inline(always)]
  fn visible_to(&self, ctx: &Context) -> bool {
    provider_visible_to(self.provider_is_root, &self.provider, ctx)
  }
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
  alias_count: CachePadded<AtomicUsize>,
  reverse_aliases: RwLock<RealmMap<FastMap<u64, AliasLink>>>,
  lazy_coord: LazyInitCoordinator,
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
      alias_count: CachePadded(AtomicUsize::new(0)),
      reverse_aliases: RwLock::new(RealmMap::default()),
      lazy_coord: LazyInitCoordinator::default(),
    }
  }
}
impl ServiceRegistryInner {
  #[inline]
  fn check_and_apply<T: Any + Send + Sync + 'static, R>(ctx: &Context, name: &str, value: &AnyArc, check: Option<ValueCheckFn>, f: impl FnOnce(&AnyArc, &T) -> R) -> Result<R, CoreError> {
    if check.is_some_and(|c| !c(value.as_ref(), ctx)) {
      Err(CoreError::NotProvided(name.to_owned()))
    } else {
      value.downcast_ref::<T>().map(|s| f(value, s)).ok_or_else(|| CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() })
    }
  }
  #[inline(always)]
  fn downcast_scoped<T: Any + Send + Sync + 'static>(name: &str, res: Result<Option<Scoped<T>>, CoreError>) -> Result<Scoped<T>, CoreError> {
    res?.ok_or_else(|| CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() })
  }
  fn reevaluate_all(first: Option<Fiber>, rest: Vec<Fiber>) {
    first.into_iter().chain(rest).for_each(|f| f.trigger_reevaluate())
  }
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
  #[inline(always)]
  fn lookup_tls_shard(&self, name_hash: u64, tid: TypeId, iso_id: u64, adm: Option<(u64, u64, &Fiber)>) -> Option<(usize, RealmId)> {
    let tls_idx = svc_tls_idx(self.id, name_hash, iso_id);
    SVC_TLS_CACHE.with(|c| {
      let sl = &c[tls_idx];
      if sl.reg_id.get() == self.id && sl.iso_id.get() == iso_id && sl.tid.get() == tid {
        let sf = sl.shard_and_flags.get();
        if adm.is_none_or(|(fid, ep_tag, fiber)| sl.adm_fiber_id.get() == fid && sl.adm_ep_tag.get() == ep_tag && ((sf >> 31) == 0 || fiber.is_active_or_unloading())) {
          return Some(((sf as usize) & (SVC_SHARDS - 1), sl.realm.get()));
        }
      }
      None
    })
  }
  #[inline(always)]
  fn fast_typed_slot<S: Service>(&self, ctx: &Context) -> Option<(usize, TypeId, RealmId)> {
    let (name_hash, tid, iso_id) = (const { hash_str_const(S::NAME) }, TypeId::of::<S>(), ctx.isolate_id());
    let (shard_idx, realm) = if ctx.is_root() {
      if iso_id == 0 { (self.shard_idx(name_hash, RealmId::SHARED), RealmId::SHARED) } else { self.lookup_tls_shard(name_hash, tid, iso_id, None)? }
    } else {
      let (fiber, (se, ve)) = (ctx.fiber(), ctx.inner.root.adm_epochs(name_hash));
      self.lookup_tls_shard(name_hash, tid, iso_id, Some((fiber.id(), SvcTlsSlot::pack_ep(se, ve), fiber)))?
    };
    Some((shard_idx & (SVC_SHARDS - 1), tid, realm))
  }
  pub(super) fn has_binding_id(&self, name: &str, realm: RealmId, id: u64) -> bool {
    self.by_name[self.name_shard(name, realm).1].load().get(name, realm).is_some_and(|e| e.binding.id == id)
  }
  fn notify_if_ready(&self, ctx: &Context, name: &str, realm: RealmId) {
    if ctx.fiber().is_ready() {
      self.notify_service_change(ctx, name, realm);
    }
  }
  pub(super) fn notify_service_change(&self, ctx: &Context, name: &str, realm: RealmId) {
    self.notify_service_change_with_deps(ctx, name, realm, None, Vec::new())
  }
  fn checked_resolve<T: Any + Send + Sync + 'static, R>(&self, ctx: &Context, name: &str, typed: Option<TypeId>, f: impl FnOnce(&AnyArc, &T) -> R) -> Result<R, CoreError> {
    self.resolve_slot_hashed(ctx, name, hash_str_const(name), typed, |val, chk| Self::check_and_apply(ctx, name, val, chk, f))
  }
  #[inline(always)]
  fn checked_resolve_typed<S: Service, R>(&self, ctx: &Context, f: impl FnOnce(&AnyArc, &S) -> R) -> Result<R, CoreError> {
    if let Some((si, tid, realm)) = self.fast_typed_slot::<S>(ctx)
      && let Some(e) = self.by_type[si & (SVC_SHARDS - 1)].load().get(&(tid, realm))
      && e.visible_to(ctx)
      && let Some(svc) = e.value.downcast_ref::<S>()
      && (!S::HAS_CHECK || e.check.is_none() || svc.check(ctx))
    {
      return Ok(f(&e.value, svc));
    }
    self.checked_resolve_typed_slow::<S, R>(ctx, f)
  }
  #[cold]
  fn checked_resolve_typed_slow<S: Service, R>(&self, ctx: &Context, f: impl FnOnce(&AnyArc, &S) -> R) -> Result<R, CoreError> {
    self.resolve_slot_hashed(ctx, S::NAME, const { hash_str_const(S::NAME) }, Some(TypeId::of::<S>()), |val, chk| Self::check_and_apply(ctx, S::NAME, val, chk, f))
  }
  #[inline(always)]
  fn resolve_typed<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, CoreError> {
    if let Some((si, tid, realm)) = self.fast_typed_slot::<S>(ctx)
      && let Some(e) = self.by_type[si & (SVC_SHARDS - 1)].load().get(&(tid, realm))
      && e.visible_to(ctx)
      && let Ok(service) = Arc::clone(&e.value).downcast::<S>()
      && (!S::HAS_CHECK || e.check.is_none() || service.check(ctx))
    {
      return Ok(Scoped { service, use_site: ctx.clone(), caller: None });
    }
    Self::downcast_scoped(S::NAME, self.checked_resolve_typed_slow::<S, _>(ctx, |v, _| Arc::clone(v).downcast::<S>().ok().map(|service| Scoped { service, use_site: ctx.clone(), caller: None })))
  }
  fn resolve<T: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, typed: Option<TypeId>) -> Result<Scoped<T>, CoreError> {
    Self::downcast_scoped(name, self.checked_resolve::<T, _>(ctx, name, typed, |v, _| Arc::clone(v).downcast::<T>().ok().map(|service| Scoped { service, use_site: ctx.clone(), caller: None })))
  }
  #[inline]
  fn try_get<T: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>) -> Option<Scoped<T>> {
    let (realm, si) = (ctx.realm_id(name), self.shard_idx(name_hash, ctx.realm_id(name)));
    if let Some(tid) = typed
      && let Some(e) = self.by_type[si].load().get(&(tid, realm))
    {
      if !e.visible_to(ctx) {
        return None;
      }
      let service = Arc::clone(&e.value).downcast::<T>().ok()?;
      return e.check.is_none_or(|c| c(service.as_ref(), ctx)).then(|| Scoped { service, use_site: ctx.clone(), caller: None });
    }
    self
      .resolve_named_slot(
        ctx,
        si,
        name,
        realm,
        |e| e.visible_to(ctx),
        |_, _, val, chk, _, _| {
          if chk.is_some_and(|c| !c(val.as_ref(), ctx)) {
            return Err(CoreError::NotProvided(name.to_owned()));
          }
          let service = Arc::clone(val).downcast::<T>().map_err(|_| CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() })?;
          Ok(Scoped { service, use_site: ctx.clone(), caller: None })
        },
      )
      .ok()
      .flatten()
  }
  pub(super) fn remove_contender(&self, fid: u64, keys: &[(Arc<str>, RealmId)]) {
    if self.contender_count.load(Ordering::Acquire) != 0 {
      let mut cs = lock(&self.contenders);
      keys.iter().for_each(|(n, r)| prune_weak_bucket(&mut cs, n, *r, Some(fid), true));
      self.contender_count.store(cs.len(), Ordering::Release);
    }
  }
  pub(super) fn lookup_slot(&self, name: &str, realm: RealmId, check_ctx: &Context, strict: bool) -> Option<BindingChain> {
    let is_vis = |e: &SlotEntry| e.provider.is_ready() || (!strict && e.provider.is_ancestor_of(check_ctx.fiber()));
    let (binding, data, check) = {
      let guard = self.by_name[self.name_shard(name, realm).1].load();
      let e = guard.get(name, realm).filter(|e| is_vis(e))?;
      match &e.data {
        SlotData::Eager(val) => return e.check.is_none_or(|c| c(val.as_ref(), check_ctx)).then(|| BindingChain::single(Arc::clone(&e.binding))),
        SlotData::Lazy(_) if e.check.is_none() => return Some(BindingChain::single(Arc::clone(&e.binding))),
        SlotData::Lazy(_) | SlotData::Alias { .. } => (Arc::clone(&e.binding), e.data.clone(), e.check),
      }
    };
    match data {
      SlotData::Lazy(lazy) => {
        let val = self.materialize_slot(&binding, &lazy).ok()?;
        check.is_none_or(|c| c(val.as_ref(), check_ctx)).then(|| BindingChain::single(binding))
      }
      SlotData::Alias { target, target_hash, target_realm } => {
        let (chain, td, checks) = self.resolve_alias_chain(&binding, check, &target, target_hash, target_realm, is_vis).ok()?;
        match td {
          SlotData::Eager(val) => run_hop_checks(&checks, &val, check_ctx).then_some(chain),
          SlotData::Lazy(_) if checks.1 == 0 => Some(chain),
          SlotData::Lazy(lazy) => {
            let val = self.materialize_slot(chain.terminal(), &lazy).ok()?;
            run_hop_checks(&checks, &val, check_ctx).then_some(chain)
          }
          SlotData::Alias { .. } => None,
        }
      }
      SlotData::Eager(_) => None,
    }
  }
  pub(super) fn wake_contenders(&self, name: &str, realm: RealmId) {
    if self.contender_count.load(Ordering::Acquire) != 0 && self.by_name[self.name_shard(name, realm).1].load().get(name, realm).is_none() {
      let fibers: Vec<Fiber> = {
        let mut cs = lock(&self.contenders);
        let rm = cs.remove(name, realm);
        self.contender_count.store(cs.len(), Ordering::Release);
        rm.into_iter().flat_map(FastMap::into_values).filter_map(|w| w.upgrade().map(|inner| Fiber { inner })).collect()
      };
      fibers.into_iter().for_each(|f| f.retry_contender());
    }
  }
  fn remove_type_slot(&self, shard_idx: usize, tid: TypeId, realm: RealmId, binding_id: u64) -> Option<Arc<TypedShard>> {
    let (slot, cur) = (&self.by_type[shard_idx], self.by_type[shard_idx].load());
    cur.get(&(tid, realm)).is_some_and(|e| e.binding_id == binding_id).then(|| {
      let mut next = (**cur).clone();
      next.remove(&(tid, realm));
      slot.swap(if next.is_empty() { Arc::clone(&EMPTY_TYPED_SHARD) } else { Arc::new(next) })
    })
  }
  fn write_slot(&self, shard_idx: usize, cur: &NamedShard, name: &Arc<str>, realm: RealmId, typed_key: Option<TypeId>, entry: Arc<SlotEntry>) -> (Arc<NamedShard>, Option<Arc<TypedShard>>) {
    let old_typed = typed_key.and_then(|tid| {
      entry.data.as_eager().map(|val| {
        let mut next = (**self.by_type[shard_idx].load()).clone();
        next.insert((tid, realm), TypedEntry::from_eager(&entry, val));
        self.by_type[shard_idx].swap(Arc::new(next))
      })
    });
    let mut next = cur.clone();
    next.insert(Arc::clone(name), realm, entry);
    (self.by_name[shard_idx].swap(Arc::new(next)), old_typed)
  }
  fn remove_from_table(&self, binding: &ServiceBinding) -> bool {
    let si = self.shard_idx(binding.name_hash, binding.realm);
    let old = {
      let _w = lock(&self.shard_locks[si]);
      let cur = self.by_name[si].load();
      cur.get(&binding.name, binding.realm).filter(|e| e.binding.id == binding.id).map(|e| {
        let ot = e.typed_key.and_then(|t| self.remove_type_slot(si, t, binding.realm, binding.id));
        let mut next = (**cur).clone();
        next.remove(&binding.name, binding.realm);
        let na = if next.0.is_empty() { Arc::clone(&EMPTY_NAMED_SHARD) } else { Arc::new(next) };
        (self.by_name[si].swap(na), ot)
      })
    };
    old.is_some()
  }
  pub(super) fn update_watchers(&self, fiber: &Fiber, ctx: &Context, old_inject: &Inject, new_inject: &Inject) {
    if !old_inject.is_empty() || !new_inject.is_empty() {
      let (mut w, fid, weak) = (write(&self.watchers), fiber.id(), Arc::downgrade(&fiber.inner));
      old_inject.keys().filter(|n| !new_inject.contains(n)).for_each(|name| prune_weak_bucket(&mut w, name, ctx.realm_id(name), Some(fid), false));
      new_inject.keys().filter(|n| !old_inject.contains(n)).for_each(|name| _ = w.entry_or_default(Arc::from(name), ctx.realm_id(name)).insert(fid, Weak::clone(&weak)));
      self.watcher_count.store(w.len(), Ordering::Release);
    }
  }
  #[cold]
  fn materialize_slot(&self, binding: &Arc<ServiceBinding>, lazy: &LazySlot) -> Result<AnyArc, CoreError> {
    let val = lazy.get_or_init(&self.lazy_coord)?;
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
    let promoted = old.is_some();
    drop(old);
    if promoted && self.alias_count.load(Ordering::Acquire) != 0 {
      let deps = self.collect_dependent_aliases(&binding.name, binding.realm);
      for alias in &deps {
        self.sync_alias_type_mirror(alias);
      }
      if binding.ctx.fiber().is_ready() {
        for alias in &deps {
          if alias.ctx.fiber().is_ready() {
            self.notify_single_service_change(&alias.ctx, &alias.name, alias.realm, None, Vec::new());
          }
        }
      }
    }
  }
  fn add_reverse_alias(&self, target: Arc<str>, target_realm: RealmId, link: AliasLink) {
    let mut rev = write(&self.reverse_aliases);
    rev.entry_or_default(target, target_realm).insert(link.binding_id, link);
    self.alias_count.store(rev.len(), Ordering::Release);
  }
  fn remove_reverse_alias(&self, target: &str, target_realm: RealmId, binding_id: u64) {
    if self.alias_count.load(Ordering::Acquire) == 0 {
      return;
    }
    let mut rev = write(&self.reverse_aliases);
    if rev.get_mut(target, target_realm).is_some_and(|b| {
      b.remove(&binding_id);
      b.is_empty()
    }) {
      rev.remove(target, target_realm);
    }
    self.alias_count.store(rev.len(), Ordering::Release);
  }
  fn collect_dependent_aliases(&self, name: &str, realm: RealmId) -> Vec<AliasLink> {
    if self.alias_count.load(Ordering::Acquire) == 0 {
      return Vec::new();
    }
    let rev = read(&self.reverse_aliases);
    let (mut out, mut seen, mut queue) = (Vec::new(), crate::utils::FastSet::default(), Vec::<(Arc<str>, RealmId, usize)>::new());
    let mut head = 0usize;
    let mut cur_name: &str = name;
    let mut cur_realm = realm;
    let mut depth = 0usize;
    loop {
      if let Some(bucket) = rev.get(cur_name, cur_realm) {
        for link in bucket.values() {
          if seen.insert(link.binding_id) {
            if depth + 1 < MAX_ALIAS_HOPS {
              queue.push((Arc::clone(&link.name), link.realm, depth + 1));
            }
            out.push(link.clone());
          }
        }
      }
      if head >= queue.len() {
        break;
      }
      cur_name = &queue[head].0;
      cur_realm = queue[head].1;
      depth = queue[head].2;
      head += 1;
    }
    out
  }
  fn check_alias_cycle(&self, alias_name: &str, alias_realm: RealmId, target_name: &str, target_hash: u64, target_realm: RealmId, component: Option<String>) -> Result<(), CoreError> {
    if alias_name == target_name && alias_realm == target_realm {
      return Err(CoreError::CircularDependency { component, cycle: vec![alias_name.to_owned(), target_name.to_owned()] });
    }
    let mut path: Vec<(Arc<str>, RealmId)> = vec![(Arc::from(alias_name), alias_realm), (Arc::from(target_name), target_realm)];
    let (mut cur_name, mut cur_hash, mut cur_realm): (Arc<str>, u64, RealmId) = (Arc::from(target_name), target_hash, target_realm);
    for _ in 1..=MAX_ALIAS_HOPS {
      let next = self.by_name[self.shard_idx(cur_hash, cur_realm)].load().get(&cur_name, cur_realm).and_then(|e| match &e.data {
        SlotData::Alias { target, target_hash, target_realm } => Some((Arc::clone(target), *target_hash, *target_realm)),
        _ => None,
      });
      let Some((next_name, next_hash, next_realm)) = next else {
        return Ok(());
      };
      let hit_cycle = path.iter().any(|(n, r)| n.as_ref() == next_name.as_ref() && *r == next_realm);
      path.push((Arc::clone(&next_name), next_realm));
      if hit_cycle {
        break;
      }
      (cur_name, cur_hash, cur_realm) = (next_name, next_hash, next_realm);
    }
    Err(CoreError::CircularDependency { component, cycle: path.into_iter().map(|(n, _)| n.as_ref().to_owned()).collect() })
  }
  fn resolve_alias_chain(
    &self, first_binding: &Arc<ServiceBinding>, first_check: Option<ValueCheckFn>, target: &Arc<str>, target_hash: u64, target_realm: RealmId, is_visible: impl Fn(&SlotEntry) -> bool,
  ) -> Result<(BindingChain, SlotData, HopChecks), AliasResolveError> {
    let mut visited_ids = [0u64; MAX_ALIAS_HOPS + 1];
    visited_ids[0] = first_binding.id;
    let mut intermediates = [const { None }; MAX_ALIAS_HOPS];
    intermediates[0] = Some(Arc::clone(first_binding));
    let mut intermediate_len = 1usize;
    let mut checks = [None; MAX_ALIAS_HOPS + 1];
    let mut check_len = 0usize;
    if let Some(c) = first_check {
      checks[check_len] = Some(c);
      check_len += 1;
    }
    let (mut cur_name, mut cur_hash, mut cur_realm) = (Arc::clone(target), target_hash, target_realm);
    for hop in 1..=MAX_ALIAS_HOPS {
      let found = {
        let guard = self.by_name[self.shard_idx(cur_hash, cur_realm)].load();
        guard.get(&cur_name, cur_realm).and_then(|e| is_visible(e).then(|| (Arc::clone(&e.binding), e.data.clone(), e.check)))
      };
      let Some((b, data, chk)) = found else {
        return Err(AliasResolveError::NotFound);
      };
      if visited_ids[..hop].contains(&b.id) {
        return Err(AliasResolveError::Cycle(vec![first_binding.name.as_ref().to_owned(), cur_name.as_ref().to_owned()]));
      }
      visited_ids[hop] = b.id;
      if let Some(c) = chk {
        checks[check_len] = Some(c);
        check_len += 1;
      }
      match data {
        SlotData::Eager(_) | SlotData::Lazy(_) => return Ok((BindingChain { terminal: b, intermediates, intermediate_len }, data, (checks, check_len))),
        SlotData::Alias { target: next_t, target_hash: next_h, target_realm: next_r } => {
          if intermediate_len < MAX_ALIAS_HOPS {
            intermediates[intermediate_len] = Some(b);
            intermediate_len += 1;
          }
          (cur_name, cur_hash, cur_realm) = (next_t, next_h, next_r);
        }
      }
    }
    Err(AliasResolveError::Cycle(vec![first_binding.name.as_ref().to_owned(), cur_name.as_ref().to_owned()]))
  }
  fn resolve_eager_ready_for_mirror(&self, alias: &AliasLink) -> Option<MirrorTarget> {
    if !alias.provider_is_root && !alias.provider.is_ready() {
      return None;
    }
    let tid = alias.typed_key?;
    let first_si = self.shard_idx(alias.name_hash, alias.realm);
    let (mut cur_name, mut cur_hash, mut cur_realm) = {
      let guard = self.by_name[first_si].load();
      let e = guard.get(&alias.name, alias.realm).filter(|e| e.binding.id == alias.binding_id)?;
      match &e.data {
        SlotData::Alias { target, target_hash, target_realm } => (Arc::clone(target), *target_hash, *target_realm),
        _ => return None,
      }
    };
    let mut non_root: Option<Fiber> = (!alias.provider_is_root).then(|| alias.provider.clone());
    let mut visited_ids = [0u64; MAX_ALIAS_HOPS + 1];
    visited_ids[0] = alias.binding_id;
    for hop in 1..=MAX_ALIAS_HOPS {
      let si = self.shard_idx(cur_hash, cur_realm);
      let next = {
        let guard = self.by_name[si].load();
        let e = guard.get(&cur_name, cur_realm)?;
        if (!e.provider_is_root && !e.provider.is_ready()) || visited_ids[..hop].contains(&e.binding.id) {
          return None;
        }
        if !e.provider_is_root {
          match &non_root {
            None => non_root = Some(e.provider.clone()),
            Some(prev) if prev.id() != e.provider.id() => return None,
            Some(_) => {}
          }
        }
        visited_ids[hop] = e.binding.id;
        if e.check.is_some() {
          return None;
        }
        match &e.data {
          SlotData::Eager(val) => {
            if val.as_ref().type_id() != tid {
              return None;
            }
            let (provider, provider_is_root) = match non_root {
              Some(f) => (f, false),
              None => (alias.provider.clone(), true),
            };
            let mut hop_ids = [0u64; MAX_ALIAS_HOPS];
            hop_ids[..hop].copy_from_slice(&visited_ids[1..=hop]);
            return Some(MirrorTarget { value: Arc::clone(val), provider, provider_is_root, hop_ids, hop_len: hop });
          }
          SlotData::Lazy(_) => return None,
          SlotData::Alias { target, target_hash, target_realm } => (Arc::clone(target), *target_hash, *target_realm),
        }
      };
      (cur_name, cur_hash, cur_realm) = next;
    }
    None
  }
  fn verify_mirror_chain(&self, first_target: (Arc<str>, u64, RealmId), m: &MirrorTarget) -> bool {
    let (mut cur_name, mut cur_hash, mut cur_realm) = first_target;
    for idx in 0..m.hop_len {
      let si = self.shard_idx(cur_hash, cur_realm);
      let guard = self.by_name[si].load();
      let Some(e) = guard.get(&cur_name, cur_realm) else {
        return false;
      };
      if e.binding.id != m.hop_ids[idx] || (!e.provider_is_root && !e.provider.is_ready()) || e.check.is_some() {
        return false;
      }
      if idx + 1 < m.hop_len {
        let SlotData::Alias { target, target_hash, target_realm } = &e.data else {
          return false;
        };
        (cur_name, cur_hash, cur_realm) = (Arc::clone(target), *target_hash, *target_realm);
      } else {
        return matches!(&e.data, SlotData::Eager(val) if Arc::ptr_eq(val, &m.value));
      }
    }
    false
  }
  fn sync_alias_type_mirror(&self, alias: &AliasLink) {
    let Some(tid) = alias.typed_key else {
      return;
    };
    let alias_si = self.shard_idx(alias.name_hash, alias.realm);
    let resolved = self.resolve_eager_ready_for_mirror(alias);
    let old = {
      let _w = lock(&self.shard_locks[alias_si]);
      let cur_named = self.by_name[alias_si].load();
      let first_target = cur_named.get(&alias.name, alias.realm).and_then(|e| {
        if e.binding.id != alias.binding_id || (!e.provider_is_root && !e.provider.is_ready()) {
          return None;
        }
        match &e.data {
          SlotData::Alias { target, target_hash, target_realm } => Some((Arc::clone(target), *target_hash, *target_realm)),
          _ => None,
        }
      });
      if let (Some(first), Some(m)) = (first_target, resolved)
        && self.verify_mirror_chain(first, &m)
      {
        let mut next = (**self.by_type[alias_si].load()).clone();
        next.insert((tid, alias.realm), TypedEntry { provider_is_root: m.provider_is_root, value: m.value, check: alias.check, binding_id: alias.binding_id, provider: m.provider });
        Some(self.by_type[alias_si].swap(Arc::new(next)))
      } else {
        self.remove_type_slot(alias_si, tid, alias.realm, alias.binding_id)
      }
    };
    drop(old);
  }
  fn sync_self_alias_mirror(&self, name: &str, realm: RealmId) {
    let (_, si) = self.name_shard(name, realm);
    let link = {
      let guard = self.by_name[si].load();
      guard.get(name, realm).and_then(|e| {
        matches!(e.data, SlotData::Alias { .. }).then(|| AliasLink {
          name: Arc::clone(&e.binding.name),
          name_hash: e.binding.name_hash,
          realm,
          binding_id: e.binding.id,
          typed_key: e.typed_key,
          check: e.check,
          provider: e.provider.clone(),
          provider_is_root: e.provider_is_root,
          ctx: e.binding.ctx.clone(),
        })
      })
    };
    if let Some(link) = link {
      self.sync_alias_type_mirror(&link);
    }
  }
  fn sync_dependent_alias_mirrors(&self, name: &str, realm: RealmId) {
    if self.alias_count.load(Ordering::Acquire) == 0 {
      return;
    }
    for alias in self.collect_dependent_aliases(name, realm) {
      self.sync_alias_type_mirror(&alias);
    }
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
  fn resolve_named_slot<R>(
    &self, ctx: &Context, shard_idx: usize, name: &str, realm: RealmId, is_vis: impl Fn(&SlotEntry) -> bool,
    on_found: impl FnOnce(&Arc<ServiceBinding>, Option<BindingChain>, &AnyArc, Option<ValueCheckFn>, Option<TypeId>, Option<bool>) -> Result<R, CoreError>,
  ) -> Result<Option<R>, CoreError> {
    let pending = {
      let guard = self.by_name[shard_idx].load();
      let Some(e) = guard.get(name, realm).filter(|e| is_vis(e)) else {
        return Ok(None);
      };
      match &e.data {
        SlotData::Eager(val) => return on_found(&e.binding, None, val, e.check, e.typed_key, None).map(Some),
        SlotData::Lazy(_) | SlotData::Alias { .. } => (Arc::clone(&e.binding), e.data.clone(), e.check, e.typed_key),
      }
    };
    self.resolve_slot_slow(ctx, name, pending.0, pending.1, pending.2, pending.3, is_vis, on_found)
  }
  #[cold]
  #[allow(clippy::too_many_arguments)]
  fn resolve_slot_slow<R>(
    &self, ctx: &Context, name: &str, binding: Arc<ServiceBinding>, data: SlotData, check: Option<ValueCheckFn>, typed_key: Option<TypeId>, is_vis: impl Fn(&SlotEntry) -> bool,
    on_found: impl FnOnce(&Arc<ServiceBinding>, Option<BindingChain>, &AnyArc, Option<ValueCheckFn>, Option<TypeId>, Option<bool>) -> Result<R, CoreError>,
  ) -> Result<Option<R>, CoreError> {
    match data {
      SlotData::Eager(val) => on_found(&binding, None, &val, check, typed_key, None).map(Some),
      SlotData::Lazy(lazy) => {
        let val = self.materialize_slot(&binding, &lazy)?;
        on_found(&binding, None, &val, check, typed_key, Some(false)).map(Some)
      }
      SlotData::Alias { target, target_hash, target_realm } => {
        let (chain, td, checks) = match self.resolve_alias_chain(&binding, check, &target, target_hash, target_realm, is_vis) {
          Ok(res) => res,
          Err(AliasResolveError::NotFound) => return Ok(None),
          Err(AliasResolveError::Cycle(cycle)) => return Err(CoreError::CircularDependency { component: Some(ctx.fiber().name()), cycle }),
        };
        let val = match td {
          SlotData::Eager(v) => v,
          SlotData::Lazy(lazy) => self.materialize_slot(chain.terminal(), &lazy)?,
          SlotData::Alias { .. } => return Ok(None),
        };
        if !run_hop_checks(&checks, &val, ctx) {
          return Err(CoreError::NotProvided(name.to_owned()));
        }
        let target_b = Arc::clone(chain.terminal());
        on_found(&target_b, Some(chain), &val, None, typed_key, Some(true)).map(Some)
      }
    }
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
    self.resolve_named_slot(
      ctx,
      shard_idx,
      l.name,
      l.realm,
      |e| e.visible_to(ctx),
      |_, _, val, chk, typed_key, slow_alias| {
        if let Some(via_alias) = slow_alias
          && let Some(tid) = l.typed.filter(|&t| typed_key == Some(t))
          && (!via_alias || self.by_type[shard_idx].load().get(&(tid, l.realm)).is_some())
        {
          self.populate_tls_cache(l, tid, shard_idx);
        }
        f(val, chk)
      },
    )
  }
  #[inline]
  fn resolve_slot_hashed<R>(&self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>) -> Result<R, CoreError> {
    let iso_id = ctx.isolate_id();
    if ctx.is_root() {
      if iso_id == 0 && typed.is_none() {
        let si = self.shard_idx(name_hash, RealmId::SHARED);
        return self.resolve_named_slot(ctx, si, name, RealmId::SHARED, |e| e.visible_to(ctx), |_, _, val, chk, _, _| f(val, chk))?.ok_or_else(|| CoreError::NotProvided(name.to_owned()));
      }
      let realm = ctx.realm_and_version(name).0;
      return self.with_slot_and_cache(ctx, SlotLookup { name, name_hash, typed, realm, iso_id, adm_cache: (0, 0, 0, false) }, f)?.ok_or_else(|| CoreError::NotProvided(name.to_owned()));
    }
    let ((realm, iso_ver), (struct_ep, svc_ep)) = (ctx.realm_and_version(name), ctx.inner.root.adm_epochs(name_hash));
    let adm = resolve_admission_hashed(ctx, name, name_hash, realm, iso_ver);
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
    let bound = af.and_then(|af| read(&af.inner.data).dependencies.get(name, realm).map(|c| Arc::clone(c.terminal()))).ok_or_else(|| CoreError::NotProvided(name.to_owned()))?;
    let lazy_item = {
      let val = read(&bound.val);
      match &val.data {
        SlotData::Eager(v) => return f.map_or_else(|| Err(CoreError::NotProvided(name.to_owned())), |f| f(v, val.check)),
        SlotData::Lazy(lazy) => (Arc::clone(lazy), val.check),
        SlotData::Alias { .. } => return Err(CoreError::NotProvided(name.to_owned())),
      }
    };
    let materialized = self.materialize_slot(&bound, &lazy_item.0)?;
    f.map_or_else(|| Err(CoreError::NotProvided(name.to_owned())), |f| f(&materialized, lazy_item.1))
  }
  fn notify_single_service_change(&self, ctx: &Context, name: &str, realm: RealmId, mut extra_first: Option<Fiber>, extra_rest: Vec<Fiber>) {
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
  fn notify_service_change_with_deps(&self, ctx: &Context, name: &str, realm: RealmId, extra_first: Option<Fiber>, extra_rest: Vec<Fiber>) {
    let dependent_aliases = if self.alias_count.load(Ordering::Acquire) != 0 {
      self.sync_self_alias_mirror(name, realm);
      let deps = self.collect_dependent_aliases(name, realm);
      for alias in &deps {
        self.sync_alias_type_mirror(alias);
      }
      deps
    } else {
      Vec::new()
    };
    self.notify_single_service_change(ctx, name, realm, extra_first, extra_rest);
    for alias in dependent_aliases {
      if alias.ctx.fiber().is_ready() {
        self.notify_single_service_change(&alias.ctx, &alias.name, alias.realm, None, Vec::new());
      }
    }
  }
  pub(super) fn unregister_binding(&self, binding: &Arc<ServiceBinding>, notify: bool) -> (bool, bool) {
    self.unregister_binding_with_detach(binding, notify, None)
  }
  pub(super) fn unregister_binding_with_detach(&self, binding: &Arc<ServiceBinding>, notify: bool, detach: Option<(crate::utils::chain::Key, u64)>) -> (bool, bool) {
    let removed = self.remove_from_table(binding);
    if removed && self.alias_count.load(Ordering::Acquire) != 0 {
      let alias_target = match &read(&binding.val).data {
        SlotData::Alias { target, target_realm, .. } => Some((Arc::clone(target), *target_realm)),
        _ => None,
      };
      if let Some((target, target_realm)) = alias_target {
        self.remove_reverse_alias(&target, target_realm, binding.id);
      }
    }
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
      self.sync_dependent_alias_mirrors(&binding.name, binding.realm);
      Self::reevaluate_all(first_dep, rest_deps);
    }
    (true, had_deps)
  }
}

impl Context {
  #[inline(always)]
  pub fn service<S: Service>(&self) -> Result<Scoped<S>, CoreError> {
    self.inner.root.services.resolve_typed::<S>(self)
  }
  pub fn service_named<S: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<S>, CoreError> {
    self.inner.root.services.resolve::<S>(self, name, None)
  }
  #[inline(always)]
  pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
    self.inner.root.services.try_get::<S>(self, S::NAME, const { hash_str_const(S::NAME) }, Some(TypeId::of::<S>()))
  }
  pub fn get_named<S: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<S>> {
    self.inner.root.services.try_get::<S>(self, name, hash_str_const(name), None)
  }
  pub fn service_provider(&self, name: &str) -> Option<Fiber> {
    let realm = self.realm_id(name);
    let (_, si) = self.inner.root.services.name_shard(name, realm);
    self.inner.root.services.by_name[si].load().get(name, realm).map(|e| e.provider.clone())
  }
  #[inline(always)]
  pub fn with_service<S: Service, R>(&self, f: impl FnOnce(&S) -> R) -> Result<R, CoreError> {
    self.inner.root.services.checked_resolve_typed::<S, R>(self, |_, v| f(v))
  }
  pub fn with_service_named<T: Any + Send + Sync + 'static, R>(&self, name: &str, f: impl FnOnce(&T) -> R) -> Result<R, CoreError> {
    self.inner.root.services.checked_resolve::<T, R>(self, name, None, |_, v| f(v))
  }
  pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    self.provide_inner(Arc::from(S::NAME), Some(TypeId::of::<S>()), SlotData::Eager(service), S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn), true)
  }
  pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.provide_inner(Arc::from(name.into()), None, SlotData::Eager(value), None, true)
  }
  pub fn provide_lazy<S: Service, F: Fn(&Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(&self, factory: F) -> Result<Disposable, CoreError> {
    self.provide_lazy_inner(Arc::from(S::NAME), Some(TypeId::of::<S>()), Box::new(move |ctx| factory(ctx).map(|v| v as AnyArc)), S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn))
  }
  pub fn provide_named_lazy<T: Any + Send + Sync + 'static, F: Fn(&Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(
    &self, name: impl Into<String>, factory: F,
  ) -> Result<Disposable, CoreError> {
    self.provide_lazy_inner(Arc::from(name.into()), None, Box::new(move |ctx| factory(ctx).map(|v| v as AnyArc)), None)
  }
  pub fn provide_alias<S: Service>(&self, target: impl AsRef<str>) -> Result<Disposable, CoreError> {
    self.provide_alias_inner(Arc::from(S::NAME), Some(TypeId::of::<S>()), Arc::from(target.as_ref()), S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn))
  }
  pub fn provide_named_alias(&self, alias: impl AsRef<str>, target: impl AsRef<str>) -> Result<Disposable, CoreError> {
    self.provide_alias_inner(Arc::from(alias.as_ref()), None, Arc::from(target.as_ref()), None)
  }
  pub fn set_service<S: Service>(&self, value: Arc<S>) -> Result<(), CoreError> {
    self.set_inner(S::NAME, Some(TypeId::of::<S>()), &(value as AnyArc), S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn))
  }
  pub fn on_service<F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.on_default::<ServiceEvent, _>(l)
  }
  pub fn set_named<T: Any + Send + Sync + 'static>(&self, name: impl AsRef<str>, value: Arc<T>) -> Result<(), CoreError> {
    let (nr, val): (&str, AnyArc) = (name.as_ref(), value);
    match self.set_inner(nr, None, &val, None) {
      Err(CoreError::CannotSetWithoutProvide(_)) => match self.provide_inner(Arc::from(nr), None, SlotData::Eager(Arc::clone(&val)), None, false) {
        Ok(_) => Ok(()),
        Err(CoreError::AlreadyRegistered { .. }) => self.set_inner(nr, None, &val, None),
        Err(e) => Err(e),
      },
      res => res,
    }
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
      (binding.id, old_val, removed_old, inner.write_slot(shard_idx, &guard, &binding.name, realm, typed_key, new_entry))
    };
    if let SlotData::Alias { target, target_realm, .. } = &old.1.data {
      inner.remove_reverse_alias(target, *target_realm, old.0);
    }
    drop(old);
    inner.notify_if_ready(self, name, realm);
    Ok(())
  }
  fn provide_alias_inner(&self, name: Arc<str>, typed_key: Option<TypeId>, target: Arc<str>, check: Option<ValueCheckFn>) -> Result<Disposable, CoreError> {
    let target_realm = self.realm_id(&target);
    let target_hash = hash_str_const(&target);
    let alias_realm = self.realm_id(&name);
    self.inner.root.services.check_alias_cycle(&name, alias_realm, &target, target_hash, target_realm, Some(self.fiber().name()))?;
    self.provide_inner(name, typed_key, SlotData::Alias { target, target_hash, target_realm }, check, true)
  }
  fn provide_lazy_inner(&self, name: Arc<str>, typed_key: Option<TypeId>, factory: Box<LazyFactoryFn>, check: Option<ValueCheckFn>) -> Result<Disposable, CoreError> {
    let binding_id = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
    let lazy = Arc::new(LazySlot { value: OnceLock::new(), factory, binding_id, name: Arc::clone(&name), provider_ctx: self.clone() });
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
    let alias_info = match &data {
      SlotData::Alias { target, target_hash, target_realm } => Some((Arc::clone(target), *target_hash, *target_realm)),
      _ => None,
    };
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
    if let Some((target, target_hash, target_realm)) = alias_info {
      let link = AliasLink { name: Arc::clone(&name), name_hash, realm, binding_id, typed_key, check, provider: self.fiber().clone(), provider_is_root: self.fiber().is_root(), ctx: self.clone() };
      inner.add_reverse_alias(Arc::clone(&target), target_realm, link);
      if let Err(err) = inner.check_alias_cycle(&name, realm, &target, target_hash, target_realm, Some(self.fiber().name())) {
        let _ = inner.unregister_binding(&binding, false);
        inner.wake_contenders(&binding.name, binding.realm);
        return Err(err);
      }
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

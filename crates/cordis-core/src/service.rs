use crate::{
  context::Context,
  fiber::{Disposable, Fiber, FiberInner},
  reflect::{Inject, RealmId, check_admission_hashed, declared_provisions, resolve_admission_hashed},
  utils::{
    AnyArc, CachePadded, CoreError, DropGuard, EffectLabel, FastMap, RealmMap, SingleOrMap, hash_seed, hash_str_const,
    lock::{lock, read, write},
  },
};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::{
  any::{Any, TypeId, type_name},
  cell::{Cell, RefCell},
  fmt,
  ops::{
    ControlFlow::{Break, Continue},
    Deref,
  },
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
    let leading = (!target.inner.is_root)
      .then(|| {
        let f = check_admission_hashed(target, Self::NAME, const { hash_str_const(Self::NAME) })?.0?;
        let d = read(&f.inner.data);
        (!d.provisions.contains(Self::NAME, target.realm_id(Self::NAME))).then(|| d.inject.as_deref().and_then(|i| i.get_metadata::<Self::Metadata>(Self::NAME)))?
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
macro_rules! scoped_fwd {
  ($($(#[$a:meta])* $vis:vis $m:ident $([$($g:tt)*])? ($($p:ident: $t:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => {
    $($(#[$a])* $vis fn $m$(<$($g)*>)?(&self $(, $p: $t)*) -> $ret { let $s = self; $body })+
  };
}
impl<T: ?Sized> Scoped<T> {
  pub fn into_inner(self) -> Arc<T> {
    self.service
  }
  scoped_fwd! {
    pub inner() -> &Arc<T> => |s| &s.service;
    pub caller() -> &Context => |s| s.caller.as_ref().unwrap_or(&s.use_site);
    pub extend[U: ?Sized](derived: Arc<U>) -> Scoped<U> => |s| Scoped { service: derived, use_site: s.use_site.clone(), caller: s.caller.clone() };
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceChangePayload {
  pub name: String,
  pub realm: RealmId,
}
crate::event_key!(pub ServiceEvent => "service", ServiceChangePayload);

type LazyFactoryFn = dyn Fn(&Context) -> Result<AnyArc, CoreError> + Send + Sync;
type LazyInitCoordinator = (Mutex<(FastMap<u64, (ThreadId, Arc<str>)>, FastMap<ThreadId, u64>)>, Condvar);

struct LazySlot {
  value: OnceLock<AnyArc>,
  factory: Box<LazyFactoryFn>,
  binding_id: u64,
  name: Arc<str>,
  provider_ctx: Context,
}
impl LazySlot {
  fn get_or_init(&self, (state, condvar): &LazyInitCoordinator) -> Result<AnyArc, CoreError> {
    if let Some(val) = self.value.get() {
      return Ok(Arc::clone(val));
    }
    let me = std::thread::current().id();
    {
      let mut g = lock(state);
      loop {
        if let Some(val) = self.value.get() {
          return Ok(Arc::clone(val));
        }
        let Some(&(mut cur, _)) = g.0.get(&self.binding_id) else {
          g.0.insert(self.binding_id, (me, Arc::clone(&self.name)));
          break;
        };
        let mut c = vec![self.name.as_ref().to_owned()];
        for _ in 0..=g.1.len() {
          if cur == me {
            c.push(self.name.as_ref().to_owned());
            return Err(CoreError::CircularDependency { component: Some(self.provider_ctx.fiber().name()), cycle: c });
          }
          let Some((no, nn)) = g.1.get(&cur).and_then(|bid| g.0.get(bid)) else { break };
          c.push(nn.as_ref().to_owned());
          cur = *no;
        }
        g.1.insert(me, self.binding_id);
        g = condvar.wait(g).unwrap_or_else(std::sync::PoisonError::into_inner);
        g.1.remove(&me);
      }
    }
    let _g = DropGuard(Some(|| {
      lock(state).0.remove(&self.binding_id);
      condvar.notify_all();
    }));
    let val = crate::utils::catch_sync(&self.name, || (self.factory)(&self.provider_ctx))?;
    _ = self.value.set(Arc::clone(&val));
    Ok(val)
  }
}

const MAX_ALIAS_HOPS: usize = 8;
pub(super) type BindingChainIds = ([u64; MAX_ALIAS_HOPS + 1], usize);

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
  scoped_fwd! {
    #[inline] pub(super) terminal() -> &Arc<ServiceBinding> => |s| &s.terminal;
    #[inline] pub(super) iter() -> impl Iterator<Item = &Arc<ServiceBinding>> => |s| s.intermediates[..s.intermediate_len].iter().flatten().chain(std::iter::once(&s.terminal));
    pub(super) remove_dependent(fiber_id: u64) -> () => |s| s.iter().for_each(|b| b.remove_dependent(fiber_id));
  }
  pub(super) fn ids(&self) -> BindingChainIds {
    let (mut ids, mut len) = ([0u64; MAX_ALIAS_HOPS + 1], 0usize);
    self.iter().for_each(|b| (ids[len] = b.id, len += 1).0);
    (ids, len)
  }
}

#[derive(Clone)]
enum SlotData {
  Eager(AnyArc),
  Lazy(Arc<LazySlot>),
  Alias { target: Arc<str>, target_hash: u64, target_realm: RealmId },
}
type HopChecks = ([Option<ValueCheckFn>; MAX_ALIAS_HOPS + 1], usize);
type MirrorTarget = (AnyArc, Fiber, bool, [u64; MAX_ALIAS_HOPS], usize);
type SlotValue = (SlotData, Option<TypeId>, Option<ValueCheckFn>);
pub(super) type ServiceDependents = (bool, SingleOrMap<u64, Fiber>);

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
    !d.0 && self.ctx.fiber().is_ready() && svcs.has_binding_id(&self.name, self.realm, self.id) && {
      d.1.get(&fiber.id()).is_none().then(|| d.1.insert(fiber.id(), fiber.clone()));
      true
    }
  }
  pub(super) fn remove_dependent(&self, fiber_id: u64) {
    let empty = {
      let mut d = lock(&self.dependents);
      d.1.remove(&fiber_id).is_some() && d.1.is_empty()
    };
    empty.then(|| self.release_notify.notify_waiters());
  }
  pub(super) async fn wait_dependents_empty(&self) {
    if !lock(&self.dependents).1.is_empty() {
      self.ctx.inner.root.runtime.wait_until(&self.release_notify, || lock(&self.dependents).1.is_empty()).await;
    }
  }
}

#[inline(always)]
fn provider_visible_to(provider_is_root: bool, provider: &Fiber, ctx: &Context) -> bool {
  provider_is_root || provider.is_ready() || provider.is_ancestor_of(ctx.fiber())
}
fn prune_realm_map<V>(map: &mut RealmMap<FastMap<u64, V>>, name: &str, realm: RealmId, rm_id: Option<u64>, keep: Option<fn(&V) -> bool>) {
  let empty = map.get_mut(name, realm).is_some_and(|b| {
    rm_id.map(|id| b.remove(&id));
    if let Some(f) = keep {
      b.retain(|_, v| f(v));
    }
    b.is_empty()
  });
  empty.then(|| map.remove(name, realm));
}
fn weak_alive(w: &Weak<FiberInner>) -> bool {
  w.strong_count() > 0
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

const SVC_SHARDS: usize = 128;
const SVC_TLS_SIZE: usize = 16;

const SVC_TLS_FAST_WEAK: u32 = 1 << 30;
struct SvcTlsSlot {
  reg_id: Cell<u64>,
  iso_id: Cell<u64>,
  tid: Cell<TypeId>,
  realm: Cell<RealmId>,
  adm_fiber_id: Cell<u64>,
  adm_ep_tag: Cell<u64>,
  shard_and_flags: Cell<u32>,
  shard_ver: Cell<u64>,
  weak: RefCell<Option<Weak<dyn Any + Send + Sync>>>,
}
impl SvcTlsSlot {
  const fn empty() -> Self {
    let (reg_id, iso_id, tid, realm) = (Cell::new(0), Cell::new(0), Cell::new(TypeId::of::<()>()), Cell::new(RealmId::SHARED));
    Self { reg_id, iso_id, tid, realm, adm_fiber_id: Cell::new(u64::MAX), adm_ep_tag: Cell::new(0), shard_and_flags: Cell::new(0), shard_ver: Cell::new(0), weak: RefCell::new(None) }
  }
}
thread_local! { static SVC_TLS_CACHE: [SvcTlsSlot; SVC_TLS_SIZE] = const { [const { SvcTlsSlot::empty() }; SVC_TLS_SIZE] }; }

type NamedShard = RealmMap<Arc<SlotEntry>>;
type TypedEntry = (bool, AnyArc, Option<ValueCheckFn>, u64, Fiber);
type TypedShard = SingleOrMap<(TypeId, RealmId), TypedEntry>;
static EMPTY_NAMED_SHARD: LazyLock<Arc<NamedShard>> = LazyLock::new(|| Arc::new(NamedShard::default()));
static EMPTY_TYPED_SHARD: LazyLock<Arc<TypedShard>> = LazyLock::new(|| Arc::new(TypedShard::Empty));
type SlotLookup<'a> = (&'a str, u64, Option<TypeId>, RealmId, u64, (u64, u64, u64, bool));

struct TypedBucket {
  map: ArcSwap<TypedShard>,
  ver: AtomicU64,
}
pub(super) struct ServiceRegistryInner {
  id: u64,
  seed: u64,
  shard_locks: [CachePadded<Mutex<()>>; SVC_SHARDS],
  by_name: [CachePadded<ArcSwap<NamedShard>>; SVC_SHARDS],
  by_type: [CachePadded<TypedBucket>; SVC_SHARDS],
  watcher_count: CachePadded<AtomicUsize>,
  watchers: RwLock<WeakFiberBuckets>,
  contender_count: AtomicUsize,
  contenders: Mutex<WeakFiberBuckets>,
  alias_count: CachePadded<AtomicUsize>,
  reverse_aliases: RwLock<RealmMap<FastMap<u64, Arc<SlotEntry>>>>,
  lazy_coord: LazyInitCoordinator,
}
impl Default for ServiceRegistryInner {
  fn default() -> Self {
    let (id, seed, shard_locks) = (NEXT_REG_ID.fetch_add(1, Ordering::Relaxed), hash_seed(), std::array::from_fn(|_| CachePadded(Mutex::new(()))));
    let by_name = std::array::from_fn(|_| CachePadded(ArcSwap::new(Arc::clone(&EMPTY_NAMED_SHARD))));
    let by_type = std::array::from_fn(|_| CachePadded(TypedBucket { map: ArcSwap::new(Arc::clone(&EMPTY_TYPED_SHARD)), ver: AtomicU64::new(0) }));
    let (watcher_count, watchers, contender_count, contenders) = (CachePadded(AtomicUsize::new(0)), RwLock::default(), AtomicUsize::new(0), Mutex::default());
    let (alias_count, reverse_aliases, lazy_coord) = (CachePadded(AtomicUsize::new(0)), RwLock::default(), LazyInitCoordinator::default());
    Self { id, seed, shard_locks, by_name, by_type, watcher_count, watchers, contender_count, contenders, alias_count, reverse_aliases, lazy_coord }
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
  fn shard_idx(&self, name_hash: u64, realm: RealmId) -> usize {
    let h = if realm.raw() == 0 { name_hash ^ self.seed } else { (name_hash ^ self.seed ^ realm.raw().wrapping_mul(0x517c_c1b7_2722_0a95)).wrapping_mul(0x517c_c1b7_2722_0a95) };
    ((h ^ (h >> 32)) as usize) & (SVC_SHARDS - 1)
  }
  #[inline(always)]
  fn tls_lookup<S: Service, R>(&self, ctx: &Context, on_hit: impl FnOnce(&SvcTlsSlot, usize, u32) -> Option<R>, on_root_uniso: impl FnOnce(usize) -> Option<R>) -> Option<R> {
    let (name_hash, tid, iso_id) = (const { hash_str_const(S::NAME) }, TypeId::of::<S>(), ctx.inner.isolate_id);
    if ctx.inner.is_root {
      if iso_id == 0 {
        return on_root_uniso(self.shard_idx(name_hash, RealmId::SHARED));
      }
      let tls_idx = svc_tls_idx(self.id, name_hash, iso_id);
      return SVC_TLS_CACHE.with(|c| {
        let sl = &c[tls_idx];
        (sl.iso_id.get() == iso_id && sl.reg_id.get() == self.id && sl.tid.get() == tid).then(|| {
          let sf = sl.shard_and_flags.get();
          on_hit(sl, (sf as usize) & (SVC_SHARDS - 1), sf)
        })?
      });
    }
    let (fiber, (se, ve)) = (ctx.fiber(), ctx.inner.root.adm_epochs(name_hash));
    let (fid, ep_tag, tls_idx) = (fiber.id(), se ^ ve.rotate_left(32), svc_tls_idx(self.id, name_hash, iso_id));
    SVC_TLS_CACHE.with(|c| {
      let sl = &c[tls_idx];
      if sl.iso_id.get() == iso_id && sl.reg_id.get() == self.id && sl.tid.get() == tid && sl.adm_fiber_id.get() == fid && sl.adm_ep_tag.get() == ep_tag {
        let sf = sl.shard_and_flags.get();
        if (sf >> 31) == 0 || fiber.is_active_or_unloading() {
          return on_hit(sl, (sf as usize) & (SVC_SHARDS - 1), sf);
        }
      }
      None
    })
  }
  #[inline(always)]
  fn fast_typed_slot<S: Service>(&self, ctx: &Context) -> Option<(usize, RealmId)> {
    self.tls_lookup::<S, _>(ctx, |sl, si, _| Some((si, sl.realm.get())), |si| Some((si, RealmId::SHARED)))
  }
  pub(super) fn has_binding_id(&self, name: &str, realm: RealmId, id: u64) -> bool {
    self.by_name[self.shard_idx(hash_str_const(name), realm)].load().get(name, realm).is_some_and(|e| e.binding.id == id)
  }
  pub(super) fn notify_service_change(&self, ctx: &Context, name: &str, realm: RealmId) {
    self.notify_service_change_with_deps(ctx, name, realm, None, Vec::new())
  }
  #[cold]
  #[inline(never)]
  fn checked_resolve_hashed<T: Any + Send + Sync + 'static, R>(&self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>, f: impl FnOnce(&AnyArc, &T) -> R) -> Result<R, CoreError> {
    self.resolve_slot_hashed(ctx, name, name_hash, typed, |val, chk| Self::check_and_apply(ctx, name, val, chk, f))
  }
  fn resolve_named_scoped<S: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, name_hash: u64) -> Result<Scoped<S>, CoreError> {
    self.checked_resolve_hashed::<S, _>(ctx, name, name_hash, None, |v, _| Self::to_scoped::<S>(ctx, name, v))?
  }
  #[inline(always)]
  fn checked_resolve_typed<S: Service, R>(&self, ctx: &Context, f: impl FnOnce(&AnyArc, &S) -> R) -> Result<R, CoreError> {
    if let Some((si, realm)) = self.fast_typed_slot::<S>(ctx)
      && let Some(e) = self.by_type[si & (SVC_SHARDS - 1)].map.load().get(&(TypeId::of::<S>(), realm))
      && provider_visible_to(e.0, &e.4, ctx)
      && let Some(svc) = e.1.downcast_ref::<S>()
      && (!S::HAS_CHECK || e.2.is_none() || svc.check(ctx))
    {
      return Ok(f(&e.1, svc));
    }
    self.checked_resolve_hashed::<S, R>(ctx, S::NAME, const { hash_str_const(S::NAME) }, Some(TypeId::of::<S>()), f)
  }
  #[cold]
  #[inline(never)]
  fn resolve_typed_slow<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, CoreError> {
    self.checked_resolve_hashed::<S, _>(ctx, S::NAME, const { hash_str_const(S::NAME) }, Some(TypeId::of::<S>()), |v, _| Self::to_scoped::<S>(ctx, S::NAME, v))?
  }
  #[inline(always)]
  fn to_scoped<T: Any + Send + Sync + 'static>(ctx: &Context, name: &str, v: &AnyArc) -> Result<Scoped<T>, CoreError> {
    Arc::clone(v)
      .downcast::<T>()
      .map(|service| Scoped { service, use_site: ctx.clone(), caller: None })
      .map_err(|_| CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() })
  }
  #[inline(always)]
  fn resolve_typed<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, CoreError> {
    match self.tls_lookup::<S, Result<Arc<S>, (usize, RealmId)>>(
      ctx,
      |sl, si, sf| {
        if !S::HAS_CHECK
          && (sf & SVC_TLS_FAST_WEAK) != 0
          && self.by_type[si].ver.load(Ordering::Acquire) == sl.shard_ver.get()
          && let Some(a) = sl.weak.borrow().as_ref().and_then(Weak::upgrade)
          && let Ok(s) = a.downcast::<S>()
        {
          Some(Ok(s))
        } else {
          Some(Err((si, sl.realm.get())))
        }
      },
      |si| Some(Err((si, RealmId::SHARED))),
    ) {
      Some(Ok(service)) => return Ok(Scoped { service, use_site: ctx.clone(), caller: None }),
      Some(Err((si, realm))) => {
        let guard = self.by_type[si & (SVC_SHARDS - 1)].map.load();
        if let Some(e) = guard.get(&(TypeId::of::<S>(), realm))
          && provider_visible_to(e.0, &e.4, ctx)
          && let Ok(service) = Arc::clone(&e.1).downcast::<S>()
          && (!S::HAS_CHECK || e.2.is_none() || service.check(ctx))
        {
          drop(guard);
          return Ok(Scoped { service, use_site: ctx.clone(), caller: None });
        }
      }
      None => {}
    }
    self.resolve_typed_slow::<S>(ctx)
  }
  #[inline]
  fn try_get<T: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>) -> Option<Scoped<T>> {
    let (realm, si) = (ctx.realm_id(name), self.shard_idx(name_hash, ctx.realm_id(name)));
    if let Some(tid) = typed
      && let Some(e) = self.by_type[si].map.load().get(&(tid, realm))
    {
      return (provider_visible_to(e.0, &e.4, ctx) && e.2.is_none_or(|c| c(e.1.as_ref(), ctx))).then(|| Self::to_scoped::<T>(ctx, name, &e.1).ok())?;
    }
    self
      .resolve_named_slot(
        ctx,
        si,
        name,
        realm,
        |e| provider_visible_to(e.provider_is_root, &e.provider, ctx),
        |_, _, val, chk, _, _| Self::check_and_apply::<T, _>(ctx, name, val, chk, |v, _| Self::to_scoped::<T>(ctx, name, v))?,
      )
      .ok()
      .flatten()
  }
  pub(super) fn remove_contender(&self, fid: u64, keys: &[(Arc<str>, RealmId)]) {
    if self.contender_count.load(Ordering::Acquire) != 0 {
      let mut cs = lock(&self.contenders);
      keys.iter().for_each(|(n, r)| prune_realm_map(&mut cs, n, *r, Some(fid), Some(weak_alive)));
      self.contender_count.store(cs.len(), Ordering::Release);
    }
  }
  fn materialize_data(&self, binding: &Arc<ServiceBinding>, data: SlotData) -> Result<Option<AnyArc>, CoreError> {
    match data {
      SlotData::Eager(v) => Ok(Some(v)),
      SlotData::Lazy(lazy) => self.materialize_slot(binding, &lazy).map(Some),
      SlotData::Alias { .. } => Ok(None),
    }
  }
  fn checks_pass(checks: &HopChecks, val: &AnyArc, ctx: &Context) -> bool {
    checks.0[..checks.1].iter().all(|c| c.is_none_or(|f| f(val.as_ref(), ctx)))
  }
  pub(super) fn lookup_slot(&self, name: &str, realm: RealmId, check_ctx: &Context, strict: bool) -> Option<BindingChain> {
    let is_vis = |e: &SlotEntry| e.provider.is_ready() || (!strict && e.provider.is_ancestor_of(check_ctx.fiber()));
    let (binding, data, check) = {
      let guard = self.by_name[self.shard_idx(hash_str_const(name), realm)].load();
      let e = guard.get(name, realm).filter(|e| is_vis(e))?;
      match &e.data {
        SlotData::Eager(val) => return e.check.is_none_or(|c| c(val.as_ref(), check_ctx)).then(|| BindingChain::single(Arc::clone(&e.binding))),
        SlotData::Lazy(_) if e.check.is_none() => return Some(BindingChain::single(Arc::clone(&e.binding))),
        _ => (Arc::clone(&e.binding), e.data.clone(), e.check),
      }
    };
    let (chain, td, checks) = match data {
      SlotData::Lazy(lazy) => (BindingChain::single(binding), SlotData::Lazy(lazy), ([check, None, None, None, None, None, None, None, None], usize::from(check.is_some()))),
      SlotData::Alias { target, target_hash, target_realm } => self.resolve_alias_chain(&binding, check, &target, target_hash, target_realm, is_vis).ok()?,
      SlotData::Eager(_) => return None,
    };
    if matches!(td, SlotData::Lazy(_)) && checks.1 == 0 {
      return Some(chain);
    }
    let val = self.materialize_data(chain.terminal(), td).ok()??;
    Self::checks_pass(&checks, &val, check_ctx).then_some(chain)
  }
  pub(super) fn wake_contenders(&self, name: &str, realm: RealmId) {
    if self.contender_count.load(Ordering::Acquire) != 0 && self.by_name[self.shard_idx(hash_str_const(name), realm)].load().get(name, realm).is_none() {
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
    let (slot, cur) = (&self.by_type[shard_idx], self.by_type[shard_idx].map.load());
    cur.get(&(tid, realm)).is_some_and(|e| e.3 == binding_id).then(|| {
      let mut next = (**cur).clone();
      next.remove(&(tid, realm));
      let old = slot.map.swap(if next.is_empty() { Arc::clone(&EMPTY_TYPED_SHARD) } else { Arc::new(next) });
      slot.ver.fetch_add(1, Ordering::Release);
      old
    })
  }
  fn write_slot(&self, shard_idx: usize, cur: &NamedShard, name: &Arc<str>, realm: RealmId, typed_key: Option<TypeId>, entry: Arc<SlotEntry>) -> (Arc<NamedShard>, Option<Arc<TypedShard>>) {
    let old_typed = typed_key.and_then(|tid| {
      let SlotData::Eager(val) = &entry.data else { return None };
      let mut next = (**self.by_type[shard_idx].map.load()).clone();
      next.insert((tid, realm), (entry.provider_is_root, Arc::clone(val), entry.check, entry.binding.id, entry.provider.clone()));
      let old = self.by_type[shard_idx].map.swap(Arc::new(next));
      self.by_type[shard_idx].ver.fetch_add(1, Ordering::Release);
      Some(old)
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
        (self.by_name[si].swap(if next.is_empty() { Arc::clone(&EMPTY_NAMED_SHARD) } else { Arc::new(next) }), ot)
      })
    };
    old.is_some()
  }
  pub(super) fn update_watchers(&self, fiber: &Fiber, ctx: &Context, old_inject: &Inject, new_inject: &Inject) {
    if !old_inject.is_empty() || !new_inject.is_empty() {
      let (mut w, fid, weak) = (write(&self.watchers), fiber.id(), Arc::downgrade(&fiber.inner));
      old_inject.keys().filter(|n| !new_inject.contains(n)).for_each(|name| prune_realm_map(&mut w, name, ctx.realm_id(name), Some(fid), None));
      new_inject.keys().filter(|n| !old_inject.contains(n)).for_each(|name| _ = w.entry_or_default(Arc::from(name), ctx.realm_id(name)).insert(fid, Weak::clone(&weak)));
      self.watcher_count.store(w.len(), Ordering::Release);
    }
  }
  #[cold]
  fn materialize_slot(&self, binding: &Arc<ServiceBinding>, lazy: &LazySlot) -> Result<AnyArc, CoreError> {
    let val = lazy.get_or_init(&self.lazy_coord)?;
    let si = self.shard_idx(binding.name_hash, binding.realm);
    let old = {
      let _w = lock(&self.shard_locks[si]);
      let cur = self.by_name[si].load();
      cur.get(&binding.name, binding.realm).filter(|e| e.binding.id == binding.id && matches!(e.data, SlotData::Lazy(_))).map(|e| {
        let old_val = {
          let mut bv = write(&binding.val);
          matches!(bv.0, SlotData::Lazy(_)).then(|| std::mem::replace(&mut bv.0, SlotData::Eager(Arc::clone(&val))))
        };
        let new_entry = Arc::new(SlotEntry { data: SlotData::Eager(Arc::clone(&val)), ..(**e).clone() });
        (old_val, self.write_slot(si, &cur, &binding.name, binding.realm, e.typed_key, new_entry))
      })
    };
    let promoted = old.is_some();
    drop(old);
    if promoted {
      let deps = self.sync_dependent_aliases(&binding.name, binding.realm, false);
      binding
        .ctx
        .fiber()
        .is_ready()
        .then(|| deps.iter().filter(|a| a.binding.ctx.fiber().is_ready()).for_each(|a| self.notify_single_service_change(&a.binding.ctx, &a.binding.name, a.binding.realm, None, Vec::new())));
    }
    Ok(val)
  }
  fn remove_reverse_alias(&self, target: &str, target_realm: RealmId, binding_id: u64) {
    if self.alias_count.load(Ordering::Acquire) != 0 {
      let mut rev = write(&self.reverse_aliases);
      prune_realm_map(&mut rev, target, target_realm, Some(binding_id), None);
      self.alias_count.store(rev.len(), Ordering::Release);
    }
  }
  fn collect_dependent_aliases(&self, name: &str, realm: RealmId) -> Vec<Arc<SlotEntry>> {
    if self.alias_count.load(Ordering::Acquire) == 0 {
      return Vec::new();
    }
    let (rev, mut out, mut seen, mut queue, mut head) = (read(&self.reverse_aliases), Vec::new(), crate::utils::FastSet::default(), Vec::<(Arc<str>, RealmId, usize)>::new(), 0usize);
    let (mut cn, mut cr, mut depth) = (name, realm, 0usize);
    loop {
      for link in rev.get(cn, cr).into_iter().flat_map(FastMap::values) {
        if seen.insert(link.binding.id) {
          (depth + 1 < MAX_ALIAS_HOPS).then(|| queue.push((Arc::clone(&link.binding.name), link.binding.realm, depth + 1)));
          out.push(Arc::clone(link));
        }
      }
      let Some((n, r, d)) = queue.get(head) else { break };
      (cn, cr, depth, head) = (n, *r, *d, head + 1);
    }
    out
  }
  fn walk_alias_hops<T>(&self, mut cur: (Arc<str>, u64, RealmId), mut step: impl FnMut(usize, &str, &SlotEntry) -> std::ops::ControlFlow<T>) -> Result<T, (Arc<str>, bool)> {
    for hop in 1..=MAX_ALIAS_HOPS {
      let guard = self.by_name[self.shard_idx(cur.1, cur.2)].load();
      let Some(e) = guard.get(&cur.0, cur.2) else { return Err((cur.0, false)) };
      if let Break(out) = step(hop, &cur.0, e) {
        return Ok(out);
      }
      let SlotData::Alias { target, target_hash, target_realm } = &e.data else { return Err((cur.0, false)) };
      cur = (Arc::clone(target), *target_hash, *target_realm);
    }
    Err((cur.0, true))
  }
  fn check_alias_cycle(&self, alias_name: &str, alias_realm: RealmId, target_name: &str, target_hash: u64, target_realm: RealmId, component: Option<String>) -> Result<(), CoreError> {
    if alias_name == target_name && alias_realm == target_realm {
      return Err(CoreError::CircularDependency { component, cycle: vec![alias_name.to_owned(), target_name.to_owned()] });
    }
    let mut path: Vec<(Arc<str>, RealmId)> = vec![(Arc::from(alias_name), alias_realm), (Arc::from(target_name), target_realm)];
    match self.walk_alias_hops((Arc::from(target_name), target_hash, target_realm), |_, _, e| {
      let SlotData::Alias { target: nn, target_realm: nr, .. } = &e.data else { return Break(Ok(())) };
      let hit = path.iter().any(|(n, r)| n.as_ref() == nn.as_ref() && *r == *nr);
      path.push((Arc::clone(nn), *nr));
      if hit { Break(Err(())) } else { Continue(()) }
    }) {
      Ok(Ok(())) | Err((_, false)) => Ok(()),
      Ok(Err(())) | Err((_, true)) => Err(CoreError::CircularDependency { component, cycle: path.into_iter().map(|(n, _)| n.as_ref().to_owned()).collect() }),
    }
  }
  fn resolve_alias_chain(
    &self, first_binding: &Arc<ServiceBinding>, first_check: Option<ValueCheckFn>, target: &Arc<str>, target_hash: u64, target_realm: RealmId, is_visible: impl Fn(&SlotEntry) -> bool,
  ) -> Result<(BindingChain, SlotData, HopChecks), Option<Vec<String>>> {
    let (mut visited, mut inters, mut ilen, mut checks, mut clen) = ([0u64; MAX_ALIAS_HOPS + 1], [const { None }; MAX_ALIAS_HOPS], 1usize, [None; MAX_ALIAS_HOPS + 1], 0usize);
    (visited[0], inters[0]) = (first_binding.id, Some(Arc::clone(first_binding)));
    if let Some(c) = first_check {
      checks[0] = Some(c);
      clen = 1;
    }
    match self.walk_alias_hops((Arc::clone(target), target_hash, target_realm), |hop, cn, e| {
      if !is_visible(e) {
        return Break(Err(None));
      } else if visited[..hop].contains(&e.binding.id) {
        return Break(Err(Some(vec![first_binding.name.as_ref().to_owned(), cn.to_owned()])));
      }
      visited[hop] = e.binding.id;
      if let Some(c) = e.check {
        checks[clen] = Some(c);
        clen += 1;
      }
      if matches!(e.data, SlotData::Alias { .. }) {
        (ilen < MAX_ALIAS_HOPS).then(|| (inters[ilen], ilen) = (Some(Arc::clone(&e.binding)), ilen + 1));
        Continue(())
      } else {
        Break(Ok((BindingChain { terminal: Arc::clone(&e.binding), intermediates: inters.clone(), intermediate_len: ilen }, e.data.clone(), (checks, clen))))
      }
    }) {
      Ok(res) => res,
      Err((_, false)) => Err(None),
      Err((cur, true)) => Err(Some(vec![first_binding.name.as_ref().to_owned(), cur.as_ref().to_owned()])),
    }
  }
  fn alias_head(&self, si: usize, b: &ServiceBinding, require_ready: bool) -> Option<(Arc<str>, u64, RealmId)> {
    self.by_name[si].load().get(&b.name, b.realm).filter(|e| e.binding.id == b.id && (!require_ready || e.provider_is_root || e.provider.is_ready())).and_then(|e| match &e.data {
      SlotData::Alias { target, target_hash, target_realm } => Some((Arc::clone(target), *target_hash, *target_realm)),
      _ => None,
    })
  }
  fn resolve_eager_ready_for_mirror(&self, alias: &SlotEntry) -> Option<MirrorTarget> {
    let tid = alias.typed_key.filter(|_| alias.provider_is_root || alias.provider.is_ready())?;
    let b = &alias.binding;
    let first = self.alias_head(self.shard_idx(b.name_hash, b.realm), b, false)?;
    let (mut non_root, mut visited) = ((!alias.provider_is_root).then(|| alias.provider.clone()), [0u64; MAX_ALIAS_HOPS + 1]);
    visited[0] = b.id;
    self
      .walk_alias_hops(first, |hop, _, e| {
        if (!e.provider_is_root && !e.provider.is_ready())
          || visited[..hop].contains(&e.binding.id)
          || e.check.is_some()
          || (!e.provider_is_root && non_root.get_or_insert_with(|| e.provider.clone()).id() != e.provider.id())
        {
          return Break(None);
        }
        visited[hop] = e.binding.id;
        match &e.data {
          SlotData::Eager(val) if val.as_ref().type_id() == tid => {
            let (prov, is_root) = non_root.clone().map_or_else(|| (alias.provider.clone(), true), |f| (f, false));
            let mut hop_ids = [0u64; MAX_ALIAS_HOPS];
            hop_ids[..hop].copy_from_slice(&visited[1..=hop]);
            Break(Some((Arc::clone(val), prov, is_root, hop_ids, hop)))
          }
          SlotData::Alias { .. } => Continue(()),
          _ => Break(None),
        }
      })
      .ok()
      .flatten()
  }
  fn sync_alias_type_mirror(&self, alias: &SlotEntry) {
    let Some(tid) = alias.typed_key else { return };
    let (b, resolved) = (&alias.binding, self.resolve_eager_ready_for_mirror(alias));
    let si = self.shard_idx(b.name_hash, b.realm);
    let old = {
      let _w = lock(&self.shard_locks[si]);
      if let (Some(first), Some(m)) = (self.alias_head(si, b, true), resolved)
        && self
          .walk_alias_hops(first, |hop, _, e| {
            if m.3[..m.4].get(hop - 1).is_none_or(|&exp| e.binding.id != exp) || (!e.provider_is_root && !e.provider.is_ready()) || e.check.is_some() {
              Break(false)
            } else if matches!(e.data, SlotData::Alias { .. }) {
              Continue(())
            } else {
              Break(matches!(&e.data, SlotData::Eager(v) if Arc::ptr_eq(v, &m.0)))
            }
          })
          .unwrap_or(false)
      {
        let mut next = (**self.by_type[si].map.load()).clone();
        next.insert((tid, b.realm), (m.2, m.0, alias.check, b.id, m.1));
        let old = self.by_type[si].map.swap(Arc::new(next));
        self.by_type[si].ver.fetch_add(1, Ordering::Release);
        Some(old)
      } else {
        self.remove_type_slot(si, tid, b.realm, b.id)
      }
    };
    drop(old);
  }
  fn sync_dependent_aliases(&self, name: &str, realm: RealmId, include_self: bool) -> Vec<Arc<SlotEntry>> {
    if self.alias_count.load(Ordering::Acquire) == 0 {
      return Vec::new();
    }
    if include_self && let Some(link) = self.by_name[self.shard_idx(hash_str_const(name), realm)].load().get(name, realm).filter(|e| matches!(e.data, SlotData::Alias { .. })).cloned() {
      self.sync_alias_type_mirror(&link);
    }
    let deps = self.collect_dependent_aliases(name, realm);
    deps.iter().for_each(|a| self.sync_alias_type_mirror(a));
    deps
  }
  #[inline]
  fn populate_tls_cache(&self, l: SlotLookup<'_>, tid: TypeId, shard_idx: usize, fast_weak: Option<(u64, Weak<dyn Any + Send + Sync>)>) {
    let tls_idx = svc_tls_idx(self.id, l.1, l.4);
    SVC_TLS_CACHE.with(|c| {
      let sl = &c[tls_idx];
      sl.reg_id.set(self.id);
      sl.iso_id.set(l.4);
      sl.tid.set(tid);
      sl.realm.set(l.3);
      sl.adm_fiber_id.set(l.5.0);
      sl.adm_ep_tag.set(l.5.1 ^ l.5.2.rotate_left(32));
      let mut flags = (shard_idx as u32) | ((l.5.3 as u32) << 31);
      if let Some((ver, w)) = fast_weak {
        flags |= SVC_TLS_FAST_WEAK;
        sl.shard_ver.set(ver);
        *sl.weak.borrow_mut() = Some(w);
      } else {
        *sl.weak.borrow_mut() = None;
      }
      sl.shard_and_flags.set(flags);
    });
  }
  #[inline]
  fn resolve_named_slot<R>(
    &self, ctx: &Context, shard_idx: usize, name: &str, realm: RealmId, is_vis: impl Fn(&SlotEntry) -> bool,
    on_found: impl FnOnce(&Arc<ServiceBinding>, Option<BindingChain>, &AnyArc, Option<ValueCheckFn>, Option<TypeId>, Option<bool>) -> Result<R, CoreError>,
  ) -> Result<Option<R>, CoreError> {
    let (binding, data, check, typed_key) = {
      let guard = self.by_name[shard_idx].load();
      let Some(e) = guard.get(name, realm).filter(|e| is_vis(e)) else { return Ok(None) };
      match &e.data {
        SlotData::Eager(val) => return on_found(&e.binding, None, val, e.check, e.typed_key, None).map(Some),
        _ => (Arc::clone(&e.binding), e.data.clone(), e.check, e.typed_key),
      }
    };
    match data {
      SlotData::Eager(val) => on_found(&binding, None, &val, check, typed_key, None).map(Some),
      SlotData::Lazy(lazy) => {
        let val = self.materialize_slot(&binding, &lazy)?;
        on_found(&binding, None, &val, check, typed_key, Some(false)).map(Some)
      }
      SlotData::Alias { target, target_hash, target_realm } => {
        let (chain, td, checks) = match self.resolve_alias_chain(&binding, check, &target, target_hash, target_realm, is_vis) {
          Ok(res) => res,
          Err(None) => return Ok(None),
          Err(Some(cycle)) => return Err(CoreError::CircularDependency { component: Some(ctx.fiber().name()), cycle }),
        };
        let Some(val) = self.materialize_data(chain.terminal(), td)? else { return Ok(None) };
        if !Self::checks_pass(&checks, &val, ctx) {
          return Err(CoreError::NotProvided(name.to_owned()));
        }
        let target_b = Arc::clone(chain.terminal());
        on_found(&target_b, Some(chain), &val, None, typed_key, Some(true)).map(Some)
      }
    }
  }
  #[inline]
  fn with_slot_and_cache<R>(&self, ctx: &Context, l: SlotLookup<'_>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>) -> Result<Option<R>, CoreError> {
    let si = self.shard_idx(l.1, l.3);
    if let Some(tid) = l.2 {
      let ver = self.by_type[si].ver.load(Ordering::Acquire);
      if let Some(e) = self.by_type[si].map.load().get(&(tid, l.3)) {
        if !provider_visible_to(e.0, &e.4, ctx) {
          return Ok(None);
        }
        let fw = (e.0 && e.2.is_none() && self.by_type[si].ver.load(Ordering::Acquire) == ver).then(|| (ver, Arc::downgrade(&e.1)));
        self.populate_tls_cache(l, tid, si, fw);
        return f(&e.1, e.2).map(Some);
      }
    }
    self.resolve_named_slot(
      ctx,
      si,
      l.0,
      l.3,
      |e| provider_visible_to(e.provider_is_root, &e.provider, ctx),
      |_, _, val, chk, typed_key, slow_alias| {
        if let Some(via_alias) = slow_alias
          && let Some(tid) = l.2.filter(|&t| typed_key == Some(t))
          && (!via_alias || self.by_type[si].map.load().get(&(tid, l.3)).is_some())
        {
          self.populate_tls_cache(l, tid, si, None);
        }
        f(val, chk)
      },
    )
  }
  #[inline]
  fn resolve_slot_hashed<R>(&self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>) -> Result<R, CoreError> {
    let iso_id = ctx.inner.isolate_id;
    if ctx.inner.is_root {
      if iso_id == 0 && typed.is_none() {
        let si = self.shard_idx(name_hash, RealmId::SHARED);
        return self
          .resolve_named_slot(ctx, si, name, RealmId::SHARED, |e| provider_visible_to(e.provider_is_root, &e.provider, ctx), |_, _, val, chk, _, _| f(val, chk))?
          .ok_or_else(|| CoreError::NotProvided(name.to_owned()));
      }
      return self.with_slot_and_cache(ctx, (name, name_hash, typed, ctx.realm_id(name), iso_id, (0, 0, 0, false)), f)?.ok_or_else(|| CoreError::NotProvided(name.to_owned()));
    }
    let ((realm, iso_ver), (struct_ep, svc_ep)) = (ctx.realm_and_version(name), ctx.inner.root.adm_epochs(name_hash));
    let adm = resolve_admission_hashed(ctx, name, name_hash, realm, iso_ver);
    let (af, opt) = adm.as_ref(ctx.fiber()).ok_or_else(|| CoreError::NotInjected(name.to_owned()))?;
    if af.is_some_and(|f_adm| !opt && !f_adm.is_active_or_unloading()) {
      return Err(CoreError::InactiveContext(name.to_owned()));
    }
    let mut f = Some(f);
    let miss = || CoreError::NotProvided(name.to_owned());
    if let Some(res) =
      self.with_slot_and_cache(ctx, (name, name_hash, typed, realm, iso_id, adm.tls_cache_meta(ctx.fiber().id(), struct_ep, svc_ep)), |val, chk| f.take().ok_or_else(miss)?(val, chk))?
    {
      return Ok(res);
    }
    let bound = af.and_then(|af| read(&af.inner.data).dependencies.get(name, realm).map(|c| Arc::clone(c.terminal()))).ok_or_else(miss)?;
    let (lazy, chk) = {
      let val = read(&bound.val);
      match &val.0 {
        SlotData::Eager(v) => return f.ok_or_else(miss)?(v, val.2),
        SlotData::Lazy(lazy) => (Arc::clone(lazy), val.2),
        SlotData::Alias { .. } => return Err(miss()),
      }
    };
    let materialized = self.materialize_slot(&bound, &lazy)?;
    f.ok_or_else(miss)?(&materialized, chk)
  }
  fn notify_single_service_change(&self, ctx: &Context, name: &str, realm: RealmId, mut extra_first: Option<Fiber>, extra_rest: Vec<Fiber>) {
    if self.watcher_count.load(Ordering::Acquire) != 0 {
      let (mut live, mut has_dead) = (Vec::new(), false);
      for w in read(&self.watchers).get(name, realm).into_iter().flat_map(FastMap::values) {
        if let Some(inner) = w.upgrade() {
          let f = Fiber { inner };
          extra_first.as_ref().is_some_and(|e| e.id() == f.id()).then(|| extra_first = None);
          live.push(f);
        } else {
          has_dead = true;
        }
      }
      if has_dead {
        let mut w = write(&self.watchers);
        prune_realm_map(&mut w, name, realm, None, Some(weak_alive));
        self.watcher_count.store(w.len(), Ordering::Release);
      }
      live.into_iter().for_each(|f| f.trigger_reevaluate());
    }
    (ctx.has_any_hooks() && ctx.has_hooks_of::<ServiceEvent>()).then(|| _ = ctx.emit::<ServiceEvent>(&ServiceChangePayload { name: name.to_owned(), realm }));
    extra_first.into_iter().chain(extra_rest).for_each(|f| f.trigger_reevaluate());
  }
  fn notify_service_change_with_deps(&self, ctx: &Context, name: &str, realm: RealmId, extra_first: Option<Fiber>, extra_rest: Vec<Fiber>) {
    let deps = self.sync_dependent_aliases(name, realm, true);
    self.notify_single_service_change(ctx, name, realm, extra_first, extra_rest);
    deps.iter().filter(|a| a.binding.ctx.fiber().is_ready()).for_each(|a| self.notify_single_service_change(&a.binding.ctx, &a.binding.name, a.binding.realm, None, Vec::new()));
  }
  pub(super) fn unregister_binding(&self, binding: &Arc<ServiceBinding>, notify: bool) -> (bool, bool) {
    self.unregister_binding_with_detach(binding, notify, None)
  }
  pub(super) fn unregister_binding_with_detach(&self, binding: &Arc<ServiceBinding>, notify: bool, detach: Option<(crate::utils::chain::Key, u64)>) -> (bool, bool) {
    let removed = self.remove_from_table(binding);
    if removed
      && self.alias_count.load(Ordering::Acquire) != 0
      && let SlotData::Alias { target, target_realm, .. } = &read(&binding.val).0
    {
      self.remove_reverse_alias(target, *target_realm, binding.id);
    }
    binding.ctx.fiber().remove_provision(binding, detach);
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
      self.notify_service_change_with_deps(&binding.ctx, &binding.name, binding.realm, first_dep, rest_deps);
    } else {
      let _ = self.sync_dependent_aliases(&binding.name, binding.realm, false);
      first_dep.into_iter().chain(rest_deps).for_each(|f| f.trigger_reevaluate());
    }
    (true, had_deps)
  }
}

macro_rules! ctx_svc_fwd {
  ($($(#[$m:meta])* $f:ident $([$($g:tt)*])? ($($a:ident: $t:ty),*) -> $ret:ty => $inner:ident $(::<$($tg:tt),*>)? ($($ca:expr),*);)+) => {
    $( $(#[$m])* pub fn $f$(<$($g)*>)?(&self $(, $a: $t)*) -> $ret { self.inner.root.services.$inner$(::<$($tg),*>)?(self $(, $ca)*) } )+
  };
  (self $($f:ident $([$($g:tt)*])? ($($a:ident: $t:ty),*) -> $ret:ty => |$s:ident| $body:expr;)+) => {
    $(pub fn $f$(<$($g)*>)?(&self $(, $a: $t)*) -> $ret { let $s = self; $body })+
  };
}
impl Context {
  ctx_svc_fwd! {
    #[inline(always)] service[S: Service]() -> Result<Scoped<S>, CoreError> => resolve_typed::<S>();
    service_named[S: Any + Send + Sync + 'static](name: &str) -> Result<Scoped<S>, CoreError> => resolve_named_scoped::<S>(name, hash_str_const(name));
    #[inline(always)] get_service[S: Service]() -> Option<Scoped<S>> => try_get::<S>(S::NAME, const { hash_str_const(S::NAME) }, Some(TypeId::of::<S>()));
    get_named[S: Any + Send + Sync + 'static](name: &str) -> Option<Scoped<S>> => try_get::<S>(name, hash_str_const(name), None);
    #[inline(always)] with_service[S: Service, R](f: impl FnOnce(&S) -> R) -> Result<R, CoreError> => checked_resolve_typed::<S, R>(|_, v| f(v));
    with_service_named[T: Any + Send + Sync + 'static, R](name: &str, f: impl FnOnce(&T) -> R) -> Result<R, CoreError> => checked_resolve_hashed::<T, R>(name, hash_str_const(name), None, |_, v| f(v));
  }
  ctx_svc_fwd! { self
    provide[S: Service](service: Arc<S>) -> Result<Disposable, CoreError> => |s| s.provide_typed::<S>(Ok(SlotData::Eager(service)));
    provide_named[T: Any + Send + Sync + 'static](name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> => |s| s.provide_slot(Arc::from(name.into()), None, Ok(SlotData::Eager(value)), None, true);
    provide_lazy[S: Service, F: Fn(&Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static](factory: F) -> Result<Disposable, CoreError> => |s| s.provide_typed::<S>(Self::lazy_box(factory));
    provide_named_lazy[T: Any + Send + Sync + 'static, F: Fn(&Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static](name: impl Into<String>, factory: F) -> Result<Disposable, CoreError> => |s| s.provide_slot(Arc::from(name.into()), None, Self::lazy_box(factory), None, true);
    provide_alias[S: Service](target: impl AsRef<str>) -> Result<Disposable, CoreError> => |s| s.provide_typed::<S>(Ok(s.alias_data(target.as_ref())));
    provide_named_alias(alias: impl AsRef<str>, target: impl AsRef<str>) -> Result<Disposable, CoreError> => |s| s.provide_slot(Arc::from(alias.as_ref()), None, Ok(s.alias_data(target.as_ref())), None, true);
    set_service[S: Service](value: Arc<S>) -> Result<(), CoreError> => |s| s.set_inner(S::NAME, Some(TypeId::of::<S>()), &(value as AnyArc), S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn));
    on_service[F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static](l: F) -> Result<Disposable, CoreError> => |s| s.on_default::<ServiceEvent, _>(l);
    service_provider(name: &str) -> Option<Fiber> => |s| { let r = s.realm_id(name); s.inner.root.services.by_name[s.inner.root.services.shard_idx(hash_str_const(name), r)].load().get(name, r).map(|e| e.provider.clone()) };
  }
  fn provide_typed<S: Service>(&self, src: Result<SlotData, Box<LazyFactoryFn>>) -> Result<Disposable, CoreError> {
    self.provide_slot(Arc::from(S::NAME), Some(TypeId::of::<S>()), src, S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn), true)
  }
  fn lazy_box<T: Any + Send + Sync + 'static, F: Fn(&Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(factory: F) -> Result<SlotData, Box<LazyFactoryFn>> {
    Err(Box::new(move |ctx| factory(ctx).map(|v| v as AnyArc)))
  }
  fn alias_data(&self, target: &str) -> SlotData {
    let target: Arc<str> = Arc::from(target);
    SlotData::Alias { target_hash: hash_str_const(&target), target_realm: self.realm_id(&target), target }
  }
  pub fn set_named<T: Any + Send + Sync + 'static>(&self, name: impl AsRef<str>, value: Arc<T>) -> Result<(), CoreError> {
    let (nr, val): (&str, AnyArc) = (name.as_ref(), value);
    match self.set_inner(nr, None, &val, None) {
      Err(CoreError::CannotSetWithoutProvide(_)) => match self.provide_slot(Arc::from(nr), None, Ok(SlotData::Eager(Arc::clone(&val))), None, false) {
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
    let old = {
      let _w = lock(&inner.shard_locks[si]);
      let guard = inner.by_name[si].load();
      let Some(entry) = guard.get(name, realm) else { return Err(CoreError::CannotSetWithoutProvide(name.to_owned())) };
      let binding = &entry.binding;
      if binding.ctx.fiber().id() != self.fiber().id() {
        return Err(CoreError::CannotSetInMultipleFibers(name.to_owned()));
      } else if binding.ctx.generation() != self.generation() || self.fiber().assert_running_generation(self.generation()).is_err() {
        return Err(CoreError::InactiveContext(name.to_owned()));
      }
      let old_val = std::mem::replace(&mut *write(&binding.val), (SlotData::Eager(Arc::clone(value)), typed_key, check));
      let removed_old = (old_val.1 != typed_key).then(|| old_val.1.and_then(|t| inner.remove_type_slot(si, t, realm, binding.id))).flatten();
      let new_entry =
        Arc::new(SlotEntry { provider_is_root: entry.provider.is_root(), data: SlotData::Eager(Arc::clone(value)), typed_key, check, binding: Arc::clone(binding), provider: entry.provider.clone() });
      (binding.id, old_val, removed_old, inner.write_slot(si, &guard, &binding.name, realm, typed_key, new_entry))
    };
    if let SlotData::Alias { target, target_realm, .. } = &old.1.0 {
      inner.remove_reverse_alias(target, *target_realm, old.0);
    }
    drop(old);
    self.fiber().is_ready().then(|| inner.notify_service_change(self, name, realm));
    Ok(())
  }
  fn provide_slot(&self, name: Arc<str>, typed_key: Option<TypeId>, src: Result<SlotData, Box<LazyFactoryFn>>, check: Option<ValueCheckFn>, register_contender: bool) -> Result<Disposable, CoreError> {
    let (inner, realm) = (&self.inner.root.services, self.realm_id(&name));
    if let Ok(SlotData::Alias { target, target_hash, target_realm }) = &src {
      inner.check_alias_cycle(&name, realm, target, *target_hash, *target_realm, Some(self.fiber().name()))?;
    }
    self.fiber().assert_running_generation(self.generation())?;
    let binding_id = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
    let data = src.unwrap_or_else(|factory| SlotData::Lazy(Arc::new(LazySlot { value: OnceLock::new(), factory, binding_id, name: Arc::clone(&name), provider_ctx: self.clone() })));
    if !self.fiber().is_root() {
      let (fiber, rt) = (self.fiber(), read(&self.fiber().inner.data).runtime.clone());
      if rt.as_ref().is_some_and(|rt| !rt.provide.is_empty() && !rt.provide.iter().any(|p| p == name.as_ref())) {
        return Err(CoreError::custom(format!("component `{}` attempted to provide undeclared service `{name}`", fiber.name())));
      }
      let inject = fiber.inject();
      if inject.has_required() {
        let mut provs: Vec<_> = read(&fiber.inner.data).provisions.values().map(|p| (p.name.as_ref().to_owned(), p.realm)).collect();
        rt.iter().for_each(|rt| provs.extend(declared_provisions(&fiber.ctx(), &rt.provide)));
        provs.push((name.as_ref().to_owned(), realm));
        self.inner.root.components.detect_cycle_for(fiber.id(), &fiber.name(), &fiber.ctx(), &inject, &provs)?;
      }
    }
    let (id, name_hash, val, dependents, release_notify) = (binding_id, hash_str_const(&name), RwLock::new((data.clone(), typed_key, check)), Mutex::new((false, SingleOrMap::Empty)), Notify::new());
    let (si, binding) = (inner.shard_idx(name_hash, realm), Arc::new(ServiceBinding { id, name_hash, name: Arc::clone(&name), ctx: self.clone(), realm, val, dependents, release_notify }));
    let alias_info = match &data {
      SlotData::Alias { target, target_hash, target_realm } => Some((Arc::clone(target), *target_hash, *target_realm)),
      _ => None,
    };
    let slot_entry = Arc::new(SlotEntry { provider_is_root: self.fiber().is_root(), data, typed_key, check, binding: Arc::clone(&binding), provider: self.fiber().clone() });
    let (conflict, old_slot) = {
      let _w = lock(&inner.shard_locks[si]);
      let guard = inner.by_name[si].load();
      if let Some(ex) = guard.get(&name, realm).map(|e| &e.binding) {
        let registered = register_contender && !self.fiber().is_root() && ex.ctx.fiber().id() != self.fiber().id() && {
          let mut cs = lock(&inner.contenders);
          prune_realm_map(&mut cs, &name, realm, None, Some(weak_alive));
          cs.entry_or_default(Arc::clone(&name), realm).insert(self.fiber().id(), Arc::downgrade(&self.fiber().inner));
          inner.contender_count.store(cs.len(), Ordering::Release);
          true
        };
        (Some((ex.ctx.fiber().name(), registered)), None)
      } else {
        (None, Some(inner.write_slot(si, &guard, &name, realm, typed_key, Arc::clone(&slot_entry))))
      }
    };
    drop(old_slot);
    if let Some((owner_name, registered)) = conflict {
      if registered {
        let disposed = {
          let mut d = write(&self.fiber().inner.data);
          d.disposed || ((!d.contender_keys.iter().any(|(n, r)| *r == realm && n.as_ref() == name.as_ref())).then(|| d.contender_keys.push((Arc::clone(&name), realm))), false).1
        };
        disposed.then(|| inner.remove_contender(self.fiber().id(), &[(Arc::clone(&name), realm)]));
      }
      return Err(CoreError::AlreadyRegistered { service: name.as_ref().to_owned(), owner: owner_name });
    }
    let rollback = || (_ = inner.unregister_binding(&binding, false), inner.wake_contenders(&binding.name, binding.realm)).0;
    if let Some((target, target_hash, target_realm)) = alias_info {
      {
        let mut rev = write(&inner.reverse_aliases);
        rev.entry_or_default(Arc::clone(&target), target_realm).insert(slot_entry.binding.id, slot_entry);
        inner.alias_count.store(rev.len(), Ordering::Release);
      }
      if let Err(err) = inner.check_alias_cycle(&name, realm, &target, target_hash, target_realm, Some(self.fiber().name())) {
        return Err((rollback(), err).1);
      }
    }
    self
      .fiber()
      .attach_provider(self, Arc::clone(inner), Arc::clone(&binding), EffectLabel::Owned(name.as_ref().to_owned()))
      .map(|disp| (self.fiber().is_ready().then(|| inner.notify_service_change(self, &name, realm)), disp).1)
      .inspect_err(|_| rollback())
  }
}

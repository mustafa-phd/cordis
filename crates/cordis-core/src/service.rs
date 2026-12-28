use crate::{
  context::{Context, RootHandle},
  fiber::{Disposable, Fiber, FiberInner, FiberSnapshot, FiberState},
  reflect::{Inject, RealmId, check_admission, declared_provisions, resolve_admission},
  utils::{
    AnyArc, CachePadded, CoreError, DropGuard, EffectLabel, FastMap, FastSet, RealmMap, SingleOrMap, catch_async_res, hash_seed, hash_str_const,
    lock::{lock, read, write},
  },
};
use arc_swap::{ArcSwap, ArcSwapOption};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::{
  any::{Any, TypeId, type_name},
  cell::{Cell, RefCell},
  fmt,
  future::Future,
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
    let leading = (!target.inner.is_root_fiber)
      .then(|| {
        let f = check_admission(target, Self::NAME)?.0?;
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
type AsyncFactoryFn = dyn Fn(Context) -> BoxFuture<'static, Result<AnyArc, CoreError>> + Send + Sync;

type AsyncInitKey = (usize, u64);

tokio::task_local! {
  static ASYNC_RESOLVE_CHAIN: Vec<(AsyncInitKey, Arc<str>)>;
}

fn next_async_chain_from(caller_chain: &[(AsyncInitKey, Arc<str>)], key: AsyncInitKey, name: &Arc<str>, provider: &Fiber) -> Result<Vec<(AsyncInitKey, Arc<str>)>, CoreError> {
  if let Some(pos) = caller_chain.iter().position(|(k, _)| *k == key) {
    let cycle = caller_chain[pos..].iter().map(|(_, n)| n.as_ref().to_owned()).chain(std::iter::once(name.as_ref().to_owned())).collect();
    return Err(CoreError::CircularDependency { component: Some(provider.name()), cycle });
  }
  let mut chain = Vec::with_capacity(caller_chain.len() + 1);
  chain.extend_from_slice(caller_chain);
  chain.push((key, Arc::clone(name)));
  Ok(chain)
}

#[derive(Default)]
struct AsyncInitState {
  next_wait_id: u64,
  in_flight: FastMap<AsyncInitKey, Arc<str>>,
  waiters: FastMap<AsyncInitKey, Vec<(u64, AsyncInitKey)>>,
}
impl AsyncInitState {
  fn find_cycle(&self, target_key: AsyncInitKey, target_name: &Arc<str>, caller_chain: &[(AsyncInitKey, Arc<str>)]) -> Option<Vec<String>> {
    if caller_chain.is_empty() {
      return None;
    }
    let (mut visited, mut parent, mut queue) = (FastSet::default(), FastMap::<AsyncInitKey, AsyncInitKey>::default(), std::collections::VecDeque::new());
    visited.insert(target_key);
    queue.push_back(target_key);
    while let Some(cur) = queue.pop_front() {
      if let Some(pos) = caller_chain.iter().position(|(k, _)| *k == cur) {
        let mut path_keys = vec![cur];
        let mut p = cur;
        while let Some(&prev) = parent.get(&p) {
          path_keys.push(prev);
          p = prev;
        }
        path_keys.reverse();
        let mut cycle = Vec::with_capacity(path_keys.len() + 1);
        cycle.push(caller_chain[pos].1.as_ref().to_owned());
        for k in path_keys {
          let label = if k == target_key {
            target_name.as_ref().to_owned()
          } else if let Some(n) = self.in_flight.get(&k) {
            n.as_ref().to_owned()
          } else if let Some((_, n)) = caller_chain.iter().find(|(ck, _)| *ck == k) {
            n.as_ref().to_owned()
          } else {
            format!("binding#{}", k.1)
          };
          cycle.push(label);
        }
        return Some(cycle);
      }
      if let Some(edges) = self.waiters.get(&cur) {
        for &(_, next) in edges {
          if visited.insert(next) {
            parent.insert(next, cur);
            queue.push_back(next);
          }
        }
      }
    }
    None
  }
}

#[derive(Default)]
struct AsyncInitCoordinator {
  state: Mutex<AsyncInitState>,
  notify: Notify,
}
impl AsyncInitCoordinator {
  async fn run_once<T, Fut>(
    &self, key: AsyncInitKey, name: &Arc<str>, provider: &Fiber, mut try_get: impl FnMut() -> Option<T>, init: impl FnOnce() -> Fut, on_ready: impl FnOnce(&T),
  ) -> Result<T, CoreError>
  where
    Fut: Future<Output = Result<T, CoreError>>,
  {
    if let Some(val) = try_get() {
      return Ok(val);
    }
    let caller_chain = ASYNC_RESOLVE_CHAIN.try_with(Clone::clone).unwrap_or_default();
    let next_chain = next_async_chain_from(&caller_chain, key, name, provider)?;
    loop {
      let notified = self.notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      if let Some(val) = try_get() {
        return Ok(val);
      }
      let wait_reg: Option<(u64, Vec<AsyncInitKey>)> = {
        let mut g = lock(&self.state);
        if let Some(val) = try_get() {
          return Ok(val);
        }
        if let std::collections::hash_map::Entry::Vacant(e) = g.in_flight.entry(key) {
          e.insert(Arc::clone(name));
          None
        } else {
          if let Some(cycle) = g.find_cycle(key, name, &caller_chain) {
            return Err(CoreError::CircularDependency { component: Some(provider.name()), cycle });
          }
          let active_callers: Vec<AsyncInitKey> = caller_chain.iter().map(|(k, _)| *k).filter(|k| g.in_flight.contains_key(k)).collect();
          if active_callers.is_empty() {
            Some((0, Vec::new()))
          } else {
            g.next_wait_id = g.next_wait_id.wrapping_add(1);
            let wait_id = g.next_wait_id;
            for &ck in &active_callers {
              g.waiters.entry(ck).or_default().push((wait_id, key));
            }
            Some((wait_id, active_callers))
          }
        }
      };
      let Some((wait_id, active_callers)) = wait_reg else { break };
      let _wait_guard = DropGuard((!active_callers.is_empty()).then_some(move || {
        let mut g = lock(&self.state);
        for ck in active_callers {
          if let Some(edges) = g.waiters.get_mut(&ck) {
            edges.retain(|(id, _)| *id != wait_id);
            if edges.is_empty() {
              g.waiters.remove(&ck);
            }
          }
        }
      }));
      notified.await;
    }
    let _in_flight_guard = DropGuard(Some(|| {
      lock(&self.state).in_flight.remove(&key);
      self.notify.notify_waiters();
    }));
    let val = ASYNC_RESOLVE_CHAIN.scope(next_chain, init()).await?;
    on_ready(&val);
    Ok(val)
  }
}

#[derive(Default)]
struct SyncInitState {
  in_flight: FastMap<u64, (ThreadId, Arc<str>)>,
  waiting: FastMap<ThreadId, u64>,
}

#[derive(Default)]
struct InitCoordinator {
  state: Mutex<SyncInitState>,
  condvar: Condvar,
}
impl InitCoordinator {
  fn run_once<T>(
    &self, binding_id: u64, name: &Arc<str>, provider: &Fiber, mut try_get: impl FnMut() -> Option<T>, init: impl FnOnce() -> Result<T, CoreError>, on_ready: impl FnOnce(&T),
  ) -> Result<T, CoreError> {
    if let Some(val) = try_get() {
      return Ok(val);
    }
    let me = std::thread::current().id();
    let mut g = lock(&self.state);
    loop {
      if let Some(val) = try_get() {
        return Ok(val);
      }
      let Some(&(mut cur, _)) = g.in_flight.get(&binding_id) else {
        g.in_flight.insert(binding_id, (me, Arc::clone(name)));
        break;
      };
      let mut cycle = vec![name.as_ref().to_owned()];
      for _ in 0..=g.waiting.len() {
        if cur == me {
          cycle.push(name.as_ref().to_owned());
          return Err(CoreError::CircularDependency { component: Some(provider.name()), cycle });
        }
        let Some((no, nn)) = g.waiting.get(&cur).and_then(|bid| g.in_flight.get(bid)) else { break };
        cycle.push(nn.as_ref().to_owned());
        cur = *no;
      }
      g.waiting.insert(me, binding_id);
      g = self.condvar.wait(g).unwrap_or_else(std::sync::PoisonError::into_inner);
      g.waiting.remove(&me);
    }
    drop(g);
    let _g = DropGuard(Some(|| {
      lock(&self.state).in_flight.remove(&binding_id);
      self.condvar.notify_all();
    }));
    let val = init()?;
    on_ready(&val);
    Ok(val)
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
  fn get_or_init(&self, coord: &InitCoordinator) -> Result<AnyArc, CoreError> {
    coord.run_once(
      self.binding_id,
      &self.name,
      self.provider_ctx.fiber(),
      || self.value.get().map(Arc::clone),
      || crate::utils::catch_sync(&self.name, || (self.factory)(&self.provider_ctx)),
      |val| _ = self.value.set(Arc::clone(val)),
    )
  }
}

struct AsyncLazySlot {
  value: OnceLock<AnyArc>,
  factory: Box<AsyncFactoryFn>,
  binding_id: u64,
  name: Arc<str>,
  provider_ctx: Context,
}
impl AsyncLazySlot {
  async fn get_or_init(&self, coord: &AsyncInitCoordinator) -> Result<AnyArc, CoreError> {
    if let Some(val) = self.value.get() {
      return Ok(Arc::clone(val));
    }
    coord
      .run_once(
        (0, self.binding_id),
        &self.name,
        self.provider_ctx.fiber(),
        || self.value.get().map(Arc::clone),
        || catch_async_res(&self.name, || (self.factory)(self.provider_ctx.clone())),
        |val| _ = self.value.set(Arc::clone(val)),
      )
      .await
  }
}

thread_local! {
  static TRANSIENT_STACK: RefCell<Vec<(u64, Arc<str>)>> = const { RefCell::new(Vec::new()) };
}

struct TransientSlot {
  factory: Box<LazyFactoryFn>,
  binding_id: u64,
  name: Arc<str>,
  provider_ctx: Context,
}
impl TransientSlot {
  fn create(&self) -> Result<AnyArc, CoreError> {
    let pushed = TRANSIENT_STACK.try_with(|stack| {
      let mut s = stack.borrow_mut();
      if let Some(pos) = s.iter().position(|(id, _)| *id == self.binding_id) {
        let cycle = s[pos..].iter().map(|(_, n)| n.as_ref().to_owned()).chain(std::iter::once(self.name.as_ref().to_owned())).collect();
        return Err(CoreError::CircularDependency { component: Some(self.provider_ctx.fiber().name()), cycle });
      }
      s.push((self.binding_id, Arc::clone(&self.name)));
      Ok(())
    });
    let pushed = match pushed {
      Ok(Ok(())) => true,
      Ok(Err(err)) => return Err(err),
      Err(_) => false,
    };
    let _guard = DropGuard(pushed.then_some(|| {
      _ = TRANSIENT_STACK.try_with(|stack| {
        stack.borrow_mut().pop();
      });
    }));
    crate::utils::catch_sync(&self.name, || (self.factory)(&self.provider_ctx))
  }
}

struct AsyncTransientSlot {
  factory: Box<AsyncFactoryFn>,
  binding_id: u64,
  name: Arc<str>,
  provider_ctx: Context,
}
impl AsyncTransientSlot {
  async fn create(&self) -> Result<AnyArc, CoreError> {
    let caller_chain = ASYNC_RESOLVE_CHAIN.try_with(Clone::clone).unwrap_or_default();
    let chain = next_async_chain_from(&caller_chain, (0, self.binding_id), &self.name, self.provider_ctx.fiber())?;
    ASYNC_RESOLVE_CHAIN.scope(chain, catch_async_res(&self.name, || (self.factory)(self.provider_ctx.clone()))).await
  }
}

#[derive(Default)]
struct ScopeStoreInner {
  instances: RwLock<FastMap<u64, AnyArc>>,
  sync_coord: InitCoordinator,
}
pub(super) struct ScopeStore {
  state: OnceLock<Box<ScopeStoreInner>>,
}
impl ScopeStore {
  pub(super) const fn new() -> Self {
    Self { state: OnceLock::new() }
  }
  #[inline]
  fn inner(&self) -> &ScopeStoreInner {
    self.state.get_or_init(|| Box::new(ScopeStoreInner::default()))
  }
  fn get_or_init(&self, ctx: &Context, slot: &ScopedSlot) -> Result<AnyArc, CoreError> {
    let inner = self.inner();
    inner.sync_coord.run_once(
      slot.binding_id,
      &slot.name,
      slot.provider_ctx.fiber(),
      || read(&inner.instances).get(&slot.binding_id).cloned(),
      || {
        let exec_ctx = slot.provider_ctx.scoped_exec_ctx(ctx);
        crate::utils::catch_sync(&slot.name, || (slot.factory)(&exec_ctx))
      },
      |val| _ = write(&inner.instances).insert(slot.binding_id, Arc::clone(val)),
    )
  }
  async fn get_or_init_async(&self, ctx: &Context, slot: &AsyncScopedSlot, coord: &AsyncInitCoordinator) -> Result<AnyArc, CoreError> {
    let inner = self.inner();
    if let Some(val) = read(&inner.instances).get(&slot.binding_id).cloned() {
      return Ok(val);
    }
    coord
      .run_once(
        (std::ptr::from_ref(self) as usize, slot.binding_id),
        &slot.name,
        slot.provider_ctx.fiber(),
        || read(&inner.instances).get(&slot.binding_id).cloned(),
        || {
          let exec_ctx = slot.provider_ctx.scoped_exec_ctx(ctx);
          catch_async_res(&slot.name, || (slot.factory)(exec_ctx))
        },
        |val| _ = write(&inner.instances).insert(slot.binding_id, Arc::clone(val)),
      )
      .await
  }
}

struct ScopedSlot {
  factory: Box<LazyFactoryFn>,
  binding_id: u64,
  name: Arc<str>,
  provider_ctx: Context,
}
impl ScopedSlot {
  fn get_or_init(&self, ctx: &Context) -> Result<AnyArc, CoreError> {
    let Some(store) = ctx.inner.scoped_instances.as_deref() else {
      return Err(CoreError::custom(format!("scoped service \"{}\" requires a child scope (call Context::with_child_scope)", self.name)));
    };
    store.get_or_init(ctx, self)
  }
}

struct AsyncScopedSlot {
  factory: Box<AsyncFactoryFn>,
  binding_id: u64,
  name: Arc<str>,
  provider_ctx: Context,
}
impl AsyncScopedSlot {
  async fn get_or_init(&self, ctx: &Context, coord: &AsyncInitCoordinator) -> Result<AnyArc, CoreError> {
    let Some(store) = ctx.inner.scoped_instances.as_deref() else {
      return Err(CoreError::custom(format!("scoped service \"{}\" requires a child scope (call Context::with_child_scope)", self.name)));
    };
    store.get_or_init_async(ctx, self, coord).await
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
  #[inline]
  pub(super) fn terminal(&self) -> &Arc<ServiceBinding> {
    &self.terminal
  }
  #[inline]
  pub(super) fn iter(&self) -> impl Iterator<Item = &Arc<ServiceBinding>> {
    self.intermediates[..self.intermediate_len].iter().flatten().chain(std::iter::once(&self.terminal))
  }
  pub(super) fn remove_dependent(&self, fiber_id: u64) {
    self.iter().for_each(|b| b.remove_dependent(fiber_id));
  }
  pub(super) fn ids(&self) -> BindingChainIds {
    let (mut ids, mut len) = ([0u64; MAX_ALIAS_HOPS + 1], 0usize);
    self.iter().for_each(|b| {
      ids[len] = b.id;
      len += 1;
    });
    (ids, len)
  }
}

#[derive(Clone)]
enum SlotData {
  Eager(AnyArc),
  Lazy(Arc<LazySlot>),
  Transient(Arc<TransientSlot>),
  Scoped(Arc<ScopedSlot>),
  AsyncLazy(Arc<AsyncLazySlot>),
  AsyncTransient(Arc<AsyncTransientSlot>),
  AsyncScoped(Arc<AsyncScopedSlot>),
  Alias { target: Arc<str>, target_hash: u64, target_realm: RealmId },
}
impl SlotData {
  #[inline(always)]
  fn is_deferred(&self) -> bool {
    matches!(self, Self::Lazy(_) | Self::Transient(_) | Self::Scoped(_) | Self::AsyncLazy(_) | Self::AsyncTransient(_) | Self::AsyncScoped(_))
  }
}
enum SlotSource {
  Data(SlotData),
  Lazy(Box<LazyFactoryFn>),
  Transient(Box<LazyFactoryFn>),
  Scoped(Box<LazyFactoryFn>),
  AsyncLazy(Box<AsyncFactoryFn>),
  AsyncTransient(Box<AsyncFactoryFn>),
  AsyncScoped(Box<AsyncFactoryFn>),
}
type HopChecks = ([Option<ValueCheckFn>; MAX_ALIAS_HOPS + 1], usize);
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
  if map.get_mut(name, realm).is_some_and(|b| {
    rm_id.into_iter().for_each(|id| _ = b.remove(&id));
    keep.into_iter().for_each(|f| b.retain(|_, v| f(v)));
    b.is_empty()
  }) {
    map.remove(name, realm);
  }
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

type NamedCell = Arc<ArcSwapOption<SlotEntry>>;
type NamedShard = RealmMap<NamedCell>;
type TypedEntry = (TypeId, RealmId, bool, AnyArc, Option<ValueCheckFn>, u64, Fiber);
type TypedCell = Arc<ArcSwapOption<TypedEntry>>;
type TypedShard = SingleOrMap<(TypeId, RealmId), TypedCell>;
type OldTypedSlot = (Option<Arc<TypedShard>>, Option<Arc<TypedEntry>>, Option<Arc<TypedEntry>>);
type RemovedTypedSlot = (Option<Arc<TypedEntry>>, Option<Arc<TypedEntry>>);
static EMPTY_NAMED_SHARD: LazyLock<Arc<NamedShard>> = LazyLock::new(|| Arc::new(NamedShard::default()));
static EMPTY_TYPED_SHARD: LazyLock<Arc<TypedShard>> = LazyLock::new(|| Arc::new(TypedShard::Empty));
type SlotLookup<'a> = (&'a str, u64, Option<TypeId>, RealmId, u64, (u64, u64, u64, bool));

struct TypedBucket {
  single: ArcSwapOption<TypedEntry>,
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
  lazy_coord: InitCoordinator,
  async_coord: AsyncInitCoordinator,
}
impl Default for ServiceRegistryInner {
  fn default() -> Self {
    let (id, seed, shard_locks) = (NEXT_REG_ID.fetch_add(1, Ordering::Relaxed), hash_seed(), std::array::from_fn(|_| CachePadded(Mutex::new(()))));
    let by_name = std::array::from_fn(|_| CachePadded(ArcSwap::new(Arc::clone(&EMPTY_NAMED_SHARD))));
    let by_type = std::array::from_fn(|_| CachePadded(TypedBucket { single: ArcSwapOption::empty(), map: ArcSwap::new(Arc::clone(&EMPTY_TYPED_SHARD)), ver: AtomicU64::new(0) }));
    let (watcher_count, watchers, contender_count, contenders) = (CachePadded(AtomicUsize::new(0)), RwLock::default(), AtomicUsize::new(0), Mutex::default());
    let (alias_count, reverse_aliases, lazy_coord, async_coord) = (CachePadded(AtomicUsize::new(0)), RwLock::default(), InitCoordinator::default(), AsyncInitCoordinator::default());
    Self { id, seed, shard_locks, by_name, by_type, watcher_count, watchers, contender_count, contenders, alias_count, reverse_aliases, lazy_coord, async_coord }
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
    if ctx.inner.is_root_fiber {
      if iso_id == 0 {
        return on_root_uniso(self.shard_idx(name_hash, RealmId::SHARED));
      }
      let tls_idx = svc_tls_idx(self.id, name_hash, iso_id);
      return SVC_TLS_CACHE
        .try_with(|c| {
          let sl = &c[tls_idx];
          (sl.iso_id.get() == iso_id && sl.reg_id.get() == self.id && sl.tid.get() == tid).then(|| {
            let sf = sl.shard_and_flags.get();
            on_hit(sl, (sf as usize) & (SVC_SHARDS - 1), sf)
          })?
        })
        .ok()
        .flatten();
    }
    let (fiber, (se, ve)) = (ctx.fiber(), ctx.inner.root.adm_epochs(name_hash));
    let (fid, ep_tag, tls_idx) = (fiber.id(), se ^ ve.rotate_left(32), svc_tls_idx(self.id, name_hash, iso_id));
    SVC_TLS_CACHE
      .try_with(|c| {
        let sl = &c[tls_idx];
        if sl.iso_id.get() == iso_id && sl.reg_id.get() == self.id && sl.tid.get() == tid && sl.adm_fiber_id.get() == fid && sl.adm_ep_tag.get() == ep_tag {
          let sf = sl.shard_and_flags.get();
          if (sf >> 31) == 0 || fiber.is_active_or_unloading() {
            return on_hit(sl, (sf as usize) & (SVC_SHARDS - 1), sf);
          }
        }
        None
      })
      .ok()
      .flatten()
  }
  #[inline(always)]
  fn fast_typed_slot<S: Service>(&self, ctx: &Context) -> Option<(usize, RealmId)> {
    self.tls_lookup::<S, _>(ctx, |sl, si, _| Some((si, sl.realm.get())), |si| Some((si, RealmId::SHARED)))
  }
  pub(super) fn has_binding_id(&self, name: &str, realm: RealmId, id: u64) -> bool {
    self.by_name[self.shard_idx(hash_str_const(name), realm)].load().get(name, realm).is_some_and(|c| c.load().as_deref().is_some_and(|e| e.binding.id == id))
  }
  pub(super) fn notify_service_change(&self, ctx: &Context, name: &str, realm: RealmId) {
    self.notify_service_change_with_deps(ctx, name, realm, None, Vec::new());
  }
  #[cold]
  #[inline(never)]
  fn checked_resolve_hashed<T: Any + Send + Sync + 'static, R>(&self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>, f: impl FnOnce(&AnyArc, &T) -> R) -> Result<R, CoreError> {
    self.resolve_slot_hashed(ctx, name, name_hash, typed, |val, chk| Self::check_and_apply(ctx, name, val, chk, f))
  }
  fn resolve_named_scoped<S: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, name_hash: u64) -> Result<Scoped<S>, CoreError> {
    self.checked_resolve_hashed::<S, _>(ctx, name, name_hash, None, |v, _| Self::to_scoped::<S>(ctx, name, v))?
  }
  #[cold]
  #[inline(never)]
  fn resolve_typed_slow<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, CoreError> {
    self.checked_resolve_hashed::<S, _>(ctx, S::NAME, const { hash_str_const(S::NAME) }, Some(TypeId::of::<S>()), |v, _| Self::to_scoped::<S>(ctx, S::NAME, v))?
  }
  pub(super) fn remove_contender(&self, fid: u64, keys: &[(Arc<str>, RealmId)]) {
    if self.contender_count.load(Ordering::Acquire) != 0 {
      let mut cs = lock(&self.contenders);
      keys.iter().for_each(|(n, r)| prune_realm_map(&mut cs, n, *r, Some(fid), Some(weak_alive)));
      self.contender_count.store(cs.len(), Ordering::Release);
    }
  }
  fn materialize_data(&self, ctx: &Context, binding: &Arc<ServiceBinding>, data: SlotData) -> Result<Option<AnyArc>, CoreError> {
    match data {
      SlotData::Eager(v) => Ok(Some(v)),
      SlotData::Lazy(lazy) => self.materialize_slot(binding, &lazy).map(Some),
      SlotData::Transient(transient) => transient.create().map(Some),
      SlotData::Scoped(scoped) => scoped.get_or_init(ctx).map(Some),
      SlotData::AsyncLazy(_) | SlotData::AsyncTransient(_) | SlotData::AsyncScoped(_) => Err(CoreError::AsyncResolutionRequired(binding.name.as_ref().to_owned())),
      SlotData::Alias { .. } => Ok(None),
    }
  }
  async fn materialize_data_async(&self, ctx: &Context, binding: &Arc<ServiceBinding>, data: SlotData) -> Result<Option<AnyArc>, CoreError> {
    match data {
      SlotData::Eager(v) => Ok(Some(v)),
      SlotData::Lazy(lazy) => self.materialize_slot(binding, &lazy).map(Some),
      SlotData::Transient(transient) => transient.create().map(Some),
      SlotData::Scoped(scoped) => scoped.get_or_init(ctx).map(Some),
      SlotData::AsyncLazy(lazy) => self.materialize_async_slot(binding, &lazy).await.map(Some),
      SlotData::AsyncTransient(transient) => transient.create().await.map(Some),
      SlotData::AsyncScoped(scoped) => scoped.get_or_init(ctx, &self.async_coord).await.map(Some),
      SlotData::Alias { .. } => Ok(None),
    }
  }
  pub(super) fn lookup_slot(&self, name: &str, realm: RealmId, check_ctx: &Context, strict: bool) -> Option<BindingChain> {
    self
      .resolve_named_slot(
        check_ctx,
        self.shard_idx(hash_str_const(name), realm),
        name,
        realm,
        true,
        |e| e.provider.is_ready() || (!strict && e.provider.is_ancestor_of(check_ctx.fiber())),
        |b, ch, val, chk, _, _| Ok(val.is_none_or(|v| chk.is_none_or(|c| c(v.as_ref(), check_ctx))).then(|| ch.unwrap_or_else(|| BindingChain::single(Arc::clone(b))))),
      )
      .ok()
      .flatten()
      .flatten()
  }
  fn remove_type_slot(&self, si: usize, tid: TypeId, realm: RealmId, bid: u64) -> Option<RemovedTypedSlot> {
    let slot = &self.by_type[si];
    let cur = slot.map.load();
    let cell = cur.get(&(tid, realm))?;
    if !cell.load().as_deref().is_some_and(|e| e.5 == bid) {
      return None;
    }
    let old_single = slot.single.load().as_deref().is_some_and(|e| e.0 == tid && e.1 == realm && e.5 == bid).then(|| slot.single.swap(None)).flatten();
    let old = cell.swap(None);
    slot.ver.fetch_add(1, Ordering::Release);
    Some((old, old_single))
  }
  fn remove_reverse_alias(&self, target: &str, target_realm: RealmId, bid: u64) {
    if self.alias_count.load(Ordering::Acquire) != 0 {
      let mut rev = write(&self.reverse_aliases);
      prune_realm_map(&mut rev, target, target_realm, Some(bid), None);
      self.alias_count.store(rev.len(), Ordering::Release);
    }
  }
  fn notify_service_change_with_deps(&self, ctx: &Context, name: &str, realm: RealmId, ef: Option<Fiber>, er: Vec<Fiber>) {
    let deps = self.collect_dependent_aliases(name, realm);
    self.notify_single_service_change(ctx, name, realm, ef, er);
    deps.iter().filter(|a| a.binding.ctx.fiber().is_ready()).for_each(|a| self.notify_single_service_change(&a.binding.ctx, &a.binding.name, a.binding.realm, None, Vec::new()));
  }
  pub(super) fn unregister_binding(&self, binding: &Arc<ServiceBinding>, notify: bool) -> (bool, bool) {
    self.unregister_binding_with_detach(binding, notify, None)
  }
  #[inline(always)]
  fn with_typed_entry<R>(&self, si: usize, tid: TypeId, realm: RealmId, f: impl FnOnce(&TypedEntry, u64) -> R) -> Option<R> {
    let slot = &self.by_type[si & (SVC_SHARDS - 1)];
    let ver = slot.ver.load(Ordering::Acquire);
    let sguard = slot.single.load();
    if let Some(e) = sguard.as_deref().filter(|e| e.0 == tid && e.1 == realm) {
      return Some(f(e, ver));
    }
    drop(sguard);
    let guard = slot.map.load();
    let cell = guard.get(&(tid, realm))?;
    let eguard = cell.load();
    eguard.as_deref().map(|e| f(e, ver))
  }
  #[inline(always)]
  fn lookup_typed_bucket<S: Service, R, F: FnOnce(&AnyArc, &S) -> R>(&self, ctx: &Context, si: usize, realm: RealmId, f: F) -> Result<R, F> {
    let mut f = Some(f);
    if let Some(Some(res)) = self.with_typed_entry(si, TypeId::of::<S>(), realm, |e, _| {
      (provider_visible_to(e.2, &e.6, ctx) && (!S::HAS_CHECK || e.4.is_none() || e.3.downcast_ref::<S>().is_some_and(|s| s.check(ctx))))
        .then(|| e.3.downcast_ref::<S>().and_then(|svc| f.take().map(|f| f(&e.3, svc))))
        .flatten()
    }) {
      return Ok(res);
    }
    Err(f.unwrap())
  }
  #[inline(always)]
  fn checked_resolve_typed<S: Service, R>(&self, ctx: &Context, mut f: impl FnOnce(&AnyArc, &S) -> R) -> Result<R, CoreError> {
    if let Some((si, realm)) = self.fast_typed_slot::<S>(ctx) {
      match self.lookup_typed_bucket::<S, R, _>(ctx, si, realm, f) {
        Ok(res) => return Ok(res),
        Err(orig) => f = orig,
      }
    }
    self.checked_resolve_hashed::<S, R>(ctx, S::NAME, const { hash_str_const(S::NAME) }, Some(TypeId::of::<S>()), f)
  }
  #[inline(always)]
  fn to_scoped<T: Any + Send + Sync + 'static>(ctx: &Context, name: &str, v: &AnyArc) -> Result<Scoped<T>, CoreError> {
    Arc::clone(v)
      .downcast::<T>()
      .map(|service| Scoped { service, use_site: ctx.clone(), caller: None })
      .map_err(|_| CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() })
  }
  #[inline(always)]
  fn try_resolve_typed_fast<S: Service>(&self, ctx: &Context) -> Option<Scoped<S>> {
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
      Some(Ok(service)) => Some(Scoped { service, use_site: ctx.clone(), caller: None }),
      Some(Err((si, realm))) => {
        self.lookup_typed_bucket::<S, _, _>(ctx, si, realm, |v, _| Arc::clone(v).downcast::<S>()).ok()?.ok().map(|service| Scoped { service, use_site: ctx.clone(), caller: None })
      }
      None => None,
    }
  }
  #[inline(always)]
  fn resolve_typed<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, CoreError> {
    if let Some(scoped) = self.try_resolve_typed_fast::<S>(ctx) {
      return Ok(scoped);
    }
    self.resolve_typed_slow::<S>(ctx)
  }
  async fn resolve_typed_async<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, CoreError> {
    if let Some(scoped) = self.try_resolve_typed_fast::<S>(ctx) {
      return Ok(scoped);
    }
    self.resolve_slot_hashed_async::<S>(ctx, S::NAME, const { hash_str_const(S::NAME) }, Some(TypeId::of::<S>())).await
  }
  async fn resolve_named_scoped_async<S: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, name_hash: u64) -> Result<Scoped<S>, CoreError> {
    self.resolve_slot_hashed_async::<S>(ctx, name, name_hash, None).await
  }
  fn checks_pass(checks: &HopChecks, val: &AnyArc, ctx: &Context) -> bool {
    checks.0[..checks.1].iter().all(|c| c.is_none_or(|f| f(val.as_ref(), ctx)))
  }
  pub(super) fn wake_contenders(&self, name: &str, realm: RealmId) {
    if self.contender_count.load(Ordering::Acquire) != 0 && self.by_name[self.shard_idx(hash_str_const(name), realm)].load().get(name, realm).is_none_or(|c| c.load().is_none()) {
      let fibers: Vec<Fiber> = {
        let mut cs = lock(&self.contenders);
        let rm = cs.remove(name, realm);
        self.contender_count.store(cs.len(), Ordering::Release);
        rm.into_iter().flat_map(FastMap::into_values).filter_map(|w| w.upgrade().map(|inner| Fiber { inner })).collect()
      };
      fibers.into_iter().for_each(|f| f.retry_contender());
    }
  }
  fn set_type_slot(&self, si: usize, tid: TypeId, realm: RealmId, entry: Arc<TypedEntry>) -> OldTypedSlot {
    let slot = &self.by_type[si];
    let cur = slot.map.load();
    if let Some(cell) = cur.get(&(tid, realm)) {
      let old = cell.swap(Some(Arc::clone(&entry)));
      let old_single = slot.single.swap(Some(entry));
      slot.ver.fetch_add(1, Ordering::Release);
      return (None, old, old_single);
    }
    let mut next = (**cur).clone();
    if next.len() >= 16 {
      next.retain_kv_mut(|_, c| c.load().is_some());
    }
    next.insert((tid, realm), Arc::new(ArcSwapOption::from(Some(Arc::clone(&entry)))));
    let old_map = slot.map.swap(Arc::new(next));
    let old_single = slot.single.swap(Some(entry));
    slot.ver.fetch_add(1, Ordering::Release);
    (Some(old_map), None, old_single)
  }
  fn write_slot(
    &self, shard_idx: usize, cur: &NamedShard, name: &Arc<str>, realm: RealmId, typed_key: Option<TypeId>, entry: Arc<SlotEntry>,
  ) -> (Option<Arc<NamedShard>>, Option<Arc<SlotEntry>>, Option<OldTypedSlot>) {
    let old_typed = typed_key.and_then(|tid| match &entry.data {
      SlotData::Eager(val) => Some(self.set_type_slot(shard_idx, tid, realm, Arc::new((tid, realm, entry.provider_is_root, Arc::clone(val), entry.check, entry.binding.id, entry.provider.clone())))),
      _ => None,
    });
    if let Some(cell) = cur.get(name, realm) {
      return (None, cell.swap(Some(entry)), old_typed);
    }
    let mut next = cur.clone();
    if next.len() >= 16 {
      next.retain(|c| c.load().is_some());
    }
    next.insert(Arc::clone(name), realm, Arc::new(ArcSwapOption::from(Some(entry))));
    (Some(self.by_name[shard_idx].swap(Arc::new(next))), None, old_typed)
  }
  fn remove_from_table(&self, binding: &ServiceBinding) -> bool {
    let si = self.shard_idx(binding.name_hash, binding.realm);
    let old = {
      let (_w, cur) = (lock(&self.shard_locks[si]), self.by_name[si].load());
      cur.get(&binding.name, binding.realm).and_then(|cell| {
        let e = cell.load_full().filter(|e| e.binding.id == binding.id)?;
        let ot = e.typed_key.and_then(|t| self.remove_type_slot(si, t, binding.realm, binding.id));
        let oe = cell.swap(None);
        Some((oe, ot))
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
  fn promote_lazy_slot(&self, binding: &Arc<ServiceBinding>, val: &AnyArc) {
    let si = self.shard_idx(binding.name_hash, binding.realm);
    let old = {
      let (_w, cur) = (lock(&self.shard_locks[si]), self.by_name[si].load());
      cur.get(&binding.name, binding.realm).and_then(|c| c.load_full()).filter(|e| e.binding.id == binding.id && matches!(e.data, SlotData::Lazy(_) | SlotData::AsyncLazy(_))).map(|e| {
        let old_val = {
          let mut bv = write(&binding.val);
          matches!(bv.0, SlotData::Lazy(_) | SlotData::AsyncLazy(_)).then(|| std::mem::replace(&mut bv.0, SlotData::Eager(Arc::clone(val))))
        };
        (old_val, self.write_slot(si, &cur, &binding.name, binding.realm, e.typed_key, Arc::new(SlotEntry { data: SlotData::Eager(Arc::clone(val)), ..(*e).clone() })))
      })
    };
    let promoted = old.is_some();
    drop(old);
    if promoted {
      let deps = self.collect_dependent_aliases(&binding.name, binding.realm);
      binding
        .ctx
        .fiber()
        .is_ready()
        .then(|| deps.iter().filter(|a| a.binding.ctx.fiber().is_ready()).for_each(|a| self.notify_single_service_change(&a.binding.ctx, &a.binding.name, a.binding.realm, None, Vec::new())));
    }
  }
  #[cold]
  fn materialize_slot(&self, binding: &Arc<ServiceBinding>, lazy: &LazySlot) -> Result<AnyArc, CoreError> {
    let val = lazy.get_or_init(&self.lazy_coord)?;
    self.promote_lazy_slot(binding, &val);
    Ok(val)
  }
  #[cold]
  async fn materialize_async_slot(&self, binding: &Arc<ServiceBinding>, lazy: &AsyncLazySlot) -> Result<AnyArc, CoreError> {
    let val = lazy.get_or_init(&self.async_coord).await?;
    self.promote_lazy_slot(binding, &val);
    Ok(val)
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
      let Some(cell) = guard.get(&cur.0, cur.2) else { return Err((cur.0, false)) };
      let e_guard = cell.load();
      let Some(e) = e_guard.as_deref() else { return Err((cur.0, false)) };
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
    let (mut visited, mut inters, mut ilen, mut checks, mut clen) =
      ([0u64; MAX_ALIAS_HOPS + 1], [const { None }; MAX_ALIAS_HOPS], 1usize, [None; MAX_ALIAS_HOPS + 1], usize::from(first_check.is_some()));
    (visited[0], inters[0], checks[0]) = (first_binding.id, Some(Arc::clone(first_binding)), first_check);
    match self.walk_alias_hops((Arc::clone(target), target_hash, target_realm), |hop, cn, e| {
      if !is_visible(e) {
        return Break(Err(None));
      } else if visited[..hop].contains(&e.binding.id) {
        return Break(Err(Some(vec![first_binding.name.as_ref().to_owned(), cn.to_owned()])));
      }
      visited[hop] = e.binding.id;
      e.check.map(|c| (checks[clen] = Some(c), clen += 1));
      if matches!(e.data, SlotData::Alias { .. }) {
        ((ilen < MAX_ALIAS_HOPS).then(|| (inters[ilen], ilen) = (Some(Arc::clone(&e.binding)), ilen + 1)), Continue(())).1
      } else {
        Break(Ok((BindingChain { terminal: Arc::clone(&e.binding), intermediates: inters.clone(), intermediate_len: ilen }, e.data.clone(), (checks, clen))))
      }
    }) {
      Ok(res) => res,
      Err((_, false)) => Err(None),
      Err((cur, true)) => Err(Some(vec![first_binding.name.as_ref().to_owned(), cur.as_ref().to_owned()])),
    }
  }
  #[inline]
  fn populate_tls_cache(&self, l: SlotLookup<'_>, tid: TypeId, shard_idx: usize, fast_weak: Option<(u64, Weak<dyn Any + Send + Sync>)>) {
    _ = SVC_TLS_CACHE.try_with(|c| {
      let sl = &c[svc_tls_idx(self.id, l.1, l.4)];
      sl.reg_id.set(self.id);
      sl.iso_id.set(l.4);
      sl.tid.set(tid);
      sl.realm.set(l.3);
      sl.adm_fiber_id.set(l.5.0);
      sl.adm_ep_tag.set(l.5.1 ^ l.5.2.rotate_left(32));
      let base = (shard_idx as u32) | ((l.5.3 as u32) << 31);
      let (flags, w) = fast_weak.map_or((base, None), |(ver, w)| (sl.shard_ver.set(ver), (base | SVC_TLS_FAST_WEAK, Some(w))).1);
      *sl.weak.borrow_mut() = w;
      sl.shard_and_flags.set(flags);
    });
  }
  #[inline]
  #[allow(clippy::too_many_arguments)]
  fn resolve_named_slot<R>(
    &self, ctx: &Context, shard_idx: usize, name: &str, realm: RealmId, allow_unmaterialized_lazy: bool, is_vis: impl Fn(&SlotEntry) -> bool,
    on_found: impl FnOnce(&Arc<ServiceBinding>, Option<BindingChain>, Option<&AnyArc>, Option<ValueCheckFn>, Option<TypeId>, Option<bool>) -> Result<R, CoreError>,
  ) -> Result<Option<R>, CoreError> {
    let (binding, data, check, typed_key) = {
      let guard = self.by_name[shard_idx].load();
      let Some(cell) = guard.get(name, realm) else { return Ok(None) };
      let e_guard = cell.load();
      let Some(e) = e_guard.as_deref().filter(|e| is_vis(e)) else { return Ok(None) };
      match &e.data {
        SlotData::Eager(val) => return on_found(&e.binding, None, Some(val), e.check, e.typed_key, None).map(Some),
        d if d.is_deferred() && allow_unmaterialized_lazy && e.check.is_none() => {
          return on_found(&e.binding, None, None, None, e.typed_key, Some(false)).map(Some);
        }
        _ => (Arc::clone(&e.binding), e.data.clone(), e.check, e.typed_key),
      }
    };
    match data {
      SlotData::Lazy(lazy) => on_found(&binding, None, Some(&self.materialize_slot(&binding, &lazy)?), check, typed_key, Some(false)).map(Some),
      SlotData::Transient(transient) => {
        let val = transient.create()?;
        on_found(&binding, None, Some(&val), check, typed_key, None).map(Some)
      }
      SlotData::Scoped(scoped) => {
        let val = scoped.get_or_init(ctx)?;
        on_found(&binding, None, Some(&val), check, typed_key, None).map(Some)
      }
      SlotData::AsyncLazy(_) | SlotData::AsyncTransient(_) | SlotData::AsyncScoped(_) => Err(CoreError::AsyncResolutionRequired(binding.name.as_ref().to_owned())),
      SlotData::Alias { target, target_hash, target_realm } => {
        let (chain, td, checks) = match self.resolve_alias_chain(&binding, check, &target, target_hash, target_realm, is_vis) {
          Ok(res) => res,
          Err(None) => return Ok(None),
          Err(Some(cycle)) => return Err(CoreError::CircularDependency { component: Some(ctx.fiber().name()), cycle }),
        };
        let target_b = Arc::clone(chain.terminal());
        if allow_unmaterialized_lazy && td.is_deferred() && checks.1 == 0 {
          return on_found(&target_b, Some(chain), None, None, typed_key, Some(true)).map(Some);
        }
        let Some(val) = self.materialize_data(ctx, &target_b, td)? else { return Ok(None) };
        if !Self::checks_pass(&checks, &val, ctx) {
          return Err(CoreError::NotProvided(name.to_owned()));
        }
        on_found(&target_b, Some(chain), Some(&val), None, typed_key, Some(true)).map(Some)
      }
      SlotData::Eager(val) => on_found(&binding, None, Some(&val), check, typed_key, None).map(Some),
    }
  }
  #[inline]
  fn with_slot_and_cache<R>(&self, ctx: &Context, l: SlotLookup<'_>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>) -> Result<Option<R>, CoreError> {
    let si = self.shard_idx(l.1, l.3);
    if let Some(tid) = l.2
      && let Some(hit) = self.with_typed_entry(si, tid, l.3, |e, ver| {
        if !provider_visible_to(e.2, &e.6, ctx) {
          return None;
        }
        let fast_weak = (e.2 && e.4.is_none() && self.by_type[si].ver.load(Ordering::Acquire) == ver).then(|| (ver, Arc::downgrade(&e.3)));
        self.populate_tls_cache(l, tid, si, fast_weak);
        Some((Arc::clone(&e.3), e.4))
      })
    {
      return match hit {
        Some((val, chk)) => f(&val, chk).map(Some),
        None => Ok(None),
      };
    }
    self.resolve_named_slot(
      ctx,
      si,
      l.0,
      l.3,
      false,
      |e| provider_visible_to(e.provider_is_root, &e.provider, ctx),
      |_, _, val, chk, typed_key, slow_alias| {
        if let Some(via_alias) = slow_alias
          && let Some(tid) = l.2.filter(|&t| typed_key == Some(t) && (!via_alias || self.by_type[si].map.load().get(&(t, l.3)).is_some_and(|c| c.load().is_some())))
        {
          self.populate_tls_cache(l, tid, si, None);
        }
        f(val.ok_or_else(|| CoreError::NotProvided(l.0.to_owned()))?, chk)
      },
    )
  }
  #[inline]
  fn resolve_slot_hashed<R>(&self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>) -> Result<R, CoreError> {
    let (iso_id, miss) = (ctx.inner.isolate_id, || CoreError::NotProvided(name.to_owned()));
    if ctx.inner.is_root_fiber {
      return self.with_slot_and_cache(ctx, (name, name_hash, typed, if iso_id == 0 { RealmId::SHARED } else { ctx.realm_id(name) }, iso_id, (0, 0, 0, false)), f)?.ok_or_else(miss);
    }
    let ((realm, iso_ver), (struct_ep, svc_ep)) = (ctx.realm_and_version(name), ctx.inner.root.adm_epochs(name_hash));
    let adm = resolve_admission(ctx, name, realm, iso_ver);
    let (af, opt) = adm.as_ref(ctx.fiber()).ok_or_else(|| CoreError::NotInjected(name.to_owned()))?;
    if af.is_some_and(|f_adm| !opt && !f_adm.is_active_or_unloading()) {
      return Err(CoreError::InactiveContext(name.to_owned()));
    }
    let mut f = Some(f);
    if let Some(res) =
      self.with_slot_and_cache(ctx, (name, name_hash, typed, realm, iso_id, adm.tls_cache_meta(ctx.fiber().id(), struct_ep, svc_ep)), |val, chk| f.take().ok_or_else(miss)?(val, chk))?
    {
      return Ok(res);
    }
    let bound = af.and_then(|af| read(&af.inner.data).dependencies.get(name, realm).map(|c| Arc::clone(c.terminal()))).ok_or_else(miss)?;
    let (slot, chk) = {
      let val = read(&bound.val);
      match &val.0 {
        SlotData::Eager(v) => return f.ok_or_else(miss)?(v, val.2),
        SlotData::Alias { .. } => return Err(miss()),
        other => (other.clone(), val.2),
      }
    };
    let Some(val) = self.materialize_data(ctx, &bound, slot)? else { return Err(miss()) };
    f.ok_or_else(miss)?(&val, chk)
  }
  async fn resolve_slot_hashed_async<T: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, name_hash: u64, typed: Option<TypeId>) -> Result<Scoped<T>, CoreError> {
    let (iso_id, miss) = (ctx.inner.isolate_id, || CoreError::NotProvided(name.to_owned()));
    let (realm, tls_meta, af_opt) = if ctx.inner.is_root_fiber {
      (if iso_id == 0 { RealmId::SHARED } else { ctx.realm_id(name) }, (0, 0, 0, false), None)
    } else {
      let ((realm, iso_ver), (struct_ep, svc_ep)) = (ctx.realm_and_version(name), ctx.inner.root.adm_epochs(name_hash));
      let adm = resolve_admission(ctx, name, realm, iso_ver);
      let (af, opt) = adm.as_ref(ctx.fiber()).ok_or_else(|| CoreError::NotInjected(name.to_owned()))?;
      if af.is_some_and(|f_adm| !opt && !f_adm.is_active_or_unloading()) {
        return Err(CoreError::InactiveContext(name.to_owned()));
      }
      (realm, adm.tls_cache_meta(ctx.fiber().id(), struct_ep, svc_ep), af.cloned())
    };
    let l: SlotLookup<'_> = (name, name_hash, typed, realm, iso_id, tls_meta);
    let si = self.shard_idx(name_hash, realm);
    if let Some(tid) = typed
      && let Some(hit) = self.with_typed_entry(si, tid, realm, |e, ver| {
        if !provider_visible_to(e.2, &e.6, ctx) {
          return None;
        }
        let fast_weak = (e.2 && e.4.is_none() && self.by_type[si].ver.load(Ordering::Acquire) == ver).then(|| (ver, Arc::downgrade(&e.3)));
        self.populate_tls_cache(l, tid, si, fast_weak);
        Some((Arc::clone(&e.3), e.4))
      })
      && let Some((val, chk)) = hit
    {
      return Self::check_and_apply::<T, _>(ctx, name, &val, chk, |v, _| Self::to_scoped::<T>(ctx, name, v))?;
    }
    let loaded = {
      let guard = self.by_name[si].load();
      guard.get(name, realm).and_then(|c| c.load_full()).filter(|e| provider_visible_to(e.provider_is_root, &e.provider, ctx)).map(|e| (Arc::clone(&e.binding), e.data.clone(), e.check, e.typed_key))
    };
    if let Some((binding, data, check, typed_key)) = loaded {
      let resolved: Option<(AnyArc, Option<ValueCheckFn>, Option<bool>)> = match data {
        SlotData::Alias { target, target_hash, target_realm } => {
          let (chain, td, checks) = match self.resolve_alias_chain(&binding, check, &target, target_hash, target_realm, |e| provider_visible_to(e.provider_is_root, &e.provider, ctx)) {
            Ok(res) => res,
            Err(None) => return Err(miss()),
            Err(Some(cycle)) => return Err(CoreError::CircularDependency { component: Some(ctx.fiber().name()), cycle }),
          };
          let target_b = Arc::clone(chain.terminal());
          let Some(val) = self.materialize_data_async(ctx, &target_b, td).await? else { return Err(miss()) };
          if !Self::checks_pass(&checks, &val, ctx) {
            return Err(miss());
          }
          Some((val, None, Some(true)))
        }
        SlotData::Lazy(lazy) => Some((self.materialize_slot(&binding, &lazy)?, check, Some(false))),
        SlotData::AsyncLazy(lazy) => Some((self.materialize_async_slot(&binding, &lazy).await?, check, Some(false))),
        other => self.materialize_data_async(ctx, &binding, other).await?.map(|v| (v, check, None)),
      };
      if let Some((val, chk, slow_alias)) = resolved {
        if let Some(via_alias) = slow_alias
          && let Some(tid) = typed.filter(|&t| typed_key == Some(t) && (!via_alias || self.by_type[si].map.load().get(&(t, realm)).is_some_and(|c| c.load().is_some())))
        {
          self.populate_tls_cache(l, tid, si, None);
        }
        return Self::check_and_apply::<T, _>(ctx, name, &val, chk, |v, _| Self::to_scoped::<T>(ctx, name, v))?;
      }
    }
    let bound = af_opt.and_then(|af| read(&af.inner.data).dependencies.get(name, realm).map(|c| Arc::clone(c.terminal()))).ok_or_else(miss)?;
    let (slot, chk) = {
      let val = read(&bound.val);
      match &val.0 {
        SlotData::Alias { .. } => return Err(miss()),
        other => (other.clone(), val.2),
      }
    };
    let Some(val) = self.materialize_data_async(ctx, &bound, slot).await? else { return Err(miss()) };
    Self::check_and_apply::<T, _>(ctx, name, &val, chk, |v, _| Self::to_scoped::<T>(ctx, name, v))?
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
      first_dep.into_iter().chain(rest_deps).for_each(|f| f.trigger_reevaluate());
    }
    (true, had_deps)
  }
}

macro_rules! impl_provide_factory {
  ($(($typed:ident, $named:ident, $variant:ident)),+ $(,)?) => {
    $(
      pub fn $typed<S: Service, F: Fn(&Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(&self, factory: F) -> Result<Disposable, CoreError> {
        self.provide_typed::<S>(SlotSource::$variant(Box::new(move |ctx| factory(ctx).map(|v| v as AnyArc))))
      }
      pub fn $named<T: Any + Send + Sync + 'static, F: Fn(&Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(
        &self, name: impl Into<String>, factory: F,
      ) -> Result<Disposable, CoreError> {
        self.provide_slot(Arc::from(name.into()), None, SlotSource::$variant(Box::new(move |ctx| factory(ctx).map(|v| v as AnyArc))), None, true)
      }
    )+
  };
  (async: $(($typed:ident, $named:ident, $variant:ident)),+ $(,)?) => {
    $(
      pub fn $typed<S: Service, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<S>, CoreError>> + Send + 'static>(&self, factory: F) -> Result<Disposable, CoreError> {
        self.provide_typed::<S>(SlotSource::$variant(Box::new(move |ctx| {
          let fut = factory(ctx);
          Box::pin(async move { fut.await.map(|v| v as AnyArc) })
        })))
      }
      pub fn $named<T: Any + Send + Sync + 'static, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<T>, CoreError>> + Send + 'static>(
        &self, name: impl Into<String>, factory: F,
      ) -> Result<Disposable, CoreError> {
        self.provide_slot(
          Arc::from(name.into()),
          None,
          SlotSource::$variant(Box::new(move |ctx| {
            let fut = factory(ctx);
            Box::pin(async move { fut.await.map(|v| v as AnyArc) })
          })),
          None,
          true,
        )
      }
    )+
  };
}

#[derive(Clone)]
pub struct ServiceProvider {
  fiber: Fiber,
}
impl_debug! { ServiceProvider: |s, f| f.debug_struct("ServiceProvider").field("fiber_id", &s.fiber.id()).field("state", &s.fiber.state()).finish(); }
impl ServiceProvider {
  pub fn id(&self) -> u64 {
    self.fiber.id()
  }
  pub fn state(&self) -> FiberState {
    self.fiber.state()
  }
  pub fn is_disposed(&self) -> bool {
    self.fiber.is_disposed()
  }
  pub fn is_root(&self) -> bool {
    self.fiber.is_root()
  }
  pub fn parent(&self) -> Option<ServiceProvider> {
    self.fiber.parent_fiber().map(|fiber| ServiceProvider { fiber })
  }
  pub async fn settle(&self) -> FiberSnapshot {
    self.fiber.settle().await
  }
}

impl RootHandle {
  pub fn service_provider(&self, name: &str) -> Option<Fiber> {
    self.ctx.service_provider_fiber(name)
  }
}

impl Context {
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
    self.inner.root.services.checked_resolve_hashed::<T, R>(self, name, hash_str_const(name), None, |_, v| f(v))
  }
  pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    self.provide_typed::<S>(SlotSource::Data(SlotData::Eager(service)))
  }
  pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.provide_slot(Arc::from(name.into()), None, SlotSource::Data(SlotData::Eager(value)), None, true)
  }
  impl_provide_factory!((provide_lazy, provide_named_lazy, Lazy), (provide_transient, provide_named_transient, Transient), (provide_scoped, provide_named_scoped, Scoped),);
  impl_provide_factory!(
    async:
    (provide_lazy_async, provide_named_lazy_async, AsyncLazy),
    (provide_transient_async, provide_named_transient_async, AsyncTransient),
    (provide_scoped_async, provide_named_scoped_async, AsyncScoped),
  );
  pub fn provide_alias<S: Service>(&self, target: impl AsRef<str>) -> Result<Disposable, CoreError> {
    self.provide_typed::<S>(SlotSource::Data(self.alias_data(target.as_ref())))
  }
  pub fn provide_named_alias(&self, alias: impl AsRef<str>, target: impl AsRef<str>) -> Result<Disposable, CoreError> {
    self.provide_slot(Arc::from(alias.as_ref()), None, SlotSource::Data(self.alias_data(target.as_ref())), None, true)
  }
  pub fn set_service<S: Service>(&self, value: Arc<S>) -> Result<(), CoreError> {
    self.set_inner(S::NAME, Some(TypeId::of::<S>()), &(value as AnyArc), S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn))
  }
  pub fn on_service<F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> {
    self.on_default::<ServiceEvent, _>(l)
  }
  pub fn service_provider(&self, name: &str) -> Option<ServiceProvider> {
    self.service_provider_fiber(name).map(|fiber| ServiceProvider { fiber })
  }
  fn service_provider_fiber(&self, name: &str) -> Option<Fiber> {
    let r = self.realm_id(name);
    self.inner.root.services.by_name[self.inner.root.services.shard_idx(hash_str_const(name), r)].load().get(name, r).and_then(|c| c.load_full()).map(|e| e.provider.clone())
  }
  fn provide_typed<S: Service>(&self, src: SlotSource) -> Result<Disposable, CoreError> {
    self.provide_slot(Arc::from(S::NAME), Some(TypeId::of::<S>()), src, S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn), true)
  }
  fn alias_data(&self, target: &str) -> SlotData {
    let target: Arc<str> = Arc::from(target);
    SlotData::Alias { target_hash: hash_str_const(&target), target_realm: self.realm_id(&target), target }
  }
  pub fn set_named<T: Any + Send + Sync + 'static>(&self, name: impl AsRef<str>, value: Arc<T>) -> Result<(), CoreError> {
    let (nr, val): (&str, AnyArc) = (name.as_ref(), value);
    match self.set_inner(nr, None, &val, None) {
      Err(CoreError::CannotSetWithoutProvide(_)) => match self.provide_slot(Arc::from(nr), None, SlotSource::Data(SlotData::Eager(Arc::clone(&val))), None, false) {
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
      let (_w, guard) = (lock(&inner.shard_locks[si]), inner.by_name[si].load());
      let Some(entry) = guard.get(name, realm).and_then(|c| c.load_full()) else { return Err(CoreError::CannotSetWithoutProvide(name.to_owned())) };
      let binding = &entry.binding;
      if binding.ctx.fiber().id() != self.fiber().id() {
        return Err(CoreError::CannotSetInMultipleFibers(name.to_owned()));
      } else if binding.ctx.generation() != self.generation() || self.fiber().assert_running_generation(self.generation()).is_err() {
        return Err(CoreError::InactiveContext(name.to_owned()));
      }
      let old_val = std::mem::replace(&mut *write(&binding.val), (SlotData::Eager(Arc::clone(value)), typed_key, check));
      let removed_old = (old_val.1 != typed_key).then(|| old_val.1.and_then(|t| inner.remove_type_slot(si, t, realm, binding.id))).flatten();
      let new_entry = Arc::new(SlotEntry { data: SlotData::Eager(Arc::clone(value)), typed_key, check, ..(*entry).clone() });
      (binding.id, old_val, removed_old, inner.write_slot(si, &guard, &binding.name, realm, typed_key, new_entry))
    };
    if let SlotData::Alias { target, target_realm, .. } = &old.1.0 {
      inner.remove_reverse_alias(target, *target_realm, old.0);
    }
    drop(old);
    self.fiber().is_ready().then(|| inner.notify_service_change(self, name, realm));
    Ok(())
  }
  fn provide_slot(&self, name: Arc<str>, typed_key: Option<TypeId>, src: SlotSource, check: Option<ValueCheckFn>, register_contender: bool) -> Result<Disposable, CoreError> {
    let (inner, realm, fiber) = (&self.inner.root.services, self.realm_id(&name), self.fiber());
    if let SlotSource::Data(SlotData::Alias { target, target_hash, target_realm }) = &src {
      inner.check_alias_cycle(&name, realm, target, *target_hash, *target_realm, Some(fiber.name()))?;
    }
    fiber.assert_running_generation(self.generation())?;
    let binding_id = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
    let data = match src {
      SlotSource::Data(d) => d,
      SlotSource::Lazy(factory) => SlotData::Lazy(Arc::new(LazySlot { value: OnceLock::new(), factory, binding_id, name: Arc::clone(&name), provider_ctx: self.clone() })),
      SlotSource::Transient(factory) => SlotData::Transient(Arc::new(TransientSlot { factory, binding_id, name: Arc::clone(&name), provider_ctx: self.clone() })),
      SlotSource::Scoped(factory) => SlotData::Scoped(Arc::new(ScopedSlot { factory, binding_id, name: Arc::clone(&name), provider_ctx: self.clone() })),
      SlotSource::AsyncLazy(factory) => SlotData::AsyncLazy(Arc::new(AsyncLazySlot { value: OnceLock::new(), factory, binding_id, name: Arc::clone(&name), provider_ctx: self.clone() })),
      SlotSource::AsyncTransient(factory) => SlotData::AsyncTransient(Arc::new(AsyncTransientSlot { factory, binding_id, name: Arc::clone(&name), provider_ctx: self.clone() })),
      SlotSource::AsyncScoped(factory) => SlotData::AsyncScoped(Arc::new(AsyncScopedSlot { factory, binding_id, name: Arc::clone(&name), provider_ctx: self.clone() })),
    };
    if !fiber.is_root() {
      let (rt, inject) = (read(&fiber.inner.data).runtime.clone(), fiber.inject());
      if rt.as_ref().is_some_and(|rt| !rt.provide.is_empty() && !rt.provide.iter().any(|p| p == name.as_ref())) {
        return Err(CoreError::custom(format!("component `{}` attempted to provide undeclared service `{name}`", fiber.name())));
      }
      if inject.has_required() {
        let mut provs: Vec<_> = read(&fiber.inner.data).provisions.values().map(|p| (p.name.as_ref().to_owned(), p.realm)).collect();
        rt.iter().for_each(|rt| provs.extend(declared_provisions(&fiber.ctx(), &rt.provide)));
        provs.push((name.as_ref().to_owned(), realm));
        self.inner.root.components.detect_cycle_for(fiber.id(), &fiber.name(), &fiber.ctx(), &inject, &provs)?;
      }
    }
    let name_hash = hash_str_const(&name);
    let (si, binding) = (
      inner.shard_idx(name_hash, realm),
      Arc::new(ServiceBinding {
        id: binding_id,
        name_hash,
        name: Arc::clone(&name),
        ctx: self.clone(),
        realm,
        val: RwLock::new((data.clone(), typed_key, check)),
        dependents: Mutex::new((false, SingleOrMap::Empty)),
        release_notify: Notify::new(),
      }),
    );
    let alias_info = match &data {
      SlotData::Alias { target, target_hash, target_realm } => Some((Arc::clone(target), *target_hash, *target_realm)),
      _ => None,
    };
    let slot_entry = Arc::new(SlotEntry { provider_is_root: fiber.is_root(), data, typed_key, check, binding: Arc::clone(&binding), provider: fiber.clone() });
    let (conflict, old_slot) = {
      let (_w, guard) = (lock(&inner.shard_locks[si]), inner.by_name[si].load());
      if let Some(ex) = guard.get(&name, realm).and_then(|c| c.load_full()) {
        let ex = &ex.binding;
        let registered = register_contender && !fiber.is_root() && ex.ctx.fiber().id() != fiber.id() && {
          let mut cs = lock(&inner.contenders);
          prune_realm_map(&mut cs, &name, realm, None, Some(weak_alive));
          cs.entry_or_default(Arc::clone(&name), realm).insert(fiber.id(), Arc::downgrade(&fiber.inner));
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
          let mut d = write(&fiber.inner.data);
          d.disposed || ((!d.contender_keys.iter().any(|(n, r)| *r == realm && n.as_ref() == name.as_ref())).then(|| d.contender_keys.push((Arc::clone(&name), realm))), false).1
        };
        disposed.then(|| inner.remove_contender(fiber.id(), &[(Arc::clone(&name), realm)]));
      }
      return Err(CoreError::AlreadyRegistered { service: name.as_ref().to_owned(), owner: owner_name });
    }
    let rollback = || (_ = inner.unregister_binding(&binding, false), inner.wake_contenders(&binding.name, binding.realm)).0;
    if let Some((target, target_hash, target_realm)) = alias_info {
      let mut rev = write(&inner.reverse_aliases);
      rev.entry_or_default(Arc::clone(&target), target_realm).insert(slot_entry.binding.id, slot_entry);
      inner.alias_count.store(rev.len(), Ordering::Release);
      drop(rev);
      if let Err(err) = inner.check_alias_cycle(&name, realm, &target, target_hash, target_realm, Some(fiber.name())) {
        return Err((rollback(), err).1);
      }
    }
    fiber
      .attach_provider(self, Arc::clone(inner), Arc::clone(&binding), EffectLabel::Shared(Arc::clone(&name)))
      .map(|disp| (fiber.is_ready().then(|| inner.notify_service_change(self, &name, realm)), disp).1)
      .inspect_err(|_| rollback())
  }
}

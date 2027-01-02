use crate::{
  component::ComponentRegistryInner,
  events::{EventBus, Scope},
  fiber::{Disposable, EffectOutput, Fiber, RuntimeTracker},
  reflect::{InterceptLink, NEXT_ISOLATE_VER, RealmId},
  service::{ScopeStore, Service, ServiceRegistryInner, ValueCheckFn, typed_check},
  utils::{AnyArc, CachePadded, CoreError, FastMap, SingleOrMap, hash_str_const},
};
use futures_util::future::BoxFuture;
use std::{
  any::Any,
  borrow::Cow,
  cell::RefCell,
  fmt,
  future::Future,
  marker::PhantomData,
  ops::Deref,
  sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
  },
};

static NEXT_AMBIENT_SEQ: AtomicU64 = AtomicU64::new(1);

tokio::task_local! {
  static AMBIENT_ASYNC_CTX: (u64, Context);
}

thread_local! {
  static AMBIENT_SYNC_CTX: RefCell<Vec<(u64, Context)>> = const { RefCell::new(Vec::new()) };
}

#[must_use]
pub struct ContextScopeGuard {
  seq: Option<u64>,
  _not_send: PhantomData<*const ()>,
}
impl Drop for ContextScopeGuard {
  fn drop(&mut self) {
    if let Some(seq) = self.seq.take() {
      _ = AMBIENT_SYNC_CTX.try_with(|s| {
        let mut stack = s.borrow_mut();
        if let Some(pos) = stack.iter().rposition(|(entry_seq, _)| *entry_seq == seq) {
          stack.remove(pos);
        }
      });
    }
  }
}

type SmallArcMap<K, V> = SingleOrMap<K, V, Arc<FastMap<K, V>>>;

static NEXT_RUNTIME_ID: AtomicU64 = AtomicU64::new(1);

const ADM_SVC_STRIPES: usize = 64;
pub(super) const LEASE_SHARDS: usize = 16;

static NEXT_LEASE_SHARD: AtomicUsize = AtomicUsize::new(0);

#[inline(always)]
pub(super) fn next_lease_shard() -> usize {
  NEXT_LEASE_SHARD.fetch_add(1, Ordering::Relaxed) & (LEASE_SHARDS - 1)
}

pub(super) struct RootState {
  runtime_id: u64,
  pub(super) root_generation: AtomicU64,
  pub(super) runtime: Arc<RuntimeTracker>,
  pub(super) services: Arc<ServiceRegistryInner>,
  pub(super) components: Arc<ComponentRegistryInner>,
  pub(super) events: Arc<EventBus>,
  adm_svc_epochs: [CachePadded<AtomicU64>; ADM_SVC_STRIPES],
  adm_struct_epoch: CachePadded<AtomicU64>,
}
impl Default for RootState {
  fn default() -> Self {
    let (runtime_id, runtime, services, components, events) = (NEXT_RUNTIME_ID.fetch_add(1, Ordering::Relaxed), Arc::default(), Arc::default(), Arc::default(), Arc::default());
    Self {
      runtime_id,
      root_generation: AtomicU64::new(1),
      runtime,
      services,
      components,
      events,
      adm_svc_epochs: std::array::from_fn(|_| CachePadded(AtomicU64::new(0))),
      adm_struct_epoch: CachePadded(AtomicU64::new(0)),
    }
  }
}
impl RootState {
  #[inline(always)]
  pub(super) fn adm_epochs(&self, h: u64) -> (u64, u64) {
    (self.adm_struct_epoch.load(Ordering::Acquire), self.adm_svc_epochs[(h as usize) & (ADM_SVC_STRIPES - 1)].load(Ordering::Acquire))
  }
  pub(super) fn bump_adm_service_hashed(&self, h: u64) {
    self.adm_svc_epochs[(h as usize) & (ADM_SVC_STRIPES - 1)].fetch_add(1, Ordering::Release);
  }
  pub(super) fn bump_adm_structural(&self) {
    self.adm_struct_epoch.fetch_add(1, Ordering::Release);
  }
}

#[derive(Clone)]
pub(super) struct ContextInner {
  pub(super) root: Arc<RootState>,
  pub(super) fiber: Fiber,
  pub(super) is_root_fiber: bool,
  pub(super) is_derived_root: bool,
  pub(super) is_root_admin: bool,
  pub(super) generation: u64,
  pub(super) scope: Scope,
  pub(super) scoped_instances: Option<Arc<ScopeStore>>,
  pub(super) scope_owned_disposables: bool,
  pub(super) isolate_id: u64,
  isolate_named: SmallArcMap<Cow<'static, str>, (RealmId, u64)>,
  intercepts: SmallArcMap<Cow<'static, str>, Arc<InterceptLink>>,
  meta: SmallArcMap<Cow<'static, str>, AnyArc>,
}
impl ContextInner {
  fn drop_root_admin(&mut self) {
    self.is_root_admin = false;
    if self.fiber.is_root() {
      self.fiber = Fiber::new_root(Arc::clone(&self.root), Some(&self.fiber));
      self.is_root_fiber = false;
      self.is_derived_root = true;
      self.generation = 1;
    }
  }
  fn push_isolate_entry(&mut self, name: Cow<'static, str>, realm: Option<RealmId>) {
    self.isolate_named.insert(name, (realm.unwrap_or_default(), self.isolate_id));
  }
  fn push_isolate(&mut self, name: Cow<'static, str>, realm: Option<RealmId>) {
    self.drop_root_admin();
    self.isolate_id = NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed);
    self.push_isolate_entry(name, realm);
  }
  fn push_intercept(&mut self, name: Cow<'static, str>, value: AnyArc) {
    let parent = self.intercepts.get(name.as_ref()).cloned();
    let depth = parent.as_ref().map_or(1, |p| p.depth + 1);
    self.intercepts.insert(name, Arc::new(InterceptLink { parent, value, depth }));
  }
}

#[derive(Clone)]
pub struct RootHandle {
  pub(super) ctx: Context,
}
impl_default_new!(RootHandle);
impl_debug! { RootHandle: |s, f| f.debug_struct("RootHandle").field("fiber_id", &s.ctx.inner.fiber.id()).finish(); }
impl Deref for RootHandle {
  type Target = Context;
  #[inline(always)]
  fn deref(&self) -> &Self::Target {
    &self.ctx
  }
}
impl RootHandle {
  pub fn new() -> Self {
    let root = Arc::new(RootState::default());
    let rf = Fiber::new_root(Arc::clone(&root), None);
    let weak_root = rf.downgrade();
    root.events.set_root_error_reporter(Box::new(move |scope, err| {
      if let Some(fiber) = weak_root.upgrade() {
        fiber.ctx().report_error_in_scope(scope, err);
        return true;
      }
      false
    }));
    Self { ctx: Context::root_with_fiber(root, rf, true) }
  }
  #[inline(always)]
  pub fn context(&self) -> &Context {
    &self.ctx
  }
  #[inline(always)]
  pub fn into_context(self) -> Context {
    self.ctx
  }
}

#[derive(Clone)]
pub struct Context {
  pub(super) inner: Arc<ContextInner>,
}
impl_default_new!(Context);
impl_debug! { Context: |s, f| f.debug_struct("Context").field("fiber_id", &s.inner.fiber.id()).field("generation", &s.inner.generation).finish(); }

impl Context {
  pub fn new() -> Self {
    RootHandle::new().into_context()
  }
  pub(super) fn root_with_fiber(root: Arc<RootState>, fiber: Fiber, is_root_admin: bool) -> Self {
    let (is_root, is_derived_root) = (fiber.is_root(), fiber.is_derived_root());
    let (generation, scope, scoped_instances, scope_owned_disposables, isolate_id, isolate_named, intercepts, meta) =
      (1, Scope::default(), None, false, 0, SmallArcMap::Empty, SmallArcMap::Empty, SmallArcMap::Empty);
    Self {
      inner: Arc::new(ContextInner {
        root,
        fiber,
        is_root_fiber: is_root,
        is_derived_root,
        is_root_admin,
        generation,
        scope,
        scoped_instances,
        scope_owned_disposables,
        isolate_id,
        isolate_named,
        intercepts,
        meta,
      }),
    }
  }
  pub fn fiber_context(&self, fiber: &Fiber) -> Option<Context> {
    (self.inner.is_root_admin && fiber.same_runtime(&self.inner.root)).then(|| fiber.ctx())
  }
  #[inline]
  pub(super) fn map_inner(&self, f: impl FnOnce(&mut ContextInner)) -> Self {
    let mut i = (*self.inner).clone();
    f(&mut i);
    Self { inner: Arc::new(i) }
  }
  pub fn run_in_scope<F: Future>(&self, fut: F) -> impl Future<Output = F::Output> + use<F> {
    let ctx = self.clone();
    async move {
      let mut fut = std::pin::pin!(fut);
      std::future::poll_fn(|cx| {
        let seq = NEXT_AMBIENT_SEQ.fetch_add(1, Ordering::Relaxed);
        AMBIENT_ASYNC_CTX.sync_scope((seq, ctx.clone()), || fut.as_mut().poll(cx))
      })
      .await
    }
  }
  pub fn enter_scope(&self) -> ContextScopeGuard {
    let seq = NEXT_AMBIENT_SEQ.fetch_add(1, Ordering::Relaxed);
    let active = AMBIENT_SYNC_CTX.try_with(|s| s.borrow_mut().push((seq, self.clone()))).is_ok();
    ContextScopeGuard { seq: active.then_some(seq), _not_send: PhantomData }
  }
  pub fn with_scope<R>(&self, f: impl FnOnce() -> R) -> R {
    let _guard = self.enter_scope();
    f()
  }
  #[must_use]
  pub fn try_current() -> Option<Context> {
    let async_cur = AMBIENT_ASYNC_CTX.try_with(|(seq, ctx)| (*seq, ctx.clone())).ok();
    let sync_cur = AMBIENT_SYNC_CTX.try_with(|s| s.borrow().last().cloned()).ok().flatten();
    match (async_cur, sync_cur) {
      (Some((a_seq, a_ctx)), Some((s_seq, s_ctx))) => Some(if s_seq > a_seq { s_ctx } else { a_ctx }),
      (Some((_, ctx)), None) | (None, Some((_, ctx))) => Some(ctx),
      (None, None) => None,
    }
  }
  pub fn current() -> Result<Context, CoreError> {
    Self::try_current().ok_or_else(|| CoreError::custom("no ambient Context active in current scope"))
  }
  #[inline]
  pub(super) fn set_child_fiber(&self, fiber: Fiber, generation: u64) -> Self {
    let s = &*self.inner;
    Self {
      inner: Arc::new(ContextInner {
        root: Arc::clone(&s.root),
        fiber,
        is_root_fiber: false,
        is_derived_root: false,
        is_root_admin: false,
        generation,
        scope: s.scope.clone(),
        scoped_instances: s.scoped_instances.clone(),
        scope_owned_disposables: false,
        isolate_id: s.isolate_id,
        isolate_named: s.isolate_named.clone(),
        intercepts: s.intercepts.clone(),
        meta: s.meta.clone(),
      }),
    }
  }
  #[inline]
  pub(super) fn scoped_exec_ctx_for(&self, caller: &Context, target_store: Arc<ScopeStore>) -> Context {
    self.map_inner(|i| {
      i.drop_root_admin();
      i.scope = caller.inner.scope.clone();
      i.scoped_instances = Some(target_store);
      i.scope_owned_disposables = true;
      i.meta = caller.inner.meta.clone();
    })
  }
  #[inline(always)]
  pub(super) fn realm_and_version(&self, name: &str) -> (RealmId, u64) {
    self.inner.isolate_named.get(name).copied().unwrap_or((RealmId::SHARED, 0))
  }
  #[inline(always)]
  pub fn realm_id(&self, name: &str) -> RealmId {
    self.realm_and_version(name).0
  }
  #[inline(always)]
  pub fn runtime_id(&self) -> u64 {
    self.inner.root.runtime_id
  }
  #[inline(always)]
  pub fn intercept_epoch<S: Service>(&self) -> (u64, u64) {
    if self.inner.is_root_fiber || self.inner.is_derived_root { (0, 0) } else { self.inner.root.adm_epochs(const { hash_str_const(S::NAME) }) }
  }
  #[inline(always)]
  pub fn fiber(&self) -> &Fiber {
    &self.inner.fiber
  }
  #[inline(always)]
  pub fn generation(&self) -> u64 {
    self.inner.generation
  }
  fn child_scope_with_tag(&self, tag: Option<Arc<str>>) -> Context {
    self.map_inner(|i| {
      i.drop_root_admin();
      i.scope = i.scope.child();
      let parent = i.scoped_instances.clone();
      i.scoped_instances = Some(ScopeStore::new_child(i.fiber.downgrade(), parent, tag));
      i.scope_owned_disposables = false;
    })
  }
  pub fn with_child_scope(&self) -> Context {
    self.child_scope_with_tag(None)
  }
  pub fn with_tagged_scope(&self, tag: impl Into<String>) -> Context {
    self.child_scope_with_tag(Some(Arc::from(tag.into())))
  }
  pub fn scope_tag(&self) -> Option<&str> {
    self.scoped_instances().and_then(ScopeStore::tag)
  }
  #[inline]
  pub(super) fn scoped_instances(&self) -> Option<&ScopeStore> {
    self.inner.scoped_instances.as_deref()
  }
  #[inline]
  pub(super) fn scoped_store_arc(&self) -> Option<&Arc<ScopeStore>> {
    self.inner.scoped_instances.as_ref()
  }
  #[inline(always)]
  pub(crate) fn has_scoped_seeds(&self) -> bool {
    self.inner.scoped_instances.as_deref().is_some_and(ScopeStore::has_seeds)
  }
  pub fn seed_scoped<S: Service>(&self, value: Arc<S>) -> Result<(), CoreError> {
    let store = self.scoped_instances().ok_or_else(|| CoreError::InactiveContext(S::NAME.to_owned()))?;
    store.seed(Arc::from(S::NAME), self.realm_id(S::NAME), value as AnyArc, S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn), &self.fiber().name())
  }
  pub fn seed_scoped_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<(), CoreError> {
    let name = name.into();
    let store = self.scoped_instances().ok_or_else(|| CoreError::InactiveContext(name.clone()))?;
    let realm = self.realm_id(&name);
    store.seed(Arc::from(name), realm, value as AnyArc, None, &self.fiber().name())
  }
  pub fn is_scope_disposed(&self) -> bool {
    self.scoped_instances().is_some_and(ScopeStore::is_disposed)
  }
  pub fn dispose_scope_sync(&self) -> Result<(), CoreError> {
    self.scoped_instances().map_or(Ok(()), ScopeStore::dispose_sync)
  }
  pub async fn dispose_scope(&self) -> Result<(), CoreError> {
    match self.scoped_instances() {
      Some(store) => store.dispose().await,
      None => Ok(()),
    }
  }
  #[inline(always)]
  pub(super) fn can_cache_derived_combined_lease(&self) -> bool {
    self.inner.meta.is_empty() && self.inner.intercepts.is_empty() && self.inner.scoped_instances.is_none()
  }
  #[inline(always)]
  pub(super) fn inner_ptr(&self) -> usize {
    Arc::as_ptr(&self.inner) as usize
  }
  pub fn ptr_eq(&self, other: &Context) -> bool {
    Arc::ptr_eq(&self.inner, &other.inner)
  }
  pub fn spawn(&self, fut: BoxFuture<'static, ()>) {
    self.inner.fiber.spawn(fut);
  }
  pub fn extend(&self) -> Context {
    self.map_inner(|_| {})
  }
  pub fn extend_with<T: Any + Send + Sync + 'static>(&self, key: impl AsRef<str>, value: T) -> Context {
    self.map_inner(|i| {
      i.meta.insert(Cow::Owned(key.as_ref().to_owned()), Arc::new(value));
    })
  }
  pub fn isolate<S: Service>(&self, realm: Option<RealmId>) -> Context {
    self.map_inner(|i| i.push_isolate(Cow::Borrowed(S::NAME), realm))
  }
  pub fn isolate_named(&self, name: impl Into<String>, realm: Option<RealmId>) -> Context {
    self.map_inner(|i| i.push_isolate(Cow::Owned(name.into()), realm))
  }
  pub fn intercept<S: Service>(&self, metadata: S::Metadata) -> Context {
    self.map_inner(|i| i.push_intercept(Cow::Borrowed(S::NAME), Arc::new(metadata)))
  }
  pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.fiber().effect_in_context(self, setup, label)
  }
  pub fn on_dispose<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(&self, f: F) -> Result<Disposable, CoreError> {
    self.fiber().effect_sync_dispose(self, f)
  }
  pub fn on_drain<F, Fut>(&self, f: F) -> Result<Disposable, CoreError>
  where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), CoreError>> + Send + 'static,
  {
    self.fiber().attach_drain_hook(self, crate::fiber::DisposerFn::Async(Box::new(move || Box::pin(f()))))
  }
  pub fn on_drain_sync<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(&self, f: F) -> Result<Disposable, CoreError> {
    self.fiber().attach_drain_hook(self, crate::fiber::DisposerFn::Sync(Box::new(f)))
  }
  pub async fn shutdown(&self) -> Result<(), CoreError> {
    self.fiber().shutdown().await
  }
  pub async fn shutdown_with_timeout(&self, drain_timeout: Option<std::time::Duration>) -> Result<(), CoreError> {
    self.fiber().shutdown_with_timeout(drain_timeout).await
  }
  pub fn meta<T: Any + Send + Sync + 'static>(&self, key: &str) -> Option<Arc<T>> {
    self.inner.meta.get(key).and_then(|v| Arc::clone(v).downcast::<T>().ok())
  }
  pub fn isolate_named_batch<I: IntoIterator<Item = (N, Option<RealmId>)>, N: Into<String>>(&self, entries: I) -> Context {
    let mut it = entries.into_iter().peekable();
    if it.peek().is_none() && !self.inner.is_root_admin && !self.inner.fiber.is_root() {
      return self.clone();
    }
    self.map_inner(|i| {
      i.drop_root_admin();
      if it.peek().is_some() {
        i.isolate_id = NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed);
        it.for_each(|(n, r)| i.push_isolate_entry(Cow::Owned(n.into()), r));
      }
    })
  }
  pub fn intercept_named_batch<I: IntoIterator<Item = (N, AnyArc)>, N: Into<String>>(&self, entries: I) -> Context {
    let mut it = entries.into_iter().peekable();
    if it.peek().is_none() { self.clone() } else { self.map_inner(|i| it.for_each(|(n, v)| i.push_intercept(Cow::Owned(n.into()), v))) }
  }
  pub async fn tick(&self) {
    if tokio::runtime::Handle::try_current().is_ok() {
      tokio::task::yield_now().await;
    }
  }
  pub async fn flush(&self) {
    self.inner.root.runtime.wait_idle().await;
  }
  #[inline(always)]
  pub(super) fn with_intercepts<M: Clone + Send + Sync + 'static, R>(&self, name: &str, leading: Option<M>, f: impl FnOnce(&[M]) -> R) -> R {
    let Some(head) = self.inner.intercepts.get(name) else { return f(leading.as_slice()) };
    if head.parent.is_none() {
      return match (leading, head.value.downcast_ref::<M>()) {
        (None, Some(m)) => f(std::slice::from_ref(m)),
        (Some(lead), Some(m)) => f(&[lead, m.clone()]),
        (lead, None) => f(lead.as_slice()),
      };
    }
    let (mut vals, mut cur) = (Vec::with_capacity(head.depth + usize::from(leading.is_some())), Some(head.as_ref()));
    while let Some(node) = cur {
      vals.extend(node.value.downcast_ref::<M>().cloned());
      cur = node.parent.as_deref();
    }
    vals.extend(leading);
    vals.reverse();
    f(&vals)
  }
}

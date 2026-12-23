//! Scoped `Context`, isolation realms, and intercept stacks.

use crate::component::{Component, ComponentRegistry, ComponentRegistryInner, Inject};
use crate::diagnostics::DependencyGraphSnapshot;
use crate::effect::{Disposable, EffectOutput, RuntimeObservers, RuntimeTracker};
use crate::error::{AccessError, AggregateError, CoreError};
use crate::events::{AsyncMode, EventBus, EventEmitter, EventKey, EventOptions, Scope, SyncMode};
use crate::fast_hash::FastHashMap;
use crate::fiber::{Fiber, FiberOptions, RuntimeObservation, UpdateNext};
use crate::plugin::{Plugin, PluginError, PluginFiber};
use crate::service::{Scoped, Service, ServiceRegistry, ServiceRegistryInner};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::any::Any;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

pub const DEFAULT_APPLY_TIMEOUT: Duration = Duration::from_millis(10_000);
pub const DEFAULT_DISPOSE_TIMEOUT: Duration = Duration::from_millis(10_000);

static NEXT_REALM_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_ISOLATE_VER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RealmId(u64);
impl_default_new!(RealmId);

impl RealmId {
  pub const SHARED: Self = Self(0);

  #[inline]
  pub fn new() -> Self {
    Self(NEXT_REALM_ID.fetch_add(1, Ordering::Relaxed))
  }

  #[inline]
  pub fn raw(self) -> u64 {
    self.0
  }

  #[inline]
  pub fn is_shared(self) -> bool {
    self.0 == 0
  }
}

pub(crate) struct TimeoutConfig {
  pub(crate) apply_timeout: Option<Duration>,
  pub(crate) dispose_timeout: Option<Duration>,
}

impl Default for TimeoutConfig {
  fn default() -> Self {
    Self { apply_timeout: Some(DEFAULT_APPLY_TIMEOUT), dispose_timeout: Some(DEFAULT_DISPOSE_TIMEOUT) }
  }
}

pub(crate) struct RootState {
  pub(crate) runtime: Arc<RuntimeTracker>,
  pub(crate) services: Arc<ServiceRegistryInner>,
  pub(crate) components: Arc<ComponentRegistryInner>,
  pub(crate) events: Arc<EventBus>,
  pub(crate) observers: Arc<RuntimeObservers>,
  pub(crate) timeouts: RwLock<TimeoutConfig>,
  pub(crate) root_fiber: OnceLock<Fiber>,
  pub(crate) admission_epoch: AtomicU64,
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) active_apply_tasks: Mutex<FastHashMap<tokio::task::Id, Fiber>>,
  #[cfg(target_arch = "wasm32")]
  pub(crate) active_apply_fibers: Mutex<Vec<Fiber>>,
}

#[derive(Clone)]
struct ContextInner {
  root: Arc<RootState>,
  fiber: Fiber,
  generation: u64,
  scope: Scope,
  isolate_named: Arc<FastHashMap<String, (RealmId, u64)>>,
  intercept: Arc<FastHashMap<String, Vec<Arc<dyn Any + Send + Sync>>>>,
  meta: Arc<FastHashMap<String, Arc<dyn Any + Send + Sync>>>,
}

#[derive(Clone)]
pub struct Context {
  inner: Arc<ContextInner>,
}
impl_default_new!(Context);

impl std::fmt::Debug for Context {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Context").field("fiber_id", &self.inner.fiber.id()).field("generation", &self.inner.generation).finish()
  }
}

impl Context {
  pub fn new() -> Self {
    let root = Arc::new(RootState {
      runtime: Arc::new(RuntimeTracker::new()),
      services: Arc::new(ServiceRegistryInner::new()),
      components: Arc::new(ComponentRegistryInner::new()),
      events: Arc::new(EventBus::new()),
      observers: Arc::new(RuntimeObservers::new()),
      timeouts: RwLock::new(TimeoutConfig::default()),
      root_fiber: OnceLock::new(),
      admission_epoch: AtomicU64::new(0),
      #[cfg(not(target_arch = "wasm32"))]
      active_apply_tasks: Mutex::new(FastHashMap::default()),
      #[cfg(target_arch = "wasm32")]
      active_apply_fibers: Mutex::new(Vec::new()),
    });
    let rf = Fiber::new_root(Arc::clone(&root));
    let _ = root.root_fiber.set(rf.clone());
    Self::root_with_fiber(root, rf)
  }

  pub(crate) fn root_with_fiber(root: Arc<RootState>, fiber: Fiber) -> Self {
    Self {
      inner: Arc::new(ContextInner {
        root,
        fiber,
        generation: 1,
        scope: Scope::root(),
        isolate_named: Arc::new(FastHashMap::default()),
        intercept: Arc::new(FastHashMap::default()),
        meta: Arc::new(FastHashMap::default()),
      }),
    }
  }

  fn map_inner(&self, f: impl FnOnce(&mut ContextInner)) -> Self {
    let mut i = (*self.inner).clone();
    f(&mut i);
    Self { inner: Arc::new(i) }
  }

  pub(crate) fn child_for_fiber(&self, fiber: Fiber, generation: u64) -> Self {
    self.map_inner(|i| {
      i.fiber = fiber;
      i.generation = generation;
    })
  }

  #[inline]
  pub(crate) fn root_state_arc(&self) -> Arc<RootState> {
    Arc::clone(&self.inner.root)
  }

  #[inline]
  pub(crate) fn same_root(&self, other: &Context) -> bool {
    Arc::ptr_eq(&self.inner.root, &other.inner.root)
  }

  #[inline]
  pub(crate) fn scope_ref(&self) -> &Scope {
    &self.inner.scope
  }

  #[inline]
  pub(crate) fn isolated_realm(&self, name: &str) -> Option<RealmId> {
    if self.inner.isolate_named.is_empty() { None } else { self.inner.isolate_named.get(name).map(|(r, _)| *r) }
  }

  #[inline]
  pub(crate) fn realm_id(&self, name: &str) -> RealmId {
    self.isolated_realm(name).unwrap_or(RealmId::SHARED)
  }

  pub(crate) fn collect_intercepts_with_leading<M: Clone + Send + Sync + 'static>(&self, name: &str, leading: Option<M>) -> Vec<M> {
    let mut out: Vec<M> = leading.into_iter().collect();
    if let Some(stack) = self.inner.intercept.get(name) {
      out.extend(stack.iter().filter_map(|item| item.downcast_ref::<M>().cloned()));
    }
    out
  }

  #[inline]
  pub fn def_site(&self) -> Context {
    self.clone()
  }

  pub fn root(&self) -> Context {
    Self::root_with_fiber(Arc::clone(&self.inner.root), self.inner.root.root_fiber.get().expect("root fiber").clone())
  }

  #[inline]
  pub fn fiber(&self) -> &Fiber {
    &self.inner.fiber
  }

  #[inline]
  pub fn generation(&self) -> u64 {
    self.inner.generation
  }

  #[inline]
  pub fn scope(&self) -> Scope {
    self.inner.scope.clone()
  }

  pub fn with_child_scope(&self) -> Context {
    self.map_inner(|i| i.scope = i.scope.child())
  }

  pub fn services(&self) -> ServiceRegistry {
    ServiceRegistry::new(self.clone(), Arc::clone(&self.inner.root.services))
  }

  pub fn components(&self) -> ComponentRegistry {
    ComponentRegistry::new(self.clone(), Arc::clone(&self.inner.root.components))
  }

  pub fn dependency_graph(&self) -> DependencyGraphSnapshot {
    self.components().dependency_graph()
  }

  /// Subscribes to push-based runtime lifecycle observations (fiber admission, state transitions, and removal).
  ///
  /// Callbacks are always invoked outside internal runtime locks. Disposing the returned [`Disposable`]
  /// (or disposing the owning fiber) unregisters the observer in O(1).
  pub fn observe_runtime<F: Fn(&RuntimeObservation) + Send + Sync + 'static>(&self, observer: F) -> Result<Disposable, CoreError> {
    let owner = self.use_site();
    let observers = Arc::clone(&self.inner.root.observers);
    let cb: Arc<dyn Fn(&RuntimeObservation) + Send + Sync> = Arc::new(observer);
    owner.fiber().effect_in_context(
      &owner,
      move || {
        let key = observers.insert(cb);
        let obs_d = Arc::clone(&observers);
        Ok(EffectOutput::sync(move || {
          obs_d.remove(key);
          Ok(())
        }))
      },
      Some("observe_runtime"),
    )
  }

  /// Reads the current fiber's committed configuration downcast to `T`.
  #[inline]
  pub fn config<T: Any + Send + Sync + 'static>(&self) -> Option<Arc<T>> {
    self.fiber().config_as::<T>()
  }

  /// Registers a typed async update hook on this context's fiber without manual downcasting or `Box::pin`.
  pub fn on_update<T, F, Fut>(&self, listener: F) -> Result<Disposable, CoreError>
  where
    T: Any + Send + Sync + 'static,
    F: Fn(Arc<T>, UpdateNext<T>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), CoreError>> + Send + 'static,
  {
    self.fiber().on_update_typed::<T, F, Fut>(listener)
  }

  /// Registers a typed synchronous update hook on this context's fiber.
  pub fn on_update_sync<T, F>(&self, listener: F) -> Result<Disposable, CoreError>
  where
    T: Any + Send + Sync + 'static,
    F: Fn(Arc<T>) -> Result<Option<T>, CoreError> + Send + Sync + 'static,
  {
    self.fiber().on_update_typed_sync::<T, F>(listener)
  }

  pub fn events(&self) -> EventEmitter {
    EventEmitter::new(self.clone(), Arc::clone(&self.inner.root.events))
  }

  #[inline]
  pub fn ptr_eq(&self, other: &Context) -> bool {
    Arc::ptr_eq(&self.inner, &other.inner)
  }

  pub fn spawn(&self, fut: BoxFuture<'static, ()>) {
    self.inner.root.runtime.spawn(fut);
  }

  pub async fn tick(&self) {
    self.inner.root.runtime.tick().await;
  }

  pub async fn flush(&self) {
    self.inner.root.runtime.flush().await;
  }

  pub fn extend(&self) -> Context {
    self.map_inner(|_| {})
  }

  #[inline]
  pub fn use_site(&self) -> Context {
    self.clone()
  }

  pub fn extend_with<T: Any + Send + Sync + 'static>(&self, key: impl Into<String>, value: T) -> Context {
    self.map_inner(|i| {
      let mut m = (*i.meta).clone();
      m.insert(key.into(), Arc::new(value));
      i.meta = Arc::new(m);
    })
  }

  pub fn isolate<S: Service>(&self, realm: Option<RealmId>) -> Context {
    self.isolate_named(S::NAME, realm)
  }

  pub fn isolate_named(&self, name: impl Into<String>, realm: Option<RealmId>) -> Context {
    self.isolate_named_batch([(name.into(), realm)])
  }

  pub fn isolate_named_batch<I: IntoIterator<Item = (N, Option<RealmId>)>, N: Into<String>>(&self, entries: I) -> Context {
    let mut it = entries.into_iter().peekable();
    if it.peek().is_none() {
      return self.clone();
    }
    self.map_inner(|i| {
      let mut m = (*i.isolate_named).clone();
      for (n, r) in it {
        m.insert(n.into(), (r.unwrap_or_default(), NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed)));
      }
      i.isolate_named = Arc::new(m);
    })
  }

  #[inline]
  pub(crate) fn isolate_version(&self, name: &str) -> u64 {
    if self.inner.isolate_named.is_empty() { 0 } else { self.inner.isolate_named.get(name).map_or(0, |(_, v)| *v) }
  }

  #[inline]
  pub fn realm_of(&self, name: &str) -> Option<RealmId> {
    Some(self.realm_id(name))
  }

  pub fn intercept<S: Service>(&self, metadata: S::Metadata) -> Context {
    self.intercept_named(S::NAME, metadata)
  }

  pub fn intercept_named<M: Any + Send + Sync + 'static>(&self, name: impl Into<String>, metadata: M) -> Context {
    self.intercept_named_batch([(name.into(), Arc::new(metadata) as Arc<dyn Any + Send + Sync>)])
  }

  pub fn intercept_named_batch<I: IntoIterator<Item = (N, Arc<dyn Any + Send + Sync>)>, N: Into<String>>(&self, entries: I) -> Context {
    let mut it = entries.into_iter().peekable();
    if it.peek().is_none() {
      return self.clone();
    }
    self.map_inner(|i| {
      let mut m = (*i.intercept).clone();
      for (n, v) in it {
        m.entry(n.into()).or_default().push(v);
      }
      i.intercept = Arc::new(m);
    })
  }

  #[inline]
  pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
    self.inner.root.services.service_for::<S>(self)
  }

  #[inline]
  pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> {
    self.inner.root.services.get_for::<S>(self)
  }

  pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    self.services().provide(service)
  }

  pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.services().provide_named(name, value)
  }

  pub fn set_service<S: Service>(&self, service: Arc<S>) -> Result<(), AccessError> {
    self.services().set(service)
  }

  pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError> {
    self.components().use_component(component)
  }

  pub fn use_component_with(&self, component: Component, config: Arc<dyn Any + Send + Sync>, options: FiberOptions) -> Result<Fiber, CoreError> {
    self.components().use_component_with(component, config, options)
  }

  pub fn use_plugin<P: Plugin>(&self, plugin: P, config: P::Config, options: FiberOptions) -> Result<PluginFiber<P>, PluginError<P::PrepareError>> {
    crate::plugin::admit_plugin(self, plugin, config, options)
  }

  pub fn use_plugin_default<P: Plugin>(&self, plugin: P, config: P::Config) -> Result<PluginFiber<P>, PluginError<P::PrepareError>> {
    self.use_plugin(plugin, config, FiberOptions::default())
  }

  pub fn inject<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(&self, deps: impl Into<Inject>, cb: F) -> Result<Fiber, CoreError> {
    self.components().inject(deps, cb)
  }

  pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    let o = self.use_site();
    o.fiber().effect_in_context(&o, setup, label)
  }

  pub fn service_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<T>, AccessError> {
    self.services().service_named::<T>(name)
  }

  pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
    self.services().get_named::<T>(name)
  }

  pub fn meta<T: Any + Send + Sync + 'static>(&self, key: &str) -> Option<Arc<T>> {
    self.inner.meta.get(key).and_then(|v| Arc::clone(v).downcast::<T>().ok())
  }

  pub fn on<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError> {
    self.events().on::<E, F>(listener, options)
  }

  pub fn once<E: EventKey<Mode = SyncMode>, F: Fn(&E::Payload) -> Result<E::Output, CoreError> + Send + Sync + 'static>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError> {
    self.events().once::<E, F>(listener, options)
  }

  pub fn on_async<E, F, Fut>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError>
  where
    E: EventKey<Mode = AsyncMode>,
    F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static,
  {
    self.events().on_async::<E, F, Fut>(listener, options)
  }

  pub fn once_async<E, F, Fut>(&self, listener: F, options: EventOptions) -> Result<Disposable, CoreError>
  where
    E: EventKey<Mode = AsyncMode>,
    F: Fn(Arc<E::Payload>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static,
  {
    self.events().once_async::<E, F, Fut>(listener, options)
  }

  #[inline]
  pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError> {
    self.inner.root.events.emit_sync::<E>(self.scope_ref(), payload)
  }

  #[inline]
  pub fn emit_with<E: EventKey<Mode = SyncMode>>(&self, source: &Context, payload: &E::Payload) -> Result<(), CoreError> {
    if !self.same_root(source) {
      return Err(CoreError::custom("cannot emit event with source context from a different root"));
    }
    self.inner.root.events.emit_sync::<E>(source.scope_ref(), payload).map_err(CoreError::from)
  }

  pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    self.inner.root.events.emit_async::<E>(self.scope_ref(), payload).await
  }

  pub async fn emit_parallel<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError> {
    self.inner.root.events.emit_parallel::<E>(self.scope_ref(), payload).await
  }

  pub async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R: Send + Sync + 'static>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError> {
    self.inner.root.events.bail_async::<E, R>(self.scope_ref(), payload).await
  }

  #[inline]
  pub fn has_hooks_of<E: EventKey>(&self) -> bool {
    self.inner.root.events.listener_count_of::<E>() > 0
  }

  #[inline]
  pub fn listener_count_of<E: EventKey>(&self) -> usize {
    self.inner.root.events.listener_count_of::<E>()
  }
}

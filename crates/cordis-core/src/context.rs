use crate::component::ComponentRegistryInner;
use crate::events::{EventBus, Scope};
use crate::fiber::{Disposable, EffectOutput, Fiber, FiberInner, RuntimeTracker};
use crate::reflect::{InterceptLink, IsolateMap, NEXT_ISOLATE_VER, RealmId};
use crate::service::{Service, ServiceRegistryInner};
use crate::utils::{AnyArc, CoreError};
use futures_util::future::BoxFuture;
use std::any::Any;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};

#[derive(Default)]
pub(super) struct RootState {
  pub(super) runtime: Arc<RuntimeTracker>,
  pub(super) services: Arc<ServiceRegistryInner>,
  pub(super) components: Arc<ComponentRegistryInner>,
  pub(super) events: Arc<EventBus>,
  pub(super) adm_epoch: AtomicU64,
  root_fiber: OnceLock<Weak<FiberInner>>,
}
fns! { impl RootState { #[inline] pub(super) fn bump_adm_epoch(&self) { self.adm_epoch.fetch_add(1, Ordering::Release); } } }

#[derive(Clone)]
pub(super) struct ContextInner {
  pub(super) root: Arc<RootState>,
  root_fiber: Fiber,
  pub(super) fiber: Fiber,
  pub(super) generation: u64,
  pub(super) scope: Scope,
  isolate_named: Option<Arc<IsolateMap>>,
  intercept: Option<Arc<InterceptLink>>,
  meta: Option<Arc<HashMap<Arc<str>, AnyArc>>>,
}

#[derive(Clone)]
pub struct Context {
  pub(super) inner: Arc<ContextInner>,
}
impl_default_new!(Context);
impl_debug! { Context: |s, f| f.debug_struct("Context").field("fiber_id", &s.inner.fiber.id()).field("generation", &s.inner.generation).finish(); }

impl Context {
  fns! {
    pub fn new() -> Self {
      let root = Arc::new(RootState::default());
      let rf = Fiber::new_root(Arc::clone(&root));
      let _ = root.root_fiber.set(Arc::downgrade(&rf.inner));
      Self::root_with_fiber(root, rf)
    }
    pub(super) fn root_with_fiber(root: Arc<RootState>, fiber: Fiber) -> Self { Self { inner: Arc::new(ContextInner { root, root_fiber: fiber.clone(), fiber, generation: 1, scope: Scope::root(), isolate_named: None, intercept: None, meta: None }) } }
    pub(super) fn map_inner(&self, f: impl FnOnce(&mut ContextInner)) -> Self { let mut i = (*self.inner).clone(); f(&mut i); Self { inner: Arc::new(i) } }
    fn isolate_cow(&self, name: Cow<'static, str>, realm: Option<RealmId>) -> Context { self.map_inner(|i| _ = Arc::make_mut(i.isolate_named.get_or_insert_with(|| Arc::new(HashMap::new()))).insert(name, (realm.unwrap_or_default(), NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed)))) }
    fn intercept_cow(&self, name: Cow<'static, str>, value: AnyArc) -> Context { self.map_inner(|i| i.intercept = Some(Arc::new(InterceptLink { parent: i.intercept.take(), name, value }))) }
    #[inline] pub(super) fn realm_and_version(&self, name: &str) -> (RealmId, u64) { self.inner.isolate_named.as_ref().and_then(|m| m.get(name).copied()).unwrap_or((RealmId::SHARED, 0)) }
    #[inline] pub(super) fn realm_id(&self, name: &str) -> RealmId { self.realm_and_version(name).0 }
    pub fn root(&self) -> Context { let rf = self.inner.root.root_fiber.get().and_then(Weak::upgrade).map_or_else(|| self.inner.root_fiber.clone(), |inner| Fiber { inner }); Self::root_with_fiber(Arc::clone(&self.inner.root), rf) }
    #[inline] pub fn fiber(&self) -> &Fiber { &self.inner.fiber }
    #[inline] pub fn generation(&self) -> u64 { self.inner.generation }
    pub fn with_child_scope(&self) -> Context { self.map_inner(|i| i.scope = i.scope.child()) }
    // Phase 2 compatibility shims retained for downstream workspace crates.
    #[doc(hidden)] #[inline] pub fn events(&self) -> &Self { self }
    #[doc(hidden)] #[inline] pub fn services(&self) -> &Self { self }
    #[doc(hidden)] #[inline] pub fn components(&self) -> &Self { self }
    #[doc(hidden)] #[inline] pub fn use_site(&self) -> Context { self.clone() }
    #[inline] pub fn realm_of(&self, name: &str) -> Option<RealmId> { Some(self.realm_id(name)) }
    #[inline] pub fn ptr_eq(&self, other: &Context) -> bool { Arc::ptr_eq(&self.inner, &other.inner) }
    pub fn spawn(&self, fut: BoxFuture<'static, ()>) { self.inner.fiber.spawn(fut); }
    pub fn extend(&self) -> Context { self.map_inner(|_| {}) }
    pub fn extend_with<T: Any + Send + Sync + 'static>(&self, key: impl Into<String>, value: T) -> Context { self.map_inner(|i| _ = Arc::make_mut(i.meta.get_or_insert_with(|| Arc::new(HashMap::new()))).insert(Arc::from(key.into()), Arc::new(value))) }
    pub fn isolate<S: Service>(&self, realm: Option<RealmId>) -> Context { self.isolate_cow(Cow::Borrowed(S::NAME), realm) }
    pub fn isolate_named(&self, name: impl Into<String>, realm: Option<RealmId>) -> Context { self.isolate_cow(Cow::Owned(name.into()), realm) }
    pub fn intercept<S: Service>(&self, metadata: S::Metadata) -> Context { self.intercept_cow(Cow::Borrowed(S::NAME), Arc::new(metadata)) }
    pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> { self.fiber().effect_in_context(self, setup, label) }
    pub fn on_dispose<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(&self, f: F) -> Result<Disposable, CoreError> { self.effect(|| Ok(EffectOutput::sync(f)), Some("dispose")) }
    pub fn meta<T: Any + Send + Sync + 'static>(&self, key: &str) -> Option<Arc<T>> { self.inner.meta.as_ref()?.get(key).and_then(|v| Arc::clone(v).downcast::<T>().ok()) }
    pub async fn tick(&self) { self.inner.root.runtime.tick().await; }
    pub async fn flush(&self) { self.inner.root.runtime.wait_until(&self.inner.root.runtime.idle, || self.inner.root.runtime.active.load(Ordering::Acquire) == 0).await; }
    pub(super) fn collect_intercepts<M: Clone + Send + Sync + 'static>(&self, name: &str, leading: Option<M>) -> Vec<M> {
      let (mut rev, mut cur) = (Vec::new(), self.inner.intercept.as_deref());
      while let Some(node) = cur {
        if node.name.as_ref() == name && let Some(m) = node.value.downcast_ref::<M>() { rev.push(m.clone()); }
        cur = node.parent.as_deref();
      }
      leading.into_iter().chain(rev.into_iter().rev()).collect()
    }
    pub fn isolate_named_batch<I: IntoIterator<Item = (N, Option<RealmId>)>, N: Into<String>>(&self, entries: I) -> Context {
      let mut it = entries.into_iter().peekable();
      if it.peek().is_none() { return self.clone(); }
      self.map_inner(|i| { let m = Arc::make_mut(i.isolate_named.get_or_insert_with(|| Arc::new(HashMap::new()))); it.for_each(|(n, r)| _ = m.insert(Cow::Owned(n.into()), (r.unwrap_or_default(), NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed)))); })
    }
    pub fn intercept_named_batch<I: IntoIterator<Item = (N, AnyArc)>, N: Into<String>>(&self, entries: I) -> Context {
      let mut it = entries.into_iter().peekable();
      if it.peek().is_none() { return self.clone(); }
      self.map_inner(|i| it.for_each(|(n, value)| i.intercept = Some(Arc::new(InterceptLink { parent: i.intercept.take(), name: Cow::Owned(n.into()), value }))))
    }
  }
}

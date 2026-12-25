use crate::{
  component::ComponentRegistryInner,
  events::{EventBus, Scope},
  fiber::{Disposable, EffectOutput, Fiber, FiberInner, RuntimeTracker},
  reflect::{InterceptLink, IsolateMap, NEXT_ISOLATE_VER, RealmId},
  service::{Service, ServiceRegistryInner},
  utils::{AnyArc, CachePadded, CoreError, EffectLabel, SingleOrMap, hash_str_const},
};
use futures_util::future::BoxFuture;
use std::{
  any::Any,
  borrow::Cow,
  fmt,
  sync::{
    Arc, OnceLock, Weak,
    atomic::{AtomicU64, Ordering},
  },
};

const ADM_EPOCH_STRIPES: usize = 64;

pub(super) struct RootState {
  pub(super) runtime: Arc<RuntimeTracker>,
  pub(super) services: Arc<ServiceRegistryInner>,
  pub(super) components: Arc<ComponentRegistryInner>,
  pub(super) events: Arc<EventBus>,
  adm_stripes: [CachePadded<AtomicU64>; ADM_EPOCH_STRIPES],
  adm_struct_epoch: CachePadded<AtomicU64>,
  root_fiber: OnceLock<Weak<FiberInner>>,
}
impl Default for RootState {
  fn default() -> Self {
    Self {
      runtime: Arc::default(),
      services: Arc::default(),
      components: Arc::default(),
      events: Arc::default(),
      adm_stripes: std::array::from_fn(|_| CachePadded(AtomicU64::new(0))),
      adm_struct_epoch: CachePadded(AtomicU64::new(0)),
      root_fiber: OnceLock::new(),
    }
  }
}
impl RootState {
  #[inline]
  const fn adm_stripe_idx_hashed(name_hash: u64) -> usize {
    ((name_hash ^ (name_hash >> 32)) as usize) & (ADM_EPOCH_STRIPES - 1)
  }
  #[inline]
  pub(super) fn adm_epochs(&self, name_hash: u64) -> (u64, u64) {
    (self.adm_struct_epoch.load(Ordering::Acquire), self.adm_stripes[Self::adm_stripe_idx_hashed(name_hash)].load(Ordering::Acquire))
  }
  #[inline]
  pub(super) fn bump_adm_service(&self, name: &str) {
    self.adm_stripes[Self::adm_stripe_idx_hashed(hash_str_const(name))].fetch_add(1, Ordering::Release);
  }
  #[inline]
  pub(super) fn bump_adm_structural(&self) {
    self.adm_struct_epoch.fetch_add(1, Ordering::Release);
  }
}

#[derive(Clone)]
pub(super) struct ContextInner {
  pub(super) root: Arc<RootState>,
  root_fiber: Fiber,
  pub(super) fiber: Fiber,
  pub(super) is_root: bool,
  pub(super) generation: u64,
  pub(super) scope: Scope,
  isolate_id: u64,
  isolate_named: Option<Arc<IsolateMap>>,
  intercept: Option<Arc<InterceptLink>>,
  meta: Option<Arc<SingleOrMap<Arc<str>, AnyArc>>>,
}

#[derive(Clone)]
pub struct Context {
  pub(super) inner: Arc<ContextInner>,
}
impl_default_new!(Context);
impl_debug! { Context: |s, f| f.debug_struct("Context").field("fiber_id", &s.inner.fiber.id()).field("generation", &s.inner.generation).finish(); }

impl Context {
  pub fn new() -> Self {
    let root = Arc::new(RootState::default());
    let rf = Fiber::new_root(Arc::clone(&root));
    let _ = root.root_fiber.set(Arc::downgrade(&rf.inner));
    Self::root_with_fiber(root, rf)
  }
  pub(super) fn root_with_fiber(root: Arc<RootState>, fiber: Fiber) -> Self {
    let is_root = fiber.is_root();
    Self { inner: Arc::new(ContextInner { root, root_fiber: fiber.clone(), fiber, is_root, generation: 1, scope: Scope::root(), isolate_id: 0, isolate_named: None, intercept: None, meta: None }) }
  }
  pub(super) fn map_inner(&self, f: impl FnOnce(&mut ContextInner)) -> Self {
    let mut i = (*self.inner).clone();
    f(&mut i);
    Self { inner: Arc::new(i) }
  }
  fn isolate_cow(&self, name: Cow<'static, str>, realm: Option<RealmId>) -> Context {
    self.map_inner(|i| {
      let ver = NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed);
      i.isolate_id = ver;
      Arc::make_mut(i.isolate_named.get_or_insert_with(|| Arc::new(IsolateMap::Empty))).insert(name, (realm.unwrap_or_default(), ver));
    })
  }
  getters! { |s|
    pub(super) fn is_root(&self) -> bool => s.inner.is_root;
    pub(super) fn isolate_id(&self) -> u64 => s.inner.isolate_id;
    pub(super) fn realm_and_version(&self, name: &str) -> (RealmId, u64) => s.inner.isolate_named.as_ref().and_then(|m| m.get(name).copied()).unwrap_or((RealmId::SHARED, 0));
    pub fn realm_id(&self, name: &str) -> RealmId => s.realm_and_version(name).0;
    pub fn root(&self) -> Context => Self::root_with_fiber(Arc::clone(&s.inner.root), s.inner.root.root_fiber.get().and_then(Weak::upgrade).map_or_else(|| s.inner.root_fiber.clone(), |inner| Fiber { inner }));
    pub fn fiber(&self) -> &Fiber => &s.inner.fiber;
    pub fn generation(&self) -> u64 => s.inner.generation;
    pub fn with_child_scope(&self) -> Context => s.map_inner(|i| i.scope = i.scope.child());
    pub fn ptr_eq(&self, other: &Context) -> bool => Arc::ptr_eq(&s.inner, &other.inner);
    pub fn spawn(&self, fut: BoxFuture<'static, ()>) -> () => s.inner.fiber.spawn(fut);
    pub fn extend(&self) -> Context => s.map_inner(|_| {});
  }
  pub fn extend_with<T: Any + Send + Sync + 'static>(&self, key: impl Into<String>, value: T) -> Context {
    self.map_inner(|i| Arc::make_mut(i.meta.get_or_insert_with(|| Arc::new(SingleOrMap::Empty))).insert(Arc::from(key.into()), Arc::new(value)))
  }
  pub fn isolate<S: Service>(&self, realm: Option<RealmId>) -> Context {
    self.isolate_cow(Cow::Borrowed(S::NAME), realm)
  }
  pub fn isolate_named(&self, name: impl Into<String>, realm: Option<RealmId>) -> Context {
    self.isolate_cow(Cow::Owned(name.into()), realm)
  }
  pub fn intercept<S: Service>(&self, metadata: S::Metadata) -> Context {
    self.map_inner(|i| i.intercept = Some(Arc::new(InterceptLink { parent: i.intercept.take(), name: Cow::Borrowed(S::NAME), value: Arc::new(metadata) })))
  }
  pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.fiber().effect_in_context(self, setup, label)
  }
  pub fn on_dispose<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(&self, f: F) -> Result<Disposable, CoreError> {
    self.fiber().effect_with_label(self, || Ok(EffectOutput::sync(f)), Some(EffectLabel::Borrowed("dispose")))
  }
  pub fn meta<T: Any + Send + Sync + 'static>(&self, key: &str) -> Option<Arc<T>> {
    self.inner.meta.as_ref()?.get(key).and_then(|v| Arc::clone(v).downcast::<T>().ok())
  }
  pub async fn tick(&self) {
    self.inner.root.runtime.tick().await;
  }
  pub async fn flush(&self) {
    self.inner.root.runtime.wait_until(&self.inner.root.runtime.idle, || self.inner.root.runtime.active.load(Ordering::Acquire) == 0).await;
  }
  pub(super) fn collect_intercepts<M: Clone + Send + Sync + 'static>(&self, name: &str, leading: Option<M>) -> Vec<M> {
    let mut cur = self.inner.intercept.as_deref();
    if cur.is_none() {
      return leading.into_iter().collect();
    }
    let mut out = Vec::new();
    while let Some(node) = cur {
      if node.name.as_ref() == name
        && let Some(m) = node.value.downcast_ref::<M>()
      {
        out.push(m.clone());
      }
      cur = node.parent.as_deref();
    }
    if let Some(lead) = leading {
      out.push(lead);
    }
    out.reverse();
    out
  }
  pub fn isolate_named_batch<I: IntoIterator<Item = (N, Option<RealmId>)>, N: Into<String>>(&self, entries: I) -> Context {
    let mut it = entries.into_iter().peekable();
    if it.peek().is_none() {
      return self.clone();
    }
    self.map_inner(|i| {
      let m = Arc::make_mut(i.isolate_named.get_or_insert_with(|| Arc::new(IsolateMap::Empty)));
      let mut last_ver = i.isolate_id;
      it.for_each(|(n, r)| {
        let ver = NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed);
        last_ver = ver;
        m.insert(Cow::Owned(n.into()), (r.unwrap_or_default(), ver));
      });
      i.isolate_id = last_ver;
    })
  }
  pub fn intercept_named_batch<I: IntoIterator<Item = (N, AnyArc)>, N: Into<String>>(&self, entries: I) -> Context {
    let mut it = entries.into_iter().peekable();
    if it.peek().is_none() {
      return self.clone();
    }
    self.map_inner(|i| it.for_each(|(n, value)| i.intercept = Some(Arc::new(InterceptLink { parent: i.intercept.take(), name: Cow::Owned(n.into()), value }))))
  }
}

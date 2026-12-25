use crate::{
  component::ComponentRegistryInner,
  events::{EventBus, Scope},
  fiber::{Disposable, EffectOutput, Fiber, FiberInner, RuntimeTracker},
  reflect::{InterceptLink, NEXT_ISOLATE_VER, RealmId},
  service::{Service, ServiceRegistryInner},
  utils::{AnyArc, CachePadded, CoreError, FastBuildHasher, FastMap, InlineStr},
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
  pub(super) fn bump_adm_service_hashed(&self, name_hash: u64) {
    self.adm_stripes[Self::adm_stripe_idx_hashed(name_hash)].fetch_add(1, Ordering::Release);
  }
  #[inline]
  pub(super) fn bump_adm_structural(&self) {
    self.adm_struct_epoch.fetch_add(1, Ordering::Release);
  }
}

#[derive(Clone, Default)]
enum IsolateStorage {
  #[default]
  Empty,
  Single(Cow<'static, str>, RealmId, u64),
  Many(Arc<FastMap<Cow<'static, str>, (RealmId, u64)>>),
}
impl IsolateStorage {
  #[inline(always)]
  fn get(&self, name: &str) -> Option<(RealmId, u64)> {
    match self {
      Self::Empty => None,
      Self::Single(k, r, v) => (k.as_ref() == name).then_some((*r, *v)),
      Self::Many(m) => m.get(name).copied(),
    }
  }
  fn insert(&mut self, name: Cow<'static, str>, realm: RealmId, ver: u64) {
    match self {
      Self::Empty => *self = Self::Single(name, realm, ver),
      Self::Single(k, r, v) if k.as_ref() == name.as_ref() => {
        *r = realm;
        *v = ver;
      }
      Self::Single(..) => {
        if let Self::Single(k0, r0, v0) = std::mem::replace(self, Self::Empty) {
          let mut m = FastMap::with_capacity_and_hasher(4, FastBuildHasher::default());
          m.insert(k0, (r0, v0));
          m.insert(name, (realm, ver));
          *self = Self::Many(Arc::new(m));
        }
      }
      Self::Many(m) => {
        Arc::make_mut(m).insert(name, (realm, ver));
      }
    }
  }
}

#[derive(Clone, Default)]
enum MetaStorage {
  #[default]
  Empty,
  Single(InlineStr, AnyArc),
  Many(Arc<FastMap<InlineStr, AnyArc>>),
}
impl MetaStorage {
  #[inline(always)]
  fn get(&self, key: &str) -> Option<&AnyArc> {
    match self {
      Self::Empty => None,
      Self::Single(k, v) => (k.as_str() == key).then_some(v),
      Self::Many(m) => m.get(key),
    }
  }
  fn insert(&mut self, key: InlineStr, val: AnyArc) {
    match self {
      Self::Empty => *self = Self::Single(key, val),
      Self::Single(k, v) if k.as_str() == key.as_str() => *v = val,
      Self::Single(..) => {
        if let Self::Single(k0, v0) = std::mem::replace(self, Self::Empty) {
          let mut m = FastMap::with_capacity_and_hasher(4, FastBuildHasher::default());
          m.insert(k0, v0);
          m.insert(key, val);
          *self = Self::Many(Arc::new(m));
        }
      }
      Self::Many(m) => {
        Arc::make_mut(m).insert(key, val);
      }
    }
  }
}

#[derive(Clone)]
pub(super) struct ContextInner {
  pub(super) root: Arc<RootState>,
  root_fiber: Option<Fiber>,
  pub(super) fiber: Fiber,
  pub(super) is_root: bool,
  pub(super) generation: u64,
  pub(super) scope: Scope,
  isolate_id: u64,
  isolate_named: IsolateStorage,
  intercept: Option<Arc<InterceptLink>>,
  meta: MetaStorage,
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
    let root_fiber = (!is_root).then(|| root.root_fiber.get().and_then(Weak::upgrade).map_or_else(|| fiber.clone(), |inner| Fiber { inner }));
    Self {
      inner: Arc::new(ContextInner {
        root,
        root_fiber,
        fiber,
        is_root,
        generation: 1,
        scope: Scope::root(),
        isolate_id: 0,
        isolate_named: IsolateStorage::Empty,
        intercept: None,
        meta: MetaStorage::Empty,
      }),
    }
  }
  #[inline]
  pub(super) fn map_inner(&self, f: impl FnOnce(&mut ContextInner)) -> Self {
    let mut i = (*self.inner).clone();
    f(&mut i);
    Self { inner: Arc::new(i) }
  }
  #[inline]
  pub(super) fn set_child_fiber(&self, fiber: Fiber, generation: u64) -> Self {
    self.map_inner(|i| {
      if i.root_fiber.is_none() {
        i.root_fiber = Some(i.fiber.clone());
      }
      (i.fiber, i.generation, i.is_root) = (fiber, generation, false);
    })
  }
  fn isolate_cow(&self, name: Cow<'static, str>, realm: Option<RealmId>) -> Context {
    self.map_inner(|i| {
      let ver = NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed);
      i.isolate_id = ver;
      i.isolate_named.insert(name, realm.unwrap_or_default(), ver);
    })
  }
  getters! { |s|
    pub(super) fn is_root(&self) -> bool => s.inner.is_root;
    pub(super) fn isolate_id(&self) -> u64 => s.inner.isolate_id;
    pub(super) fn realm_and_version(&self, name: &str) -> (RealmId, u64) => s.inner.isolate_named.get(name).unwrap_or((RealmId::SHARED, 0));
    pub fn realm_id(&self, name: &str) -> RealmId => s.realm_and_version(name).0;
    pub fn root(&self) -> Context => {
      let rf = s.inner.root.root_fiber.get().and_then(Weak::upgrade).map(|inner| Fiber { inner })
        .unwrap_or_else(|| s.inner.root_fiber.clone().unwrap_or_else(|| s.inner.fiber.clone()));
      Self::root_with_fiber(Arc::clone(&s.inner.root), rf)
    };
    pub fn fiber(&self) -> &Fiber => &s.inner.fiber;
    pub fn generation(&self) -> u64 => s.inner.generation;
    pub fn with_child_scope(&self) -> Context => s.map_inner(|i| i.scope = i.scope.child());
    pub fn ptr_eq(&self, other: &Context) -> bool => Arc::ptr_eq(&s.inner, &other.inner);
    pub fn spawn(&self, fut: BoxFuture<'static, ()>) -> () => s.inner.fiber.spawn(fut);
    pub fn extend(&self) -> Context => s.map_inner(|_| {});
  }
  pub fn extend_with<T: Any + Send + Sync + 'static>(&self, key: impl AsRef<str>, value: T) -> Context {
    let k = InlineStr::from_str(key.as_ref());
    self.map_inner(|i| i.meta.insert(k, Arc::new(value)))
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
    self.fiber().effect_sync_dispose(self, f)
  }
  pub fn meta<T: Any + Send + Sync + 'static>(&self, key: &str) -> Option<Arc<T>> {
    self.inner.meta.get(key).and_then(|v| Arc::clone(v).downcast::<T>().ok())
  }
  pub async fn tick(&self) {
    self.inner.root.runtime.tick().await;
  }
  pub async fn flush(&self) {
    self.inner.root.runtime.wait_until(&self.inner.root.runtime.idle, || self.inner.root.runtime.active.load(Ordering::Acquire) == 0).await;
  }
  #[inline]
  pub(super) fn with_intercepts<M: Clone + Default + Send + Sync + 'static, R>(&self, name: &str, leading: Option<M>, f: impl FnOnce(&[M]) -> R) -> R {
    let mut cur = self.inner.intercept.as_deref();
    if cur.is_none() {
      return match leading {
        Some(lead) => f(&[lead]),
        None => f(&[]),
      };
    }
    let mut buf: [M; 8] = std::array::from_fn(|_| M::default());
    let mut idx = 8usize;
    let mut overflow: Option<Vec<M>> = None;
    while let Some(node) = cur {
      if node.name.as_ref() == name
        && let Some(m) = node.value.downcast_ref::<M>()
      {
        if let Some(vec) = &mut overflow {
          vec.push(m.clone());
        } else if idx > 0 {
          idx -= 1;
          buf[idx] = m.clone();
        } else {
          let mut vec = Vec::with_capacity(16);
          for slot in buf.iter().rev() {
            vec.push(slot.clone());
          }
          vec.push(m.clone());
          overflow = Some(vec);
        }
      }
      cur = node.parent.as_deref();
    }
    if let Some(mut vec) = overflow {
      if let Some(lead) = leading {
        vec.push(lead);
      }
      vec.reverse();
      return f(&vec);
    }
    if let Some(lead) = leading {
      if idx > 0 {
        idx -= 1;
        buf[idx] = lead;
        return f(&buf[idx..]);
      }
      let mut vec = Vec::with_capacity(9);
      vec.push(lead);
      vec.extend(buf);
      return f(&vec);
    }
    f(&buf[idx..])
  }
  pub fn isolate_named_batch<I: IntoIterator<Item = (N, Option<RealmId>)>, N: Into<String>>(&self, entries: I) -> Context {
    let mut it = entries.into_iter().peekable();
    if it.peek().is_none() {
      return self.clone();
    }
    self.map_inner(|i| {
      let mut last_ver = i.isolate_id;
      it.for_each(|(n, r)| {
        let ver = NEXT_ISOLATE_VER.fetch_add(1, Ordering::Relaxed);
        last_ver = ver;
        i.isolate_named.insert(Cow::Owned(n.into()), r.unwrap_or_default(), ver);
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

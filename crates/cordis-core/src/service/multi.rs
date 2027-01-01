use super::{
  NEXT_BINDING_ID, Scoped, Service, ServiceVisibility, ValueCheckFn,
  bucket::{RealmBucket, RealmBucketRegistry, SortedRealmEntry},
  init::{AsyncFactoryFn, FactorySlot, LazyFactoryFn, LazySlot},
  registry::{ServiceRegistryInner, box_async_factory, box_sync_factory, provider_visible_to},
  typed_check,
};
use crate::{
  context::Context,
  fiber::{Disposable, Fiber},
  reflect::RealmId,
  utils::{AnyArc, CoreError},
};
use std::{
  any::{Any, TypeId},
  future::Future,
  sync::{Arc, OnceLock, atomic::Ordering},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MultiLifetime {
  Lazy,
  Transient,
  Scoped,
}

#[derive(Clone)]
enum MultiSlot {
  Eager(AnyArc),
  Lazy(Arc<LazySlot<LazyFactoryFn>>),
  Transient(Arc<FactorySlot<LazyFactoryFn>>),
  Scoped(Arc<FactorySlot<LazyFactoryFn>>),
  AsyncLazy(Arc<LazySlot<AsyncFactoryFn>>),
  AsyncTransient(Arc<FactorySlot<AsyncFactoryFn>>),
  AsyncScoped(Arc<FactorySlot<AsyncFactoryFn>>),
}

enum MultiSource {
  Eager(AnyArc),
  Sync(MultiLifetime, Box<LazyFactoryFn>),
  Async(MultiLifetime, Box<AsyncFactoryFn>),
}

#[derive(Clone)]
struct MultiEntry {
  id: u64,
  priority: i32,
  provider_is_root: bool,
  visibility: ServiceVisibility,
  provider: Fiber,
  type_id: TypeId,
  slot: MultiSlot,
  check: Option<ValueCheckFn>,
}
impl SortedRealmEntry for MultiEntry {
  #[inline(always)]
  fn id(&self) -> u64 {
    self.id
  }
  #[inline(always)]
  fn priority(&self) -> i32 {
    self.priority
  }
}
impl MultiEntry {
  fn materialize_sync(&self, name: &str, ctx: &Context, svcs: &ServiceRegistryInner) -> Result<AnyArc, CoreError> {
    match &self.slot {
      MultiSlot::Eager(v) => Ok(Arc::clone(v)),
      MultiSlot::Lazy(slot) => slot.get_or_init(&svcs.lazy_coord),
      MultiSlot::Transient(slot) => slot.create(),
      MultiSlot::Scoped(slot) => slot.get_or_init_scoped(ctx, &svcs.lazy_coord),
      MultiSlot::AsyncLazy(_) | MultiSlot::AsyncTransient(_) | MultiSlot::AsyncScoped(_) => Err(CoreError::AsyncResolutionRequired(name.to_owned())),
    }
  }
  async fn materialize_async(&self, name: &str, ctx: &Context, svcs: &ServiceRegistryInner) -> Result<AnyArc, CoreError> {
    match &self.slot {
      MultiSlot::AsyncLazy(slot) => slot.get_or_init_async(&svcs.async_coord).await,
      MultiSlot::AsyncTransient(slot) => slot.create_async().await,
      MultiSlot::AsyncScoped(slot) => slot.get_or_init_scoped_async(ctx, &svcs.async_coord).await,
      _ => self.materialize_sync(name, ctx, svcs),
    }
  }
}

struct MultiBucket {
  entries: Arc<[MultiEntry]>,
  all_fast: bool,
  typed_fast: OnceLock<Box<dyn Any + Send + Sync>>,
}
impl RealmBucket for MultiBucket {
  type Entry = MultiEntry;
  #[inline(always)]
  fn entries(&self) -> &[MultiEntry] {
    &self.entries
  }
}
impl MultiBucket {
  fn new(entries: Vec<MultiEntry>) -> Arc<Self> {
    let all_fast = entries.iter().all(|e| matches!(e.slot, MultiSlot::Eager(_)) && e.provider_is_root && e.visibility == ServiceVisibility::Public && e.check.is_none());
    Arc::new(Self { entries: Arc::from(entries), all_fast, typed_fast: OnceLock::new() })
  }
  #[inline]
  fn fast_typed_slice<S: Service>(&self) -> Option<&[Arc<S>]> {
    if !self.all_fast {
      return None;
    }
    let boxed = self.typed_fast.get_or_init(|| {
      let vals: Option<Box<[Arc<S>]>> = self
        .entries
        .iter()
        .map(|e| match &e.slot {
          MultiSlot::Eager(v) => Arc::clone(v).downcast::<S>().ok(),
          _ => None,
        })
        .collect();
      Box::new(vals) as Box<dyn Any + Send + Sync>
    });
    boxed.downcast_ref::<Option<Box<[Arc<S>]>>>()?.as_deref()
  }
}

#[derive(Default)]
pub(super) struct MultiRegistry {
  inner: RealmBucketRegistry<MultiBucket>,
}
impl MultiRegistry {
  fn insert(&self, name: Arc<str>, realm: RealmId, entry: MultiEntry) {
    self.inner.insert_with(name, realm, entry, MultiBucket::new);
  }
  fn remove(&self, name: &str, realm: RealmId, id: u64) {
    _ = self.inner.remove_with(name, realm, id, MultiBucket::new);
  }
  #[inline(always)]
  fn with_bucket<R>(&self, name: &str, realm: RealmId, f: impl FnOnce(&MultiBucket) -> R) -> Option<R> {
    self.inner.with_bucket(name, realm, f)
  }
  #[inline(always)]
  fn get_bucket(&self, name: &str, realm: RealmId) -> Option<Arc<MultiBucket>> {
    self.inner.get_bucket(name, realm)
  }
}

impl ServiceRegistryInner {
  pub(crate) fn remove_multi(&self, name: &str, realm: RealmId, id: u64) {
    if let Some(m) = self.multi.get() {
      m.remove(name, realm, id);
    }
  }
}

impl Context {
  fn provide_multi_inner(&self, name: &Arc<str>, type_id: TypeId, src: MultiSource, priority: i32, check: Option<ValueCheckFn>, visibility: ServiceVisibility) -> Result<Disposable, CoreError> {
    let fiber = self.fiber();
    fiber.assert_running_generation(self.generation())?;
    let realm = self.realm_id(name);
    let id = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
    let slot = match src {
      MultiSource::Eager(v) => MultiSlot::Eager(v),
      MultiSource::Sync(MultiLifetime::Lazy, f) => MultiSlot::Lazy(Arc::new(LazySlot::new(f, id, Arc::clone(name), self.clone()))),
      MultiSource::Sync(MultiLifetime::Transient, f) => MultiSlot::Transient(Arc::new(FactorySlot::new(f, id, Arc::clone(name), self.clone()))),
      MultiSource::Sync(MultiLifetime::Scoped, f) => MultiSlot::Scoped(Arc::new(FactorySlot::new(f, id, Arc::clone(name), self.clone()))),
      MultiSource::Async(MultiLifetime::Lazy, f) => MultiSlot::AsyncLazy(Arc::new(LazySlot::new(f, id, Arc::clone(name), self.clone()))),
      MultiSource::Async(MultiLifetime::Transient, f) => MultiSlot::AsyncTransient(Arc::new(FactorySlot::new(f, id, Arc::clone(name), self.clone()))),
      MultiSource::Async(MultiLifetime::Scoped, f) => MultiSlot::AsyncScoped(Arc::new(FactorySlot::new(f, id, Arc::clone(name), self.clone()))),
    };
    let entry = MultiEntry { id, priority, provider_is_root: fiber.is_root(), visibility, provider: fiber.clone(), type_id, slot, check };
    let reg = Arc::clone(&self.inner.root.services);
    reg.multi_registry().insert(Arc::clone(name), realm, entry);
    fiber.attach_multi_service(self, Arc::clone(&reg), Arc::clone(name), realm, id).inspect_err(|_| reg.remove_multi(name, realm, id))
  }
  pub fn provide_multi<S: Service>(&self, value: Arc<S>) -> Result<Disposable, CoreError> {
    self.provide_multi_priority(value, 0)
  }
  pub fn provide_multi_priority<S: Service>(&self, value: Arc<S>, priority: i32) -> Result<Disposable, CoreError> {
    self.provide_multi_inner(&Arc::from(S::NAME), TypeId::of::<S>(), MultiSource::Eager(value as AnyArc), priority, S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn), ServiceVisibility::Public)
  }
  pub fn provide_multi_private<S: Service>(&self, value: Arc<S>, priority: i32) -> Result<Disposable, CoreError> {
    self.provide_multi_inner(
      &Arc::from(S::NAME),
      TypeId::of::<S>(),
      MultiSource::Eager(value as AnyArc),
      priority,
      S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn),
      ServiceVisibility::Private,
    )
  }
  pub fn provide_multi_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.provide_multi_named_priority(name, value, 0)
  }
  pub fn provide_multi_named_priority<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>, priority: i32) -> Result<Disposable, CoreError> {
    self.provide_multi_inner(&Arc::from(name.into()), TypeId::of::<T>(), MultiSource::Eager(value as AnyArc), priority, None, ServiceVisibility::Public)
  }
  pub fn provide_multi_named_private<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>, priority: i32) -> Result<Disposable, CoreError> {
    self.provide_multi_inner(&Arc::from(name.into()), TypeId::of::<T>(), MultiSource::Eager(value as AnyArc), priority, None, ServiceVisibility::Private)
  }
  pub fn provide_multi_factory<S: Service, F: Fn(&Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(
    &self, lifetime: MultiLifetime, priority: i32, factory: F,
  ) -> Result<Disposable, CoreError> {
    self.provide_multi_inner(
      &Arc::from(S::NAME),
      TypeId::of::<S>(),
      MultiSource::Sync(lifetime, box_sync_factory(factory)),
      priority,
      S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn),
      ServiceVisibility::Public,
    )
  }
  pub fn provide_multi_factory_async<S: Service, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<S>, CoreError>> + Send + 'static>(
    &self, lifetime: MultiLifetime, priority: i32, factory: F,
  ) -> Result<Disposable, CoreError> {
    self.provide_multi_inner(
      &Arc::from(S::NAME),
      TypeId::of::<S>(),
      MultiSource::Async(lifetime, box_async_factory(factory)),
      priority,
      S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn),
      ServiceVisibility::Public,
    )
  }
  pub fn provide_multi_named_factory<T: Any + Send + Sync + 'static, F: Fn(&Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(
    &self, name: impl Into<String>, lifetime: MultiLifetime, priority: i32, factory: F,
  ) -> Result<Disposable, CoreError> {
    self.provide_multi_inner(&Arc::from(name.into()), TypeId::of::<T>(), MultiSource::Sync(lifetime, box_sync_factory(factory)), priority, None, ServiceVisibility::Public)
  }
  pub fn provide_multi_named_factory_async<T: Any + Send + Sync + 'static, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<T>, CoreError>> + Send + 'static>(
    &self, name: impl Into<String>, lifetime: MultiLifetime, priority: i32, factory: F,
  ) -> Result<Disposable, CoreError> {
    self.provide_multi_inner(&Arc::from(name.into()), TypeId::of::<T>(), MultiSource::Async(lifetime, box_async_factory(factory)), priority, None, ServiceVisibility::Public)
  }
  #[inline(always)]
  fn with_multi_bucket<R>(&self, name: &str, f: impl FnOnce(&MultiBucket) -> R) -> Result<Option<R>, CoreError> {
    self.fiber().assert_running_generation(self.generation()).map_err(|_| CoreError::InactiveContext(name.to_owned()))?;
    Ok(self.inner.root.services.multi.get().and_then(|m| m.with_bucket(name, self.realm_id(name), f)))
  }
  fn load_multi_bucket(&self, name: &str) -> Result<Option<Arc<MultiBucket>>, CoreError> {
    self.fiber().assert_running_generation(self.generation()).map_err(|_| CoreError::InactiveContext(name.to_owned()))?;
    Ok(self.inner.root.services.multi.get().and_then(|m| m.get_bucket(name, self.realm_id(name))))
  }
  fn accept_multi_entry<T: Any + Send + Sync + 'static>(&self, e: &MultiEntry, val: AnyArc) -> Option<Arc<T>> {
    (!e.check.is_some_and(|c| !c(val.as_ref(), self))).then(|| val.downcast::<T>().ok()).flatten()
  }
  fn resolve_multi_sync<T: Any + Send + Sync + 'static>(&self, name: &str, bucket: &MultiBucket) -> Result<Vec<Arc<T>>, CoreError> {
    let (svcs, tid) = (&self.inner.root.services, TypeId::of::<T>());
    let mut vals = Vec::with_capacity(bucket.entries.len());
    for e in bucket.entries.iter().filter(|e| e.type_id == tid && provider_visible_to(e.provider_is_root, e.visibility, &e.provider, self)) {
      if let Some(typed) = self.accept_multi_entry::<T>(e, e.materialize_sync(name, self, svcs)?) {
        vals.push(typed);
      }
    }
    Ok(vals)
  }
  async fn resolve_multi_async<T: Any + Send + Sync + 'static>(&self, name: &str, bucket: &MultiBucket) -> Result<Vec<Arc<T>>, CoreError> {
    let (svcs, tid) = (&self.inner.root.services, TypeId::of::<T>());
    let mut vals = Vec::with_capacity(bucket.entries.len());
    for e in bucket.entries.iter().filter(|e| e.type_id == tid && provider_visible_to(e.provider_is_root, e.visibility, &e.provider, self)) {
      if let Some(typed) = self.accept_multi_entry::<T>(e, e.materialize_async(name, self, svcs).await?) {
        vals.push(typed);
      }
    }
    Ok(vals)
  }
  pub fn with_multi_services<S: Service, R>(&self, f: impl FnOnce(&[Arc<S>]) -> R) -> Result<R, CoreError> {
    let mut f = Some(f);
    match self.with_multi_bucket(S::NAME, |b| b.fast_typed_slice::<S>().and_then(|s| f.take().map(|cb| cb(s))))? {
      None => Ok((f.take().expect("closure available"))(&[])),
      Some(Some(res)) => Ok(res),
      Some(None) => {
        let Some(bucket) = self.load_multi_bucket(S::NAME)? else { return Ok((f.take().expect("closure available"))(&[])) };
        let vals = self.resolve_multi_sync::<S>(S::NAME, &bucket)?;
        Ok((f.take().expect("closure available"))(&vals))
      }
    }
  }
  pub fn multi_services<S: Service>(&self) -> Result<Vec<Scoped<S>>, CoreError> {
    self.with_multi_services::<S, _>(|vals| vals.iter().map(|s| Scoped::from_direct(Arc::clone(s), self.clone())).collect())
  }
  pub fn multi_services_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Vec<Arc<T>>, CoreError> {
    let Some(bucket) = self.load_multi_bucket(name)? else { return Ok(Vec::new()) };
    self.resolve_multi_sync::<T>(name, &bucket)
  }
  pub async fn multi_services_async<S: Service>(&self) -> Result<Vec<Scoped<S>>, CoreError> {
    let Some(bucket) = self.load_multi_bucket(S::NAME)? else { return Ok(Vec::new()) };
    if let Some(slice) = bucket.fast_typed_slice::<S>() {
      return Ok(slice.iter().map(|s| Scoped::from_direct(Arc::clone(s), self.clone())).collect());
    }
    let vals = self.resolve_multi_async::<S>(S::NAME, &bucket).await?;
    Ok(vals.into_iter().map(|s| Scoped::from_direct(s, self.clone())).collect())
  }
  pub async fn multi_services_named_async<T: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Vec<Arc<T>>, CoreError> {
    let Some(bucket) = self.load_multi_bucket(name)? else { return Ok(Vec::new()) };
    self.resolve_multi_async::<T>(name, &bucket).await
  }
  pub fn multi_service_count<S: Service>(&self) -> Result<usize, CoreError> {
    if S::HAS_CHECK {
      return self.with_multi_services::<S, _>(<[Arc<S>]>::len);
    }
    Ok(
      self
        .with_multi_bucket(S::NAME, |bucket| {
          if let Some(slice) = bucket.fast_typed_slice::<S>() {
            return slice.len();
          }
          let tid = TypeId::of::<S>();
          bucket.entries.iter().filter(|e| e.type_id == tid && provider_visible_to(e.provider_is_root, e.visibility, &e.provider, self)).count()
        })?
        .unwrap_or(0),
    )
  }
  pub fn multi_service_count_named(&self, name: &str) -> Result<usize, CoreError> {
    match self.with_multi_bucket(name, |bucket| {
      (!bucket.entries.iter().any(|e| e.check.is_some())).then(|| bucket.entries.iter().filter(|e| provider_visible_to(e.provider_is_root, e.visibility, &e.provider, self)).count())
    })? {
      None => return Ok(0),
      Some(Some(count)) => return Ok(count),
      Some(None) => {}
    }
    let Some(bucket) = self.load_multi_bucket(name)? else { return Ok(0) };
    let svcs = &self.inner.root.services;
    let mut count = 0;
    for e in bucket.entries.iter() {
      if !provider_visible_to(e.provider_is_root, e.visibility, &e.provider, self) {
        continue;
      }
      if let Some(check) = e.check {
        let val = e.materialize_sync(name, self, svcs)?;
        if !check(val.as_ref(), self) {
          continue;
        }
      }
      count += 1;
    }
    Ok(count)
  }
}

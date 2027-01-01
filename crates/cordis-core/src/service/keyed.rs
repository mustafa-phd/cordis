use super::{
  MultiLifetime, NEXT_BINDING_ID, Scoped, Service, ServiceVisibility, ValueCheckFn,
  multi::{MultiSlot, MultiSource, build_multi_slot},
  registry::{ServiceRegistryInner, box_async_factory, box_sync_factory, provider_visible_to},
  typed_check,
};
use crate::{
  context::Context,
  fiber::{Disposable, Fiber},
  reflect::{RealmId, resolve_admission},
  utils::{AnyArc, CoreError, FastMap, RealmMap, lock::lock},
};
use arc_swap::ArcSwap;
use std::{
  any::TypeId,
  fmt,
  future::Future,
  marker::PhantomData,
  sync::{Arc, Mutex, atomic::Ordering},
};

#[derive(Clone)]
struct KeyedEntry {
  id: u64,
  provider_is_root: bool,
  visibility: ServiceVisibility,
  provider: Fiber,
  type_id: TypeId,
  slot: MultiSlot,
  check: Option<ValueCheckFn>,
}

#[derive(Default)]
struct KeyedBucket {
  entries: FastMap<Arc<str>, KeyedEntry>,
}

#[derive(Default)]
pub(super) struct KeyedRegistry {
  write_lock: Mutex<()>,
  buckets: ArcSwap<RealmMap<Arc<KeyedBucket>>>,
}
impl KeyedRegistry {
  fn insert(&self, name: Arc<str>, realm: RealmId, key: Arc<str>, entry: KeyedEntry) -> Result<(), String> {
    let old = {
      let _w = lock(&self.write_lock);
      let mut next_map = (**self.buckets.load()).clone();
      let mut next_entries = next_map.get(&name, realm).map(|b| b.entries.clone()).unwrap_or_default();
      if let Some(existing) = next_entries.get(key.as_ref()) {
        return Err(existing.provider.name());
      }
      next_entries.insert(key, entry);
      next_map.insert(name, realm, Arc::new(KeyedBucket { entries: next_entries }));
      self.buckets.swap(Arc::new(next_map))
    };
    drop(old);
    Ok(())
  }
  fn remove(&self, name: &str, realm: RealmId, key: &str, id: u64) {
    let old = {
      let _w = lock(&self.write_lock);
      let cur = self.buckets.load();
      let Some(bucket) = cur.get(name, realm) else { return };
      if !bucket.entries.get(key).is_some_and(|e| e.id == id) {
        return;
      }
      let mut next_map = (**cur).clone();
      let mut next_entries = bucket.entries.clone();
      next_entries.remove(key);
      if next_entries.is_empty() {
        next_map.remove(name, realm);
      } else {
        next_map.insert(Arc::from(name), realm, Arc::new(KeyedBucket { entries: next_entries }));
      }
      self.buckets.swap(Arc::new(next_map))
    };
    drop(old);
  }
  #[inline]
  fn get_bucket(&self, name: &str, realm: RealmId) -> Option<Arc<KeyedBucket>> {
    self.buckets.load().get(name, realm).cloned()
  }
}

impl ServiceRegistryInner {
  pub(crate) fn remove_keyed(&self, name: &str, realm: RealmId, key: &str, id: u64) {
    if let Some(k) = self.keyed.get() {
      k.remove(name, realm, key, id);
    }
  }
}

pub struct ServiceLocator<S: Service> {
  ctx: Context,
  _marker: PhantomData<fn() -> S>,
}
impl<S: Service> Clone for ServiceLocator<S> {
  #[inline]
  fn clone(&self) -> Self {
    Self { ctx: self.ctx.clone(), _marker: PhantomData }
  }
}
impl<S: Service> fmt::Debug for ServiceLocator<S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServiceLocator").field("service", &S::NAME).field("ctx", &self.ctx).finish()
  }
}
impl<S: Service> ServiceLocator<S> {
  #[inline]
  pub fn get(&self, key: &str) -> Result<Scoped<S>, CoreError> {
    self.ctx.service_keyed::<S>(key)
  }
  #[inline]
  pub async fn get_async(&self, key: &str) -> Result<Scoped<S>, CoreError> {
    self.ctx.service_keyed_async::<S>(key).await
  }
  pub fn contains(&self, key: &str) -> Result<bool, CoreError> {
    let Some(bucket) = self.ctx.load_keyed_bucket::<S>()? else { return Ok(false) };
    let Some(entry) = bucket.entries.get(key) else { return Ok(false) };
    self.ctx.keyed_entry_available::<S>(entry)
  }
  pub fn keys(&self) -> Result<Vec<String>, CoreError> {
    let Some(bucket) = self.ctx.load_keyed_bucket::<S>()? else { return Ok(Vec::new()) };
    let mut out = Vec::new();
    for (k, entry) in &bucket.entries {
      if self.ctx.keyed_entry_available::<S>(entry)? {
        out.push(k.as_ref().to_owned());
      }
    }
    out.sort_unstable();
    Ok(out)
  }
}

impl Context {
  fn check_keyed_access<S: Service>(&self) -> Result<RealmId, CoreError> {
    let fiber = self.fiber();
    fiber.assert_running_generation(self.generation()).map_err(|_| CoreError::InactiveContext(S::NAME.to_owned()))?;
    if self.inner.is_root_fiber {
      return Ok(if self.inner.isolate_id == 0 { RealmId::SHARED } else { self.realm_id(S::NAME) });
    }
    if self.inner.is_derived_root {
      if !fiber.is_active_or_unloading() {
        return Err(CoreError::InactiveContext(S::NAME.to_owned()));
      }
      return Ok(self.realm_id(S::NAME));
    }
    let (realm, iso_ver) = self.realm_and_version(S::NAME);
    let adm = resolve_admission(self, S::NAME, realm, iso_ver);
    let (af, opt) = adm.as_ref(fiber).ok_or_else(|| CoreError::NotInjected(S::NAME.to_owned()))?;
    if af.is_some_and(|f_adm| !opt && !f_adm.is_active_or_unloading()) {
      return Err(CoreError::InactiveContext(S::NAME.to_owned()));
    }
    Ok(realm)
  }
  fn load_keyed_bucket<S: Service>(&self) -> Result<Option<Arc<KeyedBucket>>, CoreError> {
    let realm = self.check_keyed_access::<S>()?;
    Ok(self.inner.root.services.keyed.get().and_then(|reg| reg.get_bucket(S::NAME, realm)))
  }
  #[inline]
  fn keyed_entry_visible<S: Service>(&self, entry: &KeyedEntry) -> bool {
    entry.type_id == TypeId::of::<S>() && provider_visible_to(entry.provider_is_root, entry.visibility, &entry.provider, self)
  }
  fn keyed_entry_available<S: Service>(&self, entry: &KeyedEntry) -> Result<bool, CoreError> {
    if !self.keyed_entry_visible::<S>(entry) {
      return Ok(false);
    }
    let Some(check) = entry.check else { return Ok(true) };
    match &entry.slot {
      MultiSlot::Eager(v) => Ok(check(v.as_ref(), self)),
      MultiSlot::Lazy(_) | MultiSlot::Transient(_) | MultiSlot::Scoped(_) => {
        let val = entry.slot.materialize_sync(S::NAME, self, &self.inner.root.services)?;
        Ok(check(val.as_ref(), self))
      }
      MultiSlot::AsyncLazy(_) | MultiSlot::AsyncTransient(_) | MultiSlot::AsyncScoped(_) => Ok(true),
    }
  }
  fn finish_keyed_val<S: Service>(&self, key: &str, entry: &KeyedEntry, val: AnyArc) -> Result<Scoped<S>, CoreError> {
    if entry.check.is_some_and(|c| !c(val.as_ref(), self)) {
      return Err(CoreError::NotProvided(format!("{}[{key}]", S::NAME)));
    }
    let typed = val.downcast::<S>().map_err(|_| CoreError::TypeMismatch { service: format!("{}[{key}]", S::NAME), expected: std::any::type_name::<S>().to_owned() })?;
    Ok(Scoped::from_direct(typed, self.clone()))
  }
  fn provide_keyed_inner<S: Service>(&self, key: impl Into<String>, src: MultiSource, visibility: ServiceVisibility) -> Result<Disposable, CoreError> {
    let fiber = self.fiber();
    fiber.assert_running_generation(self.generation())?;
    let name: Arc<str> = Arc::from(S::NAME);
    let key: Arc<str> = Arc::from(key.into());
    let realm = self.realm_id(&name);
    let id = NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed);
    let slot = build_multi_slot(src, id, Arc::clone(&name), self);
    let entry =
      KeyedEntry { id, provider_is_root: fiber.is_root(), visibility, provider: fiber.clone(), type_id: TypeId::of::<S>(), slot, check: S::HAS_CHECK.then_some(typed_check::<S> as ValueCheckFn) };
    let reg = Arc::clone(&self.inner.root.services);
    reg.keyed_registry().insert(Arc::clone(&name), realm, Arc::clone(&key), entry).map_err(|owner| CoreError::AlreadyRegistered { service: format!("{name}[{key}]"), owner })?;
    fiber.attach_keyed_service(self, Arc::clone(&reg), Arc::clone(&name), realm, Arc::clone(&key), id).inspect_err(|_| reg.remove_keyed(&name, realm, &key, id))
  }
  pub fn provide_keyed<S: Service>(&self, key: impl Into<String>, value: Arc<S>) -> Result<Disposable, CoreError> {
    self.provide_keyed_inner::<S>(key, MultiSource::Eager(value as AnyArc), ServiceVisibility::Public)
  }
  pub fn provide_keyed_private<S: Service>(&self, key: impl Into<String>, value: Arc<S>) -> Result<Disposable, CoreError> {
    self.provide_keyed_inner::<S>(key, MultiSource::Eager(value as AnyArc), ServiceVisibility::Private)
  }
  pub fn provide_keyed_factory<S: Service, F: Fn(&Context) -> Result<Arc<S>, CoreError> + Send + Sync + 'static>(
    &self, key: impl Into<String>, lifetime: MultiLifetime, factory: F,
  ) -> Result<Disposable, CoreError> {
    self.provide_keyed_inner::<S>(key, MultiSource::Sync(lifetime, box_sync_factory(factory)), ServiceVisibility::Public)
  }
  pub fn provide_keyed_factory_async<S: Service, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<S>, CoreError>> + Send + 'static>(
    &self, key: impl Into<String>, lifetime: MultiLifetime, factory: F,
  ) -> Result<Disposable, CoreError> {
    self.provide_keyed_inner::<S>(key, MultiSource::Async(lifetime, box_async_factory(factory)), ServiceVisibility::Public)
  }
  pub fn service_keyed<S: Service>(&self, key: &str) -> Result<Scoped<S>, CoreError> {
    let miss = || CoreError::NotProvided(format!("{}[{key}]", S::NAME));
    let bucket = self.load_keyed_bucket::<S>()?.ok_or_else(miss)?;
    let entry = bucket.entries.get(key).filter(|e| self.keyed_entry_visible::<S>(e)).ok_or_else(miss)?;
    let val = entry.slot.materialize_sync(S::NAME, self, &self.inner.root.services)?;
    self.finish_keyed_val::<S>(key, entry, val)
  }
  pub async fn service_keyed_async<S: Service>(&self, key: &str) -> Result<Scoped<S>, CoreError> {
    let miss = || CoreError::NotProvided(format!("{}[{key}]", S::NAME));
    let bucket = self.load_keyed_bucket::<S>()?.ok_or_else(miss)?;
    let entry = bucket.entries.get(key).filter(|e| self.keyed_entry_visible::<S>(e)).ok_or_else(miss)?;
    let val = entry.slot.materialize_async(S::NAME, self, &self.inner.root.services).await?;
    self.finish_keyed_val::<S>(key, entry, val)
  }
  #[inline]
  pub fn service_locator<S: Service>(&self) -> ServiceLocator<S> {
    ServiceLocator { ctx: self.clone(), _marker: PhantomData }
  }
}

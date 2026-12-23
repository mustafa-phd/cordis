//! Typed service trait, explicit `Scoped<T>` handles, admission, and `ServiceRegistry`.

use crate::component::Inject;
use crate::context::{Context, RealmId};
use crate::effect::{Disposable, EffectOutput, Waiters};
use crate::error::{AccessError, CoreError};
use crate::events::{EventEmitter, EventKey, EventOptions, SyncMode};
use crate::fast_hash::FastHashMap;
use crate::fiber::{Fiber, FiberInner};
use crate::lock::{lock, read, write};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId};
use std::borrow::Cow;
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

type AnyArc = Arc<dyn Any + Send + Sync>;
type ValueCheckFn = fn(&(dyn Any + Send + Sync), &Context) -> bool;
type ResolvedCache = (Arc<ServiceImpl>, Option<Fiber>, bool);

fn typed_check<S: Service>(value: &(dyn Any + Send + Sync), ctx: &Context) -> bool {
  value.downcast_ref::<S>().is_some_and(|s| s.check(ctx))
}

static NEXT_IMPL_ID: AtomicU64 = AtomicU64::new(1);

pub trait Service: Any + Send + Sync + 'static {
  const NAME: &'static str;
  type Metadata: Clone + Default + Send + Sync + 'static;

  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    values.last().cloned().unwrap_or_default()
  }

  fn resolve_intercept(&self, ctx: &Context) -> Self::Metadata {
    self.resolve_intercept_with_caller(ctx, None)
  }

  fn resolve_intercept_with_caller(&self, use_site: &Context, caller: Option<&Context>) -> Self::Metadata {
    let leading = locate(caller.unwrap_or(use_site), Self::NAME).and_then(|l| {
      let f = l.fiber?;
      (!f.has_provision_in_realm(Self::NAME, l.def_site.realm_id(Self::NAME))).then(|| f.inject_metadata::<Self::Metadata>(Self::NAME))?
    });
    self.merge_intercept(&use_site.collect_intercepts_with_leading::<Self::Metadata>(Self::NAME, leading))
  }

  fn filter(&self, service_ctx: &Context, target: &Context) -> bool {
    service_ctx.realm_of(Self::NAME) == target.realm_of(Self::NAME)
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
  def_site: Option<Context>,
  use_site: Context,
  caller: Option<Context>,
}

impl<T: ?Sized> Clone for Scoped<T> {
  fn clone(&self) -> Self {
    self.extend(Arc::clone(&self.service))
  }
}

impl<T: ?Sized> Scoped<T> {
  pub fn new(service: Arc<T>, def_site: Context, use_site: Context, caller: Context) -> Self {
    let use_site = use_site.use_site();
    let def_site = def_site.def_site();
    let caller = caller.def_site();
    Self { service, def_site: (!def_site.ptr_eq(&use_site)).then_some(def_site), caller: (!caller.ptr_eq(&use_site)).then_some(caller), use_site }
  }

  #[inline]
  pub(crate) fn from_parts(service: Arc<T>, def_site: Option<Context>, use_site: Context, caller: Option<Context>) -> Self {
    Self { service, def_site, use_site, caller }
  }

  #[inline]
  pub fn inner(&self) -> &Arc<T> {
    &self.service
  }

  #[inline]
  pub fn into_inner(self) -> Arc<T> {
    self.service
  }

  #[inline]
  pub fn def_site(&self) -> &Context {
    self.def_site.as_ref().unwrap_or(&self.use_site)
  }

  #[inline]
  pub fn use_site(&self) -> &Context {
    &self.use_site
  }

  #[inline]
  pub fn caller(&self) -> &Context {
    self.caller.as_ref().unwrap_or(&self.use_site)
  }

  #[inline]
  pub fn shadow_ctx(&self) -> Context {
    self.def_site().clone()
  }

  pub fn extend<U: ?Sized>(&self, derived: Arc<U>) -> Scoped<U> {
    Scoped { service: derived, def_site: self.def_site.clone(), use_site: self.use_site.clone(), caller: self.caller.clone() }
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

  #[inline]
  fn deref(&self) -> &Self::Target {
    &self.service
  }
}

impl<T: ?Sized> std::fmt::Debug for Scoped<T> {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Scoped").field("service", &std::any::type_name::<T>()).field("def_site", self.def_site()).field("use_site", &self.use_site).field("caller", self.caller()).finish()
  }
}

pub struct ServiceEvent;
impl EventKey for ServiceEvent {
  const NAME: &'static str = "service";
  type Mode = SyncMode;
  type Payload = ServiceChangePayload;
  type Output = ();
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceChangePayload {
  pub name: String,
  pub realm: RealmId,
}

struct ServiceImplState {
  value: AnyArc,
  typed_key: Option<TypeId>,
  check: Option<ValueCheckFn>,
}

impl ServiceImplState {
  #[inline]
  fn allows(&self, ctx: &Context) -> bool {
    self.check.is_none_or(|c| c(self.value.as_ref(), ctx))
  }
}

pub struct ServiceImpl {
  pub(crate) id: u64,
  pub(crate) name: Cow<'static, str>,
  pub(crate) name_id: u64,
  pub(crate) ctx: Context,
  pub(crate) isolate: RealmId,
  state: ArcSwap<ServiceImplState>,
  dependents: Mutex<FastHashMap<u64, Fiber>>,
  release_waiters: Waiters,
}

impl ServiceImpl {
  fn new(name: Cow<'static, str>, name_id: u64, typed_key: Option<TypeId>, value: AnyArc, ctx: Context, isolate: RealmId, check: Option<ValueCheckFn>) -> Arc<Self> {
    Arc::new(Self {
      id: NEXT_IMPL_ID.fetch_add(1, Ordering::Relaxed),
      name,
      name_id,
      ctx,
      isolate,
      state: ArcSwap::from_pointee(ServiceImplState { value, typed_key, check }),
      dependents: Mutex::new(FastHashMap::default()),
      release_waiters: Waiters::new(),
    })
  }

  pub(crate) fn typed_key(&self) -> Option<TypeId> {
    self.state.load().typed_key
  }

  #[inline]
  fn allows(&self, ctx: &Context) -> bool {
    self.state.load().allows(ctx)
  }

  fn replace_state(&self, value: AnyArc, typed_key: Option<TypeId>, check: Option<ValueCheckFn>) -> (Option<TypeId>, AnyArc) {
    let old = self.state.swap(Arc::new(ServiceImplState { value, typed_key, check }));
    (old.typed_key, Arc::clone(&old.value))
  }

  pub(crate) fn owner_fiber_id(&self) -> u64 {
    self.ctx.fiber().id()
  }

  pub(crate) fn add_dependent(&self, fiber: Fiber) {
    lock(&self.dependents).entry(fiber.id()).or_insert(fiber);
  }

  pub(crate) fn has_dependents(&self) -> bool {
    !lock(&self.dependents).is_empty()
  }

  pub(crate) fn dependents_snapshot(&self) -> Vec<Fiber> {
    lock(&self.dependents).values().cloned().collect()
  }

  pub(crate) fn remove_dependent(&self, fiber_id: u64) -> bool {
    let (removed, empty) = {
      let mut deps = lock(&self.dependents);
      (deps.remove(&fiber_id).is_some(), deps.is_empty())
    };
    if removed && empty {
      self.release_waiters.wake_all();
    }
    removed
  }

  pub(crate) async fn wait_until_released(&self) {
    self.release_waiters.wait_until(|_| !self.has_dependents()).await;
  }
}

#[derive(Clone, Debug)]
pub struct Located {
  pub fiber: Option<Fiber>,
  pub def_site: Context,
  pub use_site: Context,
  pub caller: Context,
  pub optional: bool,
}

fn check_admission_on(ctx: &Context, name: &str) -> Option<(Option<Fiber>, bool)> {
  let fiber = ctx.fiber();
  if fiber.is_root() {
    return Some((None, false));
  }
  let realm = ctx.realm_id(name);
  if fiber.has_provision_in_realm(name, realm) {
    return Some((Some(fiber.clone()), false));
  }
  let iso_ver = ctx.isolate_version(name);
  if iso_ver == fiber.ctx().isolate_version(name) {
    for key in std::iter::once(name).chain(name.split_once('.').map(|(p, _)| p)) {
      if let Some(required) = fiber.inject_requirement(key) {
        return Some((Some(fiber.clone()), !required));
      }
    }
    if let Some((f, opt)) = fiber.inherited_admission(name, iso_ver, realm) {
      return Some((Some(f), opt));
    }
    if let Some((f, opt)) = fiber.live_ancestor_admission(name, iso_ver, realm) {
      return Some((Some(f), opt));
    }
  }
  None
}

pub fn locate(ctx: &Context, name: &str) -> Option<Located> {
  let (fiber, optional) = check_admission_on(ctx, name)?;
  Some(Located { fiber, def_site: ctx.clone(), use_site: ctx.clone(), caller: ctx.clone(), optional })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SlotId {
  Typed(TypeId),
  Named(u64),
}

struct NameInterner {
  next_id: AtomicU64,
  to_id: ArcSwap<FastHashMap<Cow<'static, str>, u64>>,
  write_lock: Mutex<()>,
}

impl NameInterner {
  fn new() -> Self {
    Self { next_id: AtomicU64::new(1), to_id: ArcSwap::from_pointee(FastHashMap::default()), write_lock: Mutex::new(()) }
  }

  #[inline]
  fn lookup(&self, name: &str) -> Option<u64> {
    self.to_id.load().get(name).copied()
  }

  fn intern(&self, name: Cow<'static, str>) -> u64 {
    if let Some(&id) = self.to_id.load().get(name.as_ref()) {
      return id;
    }
    let _g = lock(&self.write_lock);
    let cur = self.to_id.load();
    if let Some(&id) = cur.get(name.as_ref()) {
      return id;
    }
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let mut next = (**cur).clone();
    next.insert(name, id);
    self.to_id.store(Arc::new(next));
    id
  }

  fn intern_str(&self, name: &str) -> u64 {
    self.lookup(name).unwrap_or_else(|| self.intern(Cow::Owned(name.to_owned())))
  }
}

#[derive(Clone)]
pub(crate) struct CachedServiceEntry {
  pub(crate) imp: Weak<ServiceImpl>,
  pub(crate) optional: bool,
  pub(crate) ancestor: Option<Weak<FiberInner>>,
}

#[derive(Clone, Default)]
pub(crate) struct FiberServiceCache {
  pub(crate) service_epoch: u64,
  pub(crate) admission_epoch: u64,
  pub(crate) entries: FastHashMap<(TypeId, RealmId, u64), CachedServiceEntry>,
}

#[inline]
fn wrap_impl<T: Any + Send + Sync + 'static>(name: &str, imp: &ServiceImpl, state: &ServiceImplState, use_site: Context) -> Result<Scoped<T>, AccessError> {
  let service = Arc::clone(&state.value).downcast::<T>().map_err(|_| AccessError::type_mismatch(name, std::any::type_name::<T>()))?;
  let def_site = (!imp.ctx.ptr_eq(&use_site)).then(|| imp.ctx.clone());
  Ok(Scoped::from_parts(service, def_site, use_site, None))
}

type RealmWatchers = FastHashMap<RealmId, FastHashMap<u64, Weak<FiberInner>>>;
type ContenderBucket = FastHashMap<u64, (Fiber, u64)>;

pub(crate) struct ServiceRegistryInner {
  interner: NameInterner,
  slots: ArcSwap<FastHashMap<(SlotId, RealmId), Arc<ServiceImpl>>>,
  slots_write: Mutex<()>,
  service_epoch: AtomicU64,
  contenders: Mutex<FastHashMap<(u64, RealmId), ContenderBucket>>,
  watchers: RwLock<FastHashMap<u64, RealmWatchers>>,
}

impl ServiceRegistryInner {
  pub(crate) fn new() -> Self {
    Self {
      interner: NameInterner::new(),
      slots: ArcSwap::from_pointee(FastHashMap::default()),
      slots_write: Mutex::new(()),
      service_epoch: AtomicU64::new(1),
      contenders: Mutex::new(FastHashMap::default()),
      watchers: RwLock::new(FastHashMap::default()),
    }
  }

  #[inline]
  fn bump_epoch(&self) {
    self.service_epoch.fetch_add(1, Ordering::Release);
  }

  #[inline]
  pub(crate) fn lookup_name_id(&self, name: &str) -> Option<u64> {
    self.interner.lookup(name)
  }

  pub(crate) fn watcher_bucket_count(&self) -> usize {
    read(&self.watchers).len()
  }

  pub(crate) fn register_watchers(&self, fiber: &Fiber, ctx: &Context, inject: &Inject) {
    if inject.is_empty() {
      return;
    }
    let mut watchers = write(&self.watchers);
    let fid = fiber.id();
    let weak = Arc::downgrade(&fiber.inner);
    for name in inject.keys() {
      let nid = self.interner.intern_str(name);
      let realm = ctx.realm_id(name);
      watchers.entry(nid).or_default().entry(realm).or_default().insert(fid, Weak::clone(&weak));
    }
  }

  fn remove_watcher_locked(watchers: &mut FastHashMap<u64, RealmWatchers>, nid: u64, realm: RealmId, fid: u64) {
    if let Some(by_realm) = watchers.get_mut(&nid) {
      if let Some(bucket) = by_realm.get_mut(&realm) {
        bucket.remove(&fid);
        if bucket.is_empty() {
          by_realm.remove(&realm);
        }
      }
      if by_realm.is_empty() {
        watchers.remove(&nid);
      }
    }
  }

  pub(crate) fn update_watchers(&self, fiber: &Fiber, ctx: &Context, old_inject: &Inject, new_inject: &Inject) {
    if old_inject.is_empty() && new_inject.is_empty() {
      return;
    }
    let mut watchers = write(&self.watchers);
    let fid = fiber.id();
    for name in old_inject.keys() {
      if !new_inject.contains(name)
        && let Some(nid) = self.interner.lookup(name)
      {
        Self::remove_watcher_locked(&mut watchers, nid, ctx.realm_id(name), fid);
      }
    }
    if !new_inject.is_empty() {
      let weak = Arc::downgrade(&fiber.inner);
      for name in new_inject.keys() {
        if !old_inject.contains(name) {
          let nid = self.interner.intern_str(name);
          watchers.entry(nid).or_default().entry(ctx.realm_id(name)).or_default().insert(fid, Weak::clone(&weak));
        }
      }
    }
  }

  pub(crate) fn unregister_watchers(&self, fiber_id: u64, ctx: &Context, inject: &Inject) {
    if inject.is_empty() {
      return;
    }
    let mut watchers = write(&self.watchers);
    for name in inject.keys() {
      if let Some(nid) = self.interner.lookup(name) {
        Self::remove_watcher_locked(&mut watchers, nid, ctx.realm_id(name), fiber_id);
      }
    }
  }

  #[inline]
  fn get_impl_typed<S: Service>(&self, realm: RealmId, check_ctx: &Context) -> Option<Arc<ServiceImpl>> {
    let table = self.slots.load();
    let imp = table.get(&(SlotId::Typed(TypeId::of::<S>()), realm)).filter(|imp| imp.name == S::NAME).or_else(|| {
      let nid = self.interner.lookup(S::NAME)?;
      table.get(&(SlotId::Named(nid), realm))
    })?;
    imp.allows(check_ctx).then(|| Arc::clone(imp))
  }

  #[inline]
  fn get_impl_named(&self, name: &str, realm: RealmId, check_ctx: &Context) -> Option<Arc<ServiceImpl>> {
    let nid = self.interner.lookup(name)?;
    let table = self.slots.load();
    let imp = table.get(&(SlotId::Named(nid), realm))?;
    imp.allows(check_ctx).then(|| Arc::clone(imp))
  }

  pub(crate) fn resolve_impl(&self, ctx: &Context, name: &str) -> Option<Arc<ServiceImpl>> {
    self.get_impl_named(name, ctx.realm_id(name), ctx)
  }

  pub(crate) fn notify_service_change(&self, ctx: &Context, name: &str, name_id: u64, realm: RealmId, force_reeval: bool) {
    let mut candidates = Vec::new();
    let mut has_dead = false;
    {
      let watchers = read(&self.watchers);
      if let Some(by_realm) = watchers.get(&name_id)
        && let Some(bucket) = by_realm.get(&realm)
      {
        candidates.reserve(bucket.len());
        for weak in bucket.values() {
          if let Some(inner) = weak.upgrade() {
            candidates.push(Fiber::from_inner(inner));
          } else {
            has_dead = true;
          }
        }
      }
    }
    if has_dead {
      let mut watchers = write(&self.watchers);
      if let Some(by_realm) = watchers.get_mut(&name_id) {
        if let Some(bucket) = by_realm.get_mut(&realm) {
          bucket.retain(|_, w| w.strong_count() > 0);
          if bucket.is_empty() {
            by_realm.remove(&realm);
          }
        }
        if by_realm.is_empty() {
          watchers.remove(&name_id);
        }
      }
    }
    if !candidates.is_empty() {
      let imp = self.slots.load().get(&(SlotId::Named(name_id), realm)).cloned();
      for fiber in candidates {
        let available = imp.as_ref().is_some_and(|s| s.allows(&fiber.ctx()));
        fiber.on_slot_changed(name, available, force_reeval);
      }
    }
    if ctx.has_hooks_of::<ServiceEvent>() {
      let _ = ctx.events().emit::<ServiceEvent>(&ServiceChangePayload { name: name.to_owned(), realm });
    }
  }

  pub(crate) fn unregister_impl(&self, imp: &Arc<ServiceImpl>) -> bool {
    let named_key = (SlotId::Named(imp.name_id), imp.isolate);
    let removed = {
      let _g = lock(&self.slots_write);
      let cur = self.slots.load();
      if cur.get(&named_key).is_some_and(|s| s.id == imp.id) {
        let mut next = (**cur).clone();
        next.remove(&named_key);
        if let Some(tid) = imp.typed_key() {
          let typed_key = (SlotId::Typed(tid), imp.isolate);
          if next.get(&typed_key).is_some_and(|s| s.id == imp.id) {
            next.remove(&typed_key);
          }
        }
        self.slots.store(Arc::new(next));
        self.bump_epoch();
        true
      } else {
        false
      }
    };
    imp.ctx.fiber().remove_provision(imp.id);
    if removed {
      self.notify_service_change(&imp.ctx, &imp.name, imp.name_id, imp.isolate, false);
      for dep in imp.dependents_snapshot() {
        dep.trigger_reevaluate();
      }
    }
    removed
  }

  pub(crate) fn wake_contenders_if_vacant(&self, name_id: u64, realm: RealmId) {
    let vacant = !self.slots.load().contains_key(&(SlotId::Named(name_id), realm));
    if vacant && let Some(contenders) = lock(&self.contenders).remove(&(name_id, realm)) {
      for (fiber, generation) in contenders.into_values() {
        fiber.wake_as_contender(generation);
      }
    }
  }

  fn resolve_non_root<T: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, realm: RealmId, imp: Option<Arc<ServiceImpl>>) -> Result<(Scoped<T>, Option<ResolvedCache>), AccessError> {
    let (adm_fiber, optional) = check_admission_on(ctx, name).ok_or_else(|| AccessError::not_injected(name))?;
    if let Some(f) = &adm_fiber
      && !optional
      && !f.is_running_or_unloading()
    {
      return Err(AccessError::inactive_context(name));
    }
    if let Some(imp) = imp {
      let scoped = wrap_impl::<T>(name, &imp, &imp.state.load(), ctx.clone())?;
      return Ok((scoped, Some((imp, adm_fiber, optional))));
    }
    let bound = adm_fiber.as_ref().and_then(|f| f.bound_dependency(name, realm)).ok_or_else(|| AccessError::not_provided(name))?;
    let scoped = wrap_impl::<T>(name, &bound, &bound.state.load(), ctx.clone())?;
    Ok((scoped, None))
  }

  #[inline]
  fn resolve_service_with<T: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, realm: RealmId, imp: Option<Arc<ServiceImpl>>) -> Result<Scoped<T>, AccessError> {
    if ctx.fiber().is_root() {
      let imp = imp.ok_or_else(|| AccessError::not_provided(name))?;
      return wrap_impl::<T>(name, &imp, &imp.state.load(), ctx.clone());
    }
    self.resolve_non_root::<T>(ctx, name, realm, imp).map(|(s, _)| s)
  }

  #[inline]
  pub(crate) fn service_for<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, AccessError> {
    let realm = ctx.realm_id(S::NAME);
    let fiber = ctx.fiber();
    if fiber.is_root() {
      let imp = self.get_impl_typed::<S>(realm, ctx).ok_or_else(|| AccessError::not_provided(S::NAME))?;
      return wrap_impl::<S>(S::NAME, &imp, &imp.state.load(), ctx.clone());
    }

    let svc_epoch = self.service_epoch.load(Ordering::Acquire);
    let adm_epoch = ctx.root_admission_epoch();
    let cache_key = (TypeId::of::<S>(), realm, ctx.isolate_version(S::NAME));

    let cache = fiber.service_cache_load();
    if cache.service_epoch == svc_epoch
      && cache.admission_epoch == adm_epoch
      && let Some(entry) = cache.entries.get(&cache_key)
      && let Some(imp) = entry.imp.upgrade()
    {
      let st = imp.state.load();
      if st.allows(ctx) {
        let liveness = if entry.optional {
          Some(true)
        } else if let Some(weak) = &entry.ancestor {
          weak.upgrade().map(|inner| Fiber::from_inner(inner).is_running_or_unloading())
        } else {
          Some(fiber.is_running_or_unloading())
        };
        if let Some(active) = liveness {
          return if active { wrap_impl::<S>(S::NAME, &imp, &st, ctx.clone()) } else { Err(AccessError::inactive_context(S::NAME)) };
        }
      }
    }
    drop(cache);

    let (scoped, cacheable) = self.resolve_non_root::<S>(ctx, S::NAME, realm, self.get_impl_typed::<S>(realm, ctx))?;
    if let Some((imp, adm_fiber, optional)) = cacheable
      && self.service_epoch.load(Ordering::Acquire) == svc_epoch
      && ctx.root_admission_epoch() == adm_epoch
    {
      let ancestor = adm_fiber.filter(|f| f.id() != fiber.id()).map(|f| Arc::downgrade(&f.inner));
      fiber.store_service_cache(svc_epoch, adm_epoch, cache_key, CachedServiceEntry { imp: Arc::downgrade(&imp), optional, ancestor });
    }
    Ok(scoped)
  }

  #[inline]
  pub(crate) fn get_for<S: Service>(&self, ctx: &Context) -> Option<Scoped<S>> {
    let imp = self.get_impl_typed::<S>(ctx.realm_id(S::NAME), ctx)?;
    let st = imp.state.load();
    wrap_impl::<S>(S::NAME, &imp, &st, ctx.clone()).ok()
  }
}

#[derive(Clone)]
pub struct ServiceRegistry {
  ctx: Context,
  inner: Arc<ServiceRegistryInner>,
}

impl ServiceRegistry {
  pub(crate) fn new(ctx: Context, inner: Arc<ServiceRegistryInner>) -> Self {
    Self { ctx, inner }
  }

  pub fn events(&self) -> EventEmitter {
    self.ctx.events()
  }

  #[doc(hidden)]
  pub fn interned_name_count(&self) -> usize {
    self.inner.interner.to_id.load().len()
  }

  pub fn on_service<F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static>(&self, listener: F) -> Result<Disposable, CoreError> {
    self.ctx.events().on::<ServiceEvent, _>(listener, EventOptions::default())
  }

  #[inline]
  pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
    self.inner.service_for::<S>(&self.ctx)
  }

  pub fn service_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<T>, AccessError> {
    let realm = self.ctx.realm_id(name);
    self.inner.resolve_service_with::<T>(&self.ctx, name, realm, self.inner.get_impl_named(name, realm, &self.ctx))
  }

  #[inline]
  pub fn get<S: Service>(&self) -> Option<Scoped<S>> {
    self.inner.get_for::<S>(&self.ctx)
  }

  pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
    let imp = self.inner.get_impl_named(name, self.ctx.realm_id(name), &self.ctx)?;
    let st = imp.state.load();
    wrap_impl::<T>(name, &imp, &st, self.ctx.clone()).ok()
  }

  pub fn set<S: Service>(&self, value: Arc<S>) -> Result<(), AccessError> {
    let name = S::NAME;
    let tid = TypeId::of::<S>();
    let realm = self.ctx.realm_id(name);
    let name_id = self.inner.interner.lookup(name).ok_or_else(|| AccessError::cannot_set_without_provide(name))?;
    let val: AnyArc = value;
    let check: Option<ValueCheckFn> = Some(typed_check::<S>);
    let _old_val = {
      let _g = lock(&self.inner.slots_write);
      let cur = self.inner.slots.load();
      let named_key = (SlotId::Named(name_id), realm);
      let imp = cur.get(&named_key).ok_or_else(|| AccessError::cannot_set_without_provide(name))?;
      if imp.owner_fiber_id() != self.ctx.fiber().id() {
        return Err(AccessError::cannot_set_in_multiple_fibers(name));
      }
      let imp = Arc::clone(imp);
      let (old_tid, old_val) = imp.replace_state(val, Some(tid), check);
      if old_tid != Some(tid) {
        let mut next = (**cur).clone();
        if let Some(old_tid) = old_tid {
          let old_key = (SlotId::Typed(old_tid), realm);
          if next.get(&old_key).is_some_and(|s| s.id == imp.id) {
            next.remove(&old_key);
          }
        }
        next.insert((SlotId::Typed(tid), realm), imp);
        self.inner.slots.store(Arc::new(next));
      }
      self.inner.bump_epoch();
      old_val
    };
    self.inner.notify_service_change(&self.ctx, name, name_id, realm, true);
    Ok(())
  }

  pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    self.provide_inner(Cow::Borrowed(S::NAME), Some(TypeId::of::<S>()), service, Some(typed_check::<S>))
  }

  pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.provide_inner(Cow::Owned(name.into()), None, value, None)
  }

  pub fn notify(&self, names: &[&str]) {
    if !names.is_empty() {
      self.inner.bump_epoch();
    }
    for &n in names {
      if let Some(nid) = self.inner.interner.lookup(n) {
        self.inner.notify_service_change(&self.ctx, n, nid, self.ctx.realm_id(n), true);
      }
    }
  }

  fn provide_inner(&self, name: Cow<'static, str>, typed_key: Option<TypeId>, value: AnyArc, check: Option<ValueCheckFn>) -> Result<Disposable, CoreError> {
    let owner = self.ctx.clone();
    let realm = owner.realm_id(&name);
    let name_id = self.inner.interner.intern(name.clone());
    if !owner.fiber().is_root() {
      owner.root().components().validate_provide(&owner, &name)?;
    }
    let imp = ServiceImpl::new(name.clone(), name_id, typed_key, value, owner.clone(), realm, check);
    let inner = Arc::clone(&self.inner);
    let owner_e = owner.clone();
    let label = name.clone();
    owner.fiber().effect_in_context(
      &owner,
      move || {
        {
          let _g = lock(&inner.slots_write);
          let cur = inner.slots.load();
          let named_key = (SlotId::Named(name_id), realm);
          if let Some(ex) = cur.get(&named_key) {
            if ex.owner_fiber_id() != owner_e.fiber().id() && !owner_e.fiber().is_root() {
              let fiber = owner_e.fiber().clone();
              let fid = fiber.id();
              let generation = owner_e.generation();
              lock(&inner.contenders).entry((name_id, realm)).or_default().insert(fid, (fiber, generation));
            }
            return Err(AccessError::already_registered(name.as_ref(), &ex.ctx.fiber().name()).into());
          }
          let mut next = (**cur).clone();
          next.insert(named_key, Arc::clone(&imp));
          if let Some(tid) = typed_key {
            next.insert((SlotId::Typed(tid), realm), Arc::clone(&imp));
          }
          inner.slots.store(Arc::new(next));
          inner.bump_epoch();
        }
        owner_e.fiber().add_provision(Arc::clone(&imp));
        inner.notify_service_change(&owner_e, &name, name_id, realm, false);
        let inner_d = Arc::clone(&inner);
        let imp_d = Arc::clone(&imp);
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            if inner_d.unregister_impl(&imp_d) && imp_d.has_dependents() {
              imp_d.wait_until_released().await;
            }
            inner_d.wake_contenders_if_vacant(imp_d.name_id, imp_d.isolate);
            Ok(())
          })
        }))
      },
      Some(label.as_ref()),
    )
  }
}

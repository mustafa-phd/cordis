//! Typed service trait, explicit `Scoped<T>` handles, admission, and `ServiceRegistry`.

use crate::component::Inject;
use crate::context::{Context, RealmId};
#[cfg(target_arch = "wasm32")]
use crate::effect::push_waker_dedup;
use crate::effect::{Disposable, EffectOutput};
use crate::error::{AccessError, CoreError};
use crate::events::{EventEmitter, EventKey, EventOptions, SyncMode};
use crate::fast_hash::FastHashMap;
use crate::fiber::{CachedAdmission, Fiber, FiberInner, FiberState};
use crate::lock::{lock, read, write};
use arc_swap::ArcSwap;
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
#[cfg(target_arch = "wasm32")]
use std::task::{Poll, Waker};

type AnyArc = Arc<dyn Any + Send + Sync>;
pub type CheckFn = Arc<dyn Fn(&Context) -> bool + Send + Sync>;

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
      (!f.has_provision_in_realm(Self::NAME, l.def_site.realm_of(Self::NAME))).then(|| f.inject_metadata::<Self::Metadata>(Self::NAME))?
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

  pub fn shadow_ctx(&self) -> Context {
    self.use_site.with_shadow(self.def_site())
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

#[derive(Debug, Clone)]
pub struct ServiceChangePayload {
  pub name: String,
  pub realm: RealmId,
}

pub struct ServiceImpl {
  pub(crate) id: u64,
  pub(crate) name: String,
  pub(crate) typed_key: Option<TypeId>,
  pub(crate) ctx: Context,
  pub(crate) isolate: RealmId,
  pub(crate) check: Option<CheckFn>,
  value: RwLock<AnyArc>,
  dependents: Mutex<FastHashMap<u64, Fiber>>,
  #[cfg(not(target_arch = "wasm32"))]
  release_notify: tokio::sync::Notify,
  #[cfg(target_arch = "wasm32")]
  release_waiters: Mutex<Vec<Waker>>,
}

impl ServiceImpl {
  fn new(name: String, typed_key: Option<TypeId>, value: AnyArc, ctx: Context, isolate: RealmId, check: Option<CheckFn>) -> Arc<Self> {
    Arc::new(Self {
      id: NEXT_IMPL_ID.fetch_add(1, Ordering::Relaxed),
      name,
      typed_key,
      ctx,
      isolate,
      check,
      value: RwLock::new(value),
      dependents: Mutex::new(FastHashMap::default()),
      #[cfg(not(target_arch = "wasm32"))]
      release_notify: tokio::sync::Notify::new(),
      #[cfg(target_arch = "wasm32")]
      release_waiters: Mutex::new(Vec::new()),
    })
  }

  pub(crate) fn resolve_value(&self) -> AnyArc {
    Arc::clone(&read(&self.value))
  }

  pub(crate) fn set_value(&self, val: AnyArc) {
    *write(&self.value) = val;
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
      #[cfg(not(target_arch = "wasm32"))]
      self.release_notify.notify_waiters();
      #[cfg(target_arch = "wasm32")]
      for w in std::mem::take(&mut *lock(&self.release_waiters)) {
        w.wake();
      }
    }
    removed
  }

  pub(crate) async fn wait_until_released(&self) {
    #[cfg(not(target_arch = "wasm32"))]
    {
      loop {
        let notified = self.release_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !self.has_dependents() {
          return;
        }
        notified.await;
      }
    }
    #[cfg(target_arch = "wasm32")]
    {
      futures_util::future::poll_fn(|cx| {
        if !self.has_dependents() {
          return Poll::Ready(());
        }
        push_waker_dedup(&mut lock(&self.release_waiters), cx.waker());
        if !self.has_dependents() { Poll::Ready(()) } else { Poll::Pending }
      })
      .await;
    }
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
  if fiber.has_provision_in_realm(name, ctx.realm_of(name)) {
    return Some((Some(fiber.clone()), false));
  }
  if ctx.isolate_version(name) == fiber.ctx().isolate_version(name) {
    for key in std::iter::once(name).chain(name.split_once('.').map(|(p, _)| p)) {
      if let Some(required) = fiber.inject_requirement(key) {
        return Some((Some(fiber.clone()), !required));
      }
    }
  }
  None
}

pub fn locate(ctx: &Context, name: &str) -> Option<Located> {
  let use_site = ctx.use_site();
  let def_site = ctx.def_site();
  let caller = def_site.clone();
  let iso_ver = def_site.isolate_version(name);
  let mk = |fiber, ds, optional| Located { fiber, def_site: ds, use_site: use_site.clone(), caller: caller.clone(), optional };
  if let Some((f, opt)) = check_admission_on(&def_site, name) {
    return Some(mk(f, def_site, opt));
  }
  if iso_ver != def_site.fiber().ctx().isolate_version(name) {
    return None;
  }
  let mut cur = def_site.fiber().parent();
  while let Some(p) = cur {
    let p_def = p.def_site();
    if p_def.isolate_version(name) != iso_ver {
      break;
    }
    if p_def.fiber().is_root() {
      return p_def.fiber().has_provision_in_realm(name, p_def.realm_of(name)).then(|| mk(Some(p_def.fiber().clone()), p_def, false));
    }
    if let Some((f, opt)) = check_admission_on(&p_def, name) {
      return Some(mk(f, p_def, opt));
    }
    cur = p_def.fiber().parent();
  }
  None
}

#[derive(Clone)]
struct ServiceEntry {
  imp: Arc<ServiceImpl>,
  value: AnyArc,
}

#[derive(Clone, Default)]
struct ServiceSnapshot {
  by_realm: HashMap<(String, RealmId), ServiceEntry>,
  by_typed: FastHashMap<(TypeId, RealmId), ServiceEntry>,
  by_typed_root: FastHashMap<TypeId, ServiceEntry>,
}

impl ServiceSnapshot {
  #[inline]
  fn get_typed<S: Service>(&self, realm: RealmId, check_ctx: &Context) -> Option<&ServiceEntry> {
    self
      .by_typed
      .get(&(TypeId::of::<S>(), realm))
      .filter(|e| e.imp.name == S::NAME)
      .or_else(|| self.by_realm.get(&(S::NAME.to_owned(), realm)))
      .filter(|e| e.imp.check.as_ref().is_none_or(|c| c(check_ctx)))
  }

  #[inline]
  fn get_typed_root<S: Service>(&self, check_ctx: &Context) -> Option<&ServiceEntry> {
    self
      .by_typed_root
      .get(&TypeId::of::<S>())
      .filter(|e| e.imp.name == S::NAME)
      .or_else(|| {
        let root_realm = check_ctx.realm_of(S::NAME)?;
        self.by_realm.get(&(S::NAME.to_owned(), root_realm))
      })
      .filter(|e| e.imp.check.as_ref().is_none_or(|c| c(check_ctx)))
  }

  fn remove_typed(&mut self, tid: TypeId, realm: RealmId, imp_id: u64) {
    if self.by_typed.get(&(tid, realm)).is_some_and(|e| e.imp.id == imp_id) {
      self.by_typed.remove(&(tid, realm));
    }
    if self.by_typed_root.get(&tid).is_some_and(|e| e.imp.id == imp_id) {
      self.by_typed_root.remove(&tid);
    }
  }

  fn insert_typed(&mut self, tid: TypeId, realm: RealmId, is_root: bool, entry: ServiceEntry) {
    self.by_typed.insert((tid, realm), entry.clone());
    if is_root {
      self.by_typed_root.insert(tid, entry);
    }
  }
}

#[inline]
fn wrap_entry<T: Any + Send + Sync + 'static>(name: &str, entry: &ServiceEntry, use_site: Context, caller: Option<Context>) -> Result<Scoped<T>, AccessError> {
  let service = Arc::clone(&entry.value).downcast::<T>().map_err(|_| AccessError::type_mismatch(name, std::any::type_name::<T>()))?;
  let def_site = (!entry.imp.ctx.ptr_eq(&use_site)).then(|| entry.imp.ctx.clone());
  let caller = caller.filter(|c| !c.ptr_eq(&use_site));
  Ok(Scoped::from_parts(service, def_site, use_site, caller))
}

type RealmWatchers = FastHashMap<Option<RealmId>, FastHashMap<u64, Weak<FiberInner>>>;

pub(crate) struct ServiceRegistryInner {
  snapshot: ArcSwap<ServiceSnapshot>,
  write_lock: Mutex<()>,
  contenders: Mutex<HashMap<(String, RealmId), Vec<Fiber>>>,
  watchers: RwLock<FastHashMap<String, RealmWatchers>>,
}

impl ServiceRegistryInner {
  pub(crate) fn new() -> Self {
    Self { snapshot: ArcSwap::from_pointee(ServiceSnapshot::default()), write_lock: Mutex::new(()), contenders: Mutex::new(HashMap::new()), watchers: RwLock::new(FastHashMap::default()) }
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
      let realm = ctx.isolated_realm(name);
      watchers.entry(name.to_owned()).or_default().entry(realm).or_default().insert(fid, Weak::clone(&weak));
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
        && let Some(by_realm) = watchers.get_mut(name)
      {
        let realm = ctx.isolated_realm(name);
        if let Some(bucket) = by_realm.get_mut(&realm) {
          bucket.remove(&fid);
          if bucket.is_empty() {
            by_realm.remove(&realm);
          }
        }
        if by_realm.is_empty() {
          watchers.remove(name);
        }
      }
    }
    if !new_inject.is_empty() {
      let weak = Arc::downgrade(&fiber.inner);
      for name in new_inject.keys() {
        if !old_inject.contains(name) {
          let realm = ctx.isolated_realm(name);
          watchers.entry(name.to_owned()).or_default().entry(realm).or_default().insert(fid, Weak::clone(&weak));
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
      if let Some(by_realm) = watchers.get_mut(name) {
        let realm = ctx.isolated_realm(name);
        if let Some(bucket) = by_realm.get_mut(&realm) {
          bucket.remove(&fiber_id);
          if bucket.is_empty() {
            by_realm.remove(&realm);
          }
        }
        if by_realm.is_empty() {
          watchers.remove(name);
        }
      }
    }
  }

  pub(crate) fn resolve_impl(&self, ctx: &Context, name: &str) -> Option<Arc<ServiceImpl>> {
    let realm = ctx.realm_of(name)?;
    self.snapshot.load().by_realm.get(&(name.to_owned(), realm)).filter(|e| e.imp.check.as_ref().is_none_or(|c| c(ctx))).map(|e| Arc::clone(&e.imp))
  }

  pub(crate) fn notify_service_change(&self, ctx: &Context, name: &str, realm: RealmId, force_reeval: bool) {
    let is_root_realm = ctx.is_root_realm(name, realm);
    let mut candidates = Vec::new();
    let mut has_dead = false;
    {
      let watchers = read(&self.watchers);
      if let Some(by_realm) = watchers.get(name) {
        let mut collect = |bucket: &FastHashMap<u64, Weak<FiberInner>>| {
          candidates.reserve(bucket.len());
          for weak in bucket.values() {
            if let Some(inner) = weak.upgrade() {
              candidates.push(Fiber::from_inner(inner));
            } else {
              has_dead = true;
            }
          }
        };
        if let Some(b) = by_realm.get(&Some(realm)) {
          collect(b);
        }
        if is_root_realm && let Some(b) = by_realm.get(&None) {
          collect(b);
        }
      }
    }
    if has_dead {
      let mut watchers = write(&self.watchers);
      if let Some(by_realm) = watchers.get_mut(name) {
        for key in [Some(realm), None] {
          if let Some(bucket) = by_realm.get_mut(&key) {
            bucket.retain(|_, w| w.strong_count() > 0);
            if bucket.is_empty() {
              by_realm.remove(&key);
            }
          }
        }
        if by_realm.is_empty() {
          watchers.remove(name);
        }
      }
    }
    if !candidates.is_empty() {
      let snap = self.snapshot.load();
      let entry = snap.by_realm.get(&(name.to_owned(), realm));
      for fiber in candidates {
        let available = entry.is_some_and(|e| e.imp.check.as_ref().is_none_or(|c| c(&fiber.ctx())));
        fiber.on_slot_changed(name, available, force_reeval);
      }
    }
    let _ = ctx.events().emit::<ServiceEvent>(&ServiceChangePayload { name: name.to_owned(), realm });
  }

  pub(crate) fn unregister_impl(&self, imp: &Arc<ServiceImpl>) -> bool {
    let key = (imp.name.clone(), imp.isolate);
    let removed = {
      let _g = lock(&self.write_lock);
      let cur = self.snapshot.load();
      cur
        .by_realm
        .get(&key)
        .is_some_and(|e| e.imp.id == imp.id)
        .then(|| {
          let mut n = (**cur).clone();
          n.by_realm.remove(&key);
          if let Some(tid) = imp.typed_key {
            n.remove_typed(tid, imp.isolate, imp.id);
          }
          self.snapshot.store(Arc::new(n));
        })
        .is_some()
    };
    imp.ctx.fiber().remove_provision(imp.id, &imp.name, imp.isolate);
    if removed {
      self.notify_service_change(&imp.ctx, &imp.name, imp.isolate, false);
      for dep in imp.dependents_snapshot() {
        dep.trigger_reevaluate();
      }
    }
    removed
  }

  pub(crate) fn wake_contenders_if_vacant(&self, name: &str, realm: RealmId) {
    if !self.snapshot.load().by_realm.contains_key(&(name.to_owned(), realm))
      && let Some(list) = lock(&self.contenders).remove(&(name.to_owned(), realm))
    {
      for f in list {
        if f.state() == FiberState::Failed {
          let _ = f.restart();
        }
      }
    }
  }

  #[inline]
  pub(crate) fn service_for<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, AccessError> {
    if !ctx.has_shadow() {
      let fiber = ctx.fiber();
      if fiber.is_root() {
        let snap = self.snapshot.load();
        let entry = match ctx.isolated_realm(S::NAME) {
          None => snap.get_typed_root::<S>(ctx),
          Some(realm) => snap.get_typed::<S>(realm, ctx),
        };
        if let Some(entry) = entry {
          return wrap_entry::<S>(S::NAME, entry, ctx.clone(), None);
        }
      } else if let Some(cached) = fiber.admission_cache().load().get(&TypeId::of::<S>())
        && cached.iso_ver == ctx.isolate_version(S::NAME)
        && cached.admitting_fiber.as_ref().is_none_or(|f| cached.admitting_epoch == f.admission_epoch() && (cached.optional || f.is_running_or_unloading()))
        && let Some(entry) = self.snapshot.load().get_typed::<S>(cached.realm, cached.admitting_def_site.as_ref().unwrap_or(ctx))
      {
        return wrap_entry::<S>(S::NAME, entry, ctx.clone(), None);
      }
    }
    let l = locate(ctx, S::NAME).ok_or_else(|| AccessError::not_injected(S::NAME))?;
    if let Some(f) = &l.fiber
      && !l.optional
      && !f.is_running_or_unloading()
    {
      return Err(AccessError::inactive_context(S::NAME));
    }
    if let Some(realm) = l.def_site.realm_of_typed::<S>()
      && let Some(entry) = self.snapshot.load().get_typed::<S>(realm, &l.def_site)
    {
      let res = wrap_entry::<S>(S::NAME, entry, l.use_site, Some(l.caller));
      if res.is_ok() && !ctx.has_shadow() && !ctx.fiber().is_root() {
        ctx.fiber().cache_admission_typed(
          TypeId::of::<S>(),
          CachedAdmission {
            iso_ver: ctx.isolate_version(S::NAME),
            realm,
            admitting_epoch: l.fiber.as_ref().map_or(0, Fiber::admission_epoch),
            admitting_fiber: l.fiber,
            optional: l.optional,
            admitting_def_site: (!l.def_site.ptr_eq(ctx)).then_some(l.def_site),
          },
        );
      }
      return res;
    }
    if let Some(imp) = l.fiber.as_ref().and_then(|f| f.bound_dependency(S::NAME, l.def_site.realm_of(S::NAME))) {
      return ServiceRegistry::wrap_scoped(S::NAME, imp, l.use_site, l.caller);
    }
    Err(AccessError::not_provided(S::NAME))
  }

  #[inline]
  pub(crate) fn get_for<S: Service>(&self, ctx: &Context) -> Option<Scoped<S>> {
    if !ctx.has_shadow() {
      let snap = self.snapshot.load();
      let entry = match ctx.isolated_realm(S::NAME) {
        None => snap.get_typed_root::<S>(ctx),
        Some(realm) => snap.get_typed::<S>(realm, ctx),
      };
      if let Some(entry) = entry {
        return wrap_entry::<S>(S::NAME, entry, ctx.clone(), None).ok();
      }
    }
    let def_site = ctx.def_site();
    let realm = def_site.realm_of_typed::<S>()?;
    let snap = self.snapshot.load();
    let entry = snap.get_typed::<S>(realm, &def_site)?;
    wrap_entry::<S>(S::NAME, entry, ctx.use_site(), Some(def_site)).ok()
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

  pub fn on_service<F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static>(&self, listener: F) -> Result<Disposable, CoreError> {
    self.ctx.events().on::<ServiceEvent, _>(listener, EventOptions::default())
  }

  #[inline]
  pub fn service<S: Service>(&self) -> Result<Scoped<S>, AccessError> {
    self.inner.service_for::<S>(&self.ctx)
  }

  pub fn service_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<T>, AccessError> {
    let l = locate(&self.ctx, name).ok_or_else(|| AccessError::not_injected(name))?;
    self.finish_service::<T>(name, self.inner.resolve_impl(&l.def_site, name), l)
  }

  #[inline]
  pub fn get<S: Service>(&self) -> Option<Scoped<S>> {
    self.inner.get_for::<S>(&self.ctx)
  }

  pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
    Self::wrap_scoped(name, self.inner.resolve_impl(&self.ctx.def_site(), name)?, self.ctx.use_site(), self.ctx.def_site()).ok()
  }

  pub fn set<S: Service>(&self, value: Arc<S>) -> Result<(), AccessError> {
    let name = S::NAME;
    let tid = TypeId::of::<S>();
    let owner = self.ctx.use_site();
    let realm = owner.realm_of(name).ok_or_else(|| AccessError::cannot_set_without_provide(name))?;
    let val: AnyArc = value;
    {
      let _g = lock(&self.inner.write_lock);
      let cur = self.inner.snapshot.load();
      let key = (name.to_owned(), realm);
      let ex = cur.by_realm.get(&key).ok_or_else(|| AccessError::cannot_set_without_provide(name))?;
      if ex.imp.owner_fiber_id() != owner.fiber().id() {
        return Err(AccessError::cannot_set_in_multiple_fibers(name));
      }
      ex.imp.set_value(Arc::clone(&val));
      let updated = ServiceEntry { imp: Arc::clone(&ex.imp), value: val };
      let mut next = (**cur).clone();
      next.by_realm.insert(key, updated.clone());
      if let Some(old_tid) = ex.imp.typed_key
        && tid != old_tid
      {
        next.remove_typed(old_tid, realm, ex.imp.id);
      }
      if ex.imp.typed_key == Some(tid) {
        next.insert_typed(tid, realm, owner.is_root_realm(name, realm), updated);
      }
      self.inner.snapshot.store(Arc::new(next));
    }
    self.inner.notify_service_change(&owner, name, realm, true);
    Ok(())
  }

  pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> {
    let s = Arc::clone(&service);
    self.provide_inner(S::NAME.to_owned(), Some(TypeId::of::<S>()), service, Some(Arc::new(move |c| s.check(c))))
  }

  pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> {
    self.provide_inner(name.into(), None, value, None)
  }

  pub fn notify(&self, names: &[&str]) {
    for &n in names {
      if let Some(r) = self.ctx.realm_of(n) {
        self.inner.notify_service_change(&self.ctx, n, r, true);
      }
    }
  }

  fn wrap_scoped<T: Any + Send + Sync + 'static>(name: &str, imp: Arc<ServiceImpl>, use_site: Context, caller: Context) -> Result<Scoped<T>, AccessError> {
    let typed = imp.resolve_value().downcast::<T>().map_err(|_| AccessError::type_mismatch(name, std::any::type_name::<T>()))?;
    Ok(Scoped::new(typed, imp.ctx.clone(), use_site, caller))
  }

  fn finish_service<T: Any + Send + Sync + 'static>(&self, name: &str, imp: Option<Arc<ServiceImpl>>, l: Located) -> Result<Scoped<T>, AccessError> {
    if let Some(f) = &l.fiber
      && !l.optional
      && !f.is_running_or_unloading()
    {
      return Err(AccessError::inactive_context(name));
    }
    let resolved = imp.or_else(|| l.fiber.as_ref().and_then(|f| f.bound_dependency(name, l.def_site.realm_of(name))));
    Self::wrap_scoped(name, resolved.ok_or_else(|| AccessError::not_provided(name))?, l.use_site, l.caller)
  }

  fn provide_inner(&self, name: String, typed_key: Option<TypeId>, value: AnyArc, check: Option<CheckFn>) -> Result<Disposable, CoreError> {
    let owner = self.ctx.use_site();
    let realm = match typed_key {
      Some(tid) => owner.realm_of_or_init_typed(&name, tid),
      None => owner.realm_of_or_init(&name),
    };
    let is_root_realm = owner.is_root_realm(&name, realm);
    if !owner.fiber().is_root() {
      owner.root().components().validate_provide(&owner, &name)?;
    }
    let imp = ServiceImpl::new(name.clone(), typed_key, Arc::clone(&value), owner.clone(), realm, check);
    let entry = ServiceEntry { imp: Arc::clone(&imp), value };
    let inner = Arc::clone(&self.inner);
    let owner_e = owner.clone();
    let label = format!("provide({name})");
    owner.fiber().effect_in_context(
      &owner,
      move || {
        {
          let _g = lock(&inner.write_lock);
          let cur = inner.snapshot.load();
          if let Some(ex) = cur.by_realm.get(&(name.clone(), realm)) {
            if ex.imp.owner_fiber_id() != owner_e.fiber().id() && !owner_e.fiber().is_root() {
              let mut c = lock(&inner.contenders);
              let list = c.entry((name.clone(), realm)).or_default();
              if !list.iter().any(|f| f.id() == owner_e.fiber().id()) {
                list.push(owner_e.fiber().clone());
              }
            }
            return Err(AccessError::already_registered(&name, &ex.imp.ctx.fiber().name()).into());
          }
          let mut next = (**cur).clone();
          next.by_realm.insert((name.clone(), realm), entry.clone());
          if let Some(tid) = typed_key {
            next.insert_typed(tid, realm, is_root_realm, entry);
          }
          inner.snapshot.store(Arc::new(next));
        }
        owner_e.fiber().add_provision(Arc::clone(&imp));
        inner.notify_service_change(&owner_e, &name, realm, false);
        let inner_d = Arc::clone(&inner);
        let imp_d = Arc::clone(&imp);
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            if inner_d.unregister_impl(&imp_d) && imp_d.has_dependents() {
              imp_d.wait_until_released().await;
            }
            inner_d.wake_contenders_if_vacant(&imp_d.name, imp_d.isolate);
            Ok(())
          })
        }))
      },
      Some(&label),
    )
  }
}

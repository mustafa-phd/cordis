//! Typed service trait, explicit `Scoped<T>` handles, admission, and `ServiceRegistry`.

use crate::component::Inject;
use crate::context::{Context, RealmId};
#[cfg(target_arch = "wasm32")]
use crate::effect::push_waker_dedup;
use crate::effect::{Disposable, EffectOutput};
use crate::error::{AccessError, CoreError};
use crate::events::{EventEmitter, EventKey, EventOptions, SyncMode};
use crate::fast_hash::FastHashMap;
use crate::fiber::{Fiber, FiberInner};
use crate::lock::{lock, read, write};
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId};
use std::borrow::Cow;
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
#[cfg(target_arch = "wasm32")]
use std::task::{Poll, Waker};

type AnyArc = Arc<dyn Any + Send + Sync>;
pub type CheckFn = Arc<dyn Fn(&Context) -> bool + Send + Sync>;
type ValueCheckFn = fn(&(dyn Any + Send + Sync), &Context) -> bool;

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

pub struct ServiceImpl {
  pub(crate) id: u64,
  pub(crate) name: Cow<'static, str>,
  pub(crate) name_id: u64,
  pub(crate) ctx: Context,
  pub(crate) isolate: RealmId,
  state: RwLock<ServiceImplState>,
  dependents: Mutex<FastHashMap<u64, Fiber>>,
  #[cfg(not(target_arch = "wasm32"))]
  release_notify: tokio::sync::Notify,
  #[cfg(target_arch = "wasm32")]
  release_waiters: Mutex<Vec<Waker>>,
}

impl ServiceImpl {
  fn new(name: Cow<'static, str>, name_id: u64, typed_key: Option<TypeId>, value: AnyArc, ctx: Context, isolate: RealmId, check: Option<ValueCheckFn>) -> Arc<Self> {
    Arc::new(Self {
      id: NEXT_IMPL_ID.fetch_add(1, Ordering::Relaxed),
      name,
      name_id,
      ctx,
      isolate,
      state: RwLock::new(ServiceImplState { value, typed_key, check }),
      dependents: Mutex::new(FastHashMap::default()),
      #[cfg(not(target_arch = "wasm32"))]
      release_notify: tokio::sync::Notify::new(),
      #[cfg(target_arch = "wasm32")]
      release_waiters: Mutex::new(Vec::new()),
    })
  }

  pub(crate) fn resolve_value(&self) -> AnyArc {
    Arc::clone(&read(&self.state).value)
  }

  pub(crate) fn typed_key(&self) -> Option<TypeId> {
    read(&self.state).typed_key
  }

  fn to_slot(self: &Arc<Self>) -> ServiceSlot {
    let st = read(&self.state);
    ServiceSlot { imp: Arc::clone(self), value: Arc::clone(&st.value), check: st.check }
  }

  fn replace_state(&self, value: AnyArc, typed_key: Option<TypeId>, check: Option<ValueCheckFn>) -> (Option<TypeId>, AnyArc) {
    let mut st = write(&self.state);
    let old_val = std::mem::replace(&mut st.value, value);
    let old_tid = std::mem::replace(&mut st.typed_key, typed_key);
    st.check = check;
    (old_tid, old_val)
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
  to_id: RwLock<FastHashMap<Cow<'static, str>, u64>>,
}

impl NameInterner {
  fn new() -> Self {
    Self { next_id: AtomicU64::new(1), to_id: RwLock::new(FastHashMap::default()) }
  }

  #[inline]
  fn lookup(&self, name: &str) -> Option<u64> {
    read(&self.to_id).get(name).copied()
  }

  fn intern(&self, name: Cow<'static, str>) -> u64 {
    if let Some(&id) = read(&self.to_id).get(name.as_ref()) {
      return id;
    }
    let mut map = write(&self.to_id);
    if let Some(&id) = map.get(name.as_ref()) {
      return id;
    }
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    map.insert(name, id);
    id
  }

  fn intern_str(&self, name: &str) -> u64 {
    if let Some(&id) = read(&self.to_id).get(name) {
      return id;
    }
    let mut map = write(&self.to_id);
    if let Some(&id) = map.get(name) {
      return id;
    }
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    map.insert(Cow::Owned(name.to_owned()), id);
    id
  }
}

#[derive(Clone)]
struct ServiceSlot {
  imp: Arc<ServiceImpl>,
  value: AnyArc,
  check: Option<ValueCheckFn>,
}

impl ServiceSlot {
  #[inline]
  fn allows(&self, ctx: &Context) -> bool {
    self.check.is_none_or(|c| c(self.value.as_ref(), ctx))
  }
}

#[inline]
fn wrap_slot<T: Any + Send + Sync + 'static>(name: &str, slot: &ServiceSlot, use_site: Context, caller: Option<Context>) -> Result<Scoped<T>, AccessError> {
  let service = Arc::clone(&slot.value).downcast::<T>().map_err(|_| AccessError::type_mismatch(name, std::any::type_name::<T>()))?;
  let def_site = (!slot.imp.ctx.ptr_eq(&use_site)).then(|| slot.imp.ctx.clone());
  let caller = caller.filter(|c| !c.ptr_eq(&use_site));
  Ok(Scoped::from_parts(service, def_site, use_site, caller))
}

type RealmWatchers = FastHashMap<RealmId, FastHashMap<u64, Weak<FiberInner>>>;
type ContenderBucket = FastHashMap<u64, (Fiber, u64)>;

pub(crate) struct ServiceRegistryInner {
  interner: NameInterner,
  slots: RwLock<FastHashMap<(SlotId, RealmId), ServiceSlot>>,
  contenders: Mutex<FastHashMap<(u64, RealmId), ContenderBucket>>,
  watchers: RwLock<FastHashMap<u64, RealmWatchers>>,
}

impl ServiceRegistryInner {
  pub(crate) fn new() -> Self {
    Self { interner: NameInterner::new(), slots: RwLock::new(FastHashMap::default()), contenders: Mutex::new(FastHashMap::default()), watchers: RwLock::new(FastHashMap::default()) }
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

  pub(crate) fn update_watchers(&self, fiber: &Fiber, ctx: &Context, old_inject: &Inject, new_inject: &Inject) {
    if old_inject.is_empty() && new_inject.is_empty() {
      return;
    }
    let mut watchers = write(&self.watchers);
    let fid = fiber.id();
    for name in old_inject.keys() {
      if !new_inject.contains(name)
        && let Some(nid) = self.interner.lookup(name)
        && let Some(by_realm) = watchers.get_mut(&nid)
      {
        let realm = ctx.realm_id(name);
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
    if !new_inject.is_empty() {
      let weak = Arc::downgrade(&fiber.inner);
      for name in new_inject.keys() {
        if !old_inject.contains(name) {
          let nid = self.interner.intern_str(name);
          let realm = ctx.realm_id(name);
          watchers.entry(nid).or_default().entry(realm).or_default().insert(fid, Weak::clone(&weak));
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
      if let Some(nid) = self.interner.lookup(name)
        && let Some(by_realm) = watchers.get_mut(&nid)
      {
        let realm = ctx.realm_id(name);
        if let Some(bucket) = by_realm.get_mut(&realm) {
          bucket.remove(&fiber_id);
          if bucket.is_empty() {
            by_realm.remove(&realm);
          }
        }
        if by_realm.is_empty() {
          watchers.remove(&nid);
        }
      }
    }
  }

  #[inline]
  fn get_slot_typed<S: Service>(&self, realm: RealmId, check_ctx: &Context) -> Option<ServiceSlot> {
    let slot = {
      let table = read(&self.slots);
      table.get(&(SlotId::Typed(TypeId::of::<S>()), realm)).filter(|s| s.imp.name == S::NAME).cloned()
    };
    let slot = slot.or_else(|| {
      let nid = self.interner.lookup(S::NAME)?;
      read(&self.slots).get(&(SlotId::Named(nid), realm)).cloned()
    })?;
    slot.allows(check_ctx).then_some(slot)
  }

  #[inline]
  fn get_slot_named(&self, name: &str, realm: RealmId, check_ctx: &Context) -> Option<ServiceSlot> {
    let nid = self.interner.lookup(name)?;
    let slot = read(&self.slots).get(&(SlotId::Named(nid), realm)).cloned()?;
    slot.allows(check_ctx).then_some(slot)
  }

  pub(crate) fn resolve_impl(&self, ctx: &Context, name: &str) -> Option<Arc<ServiceImpl>> {
    let realm = ctx.realm_id(name);
    self.get_slot_named(name, realm, ctx).map(|s| s.imp)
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
      let slot = read(&self.slots).get(&(SlotId::Named(name_id), realm)).cloned();
      for fiber in candidates {
        let available = slot.as_ref().is_some_and(|s| s.allows(&fiber.ctx()));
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
      let mut table = write(&self.slots);
      if table.get(&named_key).is_some_and(|s| s.imp.id == imp.id) {
        table.remove(&named_key);
        if let Some(tid) = imp.typed_key() {
          let typed_key = (SlotId::Typed(tid), imp.isolate);
          if table.get(&typed_key).is_some_and(|s| s.imp.id == imp.id) {
            table.remove(&typed_key);
          }
        }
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
    let vacant = !read(&self.slots).contains_key(&(SlotId::Named(name_id), realm));
    if vacant && let Some(contenders) = lock(&self.contenders).remove(&(name_id, realm)) {
      for (fiber, generation) in contenders.into_values() {
        fiber.wake_as_contender(generation);
      }
    }
  }

  #[inline]
  pub(crate) fn service_for<S: Service>(&self, ctx: &Context) -> Result<Scoped<S>, AccessError> {
    let realm = ctx.realm_id(S::NAME);
    if ctx.fiber().is_root() {
      return match self.get_slot_typed::<S>(realm, ctx) {
        Some(slot) => wrap_slot::<S>(S::NAME, &slot, ctx.clone(), None),
        None => Err(AccessError::not_provided(S::NAME)),
      };
    }
    let l = locate(ctx, S::NAME).ok_or_else(|| AccessError::not_injected(S::NAME))?;
    if let Some(f) = &l.fiber
      && !l.optional
      && !f.is_running_or_unloading()
    {
      return Err(AccessError::inactive_context(S::NAME));
    }
    if let Some(slot) = self.get_slot_typed::<S>(realm, ctx) {
      return wrap_slot::<S>(S::NAME, &slot, ctx.clone(), None);
    }
    if let Some(imp) = l.fiber.as_ref().and_then(|f| f.bound_dependency(S::NAME, realm)) {
      return ServiceRegistry::wrap_scoped(S::NAME, imp, ctx.clone(), ctx.clone());
    }
    Err(AccessError::not_provided(S::NAME))
  }

  #[inline]
  pub(crate) fn get_for<S: Service>(&self, ctx: &Context) -> Option<Scoped<S>> {
    let realm = ctx.realm_id(S::NAME);
    let slot = self.get_slot_typed::<S>(realm, ctx)?;
    wrap_slot::<S>(S::NAME, &slot, ctx.clone(), None).ok()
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
    read(&self.inner.interner.to_id).len()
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
    if self.ctx.fiber().is_root() {
      return match self.inner.get_slot_named(name, realm, &self.ctx) {
        Some(slot) => wrap_slot::<T>(name, &slot, self.ctx.clone(), None),
        None => Err(AccessError::not_provided(name)),
      };
    }
    let l = locate(&self.ctx, name).ok_or_else(|| AccessError::not_injected(name))?;
    self.finish_service::<T>(name, realm, self.inner.get_slot_named(name, realm, &self.ctx), l)
  }

  #[inline]
  pub fn get<S: Service>(&self) -> Option<Scoped<S>> {
    self.inner.get_for::<S>(&self.ctx)
  }

  pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> {
    let realm = self.ctx.realm_id(name);
    let slot = self.inner.get_slot_named(name, realm, &self.ctx)?;
    wrap_slot::<T>(name, &slot, self.ctx.clone(), None).ok()
  }

  pub fn set<S: Service>(&self, value: Arc<S>) -> Result<(), AccessError> {
    let name = S::NAME;
    let tid = TypeId::of::<S>();
    let realm = self.ctx.realm_id(name);
    let name_id = self.inner.interner.lookup(name).ok_or_else(|| AccessError::cannot_set_without_provide(name))?;
    let val: AnyArc = value;
    let check: Option<ValueCheckFn> = Some(typed_check::<S>);
    let (_old_val, _old_named, _old_typed, _old_superseded) = {
      let mut table = write(&self.inner.slots);
      let named_key = (SlotId::Named(name_id), realm);
      let ex = table.get(&named_key).ok_or_else(|| AccessError::cannot_set_without_provide(name))?;
      if ex.imp.owner_fiber_id() != self.ctx.fiber().id() {
        return Err(AccessError::cannot_set_in_multiple_fibers(name));
      }
      let imp = Arc::clone(&ex.imp);
      let (old_tid, old_val) = imp.replace_state(Arc::clone(&val), Some(tid), check);
      let updated = ServiceSlot { imp: Arc::clone(&imp), value: val, check };
      let old_named = table.insert(named_key, updated.clone());
      let old_superseded = if let Some(old_tid) = old_tid
        && tid != old_tid
      {
        let old_key = (SlotId::Typed(old_tid), realm);
        if table.get(&old_key).is_some_and(|s| s.imp.id == imp.id) { table.remove(&old_key) } else { None }
      } else {
        None
      };
      let old_typed = table.insert((SlotId::Typed(tid), realm), updated);
      (old_val, old_named, old_typed, old_superseded)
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
    for &n in names {
      if let Some(nid) = self.inner.interner.lookup(n) {
        self.inner.notify_service_change(&self.ctx, n, nid, self.ctx.realm_id(n), true);
      }
    }
  }

  fn wrap_scoped<T: Any + Send + Sync + 'static>(name: &str, imp: Arc<ServiceImpl>, use_site: Context, caller: Context) -> Result<Scoped<T>, AccessError> {
    let typed = imp.resolve_value().downcast::<T>().map_err(|_| AccessError::type_mismatch(name, std::any::type_name::<T>()))?;
    Ok(Scoped::new(typed, imp.ctx.clone(), use_site, caller))
  }

  fn finish_service<T: Any + Send + Sync + 'static>(&self, name: &str, realm: RealmId, slot: Option<ServiceSlot>, l: Located) -> Result<Scoped<T>, AccessError> {
    if let Some(f) = &l.fiber
      && !l.optional
      && !f.is_running_or_unloading()
    {
      return Err(AccessError::inactive_context(name));
    }
    if let Some(slot) = slot {
      return wrap_slot::<T>(name, &slot, l.use_site, Some(l.caller));
    }
    let bound = l.fiber.as_ref().and_then(|f| f.bound_dependency(name, realm));
    Self::wrap_scoped(name, bound.ok_or_else(|| AccessError::not_provided(name))?, l.use_site, l.caller)
  }

  fn provide_inner(&self, name: Cow<'static, str>, typed_key: Option<TypeId>, value: AnyArc, check: Option<ValueCheckFn>) -> Result<Disposable, CoreError> {
    let owner = self.ctx.clone();
    let realm = owner.realm_id(&name);
    let name_id = self.inner.interner.intern(name.clone());
    if !owner.fiber().is_root() {
      owner.root().components().validate_provide(&owner, &name)?;
    }
    let imp = ServiceImpl::new(name.clone(), name_id, typed_key, value, owner.clone(), realm, check);
    let slot = imp.to_slot();
    let inner = Arc::clone(&self.inner);
    let owner_e = owner.clone();
    let label = name.clone();
    owner.fiber().effect_in_context(
      &owner,
      move || {
        {
          let mut table = write(&inner.slots);
          let named_key = (SlotId::Named(name_id), realm);
          if let Some(ex) = table.get(&named_key) {
            if ex.imp.owner_fiber_id() != owner_e.fiber().id() && !owner_e.fiber().is_root() {
              let fiber = owner_e.fiber().clone();
              let fid = fiber.id();
              let generation = owner_e.generation();
              lock(&inner.contenders).entry((name_id, realm)).or_default().insert(fid, (fiber, generation));
            }
            return Err(AccessError::already_registered(name.as_ref(), &ex.imp.ctx.fiber().name()).into());
          }
          table.insert(named_key, slot.clone());
          if let Some(tid) = typed_key {
            table.insert((SlotId::Typed(tid), realm), slot);
          }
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

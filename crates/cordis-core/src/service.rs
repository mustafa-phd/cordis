use crate::context::Context;
use crate::fiber::{Disposable, EffectEntry, Fiber, FiberInner, InternalDisposer};
use crate::reflect::{Inject, RealmId, check_admission, declared_provisions};
use crate::utils::lock::{lock, read, write};
use crate::utils::{AnyArc, CoreError, RealmMap};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId, type_name};
use std::collections::HashMap;
use std::fmt;
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use tokio::sync::Notify;

type ValueCheckFn = fn(&(dyn Any + Send + Sync), &Context) -> bool;
static NEXT_BINDING_ID: AtomicU64 = AtomicU64::new(1);

#[macro_export]
macro_rules! impl_service {
  ($ty:ty => $name:expr $(,)?) => {
    impl $crate::Service for $ty {
      const NAME: &'static str = $name;
      type Metadata = ();
    }
  };
  ($ty:ty => $name:expr, $meta:ty $(,)?) => {
    impl $crate::Service for $ty {
      const NAME: &'static str = $name;
      type Metadata = $meta;
    }
  };
}

fn typed_check<S: Service>(value: &(dyn Any + Send + Sync), ctx: &Context) -> bool {
  value.downcast_ref::<S>().is_some_and(|s| s.check(ctx))
}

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
    let target = caller.unwrap_or(use_site);
    let leading = check_admission(target, Self::NAME).and_then(|(f, _)| {
      let f = f?;
      let d = read(&f.inner.data);
      (!d.provisions.contains(Self::NAME, target.realm_id(Self::NAME))).then(|| d.inject.get_metadata::<Self::Metadata>(Self::NAME))?
    });
    self.merge_intercept(&use_site.collect_intercepts::<Self::Metadata>(Self::NAME, leading))
  }
  fn filter(&self, service_ctx: &Context, target: &Context) -> bool {
    service_ctx.realm_id(Self::NAME) == target.realm_id(Self::NAME)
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
  use_site: Context,
  caller: Option<Context>,
}
fns! {
  impl<T: ?Sized> Clone for Scoped<T> { fn clone(&self) -> Self { self.extend(Arc::clone(&self.service)) } }
  impl<T: Service> Scoped<T> { pub fn resolve_intercept(&self) -> T::Metadata { self.service.resolve_intercept_with_caller(&self.use_site, Some(self.caller())) } }
  impl<T: CallableService> Scoped<T> { pub fn call(&self, input: T::Input) -> T::Output { self.service.invoke(self, input) } }
  impl<T: ?Sized> Deref for Scoped<T> { type Target = T; fn deref(&self) -> &Self::Target { &self.service } }
  impl<T: ?Sized> fmt::Debug for Scoped<T> { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("Scoped").field("service", &type_name::<T>()).field("use_site", &self.use_site).field("caller", self.caller()).finish() } }
}
impl<T: ?Sized> Scoped<T> {
  fns! {
    pub fn into_inner(self) -> Arc<T> { self.service }
    pub fn inner(&self) -> &Arc<T> { &self.service }
    pub fn caller(&self) -> &Context { self.caller.as_ref().unwrap_or(&self.use_site) }
    pub fn extend<U: ?Sized>(&self, derived: Arc<U>) -> Scoped<U> { Scoped { service: derived, use_site: self.use_site.clone(), caller: self.caller.clone() } }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceChangePayload {
  pub name: String,
  pub realm: RealmId,
}
crate::event_key!(pub ServiceEvent => "service", ServiceChangePayload);

struct BindingValue {
  value: AnyArc,
  typed_key: Option<TypeId>,
  check: Option<ValueCheckFn>,
}
#[derive(Default)]
pub(super) struct ServiceDependents {
  unregistered: bool,
  pub(super) map: HashMap<u64, Fiber>,
}
pub(super) struct ServiceBinding {
  pub(super) id: u64,
  pub(super) name: Arc<str>,
  pub(super) ctx: Context,
  pub(super) realm: RealmId,
  val: RwLock<BindingValue>,
  pub(super) dependents: Mutex<ServiceDependents>,
  pub(super) release_notify: Notify,
}
impl ServiceBinding {
  fns! {
    pub(super) fn try_add_dependent(&self, fiber: &Fiber, svcs: &ServiceRegistryInner) -> bool {
      let mut d = lock(&self.dependents);
      if d.unregistered || !self.ctx.fiber().is_ready() || !svcs.has_binding_id(&self.name, self.realm, self.id) { return false; }
      d.map.entry(fiber.id()).or_insert_with(|| fiber.clone());
      true
    }
    pub(super) fn remove_dependent(&self, fiber_id: u64) { let empty = { let mut d = lock(&self.dependents); d.map.remove(&fiber_id).is_some() && d.map.is_empty() }; if empty { self.release_notify.notify_waiters(); } }
  }
}

#[derive(Clone)]
struct SlotEntry {
  binding: Arc<ServiceBinding>,
  provider: Fiber,
  value: AnyArc,
  check: Option<ValueCheckFn>,
}
type WeakFiberBuckets = RealmMap<HashMap<u64, Weak<FiberInner>>>;
fns! {
  impl SlotEntry { #[inline] fn visible_to(&self, ctx: &Context) -> bool { self.provider.is_ready() || self.provider.is_ancestor_of(ctx.fiber()) } }
  fn prune_weak_bucket(map: &mut WeakFiberBuckets, name: &str, realm: RealmId, remove_fid: Option<u64>, drop_dead: bool) {
    if map.get_mut(name, realm).is_some_and(|b| {
      if let Some(fid) = remove_fid { b.remove(&fid); }
      if drop_dead { b.retain(|_, w| w.strong_count() > 0); }
      b.is_empty()
    }) { map.remove(name, realm); }
  }
}

#[derive(Clone, Default)]
struct ServiceTable {
  by_name: RealmMap<SlotEntry>,
  by_type: HashMap<(TypeId, RealmId), SlotEntry>,
}

#[derive(Default)]
pub(super) struct ServiceRegistryInner {
  write_mu: Mutex<()>,
  table: ArcSwap<ServiceTable>,
  watchers: RwLock<WeakFiberBuckets>,
  contenders: Mutex<WeakFiberBuckets>,
}
impl ServiceRegistryInner {
  fns! {
    #[inline] fn with_slot<R>(&self, name: &str, typed: Option<TypeId>, realm: RealmId, f: impl FnOnce(&SlotEntry) -> R) -> Option<R> {
      let tbl = self.table.load();
      if let Some(tid) = typed && let Some(e) = tbl.by_type.get(&(tid, realm)) { return Some(f(e)); }
      tbl.by_name.get(name, realm).map(f)
    }
    fn get_named_binding(&self, name: &str, realm: RealmId) -> Option<Arc<ServiceBinding>> { self.table.load().by_name.get(name, realm).map(|e| Arc::clone(&e.binding)) }
    fn notify_if_ready(&self, ctx: &Context, name: &str, realm: RealmId) { if ctx.fiber().is_ready() { self.notify_service_change(ctx, name, realm); } }
    pub(super) fn has_binding_id(&self, name: &str, realm: RealmId, id: u64) -> bool { self.table.load().by_name.get(name, realm).is_some_and(|e| e.binding.id == id) }
    #[inline] fn check_err<T: Any + Send + Sync + 'static>(val: &AnyArc, ctx: &Context, name: &str, check: Option<ValueCheckFn>) -> CoreError {
      if check.is_some_and(|c| !c(val.as_ref(), ctx)) { CoreError::NotProvided(name.to_owned()) } else { CoreError::TypeMismatch { service: name.to_owned(), expected: type_name::<T>().to_owned() } }
    }
    #[inline] fn try_get<T: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, typed: Option<TypeId>) -> Option<Scoped<T>> {
      let (val, check) = self.with_slot(name, typed, ctx.realm_id(name), |e| e.visible_to(ctx).then(|| (Arc::clone(&e.value), e.check)))??;
      let service = val.downcast::<T>().ok()?;
      check.is_none_or(|c| c(service.as_ref(), ctx)).then(|| Scoped { service, use_site: ctx.clone(), caller: None })
    }
    #[inline] fn resolve<T: Any + Send + Sync + 'static>(&self, ctx: &Context, name: &str, typed: Option<TypeId>) -> Result<Scoped<T>, CoreError> {
      self.resolve_slot(ctx, name, typed, |val, check| match Arc::clone(val).downcast::<T>() {
        Ok(service) if check.is_none_or(|c| c(service.as_ref(), ctx)) => Ok(Scoped { service, use_site: ctx.clone(), caller: None }),
        Ok(_) => Err(CoreError::NotProvided(name.to_owned())),
        Err(val) => Err(Self::check_err::<T>(&val, ctx, name, check)),
      })
    }
    #[inline] fn resolve_borrowed<T: Any + Send + Sync + 'static, R>(&self, ctx: &Context, name: &str, typed: Option<TypeId>, f: impl FnOnce(&T) -> R) -> Result<R, CoreError> {
      self.resolve_slot(ctx, name, typed, |val, check| match val.downcast_ref::<T>() {
        Some(s) if check.is_none_or(|c| c(val.as_ref(), ctx)) => Ok(f(s)),
        Some(_) => Err(CoreError::NotProvided(name.to_owned())),
        None => Err(Self::check_err::<T>(val, ctx, name, check)),
      })
    }
    pub(super) fn remove_contender(&self, fid: u64, keys: &[(Arc<str>, RealmId)]) { let mut cs = lock(&self.contenders); keys.iter().for_each(|(n, r)| prune_weak_bucket(&mut cs, n, *r, Some(fid), true)); }
    pub(super) fn lookup_slot(&self, name: &str, realm: RealmId, check_ctx: &Context, strict: bool) -> Option<Arc<ServiceBinding>> {
      let (b, v, c) = self.table.load().by_name.get(name, realm).and_then(|e| (e.provider.is_ready() || (!strict && e.provider.is_ancestor_of(check_ctx.fiber()))).then(|| (Arc::clone(&e.binding), Arc::clone(&e.value), e.check)))?;
      c.is_none_or(|f| f(v.as_ref(), check_ctx)).then_some(b)
    }
    fn resolve_slot<R>(&self, ctx: &Context, name: &str, typed: Option<TypeId>, f: impl FnOnce(&AnyArc, Option<ValueCheckFn>) -> Result<R, CoreError>) -> Result<R, CoreError> {
      let realm = ctx.realm_id(name);
      let adm_fiber = if ctx.fiber().is_root() { None } else {
        let (af, opt) = check_admission(ctx, name).ok_or_else(|| CoreError::NotInjected(name.to_owned()))?;
        if let Some(ref f) = af && !opt && !f.is_active_or_unloading() { return Err(CoreError::InactiveContext(name.to_owned())); }
        af
      };
      let mut f = Some(f);
      if let Some(res) = self.with_slot(name, typed, realm, |e| e.visible_to(ctx).then(|| f.take().expect("unused")(&e.value, e.check))).flatten() { return res; }
      let bound = adm_fiber.as_ref().and_then(|af| read(&af.inner.data).dependencies.get(name, realm).cloned()).ok_or_else(|| CoreError::NotProvided(name.to_owned()))?;
      let (val, check) = { let v = read(&bound.val); (Arc::clone(&v.value), v.check) };
      f.expect("unused")(&val, check)
    }
    pub(super) fn wake_contenders(&self, name: &str, realm: RealmId) {
      if !self.table.load().by_name.contains(name, realm) {
        let fibers: Vec<Fiber> = lock(&self.contenders).remove(name, realm).into_iter().flat_map(HashMap::into_values).filter_map(|w| w.upgrade().map(|inner| Fiber { inner })).collect();
        fibers.into_iter().for_each(|f| f.retry_contender());
      }
    }
    fn write_slot(&self, name: &Arc<str>, realm: RealmId, binding_id: u64, old_tid: Option<TypeId>, typed_key: Option<TypeId>, entry: SlotEntry) -> Arc<ServiceTable> {
      let mut next = (**self.table.load()).clone();
      next.by_name.insert(Arc::clone(name), realm, entry.clone());
      if let Some(t) = old_tid.filter(|&t| Some(t) != typed_key) && next.by_type.get(&(t, realm)).is_some_and(|e| e.binding.id == binding_id) { next.by_type.remove(&(t, realm)); }
      if let Some(tid) = typed_key { next.by_type.insert((tid, realm), entry); }
      self.table.swap(Arc::new(next))
    }
    fn remove_from_table(&self, binding: &ServiceBinding) -> bool {
      let (removed, old) = {
        let _w = lock(&self.write_mu);
        let cur = self.table.load();
        if cur.by_name.get(&binding.name, binding.realm).is_some_and(|e| e.binding.id == binding.id) {
          let mut next = (**cur).clone();
          next.by_name.remove(&binding.name, binding.realm);
          if let Some(t) = read(&binding.val).typed_key && next.by_type.get(&(t, binding.realm)).is_some_and(|e| e.binding.id == binding.id) { next.by_type.remove(&(t, binding.realm)); }
          (true, Some(self.table.swap(Arc::new(next))))
        } else { (false, None) }
      };
      drop(old);
      removed
    }
    pub(super) fn update_watchers(&self, fiber: &Fiber, ctx: &Context, old_inject: &Inject, new_inject: &Inject) {
      if old_inject.is_empty() && new_inject.is_empty() { return; }
      let (mut watchers, fid, weak) = (write(&self.watchers), fiber.id(), Arc::downgrade(&fiber.inner));
      old_inject.keys().filter(|n| !new_inject.contains(n)).for_each(|name| prune_weak_bucket(&mut watchers, name, ctx.realm_id(name), Some(fid), false));
      new_inject.keys().filter(|n| !old_inject.contains(n)).for_each(|name| _ = watchers.entry_or_default(Arc::from(name), ctx.realm_id(name)).insert(fid, Weak::clone(&weak)));
    }
    pub(super) fn notify_service_change(&self, ctx: &Context, name: &str, realm: RealmId) {
      let (mut candidates, mut has_dead) = (Vec::new(), false);
      if let Some(bucket) = read(&self.watchers).get(name, realm) {
        for w in bucket.values() { match w.upgrade() { Some(inner) => candidates.push(Fiber { inner }), None => has_dead = true } }
      }
      if has_dead { prune_weak_bucket(&mut write(&self.watchers), name, realm, None, true); }
      candidates.into_iter().for_each(|f| f.trigger_reevaluate());
      if ctx.has_hooks_of::<ServiceEvent>() { let _ = ctx.emit::<ServiceEvent>(&ServiceChangePayload { name: name.to_owned(), realm }); }
    }
    pub(super) fn unregister_binding(&self, binding: &Arc<ServiceBinding>, notify: bool) -> bool {
      let removed = self.remove_from_table(binding);
      binding.ctx.fiber().remove_provision(binding);
      if removed {
        let deps: Vec<Fiber> = { let mut d = lock(&binding.dependents); d.unregistered = true; d.map.values().cloned().collect() };
        if notify { self.notify_service_change(&binding.ctx, &binding.name, binding.realm); }
        deps.into_iter().for_each(|dep| dep.trigger_reevaluate());
      }
      removed
    }
  }
}

impl Context {
  fns! {
    #[inline] pub fn service<S: Service>(&self) -> Result<Scoped<S>, CoreError> { self.inner.root.services.resolve::<S>(self, S::NAME, Some(TypeId::of::<S>())) }
    #[inline] pub fn get_service<S: Service>(&self) -> Option<Scoped<S>> { self.inner.root.services.try_get::<S>(self, S::NAME, Some(TypeId::of::<S>())) }
    #[inline] pub fn service_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<T>, CoreError> { self.inner.root.services.resolve::<T>(self, name, None) }
    #[inline] pub fn get_named<T: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<T>> { self.inner.root.services.try_get::<T>(self, name, None) }
    #[inline] pub fn with_service<S: Service, R>(&self, f: impl FnOnce(&S) -> R) -> Result<R, CoreError> { self.inner.root.services.resolve_borrowed::<S, R>(self, S::NAME, Some(TypeId::of::<S>()), f) }
    #[inline] pub fn with_service_named<T: Any + Send + Sync + 'static, R>(&self, name: &str, f: impl FnOnce(&T) -> R) -> Result<R, CoreError> { self.inner.root.services.resolve_borrowed::<T, R>(self, name, None, f) }
    pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError> { self.provide_inner(Arc::from(S::NAME), Some(TypeId::of::<S>()), service, Some(typed_check::<S>), true) }
    pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError> { self.provide_inner(Arc::from(name.into()), None, value, None, true) }
    pub fn set_service<S: Service>(&self, value: Arc<S>) -> Result<(), CoreError> { self.set_inner(S::NAME, Some(TypeId::of::<S>()), value, Some(typed_check::<S>)) }
    pub fn on_service<F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError> { self.on_default::<ServiceEvent, _>(l) }
    pub fn set_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<(), CoreError> {
      let (name, val): (Arc<str>, AnyArc) = (Arc::from(name.into()), value);
      match self.set_inner(&name, None, Arc::clone(&val), None) {
        Ok(()) => Ok(()),
        Err(CoreError::CannotSetWithoutProvide(_)) => match self.provide_inner(Arc::clone(&name), None, Arc::clone(&val), None, false) { Ok(_) => Ok(()), Err(CoreError::AlreadyRegistered { .. }) => self.set_inner(&name, None, val, None), Err(e) => Err(e) },
        Err(e) => Err(e),
      }
    }
    fn set_inner(&self, name: &str, typed_key: Option<TypeId>, value: AnyArc, check: Option<ValueCheckFn>) -> Result<(), CoreError> {
      self.fiber().assert_running_generation(self.generation()).map_err(|_| CoreError::InactiveContext(name.to_owned()))?;
      let (inner, realm) = (&self.inner.root.services, self.realm_id(name));
      let old = {
        let _w = lock(&inner.write_mu);
        let Some(binding) = inner.get_named_binding(name, realm) else { return Err(CoreError::CannotSetWithoutProvide(name.to_owned())) };
        if binding.ctx.fiber().id() != self.fiber().id() { return Err(CoreError::CannotSetInMultipleFibers(name.to_owned())); }
        if binding.ctx.generation() != self.generation() || self.fiber().assert_running_generation(self.generation()).is_err() { return Err(CoreError::InactiveContext(name.to_owned())); }
        let (old_val, old_tid) = { let mut v = write(&binding.val); let r = (std::mem::replace(&mut v.value, Arc::clone(&value)), v.typed_key); (v.typed_key, v.check) = (typed_key, check); r };
        let entry = SlotEntry { provider: binding.ctx.fiber().clone(), binding: Arc::clone(&binding), value, check };
        (old_val, inner.write_slot(&binding.name, realm, binding.id, old_tid, typed_key, entry))
      };
      drop(old);
      inner.notify_if_ready(self, name, realm);
      Ok(())
    }
    fn validate_provide(&self, owner: &Context, name: &str) -> Result<(), CoreError> {
      let (fiber, rt) = (owner.fiber(), read(&owner.fiber().inner.data).runtime.clone());
      if rt.as_ref().is_some_and(|rt| !rt.provide_set.is_empty() && !rt.provide_set.contains(name)) { return Err(CoreError::custom(format!("component `{}` attempted to provide undeclared service `{name}`", fiber.name()))); }
      let inject = fiber.inject();
      if !inject.has_required() { return Ok(()); }
      let mut provs: Vec<_> = read(&fiber.inner.data).provisions.values().map(|p| (p.name.as_ref().to_owned(), p.realm)).collect();
      if let Some(rt) = &rt { provs.extend(declared_provisions(&fiber.ctx(), &rt.provide)); }
      provs.push((name.to_owned(), owner.realm_id(name)));
      self.inner.root.components.detect_cycle_for(fiber.id(), &fiber.name(), &fiber.ctx(), &inject, &provs)
    }
    fn provide_inner(&self, name: Arc<str>, typed_key: Option<TypeId>, value: AnyArc, check: Option<ValueCheckFn>, register_contender: bool) -> Result<Disposable, CoreError> {
      let (inner, owner, realm) = (Arc::clone(&self.inner.root.services), self.clone(), self.realm_id(&name));
      if !owner.fiber().is_root() { owner.root().validate_provide(&owner, &name)?; }
      let binding = Arc::new(ServiceBinding { id: NEXT_BINDING_ID.fetch_add(1, Ordering::Relaxed), name: Arc::clone(&name), ctx: owner.clone(), realm, val: RwLock::new(BindingValue { value: Arc::clone(&value), typed_key, check }), dependents: Mutex::new(ServiceDependents::default()), release_notify: Notify::new() });
      let (owner_e, label) = (owner.clone(), Arc::clone(&name));
      owner.fiber().effect_with_entry(&owner, move || {
        let conflict = {
          let _w = lock(&inner.write_mu);
          if let Some(ex) = inner.get_named_binding(&name, realm) {
            let registered = register_contender && !owner_e.fiber().is_root() && ex.ctx.fiber().id() != owner_e.fiber().id() && {
              let mut cs = lock(&inner.contenders);
              cs.retain_mut(|b| { b.retain(|_, w| w.strong_count() > 0); !b.is_empty() });
              cs.entry_or_default(Arc::clone(&name), realm).insert(owner_e.fiber().id(), Arc::downgrade(&owner_e.fiber().inner));
              true
            };
            Some((ex.ctx.fiber().name(), registered))
          } else {
            let entry = SlotEntry { provider: binding.ctx.fiber().clone(), binding: Arc::clone(&binding), value, check };
            drop(inner.write_slot(&name, realm, binding.id, None, typed_key, entry));
            None
          }
        };
        if let Some((owner_name, registered)) = conflict {
          if registered {
            let disposed = {
              let mut d = write(&owner_e.fiber().inner.data);
              d.disposed || { if !d.contender_keys.iter().any(|(n, r)| *r == realm && n.as_ref() == name.as_ref()) { d.contender_keys.push((Arc::clone(&name), realm)); } false }
            };
            if disposed { inner.remove_contender(owner_e.fiber().id(), &[(Arc::clone(&name), realm)]); }
          }
          return Err(CoreError::AlreadyRegistered { service: name.as_ref().to_owned(), owner: owner_name });
        }
        owner_e.fiber().add_provision(Arc::clone(&binding));
        inner.notify_if_ready(&owner_e, &name, realm);
        Ok(EffectEntry::from_internal(InternalDisposer::Provider { svcs: Arc::clone(&inner), binding: Arc::clone(&binding) }, Some(label.as_ref()), Some(Arc::downgrade(&owner_e.fiber().inner))))
      })
    }
  }
}

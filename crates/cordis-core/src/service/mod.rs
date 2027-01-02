mod alias;
mod binding;
mod bucket;
mod decorator;
mod facade;
mod init;
mod keyed;
mod multi;
mod overrides;
mod registry;
mod resolve;
mod tls;

pub use keyed::ServiceLocator;
pub use multi::MultiLifetime;
pub(crate) use {
  binding::{BindingChain, BindingChainIds, MAX_ALIAS_HOPS, ReservedSlot, ServiceBinding},
  init::ScopeStore,
  registry::ServiceRegistryInner,
};

use crate::{
  context::Context,
  fiber::Fiber,
  reflect::{RealmId, check_admission},
  utils::{CachePadded, FastSet},
};
use serde::{Deserialize, Serialize};
use std::{
  any::{Any, type_name},
  fmt,
  ops::Deref,
  sync::{Arc, atomic::AtomicU64},
};

pub(crate) type ValueCheckFn = fn(&(dyn Any + Send + Sync), &Context) -> bool;
static NEXT_BINDING_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_REG_ID: AtomicU64 = AtomicU64::new(1);

#[macro_export]
macro_rules! impl_service {
  ($ty:ty => $name:expr $(,)?) => { $crate::impl_service!($ty => $name, ()); };
  ($ty:ty => $name:expr, $meta:ty $(,)?) => { impl $crate::Service for $ty { const NAME: &'static str = $name; type Metadata = $meta; } };
}
pub(crate) fn typed_check<S: Service>(value: &(dyn Any + Send + Sync), ctx: &Context) -> bool {
  value.downcast_ref::<S>().is_some_and(|s| s.check(ctx))
}
pub(crate) fn typed_check_if_match<S: Service>(value: &(dyn Any + Send + Sync), ctx: &Context) -> bool {
  value.downcast_ref::<S>().is_none_or(|s| s.check(ctx))
}
#[inline(always)]
pub(crate) fn resolve_intercept_internal<S: Service + ?Sized>(svc: &S, use_site: &Context, caller: Option<&Context>) -> S::Metadata {
  let target = caller.unwrap_or(use_site);
  let leading = (!target.inner.is_root_fiber && !target.fiber().is_derived_root())
    .then(|| {
      let f = check_admission(target, S::NAME)?.0?;
      f.intercept_metadata::<S::Metadata>(S::NAME, target.realm_id(S::NAME))
    })
    .flatten();
  use_site.with_intercepts::<S::Metadata, _>(S::NAME, leading, |vals| svc.merge_intercept(vals))
}

pub trait Service: Any + Send + Sync + 'static {
  const NAME: &'static str;
  const HAS_CHECK: bool = false;
  type Metadata: Clone + Default + Send + Sync + 'static;
  #[inline]
  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    values.last().cloned().unwrap_or_default()
  }
  #[inline]
  fn resolve_intercept(&self, ctx: &Context) -> Self::Metadata {
    resolve_intercept_internal(self, ctx, None)
  }
  #[inline]
  fn resolve_intercept_with_caller(&self, use_site: &Context, caller: Option<&Context>) -> Self::Metadata {
    resolve_intercept_internal(self, use_site, caller)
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

pub(super) struct CombinedLease<T: ?Sized> {
  pub(super) service: Arc<T>,
  pub(super) use_site: Context,
}

enum ScopedRepr<T: ?Sized> {
  Combined(Arc<CachePadded<CombinedLease<T>>>),
  Leased(Arc<CachePadded<Arc<T>>>, Context),
  Direct(Arc<T>, Context),
}

pub struct Scoped<T: ?Sized>(ScopedRepr<T>);
const _: () = assert!(size_of::<Scoped<()>>() == 3 * size_of::<usize>());
impl<T: ?Sized> Clone for Scoped<T> {
  #[inline]
  fn clone(&self) -> Self {
    Self(match &self.0 {
      ScopedRepr::Combined(c) => ScopedRepr::Combined(Arc::clone(c)),
      ScopedRepr::Leased(l, ctx) => ScopedRepr::Leased(Arc::clone(l), ctx.clone()),
      ScopedRepr::Direct(a, ctx) => ScopedRepr::Direct(Arc::clone(a), ctx.clone()),
    })
  }
}
impl<T: Service> Scoped<T> {
  #[inline(always)]
  pub fn resolve_intercept(&self) -> T::Metadata {
    self.inner().resolve_intercept_with_caller(self.use_site(), Some(self.caller()))
  }
}
impl<T: CallableService> Scoped<T> {
  pub fn call(&self, input: T::Input) -> T::Output {
    self.inner().invoke(self, input)
  }
}
impl<T: ?Sized> Deref for Scoped<T> {
  type Target = T;
  #[inline(always)]
  fn deref(&self) -> &Self::Target {
    self.inner()
  }
}
impl<T: ?Sized> fmt::Debug for Scoped<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Scoped").field("service", &type_name::<T>()).field("use_site", self.use_site()).field("caller", self.caller()).finish()
  }
}
impl<T: ?Sized> Scoped<T> {
  #[inline(always)]
  pub(super) fn from_direct(service: Arc<T>, use_site: Context) -> Self {
    Self(ScopedRepr::Direct(service, use_site))
  }
  #[inline(always)]
  pub(super) fn from_leased(service: Arc<CachePadded<Arc<T>>>, use_site: Context) -> Self {
    Self(ScopedRepr::Leased(service, use_site))
  }
  #[inline(always)]
  pub(super) fn from_combined(combined: Arc<CachePadded<CombinedLease<T>>>) -> Self {
    Self(ScopedRepr::Combined(combined))
  }
  #[inline(always)]
  fn use_site(&self) -> &Context {
    match &self.0 {
      ScopedRepr::Combined(c) => &c.0.use_site,
      ScopedRepr::Leased(_, ctx) | ScopedRepr::Direct(_, ctx) => ctx,
    }
  }
  pub fn into_inner(self) -> Arc<T> {
    match self.0 {
      ScopedRepr::Combined(c) => Arc::clone(&c.0.service),
      ScopedRepr::Leased(l, _) => Arc::clone(&l.0),
      ScopedRepr::Direct(a, _) => a,
    }
  }
  #[inline(always)]
  pub fn inner(&self) -> &Arc<T> {
    match &self.0 {
      ScopedRepr::Combined(c) => &c.0.service,
      ScopedRepr::Leased(l, _) => &l.0,
      ScopedRepr::Direct(a, _) => a,
    }
  }
  pub fn caller(&self) -> &Context {
    self.use_site()
  }
  pub fn extend<U: ?Sized>(&self, derived: Arc<U>) -> Scoped<U> {
    Scoped::from_direct(derived, self.use_site().clone())
  }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ServiceVisibility {
  #[default]
  Public,
  Private,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceChangePayload {
  pub name: String,
  pub realm: RealmId,
}
crate::event_key!(pub ServiceEvent => "service", ServiceChangePayload);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InternalServicePayload {
  pub name: String,
  pub realm: RealmId,
  pub ready: bool,
}
crate::event_key!(pub InternalServiceEvent => "internal/service", InternalServicePayload);

#[derive(Clone, Copy)]
pub(crate) struct BindingKeyInfo<'a> {
  pub(crate) name: &'a Arc<str>,
  pub(crate) realm: RealmId,
  pub(crate) name_hash: u64,
  pub(crate) id: u64,
}

impl ServiceBinding {
  #[inline(always)]
  pub(crate) fn key_info(&self) -> BindingKeyInfo<'_> {
    BindingKeyInfo { name: &self.name, realm: self.realm, name_hash: self.name_hash, id: self.id }
  }
  #[inline(always)]
  pub(crate) fn provider_fiber(&self) -> &Fiber {
    self.ctx.fiber()
  }
}

impl BindingChain {
  #[inline]
  pub(crate) fn try_add_dependent(&self, fiber: &Fiber, svcs: &ServiceRegistryInner) -> bool {
    for (j, dep) in self.iter().enumerate() {
      if !dep.try_add_dependent(fiber, svcs) {
        self.iter().take(j).for_each(|h| h.remove_dependent(fiber.id()));
        return false;
      }
    }
    true
  }
  #[inline]
  pub(crate) fn inspect_edge(&self) -> (&str, RealmId, u64) {
    let first = self.iter().next().unwrap_or_else(|| self.terminal());
    (first.name.as_ref(), first.realm, self.terminal().ctx.fiber().id())
  }
  #[inline]
  pub(crate) fn reconcile_dependents<'a, R>(
    keep_chains: impl Iterator<Item = &'a BindingChain>, fiber_id: u64, with_deps: impl FnOnce(&mut dyn FnMut(&mut crate::utils::RealmMap<BindingChain>)) -> R,
  ) -> R {
    let mut keep = FastSet::default();
    keep_chains.for_each(|c| c.iter().for_each(|b| _ = keep.insert(b.id)));
    let mut dropped = Vec::new();
    let res = with_deps(&mut |deps| {
      deps.retain(|chain| chain.iter().all(|b| keep.contains(&b.id)) || (dropped.push(chain.clone()), false).1);
    });
    dropped.into_iter().for_each(|c| c.iter().filter(|dep| !keep.contains(&dep.id)).for_each(|dep| dep.remove_dependent(fiber_id)));
    res
  }
}

impl ServiceRegistryInner {
  #[inline]
  pub(crate) fn notify_if_active_binding(&self, binding: &ServiceBinding) {
    if self.has_binding_id(&binding.name, binding.realm, binding.id) {
      self.notify_service_change(&binding.ctx, &binding.name, binding.realm, binding.visibility);
    }
  }
}

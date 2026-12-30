mod alias;
mod init;
mod registry;
mod resolve;

pub(crate) use init::ScopeStore;
pub(crate) use registry::{BindingChain, BindingChainIds, ServiceBinding, ServiceRegistryInner};

use crate::{
  context::{Context, PaddedLease},
  reflect::{RealmId, check_admission},
};
use serde::{Deserialize, Serialize};
use std::{
  any::{Any, type_name},
  fmt,
  ops::Deref,
  sync::{Arc, atomic::AtomicU64},
};

type ValueCheckFn = fn(&(dyn Any + Send + Sync), &Context) -> bool;
static NEXT_BINDING_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_REG_ID: AtomicU64 = AtomicU64::new(1);

#[macro_export]
macro_rules! impl_service {
  ($ty:ty => $name:expr $(,)?) => { $crate::impl_service!($ty => $name, ()); };
  ($ty:ty => $name:expr, $meta:ty $(,)?) => { impl $crate::Service for $ty { const NAME: &'static str = $name; type Metadata = $meta; } };
}
fn typed_check<S: Service>(value: &(dyn Any + Send + Sync), ctx: &Context) -> bool {
  value.downcast_ref::<S>().is_some_and(|s| s.check(ctx))
}
#[inline]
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

enum ScopedService<T: ?Sized> {
  Direct(Arc<T>),
  Leased(Arc<PaddedLease<Arc<T>>>),
}
impl<T: ?Sized> Clone for ScopedService<T> {
  #[inline]
  fn clone(&self) -> Self {
    match self {
      Self::Direct(a) => Self::Direct(Arc::clone(a)),
      Self::Leased(l) => Self::Leased(Arc::clone(l)),
    }
  }
}

#[derive(Clone)]
pub(crate) enum ScopedContext {
  Direct(Context),
  Leased(Arc<PaddedLease<Context>>),
}
impl ScopedContext {
  #[inline(always)]
  fn as_context(&self) -> &Context {
    match self {
      Self::Direct(c) => c,
      Self::Leased(l) => &l.0,
    }
  }
}

pub(super) struct CombinedLease<T: ?Sized> {
  pub(super) service: Arc<T>,
  pub(super) use_site: Context,
}

enum ScopedRepr<T: ?Sized> {
  Combined(Arc<PaddedLease<CombinedLease<T>>>),
  Split { service: ScopedService<T>, use_site: ScopedContext },
}

pub struct Scoped<T: ?Sized>(ScopedRepr<T>);
impl<T: ?Sized> Clone for Scoped<T> {
  #[inline]
  fn clone(&self) -> Self {
    Self(match &self.0 {
      ScopedRepr::Combined(c) => ScopedRepr::Combined(Arc::clone(c)),
      ScopedRepr::Split { service, use_site } => ScopedRepr::Split { service: service.clone(), use_site: use_site.clone() },
    })
  }
}
impl<T: Service> Scoped<T> {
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
    Self(ScopedRepr::Split { service: ScopedService::Direct(service), use_site: ScopedContext::Direct(use_site) })
  }
  #[inline(always)]
  pub(super) fn from_leased(service: Arc<PaddedLease<Arc<T>>>, use_site: ScopedContext) -> Self {
    Self(ScopedRepr::Split { service: ScopedService::Leased(service), use_site })
  }
  #[inline(always)]
  pub(super) fn from_combined(combined: Arc<PaddedLease<CombinedLease<T>>>) -> Self {
    Self(ScopedRepr::Combined(combined))
  }
  #[inline(always)]
  fn use_site(&self) -> &Context {
    match &self.0 {
      ScopedRepr::Combined(c) => &c.0.use_site,
      ScopedRepr::Split { use_site, .. } => use_site.as_context(),
    }
  }
  pub fn into_inner(self) -> Arc<T> {
    match self.0 {
      ScopedRepr::Combined(c) => Arc::clone(&c.0.service),
      ScopedRepr::Split { service: ScopedService::Direct(a), .. } => a,
      ScopedRepr::Split { service: ScopedService::Leased(l), .. } => Arc::clone(&l.0),
    }
  }
  #[inline(always)]
  pub fn inner(&self) -> &Arc<T> {
    match &self.0 {
      ScopedRepr::Combined(c) => &c.0.service,
      ScopedRepr::Split { service: ScopedService::Direct(a), .. } => a,
      ScopedRepr::Split { service: ScopedService::Leased(l), .. } => &l.0,
    }
  }
  pub fn caller(&self) -> &Context {
    self.use_site()
  }
  pub fn extend<U: ?Sized>(&self, derived: Arc<U>) -> Scoped<U> {
    match &self.0 {
      ScopedRepr::Combined(c) => Scoped(ScopedRepr::Split { service: ScopedService::Direct(derived), use_site: ScopedContext::Direct(c.0.use_site.clone()) }),
      ScopedRepr::Split { use_site, .. } => Scoped(ScopedRepr::Split { service: ScopedService::Direct(derived), use_site: use_site.clone() }),
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceChangePayload {
  pub name: String,
  pub realm: RealmId,
}
crate::event_key!(pub ServiceEvent => "service", ServiceChangePayload);

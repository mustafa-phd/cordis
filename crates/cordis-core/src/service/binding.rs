use super::{
  ServiceVisibility, ValueCheckFn,
  init::{AsyncFactoryFn, FactorySlot, LazyFactoryFn, LazySlot},
  registry::ServiceRegistryInner,
};
use crate::{
  context::Context,
  fiber::{Fiber, WeakFiber},
  inspect::{ServiceKind, ServiceTarget},
  reflect::RealmId,
  utils::{AnyArc, CoreError, FastMap, RealmMap, SingleOrMap, lock::lock, wait_notify_until},
};
use std::{
  any::{Any, TypeId},
  future::Future,
  sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
};
use tokio::sync::Notify;

pub(crate) const MAX_ALIAS_HOPS: usize = 8;

#[derive(Clone, Copy)]
pub(super) struct CopyInlineVec<T: Copy, const N: usize> {
  len: u8,
  buf: [T; N],
}
impl<T: Copy, const N: usize> CopyInlineVec<T, N> {
  #[inline(always)]
  pub(super) const fn new(fill: T) -> Self {
    Self { len: 0, buf: [fill; N] }
  }
  #[inline(always)]
  pub(super) fn as_slice(&self) -> &[T] {
    &self.buf[..self.len as usize]
  }
  #[inline(always)]
  pub(super) fn is_empty(&self) -> bool {
    self.len == 0
  }
  #[inline(always)]
  pub(super) fn push(&mut self, val: T) {
    let i = self.len as usize;
    if i < N {
      self.buf[i] = val;
      self.len += 1;
    }
  }
  #[inline(always)]
  pub(super) fn iter(&self) -> std::slice::Iter<'_, T> {
    self.as_slice().iter()
  }
}
impl<T: Copy + PartialEq, const N: usize> PartialEq for CopyInlineVec<T, N> {
  #[inline(always)]
  fn eq(&self, other: &Self) -> bool {
    self.as_slice() == other.as_slice()
  }
}
impl<T: Copy + Eq, const N: usize> Eq for CopyInlineVec<T, N> {}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct BindingChainIds(CopyInlineVec<u64, { MAX_ALIAS_HOPS + 1 }>);

#[derive(Clone)]
pub(crate) struct BindingChain {
  pub(super) terminal: Arc<ServiceBinding>,
  pub(super) intermediates: [Option<Arc<ServiceBinding>>; MAX_ALIAS_HOPS],
  pub(super) inter_len: u8,
}
impl BindingChain {
  pub(super) fn single(terminal: Arc<ServiceBinding>) -> Self {
    Self { terminal, intermediates: [const { None }; MAX_ALIAS_HOPS], inter_len: 0 }
  }
  #[inline]
  pub(super) fn terminal(&self) -> &Arc<ServiceBinding> {
    &self.terminal
  }
  #[inline]
  pub(super) fn iter(&self) -> impl Iterator<Item = &Arc<ServiceBinding>> {
    self.intermediates[..self.inter_len as usize].iter().flatten().chain(std::iter::once(&self.terminal))
  }
  #[inline]
  pub(crate) fn remove_dependent(&self, fiber_id: u64) {
    self.iter().for_each(|b| b.remove_dependent(fiber_id));
  }
  #[inline]
  pub(crate) fn ids(&self) -> BindingChainIds {
    let mut out = CopyInlineVec::new(0);
    for b in self.iter() {
      out.push(b.id);
    }
    BindingChainIds(out)
  }
}

#[derive(Clone)]
pub(super) enum SlotData {
  Reserved,
  Eager(AnyArc),
  StaleEager,
  Lazy(Arc<LazySlot<LazyFactoryFn>>),
  Transient(Arc<FactorySlot<LazyFactoryFn>>),
  Scoped(Arc<FactorySlot<LazyFactoryFn>>),
  AsyncLazy(Arc<LazySlot<AsyncFactoryFn>>),
  AsyncTransient(Arc<FactorySlot<AsyncFactoryFn>>),
  AsyncScoped(Arc<FactorySlot<AsyncFactoryFn>>),
  Alias { target: Arc<str>, target_hash: u64, target_realm: RealmId },
}
impl SlotData {
  #[inline(always)]
  pub(super) fn is_deferred(&self) -> bool {
    matches!(self, Self::Lazy(_) | Self::Transient(_) | Self::Scoped(_) | Self::AsyncLazy(_) | Self::AsyncTransient(_) | Self::AsyncScoped(_))
  }
  #[inline(always)]
  pub(super) fn defers_check(&self) -> bool {
    matches!(self, Self::Scoped(_) | Self::AsyncLazy(_) | Self::AsyncTransient(_) | Self::AsyncScoped(_))
  }
  pub(super) fn kind(&self) -> ServiceKind {
    match self {
      Self::Eager(_) | Self::StaleEager | Self::Reserved => ServiceKind::Eager,
      Self::Lazy(_) => ServiceKind::Lazy,
      Self::Transient(_) => ServiceKind::Transient,
      Self::Scoped(_) => ServiceKind::Scoped,
      Self::AsyncLazy(_) => ServiceKind::AsyncLazy,
      Self::AsyncTransient(_) => ServiceKind::AsyncTransient,
      Self::AsyncScoped(_) => ServiceKind::AsyncScoped,
      Self::Alias { .. } => ServiceKind::Alias,
    }
  }
  pub(super) fn alias_target(&self) -> Option<ServiceTarget> {
    match self {
      Self::Alias { target, target_realm, .. } => Some(ServiceTarget { name: target.as_ref().to_owned(), realm: *target_realm }),
      _ => None,
    }
  }
}

pub(super) enum SlotSource {
  Data(SlotData),
  Lazy(Box<LazyFactoryFn>),
  Transient(Box<LazyFactoryFn>),
  Scoped(Box<LazyFactoryFn>),
  TaggedScoped(Arc<str>, Box<LazyFactoryFn>),
  AsyncLazy(Box<AsyncFactoryFn>),
  AsyncTransient(Box<AsyncFactoryFn>),
  AsyncScoped(Box<AsyncFactoryFn>),
  AsyncTaggedScoped(Arc<str>, Box<AsyncFactoryFn>),
}

fn noop_value_check(_: &(dyn Any + Send + Sync), _: &Context) -> bool {
  true
}

pub(super) type HopChecks = CopyInlineVec<ValueCheckFn, { MAX_ALIAS_HOPS + 1 }>;
#[inline(always)]
pub(super) fn empty_hop_checks() -> HopChecks {
  CopyInlineVec::new(noop_value_check)
}
pub(super) type SlotValue = (SlotData, Option<TypeId>, Option<ValueCheckFn>);
pub(super) type ServiceDependents = (bool, SingleOrMap<u64, Fiber>);

pub(crate) type ReservedSlot = (Arc<str>, RealmId, u64);

pub(crate) struct ServiceBinding {
  pub(super) id: u64,
  pub(super) name_hash: u64,
  pub(super) name: Arc<str>,
  pub(super) ctx: Context,
  pub(super) realm: RealmId,
  pub(super) visibility: ServiceVisibility,
  pub(super) is_override: bool,
  pub(super) val: RwLock<SlotValue>,
  pub(super) base_ver: AtomicU64,
  pub(super) closing: AtomicBool,
  pub(super) dependents: Mutex<ServiceDependents>,
  release_notify: Notify,
}
impl ServiceBinding {
  pub(super) fn new(id: u64, name_hash: u64, name: Arc<str>, ctx: Context, realm: RealmId, visibility: ServiceVisibility, val: SlotValue) -> Arc<Self> {
    Self::new_inner(id, name_hash, name, ctx, realm, visibility, false, val)
  }
  pub(super) fn new_override(id: u64, name_hash: u64, name: Arc<str>, ctx: Context, realm: RealmId, val: SlotValue) -> Arc<Self> {
    Self::new_inner(id, name_hash, name, ctx, realm, ServiceVisibility::Private, true, val)
  }
  #[allow(clippy::too_many_arguments)]
  fn new_inner(id: u64, name_hash: u64, name: Arc<str>, ctx: Context, realm: RealmId, visibility: ServiceVisibility, is_override: bool, val: SlotValue) -> Arc<Self> {
    Arc::new(Self {
      id,
      name_hash,
      name,
      ctx,
      realm,
      visibility,
      is_override,
      val: RwLock::new(val),
      base_ver: AtomicU64::new(0),
      closing: AtomicBool::new(false),
      dependents: Mutex::new((false, SingleOrMap::Empty)),
      release_notify: Notify::new(),
    })
  }
  #[inline(always)]
  pub(super) fn is_closing(&self) -> bool {
    self.closing.load(Ordering::Acquire)
  }
  #[cold]
  pub(super) fn has_dependent_ancestor(&self, fiber: &Fiber) -> bool {
    let d = lock(&self.dependents);
    !d.1.is_empty() && fiber.ancestor_ids().iter().any(|id| d.1.get(id).is_some())
  }
  pub(super) fn try_add_dependent(&self, fiber: &Fiber, svcs: &ServiceRegistryInner) -> bool {
    let mut d = lock(&self.dependents);
    let active = if self.is_override { svcs.has_override_id(&self.name, self.name_hash, self.realm, self.id) } else { svcs.has_binding_id(&self.name, self.realm, self.id) };
    !d.0 && self.ctx.fiber().is_ready() && active && {
      d.1.get(&fiber.id()).is_none().then(|| d.1.insert(fiber.id(), fiber.clone()));
      true
    }
  }
  #[inline]
  pub(crate) fn has_dependents(&self) -> bool {
    !lock(&self.dependents).1.is_empty()
  }
  pub(super) fn remove_dependent(&self, fiber_id: u64) {
    let empty = {
      let mut d = lock(&self.dependents);
      d.1.remove(&fiber_id).is_some() && d.1.is_empty()
    };
    empty.then(|| self.release_notify.notify_waiters());
  }
  #[inline]
  pub(crate) async fn wait_dependents_empty(&self) {
    if !lock(&self.dependents).1.is_empty() {
      wait_notify_until(&self.release_notify, || lock(&self.dependents).1.is_empty()).await;
    }
  }
}

#[derive(Clone)]
pub(super) struct SlotEntry {
  pub(super) provider_is_root: bool,
  pub(super) visibility: ServiceVisibility,
  pub(super) data: SlotData,
  pub(super) typed_key: Option<TypeId>,
  pub(super) check: Option<ValueCheckFn>,
  pub(super) binding: Arc<ServiceBinding>,
  pub(super) provider: Fiber,
}
pub(super) type WeakFiberBuckets = RealmMap<FastMap<u64, WeakFiber>>;

#[inline(always)]
pub(super) fn provider_visible_to(provider_is_root: bool, visibility: ServiceVisibility, provider: &Fiber, ctx: &Context) -> bool {
  match visibility {
    ServiceVisibility::Public => provider_is_root || provider.is_ready() || provider.is_ancestor_of(ctx.fiber()),
    ServiceVisibility::Private => provider.is_ancestor_of(ctx.fiber()),
  }
}
#[inline(always)]
pub(super) fn entry_visible_to(provider_is_root: bool, visibility: ServiceVisibility, provider: &Fiber, binding: &ServiceBinding, ctx: &Context) -> bool {
  if !binding.is_closing() {
    if provider_visible_to(provider_is_root, visibility, provider, ctx) {
      return true;
    }
  } else if !provider_is_root && provider.is_ancestor_of(ctx.fiber()) {
    return true;
  }
  !ctx.inner.is_root_fiber && binding.has_dependent_ancestor(ctx.fiber()) && (visibility == ServiceVisibility::Public || provider.is_ancestor_of(ctx.fiber()))
}
#[inline(always)]
pub(super) fn binding_visible_to(e: &SlotEntry, ctx: &Context) -> bool {
  entry_visible_to(e.provider_is_root, e.visibility, &e.provider, &e.binding, ctx)
}
pub(super) fn prune_realm_map<V>(map: &mut RealmMap<FastMap<u64, V>>, name: &str, realm: RealmId, rm_id: Option<u64>, keep: Option<fn(&V) -> bool>) {
  if map.get_mut(name, realm).is_some_and(|b| {
    rm_id.into_iter().for_each(|id| _ = b.remove(&id));
    keep.into_iter().for_each(|f| b.retain(|_, v| f(v)));
    b.is_empty()
  }) {
    map.remove(name, realm);
  }
}
pub(super) fn weak_alive(w: &WeakFiber) -> bool {
  w.is_alive()
}

pub(super) fn box_sync_factory<T: Any + Send + Sync + 'static, F: Fn(&Context) -> Result<Arc<T>, CoreError> + Send + Sync + 'static>(factory: F) -> Box<LazyFactoryFn> {
  Box::new(move |ctx| factory(ctx).map(|v| v as AnyArc))
}
pub(super) fn box_async_factory<T: Any + Send + Sync + 'static, F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Arc<T>, CoreError>> + Send + 'static>(
  factory: F,
) -> Box<AsyncFactoryFn> {
  Box::new(move |ctx| {
    let fut = factory(ctx);
    Box::pin(async move { fut.await.map(|v| v as AnyArc) })
  })
}

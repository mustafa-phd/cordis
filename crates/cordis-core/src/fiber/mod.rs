mod disposable;
mod driver;
mod lifecycle;
mod state;

pub use disposable::{Disposable, DisposerFn, EffectOutput};
pub use state::{Fiber, FiberOptions, FiberSnapshot, FiberState};
pub(crate) use {
  disposable::{RuntimeTracker, WeakDisposable},
  state::WeakFiber,
};

use crate::{
  component::ComponentRuntime,
  context::{Context, RootState},
  events::{EventBus, HookEntry},
  inspect::{DependencyEdge, FiberInfo},
  reflect::{Inject, RealmId},
  service::{BindingChain, ScopeStore, ServiceBinding, ServiceRegistryInner},
  utils::{AnyArc, CoreError, EffectLabel, IdPath, Key},
};
use futures_util::future::BoxFuture;
use state::ChildLeaseCleanup;
use std::sync::Arc;

impl WeakFiber {
  #[inline]
  pub(crate) fn upgrade(&self) -> Option<Fiber> {
    self.upgrade_inner()
  }
  #[inline]
  pub(crate) fn is_alive(&self) -> bool {
    self.is_alive_inner()
  }
}

impl WeakDisposable {
  #[inline]
  pub(crate) fn dispose_sync(&self) {
    self.dispose_sync_inner();
  }
}

impl RuntimeTracker {
  #[inline]
  pub(crate) async fn wait_idle(&self) {
    self.wait_idle_inner().await;
  }
}

impl Disposable {
  #[inline]
  pub(crate) fn downgrade(&self) -> WeakDisposable {
    self.downgrade_inner()
  }
  #[inline]
  pub(crate) fn with_event_hook<R>(&self, f: impl FnOnce(&EventBus, &HookEntry) -> R) -> Option<R> {
    self.with_event_hook_inner(f)
  }
  #[inline]
  pub(crate) fn is_sync_disposable(&self) -> bool {
    self.is_sync_disposable_inner()
  }
  #[inline]
  pub(crate) fn detach_from_owner(&self) {
    self.detach_from_owner_inner();
  }
}

impl Fiber {
  #[inline]
  pub(crate) fn new_root(root: Arc<RootState>, derived_from: Option<&Fiber>) -> Self {
    match derived_from {
      Some(rf) => Self::new_derived_root_inner(root, rf),
      None => Self::new_root_inner(root),
    }
  }
  #[inline]
  pub(crate) fn new_child(root: Arc<RootState>, parent: Context, options: FiberOptions, config: AnyArc, inject: Arc<Inject>, runtime: Arc<ComponentRuntime>, fast_loading: bool) -> Self {
    Self::new_child_inner(root, parent, options, config, inject, runtime, fast_loading)
  }
  #[inline]
  pub(crate) fn mount_child_on(&self, parent_ctx: &Context, fiber_ctx: Context, fast_loading: Option<(AnyArc, Arc<ComponentRuntime>)>, on_attached: impl FnOnce(&Context)) -> Result<(), CoreError> {
    let parent_disposer = parent_ctx.fiber().attach_child_fiber(parent_ctx, self.clone())?;
    on_attached(&fiber_ctx);
    self.finish_mount(fiber_ctx, parent_disposer, fast_loading);
    Ok(())
  }
  #[inline(always)]
  pub(crate) fn ancestor_ids(&self) -> &IdPath {
    self.ancestor_ids_inner()
  }
  #[inline]
  pub(crate) fn explicit_name(&self) -> Option<Arc<str>> {
    self.explicit_name_inner()
  }
  #[inline]
  pub(crate) fn effect_in_context<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, ctx: &Context, setup: F, label: Option<&str>) -> Result<Disposable, CoreError> {
    self.effect_in_context_inner(ctx, setup, label)
  }
  #[inline]
  pub(crate) fn effect_sync_dispose<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(&self, ctx: &Context, f: F) -> Result<Disposable, CoreError> {
    self.effect_sync_dispose_inner(ctx, f)
  }
  #[inline]
  pub(crate) fn attach_event_hook(&self, ctx: &Context, bus: Arc<EventBus>, entry: Arc<HookEntry>, label: EffectLabel) -> Result<Disposable, CoreError> {
    self.attach_event_hook_inner(ctx, bus, entry, label)
  }
  #[inline]
  pub(crate) fn attach_scope_store(&self, store: Arc<ScopeStore>) -> Result<Disposable, CoreError> {
    self.attach_scope_store_inner(store)
  }
  #[inline]
  pub(crate) fn attach_provider(&self, ctx: &Context, svcs: Arc<ServiceRegistryInner>, binding: Arc<ServiceBinding>, label: EffectLabel) -> Result<Disposable, CoreError> {
    self.attach_provider_inner(ctx, svcs, binding, label)
  }
  #[inline]
  pub(crate) fn attach_child_lease<R>(&self, ctx: &Context, insert: impl FnOnce() -> (R, Option<ChildLeaseCleanup>)) -> Option<R> {
    self.attach_child_lease_inner(ctx, insert)
  }
  #[inline]
  pub(crate) fn ctx(&self) -> Context {
    self.ctx_inner()
  }
  #[inline]
  pub(crate) fn same_runtime(&self, root: &Arc<RootState>) -> bool {
    self.same_runtime_inner(root)
  }
  #[inline]
  pub(crate) fn is_ancestor_of(&self, other: &Fiber) -> bool {
    self.is_ancestor_of_inner(other)
  }
  #[inline(always)]
  pub(crate) fn is_derived_root(&self) -> bool {
    self.is_derived_root_inner()
  }
  #[inline(always)]
  pub(crate) fn is_active_or_unloading(&self) -> bool {
    self.is_active_or_unloading_inner()
  }
  #[inline]
  pub(crate) fn downgrade(&self) -> WeakFiber {
    self.downgrade_inner()
  }
  #[inline]
  pub(crate) fn spawn(&self, fut: BoxFuture<'static, ()>) {
    self.spawn_inner(fut);
  }
  #[inline]
  pub(crate) fn assert_running_generation(&self, g: u64) -> Result<(), CoreError> {
    self.assert_running_generation_inner(g)
  }
  #[inline]
  pub(crate) fn wake_for_service(&self, retry_contender: bool) {
    if retry_contender {
      self.retry_contender_inner();
    } else {
      self.trigger_reevaluate_inner();
    }
  }
  #[inline]
  pub(crate) fn remove_provision(&self, b: &ServiceBinding, detach: Option<(Key, u64)>) {
    self.remove_provision_inner(b, detach);
  }
  #[inline]
  pub(crate) fn provides_in_realm(&self, name: &str, realm: RealmId) -> bool {
    self.provides_in_realm_inner(name, realm)
  }
  #[inline]
  pub(crate) fn replace_runtime(&self, runtime: &Arc<ComponentRuntime>, inject: Arc<Inject>) {
    self.replace_runtime_inner(runtime, inject);
  }
  #[inline]
  pub(crate) fn inject_or_empty(&self) -> Arc<Inject> {
    self.inject_or_empty_inner()
  }
  #[inline]
  pub(crate) fn live_provisions(&self) -> Vec<(String, RealmId)> {
    self.live_provisions_inner()
  }
  #[inline]
  pub(crate) fn validate_provide(&self, name: &str, realm: RealmId) -> Result<(), CoreError> {
    self.validate_provide_inner(name, realm)
  }
  #[inline]
  pub(crate) fn record_contender_key(&self, name: &Arc<str>, realm: RealmId) -> bool {
    self.record_contender_key_inner(name, realm)
  }
  #[inline]
  pub(crate) fn record_contender_keys(&self, keys: &[(Arc<str>, RealmId)]) -> bool {
    self.record_contender_keys_inner(keys)
  }
  #[inline]
  pub(crate) fn check_admission_step(&self, name: &str, prefix: Option<&str>, realm: RealmId, iso_ver: u64) -> (Option<bool>, Option<&Context>) {
    self.check_admission_step_inner(name, prefix, realm, iso_ver)
  }
  #[inline]
  pub(crate) fn intercept_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str, realm: RealmId) -> Option<M> {
    self.intercept_metadata_inner(name, realm)
  }
  #[inline]
  pub(crate) fn bound_dependency_chain(&self, name: &str, realm: RealmId) -> Option<BindingChain> {
    self.bound_dependency_chain_inner(name, realm)
  }
  #[inline]
  pub(crate) fn inspect_info(&self) -> (FiberInfo, Vec<DependencyEdge>) {
    self.inspect_info_inner()
  }
}

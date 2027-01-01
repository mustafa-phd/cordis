use crate::{
  context::Context,
  fiber::{EffectOutput, Fiber, FiberOptions, WeakFiber},
  reflect::{Inject, RealmId, declared_provisions, downcast_cfg, empty_inject},
  service::{Service, ServiceBinding},
  utils::{
    AnyArc, CachePadded, CoreError, EffectLabel, FastMap, FastSet, RealmMap, SingleOrMap, into_any_arc,
    lock::{read, write},
    unit_arc,
  },
};
use futures_util::future::{BoxFuture, ready};
use std::{
  any::Any,
  future::Future,
  sync::{
    Arc, RwLock,
    atomic::{AtomicU64, AtomicUsize, Ordering},
  },
};

type ExecutorFn = Arc<dyn Fn(Context, AnyArc) -> BoxFuture<'static, Result<EffectOutput, CoreError>> + Send + Sync>;
type SyncExecutorFn = Arc<dyn Fn(Context, AnyArc) -> Result<EffectOutput, CoreError> + Send + Sync>;

#[derive(Clone)]
pub(super) enum ComponentExecutor {
  Sync(SyncExecutorFn),
  Async(ExecutorFn),
}
static NEXT_COMPONENT_ID: AtomicU64 = AtomicU64::new(1);
struct OverrideSpec<'a> {
  name: String,
  ctx: Context,
  inject: &'a Inject,
  provisions: Vec<(String, RealmId)>,
}

#[derive(Default)]
struct ProviderIndex {
  by_service: FastMap<String, FastMap<u64, u32>>,
  fibers: FastMap<u64, WeakFiber>,
}
impl ProviderIndex {
  fn add(&mut self, fiber: &Fiber, service: &str) {
    *self.by_service.entry(service.to_owned()).or_default().entry(fiber.id()).or_insert(0) += 1;
    self.fibers.entry(fiber.id()).or_insert_with(|| fiber.downgrade());
  }
  fn remove(&mut self, fiber_id: u64, service: &str) {
    if self.by_service.get_mut(service).is_some_and(|b| {
      b.get_mut(&fiber_id).is_some_and(|c| (*c -= 1, *c == 0).1).then(|| b.remove(&fiber_id));
      b.is_empty()
    }) {
      self.by_service.remove(service);
    }
  }
}

struct CycleDfs<'a> {
  reg: &'a ComponentRegistryInner,
  start_id: u64,
  overrides: &'a FastMap<u64, OverrideSpec<'a>>,
  overlay: &'a FastMap<String, Vec<u64>>,
  live: FastMap<u64, Fiber>,
  path: Vec<u64>,
  visited: FastSet<u64>,
}
impl CycleDfs<'_> {
  fn visit(&mut self, cur_id: u64) -> Option<Vec<String>> {
    let owned: Arc<Inject>;
    let (ctx, inject) = match self.overrides.get(&cur_id) {
      Some(spec) => (spec.ctx.clone(), spec.inject),
      None => {
        let f = self.live.get(&cur_id)?;
        owned = f.inject_or_empty();
        (f.ctx(), &*owned)
      }
    };
    for dep in inject.names_by(true) {
      let realm = ctx.realm_id(dep);
      let mut next_ids: Vec<u64> = self.overlay.get(dep).into_iter().flatten().copied().filter(|oid| self.overrides[oid].provisions.iter().any(|(p, r)| p == dep && *r == realm)).collect();
      let candidates: Vec<(u64, Fiber)> = {
        let idx = read(&self.reg.providers);
        idx
          .by_service
          .get(dep)
          .into_iter()
          .flat_map(|b| b.keys())
          .filter(|fid| !self.overrides.contains_key(fid))
          .filter_map(|&fid| idx.fibers.get(&fid).and_then(WeakFiber::upgrade).map(|f| (fid, f)))
          .collect()
      };
      for (fid, f) in candidates {
        if f.provides_in_realm(dep, realm) {
          self.live.entry(fid).or_insert(f);
          next_ids.push(fid);
        }
      }
      next_ids.sort_unstable();
      next_ids.dedup();
      for nid in next_ids {
        if nid == self.start_id {
          return Some(self.path.iter().copied().chain([self.start_id]).map(|fid| self.overrides.get(&fid).map_or_else(|| self.live[&fid].name(), |o| o.name.clone())).collect());
        }
        if self.visited.insert(nid) {
          self.path.push(nid);
          if let Some(c) = self.visit(nid) {
            return Some(c);
          }
          self.path.pop();
        }
      }
    }
    None
  }
}

pub trait Plugin: Send + Sync + 'static {
  const NAME: &'static str;
  const IS_ASYNC: bool = false;
  type Config: Any + Send + Sync + 'static;
  fn inject(&self) -> Inject {
    Inject::empty()
  }
  fn provide(&self) -> Vec<String> {
    Vec::new()
  }
  fn apply(&self, _ctx: Context, _config: Arc<Self::Config>) -> Result<EffectOutput, CoreError> {
    Ok(EffectOutput::None)
  }
  fn apply_async(&self, ctx: Context, config: Arc<Self::Config>) -> BoxFuture<'static, Result<EffectOutput, CoreError>> {
    Box::pin(ready(self.apply(ctx, config)))
  }
}

#[derive(Clone)]
pub struct Component {
  id: u64,
  name: Option<EffectLabel>,
  inject: Inject,
  provide: Vec<String>,
  executor: ComponentExecutor,
}
impl Component {
  fn mk(executor: ComponentExecutor) -> Self {
    Self { id: NEXT_COMPONENT_ID.fetch_add(1, Ordering::Relaxed), name: None, inject: Inject::empty(), provide: Vec::new(), executor }
  }
  #[inline]
  fn bump_id(&mut self) {
    self.id = NEXT_COMPONENT_ID.fetch_add(1, Ordering::Relaxed);
  }
  pub fn from_executor(executor: ExecutorFn) -> Self {
    Self::mk(ComponentExecutor::Async(executor))
  }
  pub fn new<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(f: F) -> Self {
    Self::mk(ComponentExecutor::Sync(Arc::new(move |ctx, _| f(ctx))))
  }
  pub fn new_async<F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<EffectOutput, CoreError>> + Send + 'static>(f: F) -> Self {
    let f = Arc::new(f);
    Self::from_executor(Arc::new(move |ctx, _| Box::pin(f(ctx))))
  }
  pub fn with_config<C: Any + Send + Sync + 'static, F: Fn(Context, Arc<C>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(f: F) -> Self {
    Self::mk(ComponentExecutor::Sync(Arc::new(move |ctx, cfg| f(ctx.clone(), downcast_cfg::<C>(&ctx.fiber().name(), cfg)?))))
  }
  pub fn with_config_async<C: Any + Send + Sync + 'static, F: Fn(Context, Arc<C>) -> BoxFuture<'static, Result<EffectOutput, CoreError>> + Send + Sync + 'static>(f: F) -> Self {
    Self::from_executor(Arc::new(move |ctx, cfg| downcast_cfg::<C>(&ctx.fiber().name(), cfg).map_or_else(|e| Box::pin(ready(Err(e))) as BoxFuture<'static, _>, |t| f(ctx, t))))
  }
  pub fn from_plugin<P: Plugin>(plugin: P) -> Self {
    let (inject, provide, plugin) = (plugin.inject(), plugin.provide(), Arc::new(plugin));
    let comp =
      if P::IS_ASYNC { Self::with_config_async::<P::Config, _>(move |ctx, cfg| plugin.apply_async(ctx, cfg)) } else { Self::with_config::<P::Config, _>(move |ctx, cfg| plugin.apply(ctx, cfg)) };
    comp.with_static_name(P::NAME).with_inject(inject).with_provide(provide)
  }
  pub fn id(&self) -> u64 {
    self.id
  }
  pub fn inject_deps(&self) -> &Inject {
    &self.inject
  }
  pub fn provide_deps(&self) -> &[String] {
    &self.provide
  }
  pub fn with_static_name(mut self, name: &'static str) -> Self {
    self.bump_id();
    self.name = Some(EffectLabel::Borrowed(name));
    self
  }
  pub fn with_name(mut self, name: impl AsRef<str>) -> Self {
    self.bump_id();
    self.name = Some(EffectLabel::Shared(Arc::from(name.as_ref())));
    self
  }
  pub fn with_inject(mut self, inject: impl Into<Inject>) -> Self {
    self.bump_id();
    self.inject = inject.into();
    self
  }
  pub fn with_provide<I: IntoIterator<Item = S>, S: Into<String>>(mut self, provide: I) -> Self {
    self.bump_id();
    self.provide.clear();
    for item in provide {
      let s = item.into();
      if !self.provide.iter().any(|p| p == &s) {
        self.provide.push(s);
      }
    }
    self
  }
  pub fn provide_service<S: Service>(mut self) -> Self {
    self.bump_id();
    if !self.provide.iter().any(|p| p == S::NAME) {
      self.provide.push(S::NAME.to_owned());
    }
    self
  }
  impl_inject_forwarders!(require => require; optional => optional;);
  impl_inject_forwarders!(meta: require_meta => require_meta; optional_meta => optional_meta;);
  impl_inject_forwarders!(name: require_name => with_name; optional_name => optional_name;);
}

macro_rules! impl_inject_forwarders {
  ($($fn_name:ident => $target:ident;)+) => {
    $(pub fn $fn_name<S: Service>(mut self) -> Self { self.bump_id(); self.inject = self.inject.$target::<S>(); self })+
  };
  (meta: $($fn_name:ident => $target:ident;)+) => {
    $(pub fn $fn_name<S: Service>(mut self, metadata: S::Metadata) -> Self { self.bump_id(); self.inject = self.inject.$target::<S>(metadata); self })+
  };
  (name: $($fn_name:ident => $target:ident;)+) => {
    $(pub fn $fn_name(mut self, name: impl AsRef<str>) -> Self { self.bump_id(); self.inject = self.inject.$target(name); self })+
  };
}
use impl_inject_forwarders;

pub(super) struct ComponentRuntime {
  pub(super) id: u64,
  pub(super) name: Option<EffectLabel>,
  pub(super) provide: Vec<String>,
  pub(super) executor: ComponentExecutor,
}
impl ComponentRuntime {
  fn new(id: u64, name: Option<EffectLabel>, provide: Vec<String>, executor: ComponentExecutor) -> Arc<Self> {
    Arc::new(Self { id, name, provide, executor })
  }
}

#[derive(Default)]
struct AliasTable {
  ids: FastMap<u64, u64>,
  rev: FastMap<u64, Vec<u64>>,
  targets: FastMap<u64, Component>,
}

const RUNTIME_SHARDS: usize = 16;
type RuntimeSlot = (Arc<ComponentRuntime>, SingleOrMap<u64, Fiber>);
type RuntimeShard = CachePadded<RwLock<FastMap<u64, RuntimeSlot>>>;

#[derive(Default)]
pub(super) struct ComponentRegistryInner {
  runtimes: [RuntimeShard; RUNTIME_SHARDS],
  alias_count: AtomicUsize,
  aliases: RwLock<AliasTable>,
  providers: RwLock<ProviderIndex>,
}
impl ComponentRegistryInner {
  #[inline(always)]
  fn shard_index(id: u64) -> usize {
    (id as usize) & (RUNTIME_SHARDS - 1)
  }
  #[inline(always)]
  fn runtime_shard(&self, id: u64) -> &RwLock<FastMap<u64, RuntimeSlot>> {
    &self.runtimes[Self::shard_index(id)]
  }
  pub(super) fn all_fibers(&self, root_fiber: &Fiber) -> Vec<Fiber> {
    let mut out = vec![root_fiber.clone()];
    for shard in &self.runtimes {
      let guard = read(shard);
      for (_, fibers) in guard.values() {
        out.extend(fibers.values().cloned());
      }
    }
    out.sort_unstable_by_key(Fiber::id);
    out.dedup_by_key(|f| f.id());
    out
  }
  pub(super) fn add_provider(&self, fiber: &Fiber, service: &str) {
    write(&self.providers).add(fiber, service);
  }
  pub(super) fn remove_provider(&self, fiber_id: u64, service: &str) {
    write(&self.providers).remove(fiber_id, service);
  }
  pub(super) fn detach_provisions(&self, fiber_id: u64, provisions: &RealmMap<Arc<ServiceBinding>>) {
    let mut idx = write(&self.providers);
    provisions.values().for_each(|b| idx.remove(fiber_id, b.key_info().name));
  }
  pub(super) fn replace_declared_providers(&self, fiber: &Fiber, old_provs: &[String], new_provs: &[String]) {
    let mut idx = write(&self.providers);
    old_provs.iter().for_each(|svc| idx.remove(fiber.id(), svc));
    new_provs.iter().for_each(|svc| idx.add(fiber, svc));
  }
  pub(super) fn unregister_fiber_providers(&self, fiber_id: u64, declared: &[String]) {
    let mut idx = write(&self.providers);
    declared.iter().for_each(|svc| idx.remove(fiber_id, svc));
    idx.fibers.remove(&fiber_id);
  }
  fn check_cycles(&self, start_ids: &[u64], overrides: &FastMap<u64, OverrideSpec<'_>>, overlay: &FastMap<String, Vec<u64>>) -> Result<(), CoreError> {
    for &sid in start_ids {
      let spec = &overrides[&sid];
      if spec.inject.has_required()
        && !spec.provisions.is_empty()
        && let Some(cycle) = (CycleDfs { reg: self, start_id: sid, overrides, overlay, live: FastMap::default(), path: vec![sid], visited: FastSet::from_iter([sid]) }).visit(sid)
      {
        return Err(CoreError::CircularDependency { component: Some(spec.name.clone()), cycle });
      }
      if !spec.inject.is_empty()
        && let Some((svc, _)) = spec.provisions.iter().find(|(svc, realm)| spec.inject.contains(svc) && spec.ctx.realm_id(svc) == *realm)
      {
        return Err(CoreError::custom(format!("cannot inject and provide the same service \"{svc}\"")));
      }
    }
    Ok(())
  }
  pub(super) fn detect_cycle_for(&self, id: u64, name: &str, ctx: &Context, inject: &Inject, provide: &[(String, RealmId)]) -> Result<(), CoreError> {
    if inject.is_empty() || provide.is_empty() {
      return Ok(());
    }
    let mut ov: FastMap<String, Vec<u64>> = FastMap::default();
    provide.iter().for_each(|(svc, _)| ov.entry(svc.clone()).or_default().push(id));
    self.check_cycles(&[id], &FastMap::from_iter([(id, OverrideSpec { name: name.to_owned(), ctx: ctx.clone(), inject, provisions: provide.to_vec() })]), &ov)
  }
  pub(super) fn remove_fiber_and_prune(&self, id: u64, fiber_id: u64) {
    let old_rt = {
      let mut rts = write(self.runtime_shard(id));
      let Some(slot) = rts.get_mut(&id) else {
        return;
      };
      _ = slot.1.remove(&fiber_id);
      if !slot.1.is_empty() {
        return;
      }
      rts.remove(&id)
    };
    let old_comp = (self.alias_count.load(Ordering::Acquire) != 0).then(|| {
      let mut a = write(&self.aliases);
      let old = a.targets.remove(&id);
      a.rev.remove(&id).into_iter().flatten().for_each(|src| _ = a.ids.remove(&src));
      self.alias_count.store(a.targets.len(), Ordering::Release);
      old
    });
    drop((old_comp, old_rt));
  }
}

impl Context {
  pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError> {
    self.use_component_with(component, unit_arc(), FiberOptions::default())
  }
  pub fn replace(&self, old: &Component, new_comp: Component) -> Vec<Fiber> {
    self.try_replace(old, new_comp).unwrap_or_default()
  }
  pub fn plugin<P: Plugin>(&self, plugin: P) -> Result<Fiber, CoreError>
  where
    P::Config: Default,
  {
    self.plugin_with_options(plugin, P::Config::default(), FiberOptions::default())
  }
  pub fn plugin_with<P: Plugin>(&self, plugin: P, config: P::Config) -> Result<Fiber, CoreError> {
    self.plugin_with_options(plugin, config, FiberOptions::default())
  }
  pub fn plugin_with_options<P: Plugin>(&self, plugin: P, config: P::Config, options: FiberOptions) -> Result<Fiber, CoreError> {
    self.use_component_with(Component::from_plugin(plugin), into_any_arc(config), options)
  }
  pub fn inject<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(&self, deps: impl Into<Inject>, cb: F) -> Result<Fiber, CoreError> {
    self.use_component(Component::new(cb).with_inject(deps))
  }
  pub fn try_replace(&self, old: &Component, new_comp: Component) -> Result<Vec<Fiber>, CoreError> {
    if !self.inner.is_root_admin {
      return Err(CoreError::custom("component replacement requires a root context"));
    }
    let comps = &self.inner.root.components;
    let old_id = if comps.alias_count.load(Ordering::Acquire) == 0 { old.id } else { read(&comps.aliases).ids.get(&old.id).copied().unwrap_or(old.id) };
    let (mut overrides, mut overlay, mut replaced_ids) = (FastMap::default(), FastMap::<String, Vec<u64>>::default(), Vec::new());
    let pre_snapshot = read(comps.runtime_shard(old_id)).get(&old_id).map(|(rt, fs)| {
      let mut list: Vec<Fiber> = fs.values().cloned().collect();
      list.sort_unstable_by_key(Fiber::id);
      (rt.provide.is_empty(), list)
    });
    if let Some((old_provide_empty, fibers)) = pre_snapshot {
      let inherit_live = new_comp.provide.is_empty() && old_provide_empty;
      for f in fibers {
        let (fid, fctx) = (f.id(), f.ctx());
        let provide = if inherit_live { f.live_provisions() } else { declared_provisions(&fctx, &new_comp.provide) };
        for (svc, _) in &provide {
          let ids = overlay.entry(svc.clone()).or_default();
          (!ids.contains(&fid)).then(|| ids.push(fid));
        }
        overrides.insert(fid, OverrideSpec { name: new_comp.name.as_deref().map_or_else(|| f.name(), str::to_owned), ctx: fctx, inject: &new_comp.inject, provisions: provide });
        replaced_ids.push(fid);
      }
    }
    if replaced_ids.is_empty()
      && !new_comp.inject.is_empty()
      && let Some(svc) = new_comp.provide.iter().find(|svc| new_comp.inject.contains(svc))
    {
      return Err(CoreError::custom(format!("cannot inject and provide the same service \"{svc}\"")));
    }
    comps.check_cycles(&replaced_ids, &overrides, &overlay)?;
    let (same_id, mk_rt) = (old_id == new_comp.id, |c: &Component| ComponentRuntime::new(c.id, c.name.clone(), c.provide.clone(), c.executor.clone()));
    let (old_si, new_si) = (ComponentRegistryInner::shard_index(old_id), ComponentRegistryInner::shard_index(new_comp.id));
    let (replaced, _dropped) = {
      let apply_replace = |old_map: &mut FastMap<u64, RuntimeSlot>, new_map: Option<&mut FastMap<u64, RuntimeSlot>>| {
        let mut a = write(&comps.aliases);
        let dropped = if same_id {
          (a.targets.insert(old_id, new_comp.clone()), None)
        } else {
          let d = a.targets.remove(&old_id);
          if let Some(p) = a.ids.remove(&new_comp.id)
            && a.rev.get_mut(&p).is_some_and(|l| {
              l.retain(|&x| x != new_comp.id);
              l.is_empty()
            })
          {
            a.rev.remove(&p);
          }
          let mut moved = a.rev.remove(&old_id).unwrap_or_default();
          moved.retain(|&k| {
            k != new_comp.id && {
              a.ids.insert(k, new_comp.id);
              true
            }
          });
          a.ids.insert(old_id, new_comp.id);
          moved.push(old_id);
          a.rev.entry(new_comp.id).or_default().extend(moved);
          (d, a.targets.insert(new_comp.id, new_comp.clone()))
        };
        comps.alias_count.store(a.targets.len(), Ordering::Release);
        let replaced = if same_id {
          old_map.get_mut(&old_id).map(|slot| {
            let fresh = mk_rt(&new_comp);
            let old_rt = std::mem::replace(&mut slot.0, Arc::clone(&fresh));
            let mut fs: Vec<Fiber> = slot.1.values().cloned().collect();
            fs.sort_unstable_by_key(Fiber::id);
            (old_rt, fresh, fs)
          })
        } else {
          old_map.remove(&old_id).and_then(|(old_rt, old_fibers)| {
            if old_fibers.is_empty() {
              return None;
            }
            let mut fs: Vec<Fiber> = old_fibers.values().cloned().collect();
            fs.sort_unstable_by_key(Fiber::id);
            let dst = new_map.unwrap_or(old_map);
            let dst_slot = dst.entry(new_comp.id).or_insert_with(|| (mk_rt(&new_comp), SingleOrMap::Empty));
            for f in &fs {
              dst_slot.1.insert(f.id(), f.clone());
            }
            Some((old_rt, Arc::clone(&dst_slot.0), fs))
          })
        };
        drop(a);
        (replaced, dropped)
      };
      if old_si == new_si {
        let mut s = write(&comps.runtimes[old_si]);
        apply_replace(&mut s, None)
      } else if old_si < new_si {
        let (mut s1, mut s2) = (write(&comps.runtimes[old_si]), write(&comps.runtimes[new_si]));
        apply_replace(&mut s1, Some(&mut s2))
      } else {
        let (mut s1, mut s2) = (write(&comps.runtimes[new_si]), write(&comps.runtimes[old_si]));
        apply_replace(&mut s2, Some(&mut s1))
      }
    };
    let Some((_old_rt, new_rt, updated)) = replaced else {
      return Ok(Vec::new());
    };
    let new_inject = Arc::new(new_comp.inject);
    updated.iter().for_each(|f| {
      f.replace_runtime(&new_rt, Arc::clone(&new_inject));
      self.emit_internal_with::<crate::events::InternalReplaceEvent>(|| crate::events::InternalReplacePayload { fiber: f.clone() });
    });
    Ok(updated)
  }
  pub fn use_component_with(&self, component: Component, config: AnyArc, options: FiberOptions) -> Result<Fiber, CoreError> {
    let comps = &self.inner.root.components;
    let component = if comps.alias_count.load(Ordering::Acquire) == 0 {
      component
    } else {
      let a = read(&comps.aliases);
      a.targets.get(a.ids.get(&component.id).unwrap_or(&component.id)).cloned().unwrap_or(component)
    };
    self.fiber().assert_running_generation(self.generation())?;
    if !component.inject.is_empty() && !component.provide.is_empty() {
      let name = component.name.as_deref().map_or_else(|| format!("component#{}", component.id), str::to_owned);
      comps.detect_cycle_for(0, &name, self, &component.inject, &declared_provisions(self, &component.provide))?;
    }
    let Component { id, name, inject: comp_inject, provide, executor } = component;
    let (has_inject, inject) = (!comp_inject.is_empty(), if !comp_inject.is_empty() { Arc::new(comp_inject) } else { empty_inject() });
    let fast_loading = !has_inject && provide.is_empty();
    let (runtime, fiber) = {
      let mut shard = write(comps.runtime_shard(id));
      let slot = shard.entry(id).or_insert_with(|| (ComponentRuntime::new(id, name, provide, executor), SingleOrMap::Empty));
      let rt = Arc::clone(&slot.0);
      let fiber = Fiber::new_child(Arc::clone(&self.inner.root), self.clone(), options, Arc::clone(&config), Arc::clone(&inject), Arc::clone(&rt), fast_loading);
      slot.1.insert(fiber.id(), fiber.clone());
      (rt, fiber)
    };
    let fast_args = fast_loading.then(|| (config, Arc::clone(&runtime)));
    let fiber_ctx = self.set_child_fiber(fiber.clone(), 1);
    fiber
      .mount_child_on(self, fiber_ctx, fast_args, |fctx| {
        if !runtime.provide.is_empty() {
          let mut idx = write(&comps.providers);
          runtime.provide.iter().for_each(|svc| idx.add(&fiber, svc));
        }
        has_inject.then(|| self.inner.root.services.update_watchers(&fiber, fctx, &Inject::empty(), &inject));
      })
      .inspect_err(|_| comps.remove_fiber_and_prune(runtime.id, fiber.id()))?;
    self.emit_internal_with::<crate::events::InternalFiberEvent>(|| crate::events::InternalFiberPayload { fiber: fiber.clone(), disposed: false });
    Ok(fiber)
  }
}

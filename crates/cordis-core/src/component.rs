use crate::{
  context::Context,
  fiber::{EffectOutput, Fiber, FiberInner, FiberOptions},
  reflect::{Inject, RealmId, declared_provisions, downcast_cfg, empty_inject},
  service::Service,
  utils::{
    AnyArc, CoreError, FastMap, FastSet,
    chain::{Chain, Key},
    into_any_arc,
    lock::{read, write},
    unit_arc,
  },
};
use futures_util::future::{BoxFuture, ready};
use std::{
  any::Any,
  collections::{HashMap, HashSet},
  future::Future,
  sync::{
    Arc, RwLock, Weak,
    atomic::{AtomicU64, AtomicUsize, Ordering},
  },
};

pub(super) type ExecutorFn = Arc<dyn Fn(Context, AnyArc) -> BoxFuture<'static, Result<EffectOutput, CoreError>> + Send + Sync>;
pub(super) type SyncExecutorFn = Arc<dyn Fn(Context, AnyArc) -> Result<EffectOutput, CoreError> + Send + Sync>;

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
  provide: Vec<(String, RealmId)>,
}

#[derive(Default)]
pub(super) struct ProviderIndex {
  by_service: FastMap<String, FastMap<u64, u32>>,
  pub(super) fibers: FastMap<u64, Weak<FiberInner>>,
}
impl ProviderIndex {
  pub(super) fn add(&mut self, fiber: &Fiber, service: &str) {
    *self.by_service.entry(service.to_owned()).or_default().entry(fiber.id()).or_insert(0) += 1;
    self.fibers.entry(fiber.id()).or_insert_with(|| Arc::downgrade(&fiber.inner));
  }
  pub(super) fn remove(&mut self, fiber_id: u64, service: &str) {
    if self.by_service.get_mut(service).is_some_and(|b| {
      if b.get_mut(&fiber_id).is_some_and(|c| {
        *c -= 1;
        *c == 0
      }) {
        b.remove(&fiber_id);
      }
      b.is_empty()
    }) {
      self.by_service.remove(service);
    }
  }
}

struct CycleDfs<'a, 'b> {
  reg: &'a ComponentRegistryInner,
  start_id: u64,
  overrides: &'a HashMap<u64, OverrideSpec<'b>>,
  overlay: &'a HashMap<String, Vec<u64>>,
  live: HashMap<u64, Fiber>,
  path: Vec<u64>,
  visited: HashSet<u64>,
}
impl<'a, 'b> CycleDfs<'a, 'b> {
  fn new(reg: &'a ComponentRegistryInner, start_id: u64, overrides: &'a HashMap<u64, OverrideSpec<'b>>, overlay: &'a HashMap<String, Vec<u64>>) -> Self {
    Self { reg, start_id, overrides, overlay, live: HashMap::new(), path: vec![start_id], visited: HashSet::from([start_id]) }
  }
  fn visit(&mut self, cur_id: u64) -> Option<Vec<String>> {
    let (ctx, req_deps): (Context, Vec<String>) = if let Some(ov) = self.overrides.get(&cur_id) {
      (ov.ctx.clone(), ov.inject.required_names().map(str::to_owned).collect())
    } else {
      let f = self.live.get(&cur_id)?;
      (f.ctx(), read(&f.inner.data).inject.required_names().map(str::to_owned).collect())
    };
    for dep in req_deps.iter() {
      let realm = ctx.realm_id(dep);
      let mut next_ids: Vec<u64> = self.overlay.get(dep).into_iter().flatten().copied().filter(|oid| self.overrides[oid].provide.iter().any(|(p, r)| p == dep && *r == realm)).collect();
      {
        let idx = read(&self.reg.providers);
        for fid in idx.by_service.get(dep).into_iter().flat_map(|b| b.keys()).filter(|fid| !self.overrides.contains_key(fid)) {
          if let Some(inner) = idx.fibers.get(fid).and_then(Weak::upgrade) {
            let fiber = Fiber { inner };
            if fiber.provides_in_realm(dep, realm) {
              self.live.entry(*fid).or_insert(fiber);
              next_ids.push(*fid);
            }
          }
        }
      }
      next_ids.sort_unstable();
      next_ids.dedup();
      for next_id in next_ids {
        if next_id == self.start_id {
          return Some(self.path.iter().copied().chain([self.start_id]).map(|fid| self.overrides.get(&fid).map_or_else(|| self.live[&fid].name(), |o| o.name.clone())).collect());
        }
        if self.visited.insert(next_id) {
          self.path.push(next_id);
          if let Some(c) = self.visit(next_id) {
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
  name: Option<Arc<str>>,
  inject: Inject,
  provide: Vec<String>,
  executor: ComponentExecutor,
}
macro_rules! fwd_inject {
  (svc: $($m:ident),+ $(,)?) => { $(pub fn $m<S: Service>(mut self) -> Self { self.inject = self.inject.$m::<S>(); self })+ };
  (meta: $($m:ident),+ $(,)?) => { $(pub fn $m<S: Service>(mut self, metadata: S::Metadata) -> Self { self.inject = self.inject.$m::<S>(metadata); self })+ };
  (name: $($m:ident => $im:ident),+ $(,)?) => { $(pub fn $m(mut self, name: impl AsRef<str>) -> Self { self.inject = self.inject.$im(name); self })+ };
}
impl Component {
  fn from_comp_executor(executor: ComponentExecutor) -> Self {
    Self { id: NEXT_COMPONENT_ID.fetch_add(1, Ordering::Relaxed), name: None, inject: Inject::empty(), provide: Vec::new(), executor }
  }
  pub fn from_executor(executor: ExecutorFn) -> Self {
    Self::from_comp_executor(ComponentExecutor::Async(executor))
  }
  pub fn new<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(f: F) -> Self {
    Self::from_comp_executor(ComponentExecutor::Sync(Arc::new(move |ctx, _| f(ctx))))
  }
  pub fn new_async<F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<EffectOutput, CoreError>> + Send + 'static>(f: F) -> Self {
    let f = Arc::new(f);
    Self::from_executor(Arc::new(move |ctx, _| Box::pin(f(ctx))))
  }
  pub fn with_config<C: Any + Send + Sync + 'static, F: Fn(Context, Arc<C>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(f: F) -> Self {
    Self::from_comp_executor(ComponentExecutor::Sync(Arc::new(move |ctx, cfg| {
      let typed = downcast_cfg::<C>(&ctx.fiber().name(), cfg)?;
      f(ctx, typed)
    })))
  }
  pub fn with_config_async<C: Any + Send + Sync + 'static, F: Fn(Context, Arc<C>) -> BoxFuture<'static, Result<EffectOutput, CoreError>> + Send + Sync + 'static>(f: F) -> Self {
    Self::from_executor(Arc::new(move |ctx, cfg| match downcast_cfg::<C>(&ctx.fiber().name(), cfg) {
      Ok(typed) => f(ctx, typed),
      Err(e) => Box::pin(ready(Err(e))),
    }))
  }
  pub const fn id(&self) -> u64 {
    self.id
  }
  pub fn inject_deps(&self) -> &Inject {
    &self.inject
  }
  pub fn with_name(mut self, name: impl Into<String>) -> Self {
    self.name = Some(Arc::from(name.into()));
    self
  }
  pub fn with_inject(mut self, inject: impl Into<Inject>) -> Self {
    self.inject = inject.into();
    self
  }
  pub fn with_provide<I: IntoIterator<Item = S>, S: Into<String>>(mut self, provide: I) -> Self {
    self.provide = provide.into_iter().map(Into::into).collect();
    self
  }
  pub fn provide_service<S: Service>(mut self) -> Self {
    if !self.provide.iter().any(|p| p == S::NAME) {
      self.provide.push(S::NAME.to_owned());
    }
    self
  }
  pub fn from_plugin<P: Plugin>(plugin: P) -> Self {
    let (inject, provide, plugin) = (plugin.inject(), plugin.provide(), Arc::new(plugin));
    Self::with_config_async::<P::Config, _>(move |ctx, cfg| plugin.apply_async(ctx, cfg)).with_name(P::NAME).with_inject(inject).with_provide(provide)
  }
  fwd_inject!(svc: require, optional);
  fwd_inject!(meta: require_meta, optional_meta);
  fwd_inject!(name: require_name => with_name, optional_name => optional_name);
}

#[derive(Default)]
enum FiberSet {
  #[default]
  Empty,
  One(Fiber),
  Many(Chain<Fiber>, FastMap<u64, Key>),
}
impl FiberSet {
  #[inline]
  fn is_empty(&self) -> bool {
    match self {
      Self::Empty => true,
      Self::One(_) => false,
      Self::Many(c, _) => c.is_empty(),
    }
  }
  fn to_vec(&self) -> Vec<Fiber> {
    match self {
      Self::Empty => Vec::new(),
      Self::One(f) => vec![f.clone()],
      Self::Many(c, _) => c.iter().map(|(_, f)| f.clone()).collect(),
    }
  }
  fn add(&mut self, fiber: Fiber) {
    match self {
      Self::Empty => *self = Self::One(fiber),
      Self::One(existing) if existing.id() == fiber.id() => {}
      Self::One(_) => {
        let Self::One(existing) = std::mem::replace(self, Self::Empty) else { unreachable!() };
        let (mut c, mut m) = (Chain::new(), FastMap::default());
        let k0 = c.push_back(existing.clone());
        m.insert(existing.id(), k0);
        let k1 = c.push_back(fiber.clone());
        m.insert(fiber.id(), k1);
        *self = Self::Many(c, m);
      }
      Self::Many(c, m) => {
        if let std::collections::hash_map::Entry::Vacant(s) = m.entry(fiber.id()) {
          s.insert(c.push_back(fiber));
        }
      }
    }
  }
  fn remove(&mut self, fiber_id: u64) -> bool {
    match self {
      Self::Empty => true,
      Self::One(existing) if existing.id() == fiber_id => {
        *self = Self::Empty;
        true
      }
      Self::One(_) => false,
      Self::Many(c, m) => {
        if let Some(k) = m.remove(&fiber_id) {
          c.remove(k);
        }
        if c.is_empty() {
          *self = Self::Empty;
          true
        } else {
          false
        }
      }
    }
  }
}

pub(super) struct ComponentRuntime {
  pub(super) id: u64,
  pub(super) name: Option<Arc<str>>,
  pub(super) provide: Vec<String>,
  pub(super) provide_set: FastSet<String>,
  pub(super) executor: ComponentExecutor,
  fibers: RwLock<FiberSet>,
}
impl ComponentRuntime {
  fn from_component(c: &Component) -> Arc<Self> {
    Arc::new(Self {
      id: c.id,
      name: c.name.clone(),
      provide_set: if c.provide.is_empty() { FastSet::default() } else { c.provide.iter().cloned().collect() },
      provide: c.provide.clone(),
      executor: c.executor.clone(),
      fibers: RwLock::new(FiberSet::Empty),
    })
  }
  fn from_owned(id: u64, name: Option<Arc<str>>, provide: Vec<String>, executor: ComponentExecutor) -> Arc<Self> {
    let provide_set = if provide.is_empty() { FastSet::default() } else { provide.iter().cloned().collect() };
    Arc::new(Self { id, name, provide_set, provide, executor, fibers: RwLock::new(FiberSet::Empty) })
  }
  fn fibers(&self) -> Vec<Fiber> {
    read(&self.fibers).to_vec()
  }
  pub(super) fn add_fiber(&self, fiber: Fiber) {
    write(&self.fibers).add(fiber);
  }
  pub(super) fn remove_fiber(&self, fiber_id: u64) -> bool {
    write(&self.fibers).remove(fiber_id)
  }
}

#[derive(Default)]
struct AliasTable {
  ids: HashMap<u64, u64>,
  rev: HashMap<u64, Vec<u64>>,
  targets: HashMap<u64, Component>,
}
impl AliasTable {
  fn retarget(&mut self, old_id: u64, new_comp: &Component) -> (Option<Component>, Option<Component>) {
    if old_id == new_comp.id {
      return (self.targets.insert(old_id, new_comp.clone()), None);
    }
    let dropped = self.targets.remove(&old_id);
    if let Some(prev) = self.ids.remove(&new_comp.id)
      && let Some(list) = self.rev.get_mut(&prev)
    {
      list.retain(|&x| x != new_comp.id);
      if list.is_empty() {
        self.rev.remove(&prev);
      }
    }
    let mut moved = self.rev.remove(&old_id).unwrap_or_default();
    moved.retain(|&k| {
      k != new_comp.id && {
        self.ids.insert(k, new_comp.id);
        true
      }
    });
    self.ids.insert(old_id, new_comp.id);
    moved.push(old_id);
    self.rev.entry(new_comp.id).or_default().extend(moved);
    (dropped, self.targets.insert(new_comp.id, new_comp.clone()))
  }
}

#[derive(Default)]
pub(super) struct ComponentRegistryInner {
  runtimes: RwLock<FastMap<u64, Arc<ComponentRuntime>>>,
  alias_count: AtomicUsize,
  aliases: RwLock<AliasTable>,
  pub(super) providers: RwLock<ProviderIndex>,
}
impl ComponentRegistryInner {
  fn get_or_insert_runtime_owned(&self, id: u64, name: Option<Arc<str>>, provide: Vec<String>, executor: ComponentExecutor) -> Arc<ComponentRuntime> {
    let mut rts = write(&self.runtimes);
    Arc::clone(rts.entry(id).or_insert_with(|| ComponentRuntime::from_owned(id, name, provide, executor)))
  }
  fn resolve_alias(&self, c: Component) -> Component {
    if self.alias_count.load(Ordering::Acquire) == 0 {
      c
    } else {
      let a = read(&self.aliases);
      let tid = a.ids.get(&c.id).copied().unwrap_or(c.id);
      a.targets.get(&tid).cloned().unwrap_or(c)
    }
  }
  fn resolve_alias_id(&self, id: u64) -> u64 {
    if self.alias_count.load(Ordering::Acquire) == 0 { id } else { read(&self.aliases).ids.get(&id).copied().unwrap_or(id) }
  }
  pub(super) fn remove_if_drained(&self, rt: &Arc<ComponentRuntime>) {
    if read(&rt.fibers).is_empty() {
      self.prune_runtime_if_empty(rt.id, Some(rt));
    }
  }
  fn check_cycles(&self, start_ids: &[u64], overrides: &HashMap<u64, OverrideSpec<'_>>, overlay: &HashMap<String, Vec<u64>>) -> Result<(), CoreError> {
    for &start_id in start_ids {
      let spec = &overrides[&start_id];
      if spec.inject.has_required()
        && !spec.provide.is_empty()
        && let Some(cycle) = CycleDfs::new(self, start_id, overrides, overlay).visit(start_id)
      {
        return Err(CoreError::CircularDependency { component: Some(spec.name.clone()), cycle });
      }
    }
    Ok(())
  }
  pub(super) fn detect_cycle_for(&self, id: u64, name: &str, ctx: &Context, inject: &Inject, provide: &[(String, RealmId)]) -> Result<(), CoreError> {
    if !inject.has_required() || provide.is_empty() {
      return Ok(());
    }
    let mut overlay: HashMap<String, Vec<u64>> = HashMap::new();
    provide.iter().for_each(|(svc, _)| overlay.entry(svc.clone()).or_default().push(id));
    self.check_cycles(&[id], &HashMap::from([(id, OverrideSpec { name: name.to_owned(), ctx: ctx.clone(), inject, provide: provide.to_vec() })]), &overlay)
  }
  pub(super) fn prune_runtime_if_empty(&self, id: u64, expected: Option<&Arc<ComponentRuntime>>) {
    let dropped = {
      let mut rts = write(&self.runtimes);
      if !rts.get(&id).is_some_and(|cur| expected.is_none_or(|e| Arc::ptr_eq(cur, e)) && read(&cur.fibers).is_empty()) {
        return;
      }
      let old_rt = rts.remove(&id);
      let old_comp = (self.alias_count.load(Ordering::Acquire) != 0).then(|| {
        let mut a = write(&self.aliases);
        let old = a.targets.remove(&id);
        if let Some(srcs) = a.rev.remove(&id) {
          srcs.into_iter().for_each(|src| _ = a.ids.remove(&src));
        }
        self.alias_count.store(a.targets.len(), Ordering::Release);
        old
      });
      (old_comp, old_rt)
    };
    drop(dropped);
  }
}

impl Context {
  getters! { |s|
    pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError> => s.use_component_with(component, unit_arc(), FiberOptions::default());
    pub fn replace(&self, old: &Component, new_comp: Component) -> Vec<Fiber> => s.try_replace(old, new_comp).unwrap_or_default();
  }
  pub fn plugin<P: Plugin>(&self, plugin: P) -> Result<Fiber, CoreError>
  where
    P::Config: Default,
  {
    self.plugin_with(plugin, P::Config::default())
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
    let (comps, old_id) = (&self.inner.root.components, self.inner.root.components.resolve_alias_id(old.id));
    let (mut overrides, mut overlay, mut replaced_ids) = (HashMap::new(), HashMap::<String, Vec<u64>>::new(), Vec::new());
    if let Some(old_rt) = read(&comps.runtimes).get(&old_id).cloned() {
      let inherit_live = new_comp.provide.is_empty() && old_rt.provide.is_empty();
      for f in old_rt.fibers() {
        let (fid, fctx) = (f.id(), f.ctx());
        let provide = if inherit_live { read(&f.inner.data).provisions.values().map(|p| (p.name.as_ref().to_owned(), p.realm)).collect() } else { declared_provisions(&fctx, &new_comp.provide) };
        for (svc, _) in &provide {
          let ids = overlay.entry(svc.clone()).or_default();
          if !ids.contains(&fid) {
            ids.push(fid);
          }
        }
        overrides.insert(fid, OverrideSpec { name: new_comp.name.as_deref().map_or_else(|| f.name(), str::to_owned), ctx: fctx, inject: &new_comp.inject, provide });
        replaced_ids.push(fid);
      }
    }
    replaced_ids.sort_unstable();
    comps.check_cycles(&replaced_ids, &overrides, &overlay)?;
    let same_id = old_id == new_comp.id;
    let (old_rt, new_rt, dropped_comp) = {
      let mut rts = write(&comps.runtimes);
      let (prev, fresh) = if same_id {
        let Some(slot) = rts.get_mut(&old_id) else { return Ok(Vec::new()) };
        let fresh = ComponentRuntime::from_component(&new_comp);
        (std::mem::replace(slot, Arc::clone(&fresh)), fresh)
      } else {
        let Some(old_rt) = rts.get(&old_id).cloned() else { return Ok(Vec::new()) };
        let new_rt = Arc::clone(rts.entry(new_comp.id).or_insert_with(|| ComponentRuntime::from_component(&new_comp)));
        (old_rt, new_rt)
      };
      let mut aliases = write(&comps.aliases);
      let dropped = aliases.retarget(old_id, &new_comp);
      comps.alias_count.store(aliases.targets.len(), Ordering::Release);
      (prev, fresh, dropped)
    };
    drop(dropped_comp);
    let (updated, new_inject) = (old_rt.fibers(), Arc::new(new_comp.inject));
    updated.iter().for_each(|f| f.replace_runtime(Arc::clone(&new_rt), Arc::clone(&new_inject)));
    if !same_id {
      comps.remove_if_drained(&old_rt);
    }
    comps.remove_if_drained(&new_rt);
    Ok(updated)
  }
  pub fn use_component_with(&self, component: Component, config: AnyArc, options: FiberOptions) -> Result<Fiber, CoreError> {
    let comps = &self.inner.root.components;
    let component = comps.resolve_alias(component);
    self.fiber().assert_running_generation(self.generation())?;
    if component.inject.has_required() && !component.provide.is_empty() {
      let name = component.name.as_deref().map_or_else(|| format!("component#{}", component.id), str::to_owned);
      comps.detect_cycle_for(0, &name, self, &component.inject, &declared_provisions(self, &component.provide))?;
    }
    let Component { id, name, inject: comp_inject, provide, executor } = component;
    let runtime = comps.get_or_insert_runtime_owned(id, name, provide, executor);
    let has_inject = !comp_inject.is_empty();
    let inject = if has_inject { Arc::new(comp_inject) } else { empty_inject() };
    let fiber = Fiber::new_child(Arc::clone(&self.inner.root), self.clone(), options, config, if has_inject { Arc::clone(&inject) } else { inject.clone() }, Arc::clone(&runtime));
    let fiber_ctx = self.set_child_fiber(fiber.clone(), 1);
    runtime.add_fiber(fiber.clone());
    let parent_disp = self.fiber().attach_child_fiber(self, fiber.clone()).inspect_err(|_| {
      if runtime.remove_fiber(fiber.id()) {
        comps.remove_if_drained(&runtime);
      }
    })?;
    if !runtime.provide.is_empty() {
      let mut idx = write(&comps.providers);
      runtime.provide.iter().for_each(|svc| idx.add(&fiber, svc));
    }
    if has_inject {
      self.inner.root.services.update_watchers(&fiber, &fiber_ctx, &Inject::empty(), &inject);
    }
    fiber.finish_mount(fiber_ctx, parent_disp);
    Ok(fiber)
  }
}

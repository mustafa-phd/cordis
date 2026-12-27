use crate::{
  context::Context,
  fiber::{EffectOutput, Fiber, FiberInner, FiberOptions},
  reflect::{Inject, RealmId, declared_provisions, downcast_cfg, empty_inject},
  service::Service,
  utils::{
    AnyArc, CoreError, FastMap, FastSet, into_any_arc,
    lock::{lock, read, write},
    unit_arc,
  },
};
use futures_util::future::{BoxFuture, ready};
use std::{
  any::Any,
  future::Future,
  sync::{
    Arc, Mutex, RwLock, Weak,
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
type OverrideSpec<'a> = (String, Context, &'a Inject, Vec<(String, RealmId)>);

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
      Some((_, ctx, inject, _)) => (ctx.clone(), *inject),
      None => {
        let f = self.live.get(&cur_id)?;
        owned = read(&f.inner.data).inject.clone().unwrap_or_else(empty_inject);
        (f.ctx(), &*owned)
      }
    };
    for dep in inject.names_by(true) {
      let realm = ctx.realm_id(dep);
      let mut next_ids: Vec<u64> = self.overlay.get(dep).into_iter().flatten().copied().filter(|oid| self.overrides[oid].3.iter().any(|(p, r)| p == dep && *r == realm)).collect();
      {
        let idx = read(&self.reg.providers);
        for fid in idx.by_service.get(dep).into_iter().flat_map(|b| b.keys()).filter(|fid| !self.overrides.contains_key(fid)) {
          if let Some(f) = idx.fibers.get(fid).and_then(Weak::upgrade).map(|inner| Fiber { inner }).filter(|f| f.provides_in_realm(dep, realm)) {
            self.live.entry(*fid).or_insert(f);
            next_ids.push(*fid);
          }
        }
      }
      next_ids.sort_unstable();
      next_ids.dedup();
      for nid in next_ids {
        if nid == self.start_id {
          return Some(self.path.iter().copied().chain([self.start_id]).map(|fid| self.overrides.get(&fid).map_or_else(|| self.live[&fid].name(), |o| o.0.clone())).collect());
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
  (svc: $($m:ident),+) => { $(pub fn $m<S: Service>(mut self) -> Self { self.inject = self.inject.$m::<S>(); self })+ };
  (meta: $($m:ident),+) => { $(pub fn $m<S: Service>(mut self, metadata: S::Metadata) -> Self { self.inject = self.inject.$m::<S>(metadata); self })+ };
  (name: $($m:ident => $im:ident),+) => { $(pub fn $m(mut self, name: impl AsRef<str>) -> Self { self.inject = self.inject.$im(name); self })+ };
  (get: $($m:ident -> $ret:ty => |$s:ident| $body:expr;)+) => { $(pub fn $m(&self) -> $ret { let $s = self; $body })+ };
  (set: $($m:ident $([$($g:tt)*])? ($($a:ident: $t:ty),*) => |$s:ident| $body:expr;)+) => { $(pub fn $m$(<$($g)*>)?(mut self $(, $a: $t)*) -> Self { let $s = &mut self; $body; self })+ };
  (ctor: $($vis:vis $m:ident $([$($g:tt)*])? ($($a:ident: $t:ty),*) => $body:expr;)+) => { $($vis fn $m$(<$($g)*>)?($($a: $t),*) -> Self { $body })+ };
}
impl Component {
  fwd_inject! { ctor:
    mk(executor: ComponentExecutor) => Self { id: NEXT_COMPONENT_ID.fetch_add(1, Ordering::Relaxed), name: None, inject: Inject::empty(), provide: Vec::new(), executor };
    pub from_executor(executor: ExecutorFn) => Self::mk(ComponentExecutor::Async(executor));
    pub new[F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static](f: F) => Self::mk(ComponentExecutor::Sync(Arc::new(move |ctx, _| f(ctx))));
    pub new_async[F: Fn(Context) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<EffectOutput, CoreError>> + Send + 'static](f: F) => { let f = Arc::new(f); Self::from_executor(Arc::new(move |ctx, _| Box::pin(f(ctx)))) };
    pub with_config[C: Any + Send + Sync + 'static, F: Fn(Context, Arc<C>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static](f: F) => Self::mk(ComponentExecutor::Sync(Arc::new(move |ctx, cfg| f(ctx.clone(), downcast_cfg::<C>(&ctx.fiber().name(), cfg)?))));
    pub with_config_async[C: Any + Send + Sync + 'static, F: Fn(Context, Arc<C>) -> BoxFuture<'static, Result<EffectOutput, CoreError>> + Send + Sync + 'static](f: F) => Self::from_executor(Arc::new(move |ctx, cfg| downcast_cfg::<C>(&ctx.fiber().name(), cfg).map_or_else(|e| Box::pin(ready(Err(e))) as BoxFuture<'static, _>, |t| f(ctx, t))));
    pub from_plugin[P: Plugin](plugin: P) => { let (inject, provide, plugin) = (plugin.inject(), plugin.provide(), Arc::new(plugin)); Self::with_config_async::<P::Config, _>(move |ctx, cfg| plugin.apply_async(ctx, cfg)).with_name(P::NAME).with_inject(inject).with_provide(provide) };
  }
  fwd_inject! { get: id -> u64 => |s| s.id; inject_deps -> &Inject => |s| &s.inject; provide_deps -> &[String] => |s| &s.provide; }
  fwd_inject! { set:
    with_name(name: impl Into<String>) => |s| s.name = Some(Arc::from(name.into()));
    with_inject(inject: impl Into<Inject>) => |s| s.inject = inject.into();
    with_provide[I: IntoIterator<Item = S>, S: Into<String>](provide: I) => |s| s.provide = provide.into_iter().map(Into::into).collect();
    provide_service[S: Service]() => |s| _ = (!s.provide.iter().any(|p| p == S::NAME)).then(|| s.provide.push(S::NAME.to_owned()));
  }
  fwd_inject!(svc: require, optional);
  fwd_inject!(meta: require_meta, optional_meta);
  fwd_inject!(name: require_name => with_name, optional_name => optional_name);
}

pub(super) struct ComponentRuntime {
  pub(super) id: u64,
  pub(super) name: Option<Arc<str>>,
  pub(super) provide: Vec<String>,
  pub(super) executor: ComponentExecutor,
  fibers: Mutex<Vec<(u64, Fiber)>>,
}
impl ComponentRuntime {
  fn fibers(&self) -> Vec<Fiber> {
    lock(&self.fibers).iter().map(|(_, f)| f.clone()).collect()
  }
  pub(super) fn add_fiber(&self, fiber: Fiber) {
    let mut fs = lock(&self.fibers);
    (!fs.iter().any(|(id, _)| *id == fiber.id())).then(|| fs.push((fiber.id(), fiber)));
  }
  pub(super) fn remove_fiber(&self, fiber_id: u64) -> bool {
    let mut fs = lock(&self.fibers);
    (fs.iter().position(|(id, _)| *id == fiber_id).map(|p| fs.remove(p)), fs.is_empty()).1
  }
}

#[derive(Default)]
struct AliasTable {
  ids: FastMap<u64, u64>,
  rev: FastMap<u64, Vec<u64>>,
  targets: FastMap<u64, Component>,
}

#[derive(Default)]
pub(super) struct ComponentRegistryInner {
  runtimes: RwLock<FastMap<u64, Arc<ComponentRuntime>>>,
  alias_count: AtomicUsize,
  aliases: RwLock<AliasTable>,
  pub(super) providers: RwLock<ProviderIndex>,
}
impl ComponentRegistryInner {
  fn check_cycles(&self, start_ids: &[u64], overrides: &FastMap<u64, OverrideSpec<'_>>, overlay: &FastMap<String, Vec<u64>>) -> Result<(), CoreError> {
    for &sid in start_ids {
      let spec = &overrides[&sid];
      if spec.2.has_required()
        && !spec.3.is_empty()
        && let Some(cycle) = (CycleDfs { reg: self, start_id: sid, overrides, overlay, live: FastMap::default(), path: vec![sid], visited: FastSet::from_iter([sid]) }).visit(sid)
      {
        return Err(CoreError::CircularDependency { component: Some(spec.0.clone()), cycle });
      }
    }
    Ok(())
  }
  pub(super) fn detect_cycle_for(&self, id: u64, name: &str, ctx: &Context, inject: &Inject, provide: &[(String, RealmId)]) -> Result<(), CoreError> {
    if !inject.has_required() || provide.is_empty() {
      return Ok(());
    }
    let mut ov: FastMap<String, Vec<u64>> = FastMap::default();
    provide.iter().for_each(|(svc, _)| ov.entry(svc.clone()).or_default().push(id));
    self.check_cycles(&[id], &FastMap::from_iter([(id, (name.to_owned(), ctx.clone(), inject, provide.to_vec()))]), &ov)
  }
  pub(super) fn prune_runtime_if_empty(&self, id: u64, expected: Option<&Arc<ComponentRuntime>>) {
    let mut rts = write(&self.runtimes);
    if !rts.get(&id).is_some_and(|cur| expected.is_none_or(|e| Arc::ptr_eq(cur, e)) && lock(&cur.fibers).is_empty()) {
      return;
    }
    let old_rt = rts.remove(&id);
    let old_comp = (self.alias_count.load(Ordering::Acquire) != 0).then(|| {
      let mut a = write(&self.aliases);
      let old = a.targets.remove(&id);
      a.rev.remove(&id).into_iter().flatten().for_each(|src| _ = a.ids.remove(&src));
      self.alias_count.store(a.targets.len(), Ordering::Release);
      old
    });
    drop((rts, old_comp, old_rt));
  }
}

macro_rules! ctx_comp_fwd {
  ($($m:ident $([$($g:tt)*])? ($($a:ident: $t:ty),*) -> $ret:ty $(where [$($w:tt)*])? => |$s:ident| $body:expr;)+) => {
    $(pub fn $m$(<$($g)*>)?(&self $(, $a: $t)*) -> $ret $(where $($w)*)? { let $s = self; $body })+
  };
}
impl Context {
  ctx_comp_fwd! {
    use_component(component: Component) -> Result<Fiber, CoreError> => |s| s.use_component_with(component, unit_arc(), FiberOptions::default());
    replace(old: &Component, new_comp: Component) -> Vec<Fiber> => |s| s.try_replace(old, new_comp).unwrap_or_default();
    plugin[P: Plugin](plugin: P) -> Result<Fiber, CoreError> where [P::Config: Default] => |s| s.plugin_with_options(plugin, P::Config::default(), FiberOptions::default());
    plugin_with[P: Plugin](plugin: P, config: P::Config) -> Result<Fiber, CoreError> => |s| s.plugin_with_options(plugin, config, FiberOptions::default());
    plugin_with_options[P: Plugin](plugin: P, config: P::Config, options: FiberOptions) -> Result<Fiber, CoreError> => |s| s.use_component_with(Component::from_plugin(plugin), into_any_arc(config), options);
    inject[F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static](deps: impl Into<Inject>, cb: F) -> Result<Fiber, CoreError> => |s| s.use_component(Component::new(cb).with_inject(deps));
  }
  pub fn try_replace(&self, old: &Component, new_comp: Component) -> Result<Vec<Fiber>, CoreError> {
    let comps = &self.inner.root.components;
    let old_id = if comps.alias_count.load(Ordering::Acquire) == 0 { old.id } else { read(&comps.aliases).ids.get(&old.id).copied().unwrap_or(old.id) };
    let (mut overrides, mut overlay, mut replaced_ids) = (FastMap::default(), FastMap::<String, Vec<u64>>::default(), Vec::new());
    if let Some(old_rt) = read(&comps.runtimes).get(&old_id).cloned() {
      let inherit_live = new_comp.provide.is_empty() && old_rt.provide.is_empty();
      for f in old_rt.fibers() {
        let (fid, fctx) = (f.id(), f.ctx());
        let provide = if inherit_live { read(&f.inner.data).provisions.values().map(|p| (p.name.as_ref().to_owned(), p.realm)).collect() } else { declared_provisions(&fctx, &new_comp.provide) };
        for (svc, _) in &provide {
          let ids = overlay.entry(svc.clone()).or_default();
          (!ids.contains(&fid)).then(|| ids.push(fid));
        }
        overrides.insert(fid, (new_comp.name.as_deref().map_or_else(|| f.name(), str::to_owned), fctx, &new_comp.inject, provide));
        replaced_ids.push(fid);
      }
    }
    replaced_ids.sort_unstable();
    comps.check_cycles(&replaced_ids, &overrides, &overlay)?;
    let (same_id, mk_rt) =
      (old_id == new_comp.id, |c: &Component| Arc::new(ComponentRuntime { id: c.id, name: c.name.clone(), provide: c.provide.clone(), executor: c.executor.clone(), fibers: Mutex::new(Vec::new()) }));
    let (old_rt, new_rt, _dropped) = {
      let mut rts = write(&comps.runtimes);
      let (prev, fresh) = if same_id {
        let Some(slot) = rts.get_mut(&old_id) else { return Ok(Vec::new()) };
        let fresh = mk_rt(&new_comp);
        (std::mem::replace(slot, Arc::clone(&fresh)), fresh)
      } else {
        let Some(old_rt) = rts.get(&old_id).cloned() else { return Ok(Vec::new()) };
        let new_rt = Arc::clone(rts.entry(new_comp.id).or_insert_with(|| mk_rt(&new_comp)));
        (old_rt, new_rt)
      };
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
      (prev, fresh, dropped)
    };
    let (updated, new_inject) = (old_rt.fibers(), Arc::new(new_comp.inject));
    updated.iter().for_each(|f| f.replace_runtime(Arc::clone(&new_rt), Arc::clone(&new_inject)));
    (!same_id && lock(&old_rt.fibers).is_empty()).then(|| comps.prune_runtime_if_empty(old_rt.id, Some(&old_rt)));
    lock(&new_rt.fibers).is_empty().then(|| comps.prune_runtime_if_empty(new_rt.id, Some(&new_rt)));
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
    if component.inject.has_required() && !component.provide.is_empty() {
      let name = component.name.as_deref().map_or_else(|| format!("component#{}", component.id), str::to_owned);
      comps.detect_cycle_for(0, &name, self, &component.inject, &declared_provisions(self, &component.provide))?;
    }
    let Component { id, name, inject: comp_inject, provide, executor } = component;
    let runtime = Arc::clone(write(&comps.runtimes).entry(id).or_insert_with(|| Arc::new(ComponentRuntime { id, name, provide, executor, fibers: Mutex::new(Vec::new()) })));
    let (has_inject, inject) = (!comp_inject.is_empty(), if !comp_inject.is_empty() { Arc::new(comp_inject) } else { empty_inject() });
    let fiber = Fiber::new_child(Arc::clone(&self.inner.root), self.clone(), options, config, Arc::clone(&inject), Arc::clone(&runtime));
    let fiber_ctx = self.set_child_fiber(fiber.clone(), 1);
    runtime.add_fiber(fiber.clone());
    let parent_disp = self.fiber().attach_child_fiber(self, fiber.clone()).inspect_err(|_| {
      runtime.remove_fiber(fiber.id()).then(|| comps.prune_runtime_if_empty(runtime.id, Some(&runtime)));
    })?;
    if !runtime.provide.is_empty() {
      let mut idx = write(&comps.providers);
      runtime.provide.iter().for_each(|svc| idx.add(&fiber, svc));
    }
    has_inject.then(|| self.inner.root.services.update_watchers(&fiber, &fiber_ctx, &Inject::empty(), &inject));
    fiber.finish_mount(fiber_ctx, parent_disp);
    Ok(fiber)
  }
}

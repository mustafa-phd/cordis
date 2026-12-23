//! Component definitions, dependency declarations (`Inject`), runtime registry, and dependency graph snapshots.

use crate::chain::{Chain, Key};
use crate::context::{Context, RealmId};
use crate::diagnostics::{DependencyGraphEdge, DependencyGraphNode, DependencyGraphSnapshot};
use crate::error::{CoreError, FiberError};
use crate::events::{EventBus, EventEmitter, EventKey, EventOptions, SyncMode};
use crate::fast_hash::FastHashMap;
use crate::fiber::{Disposable, EffectOutput, Fiber, FiberOptions, FiberState};
use crate::lock::{read, write};
use crate::service::Service;
use futures_util::future::BoxFuture;
use std::any::Any;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

static NEXT_COMPONENT_ID: AtomicU64 = AtomicU64::new(1);

macro_rules! sync_event_key {
    ($($name:ident => $str_name:literal, $payload:ty);+ $(;)?) => {
        $(
            pub struct $name;
            impl EventKey for $name {
                const NAME: &'static str = $str_name;
                type Mode = SyncMode;
                type Payload = $payload;
                type Output = ();
            }
        )+
    };
}

#[derive(Clone)]
pub struct FiberErrorReport {
    pub fiber: Fiber,
    pub error: CoreError,
}

sync_event_key! {
    ReplaceEvent => "replace", Fiber;
    ErrorEvent => "error", FiberErrorReport;
}

#[derive(Clone)]
struct InjectEntry {
    required: bool,
    metadata: Option<Arc<dyn Any + Send + Sync>>,
}

#[derive(Clone, Default)]
pub struct Inject {
    entries: HashMap<String, InjectEntry>,
}

impl Inject {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn from_names<I: IntoIterator<Item = S>, S: Into<String>>(names: I) -> Self {
        Self {
            entries: names
                .into_iter()
                .map(|n| {
                    (
                        n.into(),
                        InjectEntry {
                            required: true,
                            metadata: None,
                        },
                    )
                })
                .collect(),
        }
    }

    fn insert(
        mut self,
        name: String,
        required: bool,
        metadata: Option<Arc<dyn Any + Send + Sync>>,
    ) -> Self {
        self.entries
            .insert(name, InjectEntry { required, metadata });
        self
    }

    pub fn require<S: Service>(self) -> Self {
        self.insert(S::NAME.to_owned(), true, None)
    }

    pub fn with<S: Service>(self, metadata: S::Metadata) -> Self {
        self.insert(S::NAME.to_owned(), true, Some(Arc::new(metadata)))
    }

    pub fn with_name(self, name: impl Into<String>) -> Self {
        self.insert(name.into(), true, None)
    }

    pub fn with_named_meta<M: Any + Send + Sync + 'static>(
        self,
        name: impl Into<String>,
        metadata: M,
    ) -> Self {
        self.insert(name.into(), true, Some(Arc::new(metadata)))
    }

    pub fn optional<S: Service>(self) -> Self {
        self.insert(S::NAME.to_owned(), false, None)
    }

    pub fn optional_name(self, name: impl Into<String>) -> Self {
        self.insert(name.into(), false, None)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    pub(crate) fn is_required(&self, name: &str) -> bool {
        self.entries.get(name).is_some_and(|e| e.required)
    }

    pub(crate) fn is_optional(&self, name: &str) -> bool {
        self.entries.get(name).is_some_and(|e| !e.required)
    }

    fn sorted_keys(&self, filter: impl Fn(&InjectEntry) -> bool) -> Vec<String> {
        let mut v: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, e)| filter(e))
            .map(|(k, _)| k.clone())
            .collect();
        v.sort();
        v
    }

    pub fn names(&self) -> Vec<String> {
        self.sorted_keys(|_| true)
    }

    pub(crate) fn required_names(&self) -> Vec<String> {
        self.sorted_keys(|e| e.required)
    }

    pub(crate) fn optional_names(&self) -> Vec<String> {
        self.sorted_keys(|e| !e.required)
    }

    pub(crate) fn get_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Option<M> {
        self.entries
            .get(name)?
            .metadata
            .as_ref()?
            .downcast_ref::<M>()
            .cloned()
    }
}

macro_rules! impl_inject_from {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl From<$ty> for Inject {
                fn from(n: $ty) -> Self {
                    Self::from_names(n)
                }
            }
        )+
    };
}
impl_inject_from!(Vec<String>, Vec<&str>);

impl<const N: usize> From<[&str; N]> for Inject {
    fn from(n: [&str; N]) -> Self {
        Self::from_names(n)
    }
}

impl From<&[&str]> for Inject {
    fn from(n: &[&str]) -> Self {
        Self::from_names(n.iter().copied())
    }
}

type ExecutorFn = Arc<
    dyn Fn(
            Context,
            Arc<dyn Any + Send + Sync>,
        ) -> BoxFuture<'static, Result<EffectOutput, CoreError>>
        + Send
        + Sync,
>;
type CycleNode = (u64, String, Context, Inject, Vec<(String, Option<RealmId>)>);

fn downcast_cfg<C: Any + Send + Sync + 'static>(
    name: &str,
    cfg: Arc<dyn Any + Send + Sync>,
) -> Result<Arc<C>, CoreError> {
    cfg.downcast::<C>().map_err(|_| {
        CoreError::custom(format!(
            "component `{name}` config type mismatch, expected `{}`",
            std::any::type_name::<C>()
        ))
    })
}

fn declared_provisions(ctx: &Context, provide: &[String]) -> Vec<(String, Option<RealmId>)> {
    provide
        .iter()
        .map(|n| (n.clone(), ctx.realm_of(n)))
        .collect()
}

fn fiber_provisions(f: &Fiber) -> Vec<(String, Option<RealmId>)> {
    let mut provs: Vec<_> = f
        .live_provisions()
        .into_iter()
        .map(|(n, r)| (n, Some(r)))
        .collect();
    if let Some(rt) = f.runtime() {
        provs.extend(declared_provisions(&f.ctx(), rt.provide()));
    }
    provs
}

fn cycle_dfs(
    cur: usize,
    start: usize,
    nodes: &[CycleNode],
    path: &mut Vec<usize>,
    visited: &mut HashSet<usize>,
) -> Option<Vec<String>> {
    let (_, _, ctx, inject, _) = &nodes[cur];
    for dep in inject.required_names() {
        let realm = ctx.realm_of(&dep);
        for (i, (_, _, _, _, provs)) in nodes.iter().enumerate() {
            if !provs.iter().any(|(p, r)| p == &dep && *r == realm) {
                continue;
            }
            if i == start {
                return Some(
                    path.iter()
                        .copied()
                        .chain([start])
                        .map(|idx| nodes[idx].1.clone())
                        .collect(),
                );
            }
            if visited.insert(i) {
                path.push(i);
                if let Some(c) = cycle_dfs(i, start, nodes, path, visited) {
                    return Some(c);
                }
                path.pop();
            }
        }
    }
    None
}

#[derive(Clone)]
pub struct Component {
    id: u64,
    name: Option<String>,
    inject: Inject,
    provide: Vec<String>,
    executor: ExecutorFn,
}

impl Component {
    #[allow(clippy::type_complexity)]
    pub fn from_executor(executor: ExecutorFn) -> Self {
        Self {
            id: NEXT_COMPONENT_ID.fetch_add(1, Ordering::Relaxed),
            name: None,
            inject: Inject::empty(),
            provide: Vec::new(),
            executor,
        }
    }

    pub fn new<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(
        f: F,
    ) -> Self {
        let f = Arc::new(f);
        Self::from_executor(Arc::new(move |ctx, _| {
            let f = Arc::clone(&f);
            Box::pin(async move { f(ctx) })
        }))
    }

    pub fn with_config<
        C: Any + Send + Sync + 'static,
        F: Fn(Context, Arc<C>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static,
    >(
        f: F,
    ) -> Self {
        let f = Arc::new(f);
        Self::from_executor(Arc::new(move |ctx, cfg| {
            let f = Arc::clone(&f);
            Box::pin(async move {
                let c = downcast_cfg::<C>(&ctx.fiber().name(), cfg)?;
                f(ctx, c)
            })
        }))
    }

    pub fn with_config_async<
        C: Any + Send + Sync + 'static,
        F: Fn(Context, Arc<C>) -> BoxFuture<'static, Result<EffectOutput, CoreError>>
            + Send
            + Sync
            + 'static,
    >(
        f: F,
    ) -> Self {
        let f = Arc::new(f);
        Self::from_executor(Arc::new(move |ctx, cfg| {
            let f = Arc::clone(&f);
            Box::pin(async move {
                let c = downcast_cfg::<C>(&ctx.fiber().name(), cfg)?;
                f(ctx, c).await
            })
        }))
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn inject_deps(&self) -> &Inject {
        &self.inject
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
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
}

struct ComponentFibers {
    chain: Chain<Fiber>,
    by_id: FastHashMap<u64, Key>,
}

impl ComponentFibers {
    fn new() -> Self {
        Self {
            chain: Chain::new(),
            by_id: FastHashMap::default(),
        }
    }
}

pub struct ComponentRuntime {
    id: u64,
    name: Option<String>,
    provide: Vec<String>,
    executor: ExecutorFn,
    fibers: RwLock<ComponentFibers>,
}

impl ComponentRuntime {
    fn from_component(c: &Component) -> Arc<Self> {
        Arc::new(Self {
            id: c.id,
            name: c.name.clone(),
            provide: c.provide.clone(),
            executor: Arc::clone(&c.executor),
            fibers: RwLock::new(ComponentFibers::new()),
        })
    }

    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub(crate) fn provide(&self) -> &[String] {
        &self.provide
    }

    pub fn fibers(&self) -> Vec<Fiber> {
        read(&self.fibers)
            .chain
            .iter()
            .map(|(_, f)| f.clone())
            .collect()
    }

    pub(crate) fn is_empty_fibers(&self) -> bool {
        read(&self.fibers).chain.is_empty()
    }

    pub(crate) fn executor(&self) -> ExecutorFn {
        Arc::clone(&self.executor)
    }

    pub(crate) fn add_fiber(&self, fiber: Fiber) {
        let fs = &mut *write(&self.fibers);
        if let std::collections::hash_map::Entry::Vacant(slot) = fs.by_id.entry(fiber.id()) {
            let key = fs.chain.push_back(fiber);
            slot.insert(key);
        }
    }

    pub(crate) fn remove_fiber(&self, fiber_id: u64) {
        let fs = &mut *write(&self.fibers);
        if let Some(key) = fs.by_id.remove(&fiber_id) {
            fs.chain.remove(key);
        }
    }
}

const DISPOSED_RETENTION_CAP: usize = 256;

pub(crate) struct ComponentRegistryInner {
    runtimes: RwLock<HashMap<u64, Arc<ComponentRuntime>>>,
    aliases: RwLock<HashMap<u64, Component>>,
    disposed_nodes: RwLock<VecDeque<DependencyGraphNode>>,
    events: Arc<EventBus>,
}

impl ComponentRegistryInner {
    pub(crate) fn new() -> Self {
        Self {
            runtimes: RwLock::new(HashMap::new()),
            aliases: RwLock::new(HashMap::new()),
            disposed_nodes: RwLock::new(VecDeque::new()),
            events: Arc::new(EventBus::new()),
        }
    }

    pub(crate) fn events_for(&self, ctx: &Context) -> EventEmitter {
        EventEmitter::new(ctx.clone(), Arc::clone(&self.events))
    }

    pub(crate) fn runtimes_snapshot(&self) -> Vec<Arc<ComponentRuntime>> {
        read(&self.runtimes).values().cloned().collect()
    }

    fn get_or_insert_runtime(&self, c: &Component) -> Arc<ComponentRuntime> {
        Arc::clone(
            write(&self.runtimes)
                .entry(c.id)
                .or_insert_with(|| ComponentRuntime::from_component(c)),
        )
    }

    pub(crate) fn record_disposed(
        &self,
        fiber_id: u64,
        name: String,
        declared_provides: Vec<String>,
        rt_id: Option<u64>,
    ) {
        if let Some(id) = rt_id {
            let mut rts = write(&self.runtimes);
            if rts.get(&id).is_some_and(|r| r.is_empty_fibers()) {
                rts.remove(&id);
            }
        }
        let mut disp = write(&self.disposed_nodes);
        disp.push_back(DependencyGraphNode {
            fiber_id,
            name,
            state: FiberState::Disposed,
            realms: Vec::new(),
            declared_provides,
            live_provides: Vec::new(),
        });
        while disp.len() > DISPOSED_RETENTION_CAP {
            disp.pop_front();
        }
    }

    fn resolve_alias(&self, mut c: Component) -> Component {
        let aliases = read(&self.aliases);
        for _ in 0..32 {
            match aliases.get(&c.id) {
                Some(next) => c = next.clone(),
                None => break,
            }
        }
        c
    }

    fn all_fibers(&self) -> Vec<Fiber> {
        let mut out: Vec<Fiber> = self
            .runtimes_snapshot()
            .into_iter()
            .flat_map(|r| r.fibers())
            .collect();
        out.sort_by_key(Fiber::id);
        out
    }

    fn detect_cycle_for(
        &self,
        id: u64,
        name: &str,
        ctx: &Context,
        inject: &Inject,
        provide: &[(String, Option<RealmId>)],
    ) -> Result<(), FiberError> {
        let mut nodes: Vec<CycleNode> = self
            .all_fibers()
            .into_iter()
            .filter(|f| f.id() != id)
            .map(|f| (f.id(), f.name(), f.ctx(), f.inject(), fiber_provisions(&f)))
            .collect();
        nodes.push((
            id,
            name.to_owned(),
            ctx.clone(),
            inject.clone(),
            provide.to_vec(),
        ));
        let start = nodes.len() - 1;
        let mut path = vec![start];
        let mut visited = HashSet::from([start]);
        if let Some(cycle) = cycle_dfs(start, start, &nodes, &mut path, &mut visited) {
            Err(FiberError::circular_dependency(
                Some(name.to_owned()),
                cycle,
            ))
        } else {
            Ok(())
        }
    }

    pub(crate) fn snapshot_graph(&self, root_fiber: &Fiber) -> DependencyGraphSnapshot {
        let mut fibers = vec![root_fiber.clone()];
        fibers.extend(
            self.all_fibers()
                .into_iter()
                .filter(|f| f.state() != FiberState::Disposed),
        );
        let mut providers: HashMap<(String, RealmId), u64> = HashMap::new();
        for f in &fibers {
            for (svc, realm) in f.live_provisions() {
                providers.insert((svc, realm), f.id());
            }
        }
        let mut nodes = Vec::with_capacity(fibers.len());
        let mut edges = Vec::new();
        for f in &fibers {
            let ctx = f.ctx();
            let live = f.live_provisions();
            let mut realms: BTreeSet<RealmId> = live.iter().map(|(_, r)| *r).collect();
            let inject = f.inject();
            for dep in inject.names() {
                let realm_id = ctx.realm_of_or_init(&dep);
                realms.insert(realm_id);
                let to_fiber_id = providers.get(&(dep.clone(), realm_id)).copied();
                edges.push(DependencyGraphEdge {
                    from_fiber_id: f.id(),
                    to_fiber_id,
                    optional: inject.is_optional(&dep),
                    service: dep,
                    realm_id,
                    resolved: to_fiber_id.is_some(),
                });
            }
            nodes.push(DependencyGraphNode {
                fiber_id: f.id(),
                name: f.name(),
                state: f.state(),
                realms: realms.into_iter().collect(),
                declared_provides: f
                    .runtime()
                    .map(|r| r.provide().to_vec())
                    .unwrap_or_default(),
                live_provides: live.into_iter().map(|(n, _)| n).collect(),
            });
        }
        nodes.extend(read(&self.disposed_nodes).iter().cloned());
        nodes.sort_by_key(|n| n.fiber_id);
        DependencyGraphSnapshot { nodes, edges }
    }
}

#[derive(Clone)]
pub struct ComponentRegistry {
    ctx: Context,
    inner: Arc<ComponentRegistryInner>,
}

macro_rules! component_event_hook {
    ($($method:ident => $ev:ty, $payload:ty);+ $(;)?) => {
        $(
            pub fn $method<F: Fn(&$payload) -> Result<(), CoreError> + Send + Sync + 'static>(
                &self,
                listener: F,
            ) -> Result<Disposable, CoreError> {
                self.events().on::<$ev, _>(listener, EventOptions::default())
            }
        )+
    };
}

impl ComponentRegistry {
    component_event_hook! {
        on_replace => ReplaceEvent, Fiber;
        on_error => ErrorEvent, FiberErrorReport;
    }

    pub(crate) fn new(ctx: Context, inner: Arc<ComponentRegistryInner>) -> Self {
        Self { ctx, inner }
    }

    pub fn events(&self) -> EventEmitter {
        self.inner.events_for(&self.ctx)
    }

    pub fn get(&self, c: &Component) -> Option<Arc<ComponentRuntime>> {
        read(&self.inner.runtimes).get(&c.id).cloned()
    }

    pub fn has(&self, c: &Component) -> bool {
        read(&self.inner.runtimes).contains_key(&c.id)
    }

    pub fn len(&self) -> usize {
        read(&self.inner.runtimes).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn dependency_graph(&self) -> DependencyGraphSnapshot {
        self.inner.snapshot_graph(self.ctx.root().fiber())
    }

    pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError> {
        self.use_component_with(component, Arc::new(()), FiberOptions::default())
    }

    pub fn inject<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(
        &self,
        deps: impl Into<Inject>,
        callback: F,
    ) -> Result<Fiber, CoreError> {
        self.use_component(Component::new(callback).with_inject(deps))
    }

    pub fn replace(&self, old: &Component, new_comp: Component) -> Vec<Fiber> {
        self.try_replace(old, new_comp).unwrap_or_default()
    }

    pub fn try_replace(
        &self,
        old: &Component,
        new_comp: Component,
    ) -> Result<Vec<Fiber>, CoreError> {
        self.try_replace_batch([(old.clone(), new_comp)])
    }

    pub(crate) fn validate_provide(&self, owner: &Context, name: &str) -> Result<(), CoreError> {
        let fiber = owner.fiber();
        if let Some(rt) = fiber.runtime() {
            let decl = rt.provide();
            if !decl.is_empty() && !decl.iter().any(|p| p == name) {
                return Err(CoreError::custom(format!(
                    "component `{}` attempted to provide undeclared service `{name}`",
                    fiber.name()
                )));
            }
        }
        let mut provs = fiber_provisions(fiber);
        provs.push((name.to_owned(), owner.realm_of(name)));
        self.inner.detect_cycle_for(
            fiber.id(),
            &fiber.name(),
            &fiber.ctx(),
            &fiber.inject(),
            &provs,
        )?;
        Ok(())
    }

    pub(crate) fn on_service_changed(&self, name: &str, realm: RealmId) {
        for rt in self.inner.runtimes_snapshot() {
            for fiber in rt.fibers() {
                if fiber.inject().contains(name) && fiber.ctx().realm_of(name) == Some(realm) {
                    fiber.trigger_reevaluate();
                }
            }
        }
    }

    pub fn use_component_with(
        &self,
        component: Component,
        config: Arc<dyn Any + Send + Sync>,
        options: FiberOptions,
    ) -> Result<Fiber, CoreError> {
        let component = self.inner.resolve_alias(component);
        let owner = self.ctx.use_site();
        owner
            .fiber()
            .assert_running_generation(owner.generation())?;
        let name = component
            .name
            .clone()
            .unwrap_or_else(|| format!("component#{}", component.id));
        let provs = declared_provisions(&owner, &component.provide);
        self.inner
            .detect_cycle_for(0, &name, &owner, &component.inject, &provs)?;
        let runtime = self.inner.get_or_insert_runtime(&component);
        let fiber = Fiber::new_child(
            owner.clone(),
            runtime.clone(),
            config,
            component.inject.clone(),
            options,
        );
        runtime.add_fiber(fiber.clone());
        let f_disp = fiber.clone();
        let label = format!("fiber({})", fiber.name());
        let parent_disp = owner.fiber().effect_in_context(
            &owner,
            move || {
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move {
                        f_disp.mark_disposed_and_cleanup().await;
                        Ok(())
                    })
                }))
            },
            Some(&label),
        )?;
        fiber.set_parent_disposer(parent_disp);
        fiber.trigger_reevaluate();
        Ok(fiber)
    }

    pub fn try_replace_batch<I: IntoIterator<Item = (Component, Component)>>(
        &self,
        replacements: I,
    ) -> Result<Vec<Fiber>, CoreError> {
        let pairs: Vec<(Component, Component)> = replacements.into_iter().collect();
        let by_old_id: HashMap<u64, &Component> = pairs.iter().map(|(o, n)| (o.id, n)).collect();
        let all = self.inner.all_fibers();
        let mut nodes = Vec::with_capacity(all.len());
        let mut replaced_indices = Vec::new();
        for f in &all {
            if let Some(new_c) = f.runtime().and_then(|r| by_old_id.get(&r.id()).copied()) {
                replaced_indices.push(nodes.len());
                let fctx = f.ctx();
                nodes.push((
                    f.id(),
                    new_c.name.clone().unwrap_or_else(|| f.name()),
                    fctx.clone(),
                    new_c.inject.clone(),
                    declared_provisions(&fctx, &new_c.provide),
                ));
            } else {
                nodes.push((f.id(), f.name(), f.ctx(), f.inject(), fiber_provisions(f)));
            }
        }
        for idx in replaced_indices {
            let mut path = vec![idx];
            let mut visited = HashSet::from([idx]);
            if let Some(cycle) = cycle_dfs(idx, idx, &nodes, &mut path, &mut visited) {
                return Err(
                    FiberError::circular_dependency(Some(nodes[idx].1.clone()), cycle).into(),
                );
            }
        }
        let mut updated = Vec::new();
        for (old, new_comp) in pairs {
            write(&self.inner.aliases).insert(old.id, new_comp.clone());
            let Some(old_rt) = self.get(&old) else {
                continue;
            };
            let new_rt = self.inner.get_or_insert_runtime(&new_comp);
            for fiber in old_rt.fibers() {
                fiber.replace_runtime(Arc::clone(&new_rt), new_comp.inject.clone());
                updated.push(fiber);
            }
        }
        Ok(updated)
    }
}

//! Component definitions, dependency declarations (`Inject`), runtime registry, and dependency graph snapshots.

use crate::chain::{Chain, Key};
use crate::context::{Context, RealmId};
use crate::diagnostics::{DependencyGraphEdge, DependencyGraphNode, DependencyGraphSnapshot};
use crate::error::{CoreError, FiberError};
use crate::events::{EventBus, EventEmitter, EventKey, EventOptions, SyncMode};
use crate::fast_hash::FastHashMap;
use crate::fiber::{Disposable, EffectOutput, Fiber, FiberInner, FiberOptions, FiberState};
use crate::lock::{read, write};
use crate::service::Service;
use futures_util::future::BoxFuture;
use std::any::Any;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock, Weak};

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

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn has_required(&self) -> bool {
        self.entries.values().any(|e| e.required)
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    pub(crate) fn requirement(&self, name: &str) -> Option<bool> {
        self.entries.get(name).map(|e| e.required)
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
struct OverrideSpec<'a> {
    name: String,
    ctx: Context,
    inject: &'a Inject,
    provide: Vec<(String, Option<RealmId>)>,
}

#[derive(Default)]
struct ProviderIndex {
    by_service: FastHashMap<String, FastHashMap<u64, u32>>,
    fibers: FastHashMap<u64, Weak<FiberInner>>,
}

impl ProviderIndex {
    fn add_provider(&mut self, fiber: &Fiber, service: &str) {
        let fid = fiber.id();
        let bucket = self.by_service.entry(service.to_owned()).or_default();
        *bucket.entry(fid).or_insert(0) += 1;
        self.fibers
            .entry(fid)
            .or_insert_with(|| Arc::downgrade(&fiber.inner));
    }

    fn remove_provider(&mut self, fiber_id: u64, service: &str) {
        if let Some(bucket) = self.by_service.get_mut(service) {
            if let Some(count) = bucket.get_mut(&fiber_id) {
                *count -= 1;
                if *count == 0 {
                    bucket.remove(&fiber_id);
                }
            }
            if bucket.is_empty() {
                self.by_service.remove(service);
            }
        }
    }

    fn unregister_fiber(&mut self, fiber_id: u64, declared_provides: &[String]) {
        for svc in declared_provides {
            self.remove_provider(fiber_id, svc);
        }
        self.fibers.remove(&fiber_id);
    }
}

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

#[allow(clippy::too_many_arguments)]
fn cycle_dfs_indexed(
    registry: &ComponentRegistryInner,
    cur_id: u64,
    start_id: u64,
    overrides: &FastHashMap<u64, OverrideSpec<'_>>,
    overlay_providers: &FastHashMap<String, Vec<u64>>,
    live_fibers: &mut FastHashMap<u64, Fiber>,
    path: &mut Vec<u64>,
    visited: &mut HashSet<u64>,
) -> Option<Vec<String>> {
    let (ctx, req_deps) = if let Some(ov) = overrides.get(&cur_id) {
        (ov.ctx.clone(), ov.inject.required_names())
    } else {
        let f = live_fibers.get(&cur_id)?;
        (f.ctx(), f.required_inject_names())
    };
    for dep in req_deps {
        let realm = ctx.realm_of(&dep);
        let mut next_ids: Vec<u64> = Vec::new();
        if let Some(ov_ids) = overlay_providers.get(&dep) {
            for &oid in ov_ids {
                if overrides[&oid]
                    .provide
                    .iter()
                    .any(|(p, r)| p == &dep && *r == realm)
                {
                    next_ids.push(oid);
                }
            }
        }
        for fiber in registry.indexed_providers_for(&dep, overrides) {
            if fiber.provides_in_realm(&dep, realm) {
                let fid = fiber.id();
                live_fibers.entry(fid).or_insert(fiber);
                next_ids.push(fid);
            }
        }
        if next_ids.len() > 1 {
            next_ids.sort_unstable();
            next_ids.dedup();
        }
        for next_id in next_ids {
            if next_id == start_id {
                return Some(
                    path.iter()
                        .copied()
                        .chain([start_id])
                        .map(|fid| {
                            overrides
                                .get(&fid)
                                .map(|o| o.name.clone())
                                .unwrap_or_else(|| live_fibers[&fid].name())
                        })
                        .collect(),
                );
            }
            if visited.insert(next_id) {
                path.push(next_id);
                if let Some(c) = cycle_dfs_indexed(
                    registry,
                    next_id,
                    start_id,
                    overrides,
                    overlay_providers,
                    live_fibers,
                    path,
                    visited,
                ) {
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
    providers: RwLock<ProviderIndex>,
    subscribers: RwLock<FastHashMap<String, FastHashMap<u64, Weak<FiberInner>>>>,
    events: Arc<EventBus>,
}

impl ComponentRegistryInner {
    pub(crate) fn new() -> Self {
        Self {
            runtimes: RwLock::new(HashMap::new()),
            aliases: RwLock::new(HashMap::new()),
            disposed_nodes: RwLock::new(VecDeque::new()),
            providers: RwLock::new(ProviderIndex::default()),
            subscribers: RwLock::new(FastHashMap::default()),
            events: Arc::new(EventBus::new()),
        }
    }

    pub(crate) fn register_declared_providers(&self, fiber: &Fiber, provides: &[String]) {
        if provides.is_empty() {
            return;
        }
        let mut idx = write(&self.providers);
        for svc in provides {
            idx.add_provider(fiber, svc);
        }
    }

    pub(crate) fn add_live_provider(&self, fiber: &Fiber, service: &str) {
        write(&self.providers).add_provider(fiber, service);
    }

    pub(crate) fn remove_live_provider(&self, fiber_id: u64, service: &str) {
        write(&self.providers).remove_provider(fiber_id, service);
    }

    pub(crate) fn remove_live_providers<'a>(
        &self,
        fiber_id: u64,
        services: impl IntoIterator<Item = &'a str>,
    ) {
        let mut idx = write(&self.providers);
        for svc in services {
            idx.remove_provider(fiber_id, svc);
        }
    }

    pub(crate) fn replace_declared_providers(
        &self,
        fiber: &Fiber,
        old_provides: &[String],
        new_provides: &[String],
    ) {
        if old_provides == new_provides {
            return;
        }
        let mut idx = write(&self.providers);
        let fid = fiber.id();
        for svc in old_provides {
            idx.remove_provider(fid, svc);
        }
        for svc in new_provides {
            idx.add_provider(fiber, svc);
        }
    }

    fn indexed_providers_for(
        &self,
        service: &str,
        overrides: &FastHashMap<u64, OverrideSpec<'_>>,
    ) -> Vec<Fiber> {
        let idx = read(&self.providers);
        let Some(bucket) = idx.by_service.get(service) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(bucket.len());
        for &fid in bucket.keys() {
            if overrides.contains_key(&fid) {
                continue;
            }
            if let Some(weak) = idx.fibers.get(&fid)
                && let Some(inner) = weak.upgrade()
            {
                out.push(Fiber::from_inner(inner));
            }
        }
        out
    }

    pub(crate) fn register_subscribers(&self, fiber: &Fiber, inject: &Inject) {
        if inject.is_empty() {
            return;
        }
        let mut subs = write(&self.subscribers);
        let fid = fiber.id();
        let weak = Arc::downgrade(&fiber.inner);
        for key in inject.keys() {
            if let Some(bucket) = subs.get_mut(key) {
                bucket.insert(fid, Weak::clone(&weak));
            } else {
                let mut bucket = FastHashMap::default();
                bucket.insert(fid, Weak::clone(&weak));
                subs.insert(key.to_owned(), bucket);
            }
        }
    }

    pub(crate) fn update_subscribers(
        &self,
        fiber: &Fiber,
        old_inject: &Inject,
        new_inject: &Inject,
    ) {
        if old_inject.is_empty() && new_inject.is_empty() {
            return;
        }
        let mut subs = write(&self.subscribers);
        let fid = fiber.id();
        for key in old_inject.keys() {
            if !new_inject.contains(key)
                && let Some(bucket) = subs.get_mut(key)
            {
                bucket.remove(&fid);
                if bucket.is_empty() {
                    subs.remove(key);
                }
            }
        }
        if !new_inject.is_empty() {
            let weak = Arc::downgrade(&fiber.inner);
            for key in new_inject.keys() {
                if !old_inject.contains(key) {
                    if let Some(bucket) = subs.get_mut(key) {
                        bucket.insert(fid, Weak::clone(&weak));
                    } else {
                        let mut bucket = FastHashMap::default();
                        bucket.insert(fid, Weak::clone(&weak));
                        subs.insert(key.to_owned(), bucket);
                    }
                }
            }
        }
    }

    pub(crate) fn unregister_subscribers(&self, fiber_id: u64, inject: &Inject) {
        if inject.is_empty() {
            return;
        }
        let mut subs = write(&self.subscribers);
        for key in inject.keys() {
            if let Some(bucket) = subs.get_mut(key) {
                bucket.remove(&fiber_id);
                if bucket.is_empty() {
                    subs.remove(key);
                }
            }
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
        write(&self.providers).unregister_fiber(fiber_id, &declared_provides);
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
        if !inject.has_required() || provide.is_empty() {
            return Ok(());
        }
        let mut overlay_providers: FastHashMap<String, Vec<u64>> = FastHashMap::default();
        for (svc, _) in provide {
            let ids = overlay_providers.entry(svc.clone()).or_default();
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        let mut overrides: FastHashMap<u64, OverrideSpec<'_>> = FastHashMap::default();
        overrides.insert(
            id,
            OverrideSpec {
                name: name.to_owned(),
                ctx: ctx.clone(),
                inject,
                provide: provide.to_vec(),
            },
        );
        let mut live_fibers = FastHashMap::default();
        let mut path = vec![id];
        let mut visited = HashSet::from([id]);
        if let Some(cycle) = cycle_dfs_indexed(
            self,
            id,
            id,
            &overrides,
            &overlay_providers,
            &mut live_fibers,
            &mut path,
            &mut visited,
        ) {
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

    #[doc(hidden)]
    pub fn subscriber_bucket_count(&self) -> usize {
        read(&self.inner.subscribers).len()
    }

    #[doc(hidden)]
    pub fn provider_bucket_count(&self) -> usize {
        read(&self.inner.providers).by_service.len()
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
        if !fiber.has_required_inject() {
            return Ok(());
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
        let mut candidates = Vec::new();
        let mut has_dead = false;
        {
            let subs = read(&self.inner.subscribers);
            let Some(bucket) = subs.get(name) else {
                return;
            };
            candidates.reserve(bucket.len());
            for weak in bucket.values() {
                if let Some(inner) = weak.upgrade() {
                    candidates.push(Fiber::from_inner(inner));
                } else {
                    has_dead = true;
                }
            }
        }
        if has_dead {
            let mut subs = write(&self.inner.subscribers);
            if let Some(bucket) = subs.get_mut(name) {
                bucket.retain(|_, weak| weak.strong_count() > 0);
                if bucket.is_empty() {
                    subs.remove(name);
                }
            }
        }
        for fiber in candidates {
            if fiber.ctx().realm_of(name) == Some(realm) {
                fiber.trigger_reevaluate();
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
            component.inject,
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
        self.inner
            .register_declared_providers(&fiber, runtime.provide());
        fiber.with_inject(|inj| self.inner.register_subscribers(&fiber, inj));
        fiber.trigger_reevaluate();
        Ok(fiber)
    }

    pub fn try_replace_batch<I: IntoIterator<Item = (Component, Component)>>(
        &self,
        replacements: I,
    ) -> Result<Vec<Fiber>, CoreError> {
        let pairs: Vec<(Component, Component)> = replacements.into_iter().collect();
        let by_old_id: FastHashMap<u64, &Component> =
            pairs.iter().map(|(o, n)| (o.id, n)).collect();
        let mut overrides: FastHashMap<u64, OverrideSpec<'_>> = FastHashMap::default();
        let mut overlay_providers: FastHashMap<String, Vec<u64>> = FastHashMap::default();
        let mut replaced_ids: Vec<u64> = Vec::new();
        for (&old_id, &new_c) in &by_old_id {
            let Some(old_rt) = read(&self.inner.runtimes).get(&old_id).cloned() else {
                continue;
            };
            let inherit_live = new_c.provide.is_empty() && old_rt.provide().is_empty();
            for f in old_rt.fibers() {
                let fid = f.id();
                let fctx = f.ctx();
                let provide = if inherit_live {
                    f.live_provisions()
                        .into_iter()
                        .map(|(svc, realm)| (svc, Some(realm)))
                        .collect()
                } else {
                    declared_provisions(&fctx, &new_c.provide)
                };
                for (svc, _) in &provide {
                    let ids = overlay_providers.entry(svc.clone()).or_default();
                    if !ids.contains(&fid) {
                        ids.push(fid);
                    }
                }
                overrides.insert(
                    fid,
                    OverrideSpec {
                        name: new_c.name.clone().unwrap_or_else(|| f.name()),
                        ctx: fctx,
                        inject: &new_c.inject,
                        provide,
                    },
                );
                replaced_ids.push(fid);
            }
        }
        replaced_ids.sort_unstable();
        for start_id in replaced_ids {
            let spec = &overrides[&start_id];
            if !spec.inject.has_required() || spec.provide.is_empty() {
                continue;
            }
            let mut live_fibers = FastHashMap::default();
            let mut path = vec![start_id];
            let mut visited = HashSet::from([start_id]);
            if let Some(cycle) = cycle_dfs_indexed(
                &self.inner,
                start_id,
                start_id,
                &overrides,
                &overlay_providers,
                &mut live_fibers,
                &mut path,
                &mut visited,
            ) {
                return Err(FiberError::circular_dependency(Some(spec.name.clone()), cycle).into());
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

//! Component definitions, dependency declarations, indexed dependency graph, and component registry.

use crate::context::{BaseContextScope, Context, RealmId, RootState};
use crate::diagnostics::{
    DependencyGraphEdge, DependencyGraphNode, DependencyGraphSnapshot, PendingDiagnostic,
    collect_pending_diagnostic, collect_pending_diagnostics,
};
use crate::error::{CoreError, FiberError};
use crate::events::{EventEmitter, EventEmitterInner, EventKey, EventOptions, SyncMode};
use crate::fiber::{AtomicFiberState, Disposable, EffectOutput, Fiber, FiberOptions, FiberState};
use crate::lock::{FastHashMap, lock, read, write};
use crate::service::Service;
use futures_util::future::BoxFuture;
use std::any::Any;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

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
pub struct StatusChange {
    pub fiber: Fiber,
    pub old_state: FiberState,
}

#[derive(Clone)]
pub struct FiberErrorReport {
    pub fiber: Fiber,
    pub error: CoreError,
}

sync_event_key! {
    FiberLifecycleEvent => "fiber", Fiber;
    ReplaceEvent => "replace", Fiber;
    StatusEvent => "status", StatusChange;
    ErrorEvent => "error", FiberErrorReport;
}

static NEXT_COMPONENT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub(crate) struct InjectEntry {
    pub(crate) required: bool,
    pub(crate) metadata: Option<Arc<dyn Any + Send + Sync>>,
}

#[derive(Clone, Default)]
pub struct Inject {
    pub(crate) entries: FastHashMap<String, InjectEntry>,
}

impl Inject {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn from_names<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut entries = FastHashMap::default();
        for name in names {
            entries.insert(
                name.into(),
                InjectEntry {
                    required: true,
                    metadata: None,
                },
            );
        }
        Self { entries }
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

    pub fn optional_with<S: Service>(self, metadata: S::Metadata) -> Self {
        self.insert(S::NAME.to_owned(), false, Some(Arc::new(metadata)))
    }

    pub fn optional_name(self, name: impl Into<String>) -> Self {
        self.insert(name.into(), false, None)
    }

    pub fn optional_named_meta<M: Any + Send + Sync + 'static>(
        self,
        name: impl Into<String>,
        metadata: M,
    ) -> Self {
        self.insert(name.into(), false, Some(Arc::new(metadata)))
    }

    pub fn contains(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    pub fn is_required(&self, name: &str) -> bool {
        self.entries.get(name).is_some_and(|e| e.required)
    }

    pub fn is_optional(&self, name: &str) -> bool {
        self.entries.get(name).is_some_and(|e| !e.required)
    }

    fn sorted_names(&self, pred: impl Fn(&InjectEntry) -> bool) -> Vec<String> {
        let mut names: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, e)| pred(e))
            .map(|(n, _)| n.clone())
            .collect();
        names.sort();
        names
    }

    pub fn names(&self) -> Vec<String> {
        self.sorted_names(|_| true)
    }

    pub fn required_names(&self) -> Vec<String> {
        self.sorted_names(|e| e.required)
    }

    pub fn optional_names(&self) -> Vec<String> {
        self.sorted_names(|e| !e.required)
    }

    pub fn get_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Option<M> {
        self.entries
            .get(name)?
            .metadata
            .as_ref()?
            .downcast_ref::<M>()
            .cloned()
    }
}

impl From<&[&str]> for Inject {
    fn from(names: &[&str]) -> Self {
        Self::from_names(names.iter().copied())
    }
}

impl<const N: usize> From<[&str; N]> for Inject {
    fn from(names: [&str; N]) -> Self {
        Self::from_names(names)
    }
}

impl From<Vec<&str>> for Inject {
    fn from(names: Vec<&str>) -> Self {
        Self::from_names(names)
    }
}

impl From<Vec<String>> for Inject {
    fn from(names: Vec<String>) -> Self {
        Self::from_names(names)
    }
}

pub type ConfigValidator = Arc<
    dyn Fn(
            Arc<dyn Any + Send + Sync>,
        ) -> BoxFuture<'static, Result<Arc<dyn Any + Send + Sync>, CoreError>>
        + Send
        + Sync,
>;

pub type ComponentExecutor = Arc<
    dyn Fn(
            Context,
            Arc<dyn Any + Send + Sync>,
        ) -> BoxFuture<'static, Result<EffectOutput, CoreError>>
        + Send
        + Sync,
>;

#[derive(Clone)]
pub(crate) struct ComponentSpec {
    pub(crate) id: u64,
    pub(crate) name: Option<String>,
    pub(crate) inject: Inject,
    pub(crate) provide: Vec<String>,
    pub(crate) config_validator: Option<ConfigValidator>,
    pub(crate) executor: ComponentExecutor,
}

#[derive(Clone)]
pub struct Component {
    pub(crate) spec: Arc<ComponentSpec>,
}

impl Component {
    pub fn new<F>(f: F) -> Self
    where
        F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static,
    {
        let f = Arc::new(f);
        Self::from_executor(Arc::new(move |ctx, _| {
            let f = Arc::clone(&f);
            Box::pin(async move { f(ctx) })
        }))
    }

    pub fn new_async<F>(f: F) -> Self
    where
        F: Fn(Context) -> BoxFuture<'static, Result<EffectOutput, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        let f = Arc::new(f);
        Self::from_executor(Arc::new(move |ctx, _| f(ctx)))
    }

    pub fn with_config<C, F>(f: F) -> Self
    where
        C: Any + Send + Sync + 'static,
        F: Fn(Context, Arc<C>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static,
    {
        let f = Arc::new(f);
        Self::from_executor(Arc::new(move |ctx, cfg| {
            let f = Arc::clone(&f);
            Box::pin(async move {
                let typed = cfg
                    .downcast::<C>()
                    .map_err(|_| config_type_mismatch::<C>(&ctx.fiber().name()))?;
                f(ctx, typed)
            })
        }))
    }

    pub fn with_config_async<C, F>(f: F) -> Self
    where
        C: Any + Send + Sync + 'static,
        F: Fn(Context, Arc<C>) -> BoxFuture<'static, Result<EffectOutput, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        let f = Arc::new(f);
        Self::from_executor(Arc::new(move |ctx, cfg| {
            let f = Arc::clone(&f);
            Box::pin(async move {
                let typed = cfg
                    .downcast::<C>()
                    .map_err(|_| config_type_mismatch::<C>(&ctx.fiber().name()))?;
                f(ctx, typed).await
            })
        }))
    }

    pub fn from_executor(executor: ComponentExecutor) -> Self {
        Self {
            spec: Arc::new(ComponentSpec {
                id: NEXT_COMPONENT_ID.fetch_add(1, Ordering::Relaxed),
                name: None,
                inject: Inject::empty(),
                provide: Vec::new(),
                config_validator: None,
                executor,
            }),
        }
    }

    pub fn id(&self) -> u64 {
        self.spec.id
    }

    pub fn name(&self) -> Option<&str> {
        self.spec.name.as_deref()
    }

    pub fn inject_deps(&self) -> &Inject {
        &self.spec.inject
    }

    pub fn provide_deps(&self) -> &[String] {
        &self.spec.provide
    }

    fn with_spec(self, f: impl FnOnce(&mut ComponentSpec)) -> Self {
        let mut spec = (*self.spec).clone();
        f(&mut spec);
        Self {
            spec: Arc::new(spec),
        }
    }

    pub fn with_name(self, name: impl Into<String>) -> Self {
        self.with_spec(|s| s.name = Some(name.into()))
    }

    pub fn with_inject(self, inject: impl Into<Inject>) -> Self {
        self.with_spec(|s| s.inject = inject.into())
    }

    pub fn with_provide<I, S>(self, provide: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.with_spec(|s| s.provide = provide.into_iter().map(Into::into).collect())
    }

    pub fn with_validator(self, validator: ConfigValidator) -> Self {
        self.with_spec(|s| s.config_validator = Some(validator))
    }
}

pub struct ComponentRuntime {
    pub(crate) id: u64,
    pub(crate) name: Option<String>,
    pub(crate) spec: Arc<ComponentSpec>,
    pub(crate) fibers: Mutex<FastHashMap<u64, Fiber>>,
}

impl ComponentRuntime {
    pub(crate) fn new(spec: Arc<ComponentSpec>) -> Self {
        Self {
            id: spec.id,
            name: spec.name.clone(),
            spec,
            fibers: Mutex::new(FastHashMap::default()),
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn provide(&self) -> &[String] {
        &self.spec.provide
    }

    pub fn fibers(&self) -> Vec<Fiber> {
        lock(&self.fibers).values().cloned().collect()
    }

    pub(crate) fn add_fiber(&self, fiber: Fiber) {
        lock(&self.fibers).entry(fiber.id()).or_insert(fiber);
    }

    pub(crate) fn remove_fiber(&self, fiber_id: u64) -> bool {
        let mut fibers = lock(&self.fibers);
        fibers.remove(&fiber_id);
        fibers.is_empty()
    }
}

#[cold]
#[inline(never)]
fn config_type_mismatch<C>(component_name: &str) -> CoreError {
    CoreError::custom(format!(
        "component \"{component_name}\" config does not match expected type `{}`",
        std::any::type_name::<C>()
    ))
}

const DEFAULT_MAX_DISPOSED_NODES: usize = 256;

pub(crate) type ServiceKey = (RealmId, String);

struct DisposedDepNode {
    display_name: Arc<str>,
    state: Arc<AtomicFiberState>,
    realms: Vec<RealmId>,
    declared_provides: Vec<String>,
}

struct FiberDepNode {
    display_name: Arc<str>,
    state: Arc<AtomicFiberState>,
    injects: FastHashMap<ServiceKey, bool>,
    declared_provides: HashSet<ServiceKey>,
    live_provides: FastHashMap<ServiceKey, usize>,
}

struct OverlayNode {
    display_name: String,
    injects: HashSet<ServiceKey>,
    provides: HashSet<ServiceKey>,
}

#[derive(Default)]
struct GraphOverlay {
    overrides: FastHashMap<u64, OverlayNode>,
    overlay_providers: FastHashMap<ServiceKey, BTreeSet<u64>>,
}

fn remove_edge(map: &mut FastHashMap<ServiceKey, BTreeSet<u64>>, key: &ServiceKey, fiber_id: u64) {
    if let Some(set) = map.get_mut(key) {
        set.remove(&fiber_id);
        if set.is_empty() {
            map.remove(key);
        }
    }
}

impl GraphOverlay {
    fn insert(&mut self, fiber_id: u64, node: OverlayNode) {
        if let Some(prev) = self.overrides.remove(&fiber_id) {
            for key in &prev.provides {
                remove_edge(&mut self.overlay_providers, key, fiber_id);
            }
        }
        for key in &node.provides {
            self.overlay_providers
                .entry(key.clone())
                .or_default()
                .insert(fiber_id);
        }
        self.overrides.insert(fiber_id, node);
    }
}

#[doc(hidden)]
pub struct DependencyGraph {
    nodes: FastHashMap<u64, FiberDepNode>,
    disposed_nodes: FastHashMap<u64, DisposedDepNode>,
    disposed_order: VecDeque<u64>,
    max_disposed_nodes: usize,
    providers: FastHashMap<ServiceKey, BTreeSet<u64>>,
    consumers: FastHashMap<ServiceKey, BTreeSet<u64>>,
}

impl Default for DependencyGraph {
    fn default() -> Self {
        Self {
            nodes: FastHashMap::default(),
            disposed_nodes: FastHashMap::default(),
            disposed_order: VecDeque::new(),
            max_disposed_nodes: DEFAULT_MAX_DISPOSED_NODES,
            providers: FastHashMap::default(),
            consumers: FastHashMap::default(),
        }
    }
}

impl DependencyGraph {
    #[doc(hidden)]
    pub fn with_max_disposed(max_disposed_nodes: usize) -> Self {
        Self {
            max_disposed_nodes,
            ..Self::default()
        }
    }

    #[doc(hidden)]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    #[doc(hidden)]
    pub fn disposed_node_count(&self) -> usize {
        self.disposed_nodes.len()
    }

    #[doc(hidden)]
    pub fn contains_disposed_node(&self, fiber_id: u64) -> bool {
        self.disposed_nodes.contains_key(&fiber_id)
    }

    #[doc(hidden)]
    pub fn disposed_order_len(&self) -> usize {
        self.disposed_order.len()
    }

    fn register_root_fiber(
        &mut self,
        fiber_id: u64,
        display_name: Arc<str>,
        state: Arc<AtomicFiberState>,
    ) {
        self.nodes.entry(fiber_id).or_insert_with(|| FiberDepNode {
            display_name,
            state,
            injects: FastHashMap::default(),
            declared_provides: HashSet::new(),
            live_provides: FastHashMap::default(),
        });
    }

    #[doc(hidden)]
    pub fn register_fiber(
        &mut self,
        fiber_id: u64,
        display_name: impl Into<Arc<str>>,
        state: Arc<AtomicFiberState>,
        injects: HashMap<ServiceKey, bool>,
        declared_provides: HashSet<ServiceKey>,
    ) {
        let mut fast = FastHashMap::with_capacity_and_hasher(injects.len(), Default::default());
        fast.extend(injects);
        self.register_fiber_fast(fiber_id, display_name, state, fast, declared_provides);
    }

    fn register_fiber_fast(
        &mut self,
        fiber_id: u64,
        display_name: impl Into<Arc<str>>,
        state: Arc<AtomicFiberState>,
        injects: FastHashMap<ServiceKey, bool>,
        declared_provides: HashSet<ServiceKey>,
    ) {
        self.disposed_nodes.remove(&fiber_id);
        if self.disposed_nodes.is_empty() {
            self.disposed_order.clear();
        }
        self.remove_fiber(fiber_id);
        for key in injects.keys() {
            self.consumers
                .entry(key.clone())
                .or_default()
                .insert(fiber_id);
        }
        for key in &declared_provides {
            self.providers
                .entry(key.clone())
                .or_default()
                .insert(fiber_id);
        }
        self.nodes.insert(
            fiber_id,
            FiberDepNode {
                display_name: display_name.into(),
                state,
                injects,
                declared_provides,
                live_provides: FastHashMap::default(),
            },
        );
    }

    fn remove_fiber(&mut self, fiber_id: u64) -> Option<FiberDepNode> {
        let node = self.nodes.remove(&fiber_id)?;
        for key in node.injects.keys() {
            remove_edge(&mut self.consumers, key, fiber_id);
        }
        for key in node
            .declared_provides
            .iter()
            .chain(node.live_provides.keys())
        {
            remove_edge(&mut self.providers, key, fiber_id);
        }
        Some(node)
    }

    #[doc(hidden)]
    pub fn dispose_fiber(&mut self, fiber_id: u64) {
        let Some(node) = self.remove_fiber(fiber_id) else {
            return;
        };
        if self.max_disposed_nodes == 0 {
            return;
        }
        let mut realm_set = BTreeSet::new();
        let mut declared_set = BTreeSet::new();
        for (realm, service) in node.declared_provides {
            realm_set.insert(realm);
            declared_set.insert(service);
        }
        for (realm, _) in node.injects.into_keys() {
            realm_set.insert(realm);
        }
        self.disposed_nodes.insert(
            fiber_id,
            DisposedDepNode {
                display_name: node.display_name,
                state: node.state,
                realms: realm_set.into_iter().collect(),
                declared_provides: declared_set.into_iter().collect(),
            },
        );
        self.disposed_order.push_back(fiber_id);
        while self.disposed_nodes.len() > self.max_disposed_nodes {
            let Some(oldest_id) = self.disposed_order.pop_front() else {
                break;
            };
            self.disposed_nodes.remove(&oldest_id);
        }
        if self.disposed_nodes.is_empty() {
            self.disposed_order.clear();
        }
    }

    #[doc(hidden)]
    pub fn snapshot(&self) -> DependencyGraphSnapshot {
        let mut nodes = Vec::with_capacity(self.nodes.len() + self.disposed_nodes.len());
        let mut edges = Vec::new();
        for (&fiber_id, dep_node) in &self.nodes {
            let (mut realm_set, mut declared_set, mut live_set) =
                (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
            for (realm, service) in &dep_node.declared_provides {
                realm_set.insert(*realm);
                declared_set.insert(service.clone());
            }
            for (realm, service) in dep_node.live_provides.keys() {
                realm_set.insert(*realm);
                live_set.insert(service.clone());
            }
            for (key, &optional) in &dep_node.injects {
                let (realm_id, service) = key;
                realm_set.insert(*realm_id);
                if let Some(provider_ids) = self.providers.get(key)
                    && !provider_ids.is_empty()
                {
                    for &pid in provider_ids {
                        edges.push(DependencyGraphEdge {
                            from_fiber_id: fiber_id,
                            to_fiber_id: Some(pid),
                            service: service.clone(),
                            realm_id: *realm_id,
                            resolved: true,
                            optional,
                        });
                    }
                } else {
                    edges.push(DependencyGraphEdge {
                        from_fiber_id: fiber_id,
                        to_fiber_id: None,
                        service: service.clone(),
                        realm_id: *realm_id,
                        resolved: false,
                        optional,
                    });
                }
            }
            nodes.push(DependencyGraphNode {
                fiber_id,
                name: dep_node.display_name.to_string(),
                state: dep_node.state.load(),
                realms: realm_set.into_iter().collect(),
                declared_provides: declared_set.into_iter().collect(),
                live_provides: live_set.into_iter().collect(),
            });
        }
        for (&fiber_id, d) in &self.disposed_nodes {
            nodes.push(DependencyGraphNode {
                fiber_id,
                name: d.display_name.to_string(),
                state: d.state.load(),
                realms: d.realms.clone(),
                declared_provides: d.declared_provides.clone(),
                live_provides: Vec::new(),
            });
        }
        nodes.sort_by_key(|n| n.fiber_id);
        edges.sort_by(|a, b| {
            a.from_fiber_id
                .cmp(&b.from_fiber_id)
                .then_with(|| a.service.cmp(&b.service))
                .then_with(|| a.realm_id.cmp(&b.realm_id))
                .then_with(|| a.to_fiber_id.cmp(&b.to_fiber_id))
        });
        DependencyGraphSnapshot { nodes, edges }
    }

    fn set_fiber_injects(&mut self, fiber_id: u64, new_injects: FastHashMap<ServiceKey, bool>) {
        let Some(node) = self.nodes.get_mut(&fiber_id) else {
            return;
        };
        let prev = std::mem::replace(&mut node.injects, new_injects.clone());
        for key in prev.keys().filter(|k| !new_injects.contains_key(*k)) {
            remove_edge(&mut self.consumers, key, fiber_id);
        }
        for key in new_injects.keys().filter(|k| !prev.contains_key(*k)) {
            self.consumers
                .entry(key.clone())
                .or_default()
                .insert(fiber_id);
        }
    }

    fn update_fiber_runtime(
        &mut self,
        fiber_id: u64,
        display_name: Arc<str>,
        new_declared: HashSet<ServiceKey>,
    ) {
        let Some(node) = self.nodes.get_mut(&fiber_id) else {
            return;
        };
        node.display_name = display_name;
        let prev = std::mem::replace(&mut node.declared_provides, new_declared.clone());
        let live: HashSet<ServiceKey> = node.live_provides.keys().cloned().collect();
        for key in prev
            .iter()
            .filter(|k| !new_declared.contains(*k) && !live.contains(*k))
        {
            remove_edge(&mut self.providers, key, fiber_id);
        }
        for key in new_declared.iter().filter(|k| !prev.contains(*k)) {
            self.providers
                .entry(key.clone())
                .or_default()
                .insert(fiber_id);
        }
    }

    fn add_live_provision(&mut self, fiber_id: u64, key: ServiceKey) {
        let Some(node) = self.nodes.get_mut(&fiber_id) else {
            return;
        };
        let count = node.live_provides.entry(key.clone()).or_insert(0);
        *count += 1;
        if *count == 1 {
            self.providers.entry(key).or_default().insert(fiber_id);
        }
    }

    fn remove_live_provision(&mut self, fiber_id: u64, key: &ServiceKey) {
        let Some(node) = self.nodes.get_mut(&fiber_id) else {
            return;
        };
        let should_remove = match node.live_provides.get_mut(key) {
            Some(c) if *c > 1 => {
                *c -= 1;
                false
            }
            Some(_) => {
                node.live_provides.remove(key);
                !node.declared_provides.contains(key)
            }
            None => false,
        };
        if should_remove {
            remove_edge(&mut self.providers, key, fiber_id);
        }
    }

    fn node_display_name<'a>(&'a self, overlay: &'a GraphOverlay, id: u64) -> &'a str {
        overlay
            .overrides
            .get(&id)
            .map(|ov| ov.display_name.as_str())
            .or_else(|| self.nodes.get(&id).map(|n| &*n.display_name))
            .unwrap_or("unknown")
    }

    fn node_inject_keys<'a>(
        &'a self,
        overlay: &'a GraphOverlay,
        id: u64,
    ) -> Option<Vec<&'a ServiceKey>> {
        if let Some(ov) = overlay.overrides.get(&id) {
            Some(ov.injects.iter().collect())
        } else {
            self.nodes.get(&id).map(|n| n.injects.keys().collect())
        }
    }

    fn providers_for_key(&self, overlay: &GraphOverlay, key: &ServiceKey) -> Vec<u64> {
        let mut out = BTreeSet::new();
        if let Some(base) = self.providers.get(key) {
            out.extend(
                base.iter()
                    .copied()
                    .filter(|id| !overlay.overrides.contains_key(id)),
            );
        }
        if let Some(ov) = overlay.overlay_providers.get(key) {
            out.extend(ov.iter().copied());
        }
        out.into_iter().collect()
    }

    fn detect_cycle_with_overlay(
        &self,
        overlay: &GraphOverlay,
        start_ids: &[u64],
    ) -> Option<(String, Vec<String>)> {
        let mut visited = HashSet::new();

        fn dfs(
            graph: &DependencyGraph,
            overlay: &GraphOverlay,
            current: u64,
            path: &mut Vec<u64>,
            path_index: &mut FastHashMap<u64, usize>,
            visited: &mut HashSet<u64>,
        ) -> Option<Vec<String>> {
            let mut sorted_keys = graph.node_inject_keys(overlay, current)?;
            if sorted_keys.is_empty() {
                visited.insert(current);
                return None;
            }
            sorted_keys.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            for key in sorted_keys {
                for pid in graph.providers_for_key(overlay, key) {
                    if let Some(&idx) = path_index.get(&pid) {
                        return Some(
                            path[idx..]
                                .iter()
                                .copied()
                                .chain(std::iter::once(pid))
                                .map(|id| graph.node_display_name(overlay, id).to_owned())
                                .collect(),
                        );
                    }
                    if visited.contains(&pid) {
                        continue;
                    }
                    path_index.insert(pid, path.len());
                    path.push(pid);
                    if let Some(chain) = dfs(graph, overlay, pid, path, path_index, visited) {
                        return Some(chain);
                    }
                    path.pop();
                    path_index.remove(&pid);
                }
            }
            visited.insert(current);
            None
        }

        for &start_id in start_ids {
            if visited.contains(&start_id) {
                continue;
            }
            let mut path = vec![start_id];
            let mut path_index = FastHashMap::default();
            path_index.insert(start_id, 0);
            if let Some(chain) = dfs(
                self,
                overlay,
                start_id,
                &mut path,
                &mut path_index,
                &mut visited,
            ) {
                return Some((self.node_display_name(overlay, start_id).to_owned(), chain));
            }
        }
        None
    }

    fn check_single_overlay(&self, id: u64, node: OverlayNode) -> Result<(), FiberError> {
        let mut overlay = GraphOverlay::default();
        overlay.insert(id, node);
        if let Some((comp, chain)) = self.detect_cycle_with_overlay(&overlay, &[id]) {
            return Err(FiberError::circular_dependency(Some(comp), chain));
        }
        Ok(())
    }
}

fn resolve_service_keys<'a>(
    ctx: &Context,
    names: impl IntoIterator<Item = &'a str>,
) -> HashSet<ServiceKey> {
    names
        .into_iter()
        .map(|n| (ctx.realm_of_or_init(n), n.to_owned()))
        .collect()
}

fn resolve_inject_keys_in_scope(
    scope: &BaseContextScope,
    root: &RootState,
    inject: &Inject,
) -> FastHashMap<ServiceKey, bool> {
    let mut out = FastHashMap::with_capacity_and_hasher(inject.entries.len(), Default::default());
    for (name, entry) in &inject.entries {
        out.insert(
            (scope.realm_of_or_init(root, name), name.clone()),
            !entry.required,
        );
    }
    out
}

fn resolve_service_keys_in_scope<'a>(
    scope: &BaseContextScope,
    root: &RootState,
    names: impl IntoIterator<Item = &'a str>,
) -> HashSet<ServiceKey> {
    names
        .into_iter()
        .map(|n| (scope.realm_of_or_init(root, n), n.to_owned()))
        .collect()
}

pub(crate) struct ComponentRegistryInner {
    counter: AtomicU64,
    runtimes: RwLock<FastHashMap<u64, Arc<ComponentRuntime>>>,
    aliases: RwLock<FastHashMap<u64, Component>>,
    pub(crate) dep_graph: RwLock<DependencyGraph>,
    pub(crate) events: Arc<EventEmitterInner>,
    dep_graph_writes: AtomicUsize,
}

impl ComponentRegistryInner {
    pub(crate) fn new() -> Self {
        Self {
            counter: AtomicU64::new(0),
            runtimes: RwLock::new(FastHashMap::default()),
            aliases: RwLock::new(FastHashMap::default()),
            dep_graph: RwLock::new(DependencyGraph::default()),
            events: Arc::new(EventEmitterInner::new("ctx[Context.components]")),
            dep_graph_writes: AtomicUsize::new(0),
        }
    }

    fn write_dep_graph(&self) -> std::sync::RwLockWriteGuard<'_, DependencyGraph> {
        self.dep_graph_writes.fetch_add(1, Ordering::Relaxed);
        write(&self.dep_graph)
    }

    pub(crate) fn dep_graph_write_count(&self) -> usize {
        self.dep_graph_writes.load(Ordering::Relaxed)
    }

    pub(crate) fn reset_dep_graph_write_count(&self) {
        self.dep_graph_writes.store(0, Ordering::Relaxed);
    }

    pub(crate) fn allocate_id(&self) -> u64 {
        self.counter.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn forward(&self, mut component: Component) -> Component {
        let aliases = read(&self.aliases);
        for _ in 0..=1024 {
            let Some(next) = aliases.get(&component.id()) else {
                break;
            };
            component = next.clone();
        }
        component
    }

    pub(crate) fn unregister(&self, runtime_id: u64) {
        write(&self.runtimes).remove(&runtime_id);
    }

    pub(crate) fn runtimes_snapshot(&self) -> Vec<Arc<ComponentRuntime>> {
        read(&self.runtimes).values().cloned().collect()
    }

    pub(crate) fn register_root_fiber(
        &self,
        fiber_id: u64,
        display_name: Arc<str>,
        state: Arc<AtomicFiberState>,
    ) {
        self.write_dep_graph()
            .register_root_fiber(fiber_id, display_name, state);
    }

    pub(crate) fn register_fiber_deps(
        &self,
        fiber: &Fiber,
        inject: &Inject,
        runtime: &ComponentRuntime,
    ) {
        let (base, root) = (fiber.base_scope(), fiber.root_state());
        let injects = resolve_inject_keys_in_scope(base, root, inject);
        let declared =
            resolve_service_keys_in_scope(base, root, runtime.provide().iter().map(String::as_str));
        self.write_dep_graph().register_fiber_fast(
            fiber.id(),
            fiber.name_arc(),
            fiber.state_cell(),
            injects,
            declared,
        );
    }

    pub(crate) fn unregister_fiber_deps(&self, fiber_id: u64) {
        self.write_dep_graph().dispose_fiber(fiber_id);
    }

    pub(crate) fn collect_dependency_graph(&self) -> DependencyGraphSnapshot {
        read(&self.dep_graph).snapshot()
    }

    pub(crate) fn update_fiber_injects(&self, fiber: &Fiber, inject: &Inject) {
        let injects = resolve_inject_keys_in_scope(fiber.base_scope(), fiber.root_state(), inject);
        self.write_dep_graph()
            .set_fiber_injects(fiber.id(), injects);
    }

    pub(crate) fn update_fiber_runtime(&self, fiber: &Fiber, runtime: &ComponentRuntime) {
        let declared = resolve_service_keys_in_scope(
            fiber.base_scope(),
            fiber.root_state(),
            runtime.provide().iter().map(String::as_str),
        );
        self.write_dep_graph()
            .update_fiber_runtime(fiber.id(), fiber.name_arc(), declared);
    }

    pub(crate) fn add_fiber_live_provision(&self, fiber_id: u64, realm: RealmId, name: String) {
        self.write_dep_graph()
            .add_live_provision(fiber_id, (realm, name));
    }

    pub(crate) fn remove_fiber_live_provision(&self, fiber_id: u64, realm: RealmId, name: &str) {
        self.write_dep_graph()
            .remove_live_provision(fiber_id, &(realm, name.to_owned()));
    }

    pub(crate) fn validate_new_component(
        &self,
        parent_ctx: &Context,
        spec: &ComponentSpec,
    ) -> Result<(), FiberError> {
        if spec.inject.entries.is_empty() || spec.provide.is_empty() {
            return Ok(());
        }
        let inject_names = spec.inject.names();
        read(&self.dep_graph).check_single_overlay(
            u64::MAX,
            OverlayNode {
                display_name: spec
                    .name
                    .clone()
                    .unwrap_or_else(|| parent_ctx.fiber().name()),
                injects: resolve_service_keys(parent_ctx, inject_names.iter().map(String::as_str)),
                provides: resolve_service_keys(parent_ctx, spec.provide.iter().map(String::as_str)),
            },
        )
    }

    pub(crate) fn validate_set_inject(
        &self,
        fiber: &Fiber,
        inject: &Inject,
    ) -> Result<(), FiberError> {
        let inject_names = inject.names();
        let injects = resolve_service_keys_in_scope(
            fiber.base_scope(),
            fiber.root_state(),
            inject_names.iter().map(String::as_str),
        );
        if injects.is_empty() {
            return Ok(());
        }
        let fiber_id = fiber.id();
        let graph = read(&self.dep_graph);
        let Some(node) = graph.nodes.get(&fiber_id) else {
            return Ok(());
        };
        let mut provides = node.declared_provides.clone();
        provides.extend(node.live_provides.keys().cloned());
        if provides.is_empty() {
            return Ok(());
        }
        graph.check_single_overlay(
            fiber_id,
            OverlayNode {
                display_name: node.display_name.to_string(),
                injects,
                provides,
            },
        )
    }

    pub(crate) fn validate_provide(
        &self,
        fiber: &Fiber,
        realm: RealmId,
        name: &str,
    ) -> Result<(), FiberError> {
        if fiber.is_root() {
            return Ok(());
        }
        let fiber_id = fiber.id();
        let graph = read(&self.dep_graph);
        let Some(node) = graph.nodes.get(&fiber_id) else {
            return Ok(());
        };
        if node.injects.is_empty() {
            return Ok(());
        }
        let mut provides = node.declared_provides.clone();
        provides.extend(node.live_provides.keys().cloned());
        provides.insert((realm, name.to_owned()));
        graph.check_single_overlay(
            fiber_id,
            OverlayNode {
                display_name: node.display_name.to_string(),
                injects: node.injects.keys().cloned().collect(),
                provides,
            },
        )
    }
}

#[derive(Clone)]
pub struct ComponentRegistry {
    ctx: Context,
    inner: Arc<ComponentRegistryInner>,
}

macro_rules! on_component_event {
    ($($method:ident => $ev:ty, $payload:ty);+ $(;)?) => {
        $(
            pub fn $method<F>(&self, listener: F) -> Result<Disposable, CoreError>
            where
                F: Fn(&$payload) -> Result<(), CoreError> + Send + Sync + 'static,
            {
                self.events().on::<$ev, F>(listener, EventOptions::default())
            }
        )+
    };
}

impl ComponentRegistry {
    pub(crate) fn new(ctx: Context, inner: Arc<ComponentRegistryInner>) -> Self {
        Self { ctx, inner }
    }

    pub fn events(&self) -> EventEmitter {
        EventEmitter::new(self.ctx.use_site(), Arc::clone(&self.inner.events))
    }

    on_component_event! {
        on_fiber => FiberLifecycleEvent, Fiber;
        on_replace => ReplaceEvent, Fiber;
        on_status => StatusEvent, StatusChange;
        on_error => ErrorEvent, FiberErrorReport;
    }

    pub(crate) fn report_error(&self, fiber: &Fiber, error: CoreError) {
        let report = FiberErrorReport {
            fiber: fiber.clone(),
            error: error.clone(),
        };
        let (matched, result) = self.events().emit_with_count::<ErrorEvent>(&report);
        match result {
            Ok(()) if matched == 0 => write_stderr_diagnostic(&format!(
                "[cordis] unhandled fiber error in {} (fiber #{}): {error}",
                fiber.name(),
                fiber.id(),
            )),
            Ok(()) => {}
            Err(listener_err) => write_stderr_diagnostic(&format!(
                "[cordis] error listener failed for {} (fiber #{}): {error} (listener errors: {})",
                fiber.name(),
                fiber.id(),
                listener_err.errors.join("; "),
            )),
        }
    }

    pub fn get(&self, component: &Component) -> Option<Arc<ComponentRuntime>> {
        let forwarded = self.inner.forward(component.clone());
        read(&self.inner.runtimes).get(&forwarded.id()).cloned()
    }

    pub fn has(&self, component: &Component) -> bool {
        self.get(component).is_some()
    }

    pub fn len(&self) -> usize {
        read(&self.inner.runtimes).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get_pending_diagnostics(&self) -> Vec<PendingDiagnostic> {
        collect_pending_diagnostics(&self.inner)
    }

    pub fn get_pending_diagnostic(&self, fiber: &Fiber) -> Option<PendingDiagnostic> {
        collect_pending_diagnostic(&self.inner, fiber)
    }

    pub fn dependency_graph(&self) -> DependencyGraphSnapshot {
        self.inner.collect_dependency_graph()
    }

    #[doc(hidden)]
    pub fn dep_graph_write_count(&self) -> usize {
        self.inner.dep_graph_write_count()
    }

    #[doc(hidden)]
    pub fn reset_dep_graph_write_count(&self) {
        self.inner.reset_dep_graph_write_count();
    }

    pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError> {
        self.use_component_with(component, Arc::new(()), FiberOptions::default())
    }

    pub fn use_component_with(
        &self,
        component: Component,
        config: Arc<dyn Any + Send + Sync>,
        options: FiberOptions,
    ) -> Result<Fiber, CoreError> {
        let parent_ctx = self.ctx.use_site();
        parent_ctx
            .fiber()
            .assert_running_generation(parent_ctx.generation())?;
        let target = self.inner.forward(component);
        self.inner
            .validate_new_component(&parent_ctx, &target.spec)?;
        let existing = read(&self.inner.runtimes).get(&target.id()).cloned();
        let runtime = existing.unwrap_or_else(|| {
            write(&self.inner.runtimes)
                .entry(target.id())
                .or_insert_with(|| Arc::new(ComponentRuntime::new(Arc::clone(&target.spec))))
                .clone()
        });
        Fiber::new_child(
            parent_ctx,
            config,
            target.spec.inject.clone(),
            runtime,
            options,
        )
    }

    pub fn inject<F>(&self, deps: impl Into<Inject>, callback: F) -> Result<Fiber, CoreError>
    where
        F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static,
    {
        self.use_component(Component::new(callback).with_inject(deps))
    }

    pub fn inject_async<F>(&self, deps: impl Into<Inject>, callback: F) -> Result<Fiber, CoreError>
    where
        F: Fn(Context) -> BoxFuture<'static, Result<EffectOutput, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        self.use_component(Component::new_async(callback).with_inject(deps))
    }

    fn commit_replacements(&self, resolved: &[(u64, Component)]) -> Vec<Fiber> {
        {
            let mut aliases = write(&self.inner.aliases);
            for (old_id, new_comp) in resolved {
                let new_id = new_comp.id();
                aliases.remove(&new_id);
                if *old_id != new_id {
                    aliases.insert(*old_id, new_comp.clone());
                }
            }
        }
        let mut planned = Vec::new();
        {
            let mut runtimes = write(&self.inner.runtimes);
            for (old_id, new_comp) in resolved {
                let new_id = new_comp.id();
                let old_rt = if *old_id != new_id {
                    runtimes.remove(old_id)
                } else {
                    runtimes.get(old_id).cloned()
                };
                let fibers = old_rt.as_ref().map_or_else(Vec::new, |r| r.fibers());
                if fibers.is_empty() {
                    continue;
                }
                let target = runtimes
                    .entry(new_id)
                    .or_insert_with(|| Arc::new(ComponentRuntime::new(Arc::clone(&new_comp.spec))))
                    .clone();
                let new_inject = new_comp.spec.inject.clone();
                for fiber in fibers {
                    planned.push((fiber, Arc::clone(&target), new_inject.clone()));
                }
            }
        }
        let mut all_fibers = Vec::with_capacity(planned.len());
        for (fiber, target, new_inject) in planned {
            fiber.replace_runtime(target, new_inject);
            all_fibers.push(fiber);
        }
        all_fibers
    }

    pub fn replace(&self, old_component: &Component, new_component: Component) -> Vec<Fiber> {
        let old_id = self.inner.forward(old_component.clone()).id();
        self.commit_replacements(&[(old_id, new_component)])
    }

    pub fn try_replace(
        &self,
        old_component: &Component,
        new_component: Component,
    ) -> Result<Vec<Fiber>, CoreError> {
        self.try_replace_batch([(old_component.clone(), new_component)])
    }

    pub fn try_replace_batch<I>(&self, replacements: I) -> Result<Vec<Fiber>, CoreError>
    where
        I: IntoIterator<Item = (Component, Component)>,
    {
        let raw_pairs: Vec<(Component, Component)> = replacements.into_iter().collect();
        if raw_pairs.is_empty() {
            return Ok(Vec::new());
        }
        let mut resolved: Vec<(u64, Component)> = Vec::with_capacity(raw_pairs.len());
        let mut index_by_old: FastHashMap<u64, usize> = FastHashMap::default();
        for (old_comp, new_comp) in raw_pairs {
            let old_id = self.inner.forward(old_comp).id();
            if let Some(&idx) = index_by_old.get(&old_id) {
                resolved[idx].1 = new_comp;
            } else {
                index_by_old.insert(old_id, resolved.len());
                resolved.push((old_id, new_comp));
            }
        }

        let mut overlay = GraphOverlay::default();
        let mut start_ids = Vec::new();
        let mut preserve_live = Vec::new();
        {
            let runtimes = read(&self.inner.runtimes);
            for (old_id, new_comp) in &resolved {
                let Some(old_rt) = runtimes.get(old_id) else {
                    continue;
                };
                let inject_names = new_comp.spec.inject.names();
                let inherit_live =
                    new_comp.spec.provide.is_empty() && old_rt.spec.provide.is_empty();
                for fiber in old_rt.fibers() {
                    let (base, root) = (fiber.base_scope(), fiber.root_state());
                    let fid = fiber.id();
                    overlay.insert(
                        fid,
                        OverlayNode {
                            display_name: new_comp.spec.name.clone().unwrap_or_else(|| {
                                fiber
                                    .parent()
                                    .map_or_else(|| "root".to_owned(), |p| p.fiber().name())
                            }),
                            injects: resolve_service_keys_in_scope(
                                base,
                                root,
                                inject_names.iter().map(String::as_str),
                            ),
                            provides: resolve_service_keys_in_scope(
                                base,
                                root,
                                new_comp.spec.provide.iter().map(String::as_str),
                            ),
                        },
                    );
                    if inherit_live {
                        preserve_live.push(fid);
                    }
                    start_ids.push(fid);
                }
            }
        }

        if !start_ids.is_empty() {
            let graph = read(&self.inner.dep_graph);
            for fid in preserve_live {
                if let Some(node) = graph.nodes.get(&fid)
                    && !node.live_provides.is_empty()
                {
                    for key in node.live_provides.keys() {
                        overlay
                            .overlay_providers
                            .entry(key.clone())
                            .or_default()
                            .insert(fid);
                    }
                    if let Some(ov) = overlay.overrides.get_mut(&fid) {
                        ov.provides.extend(node.live_provides.keys().cloned());
                    }
                }
            }
            if let Some((comp, chain)) = graph.detect_cycle_with_overlay(&overlay, &start_ids) {
                return Err(FiberError::circular_dependency(Some(comp), chain).into());
            }
        }

        Ok(self.commit_replacements(&resolved))
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn write_stderr_diagnostic(message: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{message}");
}

#[cfg(target_arch = "wasm32")]
fn write_stderr_diagnostic(_message: &str) {}

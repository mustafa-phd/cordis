//! Component definitions, dependency declarations, indexed dependency graph, and component registry.

use crate::context::{BaseContextScope, Context, RealmId, RootState};
use crate::diagnostics::{
    DependencyGraphEdge, DependencyGraphNode, DependencyGraphSnapshot, PendingDiagnostic,
    collect_pending_diagnostic, collect_pending_diagnostics,
};
use crate::error::{AggregateError, CoreError, FiberError};
use crate::events::{EventEmitter, EventEmitterInner, EventKey, EventOptions, SyncMode};
use crate::fiber::{AtomicFiberState, Disposable, EffectOutput, Fiber, FiberOptions, FiberState};
use crate::lock::{lock, read, write};
use crate::service::Service;
use futures_util::future::BoxFuture;
use std::any::Any;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// Event emitted when a component fiber is registered or removed on disposal.
pub struct FiberLifecycleEvent;
impl EventKey for FiberLifecycleEvent {
    const NAME: &'static str = "fiber";
    type Mode = SyncMode;
    type Payload = Fiber;
    type Output = ();
}

/// Event emitted when a fiber is reassigned by [`ComponentRegistry::replace`].
pub struct ReplaceEvent;
impl EventKey for ReplaceEvent {
    const NAME: &'static str = "replace";
    type Mode = SyncMode;
    type Payload = Fiber;
    type Output = ();
}

/// Payload for [`StatusEvent`].
#[derive(Clone)]
pub struct StatusChange {
    pub fiber: Fiber,
    pub old_state: FiberState,
}

/// Event emitted when a fiber transitions to a new [`FiberState`].
pub struct StatusEvent;
impl EventKey for StatusEvent {
    const NAME: &'static str = "status";
    type Mode = SyncMode;
    type Payload = StatusChange;
    type Output = ();
}

/// Payload for [`ErrorEvent`].
#[derive(Clone)]
pub struct FiberErrorReport {
    pub fiber: Fiber,
    pub error: CoreError,
}

/// Event emitted when an unthrowable error occurs in a fiber (e.g. during disposal).
pub struct ErrorEvent;
impl EventKey for ErrorEvent {
    const NAME: &'static str = "error";
    type Mode = SyncMode;
    type Payload = FiberErrorReport;
    type Output = ();
}

static NEXT_COMPONENT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub(crate) struct InjectEntry {
    pub(crate) required: bool,
    pub(crate) metadata: Option<Arc<dyn Any + Send + Sync>>,
}

/// Normalized dependency map from service names to optionality and interception metadata.
#[derive(Clone, Default)]
pub struct Inject {
    pub(crate) entries: HashMap<String, InjectEntry>,
}

impl Inject {
    /// Creates an empty [`Inject`] declaration.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Creates an [`Inject`] declaration from a list of required service names.
    pub fn from_names<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut entries = HashMap::new();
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

    /// Adds a required typed service `S` without intercept metadata.
    pub fn require<S: Service>(mut self) -> Self {
        self.entries.insert(
            S::NAME.to_owned(),
            InjectEntry {
                required: true,
                metadata: None,
            },
        );
        self
    }

    /// Adds a required typed service `S` with intercept metadata.
    pub fn with<S: Service>(mut self, metadata: S::Metadata) -> Self {
        self.entries.insert(
            S::NAME.to_owned(),
            InjectEntry {
                required: true,
                metadata: Some(Arc::new(metadata)),
            },
        );
        self
    }

    /// Adds a required service by name without intercept metadata.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.entries.insert(
            name.into(),
            InjectEntry {
                required: true,
                metadata: None,
            },
        );
        self
    }

    /// Adds a required service by name with typed intercept metadata.
    pub fn with_named_meta<M: Any + Send + Sync + 'static>(
        mut self,
        name: impl Into<String>,
        metadata: M,
    ) -> Self {
        self.entries.insert(
            name.into(),
            InjectEntry {
                required: true,
                metadata: Some(Arc::new(metadata)),
            },
        );
        self
    }

    /// Adds an optional typed service `S` without intercept metadata.
    pub fn optional<S: Service>(mut self) -> Self {
        self.entries.insert(
            S::NAME.to_owned(),
            InjectEntry {
                required: false,
                metadata: None,
            },
        );
        self
    }

    /// Adds an optional typed service `S` with intercept metadata.
    pub fn optional_with<S: Service>(mut self, metadata: S::Metadata) -> Self {
        self.entries.insert(
            S::NAME.to_owned(),
            InjectEntry {
                required: false,
                metadata: Some(Arc::new(metadata)),
            },
        );
        self
    }

    /// Adds an optional service by name without intercept metadata.
    pub fn optional_name(mut self, name: impl Into<String>) -> Self {
        self.entries.insert(
            name.into(),
            InjectEntry {
                required: false,
                metadata: None,
            },
        );
        self
    }

    /// Adds an optional service by name with typed intercept metadata.
    pub fn optional_named_meta<M: Any + Send + Sync + 'static>(
        mut self,
        name: impl Into<String>,
        metadata: M,
    ) -> Self {
        self.entries.insert(
            name.into(),
            InjectEntry {
                required: false,
                metadata: Some(Arc::new(metadata)),
            },
        );
        self
    }

    /// Returns whether `name` is declared as a service dependency (required or optional).
    pub fn contains(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    /// Returns whether `name` is declared as a required service dependency.
    pub fn is_required(&self, name: &str) -> bool {
        self.entries.get(name).is_some_and(|entry| entry.required)
    }

    /// Returns whether `name` is declared as an optional service dependency.
    pub fn is_optional(&self, name: &str) -> bool {
        self.entries.get(name).is_some_and(|entry| !entry.required)
    }

    /// Returns the sorted list of all declared service names (required and optional).
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.entries.keys().cloned().collect();
        names.sort();
        names
    }

    /// Returns the sorted list of required service names.
    pub fn required_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.required)
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        names
    }

    /// Returns the sorted list of optional service names.
    pub fn optional_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, entry)| !entry.required)
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        names
    }

    /// Returns the raw intercept metadata for `name`, if any.
    pub fn get_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Option<M> {
        self.entries
            .get(name)
            .and_then(|entry| entry.metadata.as_ref())
            .and_then(|val| val.downcast_ref::<M>())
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

/// Async configuration validator for a [`Component`].
pub type ConfigValidator = Arc<
    dyn Fn(
            Arc<dyn Any + Send + Sync>,
        ) -> BoxFuture<'static, Result<Arc<dyn Any + Send + Sync>, CoreError>>
        + Send
        + Sync,
>;

/// Execution callback for a [`Component`].
pub type ComponentExecutor = Arc<
    dyn Fn(
            Context,
            Arc<dyn Any + Send + Sync>,
        ) -> BoxFuture<'static, Result<EffectOutput, CoreError>>
        + Send
        + Sync,
>;

pub(crate) struct ComponentSpec {
    pub(crate) id: u64,
    pub(crate) name: Option<String>,
    pub(crate) inject: Inject,
    pub(crate) provide: Vec<String>,
    pub(crate) config_validator: Option<ConfigValidator>,
    pub(crate) executor: ComponentExecutor,
}

/// A component definition instantiated via [`Context::use_component`] or [`ComponentRegistry::use_component`].
///
/// Cloning a `Component` preserves its identity (matching JavaScript function/class
/// identity in `ComponentRegistry`), so calling `replace(&old, new)` matches all fibers
/// instantiated from `old` or its clones.
#[derive(Clone)]
pub struct Component {
    pub(crate) spec: Arc<ComponentSpec>,
}

impl Component {
    /// Creates a synchronous component that takes `(ctx)` and returns `Result<EffectOutput, CoreError>`.
    pub fn new<F>(f: F) -> Self
    where
        F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static,
    {
        let f = Arc::new(f);
        Self::from_executor(Arc::new(move |ctx, _cfg| {
            let f = Arc::clone(&f);
            Box::pin(async move { f(ctx) })
        }))
    }

    /// Creates an asynchronous component that takes `(ctx)`.
    pub fn new_async<F>(f: F) -> Self
    where
        F: Fn(Context) -> BoxFuture<'static, Result<EffectOutput, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        let f = Arc::new(f);
        Self::from_executor(Arc::new(move |ctx, _cfg| f(ctx)))
    }

    /// Creates a synchronous component that takes `(ctx, config)`.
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

    /// Creates an asynchronous component that takes `(ctx, config)`.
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

    /// Creates a component directly from a raw [`ComponentExecutor`].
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

    /// Returns the unique identity of this component definition.
    pub fn id(&self) -> u64 {
        self.spec.id
    }

    /// Returns the display name of this component, if set.
    pub fn name(&self) -> Option<&str> {
        self.spec.name.as_deref()
    }

    /// Returns the [`Inject`] declaration of this component.
    pub fn inject_deps(&self) -> &Inject {
        &self.spec.inject
    }

    /// Returns the list of service names declared as provided by this component.
    pub fn provide_deps(&self) -> &[String] {
        &self.spec.provide
    }

    /// Returns a new [`Component`] with the given display name.
    pub fn with_name(self, name: impl Into<String>) -> Self {
        Self {
            spec: Arc::new(ComponentSpec {
                id: self.spec.id,
                name: Some(name.into()),
                inject: self.spec.inject.clone(),
                provide: self.spec.provide.clone(),
                config_validator: self.spec.config_validator.clone(),
                executor: Arc::clone(&self.spec.executor),
            }),
        }
    }

    /// Returns a new [`Component`] with the given [`Inject`] dependency declaration.
    pub fn with_inject(self, inject: impl Into<Inject>) -> Self {
        Self {
            spec: Arc::new(ComponentSpec {
                id: self.spec.id,
                name: self.spec.name.clone(),
                inject: inject.into(),
                provide: self.spec.provide.clone(),
                config_validator: self.spec.config_validator.clone(),
                executor: Arc::clone(&self.spec.executor),
            }),
        }
    }

    /// Returns a new [`Component`] declaring the service names it provides.
    ///
    /// Declaring `provide` metadata allows pending-fiber cycle detection to identify
    /// circular dependencies even before the component has executed.
    pub fn with_provide<I, S>(self, provide: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            spec: Arc::new(ComponentSpec {
                id: self.spec.id,
                name: self.spec.name.clone(),
                inject: self.spec.inject.clone(),
                provide: provide.into_iter().map(Into::into).collect(),
                config_validator: self.spec.config_validator.clone(),
                executor: Arc::clone(&self.spec.executor),
            }),
        }
    }

    /// Returns a new [`Component`] with the given async configuration validator.
    pub fn with_validator(self, validator: ConfigValidator) -> Self {
        Self {
            spec: Arc::new(ComponentSpec {
                id: self.spec.id,
                name: self.spec.name.clone(),
                inject: self.spec.inject.clone(),
                provide: self.spec.provide.clone(),
                config_validator: Some(validator),
                executor: Arc::clone(&self.spec.executor),
            }),
        }
    }
}

/// Shared runtime record tracking all live fibers for a registered component.
pub struct ComponentRuntime {
    pub(crate) id: u64,
    pub(crate) name: Option<String>,
    pub(crate) spec: Arc<ComponentSpec>,
    pub(crate) fibers: Mutex<HashMap<u64, Fiber>>,
}

impl ComponentRuntime {
    pub(crate) fn new(spec: Arc<ComponentSpec>) -> Self {
        Self {
            id: spec.id,
            name: spec.name.clone(),
            spec,
            fibers: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the component identity.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Returns the display name of this component runtime, if any.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Returns the service names declared as provided by this component runtime.
    pub fn provide(&self) -> &[String] {
        &self.spec.provide
    }

    /// Returns a snapshot of live fibers associated with this runtime.
    pub fn fibers(&self) -> Vec<Fiber> {
        lock(&self.fibers).values().cloned().collect()
    }

    pub(crate) fn add_fiber(&self, fiber: Fiber) {
        let mut fibers = lock(&self.fibers);
        fibers.entry(fiber.id()).or_insert(fiber);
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
    injects: HashMap<ServiceKey, bool>,
    declared_provides: HashSet<ServiceKey>,
    live_provides: HashMap<ServiceKey, usize>,
}

struct OverlayNode {
    display_name: String,
    injects: HashSet<ServiceKey>,
    provides: HashSet<ServiceKey>,
}

struct GraphOverlay {
    overrides: HashMap<u64, OverlayNode>,
    overlay_providers: HashMap<ServiceKey, BTreeSet<u64>>,
}

impl GraphOverlay {
    fn new() -> Self {
        Self {
            overrides: HashMap::new(),
            overlay_providers: HashMap::new(),
        }
    }

    fn insert(&mut self, fiber_id: u64, node: OverlayNode) {
        if let Some(prev) = self.overrides.remove(&fiber_id) {
            for key in &prev.provides {
                if let Some(set) = self.overlay_providers.get_mut(key) {
                    set.remove(&fiber_id);
                    if set.is_empty() {
                        self.overlay_providers.remove(key);
                    }
                }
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

/// Realm-aware indexed dependency graph mapping `(RealmId, service_name)` to
/// provider and consumer fiber IDs in O(1) amortized time.
pub(crate) struct DependencyGraph {
    nodes: HashMap<u64, FiberDepNode>,
    disposed_nodes: HashMap<u64, DisposedDepNode>,
    disposed_order: VecDeque<u64>,
    max_disposed_nodes: usize,
    providers: HashMap<ServiceKey, BTreeSet<u64>>,
    consumers: HashMap<ServiceKey, BTreeSet<u64>>,
}

impl Default for DependencyGraph {
    fn default() -> Self {
        Self {
            nodes: HashMap::new(),
            disposed_nodes: HashMap::new(),
            disposed_order: VecDeque::new(),
            max_disposed_nodes: DEFAULT_MAX_DISPOSED_NODES,
            providers: HashMap::new(),
            consumers: HashMap::new(),
        }
    }
}

impl DependencyGraph {
    fn add_provider_edge(&mut self, key: ServiceKey, fiber_id: u64) {
        self.providers.entry(key).or_default().insert(fiber_id);
    }

    fn remove_provider_edge(&mut self, key: &ServiceKey, fiber_id: u64) {
        if let Some(set) = self.providers.get_mut(key) {
            set.remove(&fiber_id);
            if set.is_empty() {
                self.providers.remove(key);
            }
        }
    }

    fn add_consumer_edge(&mut self, key: ServiceKey, fiber_id: u64) {
        self.consumers.entry(key).or_default().insert(fiber_id);
    }

    fn remove_consumer_edge(&mut self, key: &ServiceKey, fiber_id: u64) {
        if let Some(set) = self.consumers.get_mut(key) {
            set.remove(&fiber_id);
            if set.is_empty() {
                self.consumers.remove(key);
            }
        }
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
            injects: HashMap::new(),
            declared_provides: HashSet::new(),
            live_provides: HashMap::new(),
        });
    }

    fn register_fiber(
        &mut self,
        fiber_id: u64,
        display_name: impl Into<Arc<str>>,
        state: Arc<AtomicFiberState>,
        injects: HashMap<ServiceKey, bool>,
        declared_provides: HashSet<ServiceKey>,
    ) {
        self.disposed_nodes.remove(&fiber_id);
        if self.disposed_nodes.is_empty() {
            self.disposed_order.clear();
        }
        self.remove_fiber(fiber_id);
        for key in injects.keys() {
            self.add_consumer_edge(key.clone(), fiber_id);
        }
        for key in &declared_provides {
            self.add_provider_edge(key.clone(), fiber_id);
        }
        self.nodes.insert(
            fiber_id,
            FiberDepNode {
                display_name: display_name.into(),
                state,
                injects,
                declared_provides,
                live_provides: HashMap::new(),
            },
        );
    }

    fn remove_fiber(&mut self, fiber_id: u64) -> Option<FiberDepNode> {
        let node = self.nodes.remove(&fiber_id)?;
        for key in node.injects.keys() {
            self.remove_consumer_edge(key, fiber_id);
        }
        for key in &node.declared_provides {
            self.remove_provider_edge(key, fiber_id);
        }
        for key in node.live_provides.keys() {
            self.remove_provider_edge(key, fiber_id);
        }
        Some(node)
    }

    fn dispose_fiber(&mut self, fiber_id: u64) {
        let Some(node) = self.remove_fiber(fiber_id) else {
            return;
        };
        if self.max_disposed_nodes == 0 {
            return;
        }

        let mut realm_set: BTreeSet<RealmId> = BTreeSet::new();
        let mut declared_set: BTreeSet<String> = BTreeSet::new();
        for (realm, service) in node.declared_provides {
            realm_set.insert(realm);
            declared_set.insert(service);
        }
        for (realm, _) in node.injects.into_keys() {
            realm_set.insert(realm);
        }

        let disposed = DisposedDepNode {
            display_name: node.display_name,
            state: node.state,
            realms: realm_set.into_iter().collect(),
            declared_provides: declared_set.into_iter().collect(),
        };

        self.disposed_nodes.insert(fiber_id, disposed);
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

    fn snapshot(&self) -> DependencyGraphSnapshot {
        let total_nodes = self.nodes.len() + self.disposed_nodes.len();
        let mut nodes = Vec::with_capacity(total_nodes);
        let mut edges = Vec::new();

        for (&fiber_id, dep_node) in &self.nodes {
            let mut realm_set: BTreeSet<RealmId> = BTreeSet::new();
            let mut declared_set: BTreeSet<String> = BTreeSet::new();
            let mut live_set: BTreeSet<String> = BTreeSet::new();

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
                    for &provider_id in provider_ids {
                        edges.push(DependencyGraphEdge {
                            from_fiber_id: fiber_id,
                            to_fiber_id: Some(provider_id),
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

        for (&fiber_id, disposed) in &self.disposed_nodes {
            nodes.push(DependencyGraphNode {
                fiber_id,
                name: disposed.display_name.to_string(),
                state: disposed.state.load(),
                realms: disposed.realms.clone(),
                declared_provides: disposed.declared_provides.clone(),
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

    fn set_fiber_injects(&mut self, fiber_id: u64, new_injects: HashMap<ServiceKey, bool>) {
        let prev_injects = match self.nodes.get_mut(&fiber_id) {
            Some(node) => std::mem::replace(&mut node.injects, new_injects.clone()),
            None => return,
        };
        for key in prev_injects.keys() {
            if !new_injects.contains_key(key) {
                self.remove_consumer_edge(key, fiber_id);
            }
        }
        for key in new_injects.keys() {
            if !prev_injects.contains_key(key) {
                self.add_consumer_edge(key.clone(), fiber_id);
            }
        }
    }

    fn update_fiber_runtime(
        &mut self,
        fiber_id: u64,
        display_name: Arc<str>,
        new_declared: HashSet<ServiceKey>,
    ) {
        let (prev_declared, live_keys) = match self.nodes.get_mut(&fiber_id) {
            Some(node) => {
                node.display_name = display_name;
                let prev_declared =
                    std::mem::replace(&mut node.declared_provides, new_declared.clone());
                let live_keys: HashSet<ServiceKey> = node.live_provides.keys().cloned().collect();
                (prev_declared, live_keys)
            }
            None => return,
        };
        for key in &prev_declared {
            if !new_declared.contains(key) && !live_keys.contains(key) {
                self.remove_provider_edge(key, fiber_id);
            }
        }
        for key in &new_declared {
            if !prev_declared.contains(key) {
                self.add_provider_edge(key.clone(), fiber_id);
            }
        }
    }

    fn add_live_provision(&mut self, fiber_id: u64, key: ServiceKey) {
        let Some(node) = self.nodes.get_mut(&fiber_id) else {
            return;
        };
        let count = node.live_provides.entry(key.clone()).or_insert(0);
        *count += 1;
        if *count == 1 {
            self.add_provider_edge(key, fiber_id);
        }
    }

    fn remove_live_provision(&mut self, fiber_id: u64, key: &ServiceKey) {
        let should_remove = {
            let Some(node) = self.nodes.get_mut(&fiber_id) else {
                return;
            };
            if let Some(count) = node.live_provides.get_mut(key) {
                if *count > 1 {
                    *count -= 1;
                    false
                } else {
                    node.live_provides.remove(key);
                    !node.declared_provides.contains(key)
                }
            } else {
                false
            }
        };
        if should_remove {
            self.remove_provider_edge(key, fiber_id);
        }
    }

    fn node_display_name<'a>(&'a self, overlay: &'a GraphOverlay, id: u64) -> &'a str {
        if let Some(ov) = overlay.overrides.get(&id) {
            return &ov.display_name;
        }
        self.nodes
            .get(&id)
            .map(|n| &*n.display_name)
            .unwrap_or("unknown")
    }

    fn node_inject_keys<'a>(
        &'a self,
        overlay: &'a GraphOverlay,
        id: u64,
    ) -> Option<Vec<&'a ServiceKey>> {
        if let Some(ov) = overlay.overrides.get(&id) {
            return Some(ov.injects.iter().collect());
        }
        self.nodes.get(&id).map(|n| n.injects.keys().collect())
    }

    fn providers_for_key(&self, overlay: &GraphOverlay, key: &ServiceKey) -> Vec<u64> {
        let mut out = BTreeSet::new();
        if let Some(base) = self.providers.get(key) {
            for &id in base {
                if !overlay.overrides.contains_key(&id) {
                    out.insert(id);
                }
            }
        }
        if let Some(ov) = overlay.overlay_providers.get(key) {
            for &id in ov {
                out.insert(id);
            }
        }
        out.into_iter().collect()
    }

    /// Bounded O(V + E) reachability over the indexed subgraph (with virtual overlay)
    /// starting from `start_ids`. Returns `(component_name, cycle_chain)` on the first cycle found.
    fn detect_cycle_with_overlay(
        &self,
        overlay: &GraphOverlay,
        start_ids: &[u64],
    ) -> Option<(String, Vec<String>)> {
        let mut visited: HashSet<u64> = HashSet::new();

        #[allow(clippy::too_many_arguments)]
        fn dfs(
            graph: &DependencyGraph,
            overlay: &GraphOverlay,
            current: u64,
            path: &mut Vec<u64>,
            path_index: &mut HashMap<u64, usize>,
            visited: &mut HashSet<u64>,
        ) -> Option<Vec<String>> {
            let mut sorted_keys = graph.node_inject_keys(overlay, current)?;
            if sorted_keys.is_empty() {
                visited.insert(current);
                return None;
            }
            sorted_keys.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

            for key in sorted_keys {
                for provider_id in graph.providers_for_key(overlay, key) {
                    if let Some(&idx) = path_index.get(&provider_id) {
                        let chain = path[idx..]
                            .iter()
                            .copied()
                            .chain(std::iter::once(provider_id))
                            .map(|id| graph.node_display_name(overlay, id).to_owned())
                            .collect();
                        return Some(chain);
                    }
                    if visited.contains(&provider_id) {
                        continue;
                    }
                    path_index.insert(provider_id, path.len());
                    path.push(provider_id);
                    if let Some(chain) = dfs(graph, overlay, provider_id, path, path_index, visited)
                    {
                        return Some(chain);
                    }
                    path.pop();
                    path_index.remove(&provider_id);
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
            let mut path_index = HashMap::new();
            path_index.insert(start_id, 0);
            if let Some(chain) = dfs(
                self,
                overlay,
                start_id,
                &mut path,
                &mut path_index,
                &mut visited,
            ) {
                let start_name = self.node_display_name(overlay, start_id).to_owned();
                return Some((start_name, chain));
            }
        }
        None
    }
}

fn resolve_service_keys<'a, I>(ctx: &Context, names: I) -> HashSet<ServiceKey>
where
    I: IntoIterator<Item = &'a str>,
{
    names
        .into_iter()
        .map(|name| (ctx.realm_of_or_init(name), name.to_owned()))
        .collect()
}

fn resolve_inject_keys_in_scope(
    scope: &BaseContextScope,
    root: &RootState,
    inject: &Inject,
) -> HashMap<ServiceKey, bool> {
    inject
        .entries
        .iter()
        .map(|(name, entry)| {
            (
                (scope.realm_of_or_init(root, name), name.clone()),
                !entry.required,
            )
        })
        .collect()
}

fn resolve_service_keys_in_scope<'a, I>(
    scope: &BaseContextScope,
    root: &RootState,
    names: I,
) -> HashSet<ServiceKey>
where
    I: IntoIterator<Item = &'a str>,
{
    names
        .into_iter()
        .map(|name| (scope.realm_of_or_init(root, name), name.to_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispose_fiber_skips_retention_when_cap_is_zero() {
        let mut graph = DependencyGraph {
            max_disposed_nodes: 0,
            ..DependencyGraph::default()
        };
        graph.register_fiber(
            1,
            "ephemeral".to_owned(),
            Arc::new(AtomicFiberState::new(FiberState::Active)),
            HashMap::new(),
            HashSet::new(),
        );
        graph.dispose_fiber(1);

        assert!(graph.nodes.is_empty());
        assert!(graph.disposed_nodes.is_empty());
        assert!(graph.disposed_order.is_empty());
        assert!(graph.snapshot().nodes.is_empty());
    }

    #[test]
    fn register_fiber_reusing_disposed_id_handles_stale_queue_entries() {
        let mut graph = DependencyGraph {
            max_disposed_nodes: 2,
            ..DependencyGraph::default()
        };

        for id in 1..=2 {
            graph.register_fiber(
                id,
                format!("f{id}"),
                Arc::new(AtomicFiberState::new(FiberState::Active)),
                HashMap::new(),
                HashSet::new(),
            );
            graph.dispose_fiber(id);
        }
        assert_eq!(graph.disposed_nodes.len(), 2);

        // Reuse ID 1: leaves stale ID 1 in disposed_order while ID 2 remains disposed.
        graph.register_fiber(
            1,
            "f1-reused".to_owned(),
            Arc::new(AtomicFiberState::new(FiberState::Active)),
            HashMap::new(),
            HashSet::new(),
        );
        assert_eq!(graph.disposed_nodes.len(), 1);
        assert!(!graph.disposed_nodes.contains_key(&1));
        assert!(graph.disposed_nodes.contains_key(&2));

        // Dispose two more fibers (3 and 4): eviction must skip stale ID 1 and evict ID 2.
        for id in 3..=4 {
            graph.register_fiber(
                id,
                format!("f{id}"),
                Arc::new(AtomicFiberState::new(FiberState::Active)),
                HashMap::new(),
                HashSet::new(),
            );
            graph.dispose_fiber(id);
        }

        assert_eq!(graph.disposed_nodes.len(), 2);
        assert!(!graph.disposed_nodes.contains_key(&2));
        assert!(graph.disposed_nodes.contains_key(&3));
        assert!(graph.disposed_nodes.contains_key(&4));

        // Reusing all remaining disposed IDs clears the FIFO queue once disposed_nodes is empty.
        graph.register_fiber(
            3,
            "f3-reused".to_owned(),
            Arc::new(AtomicFiberState::new(FiberState::Active)),
            HashMap::new(),
            HashSet::new(),
        );
        graph.register_fiber(
            4,
            "f4-reused".to_owned(),
            Arc::new(AtomicFiberState::new(FiberState::Active)),
            HashMap::new(),
            HashSet::new(),
        );
        assert!(graph.disposed_nodes.is_empty());
        assert!(graph.disposed_order.is_empty());
    }
}

pub(crate) struct ComponentRegistryInner {
    counter: AtomicU64,
    runtimes: RwLock<HashMap<u64, Arc<ComponentRuntime>>>,
    aliases: RwLock<HashMap<u64, Component>>,
    pub(crate) dep_graph: RwLock<DependencyGraph>,
    pub(crate) events: Arc<EventEmitterInner>,
    #[cfg(test)]
    dep_graph_writes: AtomicUsize,
}

impl ComponentRegistryInner {
    pub(crate) fn new() -> Self {
        Self {
            counter: AtomicU64::new(0),
            runtimes: RwLock::new(HashMap::new()),
            aliases: RwLock::new(HashMap::new()),
            dep_graph: RwLock::new(DependencyGraph::default()),
            events: Arc::new(EventEmitterInner::new("ctx[Context.components]")),
            #[cfg(test)]
            dep_graph_writes: AtomicUsize::new(0),
        }
    }

    fn write_dep_graph(&self) -> std::sync::RwLockWriteGuard<'_, DependencyGraph> {
        #[cfg(test)]
        self.dep_graph_writes.fetch_add(1, Ordering::Relaxed);
        write(&self.dep_graph)
    }

    #[cfg(test)]
    pub(crate) fn dep_graph_write_count(&self) -> usize {
        self.dep_graph_writes.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn reset_dep_graph_write_count(&self) {
        self.dep_graph_writes.store(0, Ordering::Relaxed);
    }

    pub(crate) fn allocate_id(&self) -> u64 {
        self.counter.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn forward(&self, mut component: Component) -> Component {
        let aliases = read(&self.aliases);
        let mut hops = 0;
        while let Some(next) = aliases.get(&component.id()) {
            component = next.clone();
            hops += 1;
            if hops > 1024 {
                break;
            }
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
        let base_scope = fiber.base_scope();
        let root = fiber.root_state();
        let injects = resolve_inject_keys_in_scope(base_scope, root, inject);
        let declared_provides = resolve_service_keys_in_scope(
            base_scope,
            root,
            runtime.provide().iter().map(String::as_str),
        );
        let display_name = fiber.name_arc();
        let state = fiber.state_cell();
        self.write_dep_graph().register_fiber(
            fiber.id(),
            display_name,
            state,
            injects,
            declared_provides,
        );
    }

    pub(crate) fn unregister_fiber_deps(&self, fiber_id: u64) {
        self.write_dep_graph().dispose_fiber(fiber_id);
    }

    pub(crate) fn collect_dependency_graph(&self) -> DependencyGraphSnapshot {
        read(&self.dep_graph).snapshot()
    }

    pub(crate) fn update_fiber_injects(&self, fiber: &Fiber, inject: &Inject) {
        let base_scope = fiber.base_scope();
        let root = fiber.root_state();
        let injects = resolve_inject_keys_in_scope(base_scope, root, inject);
        self.write_dep_graph()
            .set_fiber_injects(fiber.id(), injects);
    }

    pub(crate) fn update_fiber_runtime(&self, fiber: &Fiber, runtime: &ComponentRuntime) {
        let base_scope = fiber.base_scope();
        let root = fiber.root_state();
        let declared_provides = resolve_service_keys_in_scope(
            base_scope,
            root,
            runtime.provide().iter().map(String::as_str),
        );
        let display_name = fiber.name_arc();
        self.write_dep_graph()
            .update_fiber_runtime(fiber.id(), display_name, declared_provides);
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
        let injects = resolve_service_keys(parent_ctx, inject_names.iter().map(String::as_str));
        let provides = resolve_service_keys(parent_ctx, spec.provide.iter().map(String::as_str));
        let display_name = spec
            .name
            .clone()
            .unwrap_or_else(|| parent_ctx.fiber().name());

        let virtual_id = u64::MAX;
        let mut overlay = GraphOverlay::new();
        overlay.insert(
            virtual_id,
            OverlayNode {
                display_name: display_name.clone(),
                injects,
                provides,
            },
        );

        let graph = read(&self.dep_graph);
        if let Some((comp, chain)) = graph.detect_cycle_with_overlay(&overlay, &[virtual_id]) {
            return Err(FiberError::circular_dependency(Some(comp), chain));
        }
        Ok(())
    }

    pub(crate) fn validate_set_inject(
        &self,
        fiber: &Fiber,
        inject: &Inject,
    ) -> Result<(), FiberError> {
        let base_scope = fiber.base_scope();
        let root = fiber.root_state();
        let inject_names = inject.names();
        let injects = resolve_service_keys_in_scope(
            base_scope,
            root,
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
        let mut overlay = GraphOverlay::new();
        overlay.insert(
            fiber_id,
            OverlayNode {
                display_name: node.display_name.to_string(),
                injects,
                provides,
            },
        );
        if let Some((comp, chain)) = graph.detect_cycle_with_overlay(&overlay, &[fiber_id]) {
            return Err(FiberError::circular_dependency(Some(comp), chain));
        }
        Ok(())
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
        let mut overlay = GraphOverlay::new();
        overlay.insert(
            fiber_id,
            OverlayNode {
                display_name: node.display_name.to_string(),
                injects: node.injects.keys().cloned().collect(),
                provides,
            },
        );
        if let Some((comp, chain)) = graph.detect_cycle_with_overlay(&overlay, &[fiber_id]) {
            return Err(FiberError::circular_dependency(Some(comp), chain));
        }
        Ok(())
    }
}

/// Component registry bound to a [`Context`], managing component runtimes,
/// fibers, hot replacement, and lifecycle events.
#[derive(Clone)]
pub struct ComponentRegistry {
    ctx: Context,
    inner: Arc<ComponentRegistryInner>,
}

impl ComponentRegistry {
    pub(crate) fn new(ctx: Context, inner: Arc<ComponentRegistryInner>) -> Self {
        Self { ctx, inner }
    }

    /// Returns the [`EventEmitter`] for component registry events (`fiber`, `replace`, `status`, `error`).
    pub fn events(&self) -> EventEmitter {
        EventEmitter::new(self.ctx.use_site(), Arc::clone(&self.inner.events))
    }

    /// Subscribes to `fiber` registration/disposal events.
    pub fn on_fiber<F>(&self, listener: F) -> Result<Disposable, CoreError>
    where
        F: Fn(&Fiber) -> Result<(), CoreError> + Send + Sync + 'static,
    {
        self.events()
            .on::<FiberLifecycleEvent, F>(listener, EventOptions::default())
    }

    /// Subscribes to `replace` events.
    pub fn on_replace<F>(&self, listener: F) -> Result<Disposable, CoreError>
    where
        F: Fn(&Fiber) -> Result<(), CoreError> + Send + Sync + 'static,
    {
        self.events()
            .on::<ReplaceEvent, F>(listener, EventOptions::default())
    }

    /// Subscribes to `status` state transition events.
    pub fn on_status<F>(&self, listener: F) -> Result<Disposable, CoreError>
    where
        F: Fn(&StatusChange) -> Result<(), CoreError> + Send + Sync + 'static,
    {
        self.events()
            .on::<StatusEvent, F>(listener, EventOptions::default())
    }

    /// Subscribes to `error` events.
    pub fn on_error<F>(&self, listener: F) -> Result<Disposable, CoreError>
    where
        F: Fn(&FiberErrorReport) -> Result<(), CoreError> + Send + Sync + 'static,
    {
        self.events()
            .on::<ErrorEvent, F>(listener, EventOptions::default())
    }

    /// Reports an unthrowable error in `fiber` to `error` listeners, writing a
    /// formatted diagnostic to `stderr` when zero active listeners handle the
    /// event or when an `error` listener fails.
    pub(crate) fn report_error(&self, fiber: &Fiber, error: CoreError) {
        let report = FiberErrorReport {
            fiber: fiber.clone(),
            error: error.clone(),
        };
        let (matched, result) = self.events().emit_with_count::<ErrorEvent>(&report);
        match result {
            Ok(()) if matched == 0 => {
                write_stderr_diagnostic(&format_unhandled_error(fiber, &error));
            }
            Ok(()) => {}
            Err(listener_err) => {
                write_stderr_diagnostic(&format_listener_error(fiber, &error, &listener_err));
            }
        }
    }

    /// Returns the runtime record for `component` (following replacement aliases), if registered.
    pub fn get(&self, component: &Component) -> Option<Arc<ComponentRuntime>> {
        let forwarded = self.inner.forward(component.clone());
        read(&self.inner.runtimes).get(&forwarded.id()).cloned()
    }

    /// Returns whether `component` (or its replacement alias) has a registered runtime.
    pub fn has(&self, component: &Component) -> bool {
        self.get(component).is_some()
    }

    /// Returns the number of currently registered component runtimes.
    pub fn len(&self) -> usize {
        read(&self.inner.runtimes).len()
    }

    /// Returns whether there are no registered component runtimes.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns read-only diagnostic records for all live fibers currently in
    /// [`FiberState::Pending`], including component names, missing services,
    /// typo suggestions, and realm-aware dependency cycles.
    pub fn get_pending_diagnostics(&self) -> Vec<PendingDiagnostic> {
        collect_pending_diagnostics(&self.inner)
    }

    /// Returns a read-only diagnostic record for `fiber` if it is currently in
    /// [`FiberState::Pending`].
    pub fn get_pending_diagnostic(&self, fiber: &Fiber) -> Option<PendingDiagnostic> {
        collect_pending_diagnostic(&self.inner, fiber)
    }

    /// Returns a complete, deterministically sorted read-only snapshot of all fibers
    /// and service dependency edges registered in this component registry.
    pub fn dependency_graph(&self) -> DependencyGraphSnapshot {
        self.inner.collect_dependency_graph()
    }

    /// Instantiates `component` with default unit configuration in this context.
    pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError> {
        self.use_component_with(component, Arc::new(()), FiberOptions::default())
    }

    /// Instantiates `component` with explicit configuration and [`FiberOptions`].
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

        let existing = {
            let runtimes = read(&self.inner.runtimes);
            runtimes.get(&target.id()).cloned()
        };
        let runtime = match existing {
            Some(rt) => rt,
            None => {
                let mut runtimes = write(&self.inner.runtimes);
                runtimes
                    .entry(target.id())
                    .or_insert_with(|| Arc::new(ComponentRuntime::new(Arc::clone(&target.spec))))
                    .clone()
            }
        };

        Fiber::new_child(
            parent_ctx,
            config,
            target.spec.inject.clone(),
            runtime,
            options,
        )
    }

    /// Shorthand for `use_component(Component::new(callback).with_inject(deps))`.
    pub fn inject<F>(&self, deps: impl Into<Inject>, callback: F) -> Result<Fiber, CoreError>
    where
        F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static,
    {
        self.use_component(Component::new(callback).with_inject(deps))
    }

    /// Shorthand for `use_component(Component::new_async(callback).with_inject(deps))`.
    pub fn inject_async<F>(&self, deps: impl Into<Inject>, callback: F) -> Result<Fiber, CoreError>
    where
        F: Fn(Context) -> BoxFuture<'static, Result<EffectOutput, CoreError>>
            + Send
            + Sync
            + 'static,
    {
        self.use_component(Component::new_async(callback).with_inject(deps))
    }

    /// Replaces `old_component` with `new_component`:
    /// - Reassigns and restarts all live fibers of `old_component` under `new_component`.
    /// - Redirects subsequent calls using `old_component` to `new_component`.
    pub fn replace(&self, old_component: &Component, new_component: Component) -> Vec<Fiber> {
        let source = self.inner.forward(old_component.clone());
        let old_id = source.id();
        let new_id = new_component.id();

        {
            let mut aliases = write(&self.inner.aliases);
            // `new_component` is an implementation of its own again.
            aliases.remove(&new_id);
            if old_id != new_id {
                aliases.insert(old_id, new_component.clone());
            }
        }

        let (fibers, target_runtime) = {
            let mut runtimes = write(&self.inner.runtimes);
            let old_runtime = if old_id != new_id {
                runtimes.remove(&old_id)
            } else {
                runtimes.get(&old_id).cloned()
            };
            let fibers = old_runtime.as_ref().map(|r| r.fibers()).unwrap_or_default();
            if fibers.is_empty() {
                return Vec::new();
            }
            let target = runtimes
                .entry(new_id)
                .or_insert_with(|| Arc::new(ComponentRuntime::new(Arc::clone(&new_component.spec))))
                .clone();
            (fibers, target)
        };

        let new_inject = new_component.spec.inject.clone();
        for fiber in &fibers {
            fiber.replace_runtime(Arc::clone(&target_runtime), new_inject.clone());
        }
        fibers
    }

    /// Validates that replacing `old_component` with `new_component` does not introduce
    /// a circular dependency before rewriting aliases or unloading any live fiber.
    pub fn try_replace(
        &self,
        old_component: &Component,
        new_component: Component,
    ) -> Result<Vec<Fiber>, CoreError> {
        self.try_replace_batch([(old_component.clone(), new_component)])
    }

    /// Atomically validates a batch of `(old_component, new_component)` replacements
    /// against a virtual overlay over the indexed dependency graph before rewriting
    /// any aliases or calling [`Fiber::replace_runtime`].
    ///
    /// If any circular dependency would be introduced by the combined batch, returns
    /// `Err(CoreError::Fiber(err))` with [`crate::FiberErrorCode::CircularDependency`]
    /// and leaves all live fibers and aliases untouched.
    pub fn try_replace_batch<I>(&self, replacements: I) -> Result<Vec<Fiber>, CoreError>
    where
        I: IntoIterator<Item = (Component, Component)>,
    {
        let raw_pairs: Vec<(Component, Component)> = replacements.into_iter().collect();
        if raw_pairs.is_empty() {
            return Ok(Vec::new());
        }

        // Resolve source component IDs through current aliases without mutating state.
        let mut resolved: Vec<(u64, Component)> = Vec::with_capacity(raw_pairs.len());
        let mut index_by_old: HashMap<u64, usize> = HashMap::new();
        for (old_comp, new_comp) in raw_pairs {
            let source = self.inner.forward(old_comp);
            let old_id = source.id();
            if let Some(&idx) = index_by_old.get(&old_id) {
                resolved[idx].1 = new_comp;
            } else {
                index_by_old.insert(old_id, resolved.len());
                resolved.push((old_id, new_comp));
            }
        }

        // Build virtual overlay for all affected live fibers.
        let mut overlay = GraphOverlay::new();
        let mut start_ids: Vec<u64> = Vec::new();
        let mut preserve_live_provisions: Vec<u64> = Vec::new();
        {
            let runtimes = read(&self.inner.runtimes);
            for (old_id, new_comp) in &resolved {
                let Some(old_rt) = runtimes.get(old_id) else {
                    continue;
                };
                let inject_names = new_comp.spec.inject.names();
                let inherit_live_provisions =
                    new_comp.spec.provide.is_empty() && old_rt.spec.provide.is_empty();
                for fiber in old_rt.fibers() {
                    let base_scope = fiber.base_scope();
                    let root = fiber.root_state();
                    let injects = resolve_service_keys_in_scope(
                        base_scope,
                        root,
                        inject_names.iter().map(String::as_str),
                    );
                    let provides = resolve_service_keys_in_scope(
                        base_scope,
                        root,
                        new_comp.spec.provide.iter().map(String::as_str),
                    );
                    let display_name = new_comp.spec.name.clone().unwrap_or_else(|| {
                        fiber
                            .parent()
                            .map(|p| p.fiber().name())
                            .unwrap_or_else(|| "root".to_owned())
                    });
                    let fid = fiber.id();
                    overlay.insert(
                        fid,
                        OverlayNode {
                            display_name,
                            injects,
                            provides,
                        },
                    );
                    if inherit_live_provisions {
                        preserve_live_provisions.push(fid);
                    }
                    start_ids.push(fid);
                }
            }
        }

        // Validate combined replacement graph before any mutation.
        if !start_ids.is_empty() {
            let graph = read(&self.inner.dep_graph);
            for fid in preserve_live_provisions {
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

        // All checks passed: commit alias rewrites, runtime swaps, and fiber reloads.
        {
            let mut aliases = write(&self.inner.aliases);
            for (old_id, new_comp) in &resolved {
                let new_id = new_comp.id();
                aliases.remove(&new_id);
                if *old_id != new_id {
                    aliases.insert(*old_id, new_comp.clone());
                }
            }
        }

        let mut planned: Vec<(Fiber, Arc<ComponentRuntime>, Inject)> = Vec::new();
        {
            let mut runtimes = write(&self.inner.runtimes);
            for (old_id, new_comp) in &resolved {
                let new_id = new_comp.id();
                let old_runtime = if *old_id != new_id {
                    runtimes.remove(old_id)
                } else {
                    runtimes.get(old_id).cloned()
                };
                let fibers = old_runtime.as_ref().map(|r| r.fibers()).unwrap_or_default();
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
        for (fiber, target_runtime, new_inject) in planned {
            fiber.replace_runtime(target_runtime, new_inject);
            all_fibers.push(fiber);
        }
        Ok(all_fibers)
    }
}

fn format_unhandled_error(fiber: &Fiber, error: &CoreError) -> String {
    format!(
        "[cordis] unhandled fiber error in {} (fiber #{}): {error}",
        fiber.name(),
        fiber.id(),
    )
}

fn format_listener_error(
    fiber: &Fiber,
    error: &CoreError,
    listener_err: &AggregateError,
) -> String {
    format!(
        "[cordis] error listener failed for {} (fiber #{}): {error} (listener errors: {})",
        fiber.name(),
        fiber.id(),
        listener_err.errors.join("; "),
    )
}

#[cfg(not(target_arch = "wasm32"))]
fn write_stderr_diagnostic(message: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{message}");
}

#[cfg(target_arch = "wasm32")]
fn write_stderr_diagnostic(_message: &str) {}

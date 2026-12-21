use super::events::{
    ErrorEvent, FiberErrorReport, FiberLifecycleEvent, ReplaceEvent, StatusChange, StatusEvent,
};
use super::graph::{
    DependencyGraph, GraphOverlay, OverlayNode, resolve_service_keys, resolve_service_keys_in_scope,
};
use super::spec::{Component, ComponentRuntime, ComponentSpec, Inject};
use crate::context::{Context, RealmId};
use crate::diagnostics::{
    DependencyGraphSnapshot, PendingDiagnostic, collect_pending_diagnostic,
    collect_pending_diagnostics,
};
use crate::error::{AggregateError, CoreError, FiberError};
use crate::events::{EventEmitter, EventEmitterInner, EventOptions};
use crate::fiber::{Disposable, EffectOutput, Fiber, FiberOptions, FiberState};
use crate::lock::{read, write};
use futures_util::future::BoxFuture;
use std::any::Any;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

pub(crate) struct ComponentRegistryInner {
    counter: AtomicU64,
    runtimes: RwLock<HashMap<u64, Arc<ComponentRuntime>>>,
    aliases: RwLock<HashMap<u64, Component>>,
    pub(crate) dep_graph: RwLock<DependencyGraph>,
    pub(crate) events: Arc<EventEmitterInner>,
}

impl ComponentRegistryInner {
    pub(crate) fn new() -> Self {
        Self {
            counter: AtomicU64::new(0),
            runtimes: RwLock::new(HashMap::new()),
            aliases: RwLock::new(HashMap::new()),
            dep_graph: RwLock::new(DependencyGraph::default()),
            events: Arc::new(EventEmitterInner::new("ctx[Context.components]")),
        }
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

    pub(crate) fn register_root_fiber(&self, fiber_id: u64, display_name: String) {
        write(&self.dep_graph).register_root_fiber(fiber_id, display_name);
    }

    pub(crate) fn register_fiber_deps(
        &self,
        fiber: &Fiber,
        inject: &Inject,
        runtime: &ComponentRuntime,
    ) {
        let base_scope = fiber.base_scope();
        let root = fiber.root_state();
        let inject_names = inject.names();
        let injects = resolve_service_keys_in_scope(
            base_scope,
            root,
            inject_names.iter().map(String::as_str),
        );
        let declared_provides = resolve_service_keys_in_scope(
            base_scope,
            root,
            runtime.provide().iter().map(String::as_str),
        );
        let display_name = fiber.name();
        let state = fiber.state();
        write(&self.dep_graph).register_fiber(
            fiber.id(),
            display_name,
            state,
            injects,
            declared_provides,
        );
    }

    pub(crate) fn unregister_fiber_deps(&self, fiber_id: u64) {
        write(&self.dep_graph).dispose_fiber(fiber_id);
    }

    pub(crate) fn update_fiber_state(&self, fiber_id: u64, state: FiberState) {
        write(&self.dep_graph).update_fiber_state(fiber_id, state);
    }

    pub(crate) fn collect_dependency_graph(&self) -> DependencyGraphSnapshot {
        read(&self.dep_graph).snapshot()
    }

    pub(crate) fn update_fiber_injects(&self, fiber: &Fiber, inject: &Inject) {
        let base_scope = fiber.base_scope();
        let root = fiber.root_state();
        let inject_names = inject.names();
        let injects = resolve_service_keys_in_scope(
            base_scope,
            root,
            inject_names.iter().map(String::as_str),
        );
        write(&self.dep_graph).set_fiber_injects(fiber.id(), injects);
    }

    pub(crate) fn update_fiber_runtime(&self, fiber: &Fiber, runtime: &ComponentRuntime) {
        let base_scope = fiber.base_scope();
        let root = fiber.root_state();
        let declared_provides = resolve_service_keys_in_scope(
            base_scope,
            root,
            runtime.provide().iter().map(String::as_str),
        );
        let display_name = fiber.name();
        write(&self.dep_graph).update_fiber_runtime(fiber.id(), display_name, declared_provides);
    }

    pub(crate) fn add_fiber_live_provision(&self, fiber_id: u64, realm: RealmId, name: String) {
        write(&self.dep_graph).add_live_provision(fiber_id, (realm, name));
    }

    pub(crate) fn remove_fiber_live_provision(&self, fiber_id: u64, realm: RealmId, name: &str) {
        write(&self.dep_graph).remove_live_provision(fiber_id, &(realm, name.to_owned()));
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
                display_name: node.display_name.clone(),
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
                display_name: node.display_name.clone(),
                injects: node.injects.clone(),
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

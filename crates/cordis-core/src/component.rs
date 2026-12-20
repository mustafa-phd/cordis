use crate::context::Context;
use crate::diagnostics::{
    collect_pending_diagnostic, collect_pending_diagnostics, PendingDiagnostic,
};
use crate::error::{AggregateError, CoreError};
use crate::events::{EventEmitter, EventEmitterInner, EventKey, EventOptions, SyncMode};
use crate::fiber::{Disposable, EffectOutput, Fiber, FiberOptions, FiberState};
use crate::service::Service;
use futures_util::future::BoxFuture;
use std::any::Any;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

static NEXT_COMPONENT_ID: AtomicU64 = AtomicU64::new(1);

/// Normalized dependency map from required service names to optional interception metadata.
#[derive(Clone, Default)]
pub struct Inject {
    pub(crate) entries: HashMap<String, Option<Arc<dyn Any + Send + Sync>>>,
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
            entries.insert(name.into(), None);
        }
        Self { entries }
    }

    /// Adds a required typed service `S` without intercept metadata.
    pub fn require<S: Service>(mut self) -> Self {
        self.entries.insert(S::NAME.to_owned(), None);
        self
    }

    /// Adds a required typed service `S` with intercept metadata.
    pub fn with<S: Service>(mut self, metadata: S::Metadata) -> Self {
        self.entries
            .insert(S::NAME.to_owned(), Some(Arc::new(metadata)));
        self
    }

    /// Adds a required service by name without intercept metadata.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.entries.insert(name.into(), None);
        self
    }

    /// Adds a required service by name with typed intercept metadata.
    pub fn with_named_meta<M: Any + Send + Sync + 'static>(
        mut self,
        name: impl Into<String>,
        metadata: M,
    ) -> Self {
        self.entries.insert(name.into(), Some(Arc::new(metadata)));
        self
    }

    /// Returns whether `name` is declared as a required service.
    pub fn contains(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    /// Returns the list of required service names.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.entries.keys().cloned().collect();
        names.sort();
        names
    }

    /// Returns the raw intercept metadata for `name`, if any.
    pub fn get_metadata<M: Clone + Send + Sync + 'static>(&self, name: &str) -> Option<M> {
        self.entries
            .get(name)
            .and_then(|opt| opt.as_ref())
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
        self.fibers.lock().unwrap().values().cloned().collect()
    }

    pub(crate) fn add_fiber(&self, fiber: Fiber) {
        let mut fibers = self.fibers.lock().unwrap();
        fibers.entry(fiber.id()).or_insert(fiber);
    }

    pub(crate) fn remove_fiber(&self, fiber_id: u64) -> bool {
        let mut fibers = self.fibers.lock().unwrap();
        fibers.remove(&fiber_id);
        fibers.is_empty()
    }
}

// ---- ComponentRegistry Events ----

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

pub(crate) struct ComponentRegistryInner {
    counter: AtomicU64,
    runtimes: RwLock<HashMap<u64, Arc<ComponentRuntime>>>,
    aliases: RwLock<HashMap<u64, Component>>,
    pub(crate) events: Arc<EventEmitterInner>,
}

impl ComponentRegistryInner {
    pub(crate) fn new() -> Self {
        Self {
            counter: AtomicU64::new(0),
            runtimes: RwLock::new(HashMap::new()),
            aliases: RwLock::new(HashMap::new()),
            events: Arc::new(EventEmitterInner::new("ctx[Context.components]")),
        }
    }

    pub(crate) fn allocate_id(&self) -> u64 {
        self.counter.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn forward(&self, mut component: Component) -> Component {
        let aliases = self.aliases.read().unwrap();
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
        self.runtimes.write().unwrap().remove(&runtime_id);
    }

    pub(crate) fn runtimes_snapshot(&self) -> Vec<Arc<ComponentRuntime>> {
        self.runtimes.read().unwrap().values().cloned().collect()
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
        self.inner
            .runtimes
            .read()
            .unwrap()
            .get(&forwarded.id())
            .cloned()
    }

    /// Returns whether `component` (or its replacement alias) has a registered runtime.
    pub fn has(&self, component: &Component) -> bool {
        self.get(component).is_some()
    }

    /// Returns the number of currently registered component runtimes.
    pub fn len(&self) -> usize {
        self.inner.runtimes.read().unwrap().len()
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
        let existing = {
            let runtimes = self.inner.runtimes.read().unwrap();
            runtimes.get(&target.id()).cloned()
        };
        let runtime = match existing {
            Some(rt) => rt,
            None => {
                let mut runtimes = self.inner.runtimes.write().unwrap();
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
            let mut aliases = self.inner.aliases.write().unwrap();
            // `new_component` is an implementation of its own again.
            aliases.remove(&new_id);
            if old_id != new_id {
                aliases.insert(old_id, new_component.clone());
            }
        }

        let (fibers, target_runtime) = {
            let mut runtimes = self.inner.runtimes.write().unwrap();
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
}

#[cold]
#[inline(never)]
fn config_type_mismatch<C>(component_name: &str) -> CoreError {
    CoreError::custom(format!(
        "component \"{component_name}\" config does not match expected type `{}`",
        std::any::type_name::<C>()
    ))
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

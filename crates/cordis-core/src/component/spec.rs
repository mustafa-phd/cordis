use crate::context::Context;
use crate::error::CoreError;
use crate::fiber::{EffectOutput, Fiber};
use crate::lock::lock;
use crate::service::Service;
use futures_util::future::BoxFuture;
use std::any::Any;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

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

/// A component definition instantiated via [`Context::use_component`] or [`super::ComponentRegistry::use_component`].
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

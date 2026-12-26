---
description: API reference for Component, Plugin, Inject, and component lifecycle methods on Context in cordis-core.
---

# Component

A `Component` (`cordis_core::Component`) packages a synchronous or asynchronous setup function, optional name, `Inject` service dependencies, and declared service provisions so it can be mounted onto a `Context` as a managed `Fiber`. For structured, reusable components with typed configuration, implement the `Plugin` trait.

## `Context` Methods

| Method                         | Signature                                                                                                                                                     | Description                                                                                                   |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `Context::use_component`       | `pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError>`                                                                               | Mounts `component` with unit `()` config and default `FiberOptions`.                                          |
| `Context::use_component_with`  | `pub fn use_component_with(&self, component: Component, config: Arc<dyn Any + Send + Sync>, options: FiberOptions) -> Result<Fiber, CoreError>`               | Mounts `component` with explicit config and `FiberOptions`. Detects circular dependencies before mounting.    |
| `Context::plugin`              | `pub fn plugin<P: Plugin>(&self, plugin: P) -> Result<Fiber, CoreError> where P::Config: Default`                                                             | Mounts a `Plugin` with `P::Config::default()`.                                                                |
| `Context::plugin_with`         | `pub fn plugin_with<P: Plugin>(&self, plugin: P, config: P::Config) -> Result<Fiber, CoreError>`                                                              | Mounts a `Plugin` with an explicit typed configuration.                                                       |
| `Context::plugin_with_options` | `pub fn plugin_with_options<P: Plugin>(&self, plugin: P, config: P::Config, options: FiberOptions) -> Result<Fiber, CoreError>`                               | Mounts a `Plugin` with explicit configuration and `FiberOptions`.                                             |
| `Context::inject`              | `pub fn inject<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(&self, deps: impl Into<Inject>, cb: F) -> Result<Fiber, CoreError>` | Shorthand for `ctx.use_component(Component::new(cb).with_inject(deps))`.                                      |
| `Context::try_replace`         | `pub fn try_replace(&self, old: &Component, new_comp: Component) -> Result<Vec<Fiber>, CoreError>`                                                            | Hot-replaces all live fibers of `old` with `new_comp` (checking for circular dependencies) and restarts them. |
| `Context::replace`             | `pub fn replace(&self, old: &Component, new_comp: Component) -> Vec<Fiber>`                                                                                   | Convenience wrapper around `try_replace` returning an empty `Vec` on error.                                   |

## `Component` Builders

| Method                                      | Signature                                                                                                                                                                       | Description                                                                                                     |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `Component::new`                            | `pub fn new<F: Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(f: F) -> Self`                                                                           | Creates a synchronous component with no config.                                                                 |
| `Component::new_async`                      | `pub fn new_async<F, Fut>(f: F) -> Self`                                                                                                                                        | Creates an asynchronous component with no config.                                                               |
| `Component::with_config`                    | `pub fn with_config<C: Any + Send + Sync + 'static, F: Fn(Context, Arc<C>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(f: F) -> Self`                           | Creates a synchronous component with typed config `Arc<C>`.                                                     |
| `Component::with_config_async`              | `pub fn with_config_async<C: Any + Send + Sync + 'static, F: Fn(Context, Arc<C>) -> BoxFuture<'static, Result<EffectOutput, CoreError>> + Send + Sync + 'static>(f: F) -> Self` | Creates an asynchronous component with typed config `Arc<C>`.                                                   |
| `Component::from_plugin`                    | `pub fn from_plugin<P: Plugin>(plugin: P) -> Self`                                                                                                                              | Wraps a `Plugin` implementation into a `Component`.                                                             |
| `Component::id`                             | `pub const fn id(&self) -> u64`                                                                                                                                                 | Returns the unique monotonic component ID.                                                                      |
| `Component::inject_deps`                    | `pub fn inject_deps(&self) -> &Inject`                                                                                                                                          | Returns the component's `Inject` specification.                                                                 |
| `Component::with_name`                      | `pub fn with_name(mut self, name: impl Into<String>) -> Self`                                                                                                                   | Sets the component display name used in diagnostics and `Fiber::name`.                                          |
| `Component::with_inject`                    | `pub fn with_inject(mut self, inject: impl Into<Inject>) -> Self`                                                                                                               | Replaces the component's `Inject` dependencies.                                                                 |
| `Component::with_provide`                   | `pub fn with_provide<I, S>(mut self, provide: I) -> Self`                                                                                                                       | Declares service names this component must provide (enforced at apply completion and used for cycle detection). |
| `Component::provide_service`                | `pub fn provide_service<S: Service>(mut self) -> Self`                                                                                                                          | Adds `S::NAME` to the component's declared service provisions.                                                  |
| `Component::require` / `optional`           | `pub fn require<S: Service>(mut self) -> Self` / `optional<S: Service>`                                                                                                         | Adds a required or optional typed `Service` dependency.                                                         |
| `Component::require_meta` / `optional_meta` | `pub fn require_meta<S: Service>(mut self, metadata: S::Metadata) -> Self`                                                                                                      | Adds a required or optional typed `Service` dependency with intercept metadata.                                 |
| `Component::require_name` / `optional_name` | `pub fn require_name(mut self, name: impl AsRef<str>) -> Self`                                                                                                                  | Adds a required or optional dynamically named service dependency.                                               |

## `Plugin` Trait

```rust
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
  fn apply_async(
    &self,
    ctx: Context,
    config: Arc<Self::Config>,
  ) -> BoxFuture<'static, Result<EffectOutput, CoreError>> {
    Box::pin(futures_util::future::ready(self.apply(ctx, config)))
  }
}
```

## `Inject`

`Inject` specifies required and optional service dependencies for a `Component` or `Plugin`. Required services must be ready before the fiber enters `Loading`; if any required service is removed, the fiber unloads and returns to `Pending`.

| Method                                            | Signature                                                                     | Description                                                                                                                                             |
| ------------------------------------------------- | ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Inject::empty`                                   | `pub fn empty() -> Self`                                                      | Empty dependency set (`Default`).                                                                                                                       |
| `Inject::of`                                      | `pub fn of<S: Service>() -> Self`                                             | Single required dependency on `S::NAME`.                                                                                                                |
| `Inject::from_names`                              | `pub fn from_names<I, S>(names: I) -> Self`                                   | Required dependencies from any string iterator (also implements `From<&str>`, `From<String>`, `From<[&str; N]>`, `From<Vec<String>>`, `From<&[&str]>`). |
| `Inject::require` / `optional`                    | `pub fn require<S: Service>(self) -> Self`                                    | Adds a required or optional typed `Service` dependency.                                                                                                 |
| `Inject::require_meta` / `optional_meta`          | `pub fn require_meta<S: Service>(self, metadata: S::Metadata) -> Self`        | Adds a typed dependency with `S::Metadata` intercept metadata.                                                                                          |
| `Inject::with_name` / `optional_name`             | `pub fn with_name(self, name: impl AsRef<str>) -> Self`                       | Adds a required or optional named dependency.                                                                                                           |
| `Inject::with_named_meta` / `optional_named_meta` | `pub fn with_named_meta<M>(self, name: impl AsRef<str>, metadata: M) -> Self` | Adds a named dependency with typed metadata.                                                                                                            |
| `Inject::contains`                                | `pub fn contains(&self, name: &str) -> bool`                                  | Returns `true` if `name` is declared (required or optional).                                                                                            |
| `Inject::names`                                   | `pub fn names(&self) -> Vec<String>`                                          | Returns all declared dependency names in sorted order.                                                                                                  |

## Example

```rust
use std::sync::Arc;
use cordis_core::{Context, CoreError, EffectOutput, FiberSnapshot, Inject, Plugin, impl_service};

struct Database;
impl_service!(Database => "db");

struct WorkerConfig {
  concurrency: usize,
}

struct WorkerPlugin;
impl Plugin for WorkerPlugin {
  const NAME: &'static str = "worker";
  type Config = WorkerConfig;

  fn inject(&self) -> Inject {
    Inject::of::<Database>()
  }

  fn apply(&self, ctx: Context, cfg: Arc<Self::Config>) -> Result<EffectOutput, CoreError> {
    let _db = ctx.service::<Database>()?;
    let _n = cfg.concurrency;
    Ok(EffectOutput::None)
  }
}

async fn run() -> Result<(), CoreError> {
  let ctx = Context::new();
  ctx.provide(Arc::new(Database))?;

  let fiber = ctx.plugin_with(WorkerPlugin, WorkerConfig { concurrency: 4 })?;
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  Ok(())
}
```

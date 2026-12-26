# Component

In `cordis-core`, a `Component` packages a synchronous or asynchronous setup function, optional name, [`Inject`](#inject) dependency declarations, and declared service provisions. Mounting a component on a [`Context`](./context.md) creates a child [`Fiber`](./fiber.md) and performs cycle detection before starting.

## `Context` Component Methods

| Method                | Signature                                                                                                                                       | Description                                                                                                                                    |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `use_component`       | `pub fn use_component(&self, component: Component) -> Result<Fiber, CoreError>`                                                                 | Mounts `component` with default `Arc<()>` config and `FiberOptions::default()`.                                                                |
| `use_component_with`  | `pub fn use_component_with(&self, component: Component, config: Arc<dyn Any + Send + Sync>, options: FiberOptions) -> Result<Fiber, CoreError>` | Mounts `component` with a typed configuration `Arc` and custom `FiberOptions`.                                                                 |
| `plugin`              | `pub fn plugin<P: Plugin>(&self, plugin: P) -> Result<Fiber, CoreError> where P::Config: Default`                                               | Mounts a [`Plugin`](#plugin) with `P::Config::default()`.                                                                                      |
| `plugin_with`         | `pub fn plugin_with<P: Plugin>(&self, plugin: P, config: P::Config) -> Result<Fiber, CoreError>`                                                | Mounts a [`Plugin`](#plugin) with an explicit `config`.                                                                                        |
| `plugin_with_options` | `pub fn plugin_with_options<P: Plugin>(&self, plugin: P, config: P::Config, options: FiberOptions) -> Result<Fiber, CoreError>`                 | Mounts a [`Plugin`](#plugin) with explicit `config` and `FiberOptions`.                                                                        |
| `inject`              | `pub fn inject<F>(&self, deps: impl Into<Inject>, cb: F) -> Result<Fiber, CoreError>`                                                           | Convenience shorthand for `ctx.use_component(Component::new(cb).with_inject(deps))`.                                                           |
| `try_replace`         | `pub fn try_replace(&self, old: &Component, new_comp: Component) -> Result<Vec<Fiber>, CoreError>`                                              | Hot-replaces all live fibers of `old` with `new_comp` (checking for dependency cycles first) and aliases future mounts of `old` to `new_comp`. |
| `replace`             | `pub fn replace(&self, old: &Component, new_comp: Component) -> Vec<Fiber>`                                                                     | Infallible wrapper around `try_replace` returning an empty `Vec` on error.                                                                     |

## `Component`

### Constructors

- `Component::new(f: impl Fn(Context) -> Result<EffectOutput, CoreError> + Send + Sync + 'static) -> Self`
- `Component::new_async(f: impl Fn(Context) -> Fut + Send + Sync + 'static) -> Self`
- `Component::with_config<C, F>(f: F) -> Self` — downcasts `Arc<dyn Any + Send + Sync>` into `Arc<C>` automatically
- `Component::with_config_async<C, F>(f: F) -> Self` — async variant taking `(Context, Arc<C>) -> BoxFuture<'static, Result<EffectOutput, CoreError>>`
- `Component::from_executor(executor) -> Self` — low-level async executor constructor
- `Component::from_plugin<P: Plugin>(plugin: P) -> Self` — wraps a [`Plugin`](#plugin) implementation

### Builder & Inspection Methods

| Method                                                                                                                     | Description                                                                                                |
| -------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `id(&self) -> u64`                                                                                                         | Returns the unique component ID.                                                                           |
| `inject_deps(&self) -> &Inject`                                                                                            | Returns the component's dependency specification.                                                          |
| `with_name(self, name: impl Into<String>) -> Self`                                                                         | Sets the human-readable component name used in logs and errors.                                            |
| `with_inject(self, inject: impl Into<Inject>) -> Self`                                                                     | Replaces the component's `Inject` specification.                                                           |
| `with_provide(self, provide: impl IntoIterator<Item = impl Into<String>>) -> Self`                                         | Declares service names that this component may provide (enforced at runtime and used for cycle detection). |
| `provide_service<S: Service>(self) -> Self`                                                                                | Appends `S::NAME` to the declared provisions list.                                                         |
| `require<S: Service>(self) -> Self` / `optional<S: Service>(self) -> Self`                                                 | Adds a required or optional typed service dependency.                                                      |
| `require_meta<S: Service>(self, meta: S::Metadata) -> Self` / `optional_meta<S: Service>(self, meta: S::Metadata) -> Self` | Adds a required or optional typed service dependency with intercept metadata.                              |
| `require_name(self, name: impl AsRef<str>) -> Self` / `optional_name(self, name: impl AsRef<str>) -> Self`                 | Adds a required or optional named service dependency.                                                      |

## `Plugin`

Implement `Plugin` for struct-based components with strongly typed configuration:

```rust
pub trait Plugin: Send + Sync + 'static {
    const NAME: &'static str;
    type Config: Any + Send + Sync + 'static;

    fn inject(&self) -> Inject { Inject::empty() }
    fn provide(&self) -> Vec<String> { Vec::new() }
    fn apply(&self, _ctx: Context, _config: Arc<Self::Config>) -> Result<EffectOutput, CoreError> {
        Ok(EffectOutput::None)
    }
    fn apply_async(&self, ctx: Context, config: Arc<Self::Config>) -> BoxFuture<'static, Result<EffectOutput, CoreError>> {
        Box::pin(futures_util::future::ready(self.apply(ctx, config)))
    }
}
```

## `Inject`

`Inject` declares required and optional service dependencies (and optional intercept metadata) for a `Component`:

- `Inject::empty()` / `Inject::default()` — no dependencies
- `Inject::of::<S>()` — single required typed service `S`
- `Inject::from_names(iter)` / `Inject::from(["svc_a", "svc_b"])` — required named services
- Builders: `.require::<S>()`, `.require_meta::<S>(meta)`, `.with_name(name)`, `.with_named_meta(name, meta)`, `.optional::<S>()`, `.optional_meta::<S>(meta)`, `.optional_name(name)`, `.optional_named_meta(name, meta)`
- Query: `.contains(name: &str) -> bool`

## `RealmId`

`RealmId` identifies an isolation realm for services:

- `RealmId::SHARED` (`0`) — the default shared realm
- `RealmId::new()` / `RealmId::default()` — allocates a fresh unique realm ID
- `raw(self) -> u64`, `is_shared(self) -> bool`

# Context

`cordis_core::Context` is a cheap, cloneable handle (`Arc<ContextInner>`) through which a component interacts with its owning [`Fiber`](./fiber.md), [services](./service.md), [components](./component.md), and [events](./events.md).

## Construction & Identity

| Method         | Signature                                       | Description                                                                                                                                                                          |
| -------------- | ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `Context::new` | `pub fn new() -> Self`                          | Creates a new root `Context` with its own root `Fiber` (state `FiberState::Active`, generation `1`), service registry, component registry, and event bus. Also implements `Default`. |
| `root`         | `pub fn root(&self) -> Context`                 | Returns a `Context` bound to the root `Fiber` of this runtime.                                                                                                                       |
| `fiber`        | `pub fn fiber(&self) -> &Fiber`                 | Returns the owning [`Fiber`](./fiber.md) for this context.                                                                                                                           |
| `generation`   | `pub fn generation(&self) -> u64`               | Returns the fiber generation captured when this context was created.                                                                                                                 |
| `ptr_eq`       | `pub fn ptr_eq(&self, other: &Context) -> bool` | Returns `true` if both contexts point to the same underlying `ContextInner`.                                                                                                         |

## Derivation & Metadata

Every derivation method returns a new `Context` without mutating the original:

| Method             | Signature                                                                                              | Description                                                                                                                                     |
| ------------------ | ------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `extend`           | `pub fn extend(&self) -> Context`                                                                      | Clones the underlying context state into a fresh `Context` handle.                                                                              |
| `extend_with`      | `pub fn extend_with<T: Any + Send + Sync + 'static>(&self, key: impl AsRef<str>, value: T) -> Context` | Derives a context with a typed metadata value stored under `key`.                                                                               |
| `meta`             | `pub fn meta<T: Any + Send + Sync + 'static>(&self, key: &str) -> Option<Arc<T>>`                      | Retrieves metadata stored under `key`, downcasting to `Arc<T>`.                                                                                 |
| `with_child_scope` | `pub fn with_child_scope(&self) -> Context`                                                            | Derives a context in a nested event scope so listeners registered on the child scope only hear events emitted in that scope or its descendants. |

## Isolation & Interception

| Method                  | Signature                                                                                 | Description                                                                                                    |
| ----------------------- | ----------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `isolate`               | `pub fn isolate<S: Service>(&self, realm: Option<RealmId>) -> Context`                    | Isolates typed service `S` into a specific `RealmId` (or a freshly allocated `RealmId::new()` when `None`).    |
| `isolate_named`         | `pub fn isolate_named(&self, name: impl Into<String>, realm: Option<RealmId>) -> Context` | Isolates a named service into a specific or newly allocated `RealmId`.                                         |
| `isolate_named_batch`   | `pub fn isolate_named_batch<I, N>(&self, entries: I) -> Context`                          | Isolates multiple `(name, Option<RealmId>)` entries in a single context derivation.                            |
| `realm_id`              | `pub fn realm_id(&self, name: &str) -> RealmId`                                           | Returns the active `RealmId` for `name` (defaults to `RealmId::SHARED`).                                       |
| `intercept`             | `pub fn intercept<S: Service>(&self, metadata: S::Metadata) -> Context`                   | Attaches typed intercept metadata for `S`, merged via `Service::merge_intercept` when resolved on `Scoped<S>`. |
| `intercept_named_batch` | `pub fn intercept_named_batch<I, N>(&self, entries: I) -> Context`                        | Attaches multiple `(name, Arc<dyn Any + Send + Sync>)` intercept entries in one derivation.                    |

## Effects & Runtime Helpers

| Method       | Signature                                                                                                                              | Description                                                                                                                                |
| ------------ | -------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `effect`     | `pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError>` | Runs `setup` immediately and attaches the returned [`EffectOutput`](./fiber.md) to `self.fiber()`.                                         |
| `on_dispose` | `pub fn on_dispose<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(&self, f: F) -> Result<Disposable, CoreError>`               | Shorthand for registering a synchronous teardown callback on `self.fiber()`.                                                               |
| `spawn`      | `pub fn spawn(&self, fut: BoxFuture<'static, ()>)`                                                                                     | Spawns a tracked background future on the current Tokio runtime; automatically cancelled if `dispose_timeout` expires during fiber unload. |
| `tick`       | `pub async fn tick(&self)`                                                                                                             | Yields once to the active Tokio runtime (`tokio::task::yield_now().await`).                                                                |
| `flush`      | `pub async fn flush(&self)`                                                                                                            | Waits until all active runtime driver work and spawned tasks on this root runtime become idle.                                             |

## Related `Context` APIs

Additional methods implemented on `Context` are documented on their respective pages:

- **Components**: `use_component`, `use_component_with`, `plugin`, `plugin_with`, `plugin_with_options`, `inject`, `replace`, `try_replace` — see [Component](./component.md).
- **Services**: `service`, `service_named`, `get_service`, `get_named`, `with_service`, `with_service_named`, `provide`, `provide_named`, `set_service`, `set_named`, `on_service` — see [Service](./service.md).
- **Events**: `on`, `once`, `on_async`, `on_mut`, `on_cascade_async`, `on_any`, `on_pattern`, `on_error`, `emit`, `emit_async`, `bail`, `cascade_async`, `wait_for`, `stream`, `trace_events`, and more — see [Events](./events.md).

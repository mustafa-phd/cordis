---
description: API reference for cordis_core::Context — construction, hierarchy, isolation, interception, effects, and async runtime helpers.
---

# Context

`Context` (`cordis_core::Context`) is a cheap-to-clone handle (`Arc`-backed) through which components interact with their runtime environment, fiber lifecycle, isolated service realms, intercept metadata, and event scopes.

Component, service, and event methods on `Context` are documented on their respective reference pages:

- [Fiber](./fiber.md) — `Context::fiber`, `Context::effect`, `Context::on_dispose`
- [Component](./component.md) — `Context::use_component`, `Context::use_component_with`, `Context::plugin`, `Context::inject`, `Context::replace`, `Context::try_replace`
- [Service](./service.md) — `Context::service`, `Context::get_service`, `Context::with_service`, `Context::provide`, `Context::set_service`, `Context::on_service`
- [Events](./events.md) — `Context::on`, `Context::once`, `Context::emit`, `Context::emit_async`, `Context::bail`, `Context::cascade_async`, `Context::stream`, and tracing

## Construction & Identity

| Method                | Signature                                       | Description                                                                                                                             |
| --------------------- | ----------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `Context::new`        | `pub fn new() -> Self`                          | Creates a new root `Context` with its own root `Fiber`, service registry, component registry, and event bus. Also implements `Default`. |
| `Context::fiber`      | `pub fn fiber(&self) -> &Fiber`                 | Returns the `Fiber` that owns this `Context`.                                                                                           |
| `Context::generation` | `pub fn generation(&self) -> u64`               | Returns the fiber generation counter at which this `Context` was created (used to detect stale contexts after restarts).                |
| `Context::ptr_eq`     | `pub fn ptr_eq(&self, other: &Context) -> bool` | Returns `true` if both `Context` handles share the exact same underlying `Arc` state.                                                   |

## `RootHandle`

`RootHandle` (`cordis_core::RootHandle`) is the privileged root capability handle for a Cordis runtime. Child contexts cannot escalate to the root fiber (`Context::root` is intentionally not exposed). Because `RootHandle` implements `Deref<Target = Context>`, root holders can call both `RootHandle` methods and all `Context` methods directly.

| Method / Trait                 | Signature                                                     | Description                                                                                                 |
| ------------------------------ | ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `RootHandle::new`              | `pub fn new() -> Self`                                        | Creates a new Cordis runtime and returns its privileged `RootHandle` (also implements `Default`).           |
| `RootHandle::context`          | `pub fn context(&self) -> &Context`                           | Borrows the underlying root `Context`.                                                                      |
| `RootHandle::into_context`     | `pub fn into_context(self) -> Context`                        | Consumes the `RootHandle` and returns the underlying `Context` without root-only capabilities.              |
| `Deref<Target = Context>`      | `fn deref(&self) -> &Context`                                 | Dereferences directly to the root `Context`, allowing root holders to invoke any `Context` method directly. |
| `RootHandle::service_provider` | `pub fn service_provider(&self, name: &str) -> Option<Fiber>` | Returns the `Fiber` currently providing the named service, if any.                                          |

Unscoped event introspection and global event-bus controls on `RootHandle` are documented in [Events](./events.md).

## Derivation, Scopes & Metadata

| Method                      | Signature                                                                                              | Description                                                                                                                                     |
| --------------------------- | ------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `Context::extend`           | `pub fn extend(&self) -> Context`                                                                      | Derives a child `Context` sharing the same fiber, scope, realms, and metadata.                                                                  |
| `Context::extend_with`      | `pub fn extend_with<T: Any + Send + Sync + 'static>(&self, key: impl AsRef<str>, value: T) -> Context` | Derives a `Context` with a typed metadata value attached under `key`.                                                                           |
| `Context::meta`             | `pub fn meta<T: Any + Send + Sync + 'static>(&self, key: &str) -> Option<Arc<T>>`                      | Looks up a typed metadata value attached via `extend_with`.                                                                                     |
| `Context::with_child_scope` | `pub fn with_child_scope(&self) -> Context`                                                            | Derives a `Context` in a nested event scope; non-global listeners in child scopes only receive events emitted in that scope or its descendants. |

## Isolation & Interception

| Method                           | Signature                                                                                 | Description                                                                                                                  |
| -------------------------------- | ----------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `Context::isolate`               | `pub fn isolate<S: Service>(&self, realm: Option<RealmId>) -> Context`                    | Derives a `Context` isolating service `S` into `realm` (or a fresh `RealmId::new()` when `None`).                            |
| `Context::isolate_named`         | `pub fn isolate_named(&self, name: impl Into<String>, realm: Option<RealmId>) -> Context` | Isolates a dynamically named service into `realm` (or a fresh `RealmId` when `None`).                                        |
| `Context::isolate_named_batch`   | `pub fn isolate_named_batch<I, N>(&self, entries: I) -> Context`                          | Applies multiple `(name, Option<RealmId>)` isolations in a single context derivation.                                        |
| `Context::realm_id`              | `pub fn realm_id(&self, name: &str) -> RealmId`                                           | Returns the active `RealmId` for `name` on this context (`RealmId::SHARED` by default).                                      |
| `Context::intercept`             | `pub fn intercept<S: Service>(&self, metadata: S::Metadata) -> Context`                   | Attaches typed intercept metadata for service `S` (resolved via `Service::resolve_intercept` / `Scoped::resolve_intercept`). |
| `Context::intercept_named_batch` | `pub fn intercept_named_batch<I, N>(&self, entries: I) -> Context`                        | Attaches multiple `(name, Arc<dyn Any + Send + Sync>)` intercept entries in a single derivation.                             |

## Effects & Runtime Helpers

| Method                | Signature                                                                                                                              | Description                                                                                    |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `Context::effect`     | `pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError>` | Runs `setup` immediately and attaches the returned `EffectOutput` to `self.fiber()`.           |
| `Context::on_dispose` | `pub fn on_dispose<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(&self, f: F) -> Result<Disposable, CoreError>`               | Registers a synchronous teardown callback directly on `self.fiber()`.                          |
| `Context::spawn`      | `pub fn spawn(&self, fut: BoxFuture<'static, ()>)`                                                                                     | Spawns a background task tracked by the runtime (and auto-cancelled on non-root fiber unload). |
| `Context::tick`       | `pub async fn tick(&self)`                                                                                                             | Yields once to the current Tokio runtime (`tokio::task::yield_now`).                           |
| `Context::flush`      | `pub async fn flush(&self)`                                                                                                            | Awaits until all runtime-tracked background tasks and fiber drivers become idle.               |

## Example

```rust
use cordis_core::{Context, CoreError, EffectOutput, RealmId};

async fn context_example() -> Result<(), CoreError> {
  let root = Context::new();

  // Attach typed metadata and isolate a service realm.
  let tenant_realm = RealmId::new();
  let tenant_ctx = root
    .extend_with("tenant", "acme".to_owned())
    .isolate_named("db", Some(tenant_realm));

  assert_eq!(tenant_ctx.meta::<String>("tenant").as_deref().map(String::as_str), Some("acme"));
  assert_eq!(tenant_ctx.realm_id("db"), tenant_realm);

  // Register a tracked effect and flush background work.
  let disp = tenant_ctx.effect(|| Ok(EffectOutput::sync(|| Ok(()))), Some("init"))?;
  disp.dispose_sync()?;
  root.flush().await;
  Ok(())
}
```

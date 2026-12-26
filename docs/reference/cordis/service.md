---
description: API reference for Service, CallableService, Scoped, RealmId, ServiceEvent, and service registry methods on Context in cordis-core.
---

# Service

Services in `cordis-core` are shared capabilities registered on a `Context` (either strongly typed via the `Service` trait or dynamically by name) and resolved through admission-checked `Scoped<T>` handles. When the providing fiber unloads, its service registrations are removed and dependent fibers automatically unload and wait in `Pending`.

## `Context` Methods

| Method                        | Signature                                                                                                                                        | Description                                                                                                                                                                       |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Context::provide`            | `pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError>`                                                            | Registers a typed `Service` under `S::NAME` in the context's realm. Returns `Err(CoreError::AlreadyRegistered { .. })` if already provided in that realm.                         |
| `Context::provide_named`      | `pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError>`           | Registers a dynamically named service value in the context's realm.                                                                                                               |
| `Context::set_service`        | `pub fn set_service<S: Service>(&self, value: Arc<S>) -> Result<(), CoreError>`                                                                  | Replaces the value of an existing typed service provided by the same fiber and notifies watchers (`ServiceEvent`).                                                                |
| `Context::set_named`          | `pub fn set_named<T: Any + Send + Sync + 'static>(&self, name: impl AsRef<str>, value: Arc<T>) -> Result<(), CoreError>`                         | Updates an existing named service owned by this fiber, or registers it if not yet provided.                                                                                       |
| `Context::service`            | `pub fn service<S: Service>(&self) -> Result<Scoped<S>, CoreError>`                                                                              | Resolves a typed `Service` with admission checking (`Inject` / ancestor provision / root). Returns `CoreError::NotInjected`, `InactiveContext`, `NotProvided`, or `TypeMismatch`. |
| `Context::service_named`      | `pub fn service_named<S: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<S>, CoreError>`                                        | Admission-checked resolution by dynamic service name and type `S`.                                                                                                                |
| `Context::get_service`        | `pub fn get_service<S: Service>(&self) -> Option<Scoped<S>>`                                                                                     | Optional lookup of a typed `Service` without admission error reporting.                                                                                                           |
| `Context::get_named`          | `pub fn get_named<S: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<S>>`                                                       | Optional lookup of a dynamically named service.                                                                                                                                   |
| `Context::with_service`       | `pub fn with_service<S: Service, R>(&self, f: impl FnOnce(&S) -> R) -> Result<R, CoreError>`                                                     | Zero-clone admission-checked borrow of a typed `Service`.                                                                                                                         |
| `Context::with_service_named` | `pub fn with_service_named<T: Any + Send + Sync + 'static, R>(&self, name: &str, f: impl FnOnce(&T) -> R) -> Result<R, CoreError>`               | Zero-clone admission-checked borrow of a dynamically named service.                                                                                                               |
| `Context::on_service`         | `pub fn on_service<F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError>` | Subscribes to `ServiceEvent` notifications whenever services are registered, updated, or removed.                                                                                 |

## `Service` Trait & `impl_service!`

```rust
pub trait Service: Any + Send + Sync + 'static {
  const NAME: &'static str;
  const HAS_CHECK: bool = false;
  type Metadata: Clone + Default + Send + Sync + 'static;

  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    values.last().cloned().unwrap_or_default()
  }
  fn resolve_intercept(&self, ctx: &Context) -> Self::Metadata { /* ... */ }
  fn resolve_intercept_with_caller(
    &self,
    use_site: &Context,
    caller: Option<&Context>,
  ) -> Self::Metadata { /* ... */ }
  fn filter(&self, service_ctx: &Context, target: &Context) -> bool { /* ... */ }
  fn check(&self, _dependent_ctx: &Context) -> bool {
    true
  }
}
```

Use the `impl_service!` macro for boilerplate-free implementations:

```rust
use cordis_core::impl_service;

struct Cache;
impl_service!(Cache => "cache"); // Metadata defaults to ()

#[derive(Clone, Default)]
struct HttpMeta {
  prefix: String,
}
struct HttpClient;
impl_service!(HttpClient => "http", HttpMeta);
```

Set `const HAS_CHECK: bool = true;` when overriding `Service::check(&self, dependent_ctx)` so resolution invokes the predicate.

## `CallableService` & `Scoped<T>`

`Scoped<T>` wraps `Arc<T>` along with the caller `Context`, implements `Deref<Target = T>`, and supports intercept resolution and callable dispatch:

| Type / Method               | Signature                                                                       | Description                                                        |
| --------------------------- | ------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| `Scoped::inner`             | `pub fn inner(&self) -> &Arc<T>`                                                | Borrows the underlying `Arc<T>`.                                   |
| `Scoped::into_inner`        | `pub fn into_inner(self) -> Arc<T>`                                             | Consumes the wrapper and returns `Arc<T>`.                         |
| `Scoped::caller`            | `pub fn caller(&self) -> &Context`                                              | Returns the caller `Context`.                                      |
| `Scoped::extend`            | `pub fn extend<U: ?Sized>(&self, derived: Arc<U>) -> Scoped<U>`                 | Projects the same caller/use-site context onto a derived `Arc<U>`. |
| `Scoped::resolve_intercept` | `pub fn resolve_intercept(&self) -> T::Metadata` (where `T: Service`)           | Merges intercept metadata from `Inject` and `Context::intercept`.  |
| `Scoped::call`              | `pub fn call(&self, input: T::Input) -> T::Output` (where `T: CallableService`) | Invokes `CallableService::invoke(self, input)`.                    |

## `RealmId` & `ServiceEvent`

| Type / Item                                             | Description                                                                                      |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| `RealmId::SHARED`                                       | Default shared realm (`RealmId(0)`).                                                             |
| `RealmId::new()`                                        | Allocates a unique isolated realm ID (`Default` also calls `new()`).                             |
| `RealmId::raw(self) -> u64` / `is_shared(self) -> bool` | Inspects the underlying numeric realm ID.                                                        |
| `ServiceEvent`                                          | Typed `EventKey` (`"service"`) carrying `ServiceChangePayload { name: String, realm: RealmId }`. |

## Example

```rust
use std::sync::Arc;
use cordis_core::{CallableService, Context, CoreError, Scoped, impl_service};

struct Greeter {
  prefix: String,
}
impl_service!(Greeter => "greeter");

impl CallableService for Greeter {
  type Input = &'static str;
  type Output = String;

  fn invoke(&self, _scope: &Scoped<Self>, input: Self::Input) -> Self::Output {
    format!("{}, {input}!", self.prefix)
  }
}

fn service_example() -> Result<(), CoreError> {
  let ctx = Context::new();
  let _disp = ctx.provide(Arc::new(Greeter { prefix: "Hello".into() }))?;

  let greeter = ctx.service::<Greeter>()?;
  assert_eq!(greeter.call("Cordis"), "Hello, Cordis!");
  Ok(())
}
```

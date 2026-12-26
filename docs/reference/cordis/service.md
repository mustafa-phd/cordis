# Service

`cordis_core::Service` defines typed services that can be provided on a [`Context`](./context.md), isolated by [`RealmId`](./component.md#realmid), intercepted with metadata, and resolved as [`Scoped<S>`](#scopedt) handles.

## `Context` Service Methods

| Method               | Signature                                                                                                                                        | Description                                                                                                                                             |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `provide`            | `pub fn provide<S: Service>(&self, service: Arc<S>) -> Result<Disposable, CoreError>`                                                            | Registers a typed service `S` under `S::NAME` in the current realm; automatically unregistered when the returned `Disposable` or owning fiber disposes. |
| `provide_named`      | `pub fn provide_named<T: Any + Send + Sync + 'static>(&self, name: impl Into<String>, value: Arc<T>) -> Result<Disposable, CoreError>`           | Registers an arbitrary `Arc<T>` under a string service name.                                                                                            |
| `set_service`        | `pub fn set_service<S: Service>(&self, value: Arc<S>) -> Result<(), CoreError>`                                                                  | Updates the value of an existing service binding owned by the same fiber and generation, notifying watchers if ready.                                   |
| `set_named`          | `pub fn set_named<T: Any + Send + Sync + 'static>(&self, name: impl AsRef<str>, value: Arc<T>) -> Result<(), CoreError>`                         | Updates an existing named service binding (or registers a new binding if not yet provided).                                                             |
| `service`            | `pub fn service<S: Service>(&self) -> Result<Scoped<S>, CoreError>`                                                                              | Resolves a typed service `S` with admission checking (`NotInjected`, `InactiveContext`, `NotProvided`, `TypeMismatch`).                                 |
| `service_named`      | `pub fn service_named<S: Any + Send + Sync + 'static>(&self, name: &str) -> Result<Scoped<S>, CoreError>`                                        | Resolves a named service with admission checking and downcasting to `S`.                                                                                |
| `get_service`        | `pub fn get_service<S: Service>(&self) -> Option<Scoped<S>>`                                                                                     | Optional lookup for a typed service without requiring `Inject` admission.                                                                               |
| `get_named`          | `pub fn get_named<S: Any + Send + Sync + 'static>(&self, name: &str) -> Option<Scoped<S>>`                                                       | Optional lookup for a named service without requiring `Inject` admission.                                                                               |
| `with_service`       | `pub fn with_service<S: Service, R>(&self, f: impl FnOnce(&S) -> R) -> Result<R, CoreError>`                                                     | Zero-clone fast-path callback borrowing `&S` directly after admission checking.                                                                         |
| `with_service_named` | `pub fn with_service_named<T: Any + Send + Sync + 'static, R>(&self, name: &str, f: impl FnOnce(&T) -> R) -> Result<R, CoreError>`               | Zero-clone callback borrowing `&T` for a named service.                                                                                                 |
| `on_service`         | `pub fn on_service<F: Fn(&ServiceChangePayload) -> Result<(), CoreError> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError>` | Subscribes to [`ServiceEvent`](#serviceevent--servicechangepayload) notifications.                                                                      |

## `Service` Trait & `impl_service!`

```rust
pub trait Service: Any + Send + Sync + 'static {
    const NAME: &'static str;
    const HAS_CHECK: bool = false;
    type Metadata: Clone + Default + Send + Sync + 'static;

    fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
        values.last().cloned().unwrap_or_default()
    }
    fn resolve_intercept(&self, ctx: &Context) -> Self::Metadata { ... }
    fn resolve_intercept_with_caller(&self, use_site: &Context, caller: Option<&Context>) -> Self::Metadata { ... }
    fn filter(&self, service_ctx: &Context, target: &Context) -> bool { ... }
    fn check(&self, _dependent_ctx: &Context) -> bool { true }
}
```

Use `impl_service!` for concise implementations:

```rust
use cordis_core::impl_service;

pub struct MyDatabase;
impl_service!(MyDatabase => "app:db");

// With custom intercept metadata:
#[derive(Clone, Default)]
pub struct DbMeta {
    pub read_only: bool,
}
pub struct ReplicaDatabase;
impl_service!(ReplicaDatabase => "app:replica", DbMeta);
```

Set `const HAS_CHECK: bool = true;` and override `check(&self, dependent_ctx: &Context) -> bool` when a service conditionally admits dependents based on their `Context`.

## `CallableService`

Services that can be invoked directly through `Scoped<T>::call(input)` implement `CallableService`:

```rust
pub trait CallableService: Service {
    type Input;
    type Output;

    fn invoke(&self, scope: &Scoped<Self>, input: Self::Input) -> Self::Output;
}
```

## `Scoped<T>`

`Scoped<T>` wraps `Arc<T>` together with the resolution `Context` (`use_site`) and optional `caller` context. It implements `Deref<Target = T>` and `Clone`:

- `inner(&self) -> &Arc<T>` / `into_inner(self) -> Arc<T>`
- `caller(&self) -> &Context`
- `extend<U: ?Sized>(&self, derived: Arc<U>) -> Scoped<U>` — preserves `use_site` and `caller` for a derived handle
- `resolve_intercept(&self) -> T::Metadata` (when `T: Service`)
- `call(&self, input: T::Input) -> T::Output` (when `T: CallableService`)

## `ServiceEvent` & `ServiceChangePayload`

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceChangePayload {
    pub name: String,
    pub realm: RealmId,
}

event_key!(pub ServiceEvent => "service", ServiceChangePayload);
```

Emitted whenever a ready fiber provides, updates (`set_service`/`set_named`), or unregisters a service.

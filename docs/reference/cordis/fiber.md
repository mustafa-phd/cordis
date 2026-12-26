# Fiber

`cordis_core::Fiber` represents a live instantiation of a [`Component`](./component.md), managing its lifecycle state machine, registered effects, dynamic configuration updates, and tracked tasks.

See also the [Fiber Guide](../../guide/advanced/fiber.md) and [Effects Guide](../../guide/essentials/effects.md).

## `Fiber`

| Method         | Signature                                                                                                                               | Description                                                                                                                                 |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `id`           | `pub fn id(&self) -> u64`                                                                                                               | Returns the unique numeric fiber identifier (`0` for the root fiber).                                                                       |
| `is_root`      | `pub fn is_root(&self) -> bool`                                                                                                         | Returns `true` if this is the runtime's root fiber.                                                                                         |
| `name`         | `pub fn name(&self) -> String`                                                                                                          | Returns `"root"`, the component's configured name, or `"fiber#<id>"`.                                                                       |
| `parent`       | `pub fn parent(&self) -> Option<Context>`                                                                                               | Returns the parent `Context` (`None` for the root fiber).                                                                                   |
| `ctx`          | `pub fn ctx(&self) -> Context`                                                                                                          | Returns the fiber's current `Context`.                                                                                                      |
| `config`       | `pub fn config(&self) -> Arc<dyn Any + Send + Sync>`                                                                                    | Returns the fiber's active configuration payload (`Arc<()>` by default).                                                                    |
| `inject`       | `pub fn inject(&self) -> Inject`                                                                                                        | Returns a clone of the fiber's [`Inject`](./component.md#inject) dependency specification.                                                  |
| `state`        | `pub fn state(&self) -> FiberState`                                                                                                     | Reads the current [`FiberState`](#fiberstate).                                                                                              |
| `generation`   | `pub fn generation(&self) -> u64`                                                                                                       | Returns the fiber's reload generation counter.                                                                                              |
| `is_ready`     | `pub fn is_ready(&self) -> bool`                                                                                                        | Returns `true` when in `FiberState::Active` or `FiberState::Updating`.                                                                      |
| `snapshot`     | `pub fn snapshot(&self) -> FiberSnapshot`                                                                                               | Captures an immediate [`FiberSnapshot`](#fibersnapshot) including missing dependencies or failure reason.                                   |
| `settle`       | `pub async fn settle(&self) -> FiberSnapshot`                                                                                           | Waits until all pending driver work completes and returns the settled `FiberSnapshot`.                                                      |
| `await_active` | `pub async fn await_active(&self) -> Result<(), CoreError>`                                                                             | Waits for the fiber to settle and returns `Ok(())` if `Active`, or `Err(CoreError::Pending / Disposed / ...)` otherwise.                    |
| `effect`       | `pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError>`  | Registers a side effect directly on this fiber.                                                                                             |
| `update`       | `pub fn update(&self, config: Arc<dyn Any + Send + Sync>) -> BoxFuture<'static, Result<(), CoreError>>`                                 | Submits a new configuration payload; runs `on_update` hooks or restarts the fiber.                                                          |
| `on_update`    | `pub fn on_update<F>(&self, l: F) -> Result<Disposable, CoreError>`                                                                     | Registers an in-place configuration update hook `(Arc<dyn Any + Send + Sync>, AsyncNext<()>) -> BoxFuture<'static, Result<(), CoreError>>`. |
| `restart`      | `pub fn restart(&self) -> Result<(), CoreError>`                                                                                        | Schedules a reload of the fiber with its current configuration.                                                                             |
| `task`         | `pub fn task<T: Send + 'static, Fut: Future<Output = T> + Send + 'static>(&self, fut: Fut) -> Result<BoxFuture<'static, T>, CoreError>` | Wraps a future as a tracked task that unloading awaits before reverting effects.                                                            |
| `signal`       | `pub fn signal(&self) -> AbortSignal`                                                                                                   | Returns an [`AbortSignal`](#abortcontroller--abortsignal) that triggers when the fiber stops running.                                       |
| `dispose`      | `pub fn dispose(&self) -> impl Future<Output = Result<(), CoreError>> + Send + 'static`                                                 | Permanently disposes a child fiber (or restarts/drains the root fiber).                                                                     |

## `FiberOptions`

```rust
#[derive(Clone, Default)]
pub struct FiberOptions {
    pub apply_timeout: Option<Duration>,
    pub dispose_timeout: Option<Duration>,
}
```

Both timeouts default to **10 seconds** (`10_000ms`) when `None`. Passing `Some(Duration::ZERO)` disables the timeout for that phase.

## `FiberState`

```rust
#[repr(u8)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FiberState {
    #[default]
    Pending = 0,
    Loading = 1,
    Active = 2,
    Failed = 3,
    Disposed = 4,
    Unloading = 5,
    Updating = 6,
}
```

## `FiberSnapshot`

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FiberSnapshot {
    Pending { missing: Vec<String> },
    Loading,
    Active,
    Failed { reason: String },
    Disposed,
    Unloading,
    Updating,
}
```

`FiberSnapshot::state(&self) -> FiberState` maps any snapshot back to its `FiberState` discriminant.

## `EffectOutput`, `DisposerFn`, and `Disposable`

- `DisposerFn::Sync(Box<dyn FnOnce() -> Result<(), CoreError> + Send>)`
- `DisposerFn::Async(Box<dyn FnOnce() -> BoxFuture<'static, Result<(), CoreError>> + Send>)`
- `EffectOutput`:
  - `EffectOutput::None` (default, also `From<()>`)
  - `EffectOutput::sync(f)` — synchronous cleanup closure
  - `EffectOutput::async_disposer(f)` — closure returning `BoxFuture<'static, Result<(), CoreError>>`
  - `EffectOutput::async_fn(f)` — async closure returning `Result<(), CoreError>`
  - `EffectOutput::children(Vec<Disposable>)` — composite group disposed serially in LIFO order (also `From<Disposable>` and `From<Vec<Disposable>>`)
- `Disposable`:
  - `id(&self) -> u64` — unique effect ID
  - `dispose_sync(&self) -> Result<(), CoreError>` — synchronous disposal; returns `Err(CoreError::AsyncDisposalRequired)` if any async disposer is present
  - `dispose(&self) -> impl Future<Output = Result<(), CoreError>>` — async disposal (idempotent)

## `AbortController` & `AbortSignal`

- `AbortController::new() -> Self` (`Default`), `signal(&self) -> AbortSignal`, `is_aborted(&self) -> bool`, `abort(&self)`, `abort_with_reason(&self, r: impl Into<String>)`.
- `AbortSignal`:
  - `is_aborted(&self) -> bool`, `reason(&self) -> Option<String>`, `listener_count(&self) -> usize`, `ptr_eq(&self, other: &Self) -> bool`
  - `on_abort(&self, l: impl FnOnce() + Send + 'static)`
  - `on_abort_scoped(&self, l) -> AbortSubscription` / `on_abort_with_reason_scoped(&self, l) -> AbortSubscription` (dropping `AbortSubscription` unregisters the callback unless `.detach()` is called)
  - `aborted(&self) -> impl Future<Output = ()> + Send + 'static`
  - `aborted_with_reason(&self) -> impl Future<Output = String> + Send + 'static`

## `CoreError`

Key lifecycle and runtime error variants in `cordis_core::CoreError`:

- `NotRunning`, `Disposed`, `Pending(Vec<String>)`, `AsyncDisposalRequired`
- `StaleContext { expected: u64, actual: u64 }`
- `Timeout { component: Option<String>, phase: String, timeout_ms: Option<u64> }`
- `CircularDependency { component: Option<String>, cycle: Vec<String> }`
- `NotInjected(String)`, `InactiveContext(String)`, `NotProvided(String)`
- `CannotSetWithoutProvide(String)`, `CannotSetInMultipleFibers(String)`
- `AlreadyRegistered { service: String, owner: String }`, `TypeMismatch { service: String, expected: String }`
- `Aggregate(AggregateError)`, `Aborted`, `Panic(String)`, `Custom(String)`

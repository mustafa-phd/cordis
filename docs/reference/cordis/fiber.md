---
description: API reference for Fiber, FiberState, FiberSnapshot, FiberOptions, EffectOutput, Disposable, AbortSignal, and CoreError in cordis-core.
---

# Fiber

`Fiber` (`cordis_core::Fiber`) represents a live instantiation of a component, managing its lifecycle state machine, configuration updates, tracked effects, active tasks, and cooperative cancellation signal.

::: see
[Fiber Guide](../../guide/advanced/fiber.md) · [Effects Guide](../../guide/essentials/effects.md)
:::

## `Context` Methods

| Method                | Signature                                                                                                                              | Description                                                                       |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| `Context::fiber`      | `pub fn fiber(&self) -> &Fiber`                                                                                                        | Returns the `Fiber` associated with this `Context`.                               |
| `Context::effect`     | `pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError>` | Executes `setup` and attaches its `EffectOutput` to the fiber's disposable stack. |
| `Context::on_dispose` | `pub fn on_dispose<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(&self, f: F) -> Result<Disposable, CoreError>`               | Registers a synchronous teardown callback directly on the fiber.                  |

## `Fiber`

| Method                | Signature                                                                                                                                                                               | Description                                                                                                                         |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `Fiber::id`           | `pub fn id(&self) -> u64`                                                                                                                                                               | Unique monotonic fiber ID (`0` for the root fiber).                                                                                 |
| `Fiber::is_root`      | `pub fn is_root(&self) -> bool`                                                                                                                                                         | Returns `true` for the root fiber.                                                                                                  |
| `Fiber::name`         | `pub fn name(&self) -> String`                                                                                                                                                          | Returns `"root"`, the component's configured name, or `"fiber#<id>"`.                                                               |
| `Fiber::parent`       | `pub fn parent(&self) -> Option<Context>`                                                                                                                                               | Returns the parent `Context` (`None` for the root fiber).                                                                           |
| `Fiber::ctx`          | `pub fn ctx(&self) -> Context`                                                                                                                                                          | Returns the fiber's current generation `Context`.                                                                                   |
| `Fiber::config`       | `pub fn config(&self) -> Arc<dyn Any + Send + Sync>`                                                                                                                                    | Returns the current type-erased configuration value.                                                                                |
| `Fiber::inject`       | `pub fn inject(&self) -> Inject`                                                                                                                                                        | Returns a clone of the fiber's declared `Inject` dependencies.                                                                      |
| `Fiber::state`        | `pub fn state(&self) -> FiberState`                                                                                                                                                     | Returns the current `FiberState` (lock-free atomic load).                                                                           |
| `Fiber::generation`   | `pub fn generation(&self) -> u64`                                                                                                                                                       | Returns the current load generation counter.                                                                                        |
| `Fiber::is_ready`     | `pub fn is_ready(&self) -> bool`                                                                                                                                                        | Returns `true` when the fiber is in `Active` or `Updating`.                                                                         |
| `Fiber::snapshot`     | `pub fn snapshot(&self) -> FiberSnapshot`                                                                                                                                               | Returns an immediate snapshot of the current state (including missing dependencies when `Pending` or failure reason when `Failed`). |
| `Fiber::settle`       | `pub async fn settle(&self) -> FiberSnapshot`                                                                                                                                           | Waits for any in-flight transitions, restarts, or updates to settle and returns the resulting `FiberSnapshot`.                      |
| `Fiber::await_active` | `pub async fn await_active(&self) -> Result<(), CoreError>`                                                                                                                             | Settles the fiber and returns `Ok(())` if `Active`, or `Err(CoreError::Pending / Disposed / original failure)`.                     |
| `Fiber::effect`       | `pub fn effect<F: FnOnce() -> Result<EffectOutput, CoreError>>(&self, setup: F, label: Option<&str>) -> Result<Disposable, CoreError>`                                                  | Attaches an effect directly to this fiber using its current `Context`.                                                              |
| `Fiber::update`       | `pub fn update(&self, config: Arc<dyn Any + Send + Sync>) -> BoxFuture<'static, Result<(), CoreError>>`                                                                                 | Submits a new configuration; reconciles in place via `on_update` hooks or restarts the fiber by default.                            |
| `Fiber::on_update`    | `pub fn on_update<F: Fn(Arc<dyn Any + Send + Sync>, AsyncNext<()>) -> BoxFuture<'static, Result<(), CoreError>> + Send + Sync + 'static>(&self, l: F) -> Result<Disposable, CoreError>` | Registers an in-place configuration update hook on this fiber.                                                                      |
| `Fiber::restart`      | `pub fn restart(&self) -> Result<(), CoreError>`                                                                                                                                        | Schedules an unload and reload of the fiber (`Err(CoreError::Disposed)` if disposed).                                               |
| `Fiber::dispose`      | `pub fn dispose(&self) -> impl Future<Output = Result<(), CoreError>> + Send + 'static`                                                                                                 | Permanently disposes a child fiber (or resets/restarts the root fiber), reverting all effects in LIFO order.                        |
| `Fiber::task`         | `pub fn task<T: Send + 'static, Fut: Future<Output = T> + Send + 'static>(&self, fut: Fut) -> Result<BoxFuture<'static, T>, CoreError>`                                                 | Wraps a future as a tracked task awaited during `Unloading` before effects revert.                                                  |
| `Fiber::signal`       | `pub fn signal(&self) -> AbortSignal`                                                                                                                                                   | Returns the cooperative cancellation `AbortSignal` for the current fiber generation (aborts when unloading or disposed).            |

## `FiberOptions`

```rust
#[derive(Clone, Default)]
pub struct FiberOptions {
  pub apply_timeout: Option<Duration>,
  pub dispose_timeout: Option<Duration>,
}
```

When omitted (`None`), both `apply_timeout` and `dispose_timeout` default to `10s`. Passing `Some(Duration::ZERO)` disables the timeout.

## `FiberState` & `FiberSnapshot`

| `FiberState` Variant | `FiberSnapshot` Variant                           | Notes                                              |
| -------------------- | ------------------------------------------------- | -------------------------------------------------- |
| `Pending`            | `FiberSnapshot::Pending { missing: Vec<String> }` | Settled; waiting for required services.            |
| `Loading`            | `FiberSnapshot::Loading`                          | Inertial; executing component `apply`.             |
| `Active`             | `FiberSnapshot::Active`                           | Settled & ready.                                   |
| `Updating`           | `FiberSnapshot::Updating`                         | Inertial & ready; executing `on_update` hooks.     |
| `Unloading`          | `FiberSnapshot::Unloading`                        | Inertial; draining tasks, dependents, and effects. |
| `Failed`             | `FiberSnapshot::Failed { reason: String }`        | Settled; initialization or restart failed.         |
| `Disposed`           | `FiberSnapshot::Disposed`                         | Settled; permanently disposed.                     |

`FiberSnapshot::state(&self) -> FiberState` extracts the corresponding `FiberState`.

## `EffectOutput`, `DisposerFn` & `Disposable`

| Type / Method                  | Signature                                                                          | Description                                                                                               |
| ------------------------------ | ---------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| `EffectOutput::None`           | enum variant                                                                       | No teardown action (`Default`).                                                                           |
| `EffectOutput::sync`           | `pub fn sync<F: FnOnce() -> Result<(), CoreError> + Send + 'static>(f: F) -> Self` | Synchronous disposer (`DisposerFn::Sync`).                                                                |
| `EffectOutput::async_fn`       | `pub fn async_fn<F, Fut>(f: F) -> Self`                                            | Async disposer from any `Future<Output = Result<(), CoreError>> + Send + 'static`.                        |
| `EffectOutput::async_disposer` | `pub fn async_disposer<F>(f: F) -> Self`                                           | Async disposer returning `BoxFuture<'static, Result<(), CoreError>>`.                                     |
| `EffectOutput::children`       | `pub fn children(ds: Vec<Disposable>) -> Self`                                     | Groups child `Disposable`s for sequential LIFO teardown.                                                  |
| `Disposable::id`               | `pub fn id(&self) -> u64`                                                          | Unique monotonic effect ID.                                                                               |
| `Disposable::dispose_sync`     | `pub fn dispose_sync(&self) -> Result<(), CoreError>`                              | Disposes synchronously; returns `Err(CoreError::AsyncDisposalRequired)` if any async disposer is present. |
| `Disposable::dispose`          | `pub async fn dispose(&self) -> Result<(), CoreError>`                             | Disposes synchronously or asynchronously and detaches from the owning fiber.                              |

## `AbortSignal`, `AbortController` & `AbortSubscription`

| Type / Method                        | Signature                                                                                | Description                                                                                                                   |
| ------------------------------------ | ---------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `AbortController::new`               | `pub fn new() -> Self`                                                                   | Creates a new controller + linked `AbortSignal`.                                                                              |
| `AbortController::signal`            | `pub fn signal(&self) -> AbortSignal`                                                    | Returns a clone of the controller's `AbortSignal`.                                                                            |
| `AbortController::abort`             | `pub fn abort(&self)`                                                                    | Aborts the signal without a custom reason.                                                                                    |
| `AbortController::abort_with_reason` | `pub fn abort_with_reason(&self, r: impl Into<String>)`                                  | Aborts the signal with a reason string.                                                                                       |
| `AbortSignal::is_aborted`            | `pub fn is_aborted(&self) -> bool`                                                       | Lock-free check whether the signal has aborted.                                                                               |
| `AbortSignal::reason`                | `pub fn reason(&self) -> Option<String>`                                                 | Returns the optional abort reason string.                                                                                     |
| `AbortSignal::aborted`               | `pub fn aborted(&self) -> impl Future<Output = ()> + Send + 'static`                     | Future that resolves when the signal aborts.                                                                                  |
| `AbortSignal::aborted_with_reason`   | `pub fn aborted_with_reason(&self) -> impl Future<Output = String> + Send + 'static`     | Future that resolves with the abort reason (`"aborted"` if none was provided).                                                |
| `AbortSignal::on_abort`              | `pub fn on_abort<F: FnOnce() + Send + 'static>(&self, l: F)`                             | Registers a detached abort callback.                                                                                          |
| `AbortSignal::on_abort_scoped`       | `pub fn on_abort_scoped<F: FnOnce() + Send + 'static>(&self, l: F) -> AbortSubscription` | Registers an abort callback that unregisters when the returned `AbortSubscription` is dropped (unless `.detach()` is called). |

## `CoreError` Lifecycle Variants

Common `CoreError` variants returned by fiber and effect APIs:

- `CoreError::NotRunning` — fiber is not in `Loading`, `Active`, or `Updating`.
- `CoreError::Disposed` — fiber has been disposed.
- `CoreError::Pending(Vec<String>)` — fiber settled in `Pending` with missing services.
- `CoreError::AsyncDisposalRequired` — `Disposable::dispose_sync()` was called on an effect requiring `dispose().await`.
- `CoreError::StaleContext { expected, actual }` — context came from a previous fiber generation.
- `CoreError::Timeout { component, phase, timeout_ms }` — `apply` or `dispose` exceeded its deadline.
- `CoreError::Aborted` — operation cancelled via `AbortSignal`.
- `CoreError::Panic(String)` — panic caught inside a component, effect, or listener.

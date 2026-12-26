---
description: Register structured side effects with Context::effect and Context::on_dispose, manage synchronous and asynchronous teardown, and compose LIFO child disposables.
---

# Effects

`Context::effect` is the single primitive for creating and managing side effects in `cordis-core`. Every Cordis API that produces a side effect — event listeners, service provisions, child component fibers, routes, and timers — attaches a disposable to the calling fiber so resources are tracked and reverted automatically when a component reloads or unloads.

## Registering Effects

`ctx.effect(setup, label)` runs `setup` immediately on the calling context's fiber and turns the returned `EffectOutput` into a tracked `Disposable`:

```rust
use std::sync::{
  Arc,
  atomic::{AtomicBool, Ordering},
};
use cordis_core::{Context, CoreError, EffectOutput};

fn register_heartbeat(ctx: &Context) -> Result<(), CoreError> {
  let active = Arc::new(AtomicBool::new(true));
  let flag = Arc::clone(&active);

  let _handle = ctx.effect(
    move || {
      // Acquire resource synchronously, then return a synchronous disposer.
      Ok(EffectOutput::sync(move || {
        flag.store(false, Ordering::Release);
        Ok(())
      }))
    },
    Some("heartbeat"),
  )?;

  Ok(())
}
```

If you do not need a setup phase and only want to register a synchronous teardown callback, use `ctx.on_dispose(f)`:

```rust
use cordis_core::{Context, CoreError};

fn register_cleanup(ctx: &Context) -> Result<(), CoreError> {
  let _handle = ctx.on_dispose(|| {
    // Runs synchronously when disposed or when the fiber unloads.
    Ok(())
  })?;
  Ok(())
}
```

### `EffectOutput` Variants

`EffectOutput` describes what teardown work `ctx.effect` (or a `Component` body) registers:

| Constructor / Variant                                                                 | Description                                                                                                                               |
| ------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `EffectOutput::None` (also `().into()`)                                               | No teardown action is required.                                                                                                           |
| `EffectOutput::sync(f)`                                                               | Registers a synchronous teardown closure (`DisposerFn::Sync`).                                                                            |
| `EffectOutput::async_fn(f)`                                                           | Registers an asynchronous teardown closure returning any `Future<Output = Result<(), CoreError>> + Send + 'static` (`DisposerFn::Async`). |
| `EffectOutput::async_disposer(f)`                                                     | Registers an asynchronous teardown closure returning `BoxFuture<'static, Result<(), CoreError>>` (`DisposerFn::Async`).                   |
| `EffectOutput::children(vec)` (also `Disposable::into()` / `Vec<Disposable>::into()`) | Detaches each child `Disposable` from the fiber's top-level list and groups them under a single parent effect disposed in LIFO order.     |

### Asynchronous Teardown

When teardown requires `.await` (for example, draining a network connection or flushing a handle), return `EffectOutput::async_fn` or `EffectOutput::async_disposer`:

```rust
use cordis_core::{Context, CoreError, EffectOutput};

async fn open_connection() -> Result<Connection, CoreError> {
  // ...
  # todo!()
}

struct Connection;
impl Connection {
  async fn close(self) -> Result<(), CoreError> {
    Ok(())
  }
}

async fn mount_connection(ctx: &Context) -> Result<(), CoreError> {
  let conn = open_connection().await?;
  let _handle = ctx.effect(
    move || Ok(EffectOutput::async_fn(move || async move { conn.close().await })),
    Some("db-connection"),
  )?;
  Ok(())
}
```

## Controlling Effects with `Disposable`

Every call to `ctx.effect` or `ctx.on_dispose` returns a `Disposable` handle (`Clone` + `Debug`). Disposal is idempotent: calling `dispose().await` or `dispose_sync()` more than once is a no-op after the first call.

```rust
use cordis_core::{Context, CoreError, EffectOutput};

async fn example(ctx: &Context) -> Result<(), CoreError> {
  let handle = ctx.effect(|| Ok(EffectOutput::sync(|| Ok(()))), Some("ephemeral"))?;

  // Synchronous disposal succeeds when neither the effect nor any child is async.
  handle.dispose_sync()?;

  // Async disposal works for both synchronous and asynchronous disposers.
  let async_handle = ctx.effect(
    || Ok(EffectOutput::async_fn(|| async { Ok(()) })),
    Some("async-ephemeral"),
  )?;
  async_handle.dispose().await?;
  Ok(())
}
```

Key behavioral guarantees:

- **`dispose_sync()` vs `dispose().await`**: Calling `dispose_sync()` on a `Disposable` whose subtree contains an asynchronous disposer (or child fiber / service provider) returns `Err(CoreError::AsyncDisposalRequired)` without marking the effect disposed, so you can immediately fall back to `handle.dispose().await`.
- **Stale or inactive contexts**: Calling `ctx.effect` or `ctx.on_dispose` on a disposed fiber returns `Err(CoreError::Disposed)`, on a non-running fiber returns `Err(CoreError::NotRunning)`, and on a context from an earlier restart generation returns `Err(CoreError::StaleContext { expected, actual })` (rolling back the newly created effect entry automatically).
- **Panic safety**: Synchronous setup closures, synchronous disposers, and asynchronous disposers are wrapped with `catch_unwind`; panics are converted into `CoreError::Panic(...)` instead of poisoning runtime state.

## LIFO Child Disposal

Disposables attached to a fiber are popped from the back (`pop_back`) when the fiber unloads, so resources acquired later are torn down before resources acquired earlier (LIFO).

Similarly, when an effect returns `EffectOutput::children(vec![first, second])`:

1. Both child handles are detached from the fiber's top-level disposable list and owned by the composite effect.
2. Disposing the composite effect runs `second` before `first` (strict reverse / LIFO order).
3. If any child disposer fails, remaining child disposers still run to completion so resources are not leaked.

```rust
use cordis_core::{Context, CoreError, EffectOutput};

async fn lock_and_open(ctx: &Context) -> Result<(), CoreError> {
  let lock_disp = ctx.on_dispose(|| Ok(()))?;
  let file_disp = ctx.on_dispose(|| Ok(()))?;

  // Disposing `composite` tears down `file_disp` first, then `lock_disp`.
  let composite = ctx.effect(
    move || Ok(EffectOutput::children(vec![lock_disp, file_disp])),
    Some("locked-file"),
  )?;

  composite.dispose().await?;
  Ok(())
}
```

## Error Handling & `AggregateError`

How failures are surfaced depends on where they occur:

- **Manual disposal (`Disposable::dispose` / `Disposable::dispose_sync`)**: Returns `Result<(), CoreError>`. When a composite `EffectOutput::Children` effect runs multiple disposers and more than one fails, every remaining disposer still runs and the first `CoreError` is returned to the caller.
- **Automatic fiber cleanup**: When a fiber unloads or restarts, every registered disposable is reverted in LIFO order. Any `CoreError` returned by a disposer (or timeout exceeded against `FiberOptions::dispose_timeout`) is reported through `ctx.report_error(err)`, which emits `ErrorEvent` to listeners registered via `ctx.on_error(...)` (falling back to `stderr` if no `ErrorEvent` listener handles it).
- **Multi-listener failures (`AggregateError`)**: When an event bus dispatch (`Context::emit`, `Context::emit_async`, `Context::emit_mut`, etc.) runs multiple effect-backed listeners and one or more fail, `cordis-core` collects every failure message into an `AggregateError { event, errors, message }` (convertible into `CoreError::Aggregate(AggregateError)`), ensuring no listener failure silently aborts sibling listeners.

```rust
use cordis_core::{AggregateError, Context, CoreError, event_key};

event_key!(struct ShutdownHook => "app:shutdown");

fn handle_shutdown(ctx: &Context) -> Result<(), CoreError> {
  if let Err(agg) = ctx.emit::<ShutdownHook>(&()) {
    let err: AggregateError = agg;
    eprintln!("{} listener(s) failed for {}: {:?}", err.errors.len(), err.event, err.errors);
    return Err(CoreError::Aggregate(err));
  }
  Ok(())
}
```

## Components as Effects

Every `Component` and `Plugin` body returns `Result<EffectOutput, CoreError>` (synchronously via `Component::new` / `Component::with_config`, or asynchronously via `Component::new_async` / `Component::with_config_async` / `Plugin::apply_async`).

```rust
use cordis_core::{Component, Context, CoreError, EffectOutput, FiberSnapshot};

async fn mount_app(ctx: &Context) -> Result<(), CoreError> {
  let app = Component::new_async(|child_ctx| async move {
    let sub = child_ctx.on_dispose(|| Ok(()))?;
    Ok(EffectOutput::from(sub))
  })
  .with_name("app");

  let fiber = ctx.use_component(app)?;
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  // Disposing the fiber reverts both the returned EffectOutput and any effects
  // registered on `child_ctx` in LIFO order.
  fiber.dispose().await?;
  Ok(())
}
```

## See Also

- [Fiber](../advanced/fiber.md) — fiber lifecycle states, dynamic configuration updates, and graceful shutdown.
- [Context Reference](../../reference/cordis/context.md) — complete `Context` API reference.
- [Fiber Reference](../../reference/cordis/fiber.md) — complete `Fiber`, `EffectOutput`, and `Disposable` API reference.

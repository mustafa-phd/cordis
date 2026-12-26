---
description: Register side effects with ctx.effect() and ctx.on_dispose() in cordis-core, control sync and async disposal, and understand how components run as effects.
---

# Effects

`ctx.effect()` is the core primitive for creating and managing side effects in `cordis-core`. Every Cordis API that produces a side effect — service provisions, event listeners, child fibers, HTTP routes, and timers — is built on the same effect tree, ensuring that all resources are tracked and reverted consistently when a component reloads or unloads.

## Registering Effects

`ctx.effect(setup, label)` runs `setup` immediately on the current `Context`'s owning `Fiber` and attaches any teardown returned in `EffectOutput` to that fiber. The returned `Disposable` can be disposed manually at any time or left to run automatically when the owning fiber unloads.

### Synchronous Teardown (`EffectOutput::sync`)

In the simplest form, `setup` acquires a resource and returns `EffectOutput::sync(...)` with a synchronous cleanup closure:

```rust
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use cordis_core::{Context, CoreError, EffectOutput};

fn register_heartbeat(ctx: &Context) -> Result<(), CoreError> {
    let active = Arc::new(AtomicBool::new(true));
    let active_cleanup = Arc::clone(&active);

    ctx.effect(
        move || {
            Ok(EffectOutput::sync(move || {
                active_cleanup.store(false, Ordering::Release);
                Ok(())
            }))
        },
        Some("heartbeat"),
    )?;
    Ok(())
}
```

When you only need to register a synchronous teardown callback without a separate setup closure, use the shorthand `ctx.on_dispose(...)`:

```rust
use cordis_core::{Context, CoreError};

fn register_cleanup(ctx: &Context) -> Result<(), CoreError> {
    ctx.on_dispose(|| {
        // Runs when the fiber unloads or when the returned Disposable is disposed.
        Ok(())
    })?;
    Ok(())
}
```

### Asynchronous Teardown (`EffectOutput::async_fn` / `EffectOutput::async_disposer`)

When tearing down a resource requires `.await` (for example, closing a database pool or draining a network connection), return `EffectOutput::async_fn(...)` or `EffectOutput::async_disposer(...)`:

```rust
use cordis_core::{Context, CoreError, EffectOutput};

async fn close_connection() -> Result<(), CoreError> {
    Ok(())
}

fn register_connection(ctx: &Context) -> Result<(), CoreError> {
    ctx.effect(
        || {
            Ok(EffectOutput::async_fn(|| async {
                close_connection().await
            }))
        },
        Some("db-connection"),
    )?;
    Ok(())
}
```

During fiber disposal, Cordis awaits every asynchronous disposer up to the fiber's `FiberOptions::dispose_timeout` (default: 10 seconds).

### Composing Multiple Disposables (`EffectOutput::children`)

When an effect acquires several resources in sequence, group their `Disposable` handles into `EffectOutput::children(vec![...])` (or convert a `Disposable` or `Vec<Disposable>` via `Into<EffectOutput>`). Attaching child disposables moves them out of the fiber's top-level list into the composite effect, and disposing the composite handle runs the children serially in reverse (LIFO) order:

```rust
use cordis_core::{Context, CoreError, EffectOutput};

fn register_locked_resource(ctx: &Context) -> Result<(), CoreError> {
    ctx.effect(
        || {
            let lock_disp = ctx.on_dispose(|| {
                // Released second
                Ok(())
            })?;
            let file_disp = ctx.on_dispose(|| {
                // Closed first (LIFO)
                Ok(())
            })?;
            Ok(EffectOutput::children(vec![lock_disp, file_disp]))
        },
        Some("locked-file"),
    )?;
    Ok(())
}
```

## Controlling Effects

Every call to `ctx.effect()` or `ctx.on_dispose()` returns `Result<Disposable, CoreError>`.

### Stopping an Effect Manually

Calling `disposable.dispose().await` runs the teardown immediately and detaches the effect from its owning fiber:

```rust
use cordis_core::{Context, CoreError, EffectOutput};

async fn manual_disposal(ctx: &Context) -> Result<(), CoreError> {
    let handle = ctx.effect(
        || Ok(EffectOutput::sync(|| Ok(()))),
        Some("temporary-effect"),
    )?;

    handle.dispose().await?;
    Ok(())
}
```

- **Idempotency**: Disposal runs at most once even if `dispose()` or `dispose_sync()` is called multiple times.
- **Synchronous fast path**: If an effect (and all of its child disposables) is purely synchronous, you can call `handle.dispose_sync()?` without `.await`. Calling `dispose_sync()` on an effect that contains an asynchronous disposer returns `Err(CoreError::AsyncDisposalRequired)` without marking the effect disposed, so you can safely follow up with `handle.dispose().await`.

### Setup Validation, Stale Contexts, and Error Handling

- **Running-state check**: Calling `ctx.effect()` on a disposed or non-running fiber returns `Err(CoreError::Disposed)` or `Err(CoreError::NotRunning)`. Calling it on a context captured from a previous fiber generation (for example, after a restart) returns `Err(CoreError::StaleContext { expected, actual })`.
- **Setup errors**: If `setup` returns `Err(err)`, `ctx.effect()` returns that `CoreError` immediately and does not attach an effect entry to the fiber.
- **Disposer errors and panics**: Panics inside synchronous or asynchronous disposers are caught and converted into `CoreError::Panic`. When you call `disposable.dispose().await` or `disposable.dispose_sync()` directly, any disposer error is returned to the caller (if multiple child disposables fail, every remaining child still runs and the first error is returned). During automatic fiber unloading, disposer errors are reported through `ErrorEvent` (`ctx.on_error(...)`) so all remaining effects on the fiber still revert.

## Effects and Components

Components build directly on the effect model: a component's body returns `Result<EffectOutput, CoreError>`, so every component follows the exact same teardown semantics as `ctx.effect()`.

### Components as Effects

Synchronous components (`Component::new`, `Component::with_config`), asynchronous components (`Component::new_async`, `Component::with_config_async`), and trait-based plugins (`Plugin::apply`, `Plugin::apply_async`) all return `Result<EffectOutput, CoreError>`:

```rust
use cordis_core::{Component, Context, CoreError, EffectOutput};

async fn open_database() -> Result<(), CoreError> {
    Ok(())
}

async fn close_database() -> Result<(), CoreError> {
    Ok(())
}

fn app_component() -> Component {
    Component::new_async(|ctx: Context| async move {
        open_database().await?;
        let db_cleanup = ctx.effect(
            || Ok(EffectOutput::async_fn(|| async { close_database().await })),
            Some("database"),
        )?;
        Ok(EffectOutput::from(db_cleanup))
    })
    .with_name("app")
}
```

### Teardown Ordering

When a `Fiber` unloads, Cordis tears down resources in a deterministic sequence:

1. Triggers `fiber.signal()` (`AbortSignal`) so cooperative work can cancel immediately.
2. Waits for active `fiber.task(...)` futures to complete (up to `dispose_timeout`), cancelling `ctx.spawn(...)` tasks if the timeout expires.
3. Unregisters services provided by the fiber and waits for dependent fibers to release them.
4. Pops and disposes all remaining registered effects on the fiber in **reverse (LIFO)** order.
5. Releases the fiber's service dependencies.

Grouping related `Disposable` handles with `EffectOutput::children(...)` ensures that inner effects are always reverted together in reverse order whenever either the parent effect or the owning fiber is disposed.

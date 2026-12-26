---
description: Control component instantiations through Fiber lifecycle states, dynamic configuration updates, and graceful shutdown in cordis-core.
---

# Fiber

Every call to `ctx.use_component()`, `ctx.use_component_with()`, `ctx.plugin()`, or `ctx.plugin_with()` returns a `Result<Fiber, CoreError>`, where `Fiber` represents one live instantiation of a component. This page covers `FiberState` transitions, waiting for readiness, dynamic configuration updates, and graceful shutdown.

## Lifecycle

A fiber operates as a state machine with seven `FiberState` variants:

| State                   | Settled | Running                          | `is_ready()` | Meaning                                                                           |
| ----------------------- | ------- | -------------------------------- | ------------ | --------------------------------------------------------------------------------- |
| `FiberState::Pending`   | Yes     | No                               | No           | Waiting for required services in `Inject` to become ready.                        |
| `FiberState::Loading`   | No      | Yes<sup>[[1]](#is-running)</sup> | No           | Executing the component and its initialization effect.                            |
| `FiberState::Active`    | Yes     | Yes<sup>[[1]](#is-running)</sup> | Yes          | Loaded and providing its services.                                                |
| `FiberState::Updating`  | No      | Yes<sup>[[1]](#is-running)</sup> | Yes          | Applying a configuration update while continuing to provide its services.         |
| `FiberState::Unloading` | No      | No                               | No           | Waiting for active tasks and dependent fibers, then reverting registered effects. |
| `FiberState::Failed`    | Yes     | No                               | No           | Loading, updating, or timeout failed (error reported via `ErrorEvent`).           |
| `FiberState::Disposed`  | Yes     | No                               | No           | Permanently disposed.                                                             |

::: footnote
1. <span id="is-running"/>A fiber accepts new effects and tasks in these states only while `fiber.dispose()` has not been called and the context's `generation()` matches `fiber.generation()`.
:::

The diagram below illustrates the transitions between these states, followed by a text list of all transitions. `Disposed` is omitted: calling `fiber.dispose().await` transitions `Pending` and `Failed` directly to `Disposed`, and transitions any active or inertial state to `Disposed` through `Unloading`.

<svg viewBox="0 0 680 220" role="img" aria-label="Fiber lifecycle state transitions" aria-describedby="fiber-lifecycle-transitions" style="width: 100%; max-width: 680px; height: auto; display: block; margin: 1.5rem auto;">
  <defs>
    <marker id="fiber-arrow" viewBox="0 0 8 8" refX="2" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto-start-reverse">
      <path d="M 0 1 L 8 4 L 0 7 z" fill="var(--vp-c-text-2)" />
    </marker>
  </defs>
  <g fill="none" stroke="var(--vp-c-text-2)" stroke-width="1.5">
    <path d="M 76 92 V 48 Q 76 36 88 36 H 276" marker-end="url(#fiber-arrow)" />
    <path d="M 224 92 V 48 Q 224 36 236 36" />
    <line x1="168" y1="110" x2="140" y2="110" marker-end="url(#fiber-arrow)" />
    <path d="M 396 36 H 592 Q 604 36 604 48 V 84" marker-end="url(#fiber-arrow)" />
    <path d="M 444 36 Q 456 36 456 48 V 84" marker-end="url(#fiber-arrow)" />
    <line x1="340" y1="62" x2="340" y2="158" marker-start="url(#fiber-arrow)" marker-end="url(#fiber-arrow)" />
    <line x1="520" y1="110" x2="540" y2="110" marker-start="url(#fiber-arrow)" marker-end="url(#fiber-arrow)" />
    <path d="M 604 128 V 172 Q 604 184 592 184 H 404" marker-end="url(#fiber-arrow)" />
    <path d="M 456 128 V 172 Q 456 184 444 184" />
    <path d="M 284 184 H 88 Q 76 184 76 172 V 136" marker-end="url(#fiber-arrow)" />
    <path d="M 236 184 Q 224 184 224 172 V 136" marker-end="url(#fiber-arrow)" />
  </g>
  <g font-family="var(--vp-font-family-mono)" font-size="12" font-weight="600" text-anchor="middle" dominant-baseline="central">
    <rect x="284" y="18" width="112" height="36" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-border)" stroke-width="1.5" stroke-dasharray="4 3" />
    <text x="340" y="36" fill="var(--vp-c-text-1)">Loading</text>
    <rect x="20" y="92" width="112" height="36" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-border)" stroke-width="1.5" />
    <text x="76" y="110" fill="var(--vp-c-text-1)">Pending</text>
    <rect x="168" y="92" width="112" height="36" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-border)" stroke-width="1.5" />
    <text x="224" y="110" fill="var(--vp-c-text-1)">Failed</text>
    <rect x="400" y="92" width="112" height="36" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-border)" stroke-width="1.5" stroke-dasharray="4 3" />
    <text x="456" y="110" fill="var(--vp-c-text-1)">Updating</text>
    <rect x="548" y="92" width="112" height="36" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-border)" stroke-width="1.5" />
    <text x="604" y="110" fill="var(--vp-c-text-1)">Active</text>
    <rect x="284" y="166" width="112" height="36" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-border)" stroke-width="1.5" stroke-dasharray="4 3" />
    <text x="340" y="184" fill="var(--vp-c-text-1)">Unloading</text>
  </g>
</svg>

<div id="fiber-lifecycle-transitions">

Solid borders mark settled states (`Pending`, `Failed`, `Active`), and dashed borders mark inertial states (`Loading`, `Updating`, `Unloading`). State transitions shown in the diagram:

- `Pending` to `Loading`
- `Failed` to `Loading`
- `Failed` to `Pending`
- `Loading` to `Active`
- `Loading` to `Updating`
- `Loading` to and from `Unloading`
- `Updating` to and from `Active`
- `Active` to `Unloading`
- `Updating` to `Unloading`
- `Unloading` to `Pending`
- `Unloading` to `Failed`

</div>

### Settled and Inertial States

States divide into **settled** states (solid borders) and **inertial** states (dashed borders). Once a fiber enters an inertial state (`Loading`, `Updating`, or `Unloading`), the current phase runs to completion (bounded by `FiberOptions::apply_timeout` or `FiberOptions::dispose_timeout`, defaulting to 10 seconds) before the fiber responds to new changes.

Use `fiber.await_active().await` when you require the fiber to reach `FiberState::Active`, or `fiber.settle().await` to inspect the settled `FiberSnapshot` without turning non-active states into errors:

```rust
use std::sync::Arc;
use cordis_core::{Component, Context, CoreError, EffectOutput, FiberOptions, FiberSnapshot};

struct ServerConfig {
    port: u16,
}

async fn mount_service(ctx: &Context) -> Result<(), CoreError> {
    let comp = Component::with_config::<ServerConfig, _>(|_ctx, cfg| {
        let _port = cfg.port;
        Ok(EffectOutput::None)
    })
    .with_name("my-service");

    let fiber = ctx.use_component_with(comp, Arc::new(ServerConfig { port: 8080 }), FiberOptions::default())?;

    // Wait for Active (returns Err(CoreError::Pending / Disposed / ...) otherwise)
    fiber.await_active().await?;

    // Or inspect the settled snapshot directly
    assert_eq!(fiber.settle().await, FiberSnapshot::Active);
    Ok(())
}
```

The table below compares `fiber.await_active().await` and `fiber.settle().await` across settled states:

| State      | `fiber.await_active().await`       | `fiber.settle().await`               |
| ---------- | ---------------------------------- | ------------------------------------ |
| `Active`   | `Ok(())`                           | `FiberSnapshot::Active`              |
| `Pending`  | `Err(CoreError::Pending(missing))` | `FiberSnapshot::Pending { missing }` |
| `Failed`   | `Err(original_core_error)`         | `FiberSnapshot::Failed { reason }`   |
| `Disposed` | `Err(CoreError::Disposed)`         | `FiberSnapshot::Disposed`            |

You can also read the current state synchronously at any time with `fiber.state()` or `fiber.snapshot()`.

### Running and Ready States

- **Running**: A fiber accepts new effects (`ctx.effect`), tasks (`fiber.task`), and child components while in `Loading`, `Active`, or `Updating` and not disposed. Calling these APIs outside a running state returns `Err(CoreError::NotRunning)` or `Err(CoreError::Disposed)`. Each reload increments `fiber.generation()`; using a `Context` from an older generation returns `Err(CoreError::StaleContext { expected, actual })`.
- **Ready**: `fiber.is_ready()` returns `true` in `FiberState::Active` and `FiberState::Updating`, indicating that services provided by the fiber are visible to consumers via `Inject` and `ctx.service::<S>()`.

## Configuration Updates

A fiber's configuration can be updated dynamically through `fiber.update(Arc::new(next_config)).await`. By default, an update restarts the fiber with the new configuration, while components can opt into in-place reconciliation via `ctx.fiber().on_update(...)`.

### Triggering an Update

Call `fiber.update(Arc::new(config)).await` to submit a new configuration (`Arc<dyn Any + Send + Sync>`) to an existing fiber:

```rust
use std::sync::Arc;
use cordis_core::{CoreError, Fiber};

struct ProxyConfig {
    port: u16,
}

async fn reconfigure(fiber: &Fiber) -> Result<(), CoreError> {
    fiber.update(Arc::new(ProxyConfig { port: 9090 })).await?;
    Ok(())
}
```

If another update is submitted before an earlier pending update is accepted, the earlier request is superseded and resolves to `Err(CoreError::Custom("update superseded before it was accepted"))`. Submitting an update to a disposed fiber returns `Err(CoreError::Disposed)`.

How a fiber handles an accepted update depends on its state:

- `Active`: enters `Updating`, runs registered `on_update` hooks (if any), and falls back to a full restart unless a hook handles the update in place.
- `Pending`: stores the new configuration until required services become ready.
- `Failed`: clears the stored failure and transitions to `Loading` or `Pending` depending on service availability.
- `Loading`, `Updating`, or `Unloading`: queues the latest pending update and processes it once the current inertial phase completes.
- `Disposed`: returns `Err(CoreError::Disposed)`.

### Reconciling an Update In Place

Components that can apply configuration changes without unloading register an update hook on their fiber with `ctx.fiber().on_update(...)`. The hook receives `(next_config: Arc<dyn Any + Send + Sync>, next: AsyncNext<()>)`:

```rust
use std::sync::{Arc, RwLock};
use cordis_core::{Component, CoreError, EffectOutput};

#[derive(Clone)]
struct ProxyConfig {
    target: String,
}

fn proxy_component() -> Component {
    Component::with_config::<ProxyConfig, _>(|ctx, config| {
        let current = Arc::new(RwLock::new(config.target.clone()));
        let current_update = Arc::clone(&current);

        ctx.fiber().on_update(move |next_cfg, next| {
            let current_update = Arc::clone(&current_update);
            Box::pin(async move {
                if let Ok(typed) = next_cfg.downcast::<ProxyConfig>() {
                    if let Ok(mut guard) = current_update.write() {
                        *guard = typed.target.clone();
                    }
                    // Omitting `next().await` applies the update in place.
                    return Ok(());
                }
                // Calling `next().await` opts out and falls back to a full restart.
                next().await
            })
        })?;

        Ok(EffectOutput::None)
    })
    .with_name("server:proxy")
}
```

- **Omitting `next().await`**: applies the update in place while the fiber remains ready (`is_ready() == true`), keeping dependent components running.
- **Calling `next().await`**: passes control to the next update hook or falls back to unloading and reloading the fiber with the new configuration.

You can also trigger an explicit reload with the current configuration at any time via `fiber.restart()?`.

## Graceful Shutdown

When a fiber unloads, asynchronous work triggered by event listeners, HTTP routes, or background workers may still be in flight. `cordis-core` provides `fiber.task()`, `ctx.spawn()`, and `fiber.signal()` to coordinate draining and cancellation before reverting the fiber's effects.

### Tracked Tasks (`fiber.task`)

`fiber.task(fut)` wraps a future as a tracked task on a running fiber and returns `Result<BoxFuture<'static, T>, CoreError>`. During unloading, Cordis waits for every active task to finish (up to `FiberOptions::dispose_timeout`) before reverting the fiber's effects:

```rust
use cordis_core::{Context, CoreError, event_key};

event_key!(pub SyncEvent => "archive/sync", String);

async fn sync_archive(_url: &str) -> Result<(), CoreError> {
    Ok(())
}

fn register_sync(ctx: &Context) -> Result<(), CoreError> {
    let fiber = ctx.fiber().clone();
    ctx.on_default::<SyncEvent, _>(move |url| {
        let url = url.clone();
        if let Ok(task) = fiber.task(async move {
            let _ = sync_archive(&url).await;
        }) {
            tokio::spawn(task);
        }
        Ok(())
    })?;
    Ok(())
}
```

Caveats:

- Calling `fiber.task(...)` when the fiber is not running returns `Err(CoreError::NotRunning)` or `Err(CoreError::Disposed)`.
- A task must not await its own fiber's `dispose()` or `settle()` during unloading; otherwise unloading waits until `dispose_timeout` expires.
- For fire-and-forget background futures tied to the fiber, `ctx.spawn(Box::pin(fut))` registers the task and automatically cancels it if `dispose_timeout` expires during unload.

### Abort Signal (`fiber.signal`)

`fiber.signal()` returns an `AbortSignal` that triggers as soon as the fiber begins unloading or is disposed. A fresh `AbortSignal` is created on each reload generation.

A tracked task that ignores `fiber.signal()` runs until completion (or `dispose_timeout`). To stop work promptly during unloading, race cancellable operations against `signal.aborted()` or check `signal.is_aborted()` at checkpoints:

```rust
use cordis_core::{Context, CoreError};

async fn run_cancellable_work(ctx: &Context) -> Result<(), CoreError> {
    let signal = ctx.fiber().signal();
    let task = ctx.fiber().task(async move {
        tokio::select! {
            _ = signal.aborted() => {
                // Cooperative shutdown requested.
            }
            _ = async {
                // Perform cancellable async work here.
            } => {}
        }
    })?;

    task.await;
    Ok(())
}
```

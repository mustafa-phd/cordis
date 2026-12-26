---
description: Control component instantiations through Fiber lifecycle states, dynamic configuration updates, and graceful shutdown with Fiber::task and AbortSignal.
---

# Fiber

Every call to `ctx.use_component(...)`, `ctx.use_component_with(...)`, `ctx.plugin(...)`, or `ctx.inject(...)` returns a `Fiber`, which represents one live instantiation of a component. This page covers fiber lifecycle states, dynamic configuration updates, and graceful shutdown.

## Lifecycle

A fiber operates as a state machine with seven `FiberState` variants:

| State                   | Settled | Running                              | `is_ready()` | Meaning                                                                                         |
| ----------------------- | ------- | ------------------------------------ | ------------ | ----------------------------------------------------------------------------------------------- |
| `FiberState::Pending`   | Yes     | No                                   | No           | Waiting for required services in `Inject` to become ready.                                      |
| `FiberState::Loading`   | No      | Yes<sup>[[1]](#running-states)</sup> | No           | Executing the component body and its initialization effects.                                    |
| `FiberState::Active`    | Yes     | Yes<sup>[[1]](#running-states)</sup> | Yes          | Loaded and providing its services.                                                              |
| `FiberState::Updating`  | No      | Yes<sup>[[1]](#running-states)</sup> | Yes          | Running `on_update` hooks while continuing to provide its services.                             |
| `FiberState::Unloading` | No      | No                                   | No           | Waiting for active tasks and dependent fibers, then reverting registered effects in LIFO order. |
| `FiberState::Failed`    | Yes     | No                                   | No           | Loading, updating, or restart cleanup failed.                                                   |
| `FiberState::Disposed`  | Yes     | No                                   | No           | Permanently disposed.                                                                           |

::: footnote

1. <span id="running-states"/>A fiber is considered running in `Loading`, `Active`, or `Updating` only while `fiber.dispose()` has not been called.
:::

The diagram below illustrates the transitions between these states, followed by a text list of all transitions. `DISPOSED` is omitted: calling `fiber.dispose().await` transitions `PENDING` and `FAILED` directly to `DISPOSED`, and transitions any other state to `DISPOSED` through `UNLOADING`.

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
    <text x="340" y="36" fill="var(--vp-c-text-1)">LOADING</text>
    <rect x="20" y="92" width="112" height="36" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-border)" stroke-width="1.5" />
    <text x="76" y="110" fill="var(--vp-c-text-1)">PENDING</text>
    <rect x="168" y="92" width="112" height="36" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-border)" stroke-width="1.5" />
    <text x="224" y="110" fill="var(--vp-c-text-1)">FAILED</text>
    <rect x="400" y="92" width="112" height="36" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-border)" stroke-width="1.5" stroke-dasharray="4 3" />
    <text x="456" y="110" fill="var(--vp-c-text-1)">UPDATING</text>
    <rect x="548" y="92" width="112" height="36" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-border)" stroke-width="1.5" />
    <text x="604" y="110" fill="var(--vp-c-text-1)">ACTIVE</text>
    <rect x="284" y="166" width="112" height="36" rx="8" fill="var(--vp-c-bg-soft)" stroke="var(--vp-c-border)" stroke-width="1.5" stroke-dasharray="4 3" />
    <text x="340" y="184" fill="var(--vp-c-text-1)">UNLOADING</text>
  </g>
</svg>

<div id="fiber-lifecycle-transitions">

Solid borders mark settled states (`PENDING`, `FAILED`, `ACTIVE`), and dashed borders mark inertial states (`LOADING`, `UPDATING`, `UNLOADING`). State transitions shown in the diagram:

- `PENDING` to `LOADING`
- `FAILED` to `LOADING`
- `FAILED` to `PENDING`
- `LOADING` to `ACTIVE`
- `LOADING` to `UPDATING`
- `LOADING` to and from `UNLOADING`
- `UPDATING` to and from `ACTIVE`
- `ACTIVE` to `UNLOADING`
- `UPDATING` to `UNLOADING`
- `UNLOADING` to `PENDING`
- `UNLOADING` to `FAILED`

</div>

### Waiting for a Fiber to Settle

Use `fiber.await_active().await` when you expect the component to become active and want a `Result<(), CoreError>`, or `fiber.settle().await` when you want to inspect the settled `FiberSnapshot` directly:

```rust
use std::sync::Arc;
use cordis_core::{Component, Context, CoreError, EffectOutput, FiberOptions, FiberSnapshot};

struct ServerConfig {
  port: u16,
}

async fn mount_server(ctx: &Context) -> Result<(), CoreError> {
  let comp = Component::with_config::<ServerConfig, _>(|_ctx, cfg| {
    let _port = cfg.port;
    Ok(EffectOutput::None)
  })
  .with_name("server");

  let fiber = ctx.use_component_with(
    comp,
    Arc::new(ServerConfig { port: 8080 }),
    FiberOptions::default(),
  )?;

  // Option A: assert active (returns Err on Pending, Failed, or Disposed)
  fiber.await_active().await?;

  // Option B: inspect the settled FiberSnapshot directly
  match fiber.settle().await {
    FiberSnapshot::Active => {}
    FiberSnapshot::Pending { missing } => eprintln!("waiting on: {missing:?}"),
    FiberSnapshot::Failed { reason } => eprintln!("failed: {reason}"),
    FiberSnapshot::Disposed => eprintln!("disposed"),
    _ => {}
  }

  Ok(())
}
```

The table below compares `fiber.await_active().await` and `fiber.settle().await` across the settled states:

| Settled State          | `fiber.await_active().await`       | `fiber.settle().await`               |
| ---------------------- | ---------------------------------- | ------------------------------------ |
| `FiberState::Active`   | `Ok(())`                           | `FiberSnapshot::Active`              |
| `FiberState::Pending`  | `Err(CoreError::Pending(missing))` | `FiberSnapshot::Pending { missing }` |
| `FiberState::Failed`   | `Err(original_error)`              | `FiberSnapshot::Failed { reason }`   |
| `FiberState::Disposed` | `Err(CoreError::Disposed)`         | `FiberSnapshot::Disposed`            |

### Running and Ready States

- **Running**: A fiber accepts new effects (`ctx.effect`), tasks (`fiber.task`), and child fibers while in `Loading`, `Active`, or `Updating` and not disposed. Attempting to register an effect or task otherwise returns `Err(CoreError::NotRunning)` or `Err(CoreError::Disposed)`.
- **Ready (`fiber.is_ready()`)**: Returns `true` in `FiberState::Active` and `FiberState::Updating`, indicating that services provided by the fiber are visible to dependent fibers through `Inject` and `ctx.service::<S>()`.

## Configuration Updates

A fiber's configuration can be updated dynamically through `fiber.update(config)`. By default, an update replaces the stored configuration and restarts the fiber; components can opt into in-place reconciliation by registering an update hook with `fiber.on_update(...)`.

### Triggering an Update

Call `fiber.update(Arc::new(next_config)).await` to submit a new configuration:

```rust
use std::sync::Arc;
use cordis_core::{CoreError, Fiber};

struct ServerConfig {
  port: u16,
}

async fn reconfigure(fiber: &Fiber) -> Result<(), CoreError> {
  fiber.update(Arc::new(ServerConfig { port: 9090 })).await?;
  Ok(())
}
```

If another `fiber.update(...)` arrives before an earlier pending update is accepted by the fiber driver, the earlier update future resolves with `Err(CoreError::Custom("update superseded before it was accepted"))`. Submitting an update to a disposed fiber resolves with `Err(CoreError::Disposed)`.

How a fiber handles an accepted update depends on its state:

- `Active` with `on_update` hooks: transitions to `Updating` and runs the registered update hook cascade in place, then returns to `Active` without unloading dependent fibers.
- `Active` without `on_update` hooks (or when a hook invokes `next().await`): stores the new configuration and restarts the fiber (`Unloading` -> `Loading` -> `Active`).
- `Pending` / `Failed`: clears any previous failure, stores the new configuration, and re-evaluates dependencies (`Loading` or `Pending`).
- `Disposed`: rejects with `Err(CoreError::Disposed)`.

### Reconciling an Update In Place (`Fiber::on_update`)

Register an update hook on `ctx.fiber().on_update(...)` to handle configuration changes without restarting the fiber. The hook receives `(next_config: Arc<dyn Any + Send + Sync>, next: AsyncNext<()>)`:

- **Return `Ok(())` without calling `next().await`**: applies the update in place while the fiber remains ready (`Updating` -> `Active`), keeping dependent fibers running.
- **Call `next().await`**: delegates to the next update hook, or falls back to a full fiber restart if no inner hook handles it.

```rust
use std::sync::{Arc, RwLock};
use cordis_core::{Component, CoreError, EffectOutput};

#[derive(Clone)]
struct ProxyConfig {
  target: String,
}

fn proxy_component() -> Component {
  Component::with_config::<ProxyConfig, _>(|ctx, cfg| {
    let current = Arc::new(RwLock::new((*cfg).clone()));
    let state = Arc::clone(&current);

    ctx.fiber().on_update(move |raw_cfg, next| {
      let state = Arc::clone(&state);
      Box::pin(async move {
        if let Some(next_cfg) = raw_cfg.downcast_ref::<ProxyConfig>() {
          if let Ok(mut guard) = state.write() {
            *guard = next_cfg.clone();
          }
          // Applied in place — omit `next().await` to avoid restarting the fiber.
          Ok(())
        } else {
          // Fall back to a full restart for unrecognized config types.
          next().await
        }
      })
    })?;

    Ok(EffectOutput::None)
  })
  .with_name("proxy")
}
```

## Graceful Shutdown

When a fiber unloads, asynchronous callbacks (such as event listeners or background workers) may still be in flight. `cordis-core` provides `Fiber::task` to track in-flight work and `Fiber::signal` (`AbortSignal`) to cancel work cooperatively before reverting effects.

### Tracked Tasks (`Fiber::task`)

`fiber.task(fut)` wraps a future so the fiber increments its active task counter while the future runs. During `Unloading`, the fiber aborts `fiber.signal()` and waits for all tracked tasks to complete (bounded by `FiberOptions::dispose_timeout`, defaulting to `10s`) before unregistering services and running disposers:

```rust
use std::sync::Arc;
use cordis_core::{Context, CoreError, event_key};

event_key!(struct SyncRequested => "archive/sync", String);

fn register_sync(ctx: &Context) -> Result<(), CoreError> {
  let fiber = ctx.fiber().clone();
  ctx.on_default::<SyncRequested, _>(move |url| {
    let url = url.clone();
    let fiber_for_task = fiber.clone();
    if let Ok(tracked) = fiber.task(async move {
      let _ = (fiber_for_task, url);
      // Perform async work; fiber unload waits for this future to settle.
    }) {
      fiber.ctx().spawn(tracked);
    }
    Ok(())
  })?;
  Ok(())
}
```

Caveats:

- Calling `fiber.task(...)` when the fiber is not running returns `Err(CoreError::NotRunning)` (or `Err(CoreError::Disposed)`).
- A task must not await its own fiber's disposal or cleanup; doing so will hit `FiberOptions::dispose_timeout`.

### Cooperative Cancellation (`Fiber::signal`)

`fiber.signal()` returns an `AbortSignal` that aborts as soon as the fiber starts unloading or is disposed. A fresh signal is created lazily for each `Loading` generation.

Use `signal.is_aborted()` at checkpoints, register a callback via `signal.on_abort(...)` / `signal.on_abort_scoped(...)`, or race work against `signal.aborted()`:

```rust
use cordis_core::{CoreError, Fiber};

async fn cancellable_work(fiber: &Fiber) -> Result<(), CoreError> {
  let signal = fiber.signal();
  let task = fiber.task(async move {
    tokio::select! {
      _ = signal.aborted() => {
        // Fiber is unloading — exit promptly.
      }
      _ = do_work() => {}
    }
  })?;
  task.await;
  Ok(())
}

async fn do_work() {}
```

## See Also

- [Effects](../essentials/effects.md) — registering synchronous and asynchronous effects with `Context::effect`.
- [Fiber Reference](../../reference/cordis/fiber.md) — full API tables for `Fiber`, `FiberState`, `FiberSnapshot`, `FiberOptions`, and `AbortSignal`.

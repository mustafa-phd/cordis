---
description: API reference for typed EventKey dispatch, EventOptions priority ordering, cascades, mutable pipelines, streams, and tracing in cordis-core.
---

# Events

`cordis-core` provides a typed, fiber-scoped event bus directly on `Context`. Every subscription is registered as an effect on the calling fiber and is automatically cleaned up when that fiber unloads.

## Defining Typed Events (`EventKey` & `event_key!`)

```rust
pub trait EventKey: 'static {
  const NAME: &'static str;
  type Mode: EventMode;
  type Payload: Send + Sync + 'static;
  type Output: Send + Sync + 'static;
}
```

Use the `event_key!` macro to declare zero-sized typed event keys:

```rust
use cordis_core::{AsyncCascadeMode, AsyncMode, MutAsyncMode, MutSyncMode, SyncMode, event_key};

// Sync event with unit payload & output
event_key!(pub ReadyEvent => "app:ready");

// Sync event with typed payload (Mode defaults to SyncMode, Output defaults to ())
event_key!(pub UserJoined => "user:joined", String);

// Async event with payload & Option<R> bail output
event_key!(pub ResolveUser => "user:resolve", AsyncMode, u64, Option<String>);

// Async cascade (middleware chain) event
event_key!(pub HandleCommand => "command:handle", AsyncCascadeMode, String, String);

// Mutable sync / async pipeline events
event_key!(pub TransformRequest => "http:transform", MutSyncMode, Vec<String>);
event_key!(pub TransformRequestAsync => "http:transform-async", MutAsyncMode, Vec<String>);
```

### Built-in Event Modes (`EventMode`)

| Mode               | Subscription Methods                                                                 | Dispatch Methods                                                                                                              |
| ------------------ | ------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------- |
| `SyncMode`         | `on` / `on_default`, `once` / `once_default`                                         | `emit`, `emit_with`, `bail`, `wait_for`, `wait_for_when`, `stream`                                                            |
| `AsyncMode`        | `on_async` / `on_async_default`, `once_async` / `once_async_default`                 | `emit_async`, `emit_async_with`, `emit_async_parallel`, `bail_async`, `wait_for_async`, `wait_for_async_when`, `stream_async` |
| `AsyncCascadeMode` | `on_cascade_async` / `on_cascade_async_default`                                      | `cascade_async`                                                                                                               |
| `MutSyncMode`      | `on_mut` / `on_mut_default`, `once_mut` / `once_mut_default`                         | `emit_mut`, `emit_mut_with`                                                                                                   |
| `MutAsyncMode`     | `on_mut_async` / `on_mut_async_default`, `once_mut_async` / `once_mut_async_default` | `emit_mut_async`, `emit_mut_async_with`                                                                                       |

## `EventOptions` & Priority Ordering

```rust
#[derive(Debug, Clone, Default)]
pub struct EventOptions {
  pub prepend: bool,
  pub global: bool,
  pub priority: i32,
  pub label: Option<Arc<str>>,
  pub max_calls: Option<usize>,
  pub signal: Option<AbortSignal>,
}
```

::: warning Numeric Priority Ordering (Lower Number First)
`EventOptions::priority` (`i32`, default `0`) is ordered **lower-number-first** (ascending): a listener with `priority = -10` runs **before** `priority = 0`, which runs **before** `priority = 10` — the **opposite** of Symfony's higher-number-first convention. Within the same priority bucket, `prepend: true` inserts at the front and `prepend: false` appends to the back; when exact and wildcard listeners share the same priority, exact listeners run first.
:::

Builder helpers on `EventOptions`:

- `EventOptions::prepend()` / `.with_prepend(bool)`
- `EventOptions::global()` / `.with_global(bool)` — ignores `Context::with_child_scope()` filtering
- `EventOptions::priority(i32)` / `.with_priority(i32)`
- `EventOptions::max_calls(usize)` / `.with_max_calls(usize)` (aliases: `times` / `with_times`)
- `EventOptions::signal(AbortSignal)` / `.with_signal(AbortSignal)` — automatically disposes the listener when the signal aborts
- `.with_label(impl Into<Arc<str>>)`

## Subscription Methods on `Context`

Every subscription method has a `*_default` convenience variant that uses `EventOptions::default()`.

| Method                                                                        | Description                                                                                                                                         |
| ----------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `on` / `once`                                                                 | Registers a sync listener `Fn(&E::Payload) -> Result<E::Output, CoreError>` for `SyncMode`.                                                         |
| `on_async` / `once_async`                                                     | Registers an async listener `Fn(Arc<E::Payload>) -> Fut` for `AsyncMode`.                                                                           |
| `on_cascade_async`                                                            | Registers a middleware listener `Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<...>` for `AsyncCascadeMode`.                               |
| `on_mut` / `once_mut`                                                         | Registers a mutable sync listener `Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError>` for `MutSyncMode`.                              |
| `on_mut_async` / `once_mut_async`                                             | Registers a mutable async listener `Fn(E::Payload, EventControl) -> Fut` returning `Result<(E::Payload, EventControl), CoreError>`.                 |
| `on_any` / `once_any` / `on_pattern` / `once_pattern`                         | Registers sync wildcard listeners receiving `&WildcardEvent<'_>` (`*` single segment, `**` multi-segment).                                          |
| `on_any_async` / `once_any_async` / `on_pattern_async` / `once_pattern_async` | Registers async wildcard listeners receiving `AsyncWildcardEvent`.                                                                                  |
| `on_error`                                                                    | Subscribes to `ErrorEvent` (`FiberErrorReport { fiber, error }`).                                                                                   |
| `subscribe`                                                                   | Registers a batch of listeners via `EventSubscriber::subscribe(self, reg: &mut EventSubscriptions<'_>)`, returning a single composite `Disposable`. |

## Dispatch Methods on `Context`

| Method                       | Signature                                                                                                                                                 | Description                                                                                                                                                 |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `emit`                       | `pub fn emit<E: EventKey<Mode = SyncMode>>(&self, payload: &E::Payload) -> Result<(), AggregateError>`                                                    | Dispatches synchronously to all matching listeners, collecting any errors into `AggregateError`.                                                            |
| `emit_with`                  | `pub fn emit_with<E: EventKey<Mode = SyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError>`                          | Lazily builds the payload only if at least one matching listener exists.                                                                                    |
| `emit_async`                 | `pub async fn emit_async<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>) -> Result<(), AggregateError>`                                   | Dispatches sequentially to all matching async listeners, collecting errors into `AggregateError`.                                                           |
| `emit_async_with`            | `pub async fn emit_async_with<E: EventKey<Mode = AsyncMode>>(&self, make_payload: impl FnOnce() -> E::Payload) -> Result<(), AggregateError>`             | Lazy-payload variant of `emit_async`.                                                                                                                       |
| `emit_async_parallel`        | `pub async fn emit_async_parallel<E: EventKey<Mode = AsyncMode>>(&self, payload: Arc<E::Payload>, concurrency: usize) -> Result<(), AggregateError>`      | Dispatches async listeners concurrently up to `concurrency`.                                                                                                |
| `emit_mut`                   | `pub fn emit_mut<E: EventKey<Mode = MutSyncMode>>(&self, payload: &mut E::Payload) -> Result<bool, AggregateError>`                                       | Runs mutable sync listeners in order until `EventControl::stop_propagation()` is called; returns whether propagation stopped.                               |
| `emit_mut_async`             | `pub async fn emit_mut_async<E: EventKey<Mode = MutAsyncMode>>(&self, payload: E::Payload) -> Result<(E::Payload, bool), CoreError>`                      | Runs mutable async listeners in order, threading `(payload, EventControl)` through each listener.                                                           |
| `bail`                       | `pub fn bail<E: EventKey<Mode = SyncMode, Output = Option<R>>, R>(&self, payload: &E::Payload) -> Result<Option<R>, CoreError>`                           | Runs sync listeners in priority order and returns the first `Ok(Some(value))` or first `Err`.                                                               |
| `bail_async`                 | `pub async fn bail_async<E: EventKey<Mode = AsyncMode, Output = Option<R>>, R>(&self, payload: Arc<E::Payload>) -> Result<Option<R>, CoreError>`          | Async counterpart to `bail`.                                                                                                                                |
| `cascade_async`              | `pub async fn cascade_async<E: EventKey<Mode = AsyncCascadeMode>, F>(&self, payload: Arc<E::Payload>, inner: F) -> Result<E::Output, CoreError>`          | Wraps `inner` in all registered middleware layers; each layer invokes `next().await` to continue the chain.                                                 |
| `wait_for` / `wait_for_when` | `pub fn wait_for<E: EventKey<Mode = SyncMode>>(&self, o: EventOptions, signal: Option<AbortSignal>) -> BoxFuture<'static, Result<E::Payload, CoreError>>` | Resolves on the next matching sync event (or predicate match), cancellable via `AbortSignal`. Async counterparts: `wait_for_async` / `wait_for_async_when`. |

## Streams, Introspection & Tracing

- **Streams (`Context`)**: `ctx.stream::<E>(options)` / `stream_default`, `stream_async` / `stream_async_default`, `stream_any`, `stream_pattern` return an `EventStream<T>` (implementing `futures_util::Stream`) configured with `EventStreamOptions { capacity, overflow: OverflowPolicy, event: EventOptions }` where `OverflowPolicy` is `DropNewest` (default), `DropOldest`, or `BlockAsync`.
- **Scoped Introspection (`Context`)**: `Context` inspection and cleanup methods filter to the calling context's active event scope: `has_hooks` / `has_hooks_in_scope`, `has_hooks_of` / `has_hooks_in_scope_of`, `listener_count` / `listener_count_in_scope`, `listener_count_of` / `listener_count_in_scope_of`, `event_names` / `event_names_in_scope`, `listeners` / `listeners_in_scope`, `listeners_of` / `listeners_in_scope_of`, `all_listeners` / `all_listeners_in_scope` (returning `Vec<ListenerInfo>`), and `remove_all_listeners` / `remove_all_listeners_in_scope`, `remove_all_listeners_of` / `remove_all_listeners_in_scope_of`. Additional read-only helpers on `Context`: `has_any_hooks`, `listener_priority` / `listener_priority_of`, `is_event_tracing_enabled`, `event_trace_limit`, `max_listeners`, and `has_event_listener_observer`.
- **Scoped Tracing (`Context`)**: `ctx.trace_events() -> EventTraceSession` and `ctx.event_trace_report() -> EventTraceReport` record and read `DispatchReport` entries (`called: Vec<ListenerTrace>`, `skipped: Vec<SkippedListener>`, `stopped_by`, `total_duration`) scoped to `ctx`. One-shot traced helpers: `emit_traced`, `emit_mut_traced`, `emit_async_traced`, `emit_mut_async_traced`.

### Unscoped Introspection & Global Controls (`RootHandle`)

Because `RootHandle` implements `Deref<Target = Context>`, root holders can call both `Context` methods and the privileged `RootHandle` methods below. Calling the introspection or removal methods directly on a `RootHandle` operates across all scopes rather than filtering to a child scope.

| Method                                    | Signature                                                                                            | Description                                                                                                 |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `RootHandle::has_hooks`                   | `pub fn has_hooks(&self, name: &str) -> bool`                                                        | Checks whether any live listener exists for `name` across all scopes (typed: `has_hooks_of::<E>`).          |
| `RootHandle::listener_count`              | `pub fn listener_count(&self, name: &str) -> usize`                                                  | Counts all live listeners for `name` across all scopes (typed: `listener_count_of::<E>`).                   |
| `RootHandle::event_names`                 | `pub fn event_names(&self) -> Vec<String>`                                                           | Lists all event names with live listeners across all scopes.                                                |
| `RootHandle::listeners`                   | `pub fn listeners(&self, name: &str) -> Vec<ListenerInfo>`                                           | Returns `ListenerInfo` for all listeners on `name` across all scopes (typed: `listeners_of::<E>`).          |
| `RootHandle::all_listeners`               | `pub fn all_listeners(&self) -> Vec<ListenerInfo>`                                                   | Returns `ListenerInfo` for every live listener across all scopes.                                           |
| `RootHandle::remove_all_listeners`        | `pub fn remove_all_listeners(&self, name: Option<&str>) -> usize`                                    | Removes matching listeners across all scopes (typed: `remove_all_listeners_of::<E>`).                       |
| `RootHandle::set_event_tracing`           | `pub fn set_event_tracing(&self, enabled: bool)`                                                     | Enables or disables global event dispatch tracing on the runtime event bus.                                 |
| `RootHandle::set_event_trace_limit`       | `pub fn set_event_trace_limit(&self, limit: usize)`                                                  | Sets the maximum number of retained trace dispatches and trims existing entries to `limit`.                 |
| `RootHandle::clear_event_trace`           | `pub fn clear_event_trace(&self)`                                                                    | Clears the global event trace buffer (or advances the manual start sequence when sessions exist).           |
| `RootHandle::set_max_listeners`           | `pub fn set_max_listeners(&self, max: usize)`                                                        | Sets the global per-event listener warning threshold (`0` disables warnings).                               |
| `RootHandle::set_max_listeners_hook`      | `pub fn set_max_listeners_hook<F: Fn(&MaxListenersWarning) + Send + Sync + 'static>(&self, hook: F)` | Installs a global callback invoked when `max_listeners` is exceeded (`clear_max_listeners_hook` clears it). |
| `RootHandle::set_event_listener_observer` | `pub fn set_event_listener_observer<O: EventListenerObserver>(&self, observer: O)`                   | Installs a global listener lifecycle observer (`clear_event_listener_observer` clears it).                  |

## Example

```rust
use std::sync::Arc;
use cordis_core::{AsyncCascadeMode, Context, CoreError, EventOptions, event_key};

event_key!(Lookup => "cache:lookup", cordis_core::SyncMode, String, Option<String>);
event_key!(RequestPipe => "http:pipe", AsyncCascadeMode, String, String);

async fn events_example() -> Result<(), CoreError> {
  let ctx = Context::new();

  // Lower numeric priority runs first (-10 before 0).
  ctx.on::<Lookup, _>(|key| Ok((key == "fast").then(|| "hit".into())), EventOptions::priority(-10))?;
  ctx.on::<Lookup, _>(|_key| Ok(Some("fallback".into())), EventOptions::priority(0))?;

  assert_eq!(ctx.bail::<Lookup, _>(&"fast".into())?, Some("hit".into()));

  // Async cascade middleware chain.
  ctx.on_cascade_async_default::<RequestPipe, _>(|path, next| {
    Box::pin(async move {
      let inner = next().await?;
      Ok(format!("[{path}] {inner}"))
    })
  })?;

  let out = ctx
    .cascade_async::<RequestPipe, _>(Arc::new("/health".into()), || Box::pin(async { Ok("ok".into()) }))
    .await?;
  assert_eq!(out, "[/health] ok");
  Ok(())
}
```

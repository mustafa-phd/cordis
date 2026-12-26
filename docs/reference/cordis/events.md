# Events

`cordis-core` provides a typed, fiber-scoped event bus directly on [`Context`](./context.md). Every listener returns a [`Disposable`](./fiber.md#effectoutput-disposerfn-and-disposable) that unregisters automatically when the owning fiber unloads.

## Defining Events (`EventKey` & `event_key!`)

Events are typed via the `EventKey` trait and declared with the `event_key!` macro:

```rust
use cordis_core::{AsyncCascadeMode, AsyncMode, MutSyncMode, SyncMode, event_key};

// Sync event with () payload (default mode: SyncMode, output: ())
event_key!(pub ReadyEvent => "app/ready");

// Sync event with a typed payload
event_key!(pub MessageEvent => "chat/message", String);

// Async event
event_key!(pub SyncCompleted => "sync/completed", AsyncMode, String);

// Mutable sync event (listeners receive `&mut Payload, &mut EventControl`)
event_key!(pub BeforeSave => "db/before-save", MutSyncMode, String);

// Async cascade middleware event (listeners receive `Arc<Payload>, AsyncNext<Output>`)
event_key!(pub HttpPipeline => "http/pipeline", AsyncCascadeMode, String, String);

// Bail event (Output = Option<R>)
event_key!(pub ResolveUser => "auth/resolve", SyncMode, String, Option<u64>);
```

Supported event modes (`EventMode`): `SyncMode`, `AsyncMode`, `AsyncCascadeMode`, `MutSyncMode`, and `MutAsyncMode`.

## Subscribing to Events

Every subscription method has a `_default` shorthand (using `EventOptions::default()`) and an options variant accepting [`EventOptions`](#eventoptions):

| Mode / Kind        | Methods on `Context`                                                                                                                                                                       | Listener Signature                                                                                    |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------- |
| `SyncMode`         | `on` / `on_default`, `once` / `once_default`                                                                                                                                               | `Fn(&E::Payload) -> Result<E::Output, CoreError>`                                                     |
| `AsyncMode`        | `on_async` / `on_async_default`, `once_async` / `once_async_default`                                                                                                                       | `Fn(Arc<E::Payload>) -> Fut` (`Result<E::Output, CoreError>`)                                         |
| `AsyncCascadeMode` | `on_cascade_async` / `on_cascade_async_default`                                                                                                                                            | `Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> BoxFuture<'static, Result<E::Output, CoreError>>`       |
| `MutSyncMode`      | `on_mut` / `on_mut_default`, `once_mut` / `once_mut_default`                                                                                                                               | `Fn(&mut E::Payload, &mut EventControl) -> Result<(), CoreError>`                                     |
| `MutAsyncMode`     | `on_mut_async` / `on_mut_async_default`, `once_mut_async` / `once_mut_async_default`                                                                                                       | `Fn(E::Payload, EventControl) -> Fut` (`Result<(E::Payload, EventControl), CoreError>`)               |
| Sync wildcard      | `on_any` / `on_any_default`, `once_any` / `once_any_default`, `on_pattern` / `on_pattern_default`, `once_pattern` / `once_pattern_default`                                                 | `Fn(&WildcardEvent<'_>) -> Result<(), CoreError>`                                                     |
| Async wildcard     | `on_any_async` / `on_any_async_default`, `once_any_async` / `once_any_async_default`, `on_pattern_async` / `on_pattern_async_default`, `once_pattern_async` / `once_pattern_async_default` | `Fn(AsyncWildcardEvent) -> Fut` (`Result<(), CoreError>`)                                             |
| Fiber errors       | `on_error`                                                                                                                                                                                 | `Fn(&FiberErrorReport) -> Result<(), CoreError>`                                                      |
| Grouped            | `subscribe(subscriber: impl EventSubscriber)`                                                                                                                                              | Registers multiple listeners via `&mut EventSubscriptions<'_>`, returning one composite `Disposable`. |

Wildcard patterns use `.`, `/`, or `:` as a consistent delimiter, with `*` matching one segment and `**` matching zero or more segments.

## Dispatching Events

| Method                                                                  | Mode                                            | Description                                                                                                                                          |
| ----------------------------------------------------------------------- | ----------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `emit` / `emit_with`                                                    | `SyncMode`                                      | Runs all matching listeners; collects errors into `Result<(), AggregateError>`. `emit_with` lazily constructs the payload only when listeners exist. |
| `emit_mut` / `emit_mut_with`                                            | `MutSyncMode`                                   | Runs listeners sequentially with `&mut Payload` and `&mut EventControl`; returns `Result<bool, AggregateError>` (`true` if propagation was stopped). |
| `emit_async` / `emit_async_with`                                        | `AsyncMode`                                     | Awaits all matching async listeners sequentially.                                                                                                    |
| `emit_async_parallel`                                                   | `AsyncMode`                                     | Runs async listeners concurrently up to `concurrency`.                                                                                               |
| `emit_mut_async` / `emit_mut_async_with`                                | `MutAsyncMode`                                  | Threads owned `Payload` and `EventControl` through async listeners sequentially.                                                                     |
| `bail` / `bail_async`                                                   | `SyncMode` / `AsyncMode` (`Output = Option<R>`) | Stops at the first listener returning `Ok(Some(value))` and returns `Ok(Some(value))`.                                                               |
| `cascade_async`                                                         | `AsyncCascadeMode`                              | Executes middleware listeners around a terminal `FnOnce() -> BoxFuture<'static, Result<E::Output, CoreError>>`.                                      |
| `wait_for` / `wait_for_when` / `wait_for_async` / `wait_for_async_when` | `SyncMode` / `AsyncMode`                        | Returns a future resolving on the next matching event (with optional predicate and `AbortSignal`).                                                   |
| `report_error`                                                          | `ErrorEvent`                                    | Emits a `FiberErrorReport { fiber, error }` on `ErrorEvent` (`"error"`).                                                                             |

## Event Streams

Convert event subscriptions into `futures_util::Stream` instances with bounded backpressure:

- `ctx.stream::<E>(options)` / `ctx.stream_default::<E>()` -> `Result<EventStream<E::Payload>, CoreError>`
- `ctx.stream_async::<E>(options)` / `ctx.stream_async_default::<E>()` -> `Result<EventStream<Arc<E::Payload>>, CoreError>`
- `ctx.stream_any(options)` / `ctx.stream_any_default()` / `ctx.stream_pattern(pat, options)` / `ctx.stream_pattern_default(pat)` -> `Result<EventStream<AsyncWildcardEvent>, CoreError>`

Configure streams with `EventStreamOptions` (`with_capacity`, `with_overflow(OverflowPolicy::DropNewest | DropOldest | BlockAsync)`, `with_event_options`, `with_label`) and inspect `EventStream::dropped_count()` or call `EventStream::close()`.

## `EventOptions`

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

Builders: `EventOptions::prepend()`, `EventOptions::global()`, `EventOptions::priority(i32)`, `EventOptions::max_calls(usize)` (alias `times`), `EventOptions::signal(AbortSignal)`, plus `.with_prepend`, `.with_global`, `.with_priority`, `.with_label`, `.with_max_calls` / `.with_times`, `.with_signal`.

## Introspection & Tracing

- Queries: `has_any_hooks`, `has_hooks`, `has_hooks_in_scope`, `has_hooks_of::<E>`, `has_hooks_in_scope_of::<E>`, `listener_count`, `listener_count_of::<E>`, `listener_priority`, `listener_priority_of::<E>`, `event_names`, `listeners`, `listeners_in_scope`, `listeners_of::<E>`, `listeners_in_scope_of::<E>`, `all_listeners`, `all_listeners_in_scope` (returning `ListenerInfo`).
- Tracing: `trace_events() -> EventTraceSession` (`report()`, `clear()`, `finish()`), `set_event_tracing(bool)`, `is_event_tracing_enabled()`, `set_event_trace_limit(usize)`, `event_trace_limit()`, `event_trace_report() -> EventTraceReport`, `clear_event_trace()`, and per-dispatch `emit_traced`, `emit_mut_traced`, `emit_async_traced`, `emit_mut_async_traced` returning `DispatchReport`.

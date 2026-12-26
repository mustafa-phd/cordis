---
sidebarTitle: Cordis
---

# `cordis-core`

The `cordis-core` crate provides the native Rust core runtime for Cordis (`#![forbid(unsafe_code)]`), including contexts, fibers, components, services, typed events, and cooperative cancellation.

Most commonly used types and macros are re-exported from both the crate root (`cordis_core::*`) and `cordis_core::prelude::*`:

```rust
use cordis_core::prelude::*;
```

## Core Modules & Pages

- [Context](./context.md) — `Context` derivation, metadata, realm isolation, service interception, scopes, and effect registration.
- [Fiber](./fiber.md) — `Fiber`, `FiberState`, `FiberSnapshot`, `FiberOptions`, `EffectOutput`, `Disposable`, `AbortController`, `AbortSignal`, and `CoreError`.
- [Component](./component.md) — `Component`, `Plugin`, `Inject`, `RealmId`, component mounting, and live hot replacement.
- [Service](./service.md) — `Service`, `impl_service!`, `CallableService`, `Scoped<T>`, `ServiceEvent`, and service registration/resolution.
- [Events](./events.md) — `EventKey`, `event_key!`, typed sync/async/mutable/cascade dispatch, wildcards, `EventStream`, and tracing.

## Companion Crates

- [Timer (`cordis-timer`)](../other/timer.md) — Fiber-scoped Tokio timers (`TimerService`, `std:timer`) and bitmask cron scheduling (`CronSchedule`).

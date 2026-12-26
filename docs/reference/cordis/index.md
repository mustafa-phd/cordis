---
sidebarTitle: cordis-core
description: API reference for cordis-core — Context, Fiber, Component, Service, and typed Events.
---

# `cordis-core`

The `cordis-core` crate provides the native Rust runtime for Cordis (`#![forbid(unsafe_code)]`, Tokio + `futures-util`, WASM-compatible core types). Import commonly used types from `cordis_core::*` or `cordis_core::prelude::*`.

- [Context](./context.md) — scoped environment handle for effects, isolation, interception, services, components, and events.
- [Fiber](./fiber.md) — live component instantiation, lifecycle state machine, dynamic updates, effects, tasks, and `AbortSignal`.
- [Component](./component.md) — `Component` builders, the `Plugin` trait, `Inject` dependency specs, and component replacement.
- [Service](./service.md) — the `Service` and `CallableService` traits, `Scoped<T>`, `RealmId`, and service registration/resolution.
- [Events](./events.md) — typed `EventKey` dispatch, priority ordering, cascades, mutable pipelines, streams, and tracing.

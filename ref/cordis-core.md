# `cordis-core` — Line-by-Line Crate Reference & Bloat Audit

> Complete line-by-line reference documentation for `crates/cordis-core/` (62 files: 43 `src/` files, 1 bench, 16 `tests/suite/` files, plus `Cargo.toml` and `README.md`).

## Submodule Reference Index

| Document                                                                     | Covered Files                                                                                   | Focus                                                                                      |
| ---------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| [`ref/cordis-core/utils.md`](./cordis-core/utils.md)                         | `src/utils/{mod,abort,chain,collections,error,lru}.rs`                                          | Macros, hashing, `FastMap`/`SingleOrMap`, arena `ChainStore`, `LruCache`, `Abort`, err     |
| [`ref/cordis-core/core-runtime.md`](./cordis-core/core-runtime.md)           | `src/{context,component,reflect,inspect}.rs`                                                    | `Context` (incl. ambient scope), `RootHandle`, `Component`, `Plugin`, `Inject`, `RealmId`  |
| [`ref/cordis-core/fiber.md`](./cordis-core/fiber.md)                         | `src/fiber/{mod,state,disposable,lifecycle,attachments,dispose,updates,driver}.rs`              | 7-state `Fiber` FSM, `Disposable` (`WeakDispose`), mount/update/restart/replace/dispose    |
| [`ref/cordis-core/service.md`](./cordis-core/service.md)                     | `src/service/{mod,binding,bucket,alias,decorator,facade,init,keyed,multi,overrides,registry,resolve,tls}.rs` | Sharded `ServiceRegistry`, lazy/async/transient/scoped (`ScopeStore`), overrides, TLS      |
| [`ref/cordis-core/events-core.md`](./cordis-core/events-core.md)             | `src/events/{mod,types,wildcard,store,bus,trace}.rs`                                            | `EventKey`, `EventOptions`, segment wildcard trie, 64-shard `EventBus`, priority, tracing  |
| [`ref/cordis-core/events-dispatch.md`](./cordis-core/events-dispatch.md)     | `src/events/{sync_dispatch,async_dispatch,bail,cascade,context_api}.rs`                         | Wait-free fast slices, sync/async/mut/bail (`bail_with`)/collect/cascade, `Context` API    |
| [`ref/cordis-core/tests-and-benches.md`](./cordis-core/tests-and-benches.md) | `benches/wait_free_service_lookup.rs`, `tests/suite/*.rs` (16 files)                            | Standalone microbenchmark binary + 15 integration test modules + `common.rs`               |

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### 1.1 Complete File Tree (62 Files)

```text
crates/cordis-core/
├── Cargo.toml                            #    29 lines — crate manifest, workspace deps, wasm cfg, bench target
├── README.md                             #    44 lines — overview, highlights, Plugin quick start, test cmd
├── benches/
│   └── wait_free_service_lookup.rs       #   824 lines — standalone (harness=false) perf benchmark (includes bail/collect benches)
├── src/
│   ├── lib.rs                            #    36 lines — #![forbid(unsafe_code)], module tree, pub re-exports, prelude
│   ├── context.rs                        # Context (1-word Arc handle), RootHandle (admin cap), isolation, narrow subsystem facades
│   ├── component.rs                      # Component builder, Plugin trait, EffectOutput, apply/config wrappers
│   ├── reflect.rs                        # RealmId, Inject dependency declaration & metadata (incl. Inject::filter_keys)
│   ├── inspect.rs                        # ContainerSnapshot, FiberInfo, ServiceInfo, DependencyEdge DTOs
│   ├── utils/                            # zero-unsafe low-level primitives & collections
│   │   ├── mod.rs                        # impl_service!, event_key!, CachePadded, lock::*, poll_async_with, now_epoch_ms
│   │   ├── abort.rs                      # AbortController, AbortSignal, AbortSubscription, any(), timeout()
│   │   ├── chain.rs                      # ChainStore generational arena intrusive doubly-linked list
│   │   ├── collections.rs                # FastHasher, FastMap, FastSet, SingleOrMap (promote_to_map), SmallBuf
│   │   ├── error.rs                      # CoreError, AggregateError
│   │   └── lru.rs                        # LruCache<K, V> fixed-capacity O(1) arena LRU
│   ├── fiber/                            # lifecycle FSM, task tracking, resource disposal
│   │   ├── mod.rs                        # submodule wiring & pub(crate) exports
│   │   ├── state.rs                      # Fiber, FiberInner, FiberData, FiberState (7 states), FiberSnapshot, admission cache
│   │   ├── disposable.rs                 # Disposable, WeakDispose/WeakEffectRef, DisposerFn, EffectEntry, RuntimeTracker, async disposal
│   │   ├── lifecycle.rs                  # core Fiber lifecycle transitions, derived-root attach, running-gen guards
│   │   ├── attachments.rs                # provider/dependency/watcher/child-fiber attachment helpers (split from lifecycle.rs)
│   │   ├── dispose.rs                    # sync/async disposal cascade, two-phase terminal cleanup (split from lifecycle.rs)
│   │   ├── updates.rs                    # update/restart/replace_runtime & on_update cascade wiring (split from lifecycle.rs)
│   │   └── driver.rs                     # step_eval, mount/apply/timeout driver, attach_mount, OneShotWakerFuture, dependency readiness
│   ├── service/                          # typed/named DI registry, factories, aliases & decorators
│   │   ├── mod.rs                        # Service, CallableService, Scoped<T> (unboxed ScopedRepr), ServiceEvent, ServiceChangePayload
│   │   ├── binding.rs                    # ServiceBinding, BindingChain, SlotData, SlotEntry, TypedEntry (split from registry.rs)
│   │   ├── bucket.rs                     # RealmSlot (One/Many), ServiceSlot, SlotData
│   │   ├── alias.rs                      # 8-hop alias chain resolution, cycle detection, mirror propagation
│   │   ├── decorator.rs                  # typed/named/alias decorators, priority recomposition, rollback
│   │   ├── facade.rs                     # Context service registration/query public facade methods (split from registry.rs)
│   │   ├── init.rs                       # Lazy/AsyncLazy/Scoped/AsyncScoped single-flight, ScopeStore::drain_lifecycle pop_front rollback safety
│   │   ├── keyed.rs                      # keyed service locator helpers
│   │   ├── multi.rs                      # provide_multi* multi-binding service collections
│   │   ├── overrides.rs                  # sharded subtree service overrides & ancestor check fallback (split from registry.rs)
│   │   ├── registry.rs                   # 128-shard ServiceRegistryInner core state & snapshot_services
│   │   ├── resolve.rs                    # wait-free TLS service lookup, admission checks, intercept, finalize_bound_dep
│   │   └── tls.rs                        # SvcTlsCache (32 sets x 2 ways), 16-shard lease tables, drop-epoch sweeps (split from registry.rs)
│   └── events/                           # typed/wildcard pub-sub, bail, collect, cascade & tracing
│       ├── mod.rs                        # submodule wiring & pub(crate) exports
│       ├── types.rs                      # EventKey, EventMode, EventOptions, EventTlsState, ListenerInfo, EventSubscriptions, unit_output
│       ├── wildcard.rs                   # segment wildcard trie (* / **), DoS caps, merge & negative cache
│       ├── store.rs                      # 64-shard EventShard/EventStore, TopicBuckets (ascending i32 priority: lower runs first), FastSlice, SnapLeaseTable
│       ├── bus.rs                        # EventBus registration, disposal, meta-event ErrorEvent routing, remove_all_listeners, max_listeners guard
│       ├── trace.rs                      # EventTraceSession, EventTraceReport, DispatchReport, EventListenerObserver
│       ├── sync_dispatch.rs              # emit_sync, emit_mut_sync, emit_collect_sync, output_fast, recursion depth guard, traced variants
│       ├── async_dispatch.rs             # emit_async, emit_async_parallel, emit_mut_async, serial/parallel_collect, drain_futs_until
│       ├── bail.rs                       # sync & async short-circuiting bail + traced bail
│       ├── cascade.rs                    # onion-style async middleware cascade, CalledFlags (>64 heap), double-next guard
│       └── context_api.rs                # Context & RootHandle public event registration, wait_for*, bail_with, dispatch & introspection API
└── tests/
    └── suite/                            # single consolidated #![forbid(unsafe_code)] integration test crate (16 files)
        ├── main.rs                       # test binary root
        ├── common.rs                     # shared test helpers (CountingObserver, DropCounter, noop_comp)
        ├── dx.rs                         # Plugin, Component config, Inject & spawn DX tests
        ├── primitives.rs                 # Abort, Disposable, lock, CoreError, CachePadded tests
        ├── decorators.rs                 # decorator priority, rollback, lazy/async/scoped/alias tests
        ├── differential_wildcard.rs      # seeded differential oracle for wildcard dispatch
        ├── eventbus_perf_and_inject.rs   # EventBus fast-path, inject scoping & performance tests
        ├── fixes_and_context.rs          # Send/Sync cycle, ambient Context, bail_with, meta-event ErrorEvent tests
        ├── introspection_and_perf.rs     # container snapshot, wildcard merge, FastShard churn tests
        ├── lifecycle_scopes_tests.rs     # ScopeStore, tagged scopes & transient child scope tests
        ├── regressions.rs                # regression tests (derived-root, fast-slice, size_of::<Context>, ScopeStore)
        ├── security.rs                   # security-boundary & capability-isolation tests
        ├── lifecycle.rs                  # fiber lifecycle, timeout, deep-tree & cancellation tests
        ├── core_insights.rs              # TLS poisoning, observer fast-path, multi-binding, lease, ScopeStore rollback tests
        ├── services.rs                   # service registry, factory, alias & cycle tests
        └── events.rs                     # event bus, wildcard, priority, bail, cascade, collect & TLS stress tests
```

### 1.2 Internal Architecture & Dataflow

```text
                       ┌──────────────────────────────────────┐
                       │   RootHandle (admin cap) / Context   │  (1-word Arc<ContextInner>)
                       │  src/context.rs + events/context_api │
                       └──────┬──────────┬───────────┬────────┘
                              │          │           │
         mounts / lifecycle   │          │ DI lookup │ pub-sub / bail / cascade
                              ▼          ▼           ▼
                     ┌────────────┐ ┌──────────┐ ┌────────────┐
                     │   Fiber    │ │ Service  │ │  EventBus  │
                     │ src/fiber/ │ │ Registry │ │ src/events │
                     │ 7-state FSM│ │ 128-shard│ │  64-shard  │
                     │ + Dispos.  │ │ + TLS    │ │ + Trie/TLS │
                     └─────┬──────┘ └────┬─────┘ └─────┬──────┘
                           │             │             │
                           │ readiness / │ ServiceEvent│ ErrorEvent /
                           │ admission   │ & aliases   │ trace / observer
                           └──────┬──────┴──────┬──────┘
                                  ▼             ▼
                        ┌─────────────────────────────┐
                        │  reflect (Inject, RealmId)  │
                        │  component (Component/Plugin│
                        │  inspect (ContainerSnapshot)│
                        │  utils (FastMap, Abort, Err)│
                        └─────────────────────────────┘
```

- **`Context` & `RootHandle`**: Every user interaction enters through `Context` (a single pointer-sized `Arc<ContextInner>`) or `RootHandle` (holding the root `Context` plus root-only admin capability for `replace`/`try_replace`, global event mutators, observers, tracing, and full `ContainerSnapshot` inspection).
- **`Fiber` ↔ `ServiceRegistry`**: `Fiber` owns a component's lifecycle (`Pending` → `Loading` → `Active` → `Updating` / `Unloading` → `Disposed` / `Failed`), its `Inject` admission requirements, and its `Disposable` tree. Providing/removing services or aliases notifies `Fiber` readiness (`step_eval`) and emits `ServiceEvent`s on the `EventBus`.
- **`ServiceRegistry` & `EventBus` TLS fast paths**: Both subsystems maintain thread-local caches (`SERVICE_TLS` and `EVENT_TLS`) backed by `Weak` leases and atomic epoch/generation counters so steady-state reads and emits are wait-free and never pin disposed `Context`s or closures on parked worker threads.

### 1.3 Cross-Crate Communication (Workspace Consumers)

`cordis-core` sits at the bottom of the workspace dependency graph (zero sibling-crate dependencies) and is imported by all 8 higher-level crates:

| Consumer Crate        | Primary `cordis-core` APIs Used                                                                                   |
| --------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `cordis-logger`       | `Context`, `Service` (`impl_service!`), `Plugin`, `EventKey`, `EventListenerObserver`, `Fiber` lifecycle tracing  |
| `cordis-timer`        | `Context`, `Service`, `Disposable`, `AbortSignal`, `Fiber` disposal hooks, `EventKey` lifecycle events, `FastMap` |
| `cordis-fs`           | `Context`, `Service` + `resolve_intercept` (virtual FS interception), `Scoped<T>`, `CoreError`, `Disposable`      |
| `cordis-http`         | `Context`, `Service`, `AbortSignal`, `CoreError`, `Disposable`, `FastMap`                                         |
| `cordis-server`       | `Context`, `RootHandle`, `Service`, `EventKey` (`AsyncCascadeMode` middleware / error hooks), `CoreError`         |
| `cordis-template`     | `Context`, `Service`, `Disposable`, `LruCache` / `FastMap`, `CoreError`                                           |
| `cordis-package-wasm` | `Context`, `RootHandle`, `Component`, `Fiber`, `Inject`, `Service`, `EventKey`, `CoreError`, `AbortController`    |
| `cordis-cli`          | `RootHandle`, `Context`, `Component`, `Plugin`, `Fiber` hot-reload (`replace`/`try_replace`), `ContainerSnapshot` |

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `Cargo.toml` (29 lines)

- **Lines 1–8 (`[package]`)**: Declares `cordis-core` inheriting `version`, `edition`, `rust-version`, `license`, and `repository` from workspace root.
- **Lines 10–17 (`[dependencies]` & wasm target split)**:
  - `arc-swap`: Lock-free atomic `Arc` swaps used by snapshot leases and registry/bus pointers.
  - `futures-util`: `BoxFuture`, `FuturesUnordered`, and `StreamExt` for async dispatch and cascade middleware.
  - `serde`: Serialization for introspection and trace DTOs (`ContainerSnapshot`, `ListenerInfo`, `DispatchReport`, `SkipReason`, etc.).
  - `tokio` (`rt`, `sync`, `time`): Core async runtime primitives, `Notify`, `oneshot`, `time::sleep`/`timeout`; `rt-multi-thread` is gated behind `cfg(not(target_family = "wasm"))` (lines 16–17) so `cordis-core` compiles cleanly on `wasm32-unknown-unknown`.
- **Lines 19–21 (`[dev-dependencies]`)**: `postcard` (verifying compact binary serde round-trips of all DTOs) and `tokio` (`macros`, `test-util` for paused-clock timeout tests).
- **Lines 23–26 (`[[bench]]`)**: Registers `wait_free_service_lookup` with `harness = false` and `test = false` so it runs as a standalone timing binary without Criterion or `cargo test` execution.
- **Lines 28–29 (`[lints]`)**: Inherits workspace lint configuration.

### 2.2 `README.md` (44 lines)

- **Lines 1–10**: Positions `cordis-core` as the native Rust port of `packages/core` (`#![forbid(unsafe_code)]`, native + `wasm32-unknown-unknown`), summarizing how explicit `Scoped<T>` handles and immutable `Arc`-linked `Context` chains replace JavaScript `Proxy`/prototype chains.
- **Lines 12–38**: Minimal runnable `Plugin` + `impl_service!` quick-start example (`Greeter` service + `GreeterPlugin`).
- **Lines 40–44**: Standard verification command (`cargo test --locked -p cordis-core --all-targets`).

### 2.3 `src/lib.rs` (36 lines)

- **Line 1**: `#![forbid(unsafe_code)]` — compile-time guarantee that zero `unsafe` blocks exist anywhere in `cordis-core`.
- **Lines 4–12**: Module declarations. `#[macro_use] mod utils;` comes first so `impl_service!` and `event_key!` macros are available crate-wide (and exported at crate root via `#[macro_export]`). All 8 internal modules (`utils`, `component`, `context`, `events`, `fiber`, `inspect`, `reflect`, `service`) are private to keep the public surface curated.
- **Lines 14–26**: Curated flat re-exports of every public type, trait, and helper module (`lock`, `now_epoch_ms`, `BoxFuture`, etc.) at the crate root.
- **Lines 28–36 (`pub mod prelude`)**: Re-exports all 55+ commonly used traits, structs, enums, and both declarative macros (`event_key`, `impl_service`) for single-line `use cordis_core::prelude::*;` ergonomics.

---

## Part 3 — Consolidated Exaggerated / Redundant Code Findings

Most findings from the initial audit have been resolved on `main`:

- **Resolved**: Deleted duplicate `PaddedLease<T>` in favor of `CachePadded<T>`, removed duplicated `tests/suite/bench_r2.rs` (unique benches merged into `benches/wait_free_service_lookup.rs`), extracted `drain_futs_until`, `FiberData::attach_mount`, `spawn_tracked`, `get_or_init_lease`, `finalize_bound_dep`, `poll_async_with`, `SingleOrMap::promote_to_map`, `unit_output` in `events/types.rs`, and `tests/suite/common.rs`, unboxed `ScopedRepr`, and introduced narrow subsystem facades on `ContextInner`.

| #   | Priority | Location                | Summary & Recommendation                                                                                                                                                                         |
| --- | -------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1   | Low      | `tests/suite/events.rs` | **Large monolithic event test file (10,539 lines)**: Still combines wave-era event bus, wildcard, bail, cascade, and TLS tests in a single file; could be split by feature area for readability. |

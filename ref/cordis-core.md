# `cordis-core` — Line-by-Line Crate Reference & Bloat Audit

> Complete line-by-line reference documentation for `crates/cordis-core/` (50 files, 35,227 lines total — 12,980 lines in `src/`, 698 lines in `benches/`, 21,476 lines in `tests/suite/`, plus `Cargo.toml` and `README.md`).

## Submodule Reference Index

| Document                                                                     | Covered Files                                                             | Lines  | Focus                                                                                  |
| ---------------------------------------------------------------------------- | ------------------------------------------------------------------------- | ------ | -------------------------------------------------------------------------------------- |
| [`ref/cordis-core/utils.md`](./cordis-core/utils.md)                         | `src/utils/{mod,abort,chain,collections,error,lru}.rs`                    | 1,324  | Macros, hashing, `FastMap`/`SingleOrMap`, arena `ChainStore`, `LruCache`, `Abort`, err |
| [`ref/cordis-core/core-runtime.md`](./cordis-core/core-runtime.md)           | `src/{context,component,reflect,inspect}.rs`                              | 1,077  | `Context`, `RootHandle`, `Component`, `Plugin`, `Inject`, `RealmId`, introspection     |
| [`ref/cordis-core/fiber.md`](./cordis-core/fiber.md)                         | `src/fiber/{mod,state,disposable,lifecycle,driver}.rs`                    | 2,384  | 7-state `Fiber` FSM, `Disposable`, mount/update/restart/replace/dispose driver         |
| [`ref/cordis-core/service.md`](./cordis-core/service.md)                     | `src/service/{mod,bucket,alias,decorator,init,multi,registry,resolve}.rs` | 2,825  | Sharded `ServiceRegistry`, lazy/async/transient/scoped, aliases, decorators, TLS       |
| [`ref/cordis-core/events-core.md`](./cordis-core/events-core.md)             | `src/events/{mod,types,wildcard,store,bus,trace}.rs`                      | 2,909  | `EventKey`, `EventOptions`, segment wildcard trie, 32-shard store, `EventBus`, trace   |
| [`ref/cordis-core/events-dispatch.md`](./cordis-core/events-dispatch.md)     | `src/events/{sync_dispatch,async_dispatch,bail,cascade,context_api}.rs`   | 2,428  | Wait-free fast slices, sync/async/mut/bail/collect/cascade dispatchers, `Context` API  |
| [`ref/cordis-core/tests-and-benches.md`](./cordis-core/tests-and-benches.md) | `benches/wait_free_service_lookup.rs`, `tests/suite/*.rs` (12 files)      | 22,174 | Standalone 33-scenario microbenchmark binary + 11 integration test modules             |

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### 1.1 Complete File Tree (50 Files, 35,227 Lines)

```text
crates/cordis-core/
├── Cargo.toml                            #    29 lines — crate manifest, workspace deps, wasm cfg, bench target
├── README.md                             #    44 lines — overview, highlights, Plugin quick start, test cmd
├── benches/
│   └── wait_free_service_lookup.rs       #   698 lines — standalone (harness=false) 33-scenario perf benchmark
├── src/
│   ├── lib.rs                            #    36 lines — #![forbid(unsafe_code)], module tree, pub re-exports, prelude
│   ├── context.rs                        #   294 lines — Context (1-word Arc handle), RootHandle (admin cap), isolation
│   ├── component.rs                      #   491 lines — Component builder, Plugin trait, EffectOutput, apply/config wrappers
│   ├── reflect.rs                        #   200 lines — RealmId, Inject dependency declaration & metadata
│   ├── inspect.rs                        #    92 lines — ContainerSnapshot, FiberInfo, ServiceInfo, DependencyEdge DTOs
│   ├── utils/                            # 1,324 lines — zero-unsafe low-level primitives & collections
│   │   ├── mod.rs                        #   179 lines — impl_service!, event_key!, CachePadded, lock::*, poll_async_*, now_epoch_ms
│   │   ├── abort.rs                      #   315 lines — AbortController, AbortSignal, AbortSubscription, any(), timeout()
│   │   ├── chain.rs                      #   165 lines — ChainStore generational arena intrusive doubly-linked list
│   │   ├── collections.rs                #   434 lines — FastHasher, FastMap, FastSet, SingleOrMap, SmallBuf
│   │   ├── error.rs                      #   108 lines — CoreError, AggregateError
│   │   └── lru.rs                        #   123 lines — LruCache<K, V> fixed-capacity O(1) arena LRU
│   ├── fiber/                            # 2,384 lines — lifecycle FSM, task tracking, resource disposal
│   │   ├── mod.rs                        #     9 lines — submodule wiring & pub(crate) exports
│   │   ├── state.rs                      #   590 lines — Fiber, FiberInner, FiberData, FiberState (7 states), FiberSnapshot, admission cache
│   │   ├── disposable.rs                 #   458 lines — Disposable, DisposerFn, EffectEntry, RuntimeTracker, async disposal
│   │   ├── lifecycle.rs                  #   710 lines — use_component*, update, restart, replace, try_replace, dispose cascade
│   │   └── driver.rs                     #   617 lines — step_eval, mount/apply/timeout driver, OneShotWakerFuture, dependency readiness
│   ├── service/                          # 2,825 lines — typed/named DI registry, factories, aliases & decorators
│   │   ├── mod.rs                        #   190 lines — Service, CallableService, Scoped<T>, ServiceEvent, ServiceChangePayload
│   │   ├── bucket.rs                     #    63 lines — RealmSlot (One/Many), ServiceSlot, SlotData
│   │   ├── alias.rs                      #   299 lines — 8-hop alias chain resolution, cycle detection, mirror propagation
│   │   ├── decorator.rs                  #   303 lines — typed/named/alias decorators, priority recomposition, rollback
│   │   ├── init.rs                       #   411 lines — Lazy/AsyncLazy/Scoped/AsyncScoped single-flight & cycle coordinator
│   │   ├── multi.rs                      #   162 lines — provide_multi* multi-binding service collections
│   │   ├── registry.rs                   #   783 lines — 64-shard ServiceRegistry, TypedEntry, 16-shard lease tables, provide/set
│   │   └── resolve.rs                    #   613 lines — wait-free TLS service lookup, admission checks, intercept, bound-dep fallback
│   └── events/                           # 5,337 lines — typed/wildcard pub-sub, bail, collect, cascade & tracing
│       ├── mod.rs                        #   116 lines — submodule wiring & pub(crate) exports
│       ├── types.rs                      #   690 lines — EventKey, EventMode, EventOptions, EventTlsState, ListenerInfo, EventSubscriptions
│       ├── wildcard.rs                   #   590 lines — segment wildcard trie (* / **), DoS caps, merge & negative cache
│       ├── store.rs                      #   948 lines — 32-shard EventStore, TopicBuckets, FastSlice::{One,Two,Many}, SnapLeaseTable
│       ├── bus.rs                        #   322 lines — EventBus registration, disposal, remove_all_listeners, max_listeners guard
│       ├── trace.rs                      #   243 lines — EventTraceSession, EventTraceReport, DispatchReport, EventListenerObserver
│       ├── sync_dispatch.rs              #   752 lines — emit_sync, emit_mut_sync, emit_collect_sync, recursion depth guard, traced variants
│       ├── async_dispatch.rs             #   688 lines — emit_async, emit_async_parallel, emit_mut_async, serial/parallel_collect, drive_fast_fut
│       ├── bail.rs                       #   244 lines — sync & async short-circuiting bail + traced bail
│       ├── cascade.rs                    #   383 lines — onion-style async middleware cascade, CalledFlags (>64 heap), double-next guard
│       └── context_api.rs                #   361 lines — Context & RootHandle public event registration, wait_for*, dispatch & introspection API
└── tests/
    └── suite/                            # 21,476 lines — single consolidated #![forbid(unsafe_code)] integration test crate
        ├── main.rs                       #     13 lines — test binary root
        ├── dx.rs                         #    224 lines — Plugin, Component config, Inject & spawn DX tests
        ├── primitives.rs                 #    378 lines — Abort, Disposable, lock, CoreError, CachePadded tests
        ├── introspection_and_perf.rs     #    451 lines — container snapshot, wildcard merge, FastShard churn tests
        ├── decorators.rs                 #    546 lines — decorator priority, rollback, lazy/async/scoped/alias tests
        ├── core_insights.rs              #    597 lines — TLS poisoning, observer fast-path, multi-binding, lease tests
        ├── bench_r2.rs                   #    755 lines — 3 #[ignore] release-mode timing harnesses
        ├── regressions.rs                #    960 lines — 12 regression tests (derived-root, fast-slice, size_of::<Context>)
        ├── security.rs                   #  1,758 lines — 13 security-boundary & capability-isolation tests
        ├── lifecycle.rs                  #  1,817 lines — 27 fiber lifecycle, timeout, deep-tree & cancellation tests
        ├── services.rs                   #  4,012 lines — 33 service registry, factory, alias & cycle tests
        └── events.rs                     #  9,963 lines — 100+ event bus, wildcard, bail, cascade, collect & TLS stress tests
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
                     │ 7-state FSM│ │ 64-shard │ │  32-shard  │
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

The table below rolls up all concrete bloat, duplication, and over-engineering findings identified during the line-by-line audit across all 7 submodule documents.

| #   | Priority | Location                                                                                                                                                | Summary & Recommendation                                                                                                                                                                                                                                                                      |
| --- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | High     | `src/context.rs:26–27`, `src/service/*.rs`, `src/events/{store,bus}.rs`                                                                                 | **Duplicate 64-byte alignment wrapper `PaddedLease<T>`**: Exact duplicate of `crate::utils::CachePadded<T>` (already imported in `context.rs:7`). Delete `PaddedLease<T>` and use `CachePadded<T>` uniformly.                                                                                 |
| 2   | High     | `tests/suite/bench_r2.rs:1–755` vs `benches/wait_free_service_lookup.rs:1–698`                                                                          | **Heavy benchmark duplication**: `bench_r2.rs` duplicates ~12 core microbenchmarks from `wait_free_service_lookup.rs` and re-implements timing helpers alongside `tests/common_bench.rs`. Merge unique `bail`/`collect` benches into `benches/` and remove `bench_r2.rs` from `tests/suite/`. |
| 3   | Medium   | `src/events/cascade.rs:197–227`                                                                                                                         | **Hand-unrolled 3-layer cascade fast path**: 30-line specialization duplicating `FastSlice::Two` and `FastCascadeState` liveness/downcast/terminal logic. Benchmark vs `FastCascadeState` or unify via a small helper.                                                                        |
| 4   | Medium   | `src/events/async_dispatch.rs:376–383,397–404,453–460,492–499`                                                                                          | **4x duplicated `FuturesUnordered` drain loops**: `poll_fast_async_par` and `poll_fast_collect` each duplicate backpressure and final drain loops. Extract `drain_futs_until(cx, fu, min_len, on_item)`.                                                                                      |
| 5   | Medium   | `src/fiber/driver.rs:145–151,185–191,235–248`                                                                                                           | **Triplicated `mount_attach` block**: `commit_apply_result` (`Ok`/`Err`) and `finish_mount` (`Async`) repeat identical disposed-check/attach logic. Extract `FiberData::attach_mount(...)`.                                                                                                   |
| 6   | Medium   | `src/fiber/disposable.rs:375–386` vs `399–410`; `145–149` vs `166–170`                                                                                  | **Duplicated Tokio spawn + `RuntimeTracker` bridge & owner-detach block**: Extract `spawn_tracked(...)` and `detach_from_inner(...)`.                                                                                                                                                         |
| 7   | Medium   | `src/service/registry.rs:321–347`; `src/service/resolve.rs:548–559,600–611`                                                                             | **Duplicated 16-shard `OnceLock` lease-table init & bound-dep finalization**: Extract generic `get_or_init_lease` and shared `finalize_bound_dep` helpers.                                                                                                                                    |
| 8   | Medium   | `src/utils/mod.rs:94–126`; `src/utils/collections.rs:271–279,323–331`                                                                                   | **Duplicated `poll_async_unit`/`poll_async_box_err` scaffold & `SingleOrMap` promotion**: Factor `poll_async_with` and `SingleOrMap::promote_to_map`.                                                                                                                                         |
| 9   | Medium   | `tests/suite/{core_insights,security,events,services,lifecycle}.rs`                                                                                     | **Duplicated test helpers & monolithic `events.rs` (9,963 lines)**: `CountingObserver`/`CountObs` (5x), `DropCounter` (2x), `noop_comp` (2x); overlapping wave-era tests in `events.rs`. Extract `tests/suite/common.rs` and split `events.rs` into focused submodules.                       |
| 10  | Low      | `src/context.rs:262–265`                                                                                                                                | **Repeated `drop_root_admin()` & atomic `NEXT_ISOLATE_VER` bump per entry in `isolate_named_batch`**: Factor `push_isolate_entry` so both run once per batch.                                                                                                                                 |
| 11  | Low      | `src/events/sync_dispatch.rs:641,740` & `async_dispatch.rs:85–87`                                                                                       | **Duplicated `Box::new(())` downcast (`unit_output`)**: Move `unit_output<O>()` to `src/events/types.rs` as `pub(super)`.                                                                                                                                                                     |
| 12  | Low      | `src/events/types.rs:58,105–120,666`                                                                                                                    | **Hardcoded golden-ratio hash constant, duplicated `sweep_dropped` loops, asymmetric `merge_options`**: Reuse `utils::HASH_GOLDEN_RATIO`, factor `sweep_slot_array`, and document/tighten `EventOptions` struct-literal override semantics.                                                   |
| 13  | Low      | `src/service/mod.rs:177–182`, `alias.rs:215–219`, `registry.rs:770`                                                                                     | **Minor service redundancies**: Simplify `Scoped::extend` to `Scoped::from_direct`, replace `out_inters` copy loop with `std::mem::replace`, and use `Cow::Borrowed` in `resolve_provider_fiber_id`.                                                                                          |
| 14  | Low      | `src/component.rs:185–194`, `src/context.rs:292`, `src/fiber/state.rs:529–542`, `src/utils/abort.rs:71–77,87–96`, `src/events/store.rs:260–263,294–297` | **Small cleanups**: Deduplicate `Component::with_provide`, replace 3-tuple trick in `with_intercepts`, merge 2 loops in `Fiber::inspect_info`, remove redundant `drop()` calls & unify `AbortInner` constructors, simplify `TopicBuckets` double-match `std::mem::take`.                      |

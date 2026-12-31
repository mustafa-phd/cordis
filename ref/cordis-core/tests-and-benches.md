# `cordis-core` — Tests & Benchmarks Reference

> Covers `crates/cordis-core/benches/wait_free_service_lookup.rs` and all 12 files under `crates/cordis-core/tests/suite/` (22,174 lines total).

## Part 1 — Directory, File & Branch Hierarchy + Communication

```text
crates/cordis-core/
├── benches/
│   └── wait_free_service_lookup.rs   # 698 lines — standalone (harness = false) microbenchmark binary (33 scenarios)
└── tests/
    └── suite/
        ├── main.rs                   # 13 lines  — #![forbid(unsafe_code)] integration test crate root
        ├── dx.rs                     # 224 lines — Plugin trait, Component::with_config*, Inject shorthand, spawn ergonomics
        ├── primitives.rs             # 378 lines — AbortController/AbortSignal, Disposable, lock::*, now_epoch_ms, CoreError, CachePadded
        ├── introspection_and_perf.rs # 451 lines — wildcard+exact merge, derived-root TLS, FastShard churn, RootHandle container snapshot
        ├── decorators.rs             # 546 lines — service decorators (typed/named/lazy/async/transient/scoped/alias, rollback, churn)
        ├── core_insights.rs          # 597 lines — EventBus TLS poisoning, observer/tracing fast-path parity, multi-binding, lease non-pinning
        ├── bench_r2.rs               # 755 lines — 3 #[ignore] release-mode timing harnesses (imports ../../../../tests/common_bench.rs)
        ├── regressions.rs            # 960 lines — 12 regression tests (derived-root disposal, fast-slice, 8-hop alias, size_of::<Context>)
        ├── security.rs               # 1758 lines — 13 security-boundary & capability-isolation tests (RootHandle vs child, ancestry filtering)
        ├── lifecycle.rs              # 1817 lines — 27 fiber lifecycle, restart/replace, timeout, deep-tree & cancellation tests
        ├── services.rs               # 4012 lines — 33 service registry, sharding, lazy/transient/scoped/async-factory, alias & cycle tests
        └── events.rs                 # 9963 lines — 100+ event bus, wildcard trie, bail, cascade, collect, tracing, observer & TLS stress tests
```

### Internal & Cross-Crate Communication

- **Public-API-only black-box verification**: `tests/suite/main.rs` compiles as a separate integration-test binary against `cordis_core`'s public API (`#![forbid(unsafe_code)]`). It exercises `cordis_core::prelude::*`, `RootHandle`, `Context`, `Component`, `Plugin`, `Inject`, `Service`, `EventKey`, `AbortController`, `Disposable`, `CachePadded`, `lock::*`, and `now_epoch_ms`, plus dev-dependencies `tokio` (`macros`, `test-util`) and `postcard` (verifying `serde` round-trips for all introspection/trace DTOs).
- **Workspace benchmark helper coupling**: `tests/suite/bench_r2.rs` uses `#[path = "../../../../tests/common_bench.rs"] mod common_bench;` to share `median_ns` with sibling crates' `tests/perf_bench.rs` harnesses, whereas `benches/wait_free_service_lookup.rs` is completely self-contained and invoked via `cargo bench -p cordis-core --bench wait_free_service_lookup`.
- **Sibling crate alignment**: Patterns verified here—especially `RootHandle` capability isolation (`security.rs`), `Service::check` / `resolve_intercept` (`services.rs`), `EventListenerObserver` (`events.rs`, `core_insights.rs`), and `Fiber` async disposal (`lifecycle.rs`)—form the runtime contract relied on by `cordis-fs`, `cordis-http`, `cordis-logger`, `cordis-server`, `cordis-template`, `cordis-timer`, `cordis-package-wasm`, and `cordis-cli`.

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `benches/wait_free_service_lookup.rs` (698 lines)

- **Dependencies**: `std::hint::black_box`, `std::sync::{Arc, Barrier}`, `std::time::Instant`, `cordis_core::{AsyncCascadeMode, AsyncMode, Component, Context, EffectOutput, EventOptions, Inject, MutAsyncMode, MutSyncMode, SyncMode}` + `impl_service!` / `event_key!`.
- **Local helpers**:
  - `bench_single_thread(label, iters, f)` / `bench_multi_thread(label, threads, iters, f)`: Runs warmup + timed loop, printing ns/op (and total ops/s across threads).
  - `Service` & `EventKey` fixtures: `BenchSvc`, `BenchNamed`, `InterceptSvc`, `BenchEv`, `BenchMutEv`, `BenchAsyncEv`, `BenchMutAsyncEv`, `BenchCascadeEv`.
- **33 benchmark scenarios in `main()`**:
  - **Service lookups (1T & 8T, owned `service::<T>()` and borrowed `with_service::<T, _>()`)**: Root lookup, depth-64 isolated child lookup, depth-32 child lookup, isolated child lookup, alternating 2/4/8 child contexts (testing TLS slot replacement vs hit rates), decorated service lookup, and concurrent read+write contention.
  - **Sync & mut event dispatch**: 1T/8T `emit`, 50-listener `emit`, 4T `emit` under 1000-topic registration/disposal churn, `emit_mut` (fast slice).
  - **Async & cascade dispatch (Tokio `current_thread` runtime)**: `emit_mut_async` (clean & post-wildcard), `emit_async`, `cascade_async` (3 layers).
  - **Wildcard, registration & lifecycle throughput**: 1,000-pattern wildcard refresh churn, 10,000 listener register+dispose cycles, `resolve_intercept` miss vs hit with 64 unrelated services, 1,024-service bulk provide/set/dispose lifecycle, and 500-fiber mount/dispose lifecycle.
- **Rationale**: Non-Criterion (`harness = false`) standalone binary avoids Criterion compilation overhead and allows deterministic multi-threaded barrier-synchronized timing of wait-free TLS fast paths.

### 2.2 `tests/suite/main.rs` (13 lines)

- Enforces `#![forbid(unsafe_code)]` across the entire integration test suite and declares all 11 sibling modules (`bench_r2`, `core_insights`, `decorators`, `dx`, `events`, `introspection_and_perf`, `lifecycle`, `primitives`, `regressions`, `security`, `services`). Consolidating into one integration test binary dramatically reduces link time vs 11 separate Cargo test binaries.

### 2.3 `tests/suite/dx.rs` (224 lines)

- **3 tests**:
  1. `plugin_trait_config_and_inject_ergonomics`: Verifies `Plugin` trait (`NAME`, `Config`, `provide`, `inject`, `apply`), `Context::plugin` / `plugin_with` / `plugin_with_options`, `Component::with_config` / `with_config_async`, `Inject::require_meta` / `optional`, single-name `inject("svc")` shorthand, and `EventOptions::global()` / `prepend()`.
  2. `context_spawn_tracks_fiber_lifecycle`: Verifies `Context::spawn` cancels/tracks tasks on fiber disposal and propagates errors.
  3. `component_builder_and_prelude_exports`: Smoke-tests ergonomic builder chains and `cordis_core::prelude::*` re-exports.

### 2.4 `tests/suite/primitives.rs` (378 lines)

- **8 tests**:
  - `AbortController` / `AbortSignal`: Scoped callback cleanup, pre-aborted signals, Tokio paused-clock `timeout()`, `AbortSignal::any()` deduplication/first-reason precedence/multithreaded races/nested cleanup, and non-Tokio thread fallback for `timeout()`.
  - `Disposable`: Sync and async disposal, child disposables, panic catching and error aggregation.
  - `lock::*`: Poison recovery for `read`, `write`, and `lock`.
  - `now_epoch_ms`, `AggregateError` / `CoreError` formatting/conversions, and `CachePadded` alignment (`>= 64` bytes) and `Deref`/`DerefMut`.

### 2.5 `tests/suite/introspection_and_perf.rs` (451 lines)

- **6 tests**:
  1. Wildcard + exact merged priority ordering, panic isolation, `once`, and 8-thread concurrent dispatch.
  2. Derived-root TLS invalidation and depth-64 8-thread concurrent service lookup.
  3. 70-topic `FastShard` churn verifying `SingleOrMap` / bucket transitions and zero dropped listeners.
  4. `Plugin::IS_ASYNC`, `Component::with_static_name`, and concurrent `try_replace`.
  5. Provider double-dispose lazy `Notify` race (ensuring waiters never hang).
  6. `RootHandle::container_snapshot`, `services()`, `fibers()`, `edges()`, `postcard` serialization round-trip, and concurrent snapshot reads.

### 2.6 `tests/suite/decorators.rs` (546 lines)

- **8 tests**:
  - Multi-fiber typed and named decoration priority ordering and clean disposal recomposition.
  - Pre-provider decorator attachment (`decorate` before `provide`) and `set_service` recomposition.
  - Non-deadlocking cross-service resolution inside a decorator closure.
  - Decoration of lazy, async-lazy, transient, scoped, and async-scoped providers.
  - `ServiceEvent` notifications and `ServiceDecoratorInfo` introspection metadata.
  - Realm isolation and `Service::resolve_intercept` preservation through decorators.
  - Error, panic, type-mismatch, and disposed-fiber rollback (never publishing stale wrappers).
  - 4-thread concurrent decorator churn verifying TLS invalidation, plus chained sync + async alias decorators.

### 2.7 `tests/suite/core_insights.rs` (597 lines)

- **9 targeted regression/invariant tests** (each tied to a discovered core runtime insight):
  1. `EventBus` TLS concurrent `on()` never poisoning stale snapshots.
  2. Tracing and `EventListenerObserver` (`CountingObserver`) never bypassed on fast-path misses across all 5 dispatch modes.
  3. Zero-listener `bail` / `bail_async` recording orphaned events in ambient trace sessions.
  4. Combined service TLS denying lookup when an admitting ancestor is disposed or becomes `Pending`.
  5. Multi-binding services (`provide_multi*`, priority ordering, `Service::check()`, realm isolation, fiber auto-disposal).
  6. Service leases never pinning disposed child contexts (`LeaseDropProbe`).
  7. Alternating 2/4/8 child service lease lookups + 4-thread concurrent disposal stress.
  8. `EventBus` TLS never aliasing sync vs async wildcard epochs (`WILD_EP_SYNC_TAG`).

### 2.8 `tests/suite/bench_r2.rs` (755 lines)

- Imports `../../../../tests/common_bench.rs` (`median_ns`) and defines local `median_ms` and `bench_med_p99`.
- **3 `#[ignore]` release benchmark harnesses**:
  1. `bench_r2_comprehensive`: Measures sync emit (1/50 listeners, 4T churn), `emit_mut`, `emit_mut_async`, `emit_async`, `cascade_async`, `with_service` (root, child, depth-64 isolated), bulk service lifecycle, and fiber mount/dispose.
  2. `bench_wildcard_and_disposal`: Measures wildcard registration/matching/refresh churn and bulk listener disposal.
  3. `bench_bail_and_collect`: Measures `bail`, `bail_async`, `emit_collect`, `serial_collect`, and `parallel_collect` hot paths.

### 2.9 `tests/suite/regressions.rs` (960 lines)

- **12 regression tests**:
  - Derived-root resource disposal, unattached derived-root expiry & lifecycle rejection after root dispose/restart, ephemeral derived-root non-leaking & sibling isolation.
  - 1/2/50-listener sync & mut-sync fast paths (mid-dispatch disposal + panic recovery).
  - 8-thread sharded service lookup + immediate drop + `Send + Sync` bounds.
  - 8-hop alias chain re-evaluation.
  - Wildcard concurrent warmup & 0-pattern churn.
  - `cascade_async` 1/2/3 layers + double-`next()` rejection + mid-dispose + scope filtering.
  - Disposed derived-root rejecting service lookups on both TLS hit and miss; child component under derived-root enforcing `Inject` admission.
  - Concurrent `try_replace` / `provide` / `dispose` / cycle-detection deadlock freedom.
  - Compile/runtime layout invariant `size_of::<Context>() == size_of::<Arc<()>>()`.
  - Ancestor admission TLS cache invalidation (required, optional, and `try_replace`).

### 2.10 `tests/suite/security.rs` (1758 lines)

- **13 security-boundary tests**:
  - `RootHandle` admin capabilities vs child `Context` non-escalation.
  - `get_service` / `get_named` admission enforcement, realm isolation, and inactive/disposed fiber denial.
  - Read-only `Context::service_provider` vs `RootHandle::service_provider`.
  - Strictly scoped event & wildcard inspection/removal vs `RootHandle` global bus mutators.
  - Child denial of `replace` / `try_replace` and `EventOptions::global()`.
  - Scoped `has_any_hooks`, `ErrorEvent` / `FiberErrorReport` ancestor-only isolation & read-only accessors.
  - Wave35a event-bus escape vectors (custom error output, `remove_all_listeners`, `event_trace_report`).
  - Derived-root losing admin capabilities while retaining root-fiber admission.
  - `ScopedSlot` binding provider context, isolation, and cycle error name.
  - Wave39a `*_traced` report ancestry filtering across all 8 traced methods + `fiber_context` restrictions.
  - Wave43a derived-root isolation & `FiberErrorReport::resolve_intercept` never invoking `Service::resolve_intercept` overrides.
  - Non-admin root-fiber `HookEntry` denied `FiberErrorReport`, and caller-fiber introspection isolation across all 6 introspection methods.

### 2.11 `tests/suite/lifecycle.rs` (1817 lines)

- **27 lifecycle tests** (helper `noop_comp()` at line 25):
  - `update`, `restart`, `replace`, `try_replace` (including same-ID, chained, unmounted/disposed component redirection, empty-runtime pruning, and alias pruning).
  - Cycle detection & realm isolation, parent-child cascade disposal & `report_error`.
  - Paused-clock `apply_timeout` (unified) & `dispose_timeout`, plus `Duration::MAX` deadline overflow safety.
  - `Fiber::task`, 16-way concurrent mount/dispose, typed config & erased `Any` updates, unique `Component::id`.
  - Sync-mount error/panic cancelling spawned tasks & unregistering services (inside and outside Tokio runtime); async mount outside Tokio failing cleanly.
  - Dispose-during-sync-apply deadlock freedom, 70-level deep fiber tree ordered disposal, 1,500-fiber high-fanout FIFO/interleaved disposal.
  - Cancellation-safe `dispose()`, self-disposing task, deferred child disposal (inside/outside Tokio & caller-dropped), concurrent `Disposable::dispose()` waiting & timeout enforcement.
  - TLS teardown safety on thread exit, `spawn` rejecting `Pending`/`Unloading`/`Failed` states, sync dispose deferring dependency detachment until `on_dispose` & deferred async children finish, derived-root `restart()` advancing generation before async cleanup, `OneShotWakerFuture` first-poll waker preservation, and `on_update` pre-restart/post-restart/restart-failure/root-fiber error reporting semantics.

### 2.12 `tests/suite/services.rs` (4012 lines)

- **33 comprehensive service-registry tests** (helpers `noop_comp()` at line 29, `DropCounter` at line 431):
  - Core provide/lookup/scoped/callable/intercept, realm isolation & contenders, persistent 64-deep context sharding & `Inject` builder, reactive `inject` waiting & restart, `set_named`.
  - Scale & concurrency: 1,024-service bulk lifecycle + 4R/2W concurrent lookups, `Fiber` admission cache inline-to-map & 512 eviction, depth-64 isolated lookups & 64 contenders & striped invalidation, concurrent admission seqlock stress, cross-thread `CyclicSvc` immediate drop, 24-vs-25-byte `pack_short_name` boundary, `fast_adm_slot` concurrent epoch invalidation, 200-service named shard transitions, `RealmSlot` One/Many transitions, `HAS_CHECK` gating, intercept zero-default-alloc on miss.
  - Lazy, transient, scoped & async factories: Lazy typed/named deferral, promotion, 8T single-flight, reentrant/mutual/cross-thread 2- and 3-node cycles, fallible/panicking retry, `set_*` replacement, deferred materialization during snapshot/`step_eval`, panic waking waiters; transient services; scoped services (descendant sharing, sibling/nested isolation, deterministic drop, root error, 8T single-flight, cross-thread/cross-scope cycles); wave35a `AsyncLazy`, `AsyncTransient`, `AsyncScoped` (coalescing, cancellation safety, cross-await cycles, `join!` fanout vs cycles, timeout cancellation cleanup, per-key async init wakeup, sync init coordinator current-thread error vs multi-thread `block_in_place`).
  - Aliases & readiness: Eager/lazy aliases, forward registration, 8-hop cap vs 9-hop `CircularDependency`, hot-swap event propagation, cycles, checked intermediate hops (including wave43a unloading fiber `Service::check`), multi-fiber mirror confinement during `Unloading`, provider disposal waiting for dependent async dispose, intermediate/optional alias disposal, concurrent disposal rollback, 256-round multihop mirror race, contender wake gating (`restart`/`update`/temp-dep-loss/mid-unload/manual-dispose), `begin_dispose` readiness blocking vs `Updating` readiness, and async alias teardown bound-dep fallback.

### 2.13 `tests/suite/events.rs` (9963 lines)

- **Shared helpers & macros (lines 1–291)**: `assert_invalid_pattern`, `push_wildcard`, `log_new`, `log_take`, `cnt_new`, `opt_p`/`opt_l`/`opt_pl`, `called_labels`, `skipped_pairs`, `dispose_all`, `postcard_roundtrip`, 8 registration macros (`on_push!`, `once_push!`, `on_cnt!`, `on_async_push!`, `once_async_push!`, `on_mut_push!`, `on_mut_async_push!`, `on_pat_push!`), 30 `event_key!` fixtures, `LatchedGate`, and `DropCounter` (line 2799).
- **100+ tests organized across 9 functional areas**:
  1. **Core sync/async/mut/bail/cascade/wait_for (lines 293–811)**: Priority ordering (`i32::MIN..=i32::MAX`, `prepend`, `global`), `once`, scope isolation, panic & error aggregation, `EventControl::stop_propagation`, `EventSubscriber` rollback on error/panic, `ListenerInfo` & `EventListenerKind` `postcard` round-trips, bounded `emit_async_parallel` concurrency.
  2. **Concurrency, 32-shard store & fast-slice paths (lines 812–1713, 2408–2942, 7828–8643)**: Per-topic snapshot isolation, multithreaded subscribe/dispose/emit races, `FastSlice::{One, Two, Many}` transitions, `SingleOrMap` dirty-insert promotion, exact lazy disposal & immediate closure drop, ABA drain/reregister TLS invalidation, `topic_len` static prefix aliasing prevention, `drive_fast_fut` single-poll-per-wake.
  3. **Wildcards & segment trie (lines 1178–1231, 1422–2114, 3008–3244, 4208–4399, 6644–7587, 8644–8687, 9457–9598)**: `.`/`/`/`:` delimiters, `*` and `**` leading/middle/trailing patterns, empty-segment rejection, 16+ segment trie overflow & `seen_leaves` overflow, backtracking DoS protection (+ 1 `#[ignore]` latency bench at line 3214), wildcard epoch monotonicity, merge-cache boundary & negative cache, async wildcard non-interference with sync/mut modes, 2,000-pattern bulk registration.
  4. **Invocation caps & AbortSignal integration (lines 3269–3464, 3813–3865)**: `max_calls` 0/1/N exact concurrent claim budgets, pre-aborted & live-aborted listener cleanup, `remaining_calls` diagnostic getter.
  5. **Cascade middleware & deep nesting (lines 3591–3728, 3866–4006, 4574–4634, 4791–4843, 6862–6979, 9420–9455)**: >64 cascade layers heap `CalledFlags`, double-`next()` rejection (including after downstream short-circuit and sync reentry), midflight cancellation cleanup, panic isolation, traced prescan mismatch & priority-ordered skipped layers.
  6. **Tracing, ambient sessions & `EventListenerObserver` (lines 979–1146, 2244–2336, 4111–4207, 4464–4573, 5177–6312, 7656–7734, 8948–9063)**: All 8 `*_traced` dispatchers, `SkipReason` attribution (`PriorError`, `PropagationStopped`, `OutOfScope`, `TypeMismatch`, `Disposed`, `Exhausted`), ambient ring-buffer isolation & truncation, `EventListenerObserver` RAII exit guards under async cancellation/LIFO/panics, `postcard` round-trips.
  7. **TLS lifecycle & zero worker retention (lines 2799–2942, 3465–3546, 4990–5176, 6313–6389, 7993–8030, 9064–9317)**: Parked-worker zero retention of `Context`/`EventBus`/disposed closures, `drop_gen` sweep clearing dropped-bus weak leases, cross-thread stale TLS eviction.
  8. **Recursion depth guard (lines 8790–8881, 9132–9152, 9318–9418)**: Sync recursion depth limit preventing stack overflow, unwind reset after panic, traced depth-limit error recording.
  9. **Packed fast-path `bail` & `collect` (lines 8688–8789, 9490–9963)**: `emit_collect`, `serial_collect`, `parallel_collect`, packed `FastSlice` `bail`/`bail_async`/collect fast paths, unit-output fast path, and slow-path fallbacks (type mismatch, observer, tracing, wildcard, capped listeners).

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Heavy benchmark duplication between `tests/suite/bench_r2.rs` (lines 1–755) and `benches/wait_free_service_lookup.rs` (lines 1–698):**
   - **Issue**: Both files benchmark the exact same core scenarios (1/50-listener sync `emit`, 4T topic churn, `emit_mut`, `emit_mut_async`, `emit_async`, `cascade_async`, wildcard churn, `with_service` root/child/depth-64 isolated, bulk service lifecycle, and fiber lifecycle). `bench_r2.rs` also re-implements `median_ms` and `bench_med_p99` locally alongside `../../../../tests/common_bench.rs` (`median_ns`).
   - **Recommendation**: Consolidate the unique `bail`/`collect` benchmarks from `bench_r2.rs` into `benches/wait_free_service_lookup.rs` (or a sibling `benches/` target) and remove `tests/suite/bench_r2.rs` from the integration test binary, eliminating ~755 lines of duplicated benchmark scaffolding from `cargo test` compilation.
2. **Duplicated test helper types and functions across `tests/suite/`:**
   - **Issue**:
     - `CountingObserver` / `CountObs` (`impl EventListenerObserver`) is redefined 5 separate times across `tests/suite/core_insights.rs`, `tests/suite/security.rs` (line 45), and `tests/suite/events.rs` (lines 8182, 8979, 9898).
     - `DropCounter(Arc<AtomicUsize>)` is duplicated in `tests/suite/services.rs` (line 431) and `tests/suite/events.rs` (line 2799).
     - `fn noop_comp() -> Component` is duplicated in `tests/suite/lifecycle.rs` (line 25) and `tests/suite/services.rs` (line 29).
   - **Recommendation**: Add a tiny `tests/suite/common.rs` module exporting `noop_comp()`, `DropCounter`, `CountingObserver`, and `postcard_roundtrip()` so all 11 test modules share one definition.
3. **Monolithic `tests/suite/events.rs` (9,963 lines) with overlapping wave-era regression tests:**
   - **Issue**: `events.rs` accounts for ~45% of the entire test suite and contains multiple overlapping tests for the same invariants (e.g., parked-worker zero retention is tested in `cross_thread_emit_and_dispose_drops_listeners_before_worker_exit` line 2807, `eventbus_hot_tls_drop_and_cross_thread_stale_eviction_no_retention` line 3466, `work_item_5_...` line 3921, `cross_thread_disposal_...` line 4991, `parked_worker_emitting_via_ref_...` line 6314, `event_tls_cache_drops_disposed_listener_...` line 7994, and `event_tls_zero_parked_worker_retention` line 9065; sync recursion depth is tested at lines 8791, 9133, and 9319).
   - **Recommendation**: Split `tests/suite/events.rs` into focused submodules (`events/dispatch.rs`, `events/wildcard.rs`, `events/cascade.rs`, `events/trace_and_observer.rs`, `events/tls_and_concurrency.rs`) and merge strictly redundant test cases while preserving distinct edge-case coverage.

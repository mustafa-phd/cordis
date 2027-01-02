# `crates/cordis-timer/` — Line-by-Line Reference & Bloat Audit

`cordis-timer` (`std:timer`) provides Cordis's native fiber-scoped timer and scheduling service (`TimerService`), a zero-dependency UTC/fixed-offset bitmask Cron parser and next-fire evaluator (`CronSchedule`), async sleep/interval helpers (`service/async_timer.rs`), and a sharded 4-ary min-heap Tokio scheduler with cooperative cancellation, atomic cross-shard `replace_existing` upsert, `Context::bail_with` veto hot path, misfire/overlap/failure policies, standby/drain, lifecycle events, and debounce/throttle helpers (42 files: 15 `src/` files, 25 `tests/` files, plus `Cargo.toml` and `README.md`).

> **Note:** The unused `tz/` (TZif/POSIX timezones & `cron-tz` feature), `calendar/` (`ExclusionCalendar`), and `trigger/` (`Trigger` trait / `TimerKind::Custom` / `TimerSchedule::Custom`) subsystems were removed on `main`.

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### 1.1 Directory & File Tree

```text
crates/cordis-timer/
├── Cargo.toml                         (crate manifest: default = [], optional `reclaim-test-hooks` feature, deps)
├── README.md                          (overview, API examples, feature flags)
├── src/                               (15 files)
│   ├── lib.rs                         (`#![forbid(unsafe_code)]`, module wiring, public re-exports)
│   ├── cron/                          (5/6/7-field UTC/fixed-offset Cron parser & next-fire evaluator)
│   │   ├── mod.rs                     (CronSchedule, CronError, serde wire format)
│   │   ├── parse.rs                   (presets, named months/DOW, L/W/#, wrap-around ranges, uniform-period detection)
│   │   └── next.rs                    (O(1) uniform/all-days-wild fast paths, bitmask calendar search, match_end)
│   └── service/                       (Native Tokio scheduler & TimerService, `#[cfg(not(target_arch = "wasm32"))]`)
│       ├── mod.rs                     (TimerService, Service impl, scheduling/query/group/standby/drain/debounce/throttle APIs)
│       ├── async_timer.rs             (Cancellation-scoped async `sleep_in` / `interval_in` helpers)
│       ├── types.rs                   (TimerKind, TimerSchedule, MisfirePolicy, OverlapPolicy, FailurePolicy, JobOptions incl. `replace_existing`, JobContext, events incl. `TimerVetoEvent`, errors)
│       ├── handle.rs                  (TimerHandle, ScheduledHandle, JobRecord/JobInner atomic state & introspection)
│       └── scheduler/                 (Sharded 4-ary min-heap Tokio scheduler with sharded `running_count`)
│           ├── mod.rs                 (global runtime registry, TLS CACHED_SCHED, deferred grace reclaimer worker, Scheduler facade)
│           ├── driver.rs              (per-shard single driver_loop, 4-ary min-heap, VirtualClock, drift-checked sleep)
│           ├── task.rs                (TaskState, SlotMeta, JobSlot, Slab, TimerTask enum, next-deadline planning)
│           ├── shard/
│           │   ├── mod.rs             (ShardState, packed 64-bit IDs, fiber/group/name indexes, slot eviction & heap compaction)
│           │   └── ops.rs             (register, cancel, cancel_fiber, pause/resume, trigger, reschedule, interrupt, standby/drain)
│           └── exec/
│               ├── mod.rs             (one-shot & AllowAll/CancelOther execution, `bail_with` veto hot path, atomic cross-shard `replace_existing` upsert & detach safety, cooperative cancel, grace abort, error/event emission)
│               └── repeat.rs          (unified serial/CancelOther/AllowAll repeat dispatch, `RepeatDisposition`, backoff/misfire replanning)
└── tests/                             (25 files — unified suite, reclaimer fallback binary, perf benchmarks)
    ├── reclaimer_fallback.rs
    ├── perf_bench.rs
    └── suite/                         (23 files, incl. `async_sleep_interval.rs`, `backfill.rs`, `buffer_all.rs`, `cron_oracle.rs`, `live_options.rs`, `misfire_and_veto.rs`, `replace_existing.rs`, `retry_policy.rs`; see ref/cordis-timer/tests.md)
```

### 1.2 Detailed Submodule Reference Docs

| Submodule                      | Reference Document                                           | Source Files Covered                                                                       |
| ------------------------------ | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------ |
| Cron Parser & Evaluator        | [ref/cordis-timer/cron.md](./cordis-timer/cron.md)           | `src/cron/mod.rs`, `src/cron/parse.rs`, `src/cron/next.rs`                                 |
| TimerService, Types & Handles  | [ref/cordis-timer/service.md](./cordis-timer/service.md)     | `src/service/mod.rs`, `src/service/async_timer.rs`, `src/service/types.rs`, `src/service/handle.rs` |
| Sharded Scheduler Engine       | [ref/cordis-timer/scheduler.md](./cordis-timer/scheduler.md) | `src/service/scheduler/{mod,driver,task}.rs`, `shard/{mod,ops}.rs`, `exec/{mod,repeat}.rs` |
| Integration Tests & Benchmarks | [ref/cordis-timer/tests.md](./cordis-timer/tests.md)         | `tests/reclaimer_fallback.rs`, `tests/perf_bench.rs`, `tests/suite/*`                      |

### 1.3 Internal Module Communication

```text
                ┌─────────────────────────┐
                │        src/lib.rs       │ (public API re-exports)
                └───────────┬─────────────┘
                            │
                            ▼
                     ┌─────────────┐
                     │  src/cron/  │
                     │ (parse/next)│
                     └──────┬──────┘
                            │
                            ▼
            ┌───────────────────────────────┐
            │        src/service/           │
            │ mod.rs ──► types/handle/async │
            │   │                           │
            │   ▼                           │
            │ scheduler/mod.rs (TLS+Registry│
            │   + Reclaimer Worker)         │
            │   │                           │
            │   ├──► shard/{mod,ops}.rs     │
            │   │    (Slab + 4-ary MinHeap  │
            │   │     + fiber/group/name)   │
            │   │                           │
            │   ├──► driver.rs              │
            │   │    (1 Tokio task/shard)   │
            │   │                           │
            │   └──► exec/{mod,repeat}.rs   │
            │        (bail_with veto,       │
            │         atomic replace_existing,
            │         backoff/grace)        │
            └───────────────────────────────┘
```

- **`cron` → `service/scheduler`**: `task.rs` and `exec/repeat.rs` compute next wall-clock deadlines using `CronSchedule::next_utc_millis_after`.
- **`service/mod.rs` ↔ `scheduler`**: `TimerService` is a zero-sized unit struct (`#[derive(Debug, Default, Clone, Copy)]`) that resolves the current Tokio runtime's `Arc<Scheduler>` via a thread-local `CACHED_SCHED` fast path backed by a process-global `RuntimeId -> Arc<Scheduler>` registry. Each `Scheduler` owns `SHARD_COUNT` (up to 16) independent shards routed by `fiber_id`, each with a single lazy Tokio `driver_loop` task.
- **Veto hot path & atomic cross-shard `replace_existing`**: `exec/mod.rs` evaluates `TimerVetoEvent` via `ctx.bail_with::<TimerVetoEvent, String>(|| ...)` so zero-listener hot paths skip allocating `TimerVetoPayload`; `register_job` with `replace_existing: true` atomically upserts/replaces an existing named job even across shards while safely detaching the superseded job's fiber disposal hook.
- **`service` ↔ `cordis-core`**: Registers fiber disposal callbacks (`ctx.fiber().on_dispose(...)`) so all timers owned by a fiber are automatically cancelled on disposal or restart; emits `Timer*Event` and `ErrorEvent` via `ctx.emit(...)` / `ctx.report_error(...)` **strictly outside shard mutexes** to guarantee re-entrant listeners never deadlock.

### 1.4 Cross-Crate Workspace Usage

| Consumer Crate               | Files & Lines                                 | Symbols Used & Role                                                                                                |
| ---------------------------- | --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `crates/cordis-cli`          | `Cargo.toml:38,64`, `src/runtime/mod.rs:539`  | Registers `Arc::new(cordis_timer::TimerService)` as built-in service `"@cordisjs/timer"` in the CLI runtime.       |
| `crates/cordis-package-wasm` | `Cargo.toml:20,54`, `src/bridges/timer.rs:14` | Bridges `TimerService`, `TimerHandle`, `TimerKind`, `CronSchedule` to WASM guest plugins (host-side timer bridge). |

---

## Part 2 — Manifest, README & Root Entry Point (`src/lib.rs`)

### `crates/cordis-timer/Cargo.toml`

- **Metadata**: `name = "cordis-timer"`, workspace version/edition/rust-version/license/repository.
- **Features**:
  - `default = []` (the former `cron-tz` feature and `tz/`/`calendar/`/`trigger/` modules have been removed).
  - `reclaim-test-hooks = []`: Enables `__test_reclaimer_hooks` required by `tests/reclaimer_fallback.rs`.
- **Dependencies**:
  - Always: `cordis-integrity` (`default-features = false` for O(1) Gregorian calendar math), `serde = { workspace = true }`.
  - Non-WASM (`[target.'cfg(not(target_arch = "wasm32"))'.dependencies]`): `cordis-core` (workspace), `tokio` (`rt`, `sync`, `time`).
  - Dev-dependencies: `postcard`; on non-WASM, `tokio` adds `macros`, `rt-multi-thread`, `test-util`.

### `crates/cordis-timer/README.md`

- Documents crate purpose, `TimerService` usage (`after_in`, `every_in`, `fixed_delay_in`, `at_in`, `cron_in`, `schedule_in`, `try_schedule_in`, `debounce_in`, `throttle_in`, `sleep_in`, `interval_in`), and UTC/fixed-offset bitmask Cron syntax (5/6/7 fields, presets, `L`/`W`/`#`).

### `crates/cordis-timer/src/lib.rs`

- **Line 1**: `#![forbid(unsafe_code)]` — crate-wide safety guarantee.
- **Module declarations**:
  - `mod cron;`
  - `#[cfg(not(target_arch = "wasm32"))] mod service;`
- **Public re-exports**:
  - Cron: `CronError`, `CronSchedule`, `MAX_CRON_EXPR_BYTES`, `MAX_CRON_FIELD_SEGMENTS`, `MAX_UTC_OFFSET_SECS`, `MIN_UTC_OFFSET_SECS`.
  - Service (non-WASM): `DrainOutcome`, `FailurePolicy`, `JobContext`, `JobOptions`, `MisfirePolicy`, `OverlapPolicy`, `ScheduleError`, `ScheduledHandle`, `TimerCompletedEvent`, `TimerFailedEvent`, `TimerHandle`, `TimerKind`, `TimerRemovalReason`, `TimerRemovedEvent`, `TimerSchedule`, `TimerScheduledEvent`, `TimerService`, `TimerStartedEvent`, `TimerVetoEvent`, `TimerVetoPayload`, `DEFAULT_MAX_CONCURRENT_RUNS`, `DEFAULT_MAX_PENDING_TRIGGERS`, `TIMER_*_EVENT`.
- **`#[cfg(feature = "reclaim-test-hooks")] #[doc(hidden)] pub mod __test_reclaimer_hooks` (non-WASM)**:
  - Exposes 5 deterministic fault-injection/observability hooks consumed exclusively by `tests/reclaimer_fallback.rs`.

---

## Part 3 — Consolidated Exaggerated / Redundant Code Findings

All major production findings from the initial audit have been resolved on `main`:

- **Resolved**: Extracted `is_utc_alias` in `src/tz/mod.rs`, replaced hand-maintained `UNIX_O_NOFOLLOW`/`UNIX_ELOOP` raw constants in `src/tz/tzif.rs` with `cordis_integrity::fs_confinement::CapDir` traversal, replaced the triple-nested `Option<Option<Option<(Duration, u64)>>>` with the explicit `RepeatDisposition` enum in `src/service/scheduler/exec/repeat.rs`, and sharded `running_count` to eliminate contention.
- **Minor remaining test-only duplication**: Local test helpers (`FakeWireTz`, `DropFlag`) remain scoped inside individual test modules under `tests/suite/` (acceptable test locality; zero production bloat).

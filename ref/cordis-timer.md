# `crates/cordis-timer/` — Line-by-Line Reference & Bloat Audit

`cordis-timer` (`std:timer`) provides Cordis's native fiber-scoped timer and scheduling service (`TimerService`), a zero-dependency Cron parser and next-fire evaluator (`CronSchedule`), an RFC 8536 TZif + POSIX TZ + IANA timezone engine (`CronTimeZone`, behind the default `cron-tz` feature), an exclusion/blackout calendar (`ExclusionCalendar`), extensible custom triggers (`Trigger` trait, `TimerSchedule::Custom`, and `CalendarIntervalTrigger` with TZ/DST policy & fold-anchor clamping), and a sharded 4-ary min-heap Tokio scheduler with cooperative cancellation, misfire/overlap/failure policies, standby/drain, lifecycle events, and debounce/throttle helpers (40 files, 25,077 lines total).

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### 1.1 Directory & File Tree

```text
crates/cordis-timer/
├── Cargo.toml                         (35 lines — crate manifest, default `cron-tz` feature, deps)
├── README.md                          (17 lines — overview, API examples, feature flags)
├── src/                               (8,372 lines total)
│   ├── lib.rs                         (65 lines — `#![forbid(unsafe_code)]`, module wiring, public re-exports)
│   ├── trigger.rs                     (485 lines — `Trigger` trait, `CalendarIntervalTrigger`, `CalendarUnit`, TZ/DST fold-anchor clamping)
│   ├── tz/                            (RFC 8536 TZif + POSIX TZ + IANA timezone engine, `#[cfg(feature = "cron-tz")]`)
│   │   ├── mod.rs                     (CronTimeZone, DstRule, DstTransition, `is_utc_alias`, POSIX parser, fallback table, DstSegmentCache)
│   │   └── tzif.rs                    (TZif v2/v3 binary parser, `CapDir` symlink-confined zoneinfo loader, positive/negative caches)
│   ├── calendar/                      (Exclusion / blackout calendar engine)
│   │   ├── mod.rs                     (ExclusionCalendar, CalendarError, builders, normalization, bounded serde)
│   │   └── eval.rs                    (O(log N) skip-jump evaluation, DST fall-back clamping, cron match-end jumps)
│   ├── cron/                          (5/6/7-field Cron parser & next-fire evaluator)
│   │   ├── mod.rs                     (CronSchedule, CronError, DstPolicy, serde wire format)
│   │   ├── parse.rs                   (presets, named months/DOW, L/W/#, wrap-around ranges, uniform-period detection)
│   │   └── next.rs                    (O(1) uniform/all-days-wild fast paths, calendar search, DST gap/fold resolution, match_end)
│   └── service/                       (Native Tokio scheduler & TimerService, `#[cfg(not(target_arch = "wasm32"))]`)
│       ├── mod.rs                     (TimerService, Service impl, scheduling/query/group/standby/drain/debounce/throttle APIs)
│       ├── types.rs                   (TimerKind, TimerSchedule (incl. `Custom`), MisfirePolicy, OverlapPolicy, FailurePolicy, JobOptions, JobContext, events, errors)
│       ├── handle.rs                  (TimerHandle, ScheduledHandle, JobRecord/JobInner atomic state & introspection)
│       └── scheduler/                 (Sharded 4-ary min-heap Tokio scheduler with sharded `running_count`)
│           ├── mod.rs                 (global runtime registry, TLS CACHED_SCHED, deferred grace reclaimer worker, Scheduler facade)
│           ├── driver.rs              (per-shard single driver_loop, 4-ary min-heap, VirtualClock, drift-checked sleep)
│           ├── task.rs                (TaskState, SlotMeta, JobSlot, Slab, TimerTask enum, next-deadline planning)
│           ├── shard/
│           │   ├── mod.rs             (ShardState, packed 64-bit IDs, fiber/group/name indexes, slot eviction & heap compaction)
│           │   └── ops.rs             (register, cancel, cancel_fiber, pause/resume, trigger, reschedule, interrupt, standby/drain)
│           └── exec/
│               ├── mod.rs             (one-shot & AllowAll/CancelOther execution, cooperative cancel, grace abort, error/event emission)
│               └── repeat.rs          (unified serial/CancelOther/AllowAll repeat dispatch, `RepeatDisposition`, backoff/misfire/exclusion replanning)
└── tests/                             (19 files, 16,653 lines — unified suite, reclaimer fallback binary, perf benchmarks)
    ├── reclaimer_fallback.rs          (317 lines)
    ├── perf_bench.rs                  (1,046 lines)
    └── suite/                         (17 files, incl. `custom_trigger.rs` (1,215 lines); see ref/cordis-timer/tests.md)
```

### 1.2 Detailed Submodule Reference Docs

| Submodule                      | Reference Document                                           | Source Files Covered                                                                       |
| ------------------------------ | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------ |
| Timezone & TZif                | [ref/cordis-timer/tz.md](./cordis-timer/tz.md)               | `src/tz/mod.rs`, `src/tz/tzif.rs`                                                          |
| Exclusion Calendar             | [ref/cordis-timer/calendar.md](./cordis-timer/calendar.md)   | `src/calendar/mod.rs`, `src/calendar/eval.rs`                                              |
| Cron Parser & Evaluator        | [ref/cordis-timer/cron.md](./cordis-timer/cron.md)           | `src/cron/mod.rs`, `src/cron/parse.rs`, `src/cron/next.rs`                                 |
| TimerService, Types & Handles  | [ref/cordis-timer/service.md](./cordis-timer/service.md)     | `src/service/mod.rs`, `src/service/types.rs`, `src/service/handle.rs`                      |
| Sharded Scheduler Engine       | [ref/cordis-timer/scheduler.md](./cordis-timer/scheduler.md) | `src/service/scheduler/{mod,driver,task}.rs`, `shard/{mod,ops}.rs`, `exec/{mod,repeat}.rs` |
| Integration Tests & Benchmarks | [ref/cordis-timer/tests.md](./cordis-timer/tests.md)         | `tests/reclaimer_fallback.rs`, `tests/perf_bench.rs`, `tests/suite/*`                      |

### 1.3 Internal Module Communication

```text
                ┌─────────────────────────┐
                │        src/lib.rs       │ (public API re-exports)
                └───────────┬─────────────┘
       ┌────────────────────┼────────────────────┐
       ▼                    ▼                    ▼
┌─────────────┐      ┌─────────────┐      ┌──────────────────────┐
│  src/tz/    │◄─────│  src/cron/  │◄─────│    src/calendar/     │
│ (TZif/POSIX)│◄─────│ (parse/next)│      │ (ExclusionCalendar)  │
└─────────────┘      └──────┬──────┘      └──────────┬───────────┘
                            │                        │
                            └───────────┬────────────┘
                                        ▼
                        ┌───────────────────────────────┐
                        │        src/service/           │
                        │ mod.rs ──► types.rs/handle.rs │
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
                        │        (run + backoff/grace)  │
                        └───────────────────────────────┘
```

- **`tz` → `cron` & `calendar`**: Both `CronSchedule` and `ExclusionCalendar` embed `CronTimeZone` (when `cron-tz` is enabled) and reuse `DstSegmentCache` for O(1) repeated offset lookups across consecutive timestamps within the same DST segment.
- **`cron` → `calendar`**: `ExclusionCalendar` stores `Vec<CronSchedule>` exclusion rules and calls `CronSchedule::next_utc_secs_after_cached` and `CronSchedule::match_end_utc_secs` to skip multi-hour/multi-day cron blackout windows in O(1) jumps instead of second-by-second stepping.
- **`cron` & `calendar` → `service/scheduler`**: `task.rs` and `exec/repeat.rs` compute next wall-clock deadlines using `CronSchedule::next_utc_millis_after` and `ExclusionCalendar::next_allowed_*` / `next_exclusion_start_after` (the latter also clamps `jitter` so randomized delays never land inside an excluded window).
- **`service/mod.rs` ↔ `scheduler`**: `TimerService` is a zero-sized unit struct (`#[derive(Debug, Default, Clone, Copy)]`) that resolves the current Tokio runtime's `Arc<Scheduler>` via a thread-local `CACHED_SCHED` fast path backed by a process-global `RuntimeId -> Arc<Scheduler>` registry. Each `Scheduler` owns `SHARD_COUNT` (up to 16) independent shards routed by `fiber_id`, each with a single lazy Tokio `driver_loop` task.
- **`service` ↔ `cordis-core`**: Registers fiber disposal callbacks (`ctx.fiber().on_dispose(...)`) so all timers owned by a fiber are automatically cancelled on disposal or restart; emits `Timer*Event` and `ErrorEvent` via `ctx.emit(...)` / `ctx.report_error(...)` **strictly outside shard mutexes** to guarantee re-entrant listeners never deadlock.

### 1.4 Cross-Crate Workspace Usage

| Consumer Crate               | Files & Lines                                 | Symbols Used & Role                                                                                                |
| ---------------------------- | --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `crates/cordis-cli`          | `Cargo.toml:38,64`, `src/runtime/mod.rs:539`  | Registers `Arc::new(cordis_timer::TimerService)` as built-in service `"@cordisjs/timer"` in the CLI runtime.       |
| `crates/cordis-package-wasm` | `Cargo.toml:20,54`, `src/bridges/timer.rs:14` | Bridges `TimerService`, `TimerHandle`, `TimerKind`, `CronSchedule` to WASM guest plugins (host-side timer bridge). |

---

## Part 2 — Manifest, README & Root Entry Point (`src/lib.rs`)

### `crates/cordis-timer/Cargo.toml` (63 lines)

- **Metadata**: `name = "cordis-timer"`, workspace version/edition/license/authors/repository.
- **Features**:
  - `default = ["cron-tz"]`
  - `cron-tz = []`: Enables `src/tz/` (IANA TZif v2/v3, POSIX TZ strings, DST gap/fold policies). Pure Rust with zero external timezone crates.
- **Dependencies**:
  - Always: `serde = { workspace = true, features = ["derive"] }` (wire serialization for `CronSchedule`, `CronTimeZone`, `ExclusionCalendar`).
  - Non-WASM (`[target.'cfg(not(target_arch = "wasm32"))'.dependencies]`): `cordis-core` (workspace), `tokio` (`rt`, `sync`, `time`).
  - Dev-dependencies: `postcard` (wire round-trip & deserialization bound tests); on non-WASM, `tokio` adds `macros` and `rt-multi-thread`.
- **Test target**: `[[test]] name = "suite", path = "tests/suite/main.rs"` (unified integration test binary alongside standalone `reclaimer_fallback.rs` and `perf_bench.rs`).

### `crates/cordis-timer/README.md` (122 lines)

- Documents crate purpose, `TimerService` usage (`after_in`, `every_in`, `fixed_delay_in`, `at_in`, `cron_in`, `schedule_in`, `try_schedule_in`, `debounce_in`, `throttle_in`), Cron syntax (5/6/7 fields, presets, `L`/`W`/`#`, IANA/POSIX timezones), `ExclusionCalendar`, and feature flags (`default = ["cron-tz"]`).

### `crates/cordis-timer/src/lib.rs` (113 lines)

- **Line 1**: `#![forbid(unsafe_code)]` — crate-wide safety guarantee (even Unix `O_NOFOLLOW` in `tz/tzif.rs` uses `std::os::unix::fs::OpenOptionsExt::custom_flags` rather than `unsafe` FFI).
- **Module declarations (lines 3-13)**:
  - `mod calendar;`
  - `mod cron;`
  - `#[cfg(not(target_arch = "wasm32"))] mod service;`
  - `#[cfg(feature = "cron-tz")] mod tz;`
- **Public re-exports (lines 15-50)**:
  - Calendar: `CalendarError`, `ExclusionCalendar`, `MAX_CALENDAR_CRON_RULES`, `MAX_CALENDAR_DAILY_WINDOWS`, `MAX_CALENDAR_HOLIDAYS`, `MAX_CALENDAR_RANGES`, `MAX_CALENDAR_SKIP_ITERATIONS`.
  - Cron: `CronError`, `CronSchedule`, `MAX_CRON_EXPR_BYTES`, `MAX_CRON_FIELD_SEGMENTS`, `MAX_UTC_OFFSET_SECS`, `MIN_UTC_OFFSET_SECS`; under `cron-tz`: `DstFoldPolicy`, `DstGapPolicy`, `DstPolicy`, `CronTimeZone`, `DstRule`, `DstTransition`, `MAX_TIMEZONE_BYTES`.
  - Service (non-WASM): `DrainOutcome`, `FailurePolicy`, `JobContext`, `JobOptions`, `MisfirePolicy`, `OverlapPolicy`, `ScheduleError`, `ScheduledHandle`, `TimerCompletedEvent`, `TimerFailedEvent`, `TimerHandle`, `TimerKind`, `TimerRemovalReason`, `TimerRemovedEvent`, `TimerSchedule`, `TimerScheduledEvent`, `TimerService`, `TimerStartedEvent`, `DEFAULT_MAX_CONCURRENT_RUNS`, `DEFAULT_MAX_PENDING_TRIGGERS`, `TIMER_COMPLETED_EVENT`, `TIMER_FAILED_EVENT`, `TIMER_REMOVED_EVENT`, `TIMER_SCHEDULED_EVENT`, `TIMER_STARTED_EVENT`.
- **`#[doc(hidden)] pub mod __test_reclaimer_hooks` (lines 52-112, non-WASM)**:
  - Exposes 5 deterministic fault-injection/observability hooks (`set_disable_worker_spawn`, `set_force_worker_exit_once`, `reclaimer_spawn_count`, `reclaimer_pending_count`, `reclaimer_worker_active`) consumed exclusively by `tests/reclaimer_fallback.rs`.

---

## Part 3 — Consolidated Exaggerated / Redundant Code Findings

All major production findings from the initial audit have been resolved on `main`:

- **Resolved**: Extracted `is_utc_alias` in `src/tz/mod.rs`, replaced hand-maintained `UNIX_O_NOFOLLOW`/`UNIX_ELOOP` raw constants in `src/tz/tzif.rs` with `cordis_integrity::fs_confinement::CapDir` traversal, replaced the triple-nested `Option<Option<Option<(Duration, u64)>>>` with the explicit `RepeatDisposition` enum in `src/service/scheduler/exec/repeat.rs`, and sharded `running_count` to eliminate contention.
- **Minor remaining test-only duplication**: Local test helpers (`FakeWireTz`, `DropFlag`) remain scoped inside individual test modules under `tests/suite/` (acceptable test locality; zero production bloat).

# `crates/cordis-timer/` — Line-by-Line Reference & Bloat Audit

`cordis-timer` (`std:timer`) provides Cordis's native fiber-scoped timer and scheduling service (`TimerService`), a zero-dependency Cron parser and next-fire evaluator (`CronSchedule`), an RFC 8536 TZif + POSIX TZ + IANA timezone engine (`CronTimeZone`, behind the default `cron-tz` feature), an exclusion/blackout calendar (`ExclusionCalendar`), and a sharded 4-ary min-heap Tokio scheduler with cooperative cancellation, misfire/overlap/failure policies, standby/drain, lifecycle events, and debounce/throttle helpers.

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### 1.1 Directory & File Tree

```text
crates/cordis-timer/
├── Cargo.toml                         (63 lines — crate manifest, default `cron-tz` feature, deps)
├── README.md                          (122 lines — overview, API examples, feature flags)
├── src/
│   ├── lib.rs                         (113 lines — `#![forbid(unsafe_code)]`, module wiring, public re-exports)
│   ├── tz/                            (RFC 8536 TZif + POSIX TZ + IANA timezone engine, `#[cfg(feature = "cron-tz")]`)
│   │   ├── mod.rs                     (1110 lines — CronTimeZone, DstRule, DstTransition, POSIX parser, 66-zone fallback table, DstSegmentCache)
│   │   └── tzif.rs                    (544 lines — TZif v2/v3 binary parser, symlink-confined zoneinfo loader, positive/negative caches)
│   ├── calendar/                      (Exclusion / blackout calendar engine)
│   │   ├── mod.rs                     (601 lines — ExclusionCalendar, CalendarError, builders, normalization, bounded serde)
│   │   └── eval.rs                    (495 lines — O(log N) skip-jump evaluation, DST fall-back clamping, cron match-end jumps)
│   ├── cron/                          (5/6/7-field Cron parser & next-fire evaluator)
│   │   ├── mod.rs                     (279 lines — CronSchedule, CronError, DstPolicy, serde wire format)
│   │   ├── parse.rs                   (592 lines — presets, named months/DOW, L/W/#, wrap-around ranges, uniform-period detection)
│   │   └── next.rs                    (603 lines — O(1) uniform/all-days-wild fast paths, calendar search, DST gap/fold resolution, match_end)
│   └── service/                       (Native Tokio scheduler & TimerService, `#[cfg(not(target_arch = "wasm32"))]`)
│       ├── mod.rs                     (660 lines — TimerService, Service impl, scheduling/query/group/standby/drain/debounce/throttle APIs)
│       ├── types.rs                   (409 lines — TimerKind, TimerSchedule, MisfirePolicy, OverlapPolicy, FailurePolicy, JobOptions, JobContext, events, errors)
│       ├── handle.rs                  (477 lines — TimerHandle, ScheduledHandle, JobRecord/JobInner atomic state & introspection)
│       └── scheduler/                 (Sharded 4-ary min-heap Tokio scheduler)
│           ├── mod.rs                 (845 lines — global runtime registry, TLS CACHED_SCHED, deferred grace reclaimer worker, Scheduler facade)
│           ├── driver.rs              (456 lines — per-shard single driver_loop, 4-ary min-heap, VirtualClock, drift-checked sleep)
│           ├── task.rs                (573 lines — TaskState, SlotMeta, JobSlot, Slab, TimerTask enum, next-deadline planning)
│           ├── shard/
│           │   ├── mod.rs             (455 lines — ShardState, packed 64-bit IDs, fiber/group/name indexes, slot eviction & heap compaction)
│           │   └── ops.rs             (715 lines — register, cancel, cancel_fiber, pause/resume, trigger, reschedule, interrupt, standby/drain)
│           └── exec/
│               ├── mod.rs             (604 lines — one-shot & AllowAll/CancelOther execution, cooperative cancel, grace abort, error/event emission)
│               └── repeat.rs          (569 lines — unified serial/CancelOther/AllowAll repeat dispatch, backoff/misfire/exclusion replanning)
└── tests/                             (18 files — unified suite, reclaimer fallback binary, perf benchmarks)
    ├── reclaimer_fallback.rs          (224 lines)
    ├── perf_bench.rs                  (984 lines)
    └── suite/                         (16 files; see ref/cordis-timer/tests.md)
```

### 1.2 Detailed Submodule Reference Docs

| Submodule | Reference Document | Source Files Covered |
| --- | --- | --- |
| Timezone & TZif | [ref/cordis-timer/tz.md](./cordis-timer/tz.md) | `src/tz/mod.rs`, `src/tz/tzif.rs` |
| Exclusion Calendar | [ref/cordis-timer/calendar.md](./cordis-timer/calendar.md) | `src/calendar/mod.rs`, `src/calendar/eval.rs` |
| Cron Parser & Evaluator | [ref/cordis-timer/cron.md](./cordis-timer/cron.md) | `src/cron/mod.rs`, `src/cron/parse.rs`, `src/cron/next.rs` |
| TimerService, Types & Handles | [ref/cordis-timer/service.md](./cordis-timer/service.md) | `src/service/mod.rs`, `src/service/types.rs`, `src/service/handle.rs` |
| Sharded Scheduler Engine | [ref/cordis-timer/scheduler.md](./cordis-timer/scheduler.md) | `src/service/scheduler/{mod,driver,task}.rs`, `shard/{mod,ops}.rs`, `exec/{mod,repeat}.rs` |
| Integration Tests & Benchmarks | [ref/cordis-timer/tests.md](./cordis-timer/tests.md) | `tests/reclaimer_fallback.rs`, `tests/perf_bench.rs`, `tests/suite/*` |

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

| Consumer Crate | Files & Lines | Symbols Used & Role |
| --- | --- | --- |
| `crates/cordis-cli` | `Cargo.toml:38,64`, `src/runtime/mod.rs:539` | Registers `Arc::new(cordis_timer::TimerService)` as built-in service `"@cordisjs/timer"` in the CLI runtime. |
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

All findings below are verified against exact file paths and line ranges in `crates/cordis-timer/`:

1. **Duplicated UTC alias match across 3 functions** — `crates/cordis-timer/src/tz/mod.rs:320`, `:332`, `:409`:
   - The 5-way match `"UTC" | "Etc/UTC" | "Etc/GMT" | "GMT" | "Z"` is copy-pasted in `resolve_iana`, `CronTimeZone::parse`, and `lookup_iana_zone`.
   - **Recommendation**: Extract `const fn is_utc_alias(s: &str) -> bool` (or `fn is_utc_alias(s: &str) -> bool`) and call it from all three sites.

2. **Hand-maintained raw OS/arch `O_NOFOLLOW` / `ELOOP` constants** — `crates/cordis-timer/src/tz/tzif.rs:251-288`:
   - Hardcodes platform-specific `UNIX_O_NOFOLLOW` and `UNIX_ELOOP` integers across Linux/macOS/BSD architectures to avoid a `libc` dependency, falling back to `0` (silently disabling `O_NOFOLLOW`) on unlisted Unix targets.
   - **Recommendation**: Either document the fallback as an explicit compile-time warning on unknown Unix targets, or gate a minimal `libc` dependency on Unix if full portability is required.

3. **Repeated `#[cfg(feature = "cron-tz")]` branching for `seg_cache`** — `crates/cordis-timer/src/calendar/eval.rs:80-86, 99-106, 151-156, 171-178, 211-221, 231-238, 261-268, 275-278, 289-292, 304-307`:
   - Ten separate `#[cfg(feature = "cron-tz")]` / `#[cfg(not(feature = "cron-tz"))]` blocks guard the `seg_cache` parameter and local variable throughout calendar evaluation.
   - **Recommendation**: Define a private zero-sized `type SegCache = ();` (with `const fn new() -> Self`) under `#[cfg(not(feature = "cron-tz"))]` so every call site compiles unconditionally with zero runtime cost.

4. **Redundant match arms in `uniform_recip`** — `crates/cordis-timer/src/cron/parse.rs:49-60`:
   - Six explicit arms (`60`, `300`, `600`, `900`, `1_800`, `3_600`) compute the exact same expression `((1u128 << 64) + (p as u128) - 1) / (p as u128)` as the wildcard `p =>` arm immediately below them.
   - **Recommendation**: Collapse the entire `match` to the single formula `(u128::from(p) + (1u128 << 64) - 1) / u128::from(p)` (the compiler already constant-folds known divisors).

5. **Duplicated 4-arm timezone dispatch** — `crates/cordis-timer/src/cron/next.rs:192-220`:
   - `next_utc_secs_after` and `next_utc_secs_after_cached` repeat the identical 4-variant `match &self.timezone` (`Utc`, `FixedOffset`, `Dst`, `Iana`).
   - **Recommendation**: Have `next_utc_secs_after` delegate directly to `next_utc_secs_after_cached(after, &mut DstSegmentCache::default())` (or share a single `#[inline]` helper taking `Option<&mut DstSegmentCache>`).

6. **Triple-nested `Option<Option<Option<(Duration, u64)>>>`** — `crates/cordis-timer/src/service/scheduler/exec/mod.rs:449` and `exec/repeat.rs:16-34, 230-246, 375, 500-518`:
   - Encodes a 4-state repeat disposition (`Cancelled` / `Stop` / `Continue` / `Backoff(delay, streak)`) as three nested `Option`s, making call sites and pattern matches cryptic.
   - **Recommendation**: Replace with a 4-variant `enum RepeatDisposition { Cancelled, Stop, Continue, Backoff { delay: Duration, streak: u64 } }`.

7. **Redundant double `Instant::now()` calls on the same line** — `crates/cordis-timer/src/service/scheduler/exec/repeat.rs:370, 440, 464`:
   - Calls `Instant::now()` twice in a single statement (`let now = Instant::now(); ... clock.now_ms_at(Instant::now())`) instead of passing the already-captured `now`.
   - **Recommendation**: Reuse `now` in `clock.now_ms_at(now)` for both consistency and eliminating a redundant clock syscall.

8. **Duplicated lock-order idle-pruning loop** — `crates/cordis-timer/src/service/scheduler/mod.rs:699-727`:
   - `try_prune_if_idle` and `prune_if_idle` duplicate the exact same 25-line shard lock acquisition and idle verification sequence, differing only in `try_lock` vs `lock`.
   - **Recommendation**: Factor the shared idle-check and detach logic into a single helper parameterized by a lock-acquisition closure (or boolean `blocking: bool`).

9. **Test-suite helper duplication** (detailed in `ref/cordis-timer/tests.md` §3):
   - `FakeWireTz` defined 3 times in `tests/suite/regressions_and_tzif.rs:354,372,431`.
   - Howard Hinnant civil-year derivation duplicated in `tests/suite/exclusion_calendar.rs:837-848,991-1001`.
   - `clock_now_ms` probe inlined in `tests/suite/timer.rs:2318,2362,2441` and `lifecycle_events.rs:677` despite `common::clock_now_ms` existing.
   - `DropFlag` defined 3 times in `tests/suite/timer.rs:2378,3794,4166`.

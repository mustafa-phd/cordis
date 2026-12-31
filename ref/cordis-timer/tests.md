# `crates/cordis-timer/tests/` — Integration Tests & Benchmarks Reference

This document covers every test file under `crates/cordis-timer/tests/` (18 files total): the unified integration suite (`tests/suite/`), the standalone reclaimer fallback harness (`tests/reclaimer_fallback.rs`), and the `#[ignore]` performance benchmark suite (`tests/perf_bench.rs`).

## 1. Test Binaries & Module Hierarchy

```text
crates/cordis-timer/tests/
├── reclaimer_fallback.rs              (224 lines, 3 tests — dedicated process for global reclaimer worker fault-injection)
├── perf_bench.rs                      (984 lines, 7 #[ignore] benchmarks — micro + contention + DST + reclaim benches)
└── suite/
    ├── main.rs                        (37 lines — single unified integration test binary)
    ├── common.rs                      (105 lines — shared UTC/clock/async/fiber helpers)
    ├── absolute_oneshot.rs            (353 lines, 7 tests — TimerSchedule::At, drift checks, past-due policies)
    ├── allow_all_caps.rs              (743 lines, 8 tests — max_concurrent_runs, max_pending_triggers, races)
    ├── cron_serial_overlap.rs         (436 lines, 2 tests — Cron Skip/BufferOne next_fire_time & multi-thread races)
    ├── exclusion_calendar.rs          (1134 lines, 22 tests — calendar validation, DST folds/gaps, cron skip-jump, wire caps)
    ├── fixed_delay.rs                 (600 lines, 10 tests — TimerSchedule::FixedDelay cooldown, backoff, reschedule)
    ├── interrupt.rs                   (572 lines, 7 tests — interrupt / interrupt_by_name / interrupt_group across policies)
    ├── lifecycle_events.rs            (794 lines, 8 tests — Timer*Event emission, re-entrancy, at-most-once removal)
    ├── memory_reclamation.rs          (389 lines, 8 tests — TLS cleanup, slab slot reuse, grace-period prune, races)
    ├── misfire_threshold_and_priority.rs (390 lines, 5 tests — misfire_threshold grace window & priority ordering)
    ├── regressions_and_tzif.rs        (1198 lines, 18 tests — TZif binary parser/symlink/OOM/POSIX + native regressions)
    ├── sharding.rs                    (343 lines, 9 tests — multi-shard IDs, cross-shard lookup/group/drain, disposal)
    ├── standby.rs                     (416 lines, 7 tests — standby/resume transitions, pause preservation, drain override)
    ├── timer.rs                       (5747 lines, 89 tests — core cron, DST, scheduler, overlap, backoff, debounce/throttle)
    └── unified_repeat_driver.rs       (450 lines, 5 tests — 2,000 parked jobs <= 16 drivers, grace abort, CancelOther offload)
```

### Shared Test Harnesses Imported via `#[path]`

`tests/suite/main.rs` mounts two workspace-level test helpers from `crates/cordis-core/tests/` using `#[path]`:

- `common_async` (`../../../cordis-core/tests/common/async_helpers.rs`)
- `common_temp_dir` (`../../../cordis-core/tests/common/temp_dir.rs`, `#[cfg(not(target_arch = "wasm32"))]`)

Only `exclusion_calendar`, `regressions_and_tzif`, and `timer` are compiled on `wasm32` (exercising pure cron/calendar/TZ logic without Tokio); the remaining 11 runtime-dependent modules are gated on `#[cfg(not(target_arch = "wasm32"))]`.

---

## 2. File-by-File Breakdown

### `tests/suite/main.rs` (37 lines)

- **Purpose**: Consolidates 14 integration test modules into a single Cargo test binary to avoid compiling and linking 14 separate executables.
- **Structure**: Mounts `common_async`, `common_temp_dir` (non-WASM), `common`, and the 14 feature modules (`absolute_oneshot`, `allow_all_caps`, `cron_serial_overlap`, `exclusion_calendar`, `fixed_delay`, `interrupt`, `lifecycle_events`, `memory_reclamation`, `misfire_threshold_and_priority`, `regressions_and_tzif`, `sharding`, `standby`, `timer`, `unified_repeat_driver`).

### `tests/suite/common.rs` (105 lines)

- **Exports**:
  - `utc(year, month, day, hour, minute, second) -> i64` and `utc_ms(...) -> i64`: Pure civil-to-epoch conversion using Howard Hinnant's algorithm (`y - (m <= 2)`, `era = y / 400`, `doe`, `days = era * 146_097 + doe - 719_468`). Used across all cron, calendar, and TZif tests to construct deterministic UTC timestamps without `chrono`/`time` dependencies.
  - Non-WASM async helpers (`#[cfg(not(target_arch = "wasm32"))]`):
    - `ms(n: u64) -> Duration`: `Duration::from_millis(n)`.
    - `yield_n(n: usize)`: Yields `n` times on the Tokio executor so spawned driver/callback tasks settle.
    - `adv_ms(ms: u64)`: `tokio::time::advance(Duration::from_millis(ms)).await`.
    - `yield_until(cond, what)` & `wait_notified(notify, what)`: Re-exported from `crate::common_async` with 5s timeouts to prevent hangs.
    - `recv_msg(rx, what)`: `tokio::time::timeout(5s, rx.recv())` with descriptive panic messages.
    - `clock_now_ms(ctx, timer) -> i64`: Probes the scheduler's `VirtualClock` by scheduling a `Duration::ZERO` one-shot `after_in`, reading `next_run()`, and immediately cancelling it. Needed because `#[tokio::test(start_paused = true)]` advances virtual time independently of `SystemTime::now()`.
    - `spawn_child_ctx(root) -> (Fiber, Context)` & `make_child_context(root) -> Context`: Injects a child fiber via `root.inject(Inject::default(), ...)` and awaits `child.await_active()` to capture its scoped `Context`.

### `tests/reclaimer_fallback.rs` (224 lines, 3 tests)

- **Why standalone**: Exercises `cordis_timer::__test_reclaimer_hooks` (`set_disable_worker_spawn`, `set_force_worker_exit_once`, `reclaimer_spawn_count`, `reclaimer_pending_count`, `reclaimer_worker_active`), which mutate process-global atomics in `src/service/scheduler/mod.rs`. Running in its own test binary prevents interference with concurrent tests in `suite`.
- **Internal helpers**:
  - `JOB_SEQ_SHIFT = 29`, `SHARD_SEQ_BLOCK = 1024`, `job_seq(id)` (lines 10-16): Extracts the per-shard sequence number from a packed 64-bit `TimerHandle::id()` to verify warm reuse vs cold re-creation.
  - `wait_for_grace(timer)` (lines 20-43): Polls for up to 3 seconds waiting for the 500ms deferred scheduler reclamation grace period to elapse.
  - `ReclaimerHookReset` RAII guard (lines 45-53): Resets both fault-injection hooks in `Drop` so panics cannot poison subsequent tests.
- **Tests**:
  1. `inline_fallback_when_worker_spawn_disabled_and_recovery_when_reenabled` (lines 56-119): Disables reclaimer worker spawn, verifies scheduling/cancelling falls back to inline pruning (`reclaimer_pending_count() == 0`, `!reclaimer_worker_active()`), then re-enables spawn and confirms a fresh scheduler is created (`job_seq == 1`).
  2. `worker_exit_drains_pending_entries_inline_and_respawns_for_next_wave` (lines 122-177): Forces the reclaimer worker to exit once mid-flight; confirms pending entries are drained inline on exit and the next wave spawns a new worker (`reclaimer_spawn_count() > before`).
  3. `min_heap_reclaims_earliest_ready_entries_while_retaining_later_ones` (lines 180-224): Schedules Wave A and Wave B staggered by 250ms on separate runtimes, verifying the reclaimer's min-heap pops Wave A at ~500ms while retaining Wave B until its own grace deadline.

### `tests/perf_bench.rs` (984 lines, 7 `#[ignore]` benchmarks)

- **Purpose**: Reproducible microbenchmarks and multi-threaded stress benchmarks run manually with `cargo test -p cordis-timer --test perf_bench -- --ignored --nocapture`.
- **Benchmarks**:
  1. `run_perf_benchmarks`: End-to-end throughput of `CronSchedule::parse`, `next_utc_secs_after` (UTC, fixed-offset, DST, IANA), `ExclusionCalendar::next_allowed_*`, and `TimerService` register/cancel/fire loops.
  2. `bench_timer_hot_paths`: Isolates `after_in`, `every_in`, `cancel`, `job(id)`, `jobs()`, and `active_count()` latency.
  3. `bench_contention_and_dispatch`: Multi-threaded contention across shards (concurrent schedule + cancel + dispatch).
  4. `bench_dst_timezone_lookup`: Benchmarks `CronTimeZone::offset_at_utc` and `next_utc_secs_after` across IANA TZif and POSIX DST rules.
  5. `bench_serial_repeat_dispatch`: Measures unified repeat driver dispatch throughput under `OverlapPolicy::Skip`.
  6. `bench_bursty_idle_transitions`: Stresses 0→1→0 active timer transitions and scheduler warm reuse vs grace reclamation.
  7. `bench_reclaim_and_prune_contention`: Measures contention between `prune_if_idle` / reclaimer sweeps and concurrent registrations across multiple runtimes.

### `tests/suite/absolute_oneshot.rs` (353 lines, 7 tests)

- Covers `TimerSchedule::At(i64)` and `TimerService::at_in` / `at_in_with_context`.
- Verifies:
  - Immediate fire vs `MisfirePolicy::Skip` when target timestamp is already in the past.
  - Exact virtual-clock firing and `JobContext::scheduled_fire_time_ms()` parity.
  - Long horizons (>60s `WALL_CLOCK_MAX_SLEEP_CHUNK` drift-check boundaries) alongside 5-minute cron jobs.
  - `pause()` / `resume()` preserving the absolute wall-clock target (rather than shifting by pause duration).
  - Bidirectional `reschedule()` between `TimerSchedule::After` and `TimerSchedule::At`.
  - Interaction with `start_at_ms`, `end_at_ms`, `ExclusionCalendar`, and `jitter`.

### `tests/suite/allow_all_caps.rs` (743 lines, 8 tests)

- Covers `OverlapPolicy::AllowAll` concurrency and queue caps (`max_concurrent_runs`, `max_pending_triggers`).
- Verifies:
  - Zero-cap validation (`ScheduleError::InvalidConcurrencyLimit`).
  - Default and custom `max_concurrent_runs` enforcement, and `max_pending_triggers` buffering + FIFO drain as slots release.
  - Slot release on panic, `Err`, `run_timeout`, `cancel()`, and `drain()`.
  - Multi-threaded overlapping completions racing `is_running()` and `drain()`.
  - Inline `Poll::Ready` drop/removal ordering (`FLAG_RUNNING` cleared and slot evicted cleanly).
  - Immediate `schedule_in` after `drain()` completes.

### `tests/suite/cron_serial_overlap.rs` (436 lines, 2 tests)

- Covers serial `Cron` execution under `OverlapPolicy::Skip` and `OverlapPolicy::BufferOne`.
- Verifies:
  - Exact `JobContext::next_fire_time_ms()` across overlap, pause/resume, and reschedule boundaries.
  - Multi-threaded stress test racing concurrent `reschedule()`, `pause()`, `resume()`, `trigger()`, and `cancel()` on active cron jobs without deadlocks, lost wakeups, or corrupted `next_run()`.

### `tests/suite/exclusion_calendar.rs` (1134 lines, 22 tests)

- Covers `ExclusionCalendar` validation, normalization, wire security, DST edge cases, and live scheduler integration.
- Highlights:
  - Hard-cap enforcement (`MAX_CALENDAR_HOLIDAYS`, `MAX_CALENDAR_DAILY_WINDOWS`, `MAX_CALENDAR_RANGES`, `MAX_CALENDAR_CRON_RULES`) and bounded skip-loop exhaustion (`MAX_CALENDAR_SKIP_ITERATIONS`).
  - `postcard` round-trip, holiday dedup, overnight window splitting/merging, range coalescing, and streaming `size_hint() == None` deserialization rejection at `MAX + 1` elements (lines 670-742).
  - `#[cfg(feature = "cron-tz")]` DST spring-forward gaps (`America/New_York`, `America/Santiago`, `Africa/Cairo`), fall-back folds (`America/New_York`, `Australia/Lord_Howe`), midnight-crossing fall-backs, `exclusion_end_ms` clamping at fall-back boundaries, and jitter clamping before repeated post-transition windows.
  - Overflow safety near `i64::MIN` (lines 966-1014).
  - Multi-minute, multi-hour, weekend, multi-day, multi-month, year-constrained, wrap-around, and all-matching cron exclusion skip-jumps (`match_end_utc_secs`), plus live `Every`/`Cron`/`After` jobs surviving 7,200s blackouts and all 4 `MisfirePolicy` variants never firing inside excluded windows.

### `tests/suite/fixed_delay.rs` (600 lines, 10 tests)

- Covers `TimerSchedule::FixedDelay(Duration)` and `TimerService::fixed_delay_in` / `fixed_delay_in_with_context`.
- Verifies:
  - Post-completion cooldown semantics (next deadline computed from callback completion, not start).
  - `Duration::ZERO` → 1ms clamping and `next_runs()` projection.
  - Rejection of incompatible overlap policies (`AllowAll`, `CancelOther` → `ScheduleError::UnsupportedOverlapPolicy`).
  - Lifecycle events reporting `TimerKind::FixedDelay`.
  - `FailurePolicy::Backoff` + recovery, `ExclusionCalendar` `next_allowed_ms` jumping, `jitter`/`start_at`/`end_at`/`max_runs`, `pause()`/`resume()`, `Every` ↔ `FixedDelay` ↔ `Cron` rescheduling, and `trigger()`/`BufferOne`/`interrupt()`/`drain()`.

### `tests/suite/interrupt.rs` (572 lines, 7 tests)

- Covers `TimerHandle::interrupt()`, `TimerService::interrupt_by_name()`, and `TimerService::interrupt_group()`.
- Verifies:
  - No-op (`false` / `0`) on idle, paused, finished, or cancelled jobs.
  - `Skip` grace-period cooperative cancellation while preserving future schedule cadence.
  - `BufferOne` preserving pending tick/trigger and `max_runs` accounting.
  - `CancelOther` fresh and chained interruption.
  - `AllowAll` aborting all concurrent in-flight runs.
  - One-shot `After` and `At` interruption.

### `tests/suite/lifecycle_events.rs` (794 lines, 8 tests)

- Covers `TimerScheduledEvent`, `TimerStartedEvent`, `TimerCompletedEvent`, `TimerFailedEvent`, `TimerRemovedEvent`, and `TimerRemovalReason`.
- Verifies:
  - Full event sequence across `after_in`, `every_in`, `cron_in`, `schedule_in`, and `try_schedule_in`.
  - Error, panic, and timeout reporting in `TimerFailedEvent` alongside `ErrorEvent`.
  - Wildcard `timer/*` subscriptions, `wait_for_when`, and listener priority ordering.
  - Re-entrant listeners (e.g., rescheduling the same job name inside `TimerRemovedEvent`) without deadlock.
  - Listener panic/error isolation.
  - At-most-once `TimerRemovedEvent` emission across all 6 `TimerRemovalReason` variants (`Completed`, `Cancelled`, `FiberDisposed`, `MaxRuns`, `WindowExpired`, `FailurePolicy`) and deferred eviction while `AllowAll`/`CancelOther` runs are still in flight.

### `tests/suite/memory_reclamation.rs` (389 lines, 8 tests)

- Covers memory reclamation, slab slot recycling, and TLS `CACHED_SCHED` cleanup.
- Verifies:
  - Ephemeral Tokio runtime teardown does not leak `Scheduler` instances via TLS.
  - Burst 512 cancel and burst 512 completion/fiber-disposal reclaim slab slots with ABA-safe generation bumps.
  - 1,000 zero-to-one transitions reuse the warm scheduler within the 500ms grace window.
  - `drain()` detaches immediately; idle schedulers are reclaimed after the 500ms grace window unless in standby.
  - Concurrent lookups on other runtimes are not blocked during `prune_if_idle`, and concurrent scheduling during prune never loses timers.

### `tests/suite/misfire_threshold_and_priority.rs` (390 lines, 5 tests)

- Covers `JobOptions::with_misfire_threshold` and `JobOptions::with_priority`.
- Verifies:
  - Grace window semantics for `At`, `Every`, and `Cron` (overruns within threshold fire normally; overruns beyond threshold apply `Skip` / `Burst` / `FireOnceNow` and multi-period grid alignment).
  - Simultaneous expirations dispatch in ascending `priority` (`i8`) order across `After`, `Cron`, and `Every`, and group cancellation preserves heap ordering after compaction.

### `tests/suite/regressions_and_tzif.rs` (1198 lines, 18 tests)

- Split into two submodules:
  1. `tzif_tests` (`#[cfg(feature = "cron-tz")]`, lines 1-849):
     - Global IANA zone resolution (`America/Mexico_City`, `America/Bogota`, `Asia/Manila`, `Asia/Riyadh`, `Europe/Oslo`, `Africa/Cairo`, `America/Santiago`).
     - Spring-forward gaps, fall-back folds, southern hemisphere transitions, and post-2038 POSIX footer evaluation (year 2050).
     - Subprocess-isolated `TZDIR` tests (preserving `#![forbid(unsafe_code)]` by avoiding `std::env::set_var`) for:
       - Path traversal and malformed TZif rejection (`build_minimal_tzif`).
       - All 22 header/block/flag/footer validation boundaries (`build_tzif_header`) plus boundary-valid v3 TZif.
       - Negative-cache isolation (>1,024 nonexistent zones never evict positive entries) and on-demand disk deserialization.
       - Cold-process deserialization of unlisted disk zones and fallback-table zones with and without `TZDIR`.
       - `#[cfg(unix)]` symlink confinement: internal relative/parent-relative aliases succeed; escaping relative/absolute/intermediate-dir symlinks and mutual/self loops are rejected.
       - Crafted 95-byte `time2 = u32::MAX` and off-by-one truncated TZif payloads rejected without OOM.
     - RFC 8536 permanent-DST, overlapping/abutting POSIX rules, >24h and negative transition times, year-boundary transitions, post-2038 IANA-vs-POSIX fast-path parity (years 2040/2050/2100), and `DstSegmentCache` boundary crossing.
  2. `native_regressions` (`#[cfg(not(target_arch = "wasm32"))]`, lines 851-1198):
     - `reschedule_by_name` no-deadlock on pending eviction, self-eviction past `end_at_ms`, and re-entrant `TimerRemovedEvent` listener.
     - `ScheduledHandle` (`debounce_in`, `throttle_in`) dropping arguments immediately outside a Tokio runtime and during `drain()` without deadlocking on re-entrant `Drop`.
     - `CancelOther` draining on `max_runs`, `end_at_ms`, and mid-run `reschedule()` rejecting mutations (`pause`/`reschedule`/`trigger`) and never resurrecting via `FailurePolicy::Backoff`.

### `tests/suite/sharding.rs` (343 lines, 9 tests)

- Covers multi-shard behavior across `SHARD_COUNT` shards (`fiber_id` routing).
- Verifies:
  - Concurrent `after_in` + `cancel()` global ID uniqueness.
  - First-timer vs fiber-disposal race.
  - Cross-shard `jobs()` sorted by global ID and 1,000-job `jobs_in()`.
  - Cross-shard `by_name` uniqueness & stale entry eviction.
  - Cross-shard group `pause_group` / `resume_group` / `cancel_group` / `drain`.
  - Persistent repeat control transitions, inline `Poll::Ready` vs `Poll::Pending` one-shot dispatch, concurrent named schedule vs prune no-deadlock, and multi-shard single-subscription fiber disposal.

### `tests/suite/standby.rs` (416 lines, 7 tests)

- Covers `TimerService::standby()`, `TimerService::resume_standby()`, and `TimerService::is_standby()`.
- Verifies:
  - Single-shard standby transitions and queuing new registrations without firing.
  - Empty runtime standby retention (standby prevents idle scheduler pruning).
  - Preserving per-job and per-group pause bits across standby/resume.
  - In-flight jobs completing cleanly with `wait_idle()`.
  - Misfire policies and `ExclusionCalendar` evaluation upon `resume_standby()`.
  - `drain()` overriding standby mode.
  - Multi-shard concurrent scheduling and fiber disposal during standby.

### `tests/suite/unified_repeat_driver.rs` (450 lines, 5 tests)

- Covers the unified repeating timer architecture (no per-job driver task).
- Verifies:
  - 2,000 parked repeating/cron timers spawn `<= 16` driver tasks (one per active shard).
  - Overlap, pause/resume, reschedule, and grace-period behavior on the unified driver.
  - Expired `cancel_grace_period` force-aborting callbacks on `cancel()` and fiber disposal.
  - `CancelOther` self-cancel during initial `Poll::Pending` poll clearing `FLAG_RUNNING`.
  - `CancelOther` initial-poll grace wait offloaded off the shard driver so other timers never stall.

### `tests/suite/timer.rs` (5747 lines, 89 tests)

- The largest test module, covering both cross-platform pure cron/DST tests (lines 1-440) and native Tokio scheduler tests (`mod native`, lines 442-5747):
  - **Pure cron & DST tests (lines 19-440)**:
    - Presets (`@yearly`..`@hourly`), named months/weekdays, `?` wildcard, 5/6/7-field Quartz year expressions (`1970..=2099`), extended specifiers (`L`, `L-n`, `LW`, `nW`, `dL`, `d#n`), Vixie OR semantics, leap-year 8-year jumps (2096→2104), pre-1970 timestamps, wrap-around ranges (`22-02`, `NOV-FEB`, `FRI-MON`, `7-2`), `u32` overflow rejection, `all_days_wild` fast-path parity, `postcard` wire bounds.
    - `#[cfg(feature = "cron-tz")]` spring-forward gaps (`ShiftForward` vs `Skip`), fall-back folds (`First` vs `Second` vs `Both`), northern & southern hemispheres, 30m/45m offsets (`Lord_Howe`, `Chatham`), negative DST (`Europe/Dublin`), Julian `J` vs 0-based `n` transitions, POSIX TZ parsing & `postcard` validation.
  - **Native Tokio runtime tests (`mod native`, lines 442-5747)**:
    - `after_in`, `every_in`, `cron_in` basic lifecycle, zero-delay, 1ms clamping, `Duration::MAX`, virtual-clock multi-minute/multi-hour jumps, unreachable cron eviction & `VirtualClock` reset.
    - Panic isolation, `ErrorEvent` delivery, scoped error routing, subprocess stderr fallback check (`CORDIS_TIMER_STDERR_FALLBACK_PROBE`).
    - Fiber scoping, stale-generation contexts, restart isolation, overlapping old-generation abort races, self-disposing timer callbacks without deadlock.
    - Centralized 4-ary min-heap ordering, early preemption, bulk cancellation, `compact_marked`, slab slot reuse ABA safety after `cancel()` and `cancel_fiber()`.
    - `pause()`/`resume()`, `trigger()` deduplication, `jobs()`/`jobs_in()`/`job()`/`active_count()` visibility during in-flight one-shots and multi-threaded driver exit races.
    - Named jobs, execution windows (`start_at_ms`, `end_at_ms`, `max_runs`, point-in-time `start == end`), in-place `reschedule()` / `reschedule_by_name()` across idle/paused/running/triggered states, TLS destructor safety.
    - `MisfirePolicy` (`Delay`, `Skip`, `Burst`, `FireOnceNow`) for both `Every` and `Cron`, `run_timeout` validation & drop verification, bounded drift-free `jitter`.
    - `FailurePolicy` (`StopOnError`, `Backoff` progression/cap/recovery, `max_consecutive_failures` circuit breaker) across `After`, `Every`, `Cron`, `AllowAll`, and `CancelOther`.
    - Job groups (`jobs_in_group`, `pause_group`, `resume_group`, `cancel_group`), `wait_idle()`, `drain()` (idle & timeout).
    - `OverlapPolicy` (`Skip`, `BufferOne`, `CancelOther`, `AllowAll`) including chained predecessor wind-down cancellation, manual trigger preservation without burst storms, and `reschedule` + `trigger` combined.
    - `JobContext` metadata (`job_id`, `name`, `group`, `run_number`, `scheduled_fire_time_ms`, `fire_time_ms`, `previous_fire_time_ms`, `next_fire_time_ms`, `consecutive_failures`, `is_manual_trigger`, `deadline`) and cooperative cancellation (`cancelled()` / `is_cancelled()`).
    - `debounce_in` and `throttle_in` (`ScheduledHandle`): coalescing, leading/trailing edges, payload `Drop` guarantees, re-entrancy from inside callbacks, and fiber disposal.

---

## 3. Redundant / Duplicated Test Code Findings

1. **Duplicated `FakeWireTz` enum** in `crates/cordis-timer/tests/suite/regressions_and_tzif.rs:354-360`, `:372-378`, and `:431-437`: Identical 4-variant helper enum is defined three times inside three separate test functions; can be hoisted once to module scope in `tzif_tests`.
2. **Duplicated Howard Hinnant civil-year derivation** in `crates/cordis-timer/tests/suite/exclusion_calendar.rs:837-848` and `:991-1001`: The same 10-line epoch-day-to-year/DOY conversion is copy-pasted in two tests; can be extracted into a small helper in `tests/suite/common.rs`.
3. **Duplicated `clock_now_ms` probe** in `crates/cordis-timer/tests/suite/timer.rs:2318-2320`, `:2362-2364`, `:2441-2443` and `crates/cordis-timer/tests/suite/lifecycle_events.rs:677-682`: Both files already have access to `crate::common::clock_now_ms`, yet inline the same 3-line `after_in(Duration::ZERO)` probe.
4. **Duplicated `DropFlag` helper struct** in `crates/cordis-timer/tests/suite/timer.rs:2378-2383`, `:3794-3799`, and `:4166-4171`: Three identical `struct DropFlag(Arc<AtomicBool>)` definitions inside `mod native`; can be hoisted once inside `mod native`.
5. **Duplicated `job_seq` / `wait_for_grace` helpers** in `crates/cordis-timer/tests/reclaimer_fallback.rs:10-43` and `crates/cordis-timer/tests/suite/memory_reclamation.rs:172-183`: Both tests duplicate the bit-shift ID decoding (`JOB_SEQ_SHIFT = 29`) and grace-window polling loop (justifiable only partially because `reclaimer_fallback.rs` is a separate test binary, though a shared `tests/common_reclaim.rs` or `#[path]` include would eliminate the duplication).

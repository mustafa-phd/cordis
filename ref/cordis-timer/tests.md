# `crates/cordis-timer/tests/` — Integration Tests & Benchmarks Reference

This document covers every test file under `crates/cordis-timer/tests/` (25 files total): the unified integration suite (`tests/suite/`, 23 files), the standalone reclaimer fallback harness (`tests/reclaimer_fallback.rs`), and the `#[ignore]` performance benchmark suite (`tests/perf_bench.rs`).

## 1. Test Binaries & Module Hierarchy

```text
crates/cordis-timer/tests/
├── reclaimer_fallback.rs              (dedicated process for global reclaimer worker fault-injection)
├── perf_bench.rs                      (#[ignore] micro + contention + reclaim benchmarks)
└── suite/
    ├── main.rs                        (single unified integration test binary)
    ├── common.rs                      (shared UTC/clock/async/fiber helpers)
    ├── absolute_oneshot.rs            (TimerSchedule::At, drift checks, past-due policies)
    ├── allow_all_caps.rs              (max_concurrent_runs, max_pending_triggers, races)
    ├── async_sleep_interval.rs        (async sleep/interval helpers)
    ├── backfill.rs                    (backfill / catch-up scheduling tests)
    ├── buffer_all.rs                  (OverlapPolicy::BufferAll & max_buffered_runs)
    ├── cron_oracle.rs                 (cross-platform cron oracle verification)
    ├── cron_serial_overlap.rs         (Cron Skip/BufferOne next_fire_time & multi-thread races)
    ├── fixed_delay.rs                 (TimerSchedule::FixedDelay cooldown, backoff, reschedule)
    ├── interrupt.rs                   (interrupt / interrupt_by_name / interrupt_group across policies)
    ├── lifecycle_events.rs            (Timer*Event emission, re-entrancy, at-most-once removal)
    ├── live_options.rs                (JobOptionsUpdate in-place mutations)
    ├── memory_reclamation.rs          (TLS cleanup, slab slot reuse, grace-period prune, races)
    ├── misfire_and_veto.rs            (misfire & veto semantics)
    ├── misfire_threshold_and_priority.rs (misfire_threshold grace window & priority ordering)
    ├── regressions_and_tzif.rs        (native regression tests; legacy filename retained after tz/ removal)
    ├── replace_existing.rs            (JobOptions::replace_existing atomic replacement)
    ├── retry_policy.rs                (RetryPolicy bounded per-occurrence retries)
    ├── sharding.rs                    (multi-shard IDs, cross-shard lookup/group/drain, disposal)
    ├── standby.rs                     (standby/resume transitions, pause preservation, drain override)
    ├── timer.rs                       (core cron, scheduler, overlap, backoff, debounce/throttle)
    └── unified_repeat_driver.rs       (2,000 parked jobs <= 16 drivers, grace abort, CancelOther offload)
```

### Shared Test Harnesses Imported via `#[path]`

`tests/suite/main.rs` mounts the workspace-level async test helper from `tests/common_async.rs` (`#[cfg(not(target_arch = "wasm32"))]`).

Only `common`, `cron_oracle`, `regressions_and_tzif`, and `timer` are compiled on `wasm32` (exercising pure cron logic without Tokio); the remaining 18 runtime-dependent modules are gated on `#[cfg(not(target_arch = "wasm32"))]`.

---

## 2. File-by-File Breakdown

### `tests/suite/main.rs` (48 lines)

- **Purpose**: Consolidates all 21 integration test modules into a single Cargo test binary to avoid compiling and linking separate executables.
- **Structure**: Mounts `common_async` (non-WASM), `common`, `cron_oracle`, `regressions_and_tzif`, `timer`, and the 18 non-WASM runtime feature modules (`absolute_oneshot`, `allow_all_caps`, `async_sleep_interval`, `backfill`, `buffer_all`, `cron_serial_overlap`, `fixed_delay`, `interrupt`, `lifecycle_events`, `live_options`, `memory_reclamation`, `misfire_and_veto`, `misfire_threshold_and_priority`, `replace_existing`, `retry_policy`, `sharding`, `standby`, `unified_repeat_driver`).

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
  1. `run_perf_benchmarks`: End-to-end throughput of `CronSchedule::parse`, `next_utc_secs_after` (UTC & fixed-offset), and `TimerService` register/cancel/fire loops.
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
  - Interaction with `start_at_ms`, `end_at_ms`, and `jitter`.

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

### `tests/suite/fixed_delay.rs` (600 lines, 10 tests)

- Covers `TimerSchedule::FixedDelay(Duration)` and `TimerService::fixed_delay_in` / `fixed_delay_in_with_context`.
- Verifies:
  - Post-completion cooldown semantics (next deadline computed from callback completion, not start).
  - `Duration::ZERO` → 1ms clamping and `next_runs()` projection.
  - Rejection of incompatible overlap policies (`AllowAll`, `CancelOther` → `ScheduleError::InvalidOverlapPolicy`).
  - Lifecycle events reporting `TimerKind::FixedDelay`.
  - `FailurePolicy::Backoff` + recovery, `jitter`/`start_at`/`end_at`/`max_runs`, `pause()`/`resume()`, `Every` ↔ `FixedDelay` ↔ `Cron` rescheduling, and `trigger()`/`BufferOne`/`interrupt()`/`drain()`.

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

### `tests/suite/regressions_and_tzif.rs`

- Retains the legacy module filename after the `tz/` subsystem removal; contains `native_regressions` (`#[cfg(not(target_arch = "wasm32"))]`) covering:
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
  - Misfire policies upon `resume_standby()`.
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
  - **Pure cron tests**:
    - Presets (`@yearly`..`@hourly`), named months/weekdays, `?` wildcard, 5/6/7-field Quartz year expressions (`1970..=2099`), extended specifiers (`L`, `L-n`, `LW`, `nW`, `dL`, `d#n`), Vixie OR semantics, leap-year 8-year jumps (2096→2104), pre-1970 timestamps, wrap-around ranges (`22-02`, `NOV-FEB`, `FRI-MON`, `7-2`), `u32` overflow rejection, `all_days_wild` fast-path parity, `postcard` wire bounds.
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

1. **Duplicated `clock_now_ms` probe** in `crates/cordis-timer/tests/suite/lifecycle_events.rs`: Inlines a local `clock_now_ms` closure despite `crate::common::clock_now_ms` already existing.
2. **Duplicated `DropFlag` helper struct** in `crates/cordis-timer/tests/suite/timer.rs`: Three identical `struct DropFlag(Arc<AtomicBool>)` definitions inside `mod native`; can be hoisted once inside `mod native`.
3. **Duplicated `job_seq` / `wait_for_grace` helpers** in `crates/cordis-timer/tests/reclaimer_fallback.rs` and `crates/cordis-timer/tests/suite/memory_reclamation.rs`: Both tests duplicate the bit-shift ID decoding (`JOB_SEQ_SHIFT = 29`) and grace-window polling loop (justifiable only partially because `reclaimer_fallback.rs` is a separate test binary, though a shared `tests/common_reclaim.rs` or `#[path]` include would eliminate the duplication).

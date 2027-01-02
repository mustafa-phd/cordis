# `cordis-timer` — Timer Service, Public Types & Handles (`src/service/`)

> Back to crate index: [`../cordis-timer.md`](../cordis-timer.md)

The `service` module is compiled on all non-WASM targets (`#[cfg(not(target_arch = "wasm32"))]`) and exposes the public `TimerService` (`Service::NAME = "std:timer"`), `ScheduledHandle` (debounce/throttle), `TimerHandle`, `JobContext`, configuration/event types, and delegates execution to `src/service/scheduler/` (documented in [`scheduler.md`](scheduler.md)).

---

## 1. File Map & Internal Communication

| File                    | Lines | Responsibility                                                                                                                                                                                                                                                                               |
| ----------------------- | ----- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/service/mod.rs`    | 427   | `TimerService`, `Service` impl, `ScheduledHandle<T>` / `ScheduledInner<T>` (debounce & throttle), scheduling wrappers (`after_in`, `at_in`, `every_in`, `fixed_delay_in`, `cron_in`, `schedule_in`, `try_schedule_in` + `_with_context` variants), query/group/standby/drain APIs.           |
| `src/service/types.rs`  | 270   | Default constants, `TimerKind`, `MisfirePolicy`, `FailurePolicy`, `OverlapPolicy`, `JobOptions` (+ builder setters), `TimerSchedule`, `ScheduleError`, `DrainOutcome`, `TimerFailureReason`, `TimerRemovalReason`, lifecycle event payloads & `event_key!` declarations, and `emit_removed`. |
| `src/service/handle.rs` | 457   | Job flag constants, `JobContext`, `VirtualClock`, `JobExtra`, `ActiveCancelHandle`, `JobState`, and `TimerHandle` (introspection, pause/resume/trigger/interrupt/reschedule/cancel/`next_runs`).                                                                                             |

**Cross-crate consumers**:

- `crates/cordis-cli/src/runtime/mod.rs:539`: registers `Arc::new(cordis_timer::TimerService)` as `"@cordisjs/timer"`.
- `crates/cordis-package-wasm/src/bridges/timer.rs`: uses `TimerService`, `TimerHandle`, `TimerKind`, and `CronSchedule` to bridge host timers into WASM plugins.

---

## 2. `crates/cordis-timer/src/service/mod.rs`

### Imports & Internal Wiring

- Submodules: `mod handle; mod scheduler; mod types;`.
- Re-exports `JobContext`, `TimerHandle`, `#[doc(hidden)] __reclaim_test`, and all public types/constants/events from `types`.
- Imports `cordis_core::{AbortSignal, AbortSubscription, BoxFuture, Context, CoreError, Service, lock::lock}`, `tokio::time::Instant`, and scheduler internals.

### Debounce & Throttle (`ScheduledState`, `ScheduledInner`, `ScheduledHandle`, `lines 27-190`)

- **`ScheduledState<T>`**: tracks `disposed`, `pending_arg: Option<T>`, `timer: Option<TimerHandle>`, `timer_gen: u64` (guards against stale firing callbacks after cancel/reset), `last_invoked: Option<Instant>`, and `abort_sub: Option<AbortSubscription>`.
- **`ScheduledInner<T>`**:
  - `trailing_mode: Option<bool>`: `None` = debounce; `Some(false)` = leading-only throttle; `Some(true)` = leading + trailing throttle.
  - `new`: subscribes to `ctx.fiber().signal().on_abort_scoped` via a `Weak<Self>` so fiber disposal automatically cancels pending timers without creating a reference cycle.
  - `arm_timer`: reuses an existing active `TimerHandle` via `reschedule(TimerSchedule::After(delay))` for debounce (avoiding slot churn) or spawns a new `TimerService.after_in` timer gated by `timer_gen`.
  - `call(arg)`:
    - Fast atomic `disposed` check before acquiring `state` lock.
    - **Debounce (`None`)**: arms/reschedules timer for `self.delay` and replaces `pending_arg`.
    - **Throttle (`Some(trailing)`)**: if `delay` has elapsed since `last_invoked`, cancels any pending timer, releases the lock before invoking `(self.callback)(arg)` (preventing re-entrancy deadlocks), and records `last_invoked = Some(now)`. Otherwise, if `trailing`, arms a timer for the remaining window `rem` and buffers the latest `arg`.
    - `finish_drop` always drops replaced arguments, old timers, and abort subscriptions **outside** the mutex lock.
- **`ScheduledHandle<T>`**: `Clone`, `Debug`, `call(arg)`, `cancel()`, `dispose()` (alias), `is_disposed()`.

### `TimerService` (`lines 191-426`)

- Zero-sized `#[derive(Debug, Default, Clone, Copy)] pub struct TimerService;` implementing `cordis_core::Service` with `const NAME: &'static str = "std:timer"` and `type Metadata = ()`.
- Macros `oneshot_in_pair!` (`lines 197-208`) and `repeat_in_pair!` (`lines 209-219`) generate the ergonomic default-option scheduling pairs:
  - One-shot: `after_in` / `after_in_with_context`, `at_in` / `at_in_with_context` (silently return an empty `TimerHandle(None)` on error).
  - Repeating: `every_in` / `every_in_with_context`, `fixed_delay_in` / `fixed_delay_in_with_context`, `cron_in` / `cron_in_with_context` (clamp periods to `MIN_INTERVAL = 1ms`).
- Full-option scheduling (`lines 254-300`):
  - `schedule_in`, `schedule_in_with_context` (infallible `()`) and `try_schedule_in`, `try_schedule_in_with_context` (fallible `Result<(), E: Into<CoreError>>`).
  - All route through `schedule_inner`, which calls `validate_options(options)?`, rejects `OverlapPolicy::AllowAll | CancelOther` on `TimerSchedule::FixedDelay` (`ScheduleError::InvalidOverlapPolicy`), applies `apply_cron_options` for `Cron`, and dispatches to `schedule_after_job` or `schedule_repeat_job`.
- Lookup & named control (`lines 301-322`): `job(id)`, `job_by_name(name)`, `has_job(name)`, `cancel_by_name(name)`, `interrupt_by_name(name)`, `reschedule_by_name(name, schedule)`.
- Group control (`lines 323-346`): `pause_group`, `resume_group`, `cancel_group`, `interrupt_group`.
- Introspection (`lines 347-403`):
  - `active_count()`: sums `shard.sync.active_count` across `used_shards`.
  - `jobs()`, `jobs_in(ctx)`, `jobs_in_group(group)`: traverse intrusive linked lists (`LIST_ACTIVE`, `LIST_FIBER`, `LIST_GROUP`) via `collect_jobs`. Because items are prepended to list heads, `collect_jobs` calls `out.reverse()` (restoring insertion order in O(N) for single-shard lists) and only sorts by `id` when `shards_matched > 1 && !out.is_sorted_by_key(TimerHandle::id)`.
- Global lifecycle (`lines 404-421`): `standby()`, `resume_all()`, `is_standby()`, `wait_idle(timeout)`, `drain(timeout)`.

---

## 3. `crates/cordis-timer/src/service/types.rs`

### Constants (`lines 14-20`)

- `DEFAULT_MAX_CONCURRENT_RUNS = 64` (fail-closed cap for `OverlapPolicy::AllowAll`).
- `DEFAULT_MAX_PENDING_TRIGGERS = 64` (fail-closed queue cap for manual triggers under `AllowAll`).
- `DEFAULT_MISFIRE_THRESHOLD = Duration::ZERO`.
- `DEFAULT_PRIORITY = 0` (lower numeric value = higher priority).

### Enums & Configuration (`lines 23-201`)

- `TimerKind` (`#[repr(u8)]`): `After = 0`, `Every = 1`, `Cron = 2`, `At = 3`, `FixedDelay = 4`.
- `MisfirePolicy`: `Delay`, `Skip`, `Burst`, `FireOnceNow`.
- `FailurePolicy`: `Continue` (default), `StopOnError`, `Backoff { initial_delay, max_delay, multiplier }`.
- `OverlapPolicy`: `Skip` (default), `BufferOne`, `BufferAll`, `CancelOther`, `AllowAll`.
- `JobOptions`: 21 fields (`name`, `replace_existing`, `group`, `max_runs`, `start_at_ms`, `end_at_ms`, `misfire`, `misfire_threshold`, `priority`, `run_timeout`, `jitter`, `initial_delay`, `failure_policy`, `retry_policy`, `max_consecutive_failures`, `pause_after_consecutive_failures`, `overlap`, `cancel_grace_period`, `max_concurrent_runs`, `max_pending_triggers`, `max_buffered_runs`), with builder setters generated by `job_option_setters!`, plus `JobOptionsUpdate` for live in-place updates.
- `TimerSchedule`: `After(Duration)`, `Every(Duration)`, `Cron(CronSchedule)`, `At(i64)`, `FixedDelay(Duration)`.
- `ScheduleError`: 11 variants (`DuplicateName`, `InvalidWindow`, `InvalidTimeout`, `InactiveContext`, `RuntimeUnavailable`, `UnsupportedReschedule`, `InvalidFailurePolicy`, `InvalidRetryPolicy`, `InvalidOverlapPolicy`, `InvalidConcurrencyLimit`, `Draining`), implementing `Display` and `std::error::Error`.
- `DrainOutcome`: `Idle`, `TimedOut { remaining: usize }` with `is_idle()`.
- `TimerFailureReason`: `Error(String)`, `Panic(String)`, `Timeout(Duration)`.
- `TimerRemovalReason` (`#[repr(u8)]`): `Completed = 1`, `Cancelled = 2`, `FiberDisposed = 3`, `MaxRuns = 4`, `FailureStopped = 5`, `Drained = 6`.

### Lifecycle Events & `emit_removed` (`lines 202-269`)

- `define_timer_event_payloads!` generates `TimerStartedPayload`, `TimerCompletedPayload`, `TimerFailedPayload`, `TimerRemovedPayload`, each sharing `(job_id, name, group, kind, timestamp_ms)` plus event-specific fields.
- `cordis_core::event_key!` registers `"timer/started"`, `"timer/completed"`, `"timer/failed"`, and `"timer/removed"`.
- `emit_removed(sched_opt, shard_opt, ctx, state)` (`lines 249-269`): uses an atomic double-checked `FLAG_REMOVAL_EMITTED` bit (`Relaxed` fast-check + `fetch_or(..., AcqRel)`) to guarantee at-most-once `"timer/removed"` emission even under concurrent cancellation, eviction, and completion. Lazily builds the payload inside `ctx.emit_with` so there is zero timestamp/clone work if no listeners are attached.

---

## 4. `crates/cordis-timer/src/service/handle.rs`

### Atomic Flag Bits & Utilities (`lines 17-38`)

- `FLAG_CANCELLED = 1`, `FLAG_FINISHED = 2`, `FLAG_PAUSED = 4`, `FLAG_RUNNING = 8`, `FLAG_COUNTED = 16`, `FLAG_EVICTED = 32`, `FLAG_STOPPED = 64`, `FLAG_REMOVAL_EMITTED = 128`.
- `NONE_TS = i64::MIN` (sentinel for `Option<i64>` stored in `AtomicI64`, decoded by `load_ts`).
- `wait_until(notify, cond)` (`lines 31-38`): lost-wakeup-free async waiter pattern — pins `notify.notified()`, calls `.enable()` before re-checking `cond()`, then `.await`s.

### `JobContext` (`lines 40-105`)

- `Clone` wrapper around `Arc<JobContextInner>` passed to `*_with_context` jobs.
- Exposes `job_id`, `run_number`, `scheduled_fire_time_ms`, `fire_time_ms`, `previous_fire_time_ms`, `next_fire_time_ms`, `consecutive_failures`, `is_manual_trigger`, `deadline`, `name`, `group`, `is_cancelled`, and `async fn cancelled(&self)` (backed by `wait_until` on `cancel_notify`).
- `cancel()` (`line 85`): atomically flips `cancelled` and calls `notify_waiters()` once.

### `VirtualClock` (`lines 107-166`)

- Bridges Tokio's monotonic `Instant` (which may be paused/auto-advanced in tests via `tokio::time::pause()`) with real wall-clock epoch milliseconds (`cordis_core::now_epoch_ms()`):
  - Captures `(origin_tokio, origin_std, origin_epoch_ms)` at scheduler creation.
  - `rebase_if_skewed(now)` (`lines 128-138`): when the scheduler wakes after an idle period and `tokio` time jumped ahead of `std::time::Instant` by `>= 5s` (e.g., Tokio auto-advance across tests or OS sleep), records `skew_secs` so wall-clock epoch calculation stays anchored.
  - `now_ms_impl(now, force)` (`lines 143-165`): computes `tokio_ms` using `subsec_nanos().div_ceil(1_000_000)` (rounding up sub-ms so wall-clock targets don't wake 1ms early), periodically (at most once per 1000ms, or when `force == true` for wall-clock shards) measures system clock drift against `origin_std.elapsed()`, and updates `drift_ms` if `|measured - prev| >= 50ms` (NTP step / clock jump detection).

### `JobExtra`, `ActiveCancelHandle`, and `JobState` (`lines 168-358`)

- `JobExtra`: heap-allocated only when `JobOptions != JobOptions::default()`, keeping the common-case `JobState` small. Holds `name: Option<Arc<str>>`, `group: Option<Arc<str>>`, `options: JobOptions`, and `allow_all_active: AtomicUsize`.
- `ActiveCancelHandle`: pairs `run_gen: u64` with `preempted`/`finished` atomics + `Notify`s for `OverlapPolicy::CancelOther` preemption chaining.
- `try_acquire_allow_all` / `release_allow_all_counter`: CAS-bounded concurrency limiter for `OverlapPolicy::AllowAll` (`SeqCst` on release to synchronize with `FLAG_STOPPED` checks in `RepeatRunGuard::drop`).
- `JobState`: lock-free atomic state shared between `TimerHandle` and `JobRecord` in the shard:
  - `interrupt()`: verifies `is_active() && is_running()`, bumps `interrupt_gen`, issues `fence(SeqCst)`, and wakes `cancel_notify` waiters.
  - `transition_flags(set_mask, clear_mask)`: lock-free CAS loop via `AtomicU8::try_update`.
  - `defers_schedule_while_running(flags)`: returns `true` if running and one-shot or serial (`Skip`/`BufferOne`), telling pause/resume/reschedule not to re-insert into the heap until the in-flight run finishes.
  - `record_run(ts_ms)`: atomically swaps `previous_run_ms` and increments `runs`.
  - `finish_oneshot` & `mark_terminal`: atomically update flags, decrement `shard.sync.active_count` (if `FLAG_COUNTED` was set), decrement `sched.sync.running_count` + wake `idle_notify`, and wake `cancel_notify` waiters.

### `TimerHandle` (`lines 360-456`)

- `TimerHandle(Option<Arc<JobState>>)`: `None` represents a no-op/rejected handle from convenience methods (`after_in`, etc.).
- Option getters generated by `timer_handle_opt_getters!`, state/control methods generated by `field_getters!` (`id`, `name`, `group`, `kind`, `is_cancelled`, `is_active`, `is_paused`, `is_running`, `next_run`, `previous_run`, `runs`, `error_count`, `consecutive_failures`, `last_error_at`, `last_run_duration`, `pause`, `resume`, `trigger`, `interrupt`).
- `cancel()` / `dispose()`: sets `TimerRemovalReason::Cancelled`, calls `mark_terminal(FLAG_CANCELLED, ...)`, and calls `shard.remove_job_fast` if not already evicted.
- `reschedule(schedule)`: delegates to `Shard::reschedule_job`.
- `next_runs(count)` (`lines 436-455`): previews up to `count` future fire timestamps (clamped by `max_runs - runs` and `end_at_ms`), cloning `RepeatSpec` out of the shard lock and iterating `spec.next_fire_ms` lock-free.

---
sidebarTitle: Timer
description: API reference for cordis-timer — fiber-scoped Tokio timers (TimerService, TimerHandle, TimerSchedule, JobOptions) and zero-dependency CronSchedule.
---

# `cordis-timer`

The `cordis-timer` crate provides the `"std:timer"` `Service` (`TimerService`) backed by a centralized per-runtime Tokio timer driver, plus a zero-dependency bitmask `CronSchedule` parser (WASM-compatible, with optional IANA/POSIX timezone and DST support behind the `cron-tz` feature). Every scheduled timer is scoped to the calling `Context`'s fiber and cancels automatically when that fiber unloads or disposes.

## `TimerService`

`TimerService` is a stateless `Copy` unit struct implementing `cordis_core::Service` with `const NAME: &'static str = "std:timer"`.

### Scheduling Methods

| Method            | Signature                                                                                                                                                               | Description                                                                                                                                     |
| ----------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `after_in`        | `pub fn after_in<Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, delay: Duration, task: Fut) -> TimerHandle`                                           | Runs `task` once after `delay`, cancelling automatically if `ctx`'s fiber disposes first.                                                       |
| `every_in`        | `pub fn every_in<F, Fut>(&self, ctx: &Context, period: Duration, task: F) -> TimerHandle`                                                                               | Runs `task` repeatedly every `period` (clamped to `>= 1ms`) with non-overlapping `MisfirePolicy::Delay`.                                        |
| `cron_in`         | `pub fn cron_in<F, Fut>(&self, ctx: &Context, schedule: CronSchedule, task: F) -> TimerHandle`                                                                          | Runs `task` on every instant matching `schedule` (default `MisfirePolicy::Skip`), cancelling on fiber disposal.                                 |
| `schedule_in`     | `pub fn schedule_in<F, Fut>(&self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F) -> Result<TimerHandle, ScheduleError>`                         | Schedules a one-shot, interval, or cron job with full `JobOptions` validation.                                                                  |
| `try_schedule_in` | `pub fn try_schedule_in<F, Fut, E: Into<CoreError>>(&self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F) -> Result<TimerHandle, ScheduleError>` | Fallible counterpart to `schedule_in` for callbacks returning `Result<(), E>`, integrating with `FailurePolicy` and `max_consecutive_failures`. |

### Lookup, Group & Lifecycle Methods

| Method                                          | Signature                                                                                              | Description                                                                                                                                                                                                       |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `job`                                           | `pub fn job(&self, id: u64) -> Option<TimerHandle>`                                                    | Looks up an active job by numeric ID.                                                                                                                                                                             |
| `job_by_name`                                   | `pub fn job_by_name(&self, name: &str) -> Option<TimerHandle>`                                         | O(1) lookup of an active job by unique name.                                                                                                                                                                      |
| `has_job`                                       | `pub fn has_job(&self, name: &str) -> bool`                                                            | Returns `true` if an active job with `name` exists.                                                                                                                                                               |
| `cancel_by_name`                                | `pub fn cancel_by_name(&self, name: &str) -> bool`                                                     | Cancels the active job registered under `name`.                                                                                                                                                                   |
| `reschedule_by_name`                            | `pub fn reschedule_by_name(&self, name: &str, schedule: TimerSchedule) -> Result<bool, ScheduleError>` | Reschedules a named job in place.                                                                                                                                                                                 |
| `jobs` / `jobs_in` / `jobs_in_group`            | `-> Vec<TimerHandle>`                                                                                  | Lists active jobs on the current runtime, in a specific `Context`'s fiber, or in a logical group (sorted by ID).                                                                                                  |
| `pause_group` / `resume_group` / `cancel_group` | `(&self, group: &str) -> usize`                                                                        | Bulk-pauses, resumes, or cancels all active jobs in `group`, returning the affected count.                                                                                                                        |
| `wait_idle`                                     | `pub async fn wait_idle(&self, timeout: Option<Duration>) -> bool`                                     | Awaits all currently running callbacks without rejecting new schedules; returns `false` on timeout.                                                                                                               |
| `drain`                                         | `pub async fn drain(&self, timeout: Option<Duration>) -> DrainOutcome`                                 | Gracefully shuts down the scheduler: rejects new schedules (`ScheduleError::Draining`), cancels queued triggers, and awaits in-flight callbacks (`DrainOutcome::Idle` or `DrainOutcome::TimedOut { remaining }`). |
| `active_count`                                  | `pub fn active_count(&self) -> usize`                                                                  | Returns the number of currently active timer jobs on the current Tokio runtime.                                                                                                                                   |

## `TimerHandle`

| Method                                                    | Return Type                                                   | Description                                                                                   |
| --------------------------------------------------------- | ------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `id` / `name` / `group` / `kind`                          | `u64` / `Option<&str>` / `Option<&str>` / `Option<TimerKind>` | Job identity and kind (`TimerKind::After`, `Every`, or `Cron`).                               |
| `cancel` / `dispose`                                      | `()`                                                          | Immediately cancels the timer job (`dispose` is an alias for `cancel`).                       |
| `pause` / `resume`                                        | `bool`                                                        | Pauses or resumes scheduled firing.                                                           |
| `trigger`                                                 | `bool`                                                        | Fires the callback immediately on demand (even while paused).                                 |
| `reschedule`                                              | `Result<(), ScheduleError>`                                   | Updates the active job's `TimerSchedule` in place while preserving ID, name, and run counter. |
| `is_active` / `is_cancelled` / `is_paused` / `is_running` | `bool`                                                        | Lock-free state queries.                                                                      |
| `next_run` / `next_runs(count)` / `previous_run`          | `Option<i64>` / `Vec<i64>` / `Option<i64>`                    | UTC millisecond timestamps for upcoming and previous runs.                                    |
| `runs` / `error_count` / `consecutive_failures`           | `u64`                                                         | Execution and failure counters.                                                               |
| `last_error_at` / `last_run_duration`                     | `Option<i64>` / `Option<Duration>`                            | Timestamp of last failure and duration of last completed run.                                 |

## `TimerSchedule`, `JobOptions` & Policies

```rust
pub enum TimerSchedule {
  After(Duration),
  Every(Duration),
  Cron(CronSchedule),
}
```

`JobOptions` builders:

- `.with_name(impl Into<String>)` — unique job name (`ScheduleError::DuplicateName` on collision)
- `.with_group(impl Into<String>)` — logical group key for bulk operations
- `.with_max_runs(u64)` — stop automatically after `N` executions
- `.with_start_at_ms(i64)` / `.with_end_at_ms(i64)` — inclusive UTC millisecond window (`ScheduleError::InvalidWindow` if `start_at_ms > end_at_ms`)
- `.with_misfire(MisfirePolicy)` — `Delay`, `Skip`, `Burst`, or `FireOnceNow`
- `.with_run_timeout(Duration)` — per-run timeout (must be non-zero; hung callbacks drop and report `CoreError::Timeout`)
- `.with_jitter(Duration)` — bounded drift-free schedule jitter in `[0, jitter]`
- `.with_failure_policy(FailurePolicy)` — `Continue` (default), `StopOnError`, or `Backoff { initial_delay, max_delay, multiplier }`
- `.with_max_consecutive_failures(u64)` — circuit breaker stopping a repeating job after `N` consecutive failures
- `.with_timezone(CronTimeZone)` / `.with_dst_policy(DstPolicy)` _(requires `cron-tz` feature)_

## `CronSchedule`

Supports 5-field (`min hour dom month dow`) and 6-field (`sec min hour dom month dow`) cron expressions, aliases (`@yearly`, `@monthly`, `@weekly`, `@daily`, `@hourly`), and fixed UTC offsets or DST-aware timezones (`cron-tz` feature):

| Method                                                    | Signature                                                                               | Description                                                                                                                                      |
| --------------------------------------------------------- | --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `CronSchedule::parse`                                     | `pub fn parse(expr: &str) -> Result<Self, CronError>`                                   | Parses a UTC cron expression (also implements `FromStr`).                                                                                        |
| `CronSchedule::parse_with_offset`                         | `pub fn parse_with_offset(expr: &str, utc_offset_secs: i32) -> Result<Self, CronError>` | Parses a cron expression evaluated at a fixed UTC offset (`MIN_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS`).                                          |
| `CronSchedule::parse_with_timezone` / `parse_in_timezone` | _(feature `cron-tz`)_                                                                   | Parses a cron expression with a `CronTimeZone` (`Utc`, `FixedOffset(i32)`, or `Dst(DstRule)`) and `DstPolicy` (`DstGapPolicy`, `DstFoldPolicy`). |
| `next_utc_secs_after` / `next_utc_millis_after`           | `(&self, after: i64) -> Option<i64>`                                                    | Computes the next matching firing instant strictly after the given Unix timestamp.                                                               |
| `expression` / `utc_offset_secs`                          | `&str` / `i32`                                                                          | Inspects the source expression and UTC offset.                                                                                                   |

## Example

```rust
use std::sync::{
  Arc,
  atomic::{AtomicU32, Ordering},
};
use std::time::Duration;
use cordis_core::{Context, CoreError};
use cordis_timer::{CronSchedule, FailurePolicy, JobOptions, MisfirePolicy, TimerSchedule, TimerService};

async fn timer_example() -> Result<(), CoreError> {
  let ctx = Context::new();
  ctx.provide(Arc::new(TimerService))?;

  let timer = ctx.service::<TimerService>()?;
  let ticks = Arc::new(AtomicU32::new(0));

  // Simple repeating interval scoped to `ctx`
  let t = Arc::clone(&ticks);
  let interval = timer.every_in(&ctx, Duration::from_secs(5), move || {
    let t = Arc::clone(&t);
    async move {
      t.fetch_add(1, Ordering::Relaxed);
    }
  });

  // Named cron job with misfire policy, run timeout, and backoff on error
  let cron = CronSchedule::parse("*/15 * * * *").map_err(|e| CoreError::custom(e.to_string()))?;
  let _job = timer
    .try_schedule_in(
      &ctx,
      TimerSchedule::Cron(cron),
      JobOptions::new()
        .with_name("cleanup")
        .with_group("maintenance")
        .with_misfire(MisfirePolicy::Skip)
        .with_run_timeout(Duration::from_secs(30))
        .with_failure_policy(FailurePolicy::Backoff {
          initial_delay: Duration::from_secs(2),
          max_delay: Duration::from_secs(60),
          multiplier: 2,
        }),
      || async { Ok::<(), CoreError>(()) },
    )
    .map_err(|e| CoreError::custom(e.to_string()))?;

  interval.cancel();
  Ok(())
}
```

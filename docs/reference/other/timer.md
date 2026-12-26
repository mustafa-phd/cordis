---
sidebarTitle: Timer
---

# `cordis-timer`

The `cordis-timer` crate provides fiber-scoped Tokio timers (`TimerService`, registered under `Service::NAME = "std:timer"`) and a zero-dependency bitmask cron scheduler (`CronSchedule`). Every timer scheduled against a [`Context`](../cordis/context.md) is automatically cancelled when that context's [`Fiber`](../cordis/fiber.md) unloads or disposes.

## Quick Example

```rust
use std::sync::Arc;
use std::time::Duration;
use cordis_core::Context;
use cordis_timer::{CronSchedule, JobOptions, TimerSchedule, TimerService};

async fn schedule_jobs(ctx: &Context) -> Result<(), Box<dyn std::error::Error>> {
    let timers = Arc::new(TimerService);
    ctx.provide(Arc::clone(&timers))?;

    // One-shot timer
    let _once = timers.after_in(ctx, Duration::from_secs(5), async {
        // runs once after 5s unless the fiber disposes first
    });

    // Named cron job with options
    let cron = CronSchedule::parse("*/5 * * * *")?;
    let handle = timers.try_schedule_in(
        ctx,
        TimerSchedule::Cron(cron),
        JobOptions::new().with_name("cleanup").with_group("maintenance"),
        || async { Ok::<(), std::io::Error>(()) },
    )?;

    assert!(handle.is_active());
    Ok(())
}
```

## `TimerService` (`std:timer`)

`TimerService` implements `cordis_core::Service` with `const NAME: &'static str = "std:timer";` and `type Metadata = ();` (available on non-`wasm32` targets).

### Scheduling Methods

| Method            | Signature                                                                                                                                                       | Description                                                                                                     |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `after_in`        | `pub fn after_in<Fut>(&self, ctx: &Context, delay: Duration, task: Fut) -> TimerHandle`                                                                         | Schedules a one-shot timer firing after `delay`.                                                                |
| `every_in`        | `pub fn every_in<F, Fut>(&self, ctx: &Context, period: Duration, task: F) -> TimerHandle`                                                                       | Schedules a repeating interval timer (clamped to at least 1ms).                                                 |
| `cron_in`         | `pub fn cron_in<F, Fut>(&self, ctx: &Context, schedule: CronSchedule, task: F) -> TimerHandle`                                                                  | Schedules a repeating cron job.                                                                                 |
| `schedule_in`     | `pub fn schedule_in<F, Fut>(&self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F) -> Result<TimerHandle, ScheduleError>`                 | Schedules an infallible job with `TimerSchedule` and `JobOptions`.                                              |
| `try_schedule_in` | `pub fn try_schedule_in<F, Fut, E: Display>(&self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F) -> Result<TimerHandle, ScheduleError>` | Schedules a fallible job (`Result<(), E>`) that integrates with `FailurePolicy` and `max_consecutive_failures`. |

### Lookup, Groups, and Draining

| Method                                                                                                                                            | Description                                                                                                                                                        |
| ------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `job(&self, id: u64) -> Option<TimerHandle>`                                                                                                      | Looks up an active job by numeric ID.                                                                                                                              |
| `job_by_name(&self, name: &str) -> Option<TimerHandle>` / `has_job(&self, name: &str) -> bool`                                                    | O(1) lookup by unique job name.                                                                                                                                    |
| `cancel_by_name(&self, name: &str) -> bool` / `reschedule_by_name(&self, name: &str, schedule: TimerSchedule) -> Result<bool, ScheduleError>`     | Cancels or reschedules a named job.                                                                                                                                |
| `jobs(&self) -> Vec<TimerHandle>` / `jobs_in(&self, ctx: &Context) -> Vec<TimerHandle>` / `jobs_in_group(&self, group: &str) -> Vec<TimerHandle>` | Lists active jobs globally, per context/fiber, or per logical group.                                                                                               |
| `pause_group(&self, group: &str) -> usize` / `resume_group(&self, group: &str) -> usize` / `cancel_group(&self, group: &str) -> usize`            | Bulk-controls all jobs in a named group.                                                                                                                           |
| `active_count(&self) -> usize`                                                                                                                    | Returns the number of active scheduled jobs.                                                                                                                       |
| `wait_idle(&self, timeout: Option<Duration>) -> bool`                                                                                             | Waits until all in-flight timer callbacks finish (`true` if idle before timeout).                                                                                  |
| `drain(&self, timeout: Option<Duration>) -> DrainOutcome`                                                                                         | Rejects new registrations (`ScheduleError::Draining`) and waits for in-flight callbacks, returning `DrainOutcome::Idle` or `DrainOutcome::TimedOut { remaining }`. |

## `TimerHandle`

Returned by all scheduling and lookup methods:

- Identity & config: `id() -> u64`, `name() -> Option<&str>`, `group() -> Option<&str>`, `kind() -> Option<TimerKind>` (`After`, `Every`, `Cron`)
- Control: `cancel()`, `dispose()`, `pause() -> bool`, `resume() -> bool`, `trigger() -> bool`, `reschedule(schedule: TimerSchedule) -> Result<(), ScheduleError>`
- State & telemetry: `is_active() -> bool`, `is_cancelled() -> bool`, `is_paused() -> bool`, `is_running() -> bool`, `next_run() -> Option<i64>`, `next_runs(count: usize) -> Vec<i64>`, `previous_run() -> Option<i64>`, `runs() -> u64`, `error_count() -> u64`, `consecutive_failures() -> u64`, `last_error_at() -> Option<i64>`, `last_run_duration() -> Option<Duration>`

## `TimerSchedule`, `JobOptions`, and Policies

- `TimerSchedule`: `After(Duration)`, `Every(Duration)`, `Cron(CronSchedule)`
- `JobOptions::new()` builders:
  - `.with_name(impl Into<String>)`, `.with_group(impl Into<String>)`
  - `.with_max_runs(u64)`, `.with_start_at_ms(i64)`, `.with_end_at_ms(i64)`
  - `.with_misfire(MisfirePolicy)` — `Delay` (`Every` default), `Skip` (`Cron` default), `Burst`, `FireOnceNow`
  - `.with_run_timeout(Duration)` — per-run timeout (reported as `CoreError::Timeout`)
  - `.with_jitter(Duration)` — bounded drift-free schedule jitter in `[0, jitter]`
  - `.with_failure_policy(FailurePolicy)` — `Continue` (default), `StopOnError`, `Backoff { initial_delay, max_delay, multiplier }`
  - `.with_max_consecutive_failures(u64)` — circuit-breaker limit
  - With the `cron-tz` feature: `.with_timezone(CronTimeZone)`, `.with_dst_policy(DstPolicy)`
- `ScheduleError`: `DuplicateName`, `InvalidWindow`, `InvalidTimeout`, `InactiveContext`, `RuntimeUnavailable`, `UnsupportedReschedule`, `InvalidFailurePolicy`, `Draining` (and `InvalidTimezone` with `cron-tz`).

## `CronSchedule`

Zero-dependency bitmask cron parser (also available on `wasm32`):

- `CronSchedule::parse(expr: &str) -> Result<Self, CronError>`
- `CronSchedule::parse_with_offset(expr: &str, utc_offset_secs: i32) -> Result<Self, CronError>`
- `expression(&self) -> &str`, `utc_offset_secs(&self) -> i32`
- `next_utc_secs_after(&self, after_unix_secs: i64) -> Option<i64>`
- `next_utc_millis_after(&self, after_unix_millis: i64) -> Option<i64>`
- With the `cron-tz` feature: `parse_with_timezone`, `parse_in_timezone`, `with_timezone`, `with_dst_policy`, `timezone`, `dst_policy`, plus `CronTimeZone`, `DstRule`, `DstTransition`, `DstPolicy`, `DstGapPolicy`, and `DstFoldPolicy`.

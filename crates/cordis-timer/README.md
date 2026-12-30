# cordis-timer

Cancellation-scoped timeout, interval, and cron timers for Cordis (Rust port of [`@cordisjs/timer`](../../packages/timer)).

## Highlights

- `#![forbid(unsafe_code)]`.
- Automatic fiber-scoped cleanup via `cordis-core::Fiber` (`AbortSignal` / `AbortSubscription`).
- Zero-dependency bitmask `CronSchedule` parser (5-field, 6-field, 7-field Quartz year, and `@` presets) and O(1) next-run calculator with fixed UTC offset support by default, plus `ExclusionCalendar` (blocked weekdays, holidays, daily blackout windows, maintenance ranges, and cron rules) and optional `cron-tz` Cargo feature for POSIX TZ parsing, built-in IANA DST tables, and gap/fold transition controls (`CronTimeZone`, `DstPolicy`, `DstGapPolicy`, `DstFoldPolicy`, `DstRule`, `DstTransition`); `CronSchedule` and `ExclusionCalendar` compile cleanly on `wasm32-unknown-unknown`.
- Native-only `TimerService` (`std:timer`) on `tokio::time` providing `after_in`, `every_in`, `fixed_delay_in`, `fixed_delay_in_with_context`, `cron_in`, `at_in`, `at_in_with_context`, `debounce_in`, `throttle_in`, `schedule_in`, `try_schedule_in`, context-aware `*_with_context` (`JobContext`), group controls (`pause_group`, `resume_group`, `cancel_group`, `jobs_in_group`), `job`, `job_by_name`, `has_job`, `cancel_by_name`, `reschedule_by_name`, `jobs`, `jobs_in`, `active_count`, `wait_idle`, and `drain` (`DrainOutcome`), with `TimerSchedule` (`After`, `Every`, `FixedDelay`, `Cron`, `At`), `JobOptions` (`name`, `group`, `max_runs`, `start_at_ms`, `end_at_ms`, `misfire`, `run_timeout`, `jitter`, `failure_policy`, `max_consecutive_failures`, `overlap`, `cancel_grace_period`, `max_concurrent_runs`, `max_pending_triggers`, `exclusion_calendar`, plus `timezone`/`dst_policy` under `cron-tz`), `MisfirePolicy` (`Delay`, `Skip`, `Burst`, `FireOnceNow`), `OverlapPolicy` (`Skip`, `BufferOne`, `CancelOther`, `AllowAll`), and lifecycle events (`TimerStartedEvent`, `TimerCompletedEvent`, `TimerFailedEvent`, `TimerRemovedEvent`), returning controllable `TimerHandle` / `ScheduledHandle` handles (`id`, `kind`, `reschedule`, `cancel`, `dispose`, `pause`, `resume`, `trigger`, `next_run`, `next_runs`, `previous_run`, `runs`, `is_active`, `is_paused`, `is_running`, `is_cancelled`) with `TimerKind` (`After`, `Every`, `FixedDelay`, `Cron`, `At`).

## Verification

```bash
cargo test --locked -p cordis-timer --all-targets
cargo test --locked -p cordis-timer --all-features --all-targets
```

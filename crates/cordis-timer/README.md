# cordis-timer

Cancellation-scoped timeout, interval, and cron timers for Cordis (Rust port of [`@cordisjs/timer`](../../packages/timer)).

## Highlights

- `#![forbid(unsafe_code)]`.
- Automatic fiber-scoped cleanup via `cordis-core::Fiber` (`AbortSignal` / `AbortSubscription`).
- Zero-dependency bitmask `CronSchedule` parser (5-field, 6-field, and `@` presets) and O(1) next-run calculator with fixed UTC offset support by default, plus optional `cron-tz` Cargo feature for POSIX TZ parsing, built-in IANA DST tables, and gap/fold transition controls (`CronTimeZone`, `DstPolicy`, `DstGapPolicy`, `DstFoldPolicy`, `DstRule`, `DstTransition`), `wasm32-unknown-unknown` compatible.
- Native `TimerService` (`std:timer`) on `tokio::time` providing `after_in`, `every_in`, `cron_in`, `schedule_in`, `try_schedule_in`, `job`, `job_by_name`, `has_job`, `cancel_by_name`, `reschedule_by_name`, `jobs`, `jobs_in`, and `active_count`, with `TimerSchedule`, `JobOptions` (`name`, `max_runs`, `start_at_ms`, `end_at_ms`, `misfire`, `run_timeout`, `jitter`, `failure_policy`, `max_consecutive_failures`, plus `timezone`/`dst_policy` under `cron-tz`), and `MisfirePolicy` (`Delay`, `Skip`, `Burst`, `FireOnceNow`), returning controllable `TimerHandle` handles (`id`, `kind`, `reschedule`, `cancel`, `dispose`, `pause`, `resume`, `trigger`, `next_run`, `next_runs`, `previous_run`, `runs`, `is_active`, `is_paused`, `is_running`, `is_cancelled`) with `TimerKind` (`After`, `Every`, `Cron`); cron types compile cleanly on `wasm32-unknown-unknown`.

## Verification

```bash
cargo test --locked -p cordis-timer --all-targets
cargo test --locked -p cordis-timer --all-features --all-targets
```

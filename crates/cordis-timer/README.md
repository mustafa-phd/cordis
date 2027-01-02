# cordis-timer

Cancellation-scoped timeout, interval, and cron timers for Cordis (Rust port of [`@cordisjs/timer`](../../packages/timer)).

## Highlights

- `#![forbid(unsafe_code)]`.
- Automatic fiber-scoped cleanup via `cordis-core::Fiber` (`AbortSignal` / `AbortSubscription`).
- Zero-dependency bitmask `CronSchedule` parser (5-field, 6-field, 7-field Quartz year, and `@` presets) and O(1) next-run calculator with fixed UTC offset support; `CronSchedule` compiles cleanly on `wasm32-unknown-unknown`.
- Native-only `TimerService` (`std:timer`) built directly on Tokio's native timing wheel (`tokio::time::sleep` / `tokio::time::interval`), providing `sleep_in`, `timeout_in`, `interval_in` (`TimerInterval`, `MissedTickBehavior`), `debounce_in` and `throttle_in` (`ScheduledHandle`), and fiber-scoped `after_in`, `every_in`, and `cron_in` returning controllable `TimerHandle` handles (`kind`, `cancel`, `dispose`, `pause`, `resume`, `trigger`, `next_run`, `next_runs`, `previous_run`, `runs`, `is_active`, `is_paused`, `is_running`, `is_cancelled`) with `TimerKind` (`After`, `Every`, `FixedDelay`, `Cron`, `At`).

## Verification

```bash
cargo test --locked -p cordis-timer --all-targets
cargo test --locked -p cordis-timer --all-features --all-targets
```

# cordis-timer

Cancellation-scoped timeout, interval, and cron timers for Cordis (Rust port of [`@cordisjs/timer`](../../packages/timer)).

## Highlights

- `#![forbid(unsafe_code)]`.
- Automatic fiber-scoped cleanup via `cordis-core::Fiber` (`AbortSignal` / `AbortSubscription`).
- Zero-dependency bitmask `CronSchedule` parser (5-field, 6-field, and `@` presets) and O(1) UTC next-run calculator, `wasm32-unknown-unknown` compatible.
- Native `TimerService` (`std:timer`) on `tokio::time` providing `after_in`, `every_in`, `cron_in`, `job`, `jobs`, `jobs_in`, and `active_count`, returning controllable `TimerHandle` handles (`id`, `kind`, `cancel`, `dispose`, `pause`, `resume`, `trigger`, `next_run`, `next_runs`, `previous_run`, `runs`, `is_active`, `is_paused`, `is_running`, `is_cancelled`) with `TimerKind` (`After`, `Every`, `Cron`); cron types compile cleanly on `wasm32-unknown-unknown`.

## Verification

```bash
cargo test --locked -p cordis-timer --all-targets
```

# cordis-timer

Cancellation-scoped timeout, interval, throttle, and debounce timers for Cordis (Rust port of [`@cordisjs/timer`](../../packages/timer)).

## Highlights

- `#![forbid(unsafe_code)]`.
- Automatic fiber-scoped cleanup via `cordis-core::Fiber` (`AbortSignal` / `AbortSubscription`) and `TimerExt` on `Scoped<TimerService>`.
- Zero-dependency bitmask `CronSchedule` parser (5-field, 6-field, and `@` presets) and O(1) UTC next-run calculator, `wasm32-unknown-unknown` compatible.
- Native `TimerService` on `tokio::time` providing `timeout`, `interval`, `cron_cb`, O(1) named timer registry (`named_cron_cb`, `named_interval_cb`, `named_timeout_cb`, lookup, list, replace, cancel, next-run inspection), re-entrant-safe `throttle`, and `debounce`; core types compile cleanly on `wasm32-unknown-unknown`.

## Verification

```bash
cargo test --locked -p cordis-timer --all-targets
```

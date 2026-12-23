# cordis-timer

Cancellation-scoped timeout, interval, and cron timers for Cordis (Rust port of [`@cordisjs/timer`](../../packages/timer)).

## Highlights

- `#![forbid(unsafe_code)]`.
- Automatic fiber-scoped cleanup via `cordis-core::Fiber` (`AbortSignal` / `AbortSubscription`).
- Zero-dependency bitmask `CronSchedule` parser (5-field, 6-field, and `@` presets) and O(1) UTC next-run calculator, `wasm32-unknown-unknown` compatible.
- Native `TimerService` on `tokio::time` providing `timeout_cb`, `interval_cb`, `cron_cb`, and an O(1) named timer registry (`named_timeout_cb`, `named_interval_cb`, `named_cron_cb`, `get_named_timer`, `list_named_timers`, `delete_named_timer`, conflict policy, pause/resume); core types compile cleanly on `wasm32-unknown-unknown`.

## Verification

```bash
cargo test --locked -p cordis-timer --all-targets
```

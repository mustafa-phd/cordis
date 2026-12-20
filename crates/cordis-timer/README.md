# cordis-timer

Cancellation-scoped timeout, interval, throttle, and debounce timers for Cordis (Rust port of [`@cordisjs/timer`](../../packages/timer)).

## Highlights

- `#![forbid(unsafe_code)]`.
- `CancellationScope` for automatic cleanup of all timers registered under a scope.
- Native `TimerService` on `tokio::time` providing `timeout`, `interval`, re-entrant-safe `throttle`, and `debounce`; core types compile cleanly on `wasm32-unknown-unknown`.

## Verification

```bash
cargo test --locked -p cordis-timer --all-targets
```

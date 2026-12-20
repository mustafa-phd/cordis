# cordis-logger

Structured logging service for Cordis (Rust port of [`@cordisjs/logger`](../../packages/logger)).

## Highlights

- `#![forbid(unsafe_code)]`.
- `LoggerLevel` and `LoggerType` severity thresholds, deterministic `c16`/`c256` ANSI color hashing, printf-style formatting with per-line truncation, and bounded `VecDeque<Message>` ring buffering.
- Lazy `sn`/`ts` allocation when all exporters suppress a message, cycle-safe error expansion, and per-exporter failure suppression.

## Verification

```bash
cargo test --locked -p cordis-logger --all-targets
```

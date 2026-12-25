# cordis-logger

Structured logging service for Cordis.

## Highlights

- `#![forbid(unsafe_code)]`.
- `Logger` / `LoggerService`, `LoggerLevel`, `LoggerType`, and hierarchical `LogLevelFilter` resolution (`:` / `::` namespace prefixes).
- Bounded `SharedQueue` (`Mutex` + `Condvar` batching queue, `DEFAULT_QUEUE_CAPACITY`) with lazy `sn`/`ts` allocation and per-exporter failure suppression/recovery.
- `ConsoleExporter` and rotating `FileExporter` (`RotationPolicy`: `None`, `Daily`, `Hourly`, `Minutely`, `Size(u64)`, `DailyOrSize(u64)`, `HourlyOrSize(u64)`, `MinutelyOrSize(u64)`) supporting `OutputFormat::Pretty` (with control-character sanitization), `OutputFormat::Json` (NDJSON), and `OutputFormat::Postcard` (length-prefixed Postcard).

## Verification

```bash
cargo test --locked -p cordis-logger --all-targets
```

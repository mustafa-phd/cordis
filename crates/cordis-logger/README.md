# cordis-logger

Structured logging service for Cordis.

## Highlights

- `#![forbid(unsafe_code)]`.
- `Logger` / `LoggerService`, `LoggerLevel`, `LoggerType`, and hierarchical `LogLevelFilter` resolution (`:` / `::` namespace prefixes).
- Bounded `std::sync::mpsc::sync_channel` worker queues (`DEFAULT_QUEUE_CAPACITY`) with lazy `sn`/`ts` allocation and per-exporter failure suppression/recovery.
- `ConsoleExporter` and rotating `FileExporter` (`RotationPolicy`) supporting `OutputFormat::Pretty` (with control-character sanitization), `OutputFormat::Json` (NDJSON), and `OutputFormat::Postcard` (length-prefixed Postcard).

## Verification

```bash
cargo test --locked -p cordis-logger --all-targets
```

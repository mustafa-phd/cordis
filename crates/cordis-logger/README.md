# cordis-logger

Structured logging service for Cordis.

## Highlights

- `#![forbid(unsafe_code)]`.
- `LoggerLevel`, `LoggerType`, and hierarchical `LogLevelFilter` resolution (`:` / `::` namespace prefixes).
- Bounded `std::sync::mpsc::sync_channel` worker queues with lazy `sn`/`ts` allocation and per-exporter failure suppression/recovery.
- `ConsoleExporter` and rotating `FileExporter` supporting Pretty (with control-character sanitization), NDJSON (`serde_json`), and length-prefixed Postcard formats.

## Verification

```bash
cargo test --locked -p cordis-logger --all-targets
```

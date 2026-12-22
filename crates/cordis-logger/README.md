# cordis-logger

Structured logging service for Cordis.

## Highlights

- `#![forbid(unsafe_code)]`.
- `LoggerLevel`, `LoggerType`, and hierarchical `LogLevelFilter` resolution (`:` / `::` namespace prefixes).
- Bounded `VecDeque<Message>` ring buffering with lazy `sn`/`ts` allocation and per-exporter failure suppression/recovery.
- `ConsoleExporter` and rotating `FileExporter` supporting Pretty (with control-character sanitization), NDJSON (`sonic-rs` native / `serde_json` wasm32), and length-prefixed Postcard formats.

## Verification

```bash
cargo test --locked -p cordis-logger --all-targets
```

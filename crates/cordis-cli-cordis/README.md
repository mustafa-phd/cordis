# cordis-cli-cordis

Native Rust CLI and daemon process supervisor for Cordis (Rust port of [`@cordisjs/cli-cordis`](../../packages/cli-cordis)).

## Highlights

- `#![forbid(unsafe_code)]`, built on `cordis-cli` and `tokio`.
- Registers `--version` and `run [url]` (`-d/--daemon`, `-w/--watch`, `--log-level`, `--in-process`).
- Length-prefixed binary `postcard` IPC framing (`ConfigBootstrap`, `Start`, `Shared`, `Heartbeat`, `Exit`) with strict maximum frame size enforcement and zero JSON environment variables.
- Daemon supervision rules: exit codes `51`/`52`, heartbeat timeout `SIGKILL`, `SIGINT`/`SIGTERM` forwarding, `stability_threshold` reset, and exponential crash backoff.

## Verification

```bash
cargo test --locked -p cordis-cli-cordis --all-targets
```

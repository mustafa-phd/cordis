# cordis-cli-cordis

Native Rust CLI and daemon process supervisor for Cordis (Rust port of [`@cordisjs/cli-cordis`](../../packages/cli-cordis)).

## Highlights

- `#![forbid(unsafe_code)]`, built on `cordis-cli`, `cordis-core`, `cordis-fs-local`, `cordis-include`, `cordis-wasm-host`, and `tokio`.
- Registers `--version`, `info`, `check`, `doctor`, `completions`, and `run [url]` (`-d/--daemon`, `-w/--watch`, `--log-level`, `--in-process`, repeatable `--wasm <path>`).
- Native runtime bootstrap shared by supervised workers and `--in-process` mode: mounts `LocalFs` at `file:///`, scopes `WasmPluginLoader` to the workspace root via `WasmFsScope`, preloads `--wasm` modules, loads declarative `cordis.yml` / `.json` configs via `Include`, and settles fibers before emitting `IpcMessage::Start`.
- Strictly WASM-only plugin policy: fails fast on missing/invalid configs and rejects native dynamic libraries (`.node`, `.so`, `.dylib`, `.dll`, `.pyd`, `.sl`) before startup.
- Live hot reload (`-w/--watch`): reconciles config edits via `Include::flush` + `Include::settle` and reloads modified `.wasm` plugins in place via `WasmPluginLoader::reload` (`ComponentRegistry::replace`) with clean Wasmtime `Store` disposal on reload and shutdown.
- Length-prefixed binary `postcard` IPC framing (`ConfigBootstrap`, `Start`, `Shared`, `Heartbeat`, `Exit`) with strict maximum frame size enforcement and zero JSON environment variables.
- Daemon supervision rules: exit codes `51`/`52`, heartbeat timeout `SIGKILL`, `SIGINT`/`SIGTERM` forwarding, `stability_threshold` reset, and exponential crash backoff.

## Verification

```bash
cargo test --locked -p cordis-cli-cordis --all-targets
```

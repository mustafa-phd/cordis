# cordis-package-wasm

Wasmtime Component Model host runtime for Cordis with versioned WIT interfaces, binary `postcard` framing, capability-scoped host imports, and in-process `.wasm` hot reload.

## Highlights

- Versioned WIT contract (`cordis:plugin@1.0.0`) with minimal `host` and `guest` byte-bus interfaces.
- Zero-JSON `postcard` binary framing across the host/guest boundary.
- Per-store `StoreLimits`, fuel metering, epoch interruption tied to `Fiber` disposal, and `WasmPluginLoader` integrating with `Context::replace` / `Context::try_replace` for in-process `.wasm` hot reload.
- Host Wasmtime runtime enabled by default via the `host`, `wasi-http`, `wasi-cloud`, and `wasi-messaging` features (`default = ["host", "wasi-http", "wasi-cloud", "wasi-messaging"]`). The `host` feature also supports standard WASI CLI components (`wasi:cli/command@0.2.0` via `WasmComponentWorld::WasiCliCommand`, `WasmPluginHandle::run_wasi_command`, `WasiCommandInput`, `WasiCommandOutput`). The `wasi-http` feature enables native WASI 0.2.0 `wasi:http/proxy@0.2.0` (`WasmComponentWorld::WasiHttpProxy`, `WasmPluginHandle::handle_wasi_http_request`) with outbound requests routed through `cordis-http`; pairing with `bridge-server` mounts incoming WASI HTTP components on `cordis-server` via `WasmHttpBridge::mount_wasi_http_route` and `handle_wasi_http_server_request`. The `wasi-cloud` feature links native WASI `wasi:config/store`, `wasi:keyvalue/{store,atomics,batch}`, `wasi:logging/logging`, and `wasi:otel/{tracing,metrics,logs}` host bindings directly onto `VariablesStore`, `KvStore`, `WasmLogSink`, `WasmTraceContext`, and `WasmPluginObserver` (`WasmSpanRecord`, `WasmOtelMetricRecord`, `WasmOtelLogRecord`). The `wasi-messaging` feature (implying `wasi-cloud`) enables `wasi:messaging@0.2.0-draft` (`WasmComponentWorld::WasiMessagingHandler`, `MessagingBroker`, `MemoryMessagingBackend`, and `WasmPluginHandle::handle_wasi_messaging_message`). The `safe-open` feature (included in `host`) re-exports `cordis-fs`'s `cap-std`-backed symlink-safe helpers (`safe_open`) without pulling in Wasmtime. On `wasm32` (or with `default-features = false`), compiles `postcard` wire types cleanly without host runtime dependencies.

- Optional host service bridges are gated behind `bridges`, `bridge-server`, `bridge-http`, `bridge-timer`, `bridge-ssr`, `bridge-template`, and `all-bridges`; the `ssr` feature enables optional `cordis-ssr` wire DTOs (`wire::services::ssr`), the `debug-symbols` feature enables opt-in Wasmtime DWARF symbolization (`wasmtime/addr2line`) and trap coredumps (`wasmtime/coredump`), and the `std` feature enables standard-library support for `wire` DTOs while preserving `#![no_std]` + `alloc` compatibility when disabled.

## Related

- Guide: [Rust & WASM Plugins](../../docs/guide/advanced/rust-wasm-plugins.md)
- Example: [`examples/wasm-plugin`](../../examples/wasm-plugin)

## Verification

```bash
cargo test --locked -p cordis-package-wasm --all-targets
```

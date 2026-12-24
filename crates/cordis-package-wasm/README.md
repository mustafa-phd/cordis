# cordis-package-wasm

Wasmtime Component Model host runtime for Cordis with versioned WIT interfaces, binary `postcard` framing, capability-scoped host imports, and in-process `.wasm` hot reload.

## Highlights

- Versioned WIT contract (`cordis:plugin@1.0.0`) with minimal `host` and `guest` byte-bus interfaces.
- Zero-JSON `postcard` binary framing across the host/guest boundary.
- Per-store `StoreLimits`, fuel metering, epoch interruption tied to `Fiber` disposal, and `WasmPluginLoader` integrating with `ComponentRegistry::replace` for in-process `.wasm` hot reload.
- Host Wasmtime runtime enabled by default via the `host` and `wasi-http` features (`default = ["host", "wasi-http"]`). The `wasi-http` feature enables native WASI 0.2.0 `wasi:http/proxy@0.2.0` bindings routed directly through `cordis-http` and `cordis-server`. The `safe-open` feature (included in `host`) exposes `cap-std`-backed atomic symlink-safe file and directory open helpers (`safe_open`) without pulling in Wasmtime. On `wasm32` (or with `default-features = false`), compiles `postcard` wire types and error types cleanly without host runtime dependencies.

- Optional host service bridges are gated behind `bridges`, `bridge-server`, `bridge-http`, `bridge-timer`, `bridge-ssr`, `bridge-template`, and `all-bridges`; the `ssr` feature enables optional `cordis-ssr` wire DTOs (`wire::services::ssr`), the `std` feature enables standard-library support for `wire` DTOs while preserving `#![no_std]` + `alloc` compatibility when disabled, and the `json` feature enables optional `serde_json` interoperability for `TemplateValue`.

## Related

- Guide: [Rust & WASM Plugins](../../docs/guide/advanced/rust-wasm-plugins.md)
- Example: [`examples/wasm-plugin`](../../examples/wasm-plugin)

## Verification

```bash
cargo test --locked -p cordis-package-wasm --all-targets
```

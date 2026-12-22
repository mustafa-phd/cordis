# cordis-package-wasm

Wasmtime Component Model host runtime for Cordis with versioned WIT interfaces, binary `postcard` framing, capability-scoped host imports, and in-process `.wasm` hot reload.

## Highlights

- Versioned WIT interfaces (`cordis:plugin@0.1.0`) for `lifecycle`, `service`, `events`, and `fs`.
- Zero-JSON `postcard` binary framing across the host/guest boundary.
- Per-store `StoreLimits`, fuel metering, epoch interruption tied to `Fiber` disposal, and `WasmPluginLoader` integrating with `ComponentRegistry::replace` for in-process `.wasm` hot reload.
- Optional `ntex` HTTP bridge (`feature = "ntex"`). On `wasm32`, compiles ABI envelopes and error types cleanly.

## Related

- Guide: [Rust & WASM Plugins](../../docs/guide/advanced/rust-wasm-plugins.md)
- Example: [`examples/wasm-plugin`](../../examples/wasm-plugin)

## Verification

```bash
cargo test --locked -p cordis-package-wasm --all-targets
```

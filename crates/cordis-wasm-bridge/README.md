# cordis-wasm-bridge

Shared WebAssembly host boundary error and serialization helpers for Cordis Rust crates (`cordis-config-core`, `cordis-package-manager`).

## Highlights

- `format_op_error(op, err)` — Formats operation-scoped error messages on all targets.
- Under `cfg(target_arch = "wasm32")`, provides `from_js`, `to_js`, `to_js_with_nulls`, `js_error`, `js_type_error`, and `postcard_error`, converting `serde-wasm-bindgen`, binary `postcard`, and domain errors into JavaScript `Error` and `TypeError` instances with operation context.

## Related

- Guide: [Rust & WASM Plugins](../../docs/guide/advanced/rust-wasm-plugins.md)
- Example: [`examples/wasm-plugin`](../../examples/wasm-plugin)

## Verification

```bash
cargo test --locked -p cordis-wasm-bridge --all-targets
```

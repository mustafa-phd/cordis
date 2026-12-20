# cordis-config-core

Hybrid Rust/WebAssembly configuration engine backing [`@cordisjs/spec`](../../packages/spec).

## Highlights

- Compiles as `cdylib` + `rlib` for native tests and `wasm32-unknown-unknown`.
- YAML/JSON AST parsing with `!!js` and `!!raw` tags, 3-way journal reconciliation, patch routing, keyed group diffing, and isolate planning.
- Exposes both `serde-wasm-bindgen` and compact binary `postcard` (`*_bytes`) WASM entrypoints via [`cordis-wasm-bridge`](../cordis-wasm-bridge).

## Build & Verification

```bash
cargo test --locked -p cordis-config-core --all-targets
yarn wasm:build
```

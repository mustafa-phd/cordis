# cordis-spec

Pure, minimal Rust/WebAssembly specification primitives backing `@cordisjs/spec`.

## Highlights

- Compiles cleanly for native targets and `wasm32-unknown-unknown`.
- Strictly flat module layout: `value`, `schema`, `group`, `isolate`, `host`, `json`, and `wire`.
- Exposes compact binary `postcard` wire helpers (`encode_wire`, `decode_wire`).

## Build & Verification

```bash
cargo test --locked -p cordis-spec --all-targets
cargo check --locked -p cordis-spec --target wasm32-unknown-unknown
```

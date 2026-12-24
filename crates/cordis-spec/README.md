# cordis-spec

Pure, minimal Rust/WebAssembly specification primitives backing `@cordisjs/spec`.

## Highlights

- `#![forbid(unsafe_code)]`, compiles cleanly for native targets and `wasm32-unknown-unknown`.
- Flat public modules (`schema`, `value`) with top-level re-exports (`SchemaType`, `ObjectBuilder`, `ArrayBuilder`, `Field`, `SchemaError`, `ConfigValue`, `ConfigObject`, `PathSegment`).

## Build & Verification

```bash
cargo test --locked -p cordis-spec --all-targets
cargo check --locked -p cordis-spec --target wasm32-unknown-unknown
```

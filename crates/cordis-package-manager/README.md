# cordis-package-manager

Pure-logic Rust + WebAssembly core backing [`@cordisjs/package-manager`](../../packages/package-manager).

## Highlights

- Compiles as `cdylib` + `rlib` for native tests and `wasm32-unknown-unknown`.
- Semver comparison, `package.json` manifest editing and formatting preservation, pnpm virtual store path escaping and SHA-256 hashing, deterministic install state diffing, and Yarn Classic lockfile parsing.
- Exposes `wasm-bindgen` bindings via [`cordis-wasm-bridge`](../cordis-wasm-bridge).

## Build & Verification

```bash
cargo test --locked -p cordis-package-manager --all-targets
yarn wasm:build
```

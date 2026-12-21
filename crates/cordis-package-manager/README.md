# cordis-package-manager

Pure-logic Rust + WebAssembly core backing [`@cordisjs/package-manager`](../../packages/package-manager).

## Highlights

- Compiles cleanly for native targets and `wasm32-unknown-unknown`.
- Semver comparison, `package.json` manifest editing and formatting preservation, pnpm virtual store path escaping and SHA-256 hashing, deterministic install state diffing, and Yarn Classic lockfile parsing.
- Exposes compact binary `postcard` (`*_bytes`) wire entrypoints.

## Build & Verification

```bash
cargo test --locked -p cordis-package-manager --all-targets
```

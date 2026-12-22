# cordis-package-manager

Minimal Rust + WebAssembly package state index and native async `PackageManager` service.

## Highlights

- Compiles cleanly for native targets and `wasm32-unknown-unknown` with `#![forbid(unsafe_code)]` and zero `regex`.
- O(1) `PackageIndex` lookup by package name with deterministic `(name, realpath)` ordering and forward/reverse dependency adjacency lists.
- Confined `Cargo.toml` workspace manifest/glob resolution and `Cargo.lock` dependency graph loading with path containment, size limits, and timeouts.

## Build & Verification

```bash
cargo test --locked -p cordis-package-manager --all-targets
```

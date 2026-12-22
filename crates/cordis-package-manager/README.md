# cordis-package-manager

Minimal Rust + WebAssembly package state index, deterministic state diffing, semver comparison, binary `postcard` wire codecs, and native async `PackageManager` service.

## Highlights

- Compiles cleanly for native targets and `wasm32-unknown-unknown` with `#![forbid(unsafe_code)]`.
- O(1) `PackageIndex` lookup by package name with deterministic `(name, realpath)` ordering and forward/reverse dependency adjacency lists.
- Single-pass sorted state diffing (`diff_state`, `diff_state_with_root`) and zero-copy `postcard` wire diffing (`diff_state_bytes`).
- Semver core version comparison and half-open range checking (`compare_versions`, `is_in_range`).

## Build & Verification

```bash
cargo test --locked -p cordis-package-manager --all-targets
```

# @cordisjs/spec

Declarative component specification host for Cordis, backed by the Rust `cordis-config-core` crate compiled to WebAssembly.

## WebAssembly Setup

`@cordisjs/spec` loads its co-located `wasm-bindgen` Node.js bindings from `packages/spec/wasm/cordis_config_core/` via `@cordisjs/wasm-loader`.

- Published npm tarballs bundle `wasm/` alongside `lib/` (`"files": ["lib", "wasm"]`).
- In a repository checkout, `packages/*/wasm/` is gitignored. Build the bindings locally before building or testing:

```bash
yarn wasm:build
```

Building requires Rust `1.99.1` (pinned in `rust-toolchain.toml`) with the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` matching `Cargo.lock` (see `AGENTS.md`).

## WASM Loader API

- `getConfigCoreWasm()` — Lazily loads and caches the `cordis_config_core` WASM module, returning `undefined` as an optional fallback when the artifact has not been built yet.
- `isConfigCoreWasmLoaded()` — Returns `true` when the `cordis_config_core` WASM module is loaded and available.
- `requireConfigCoreWasm()` — Returns the cached `cordis_config_core` WASM module, or throws an error instructing you to run `yarn wasm:build` if the artifact is missing (used by `diffGroupViaWasm()` and `planIsolateViaWasm()`).

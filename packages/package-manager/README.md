# @cordisjs/package-manager

Package manager service (`std:packageManager`) for Cordis, backed by the Rust `cordis-package-manager` crate compiled to WebAssembly.

## WebAssembly Setup

`@cordisjs/package-manager` loads its co-located `wasm-bindgen` Node.js bindings from `packages/package-manager/wasm/cordis_package_manager/` via `@cordisjs/wasm-loader`.

- Published npm tarballs bundle `wasm/` alongside `lib/` (`"files": ["lib", "wasm"]`).
- In a repository checkout, `packages/*/wasm/` is gitignored. Build the bindings locally before building or testing:

```bash
yarn wasm:build
```

Building requires Rust `1.99.1` (pinned in `rust-toolchain.toml`) with the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` matching `Cargo.lock` (see `AGENTS.md`).

## WASM Loader API

- `requirePackageManagerWasm()` — Returns the cached `cordis_package_manager` WASM module, or throws an error instructing you to run `yarn wasm:build` if the artifact is not built. Core operations (version comparison, manifest editing, state diffing, and lockfile/pnpm path readers) hard-require this module.
- `getPackageManagerWasm()` — Lazily loads and caches the WASM module, returning `undefined` if it has not been built.
- `isPackageManagerWasmLoaded()` — Returns `true` when the `cordis_package_manager` WASM module is loaded and available.

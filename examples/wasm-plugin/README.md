# Rust WASM-Only Plugin Example

A minimal, standalone Rust `1.99.1` WebAssembly plugin targeting `wasm32-unknown-unknown` with `serde`, compact binary `postcard`, `wasm-bindgen`, and `serde-wasm-bindgen`.

Cordis enforces a **WASM-only plugin policy**: native `.node` addons and JSON wire strings across the Rust/WASM boundary are avoided in favor of `wasm32-unknown-unknown` binaries and binary `postcard` / `serde-wasm-bindgen` serialization.

## Prerequisites

- Rust `1.99.1` (pinned in repository `rust-toolchain.toml`) with the `wasm32-unknown-unknown` target
- `wasm-bindgen-cli` matching the `wasm-bindgen` version pinned in `Cargo.lock` (`0.2.130`)
- Node.js `>=22`

## Build and Test

Run Rust unit tests:

```bash
cargo test --manifest-path examples/wasm-plugin/Cargo.toml --all-targets
```

Compile to `wasm32-unknown-unknown` and generate Node.js bindings in `examples/wasm-plugin/pkg/`:

```bash
node examples/wasm-plugin/build.mjs
```

Run the Node.js smoke test (verifies both `serde-wasm-bindgen` and binary `postcard` `Uint8Array` round-trips, plus malformed-payload error handling):

```bash
node examples/wasm-plugin/smoke.mjs
```

Or run all repository example smoke tests from the root:

```bash
yarn examples:smoke
```

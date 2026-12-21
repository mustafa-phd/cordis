# JavaScript / TypeScript WebAssembly Component Model Plugin Example (`cordis:plugin@0.1.0`)

A standalone JavaScript/TypeScript WebAssembly Component Model plugin targeting WASI Preview 2 via [`jco componentize`](https://bytecodealliance.github.io/jco/). It mirrors the `PluginConfig`, `PluginRequest`, and `PluginResponse` binary `postcard` contract from [`examples/wasm-plugin`](../wasm-plugin) with zero JSON across the WIT boundary.

Cordis enforces a **WASM-only plugin policy**: external plugins must compile to WebAssembly Component Model (`.wasm`) binaries (never native `.node`, `.so`, `.dylib`, or `.dll` libraries) and are verified with FIPS 204 ML-DSA-65 + BLAKE3 under `WasmTrustPolicy::Strict`.

## Prerequisites

- Node.js `>=22` with `@bytecodealliance/jco` and `@bytecodealliance/componentize-js`
- Cordis CLI (`cargo run --locked -p cordis-cli -- ...`)

## Build

```bash
cd examples/wasm-plugin-js
npm install
npm run build
# Produces: examples/wasm-plugin-js/build/cordis_example_wasm_plugin_js.wasm
```

## Sign & Verify (ML-DSA-65)

```bash
cargo run --locked -p cordis-cli -- keygen
cargo run --locked -p cordis-cli -- sign-wasm \
  examples/wasm-plugin-js/build/cordis_example_wasm_plugin_js.wasm \
  --key ./cordis.ml-dsa-65.sk
cargo run --locked -p cordis-cli -- verify-wasm \
  examples/wasm-plugin-js/build/cordis_example_wasm_plugin_js.wasm \
  --trust-key ./cordis.ml-dsa-65.pk
```

## Run with `examples/wasmtime-plugin`

```bash
CORDIS_WASM_PLUGIN_PATH=examples/wasm-plugin-js/build/cordis_example_wasm_plugin_js.wasm \
  cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml
```

## Optional Verification Script

```bash
bash examples/wasm-plugin-js/verify.sh
```

The script exits cleanly (`0`) with a `SKIP:` message when `jco` is not installed.

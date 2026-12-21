# C WebAssembly Component Model Plugin Example (`cordis:plugin@0.1.0`)

A standalone C WebAssembly Component Model plugin targeting WASI Preview 2 (`wasm32-wasip2`) with `wit-bindgen` and `wasi-sdk`. It mirrors the `PluginConfig`, `PluginRequest`, and `PluginResponse` binary `postcard` contract from [`examples/wasm-plugin`](../wasm-plugin) with zero JSON across the WIT boundary.

Cordis enforces a **WASM-only plugin policy**: external plugins must compile to WebAssembly Component Model (`.wasm`) binaries (never native `.node`, `.so`, `.dylib`, or `.dll` libraries) and are verified with FIPS 204 ML-DSA-65 + BLAKE3 under `WasmTrustPolicy::Strict`.

## Prerequisites

- [`wit-bindgen`](https://github.com/bytecodealliance/wit-bindgen) (`wit-bindgen c`)
- [`wasi-sdk`](https://github.com/WebAssembly/wasi-sdk) (`WASI_SDK_PATH` pointing to your `wasi-sdk` installation with `wasm32-wasip2` support)
- Cordis CLI (`cargo run --locked -p cordis-cli -- ...`)

## Build

```bash
make -C examples/wasm-plugin-c
# Produces: examples/wasm-plugin-c/build/cordis_example_wasm_plugin_c.wasm
```

## Sign & Verify (ML-DSA-65)

```bash
cargo run --locked -p cordis-cli -- keygen
cargo run --locked -p cordis-cli -- sign-wasm \
  examples/wasm-plugin-c/build/cordis_example_wasm_plugin_c.wasm \
  --key ./cordis.ml-dsa-65.sk
cargo run --locked -p cordis-cli -- verify-wasm \
  examples/wasm-plugin-c/build/cordis_example_wasm_plugin_c.wasm \
  --trust-key ./cordis.ml-dsa-65.pk
```

## Run with `examples/wasmtime-plugin`

```bash
CORDIS_WASM_PLUGIN_PATH=examples/wasm-plugin-c/build/cordis_example_wasm_plugin_c.wasm \
  cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml
```

## Optional Verification Script

```bash
bash examples/wasm-plugin-c/verify.sh
```

The script exits cleanly (`0`) with a `SKIP:` message when `wit-bindgen` or `wasi-sdk` is not installed.

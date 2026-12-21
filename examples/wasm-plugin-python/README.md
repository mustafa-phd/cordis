# Python WebAssembly Component Model Plugin Example (`cordis:plugin@0.1.0`)

A standalone Python WebAssembly Component Model plugin targeting WASI Preview 2 via [`componentize-py`](https://github.com/bytecodealliance/componentize-py). It mirrors the `PluginConfig`, `PluginRequest`, and `PluginResponse` binary `postcard` contract from [`examples/wasm-plugin`](../wasm-plugin) with zero JSON across the WIT boundary.

Cordis enforces a **WASM-only plugin policy**: external plugins must compile to WebAssembly Component Model (`.wasm`) binaries (never native `.node`, `.so`, `.dylib`, or `.dll` libraries) and are verified with FIPS 204 ML-DSA-65 + BLAKE3 under `WasmTrustPolicy::Strict`.

## Prerequisites

- Python `>=3.11` and `componentize-py` (`pip install componentize-py`)
- Cordis CLI (`cargo run --locked -p cordis-cli -- ...`)

## Build

```bash
cd examples/wasm-plugin-python
mkdir -p build
componentize-py -d wit -w plugin bindings .
componentize-py -d wit -w plugin componentize app \
  -o build/cordis_example_wasm_plugin_python.wasm
```

## Sign & Verify (ML-DSA-65)

```bash
cargo run --locked -p cordis-cli -- keygen
cargo run --locked -p cordis-cli -- sign-wasm \
  examples/wasm-plugin-python/build/cordis_example_wasm_plugin_python.wasm \
  --key ./cordis.ml-dsa-65.sk
cargo run --locked -p cordis-cli -- verify-wasm \
  examples/wasm-plugin-python/build/cordis_example_wasm_plugin_python.wasm \
  --trust-key ./cordis.ml-dsa-65.pk
```

## Run with `examples/wasmtime-plugin`

```bash
CORDIS_WASM_PLUGIN_PATH=examples/wasm-plugin-python/build/cordis_example_wasm_plugin_python.wasm \
  cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml
```

## Optional Verification Script

```bash
bash examples/wasm-plugin-python/verify.sh
```

The script exits cleanly (`0`) with a `SKIP:` message when `componentize-py` is not installed.

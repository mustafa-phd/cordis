# Cordis C++ WebAssembly Plugin Example

A minimal **C++20** WebAssembly Component Model plugin implementing the `cordis:plugin@0.2.0` WIT world (`wit/cordis-plugin.wit`).

It reads typed `config-entry` values directly during `lifecycle.init`, handles binary `postcard`-encoded custom event payloads (zero JSON), invokes host services, and emits a `lifecycle:disposed` event on shutdown.

## Prerequisites

- [WASI SDK](https://github.com/WebAssembly/wasi-sdk) with `clang++` (default path `/opt/wasi-sdk`, override via `WASI_SDK_PATH`)
- [`wit-bindgen`](https://github.com/bytecodealliance/wit-bindgen) CLI

## Build

```bash
make
```

This generates the C ABI WIT bindings into `gen/` and compiles `build/cordis_example_wasm_plugin_cpp.wasm` (`wasm32-wasip2`).

## Verify

```bash
./verify.sh
```

`verify.sh` checks for `wit-bindgen` and `wasi-sdk` `clang++`, skipping cleanly when either is not installed.

## Loading in the Host

Set `CORDIS_WASM_PLUGIN_PATH` to the compiled `.wasm` component and run [`examples/wasmtime-plugin`](../wasmtime-plugin):

```bash
CORDIS_WASM_PLUGIN_PATH=examples/wasm-plugin-cpp/build/cordis_example_wasm_plugin_cpp.wasm \
  cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml -- --profile standard
```

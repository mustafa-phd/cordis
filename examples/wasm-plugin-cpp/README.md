# Cordis C++ WebAssembly Plugin Example

A minimal **C++20** WebAssembly Component Model plugin implementing the `cordis:plugin@1.0.0` WIT world (`../wit/cordis-plugin.wit`).

It decodes binary `postcard` configuration during `guest.apply`, registers the `example` service via `host.provide`, handles `guest.on-call` RPC requests (zero JSON), invokes host services via `host.call`, and emits a `lifecycle:disposed` event via `host.emit` on shutdown.

Contracts: [WIT index](../wit/README.md) · [binary wire format](../../crates/cordis-package-wasm/wit/wire-format.md) · [WASI HTTP](../../crates/cordis-package-wasm/wit/wasi-http/proxy.wit) · [WASI Cloud](../../crates/cordis-package-wasm/wit/wasi-cloud/world.wit)

## Prerequisites

- [WASI SDK](https://github.com/WebAssembly/wasi-sdk) with `clang++` (default path `/opt/wasi-sdk`, override via `WASI_SDK_PATH`)
- [`wit-bindgen`](https://github.com/bytecodealliance/wit-bindgen) CLI

## Build

```bash
make
```

This generates the C ABI WIT bindings into `gen/` and compiles `build/cordis_example_wasm_plugin_cpp.wasm` (`wasm32-wasip2`).

## Using with `cordis build` and `cordis dev`

The sibling [`cordis.yml`](./cordis.yml) uses the built-in `toolchain: cpp` preset:

```yaml
- id: cordis-example-wasm-plugin-cpp
  name: ./build/cordis_example_wasm_plugin_cpp.wasm
  source: .
  toolchain: cpp
  wit_dir: ./wit
  profile: standard
  watch_extensions: ['cpp', 'cc', 'cxx', 'hpp', 'h', 'wit']
  allowed_provides: [example]
  allowed_events: [lifecycle:disposed]
  config:
    greeting: Hello
```

Then run `cordis build` or `cordis dev`.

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

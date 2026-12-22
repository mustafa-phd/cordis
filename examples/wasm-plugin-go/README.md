# Cordis Go (TinyGo) WebAssembly Plugin Example

A minimal **Go** WebAssembly Component Model plugin implementing the `cordis:plugin@0.2.0` WIT world (`wit/cordis-plugin.wit`).

It reads typed `config-entry` values directly during `lifecycle.init`, handles binary `postcard`-encoded custom event payloads (zero JSON), invokes host services, and emits a `lifecycle:disposed` event on shutdown.

## Prerequisites

- [TinyGo](https://tinygo.org/) `>= 0.34` (with `wasip2` target support)
- [`wit-bindgen-go`](https://github.com/bytecodealliance/wasm-tools-go) CLI

## Build

```bash
wit-bindgen-go generate --world plugin --out internal/gen ./wit
mkdir -p build
tinygo build -target=wasip2 --wit-package ./wit --wit-world plugin \
  -o build/cordis_example_wasm_plugin_go.wasm .
```

## Verify

```bash
./verify.sh
```

`verify.sh` checks for `tinygo` and `wit-bindgen-go`, skipping cleanly when either is not installed.

## Loading in the Host

Pass the compiled `.wasm` component to [`examples/wasmtime-plugin`](../wasmtime-plugin):

```bash
cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml -- \
  --profile standard \
  examples/wasm-plugin-go/build/cordis_example_wasm_plugin_go.wasm
```

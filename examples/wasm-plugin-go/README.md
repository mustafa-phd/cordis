# Cordis Go (TinyGo) WebAssembly Plugin Example

A minimal **Go** WebAssembly Component Model plugin implementing the `cordis:plugin@1.0.0` WIT world (`../wit/cordis-plugin.wit`).

It decodes binary `postcard` configuration during `guest.apply`, registers the `example` service via `host.provide`, handles `guest.on-call` RPC requests (zero JSON), invokes host services via `host.call`, and emits a `lifecycle:disposed` event via `host.emit` on shutdown.

Contracts: [WIT index](../wit/README.md) · [binary wire format](../../crates/cordis-package-wasm/wit/wire-format.md) · [WASI HTTP](../../crates/cordis-package-wasm/wit/wasi-http/proxy.wit) · [WASI Cloud](../../crates/cordis-package-wasm/wit/wasi-cloud/world.wit)

## Prerequisites

- [TinyGo](https://tinygo.org/) `>= 0.34` (with `wasip2` target support)
- [`wit-bindgen-go`](https://github.com/bytecodealliance/wasm-tools-go) CLI

## Build

```bash
wit-bindgen-go generate --world plugin --out internal/gen ../wit
mkdir -p build
tinygo build -target=wasip2 --wit-package ../wit --wit-world plugin \
  -o build/cordis_example_wasm_plugin_go.wasm .
```

## Using with `cordis build` and `cordis dev`

The sibling [`cordis.yml`](./cordis.yml) uses the built-in `toolchain: go` preset:

```yaml
- id: cordis-example-wasm-plugin-go
  name: ./build/cordis_example_wasm_plugin_go.wasm
  source: .
  toolchain: go
  wit_dir: ./wit
  profile: standard
  watch_extensions: ['go', 'mod', 'wit']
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

`verify.sh` checks for `tinygo` and `wit-bindgen-go`, skipping cleanly when either is not installed.

## Loading in the Host

Set `CORDIS_WASM_PLUGIN_PATH` to the compiled `.wasm` component and run [`examples/wasmtime-plugin`](../wasmtime-plugin):

```bash
CORDIS_WASM_PLUGIN_PATH=examples/wasm-plugin-go/build/cordis_example_wasm_plugin_go.wasm \
  cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml -- --profile standard
```

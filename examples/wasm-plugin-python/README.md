# Cordis Python WebAssembly Plugin Example

A minimal **Python** WebAssembly Component Model plugin implementing the `cordis:plugin@1.0.0` WIT world (`../wit/cordis-plugin.wit`).

It decodes binary `postcard` configuration during `guest.apply`, registers the `example` service via `host.provide`, handles `guest.on-call` RPC requests (zero JSON), invokes host services via `host.call`, and emits a `lifecycle:disposed` event via `host.emit` on shutdown.

Contracts: [WIT index](../wit/README.md) · [binary wire format](../../crates/cordis-package-wasm/wit/wire-format.md) · [WASI HTTP](../../crates/cordis-package-wasm/wit/wasi-http/proxy.wit) · [WASI Cloud](../../crates/cordis-package-wasm/wit/wasi-cloud/world.wit)

## Prerequisites

- Python `>= 3.11`
- [`componentize-py`](https://github.com/bytecodealliance/componentize-py) (`pip install componentize-py`)

## Build

```bash
mkdir -p build
componentize-py -d ../wit -w plugin bindings .
componentize-py -d ../wit -w plugin componentize app \
  -o build/cordis_example_wasm_plugin_python.wasm
```

## Using with `cordis build` and `cordis dev`

The sibling [`cordis.yml`](./cordis.yml) uses the built-in `toolchain: python` preset:

```yaml
- id: cordis-example-wasm-plugin-python
  name: ./build/cordis_example_wasm_plugin_python.wasm
  source: .
  toolchain: python
  wit_dir: ./wit
  profile: polyglot
  watch_extensions: ['py', 'toml', 'wit']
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

`verify.sh` checks for `componentize-py` and skips cleanly when it is not installed.

## Loading in the Host

Python components embed CPython and require the `polyglot` resource profile (64 MiB module limit, 256 MiB linear memory, 500M init fuel, 25M run fuel). Set `CORDIS_WASM_PLUGIN_PATH` and pass `--profile polyglot` to [`examples/wasmtime-plugin`](../wasmtime-plugin):

```bash
CORDIS_WASM_PLUGIN_PATH=examples/wasm-plugin-python/build/cordis_example_wasm_plugin_python.wasm \
  cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml -- --profile polyglot
```

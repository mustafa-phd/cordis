# Cordis Python WebAssembly Plugin Example

A minimal **Python** WebAssembly Component Model plugin implementing the `cordis:plugin@0.2.0` WIT world (`wit/cordis-plugin.wit`).

It reads typed `config-entry` values directly during `lifecycle.init`, handles binary `postcard`-encoded custom event payloads (zero JSON), invokes host services, and emits a `lifecycle:disposed` event on shutdown.

## Prerequisites

- Python `>= 3.11`
- [`componentize-py`](https://github.com/bytecodealliance/componentize-py) (`pip install componentize-py`)

## Build

```bash
mkdir -p build
componentize-py -d wit -w plugin bindings .
componentize-py -d wit -w plugin componentize app \
  -o build/cordis_example_wasm_plugin_python.wasm
```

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

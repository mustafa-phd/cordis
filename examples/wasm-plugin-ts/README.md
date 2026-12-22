# Cordis TypeScript WebAssembly Plugin Example

A minimal **TypeScript** WebAssembly Component Model plugin implementing the `cordis:plugin@0.2.0` WIT world (`wit/cordis-plugin.wit`).

It reads typed `config-entry` values directly during `lifecycle.init`, handles binary `postcard`-encoded custom event payloads (zero JSON), invokes host services, and emits a `lifecycle:disposed` event on shutdown.

## Prerequisites

- Node.js `>= 20`
- `typescript`, `@bytecodealliance/jco`, and `@bytecodealliance/componentize-js` (`npm install`)

## Build

```bash
npm install
npm run build
```

`npm run build` compiles `src/plugin.ts` into `dist/plugin.js` with `tsc`, then runs `jco componentize` to produce `build/cordis_example_wasm_plugin_ts.wasm`.

## Verify

```bash
./verify.sh
```

`verify.sh` checks for `tsc` and `jco` on `PATH` and skips cleanly when either is not installed.

## Loading in the Host

TypeScript/JavaScript components embed StarlingMonkey and require the `polyglot` resource profile (64 MiB module limit, 128 MiB linear memory, 100M fuel). Pass `--profile polyglot` to [`examples/wasmtime-plugin`](../wasmtime-plugin):

```bash
cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml -- \
  --profile polyglot \
  examples/wasm-plugin-ts/build/cordis_example_wasm_plugin_ts.wasm
```

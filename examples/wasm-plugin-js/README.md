# Cordis JavaScript WebAssembly Plugin Example

A minimal **JavaScript** WebAssembly Component Model plugin implementing the `cordis:plugin@1.0.0` WIT world (`../wit/cordis-plugin.wit`).

> For a TypeScript starter with `tsconfig.json`, see [`examples/wasm-plugin-ts`](../wasm-plugin-ts).

It decodes binary `postcard` configuration during `guest.apply`, registers the `example` service via `host.provide`, handles `guest.on-call` RPC requests (zero JSON), invokes host services via `host.call`, and emits a `lifecycle:disposed` event via `host.emit` on shutdown.

Contracts: [WIT index](../wit/README.md) · [binary wire format](../../crates/cordis-package-wasm/wit/wire-format.md) · [WASI HTTP](../../crates/cordis-package-wasm/wit/wasi-http/proxy.wit) · [WASI Cloud](../../crates/cordis-package-wasm/wit/wasi-cloud/world.wit)

## Prerequisites

- Node.js `>= 20`
- `@bytecodealliance/jco` and `@bytecodealliance/componentize-js` (`npm install`)

## Build

```bash
npm install
npm run build
```

## Using with `cordis build` and `cordis dev`

The sibling [`cordis.yml`](./cordis.yml) uses the built-in `toolchain: js` preset (supported presets: `auto`, `rust`, `c`, `cpp`, `go`, `js`, `ts`, `python`):

```yaml
- id: cordis-example-wasm-plugin-js
  name: ./build/cordis_example_wasm_plugin_js.wasm
  source: .
  toolchain: js
  wit_dir: ./wit
  profile: polyglot
  watch_extensions: ['js', 'mjs', 'cjs', 'wit']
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

`verify.sh` checks for `jco` in local `node_modules/.bin` before falling back to `PATH`, and skips cleanly when it is not installed (pass `--strict` to fail instead).

## Loading in the Host

JavaScript components embed StarlingMonkey and require the `polyglot` resource profile (64 MiB module limit, 256 MiB linear memory, 500M init fuel, 25M run fuel). Set `CORDIS_WASM_PLUGIN_PATH` and pass `--profile polyglot` to [`examples/wasmtime-plugin`](../wasmtime-plugin):

```bash
CORDIS_WASM_PLUGIN_PATH=examples/wasm-plugin-js/build/cordis_example_wasm_plugin_js.wasm \
  cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml -- --profile polyglot
```

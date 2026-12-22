# {{project_name}}

Minimal C WebAssembly Component Model plugin (`cordis:plugin@0.1.0`) targeting WASI Preview 2 (`wasm32-wasip2`) with binary `postcard` framing (zero JSON across the WIT boundary).

## Prerequisites

- [`wit-bindgen`](https://github.com/bytecodealliance/wit-bindgen) (`wit-bindgen c`)
- [`wasi-sdk`](https://github.com/WebAssembly/wasi-sdk) (`WASI_SDK_PATH` pointing to your `wasi-sdk` installation with `wasm32-wasip2` support)
- `cordis` CLI (`cordis keygen`, `cordis sign-wasm`, `cordis verify-wasm`, `cordis run`)

## Binary `postcard` Contract

All payloads crossing `cordis:plugin@0.1.0` (`lifecycle.init`, `lifecycle.on-event`, `service.call`, `events.emit`) use compact binary `postcard` encoding (never JSON):

- `PluginConfig { greeting: String }` — varint byte length + UTF-8 bytes
- `PluginRequest { name: String, count: u32 }` — varint string + unsigned LEB128 `u32`
- `PluginResponse { greeting: String, count: u32, plugin: String }` — varint string + unsigned LEB128 `u32` + varint string

## Build, Sign, and Run

```bash
# 1. Generate WIT bindings and compile to a WASI Preview 2 component
make

# 2. Generate an ML-DSA-65 signing keypair and sign the .wasm component
cordis keygen
cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk --plugin-name {{project_name}}
cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk --plugin-name {{project_name}}

# 3. Run under strict ML-DSA-65 verification
cordis run --trust-key ./cordis.ml-dsa-65.pk
```

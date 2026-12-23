# {{project_name}}

Minimal C++ WebAssembly Component Model plugin (`cordis:plugin@1.0.0`) targeting WASI Preview 2 (`wasm32-wasip2`) with `guest` (`apply`, `on-event`, `on-call`, `dispose`) and binary `postcard` framing over the `host` byte-bus (zero JSON across the WIT boundary).

## Prerequisites

- [`wit-bindgen`](https://github.com/bytecodealliance/wit-bindgen) (`wit-bindgen c`)
- [`wasi-sdk`](https://github.com/WebAssembly/wasi-sdk) (`WASI_SDK_PATH` pointing to your `wasi-sdk` installation with `wasm32-wasip2` `clang++` support)
- `cordis` CLI (`cordis dev`, `cordis build`, `cordis keygen`, `cordis sign-wasm`, `cordis verify-wasm`, `cordis run`)

## Binary `postcard` Config, RPC & Events (`1.0.0`)

- `guest.apply` receives `postcard`-encoded configuration bytes from `cordis.yml` and registers the `{{project_name}}` service via `host.provide`.
- `guest.on-call`, `guest.on-event`, and `host.emit` exchange compact binary `postcard` payloads (never JSON):
  - `PluginRequest { name: String, count: u32 }` — varint string + unsigned LEB128 `u32`
  - `PluginResponse { greeting: String, count: u32, plugin: String }` — varint string + unsigned LEB128 `u32` + varint string

## Develop, Build, Sign, and Run

```bash
# 1. Live-reload development with ephemeral ML-DSA-65 dev signing
cordis dev

# 2. Signed production build and strict verification run
cordis keygen
cordis build --release --sign-key ./cordis.ml-dsa-65.sk
cordis run --trust-key ./cordis.ml-dsa-65.pk

# 3. Or build and sign manually with Make
make
cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk --plugin-name {{project_name}}
cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk --plugin-name {{project_name}}
```

# {{project_name}}

Minimal JavaScript/TypeScript WebAssembly Component Model plugin (`cordis:plugin@0.1.0`) targeting WASI Preview 2 via [`jco componentize`](https://bytecodealliance.github.io/jco/) with binary `postcard` framing (zero JSON across the WIT boundary).

## Prerequisites

- Node.js `>=22` with `@bytecodealliance/jco` and `@bytecodealliance/componentize-js`
- `cordis` CLI (`cordis keygen`, `cordis sign-wasm`, `cordis verify-wasm`, `cordis run`)

## Binary `postcard` Contract

All payloads crossing `cordis:plugin@0.1.0` use compact binary `postcard` encoding (never JSON):

- `PluginConfig { greeting: String }`
- `PluginRequest { name: String, count: u32 }`
- `PluginResponse { greeting: String, count: u32, plugin: String }`

## Build, Sign, and Run

```bash
# 1. Install dev dependencies and compile to a WASI Preview 2 component
npm install
npm run build

# 2. Generate an ML-DSA-65 signing keypair and sign the .wasm component
cordis keygen
cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk --plugin-name {{project_name}}
cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk --plugin-name {{project_name}}

# 3. Run under strict ML-DSA-65 verification
cordis run --trust-key ./cordis.ml-dsa-65.pk
```

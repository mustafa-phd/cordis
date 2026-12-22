# {{project_name}}

Minimal Python WebAssembly Component Model plugin (`cordis:plugin@0.1.0`) targeting WASI Preview 2 via [`componentize-py`](https://github.com/bytecodealliance/componentize-py) with binary `postcard` framing (zero JSON across the WIT boundary).

## Prerequisites

- Python `>=3.11` and `componentize-py` (`pip install componentize-py`)
- `cordis` CLI (`cordis keygen`, `cordis sign-wasm`, `cordis verify-wasm`, `cordis run`)

## Binary `postcard` Contract

All payloads crossing `cordis:plugin@0.1.0` use compact binary `postcard` encoding (never JSON):

- `PluginConfig { greeting: String }`
- `PluginRequest { name: String, count: u32 }`
- `PluginResponse { greeting: String, count: u32, plugin: String }`

## Build, Sign, and Run

```bash
# 1. Generate Python WIT bindings (optional for type checking) and compile to a WASI Preview 2 component
mkdir -p build
componentize-py -d wit -w plugin bindings .
componentize-py -d wit -w plugin componentize app -o ./build/{{crate_name}}.wasm

# 2. Generate an ML-DSA-65 signing keypair and sign the .wasm component
cordis keygen
cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk --plugin-name {{project_name}}
cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk --plugin-name {{project_name}}

# 3. Run under strict ML-DSA-65 verification
cordis run --trust-key ./cordis.ml-dsa-65.pk
```

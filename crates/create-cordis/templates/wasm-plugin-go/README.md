# {{project_name}}

Minimal Go WebAssembly Component Model plugin (`cordis:plugin@0.2.0`) targeting WASI Preview 2 (`wasip2`) via TinyGo with typed `config-entry` configuration and binary `postcard` event framing (zero JSON across the WIT boundary).

## Prerequisites

- [TinyGo `>=0.34`](https://tinygo.org/) with `-target=wasip2`
- [`wit-bindgen-go`](https://pkg.go.dev/go.bytecodealliance.org/cmd/wit-bindgen-go)
- `cordis` CLI (`cordis dev`, `cordis build`, `cordis keygen`, `cordis sign-wasm`, `cordis verify-wasm`, `cordis run`)

## Typed `0.2.0` Config & Binary `postcard` Events

- `lifecycle.init` receives typed `list<config-entry>` records directly from `cordis.yml` (no manual config deserialization).
- Custom events (`lifecycle.on-event`, `service.call`, `events.emit`) use compact binary `postcard` encoding (never JSON):
  - `PluginRequest { name: String, count: u32 }`
  - `PluginResponse { greeting: String, count: u32, plugin: String }`

## Develop, Build, Sign, and Run

```bash
# 1. Generate Go WIT bindings
wit-bindgen-go generate --world plugin --out internal/gen ./wit

# 2. Live-reload development with ephemeral ML-DSA-65 dev signing
cordis dev

# 3. Signed production build and strict verification run
cordis keygen
cordis build --release --sign-key ./cordis.ml-dsa-65.sk
cordis run --trust-key ./cordis.ml-dsa-65.pk

# 4. Or build and sign manually with TinyGo
mkdir -p build
tinygo build -target=wasip2 --wit-package ./wit --wit-world plugin -o ./build/{{crate_name}}.wasm .
cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk --plugin-name {{project_name}}
cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk --plugin-name {{project_name}}
```

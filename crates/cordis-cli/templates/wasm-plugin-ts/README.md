# {{project_name}}

Minimal TypeScript WebAssembly Component Model plugin (`cordis:plugin@1.0.0`) targeting WASI Preview 2 via `tsc` + [`jco componentize`](https://bytecodealliance.github.io/jco/) with `guest` (`apply`, `on-event`, `on-call`, `dispose`) and binary `postcard` framing over the `host` byte-bus (zero JSON across the WIT boundary).

## Prerequisites

- Node.js `>=20`, `typescript` (`tsc`), and `jco` (`npm install`)
- `cordis` CLI (`cordis dev`, `cordis build`, `cordis keygen`, `cordis sign-wasm`, `cordis verify-wasm`, `cordis run`)

## Develop, Build, Sign, and Run

```bash
# 1. Install TypeScript and jco / componentize-js devDependencies
npm install

# 2. Live-reload development with ephemeral ML-DSA-65 dev signing
cordis dev

# 3. Signed production build and strict verification run
cordis keygen
cordis build --release --sign-key ./cordis.ml-dsa-65.sk
cordis run --trust-key ./cordis.ml-dsa-65.pk
```

# {{project_name}}

Minimal Cordis WebAssembly Component Model plugin (`cordis:plugin@0.2.0`) targeting `wasm32-wasip2` with `cordis-package-sdk` (`CordisPluginV2`), `serde`, and binary `postcard`.

## Development

`cordis dev` compiles, signs with an ephemeral in-memory ML-DSA-65 dev key, and hot-reloads under strict trust verification with zero extra flags:

```bash
cargo test
cordis dev
cordis check
cordis doctor
```

## Signed Production Build

Generate a persistent ML-DSA-65 keypair, sign the release build, and run with `--trust-key`:

```bash
cordis keygen
cordis build --release --sign-key ./cordis.ml-dsa-65.sk
cordis run --trust-key ./cordis.ml-dsa-65.pk
```

# {{project_name}}

Minimal Cordis WebAssembly Component Model WASI Cloud plugin (`cordis:wasi-cloud@0.1.0`) targeting `wasm32-wasip2` with `wasi:config/store`, `wasi:keyvalue`, and `wasi:logging`.

## Development

```bash
cargo test
cordis dev --variable greeting=Hello
cordis check
cordis doctor
```

## WIT Contract

The bundled `wit/` package tree matches `cordis wit export --world wasi-cloud`:

```bash
cordis wit export --world wasi-cloud --out ./wit
```

## Signed Production Build

Generate a persistent ML-DSA-65 keypair, sign the release build, and run with `--trust-key`:

```bash
cordis keygen
cordis build --release --world wasi-cloud --sign-key ./cordis.ml-dsa-65.sk
cordis run --trust-key ./cordis.ml-dsa-65.pk --variable greeting=Hello
```

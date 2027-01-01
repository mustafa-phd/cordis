# {{project_name}}

Minimal Cordis WebAssembly Component Model WASI Messaging handler plugin (`wasi:messaging/incoming-handler`) targeting `wasm32-wasip2`.

## Development

```bash
cargo test
cordis dev
cordis check
cordis doctor
```

## WIT Contract

The bundled `wit/` package tree matches `cordis wit export --world wasi-messaging-handler`:

```bash
cordis wit export --world wasi-messaging-handler --out ./wit
```

## Signed Production Build

Generate a persistent ML-DSA-65 keypair, sign the release build, and run with `--trust-key`:

```bash
cordis keygen
cordis build --release --world wasi-messaging-handler --sign-key ./cordis.ml-dsa-65.sk
cordis run --trust-key ./cordis.ml-dsa-65.pk
```

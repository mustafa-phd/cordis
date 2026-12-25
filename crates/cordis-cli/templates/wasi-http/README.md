# {{project_name}}

Minimal Cordis WebAssembly Component Model WASI HTTP proxy plugin (`wasi:http/proxy`) targeting `wasm32-wasip2` with declarative HTTP routes in `cordis.yml`.

## Development

`cordis dev` compiles, signs with an ephemeral in-memory ML-DSA-65 dev key, mounts the declarative HTTP routes on `@cordisjs/server`, and hot-reloads under strict trust verification:

```bash
cargo test
cordis dev
cordis check
cordis doctor
```

## WIT Contract

The bundled `wit/proxy.wit` contract matches `cordis wit export --world wasi-http`:

```bash
cordis wit export --world wasi-http --out ./wit/proxy.wit
```

## Signed Production Build

Generate a persistent ML-DSA-65 keypair, sign the release build, and run with `--trust-key`:

```bash
cordis keygen
cordis build --release --world wasi-http --sign-key ./cordis.ml-dsa-65.sk
cordis run --trust-key ./cordis.ml-dsa-65.pk
```

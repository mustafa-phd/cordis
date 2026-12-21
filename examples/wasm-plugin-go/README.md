# Go WebAssembly Component Model Plugin Example (`cordis:plugin@0.1.0`)

A standalone Go WebAssembly Component Model plugin targeting WASI Preview 2 (`wasip2`) via TinyGo and `wit-bindgen-go`. It mirrors the `PluginConfig`, `PluginRequest`, and `PluginResponse` binary `postcard` contract from [`examples/wasm-plugin`](../wasm-plugin) with zero JSON across the WIT boundary.

Cordis enforces a **WASM-only plugin policy**: external plugins must compile to WebAssembly Component Model (`.wasm`) binaries (never native `.node`, `.so`, `.dylib`, or `.dll` libraries) and are verified with FIPS 204 ML-DSA-65 + BLAKE3 under `WasmTrustPolicy::Strict`.

## Prerequisites

- [TinyGo `>=0.34`](https://tinygo.org/) (`-target=wasip2`)
- [`wit-bindgen-go`](https://pkg.go.dev/go.bytecodealliance.org/cmd/wit-bindgen-go)
- Cordis CLI (`cargo run --locked -p cordis-cli -- ...`)

## Build

```bash
cd examples/wasm-plugin-go
wit-bindgen-go generate --world plugin --out internal/gen ./wit
mkdir -p build
tinygo build -target=wasip2 --wit-package ./wit --wit-world plugin \
  -o build/cordis_example_wasm_plugin_go.wasm .
```

## Sign & Verify (ML-DSA-65)

```bash
cargo run --locked -p cordis-cli -- keygen
cargo run --locked -p cordis-cli -- sign-wasm \
  examples/wasm-plugin-go/build/cordis_example_wasm_plugin_go.wasm \
  --key ./cordis.ml-dsa-65.sk
cargo run --locked -p cordis-cli -- verify-wasm \
  examples/wasm-plugin-go/build/cordis_example_wasm_plugin_go.wasm \
  --trust-key ./cordis.ml-dsa-65.pk
```

## Run with `examples/wasmtime-plugin`

```bash
CORDIS_WASM_PLUGIN_PATH=examples/wasm-plugin-go/build/cordis_example_wasm_plugin_go.wasm \
  cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml
```

## Optional Verification Script

```bash
bash examples/wasm-plugin-go/verify.sh
```

The script exits cleanly (`0`) with a `SKIP:` message when `tinygo` or `wit-bindgen-go` is not installed.

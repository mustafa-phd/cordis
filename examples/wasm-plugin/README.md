# Rust WebAssembly Component Model Plugin Example (`cordis-package-sdk`)

A minimal, standalone Rust `1.100.1` WebAssembly Component Model plugin (`cordis:plugin@0.2.0`) targeting `wasm32-wasip2` with `cordis-package-sdk` (`CordisPluginV2`), `serde`, and compact binary `postcard` (zero JSON wire serialization, zero `regex`).

Cordis enforces a **WASM-only plugin policy**: plugins compile to WebAssembly Component Model (`.wasm`) artifacts loaded by `cordis-package-wasm` (Wasmtime) and exchange typed binary `postcard` payloads.

## Prerequisites

- Rust `1.100.1` (pinned in repository `rust-toolchain.toml`) with `rustfmt`, `clippy`, and the `wasm32-wasip2` target (`rustup target add wasm32-wasip2`)

## Build and Test

Run native Rust unit tests (including `cordis_package_sdk::testing::TestHarness` lifecycle round-trip tests):

```bash
cargo test --locked --manifest-path examples/wasm-plugin/Cargo.toml --all-targets
```

Compile the WebAssembly Component Model `.wasm` artifact for `wasm32-wasip2`:

```bash
cargo build --locked --manifest-path examples/wasm-plugin/Cargo.toml --target wasm32-wasip2 --release
```

Run Clippy checks:

```bash
cargo clippy --locked --manifest-path examples/wasm-plugin/Cargo.toml --all-targets -- -D warnings
cargo clippy --locked --manifest-path examples/wasm-plugin/Cargo.toml --target wasm32-wasip2 -- -D warnings
```

Run the example smoke script (runs `cargo test` and builds the WASM artifact):

```bash
node examples/wasm-plugin/smoke.mjs
```

Validate or run with the Cordis CLI using `examples/wasm-plugin/cordis.yml`:

```bash
cd examples/wasm-plugin
cordis check
cordis doctor
cordis run
```

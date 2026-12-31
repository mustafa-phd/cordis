# Rust WebAssembly Component Model Plugin Example (`cordis-package-sdk`)

A minimal, standalone Rust `1.100.1` WebAssembly Component Model plugin (`cordis:plugin@1.0.0`) targeting `wasm32-wasip2` with `cordis-package-sdk` (`CordisPlugin`), `serde`, and compact binary `postcard` (zero JSON wire serialization, zero `regex`).

Cordis enforces a **WASM-only plugin policy**: plugins compile to WebAssembly Component Model (`.wasm`) artifacts loaded by `cordis-package-wasm` (Wasmtime) and exchange typed binary `postcard` payloads.

## Prerequisites

- Rust `1.100.1` (pinned in repository `rust-toolchain.toml`) with `rustfmt`, `clippy`, and the `wasm32-wasip2` target (`rustup target add wasm32-wasip2`)

## Build and Test

Run native Rust unit tests:

```bash
cargo test --manifest-path examples/wasm-plugin/Cargo.toml --all-targets
```

Compile the WebAssembly Component Model `.wasm` artifact for `wasm32-wasip2`:

```bash
cargo build --manifest-path examples/wasm-plugin/Cargo.toml --target wasm32-wasip2 --release
```

Run Clippy checks:

```bash
cargo clippy --manifest-path examples/wasm-plugin/Cargo.toml --all-targets -- -D warnings
cargo clippy --manifest-path examples/wasm-plugin/Cargo.toml --target wasm32-wasip2 -- -D warnings
```

Develop, validate, sign, or run with the Cordis CLI using `examples/wasm-plugin/cordis.yml`:

```bash
cd examples/wasm-plugin

# Develop with live reload (uses an ephemeral in-memory ML-DSA-65 dev key)
cordis dev

# Or generate a persistent ML-DSA-65 keypair, build + sign, and run under strict trust verification
cordis keygen
cordis build --release --sign-key ./cordis.ml-dsa-65.sk
cordis check
cordis doctor --trust-key ./cordis.ml-dsa-65.pk
cordis run --trust-key ./cordis.ml-dsa-65.pk
```

For quick local runs with an unsigned `.wasm` artifact (for example after a manual `cargo build`), pass `--allow-unsigned-wasm`:

```bash
cordis doctor --allow-unsigned-wasm
cordis run --allow-unsigned-wasm
```

## Verify

Run end-to-end component-model, ML-DSA-65 signing, and host execution verification for the Rust plugin (skips cleanly if `wasm32-wasip2` or `wasm-tools` is not installed; pass `--strict` to fail instead):

```bash
./verify.sh
```

To verify all seven language examples (`rust`, `c`, `cpp`, `go`, `js`, `python`, `ts`) sequentially from the repository root:

```bash
examples/scripts/verify-wasm-plugin.sh all
```

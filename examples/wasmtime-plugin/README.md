# Wasmtime Component Model Plugin Example (`cordis-package-wasm`)

A minimal, standalone Rust `1.100.1` host example demonstrating how `cordis-package-wasm` loads a `cordis:plugin@0.1.0` WebAssembly Component Model plugin under `WasmTrustPolicy::Strict` with FIPS 204 ML-DSA-65 + BLAKE3 signature verification, passes binary `postcard`-encoded configuration, mediates capability-scoped `WasmRpcService` calls, dispatches `lifecycle.on-event`, and deterministically drops the Wasmtime store on `Fiber::dispose()`.

## Prerequisites

- **Rust `1.100.1`** (pinned in the repository root `rust-toolchain.toml`) with `rustfmt`, `clippy`, and the `wasm32-wasip2` target.

## Run Locally

Execute the end-to-end host + Wasmtime component demo from the repository root. By default, the example compiles `examples/wasm-plugin` for `wasm32-wasip2`, generates an ephemeral ML-DSA-65 keypair, writes a detached `.wasm.sig` sidecar, trusts the public key via `WasmPluginLoader::with_defaults()?.with_trusted_key(...)`, and executes `postcard` RPC calls:

```bash
cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml
```

Expected output:

```text
Plugin local reply: PluginResponse { greeting: "Welcome, Cordis!", count: 42, plugin: "cordis-example-wasm-plugin" }
Plugin host RPC reply: PluginResponse { greeting: "Hello from Wasmtime host, Wasmtime!", count: 10, plugin: "host-greeter-rpc" }
Plugin fiber disposed and Wasmtime store dropped cleanly.
```

## Load a Plugin Built in Any Language (`CORDIS_WASM_PLUGIN_PATH`)

Point `CORDIS_WASM_PLUGIN_PATH` at any compiled `cordis:plugin@0.1.0` WASI Preview 2 component (Rust, C, Go, Python, or JavaScript/TypeScript):

```bash
CORDIS_WASM_PLUGIN_PATH=examples/wasm-plugin-go/build/cordis_example_wasm_plugin_go.wasm \
  cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml
```

## Run Tests and Clippy

Verify the `postcard` RPC round-trip, `Inject` capability-scoping denial, and strict ML-DSA-65 verification:

```bash
cargo test --manifest-path examples/wasmtime-plugin/Cargo.toml --all-targets
cargo clippy --manifest-path examples/wasmtime-plugin/Cargo.toml --all-targets -- -D warnings
```

## Related Guides

- [Rust Quickstart](../../docs/guide/rust-quickstart.md)
- [WebAssembly Component Model Plugins](../../docs/guide/advanced/rust-wasm-plugins.md)
- WIT contract: [`crates/cordis-package-wasm/wit/cordis-plugin.wit`](../../crates/cordis-package-wasm/wit/cordis-plugin.wit)

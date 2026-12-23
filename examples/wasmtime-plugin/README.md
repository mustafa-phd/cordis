# Wasmtime Component Model Plugin Example (`cordis-package-wasm`)

A minimal, standalone Rust `1.100.1` host example demonstrating how `cordis-package-wasm` loads a `cordis:plugin@1.0.0` WebAssembly Component Model plugin under `WasmTrustPolicy::Strict` with FIPS 204 ML-DSA-65 + BLAKE3 signature verification, passes binary `postcard` configuration via `WasmPluginConfig::from_value`, mediates capability-scoped `WasmRpcService` calls, dispatches `guest.on-call` / `guest.on-event`, and deterministically drops the Wasmtime store on `Fiber::dispose()`.

## Prerequisites

- **Rust `1.100.1`** (pinned in the repository root `rust-toolchain.toml`) with `rustfmt`, `clippy`, and the `wasm32-wasip2` target.

## Run Locally

Execute the end-to-end host + Wasmtime component demo from the repository root. By default, the example compiles `examples/wasm-plugin` for `wasm32-wasip2`, generates an ephemeral ML-DSA-65 keypair, writes a detached `.wasm.sig` sidecar, trusts the public key via `WasmPluginLoader::with_profile(profile)?.with_trusted_key(...)`, and executes `postcard` RPC calls:

```bash
cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml
# Or select an explicit resource profile (minimal, standard, polyglot):
cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml -- --profile polyglot
```

Expected output:

```text
Resource profile: standard
Plugin local reply: PluginResponse { greeting: "Welcome, Cordis!", count: 42, plugin: "cordis-example-wasm-plugin" }
Plugin host RPC reply: PluginResponse { greeting: "Hello from Wasmtime host, Wasmtime!", count: 10, plugin: "host-greeter-rpc" }
Plugin fiber disposed and Wasmtime store dropped cleanly.
```

## Load a Plugin Built in Any Language (`CORDIS_WASM_PLUGIN_PATH`)

Point `CORDIS_WASM_PLUGIN_PATH` at any compiled `cordis:plugin@1.0.0` WASI Preview 2 component (Rust, C, C++, Go, Python, JavaScript, or TypeScript), selecting `--profile standard` (Rust/C/C++/Go) or `--profile polyglot` (Python/JavaScript/TypeScript, up to 64 MiB):

```bash
CORDIS_WASM_PLUGIN_PATH=examples/wasm-plugin-go/build/cordis_example_wasm_plugin_go.wasm \
  cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml -- --profile standard

CORDIS_WASM_PLUGIN_PATH=examples/wasm-plugin-python/build/cordis_example_wasm_plugin_python.wasm \
  cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml -- --profile polyglot
```

## Run Tests and Clippy

Verify `--profile` parsing, `cordis:plugin@1.0.0` binary `postcard` config + RPC round-trip, `Inject` capability-scoping denial, and strict ML-DSA-65 verification:

```bash
cargo test --manifest-path examples/wasmtime-plugin/Cargo.toml --all-targets
cargo clippy --manifest-path examples/wasmtime-plugin/Cargo.toml --all-targets -- -D warnings
```

## Related Guides

- [Rust Quickstart](../../docs/guide/rust-quickstart.md)
- [WebAssembly Component Model Plugins](../../docs/guide/advanced/rust-wasm-plugins.md)
- WIT contract: [`crates/cordis-package-wasm/wit/plugin.wit`](../../crates/cordis-package-wasm/wit/plugin.wit)

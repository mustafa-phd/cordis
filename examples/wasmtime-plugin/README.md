# Wasmtime Component Model Plugin Example (`cordis-wasm-host`)

A minimal, standalone Rust `1.99.1` host example demonstrating how `cordis-wasm-host` loads a `cordis:plugin@0.1.0` WebAssembly Component Model plugin, passes binary `postcard`-encoded configuration, mediates capability-scoped `WasmRpcService` calls, dispatches `lifecycle.on-event`, and deterministically drops the Wasmtime store on `Fiber::dispose()`.

## Prerequisites

- **Rust `1.99.1`** (pinned in the repository root `rust-toolchain.toml`) with `rustfmt` and `clippy`.

## Run Locally

Execute the end-to-end host + Wasmtime component demo from the repository root:

```bash
cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml
```

Expected output:

```text
Plugin init reply: GreetingReply { message: "Hello from Wasmtime host, Cordis!", count: 42 }
Plugin event echo: PingEvent { sequence: 1, note: "postcard-round-trip" }
Plugin fiber disposed and Wasmtime store dropped cleanly.
```

## Run Tests and Clippy

Verify both the happy-path `postcard` RPC round-trip and `Inject` capability-scoping denial:

```bash
cargo test --manifest-path examples/wasmtime-plugin/Cargo.toml --all-targets
cargo clippy --manifest-path examples/wasmtime-plugin/Cargo.toml --all-targets -- -D warnings
```

## Related Guides

- [Rust Quickstart](../../docs/guide/rust-quickstart.md)
- [Migrating from TypeScript to Rust](../../docs/guide/migration/typescript-to-rust.md)
- [Rust & WebAssembly Plugins](../../docs/guide/advanced/rust-wasm-plugins.md)
- WIT contract: [`crates/cordis-wasm-host/wit/cordis-plugin.wit`](../../crates/cordis-wasm-host/wit/cordis-plugin.wit)

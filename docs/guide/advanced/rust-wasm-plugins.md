---
description: Author WASM-only Rust plugins for Cordis targeting wasm32-unknown-unknown with Rust 1.99.1, serde, binary postcard, wasm-bindgen, and serde-wasm-bindgen.
---

# Rust & WebAssembly Plugins

Cordis enforces a **WASM-only plugin policy** for native-speed extensions. Native `.node` addons (N-API / `napi-rs`) are disallowed so plugins remain portable, sandboxable, and compatible with both the Node.js host (`wasm-bindgen`) and the native Rust host (`cordis-wasm-host` on Wasmtime).

For complete runnable starter projects, see:

- [`examples/wasm-plugin`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin) — Node.js `wasm-bindgen` + `serde-wasm-bindgen` / binary `postcard` plugin targeting `wasm32-unknown-unknown`.
- [`examples/wasmtime-plugin`](https://github.com/cordiverse/cordis/tree/main/examples/wasmtime-plugin) — Native Rust Wasmtime Component Model host (`cordis-wasm-host`) implementing `cordis:plugin@0.1.0` over binary `postcard`.

See also the [Rust Quickstart](../rust-quickstart.md) and [Migrating from TypeScript to Rust](../migration/typescript-to-rust.md).

## Toolchain Prerequisites

- **Rust `1.99.1`** (pinned in `rust-toolchain.toml`) with `rustfmt`, `clippy`, and the **`wasm32-unknown-unknown`** target.
- **`wasm-bindgen-cli`** matching the `wasm-bindgen` version pinned in `Cargo.lock`.
- **Node.js `>=22`**.

## Serialization Guidelines

Across the Rust/WASM host boundary, prefer zero-JSON binary or structured serialization:

1. **Binary `postcard` (`&[u8]` / `Vec<u8>`)**: Compact, deterministic binary `serde` wire format ideal for cross-boundary protocol envelopes, IPC frames, and Wasmtime component calls (`cordis-config-core`, `cordis-server`, `cordis-wasm-host`).
2. **Direct `serde-wasm-bindgen`**: Converts Rust `serde` types directly to/from JavaScript `JsValue` objects without intermediate JSON string encoding (`cordis-wasm-bridge`).

Avoid JSON string serialization (`serde_json::to_string` / `JSON.stringify`) at the WASM boundary whenever typed `postcard` or `serde-wasm-bindgen` can be used.

## Minimal Plugin Structure

Configure your crate as `crate-type = ["cdylib", "rlib"]` so it compiles both for native `cargo test` and for `wasm32-unknown-unknown`:

```toml
[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
postcard = { version = "1.2.0", features = ["alloc"] }
serde = { version = "1.0.230", features = ["derive"] }

[target.'cfg(target_arch = "wasm32")'.dependencies]
js-sys = "0.3"
serde-wasm-bindgen = "0.6.5"
wasm-bindgen = "0.2"
```

Keep core logic pure and target-independent, and gate `wasm_bindgen` exports behind `#[cfg(target_arch = "wasm32")]`:

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRequest {
    pub name: String,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginResponse {
    pub greeting: String,
    pub count: u32,
    pub plugin: String,
}

pub fn handle_request_bytes(input: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: PluginRequest = postcard::from_bytes(input)?;
    let res = PluginResponse {
        greeting: format!("Hello, {}!", req.name.trim()),
        count: req.count.saturating_add(1),
        plugin: "cordis-example-wasm-plugin".to_string(),
    };
    postcard::to_allocvec(&res)
}
```

## Build and Verify the Example

Run Rust unit tests, compile to `wasm32-unknown-unknown`, generate Node.js bindings, and execute the smoke test:

```bash
cargo test --manifest-path examples/wasm-plugin/Cargo.toml --all-targets
node examples/wasm-plugin/build.mjs
node examples/wasm-plugin/smoke.mjs
```

## Workspace WASM Crates & Runtime Support

- [`crates/cordis-wasm-bridge`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-wasm-bridge) — Shared `wasm32` `serde-wasm-bindgen` and `postcard` error/conversion helpers.
- [`crates/cordis-wasm-host`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-wasm-host) — Wasmtime Component Model host runtime with versioned WIT interfaces, `postcard` framing, and in-process `.wasm` hot reload.
- [`crates/cordis-config-core`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-config-core) — Hybrid Rust/WASM config engine powering `@cordisjs/spec`.
- [`crates/cordis-package-manager`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-package-manager) — Pure-logic Rust/WASM core powering `@cordisjs/package-manager`.
- [`@cordisjs/wasm-loader`](https://github.com/cordiverse/cordis/tree/main/packages/wasm-loader) — Shared lazy loader for co-located `wasm-bindgen` bindings.
- [`@cordisjs/hmr`](https://github.com/cordiverse/cordis/tree/main/packages/hmr) — Watches `.wasm` artifacts via `watch.wasmFiles` and dispatches `hmr/wasm-reload` for in-place reload.

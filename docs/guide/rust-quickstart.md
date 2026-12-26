---
description: Build and run a native Rust Cordis HTTP server on ntex + tokio, invoke cordis-cli, and load a signed Wasmtime Component Model plugin using binary postcard payloads.
---

# Rust Quickstart

Cordis provides a native Rust runtime built around `cordis-core`, `cordis-server` (`ntex` + `tokio`), `cordis-fs`, `cordis-cli`, and `cordis-package-wasm` (Wasmtime Component Model with binary `postcard` framing and ML-DSA-65 signature verification). You can run native Rust servers and sandboxed WebAssembly plugins without installing Node.js.

## Prerequisites

- **Rust `1.100.1`** (pinned in the repository root `rust-toolchain.toml`) with `rustfmt`, `clippy`, and the **`wasm32-wasip2`** target:

```bash
rustc --version
# rustc 1.100.1 (...)
```

If you are working inside a clone of the Cordis repository, `rustup` automatically selects `1.100.1` from `rust-toolchain.toml`.

## 1. Run the Native HTTP Server (`cordis-server`)

The standalone starter in [`examples/rust-server`](https://github.com/mustafa-phd/cordis/tree/main/examples/rust-server) boots `cordis_server::Server` on **`ntex`** and **`tokio`**, registers fiber-scoped HTTP routes (including a binary `postcard` RPC endpoint), and drains connections cleanly on `Ctrl+C`.

Start the server from the repository root:

```bash
cargo run --manifest-path examples/rust-server/Cargo.toml
```

In another terminal, query the live endpoints:

```bash
curl http://127.0.0.1:3000/health
# {"ok":true,"service":"cordis-rust-server"}

curl http://127.0.0.1:3000/hello/cordis
# Hello, cordis!
```

Run the included integration test (ephemeral port binding, route responses, `postcard` round-trip, and fiber-scoped route disposal) and Clippy check:

```bash
cargo test --manifest-path examples/rust-server/Cargo.toml --all-targets
cargo clippy --manifest-path examples/rust-server/Cargo.toml --all-targets -- -D warnings
```

### How Fiber-Scoped Routes Work

Every route registered on `cordis_server::Server` is backed by `ctx.effect()`. Mounting routes inside a child `Component` fiber ensures that disposing the fiber automatically removes all of its routes while keeping the server running:

```rust
use std::sync::Arc;
use cordis_core::{Component, Context, EffectOutput, FiberSnapshot};
use cordis_server::{RouteOptions, Server, ServerConfig};

let ctx = Context::new();
let server = Arc::new(Server::start(&ctx, ServerConfig::new(3000)).await?);

let route_server = Arc::clone(&server);
let routes = Component::new(move |route_ctx| {
    route_server
        .get(
            &route_ctx,
            "/hello/:name",
            Arc::new(|req, res, _next| {
                Box::pin(async move {
                    let name = req.params().get("name").unwrap_or("world");
                    res.text(format!("Hello, {name}!"));
                    Ok(None)
                })
            }),
            RouteOptions::default(),
        )
        .map_err(|err| cordis_core::CoreError::custom(err.to_string()))?;
    Ok(EffectOutput::None)
});

let route_fiber = ctx.use_component(routes)?;
assert_eq!(route_fiber.settle().await, FiberSnapshot::Active);

// Disposing the route fiber unregisters `/hello/:name` immediately.
route_fiber.dispose().await?;

// Disposing the root fiber gracefully drains and stops `cordis-server`.
ctx.fiber().dispose().await?;
```

## 2. Run the Native CLI (`cordis-cli`)

The native Rust CLI in [`crates/cordis-cli`](https://github.com/mustafa-phd/cordis/tree/main/crates/cordis-cli) implements the `cordis` binary, daemon supervisor with length-prefixed binary `postcard` IPC, and ML-DSA-65 WASM plugin signing commands (`keygen`, `sign-wasm`, `verify-wasm`).

Inspect available commands and flags:

```bash
cargo run --locked -p cordis-cli -- --help
cargo run --locked -p cordis-cli -- run --help
```

Common invocations:

```bash
# Run with file watching, bind override, and debug logging
cargo run --locked -p cordis-cli -- run ./cordis.yml --watch --listen 127.0.0.1:3000 --log-level debug

# Run under daemon supervision with heartbeat monitoring
cargo run --locked -p cordis-cli -- run ./cordis.yml --daemon

# Run directly in the current process without spawning a worker
cargo run --locked -p cordis-cli -- run ./cordis.yml --in-process --port 8080

# Generate an ML-DSA-65 keypair, sign a .wasm component, and verify it
cargo run --locked -p cordis-cli -- keygen
cargo run --locked -p cordis-cli -- sign-wasm ./my_plugin.wasm --key ./cordis.ml-dsa-65.sk
cargo run --locked -p cordis-cli -- verify-wasm ./my_plugin.wasm --trust-key ./cordis.ml-dsa-65.pk
```

## 3. Load a Wasmtime Component Plugin (`cordis-package-wasm`)

Cordis enforces a **WASM-only plugin policy**: native dynamic libraries (`.node`, `.so`, `.dylib`, `.dll`) are rejected by `WasmPluginLoader`, and all cross-boundary event/RPC payloads use compact binary **`postcard`** serialization over the versioned `cordis:plugin@1.0.0` WIT world (`crates/cordis-package-wasm/wit/plugin.wit`).

Run the standalone Wasmtime host + guest example in [`examples/wasmtime-plugin`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasmtime-plugin):

```bash
cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml
```

Expected output:

```text
Resource profile: standard
Plugin local reply: PluginResponse { greeting: "Welcome, Cordis!", count: 42, plugin: "cordis-example-wasm-plugin" }
Plugin host RPC reply: PluginResponse { greeting: "Hello from Wasmtime host, Wasmtime!", count: 10, plugin: "host-greeter-rpc" }
Plugin fiber disposed and Wasmtime store dropped cleanly.
```

Run its tests (covering the `postcard` RPC round-trip, `Inject` capability-scoping denial, and strict ML-DSA-65 verification) and Clippy check:

```bash
cargo test --manifest-path examples/wasmtime-plugin/Cargo.toml --all-targets
cargo clippy --manifest-path examples/wasmtime-plugin/Cargo.toml --all-targets -- -D warnings
```

### Host Wiring Overview

`WasmPluginLoader::with_defaults()` enforces `WasmTrustPolicy::Strict` by default: sign the `.wasm` component with an ML-DSA-65 keypair (writing a detached `<plugin>.wasm.sig` sidecar) and register its public key via `with_trusted_key(...)`. For local-only testing of unsigned artifacts, you can explicitly opt out with `.with_trust_policy(WasmTrustPolicy::AllowUnsigned)`.

```rust
use std::path::Path;
use std::sync::Arc;
use cordis_core::{Context, FiberOptions, Inject};
use cordis_integrity::MlDsa65Keypair;
use cordis_package_wasm::{
    CompileOptions, ComponentOptions, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver,
    WasmRpcService, WasmSource, decode_postcard, encode_postcard, encode_wasm_envelope,
    sign_wasm_artifact, wasm_signature_sidecar_path,
};

let ctx = Context::new();
let greeter = Arc::new(WasmRpcService::new_sync("greeter", |_method, payload| {
    let req: GreetingRequest = decode_postcard(&payload).map_err(|e| e.to_string())?;
    encode_postcard(&GreetingReply {
        message: format!("Hello, {}!", req.name),
        count: req.count + 1,
    })
    .map_err(|e| e.to_string())
}));
ctx.provide_named("greeter", greeter)?;

// Sign the .wasm component with ML-DSA-65 and trust the public key under WasmTrustPolicy::Strict.
let wasm_path = Path::new("./my_plugin.wasm");
let keypair = MlDsa65Keypair::generate()?;
let wasm_bytes = std::fs::read(wasm_path)?;
let envelope = sign_wasm_artifact(keypair.secret_key(), &wasm_bytes, Some("my-plugin".into()), None)?;
std::fs::write(
    wasm_signature_sidecar_path(wasm_path),
    encode_wasm_envelope(&envelope)?,
)?;

let loader = WasmPluginLoader::with_defaults()?
    .with_trusted_key(keypair.public_key().clone())
    .with_allowed_provides(["example"])
    .with_allowed_events(["lifecycle:disposed"]);
let compiled = loader
    .compile(WasmSource::File(wasm_path.to_path_buf()), CompileOptions::default())
    .await?
    .ok_or("unexpected cache skip")?;
let observer = WasmPluginObserver::new();
let component = loader.into_component(
    compiled,
    ComponentOptions {
        inject: Inject::from(["greeter"]),
        manifest: None,
        observer: Some(observer.clone()),
    },
)?;

let config = WasmPluginConfig::from_value(&PluginConfig { greeting: "Welcome".to_owned() })?;
let fiber = ctx
    .use_component_with(component, Arc::new(config), FiberOptions::default())?;
fiber.settle().await;

// Cleanly disposes the guest and drops the Wasmtime store.
fiber.dispose().await?;
```

## Next Steps

- [HTTP Server](./essentials/http-server.md): HTTP and WebSocket routing concepts for `@cordisjs/server` and `cordis-server`.
- [CLI Reference](./essentials/cli.md): full option tables for `cordis` (`crates/cordis-cli`).
- [WebAssembly Component Model Plugins](./advanced/rust-wasm-plugins.md): authoring `wasm32-wasip2` components in Rust, C, C++, Go, Python, and JS/TS with binary `postcard` and ML-DSA-65 signing.

---
description: Build and run a native Rust HTTP server with cordis-server, declarative cordis.yml configuration, and fiber-scoped routes.
---

# HTTP Server

Cordis provides fiber-scoped HTTP routing through [`crates/cordis-server`](https://github.com/mustafa-phd/cordis/tree/main/crates/cordis-server) (`std:server`), built on **`ntex`**, **`tokio`**, **`serde`**, and **`futures-util`**. Every route registered on `Server` is backed by `ctx.effect()`, so routes are automatically cleaned up when their owning `Fiber` reloads or disposes.

For a complete runnable starter project, see [`examples/rust-server`](https://github.com/mustafa-phd/cordis/tree/main/examples/rust-server):

```bash
cargo run --manifest-path examples/rust-server/Cargo.toml
```

## Declarative Server Configuration (`cordis.yml`)

Declare `@cordisjs/server` in `cordis.yml` alongside your WASM plugins:

```yaml
- id: server
  name: '@cordisjs/server'
  config:
    host: 127.0.0.1
    port: 3000
    body_limit: 1048576

- id: api-plugin
  name: ./target/wasm32-wasip2/release/my_plugin.wasm
  inject:
    - std:server
```

Run with `cordis-cli`, overriding bind address or port from the CLI when needed:

```bash
cargo run --locked -p cordis-cli -- run ./cordis.yml --trust-key ./cordis.ml-dsa-65.pk

# Override bind host/port on the command line
cargo run --locked -p cordis-cli -- run ./cordis.yml --host 0.0.0.0 --port 8080 --trust-key ./cordis.ml-dsa-65.pk
cargo run --locked -p cordis-cli -- run ./cordis.yml --listen 127.0.0.1:4000 --trust-key ./cordis.ml-dsa-65.pk
```

## Programmatic Usage in Rust (`cordis-server`)

Mount routes inside a child `Component` fiber so disposing the fiber unregisters its routes cleanly while keeping the server running:

```rust
use std::sync::Arc;
use cordis_core::{Component, Context, EffectOutput, FiberSnapshot};
use cordis_server::{RouteOptions, Server, ServerConfig};

let ctx = Context::new();
let server = Arc::new(Server::start(&ctx, ServerConfig::new(0)).await?);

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

Pass `ServerConfig::new(0)` in tests to bind an ephemeral localhost port and read `server.public_url()`.

## Built-In Features & Middleware

`cordis-server` enables `forwarded`, `static-files`, `cors`, `acl`, `rate-limit`, `tls`, and `compression` by default, with optional `ssr` support for `cordis-ssr`. It also exposes `WasmHttpHandler` / `WasmPluginHandler` for binary `postcard` route envelopes, and `cordis-package-wasm` (`bridge-server` + `wasi-http`) mounts `wasi:http/proxy@0.2.0` components via `WasmHttpBridge::mount_wasi_http_route`.

- Step-by-step setup: [Rust Quickstart](../rust-quickstart.md).
- WASM & WASI HTTP plugins: [WebAssembly Component Model Plugins](../advanced/rust-wasm-plugins.md).

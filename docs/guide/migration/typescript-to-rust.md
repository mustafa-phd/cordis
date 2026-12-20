---
description: Side-by-side migration guide mapping @cordisjs/* TypeScript packages, Context, Fiber, ctx.effect(), std:server, std:fs, CLI, and wasm-bindgen plugins to native Rust crates.
---

# Migrating from TypeScript to Rust

Cordis preserves its core spatiotemporal composability model—immutable context chains, 7-state fibers, revertible effects, capability-scoped service injection, and virtual filesystems—across both the TypeScript (`@cordisjs/*`) and native Rust (`crates/cordis-*`) runtimes.

For copy-pasteable commands to run the native Rust examples immediately, start with the [Rust Quickstart](../rust-quickstart.md).

## Package-to-Crate Mapping

| TypeScript Package | Native Rust Crate | Notes |
| --- | --- | --- |
| `cordis` (`@cordisjs/core`) | `cordis-core` | Replaces JS `Proxy` / prototype chains with immutable `Arc`-linked `Context` and typed `Scoped<T>` handles. |
| `@cordisjs/server` (`std:server`) | `cordis-server` | Built on `ntex` + `tokio` with fiber-scoped dynamic routing and binary `postcard` envelopes. |
| `@cordisjs/server-acl` / `cors` / `echo` / `proxy` / `static` | `cordis-server-acl` / `cors` / `echo` / `proxy` / `static` | Native middleware and static file companions. |
| `@cordisjs/fs` (`std:fs`) | `cordis-fs` | Pure-Rust virtual filesystem router (`Fs`, `FsProvider`, `Url`-based paths). |
| `@cordisjs/fs-node` | `cordis-fs-local` | Local filesystem provider mounted on `file:`. |
| `@cordisjs/fs-memory` | `cordis-fs-memory` | In-memory provider mounted on `memory:`. |
| `@cordisjs/cli` & `@cordisjs/cli-cordis` | `cordis-cli` & `cordis-cli-cordis` | Same `run` flags (`-d/--daemon`, `-w/--watch`, `--log-level`, `--in-process`) using length-prefixed binary `postcard` IPC. |
| `@cordisjs/logger` | `cordis-logger` | Structured logger crate. |
| `@cordisjs/timer` | `cordis-timer` | Fiber-scoped timers and intervals. |
| `wasm-bindgen` plugins (`examples/wasm-plugin`) | `cordis-wasm-host` (`examples/wasmtime-plugin`) | Sandboxed Wasmtime Component Model host implementing `cordis:plugin@0.1.0` over binary `postcard`. |

## 1. `Context` and Service Access

TypeScript relies on prototype-chain `Proxy` objects (`ctx.extend()`, `ctx.std.server`). In Rust, `Context` is a cheap-to-clone immutable `Arc`-linked scope chain, and services are accessed through typed `Scoped<T>` handles or named lookups.

### TypeScript

```ts
import { Context } from 'cordis'

const ctx = new Context()
const child = ctx.extend({ role: 'worker' })
const isolated = ctx.isolate('std:server')

ctx.provide('myService', myServiceImpl)
const svc = ctx.myService
```

### Rust (`cordis-core`)

```rust
use std::sync::Arc;
use cordis_core::Context;

let ctx = Context::new();
let child = ctx.extend_with("role", "worker".to_owned());
let isolated = ctx.isolate_named("std:server", None);

ctx.provide_named("myService", Arc::new(my_service_impl))?;
let svc = ctx.service_named::<MyService>("myService")?; // enforces Inject
// Or without Inject enforcement:
let optional_svc = ctx.get_named::<MyService>("myService");
```

## 2. `Fiber` Lifecycle and `ctx.use()`

In TypeScript, `ctx.use(component, config)` returns a thenable `Fiber`. In Rust, wrap setup logic in `Component::new(...)` (or `Component::with_config(...)`), instantiate it with `ctx.components().use_component(...)` / `use_component_with(...)`, await `fiber.settle().await`, and call `fiber.dispose().await`.

### TypeScript

```ts
const fiber = ctx.use(greeter, { interval: 1000 })
await fiber
await fiber.dispose()
```

### Rust (`cordis-core`)

```rust
use std::sync::Arc;
use cordis_core::{Component, Context, EffectOutput, FiberOptions, FiberSnapshot};

let ctx = Context::new();
let greeter = Component::new(|_component_ctx| {
    // Register services, routes, or effects here
    Ok(EffectOutput::None)
});

let fiber = ctx
    .components()
    .use_component_with(greeter, Arc::new(()), FiberOptions::default())?;
assert_eq!(fiber.settle().await, FiberSnapshot::Active);

fiber.dispose().await?;
```

## 3. Revertible Side Effects (`ctx.effect()`)

TypeScript effects return a teardown function (or generator). Rust effects return `Result<EffectOutput, CoreError>` using `EffectOutput::sync(...)`, `EffectOutput::async_disposer(...)`, or `EffectOutput::None`.

### TypeScript

```ts
const dispose = ctx.effect(() => {
  const resource = acquireResource()
  return () => resource.release()
}, 'my-resource')

dispose()
```

### Rust (`cordis-core`)

```rust
use cordis_core::{Context, EffectOutput};

let ctx = Context::new();
let disposable = ctx.effect(
    || {
        let resource = acquire_resource();
        Ok(EffectOutput::sync(move || {
            resource.release();
            Ok(())
        }))
    },
    Some("my-resource"),
)?;

disposable.dispose_sync()?;
```

## 4. HTTP Server (`std:server` -> `cordis-server`)

`@cordisjs/server` attaches routes to `ctx.std.server`. In Rust, `cordis_server::Server::start(&ctx, config)` boots an `ntex` HTTP/WebSocket server whose lifecycle is bound to `ctx`, and each `.get()` / `.post()` / `.ws()` call registers a fiber-scoped route via `ctx.effect()`.

### TypeScript (`@cordisjs/server`)

```ts
import { Context } from 'cordis'
import Server from '@cordisjs/server'

const ctx = new Context()
await ctx.use(Server, { host: '127.0.0.1', port: 0 })

ctx.std.server.get('/hello/:name', async (req, res) => {
  res.text(`Hello, ${req.params.name}!`)
})

await ctx.fiber.dispose()
```

### Rust (`cordis-server`)

```rust
use std::sync::Arc;
use cordis_core::Context;
use cordis_server::{RouteOptions, Server, ServerConfig};

let ctx = Context::new();
let server = Server::start(&ctx, ServerConfig::default()).await?;

server.get(
    &ctx,
    "/hello/:name",
    Arc::new(|req, res, _next| {
        Box::pin(async move {
            let name = req.params().get("name").unwrap_or("world");
            res.text(format!("Hello, {name}!"));
            Ok(None)
        })
    }),
    RouteOptions::default(),
)?;

// Gracefully drains active requests and stops the ntex server.
ctx.fiber().dispose().await?;
```

See the complete runnable project in [`examples/rust-server`](https://github.com/cordiverse/cordis/tree/main/examples/rust-server).

## 5. Virtual Filesystem (`std:fs` -> `cordis-fs`)

Both runtimes route URL-addressed operations (`file:///...`, `memory:///...`) through mounted providers.

### TypeScript (`@cordisjs/fs`)

```ts
await ctx.use(Fs)
await ctx.use(MemoryFs)
await ctx.std.fs.file('memory:///hello.txt').write('hello')
const content = await ctx.std.fs.file('memory:///hello.txt').text()
```

### Rust (`cordis-fs` + `cordis-fs-memory` / `cordis-fs-local`)

```rust
use std::sync::Arc;
use cordis_fs::{Fs, ReadOptions, WriteOptions, WriteSource};
use cordis_fs_memory::MemoryFs;
use url::Url;

let fs = Fs::new();
let _guard = fs.mount("memory:", Arc::new(MemoryFs::new()))?;

let url = Url::parse("memory:///hello.txt")?;
fs.file(url.clone())?
    .write(WriteSource::Bytes(b"hello".to_vec()), WriteOptions::default())
    .await?;
let bytes = fs.file(url)?.read(ReadOptions::default()).await?;
```

## 6. CLI and Daemon Supervision (`@cordisjs/cli-cordis` -> `cordis-cli-cordis`)

Both CLIs expose the same `run [url]` command and supervision flags (`-d/--daemon`, `-w/--watch`, `--log-level`, `--in-process`), with the Rust supervisor replacing Node.js IPC JSON messages with length-prefixed binary `postcard` frames over local sockets:

```bash
# TypeScript
cordis run ./cordis.yml --watch --daemon --log-level info

# Native Rust
cargo run --locked -p cordis-cli-cordis -- run ./cordis.yml --watch --daemon --log-level info
```

## 7. Plugins (`wasm-bindgen` -> `cordis-wasm-host`)

| Aspect | Node.js Host (`examples/wasm-plugin`) | Native Rust Host (`examples/wasmtime-plugin`) |
| --- | --- | --- |
| Runtime | Node.js + `wasm-bindgen` (`wasm32-unknown-unknown`) | Wasmtime Component Model (`cordis-wasm-host`) |
| Contract | Exported JS functions (`#[wasm_bindgen]`) | Versioned WIT world `cordis:plugin@0.1.0` (`lifecycle`, `service`, `events`, `fs`) |
| Serialization | `serde-wasm-bindgen` or binary `postcard` `Uint8Array` | Pure binary `postcard` (`&[u8]` / `Vec<u8>`) across all imports and exports |
| Capability Isolation | JS host wrapper | Explicit `Inject` list + `WasmFsScope` virtual filesystem sandbox + Wasmtime fuel/epoch limits |
| Disposal | Manual / GC | Deterministic `lifecycle.dispose()` + `Store` drop tied to `Fiber::dispose()` |

See [`examples/wasmtime-plugin`](https://github.com/cordiverse/cordis/tree/main/examples/wasmtime-plugin) and [Rust & WebAssembly Plugins](../advanced/rust-wasm-plugins.md) for runnable examples of both targets.

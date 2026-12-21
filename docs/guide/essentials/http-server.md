---
description: Build and run an HTTP and WebSocket server with @cordisjs/server, declarative cordis.yml configuration, and scoped route components.
---

# HTTP Server

Cordis provides HTTP and WebSocket routing through the [`@cordisjs/server`](https://github.com/cordiverse/cordis/tree/main/packages/server/core) service (`std:server`). Every route registered on `ctx.std.server` is backed by `ctx.effect()`, so routes and WebSocket connections are automatically cleaned up when their owning fiber reloads or disposes.

For the primary native Rust HTTP starter project, see [`examples/rust-server`](https://github.com/cordiverse/cordis/tree/main/examples/rust-server). For the legacy Node.js `@cordisjs/server` example, see [`examples/http-api`](https://github.com/cordiverse/cordis/tree/main/examples/http-api).

## Installation

Install `cordis`, `@cordisjs/server`, and the declarative runner packages:

```bash
npm install cordis @cordisjs/server @cordisjs/fs @cordisjs/fs-node @cordisjs/include @cordisjs/spec
# or
yarn add cordis @cordisjs/server @cordisjs/fs @cordisjs/fs-node @cordisjs/include @cordisjs/spec
```

## Define a Route Component

Inject `std:server` in a Cordis component and register HTTP routes with `ctx.std.server.get()`, `post()`, `put()`, `patch()`, `delete()`, `head()`, or `all()`:

```js
// routes.mjs
import { Component } from 'cordis'

export default Component.define({
  name: 'example:http-api',
  inject: ['std:server'],
  apply(ctx) {
    ctx.std.server.get('/health', async (_req, res) => {
      res.json({
        ok: true,
        service: 'cordis-http-api',
      })
    })

    ctx.std.server.get('/hello/:name', async (req, res) => {
      res.json({
        message: `Hello, ${req.params.name}!`,
      })
    })
  },
})
```

## Configure `cordis.yml`

Declare `@cordisjs/server` and your route component in `cordis.yml`:

```yaml
- id: server
  name: '@cordisjs/server'
  config:
    host: 127.0.0.1
    port: 3000

- id: routes
  name: ./routes.mjs
```

Start the server using the `cordis` CLI binary:

```bash
npx cordis ./cordis.yml
```

Query the live endpoints:

```bash
curl http://127.0.0.1:3000/health
curl http://127.0.0.1:3000/hello/cordis
```

## Programmatic Usage and Ephemeral Ports

For tests or embedded servers, pass `port: 0` to bind to an ephemeral localhost port and read `ctx.std.server.publicUrl` once ready:

```ts
import { Context } from 'cordis'
import Server from '@cordisjs/server'
import Routes from './routes.mjs'

const ctx = new Context()
await ctx.use(Server, { host: '127.0.0.1', port: 0 })
await ctx.use(Routes)

const res = await fetch(`${ctx.std.server.publicUrl}/health`)
console.log(await res.json())

await ctx.fiber.dispose()
```

## Companion Server Packages

- [`@cordisjs/server-acl`](https://github.com/cordiverse/cordis/tree/main/packages/server/acl) — `Host` header access control list middleware.
- [`@cordisjs/server-echo`](https://github.com/cordiverse/cordis/tree/main/packages/server/echo) — Echo HTTP POST and WebSocket routes.
- [`@cordisjs/server-proxy`](https://github.com/cordiverse/cordis/tree/main/packages/server/proxy) — Reverse proxy with origin isolation and header mapping.
- [`@cordisjs/server-static`](https://github.com/cordiverse/cordis/tree/main/packages/server/static) — Static file server backed by `@cordisjs/fs`.

## Native Rust Counterpart (`cordis-server`)

The native Rust HTTP and WebSocket server in [`crates/cordis-server`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-server) is built on **`ntex`**, **`tokio`**, **`serde`**, and **`futures-util`**, providing fiber-scoped dynamic routing and binary `postcard` protocol envelopes for WASM plugins.

- Runnable native Rust starter: [`examples/rust-server`](https://github.com/cordiverse/cordis/tree/main/examples/rust-server) (`cargo run --manifest-path examples/rust-server/Cargo.toml`).
- Step-by-step setup: [Rust Quickstart](../rust-quickstart.md).

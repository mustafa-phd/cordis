# @cordisjs/server

HTTP and WebSocket server service (`std:server`) for Cordis with fiber-scoped routes, middleware cascades, path-prefix intercepts, and graceful connection draining.

## Installation

```bash
npm install @cordisjs/server cordis
# or
yarn add @cordisjs/server cordis
```

## Usage

```ts
import { Context } from 'cordis'
import Server from '@cordisjs/server'

const ctx = new Context()
await ctx.use(Server, { host: '127.0.0.1', port: 3000 })

ctx.std.server.get('/health', async (_req, res) => {
  res.json({ ok: true })
})
```

Routes are registered via `ctx.effect()` and automatically removed when their owning fiber is disposed.

## Key Options

- `host` / `port` / `maxPort` — Bind address and optional port retry range (use `port: 0` for an ephemeral port).
- `publicUrl` — External base URL exposed via `ctx.std.server.publicUrl`.
- `bodyLimit` — Maximum incoming request body size in bytes (default `1048576`).
- `forceCloseConnections` / `return503OnClosing` / `closeTimeout` — Graceful shutdown and keep-alive drain controls.
- `maxPayload` / `heartbeatInterval` / `heartbeatTimeout` — WebSocket payload and heartbeat settings.

## Related

- Runnable starter: [`examples/http-api`](../../../examples/http-api)
- Guide: [HTTP Server](../../../docs/guide/essentials/http-server.md)
- Rust counterpart: [`crates/cordis-server`](../../../crates/cordis-server)

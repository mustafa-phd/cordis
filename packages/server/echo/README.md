# @cordisjs/server-echo

Echo HTTP `POST` and WebSocket routes for [`@cordisjs/server`](../core), useful for diagnostics and smoke testing.

## Installation

```bash
npm install @cordisjs/server-echo @cordisjs/server cordis
```

## Usage

```ts
import { Context } from 'cordis'
import Server from '@cordisjs/server'
import Echo from '@cordisjs/server-echo'

const ctx = new Context()
await ctx.use(Server, { host: '127.0.0.1', port: 3000 })
await ctx.intercept('std:server', { path: '/echo' }).use(Echo)
```

Echoes incoming `POST` request bodies (preserving `Content-Type`) and WebSocket messages on the intercepted path prefix.

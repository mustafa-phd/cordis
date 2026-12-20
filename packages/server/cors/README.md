# @cordisjs/server-cors

CORS and preflight middleware for `@cordisjs/server`.

## Usage

```ts
import { Context } from 'cordis'
import Server from '@cordisjs/server'
import Cors from '@cordisjs/server-cors'

const ctx = new Context()
await ctx.use(Server, { host: '127.0.0.1', port: 3000 })
await ctx.use(Cors, {
  origin: ['https://app.example.com'],
  credentials: true,
})

ctx.std.server.get(
  '/public',
  async (req, res) => {
    res.body = 'ok'
  },
  { cors: { origin: '*', credentials: false } },
)
```

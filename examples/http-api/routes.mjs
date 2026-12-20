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

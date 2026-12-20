import { Context } from 'cordis'
import http from 'node:http'
import { afterEach, describe, expect, it } from 'vitest'
import Server from '@cordisjs/server'
import Echo from '../src/index.ts'

function sleep(ms = 0) {
  return new Promise<void>((resolve) => setTimeout(resolve, ms))
}

describe('@cordisjs/server-echo', () => {
  let ctx: Context

  afterEach(async () => {
    await ctx?.fiber.dispose()
    await sleep()
  })

  it('returns 413 on fixed-length POST exceeding bodyLimit', async () => {
    ctx = new Context()
    await ctx.use(Server, { host: '127.0.0.1', port: 0, bodyLimit: 64 })
    const echoCtx = ctx.intercept('std:server', { path: '/echo' })
    await echoCtx.use(Echo, {})

    const okRes = await fetch(`${ctx.std.server.publicUrl}/echo`, {
      method: 'POST',
      body: 'a'.repeat(64),
    })
    expect(okRes.status).to.equal(200)
    expect(await okRes.text()).to.equal('a'.repeat(64))

    const res = await fetch(`${ctx.std.server.publicUrl}/echo`, {
      method: 'POST',
      body: 'a'.repeat(1024),
    })
    expect(res.status).to.equal(413)
    expect(await res.json()).to.deep.equal({
      status: 413,
      message: 'Payload Too Large',
      code: 'PAYLOAD_TOO_LARGE',
    })
  })

  it('aborts chunked POST exceeding bodyLimit without echoing full payload', async () => {
    ctx = new Context()
    await ctx.use(Server, { host: '127.0.0.1', port: 0, bodyLimit: 64 })
    const echoCtx = ctx.intercept('std:server', { path: '/echo' })
    await echoCtx.use(Echo, {})

    const { hostname, port } = new URL(ctx.std.server.publicUrl)
    const outcome = await new Promise<{ aborted: boolean; bytes: number }>((resolve) => {
      let bytes = 0
      let aborted = false
      let done = false
      const finish = () => {
        if (!done) {
          done = true
          resolve({ aborted, bytes })
        }
      }
      const req = http.request(
        {
          hostname,
          port,
          path: '/echo',
          method: 'POST',
          headers: { 'transfer-encoding': 'chunked' },
        },
        (res) => {
          res.on('data', (chunk: Buffer) => {
            bytes += chunk.byteLength
          })
          res.on('aborted', () => {
            aborted = true
            finish()
          })
          res.on('error', () => {
            aborted = true
            finish()
          })
          res.on('close', () => {
            if (!res.complete) aborted = true
            finish()
          })
          res.on('end', () => {
            finish()
          })
        },
      )
      req.on('error', () => {
        aborted = true
        finish()
      })
      for (let i = 0; i < 16; i++) {
        if (!req.destroyed) req.write('a'.repeat(64))
      }
      req.end()
    })

    expect(outcome.aborted).to.equal(true)
    expect(outcome.bytes).to.be.lessThan(1024)
  })

  it('honors per-route bodyLimit overrides (2048, 0, Infinity)', async () => {
    ctx = new Context()
    await ctx.use(Server, { host: '127.0.0.1', port: 0, bodyLimit: 64 })

    for (const [path, bodyLimit] of [
      ['/echo-2048', 2048],
      ['/echo-zero', 0],
      ['/echo-inf', Infinity],
    ] as const) {
      const echoCtx = ctx.intercept('std:server', {
        path,
        routes: { 'POST ': { bodyLimit } },
      })
      await echoCtx.use(Echo, {})
    }

    const payload = 'a'.repeat(1024)
    for (const path of ['/echo-2048', '/echo-zero', '/echo-inf']) {
      const res = await fetch(`${ctx.std.server.publicUrl}${path}`, {
        method: 'POST',
        body: payload,
      })
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal(payload)
    }
  })
})

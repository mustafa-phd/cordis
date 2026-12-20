import { Context, Fiber } from 'cordis'
import { once } from 'node:events'
import * as http from 'node:http'
import { afterEach, describe, expect, it } from 'vitest'
import HTTP from '@cordisjs/http'
import Logger from '@cordisjs/logger'
import LoggerConsole from '@cordisjs/logger-console'
import Server from '@cordisjs/server'
import Proxy from '../src/index.ts'

function sleep(ms = 0) {
  return new Promise<void>((resolve) => setTimeout(resolve, ms))
}

describe('@cordisjs/server-proxy forwarded headers, DELETE body, and timeout', () => {
  let upstream: Context | undefined
  let proxy: Context | undefined
  let rawServer: http.Server | undefined

  afterEach(async () => {
    await proxy?.fiber.dispose()
    await upstream?.fiber.dispose()
    proxy = undefined
    upstream = undefined
    if (rawServer) {
      await new Promise<void>((resolve) => rawServer!.close(() => resolve()))
      rawServer = undefined
    }
    await sleep()
  })

  async function setupStack(options?: {
    trustProxy?: Server.Config['trustProxy']
    proxyConfig?: Partial<Proxy.Config>
  }) {
    upstream = new Context()
    await upstream.use(Server, { host: '127.0.0.1', port: 0 })
    const upstreamUrl = upstream.std.server.publicUrl

    proxy = new Context().intercept('std:logger', { level: 3 })
    await proxy.use(Logger)
    await proxy.use(LoggerConsole)
    await proxy.use(Server, {
      host: '127.0.0.1',
      port: 0,
      trustProxy: options?.trustProxy ?? false,
    })
    await proxy.use(HTTP)
    const proxyFiber: Fiber<void> = proxy.use(Proxy, {
      target: upstreamUrl + '/',
      ...options?.proxyConfig,
    })
    await proxyFiber
    const proxyUrl = proxy.std.server.publicUrl
    return { upstream, proxy, upstreamUrl, proxyUrl }
  }

  it('strips untrusted X-Forwarded-* and Forwarded headers and sets peer values when trustProxy is false', async () => {
    const { upstream, proxyUrl } = await setupStack({ trustProxy: false })

    upstream.std.server.get('/inspect', async (req, res) => {
      res.json({
        forwarded: req.headers.get('forwarded'),
        xff: req.headers.get('x-forwarded-for'),
        xfh: req.headers.get('x-forwarded-host'),
        xfp: req.headers.get('x-forwarded-proto'),
      })
    })

    const res = await fetch(`${proxyUrl}/inspect`, {
      headers: {
        forwarded: 'for=1.2.3.4;proto=https;host=spoofed.example',
        'x-forwarded-for': '203.0.113.1, 10.0.0.2',
        'x-forwarded-host': 'spoofed.example:8443',
        'x-forwarded-proto': 'https',
      },
    })
    expect(res.status).toBe(200)
    const data = await res.json()
    expect(data.forwarded).toBeNull()
    expect(data.xff).toBe('127.0.0.1')
    expect(data.xfh).toBe(new URL(proxyUrl).host)
    expect(data.xfp).toBe('http')
  })

  it('appends trusted chain and strips untrusted leftmost hops when trustProxy is configured', async () => {
    const { upstream, proxyUrl } = await setupStack({ trustProxy: ['loopback', '10.0.0.0/8'] })

    upstream.std.server.get('/inspect', async (req, res) => {
      res.json({
        forwarded: req.headers.get('forwarded'),
        xff: req.headers.get('x-forwarded-for'),
        xfh: req.headers.get('x-forwarded-host'),
        xfp: req.headers.get('x-forwarded-proto'),
      })
    })

    const res = await fetch(`${proxyUrl}/inspect`, {
      headers: {
        'x-forwarded-for': '9.9.9.9, 198.51.100.33, 10.0.0.4',
        'x-forwarded-host': 'public.example.com:8443',
        'x-forwarded-proto': 'https',
      },
    })
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({
      forwarded: null,
      xff: '198.51.100.33, 10.0.0.4, 127.0.0.1',
      xfh: 'public.example.com:8443',
      xfp: 'https',
    })
  })

  it('forwards sanitized X-Forwarded-* headers on WebSocket upgrades', async () => {
    const { upstream, proxyUrl } = await setupStack({ trustProxy: ['loopback'] })

    upstream.std.server.ws('/ws-inspect', async (req, accept) => {
      const payload = {
        forwarded: req.headers.get('forwarded'),
        xff: req.headers.get('x-forwarded-for'),
        xfh: req.headers.get('x-forwarded-host'),
        xfp: req.headers.get('x-forwarded-proto'),
      }
      const ws = await accept()
      ws.send(JSON.stringify(payload))
    })

    const wsUrl = proxyUrl.replace('http://', 'ws://') + '/ws-inspect'
    const ws = new WebSocket(wsUrl)
    await once(ws, 'open')
    const [event] = await once(ws, 'message')
    ws.close()

    const data = JSON.parse(String(event.data))
    expect(data.forwarded).toBeNull()
    expect(data.xff).toBe('127.0.0.1')
    expect(data.xfh).toBe(new URL(proxyUrl).host)
    expect(data.xfp).toBe('http')
  })

  it('preserves request bodies on proxied DELETE requests', async () => {
    const { upstream, proxyUrl } = await setupStack()

    upstream.std.server.delete('/items', async (req, res) => {
      const body = await req.json()
      res.json({ deleted: body.ids })
    })

    const res = await fetch(`${proxyUrl}/items`, {
      method: 'DELETE',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ids: ['a', 'b', 'c'] }),
    })
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ deleted: ['a', 'b', 'c'] })
  })

  it('returns 504 Gateway Timeout when an upstream WebSocket handshake stalls past Proxy.Config.timeout', async () => {
    // Raw HTTP server that accepts the upgrade TCP connection and deliberately never responds.
    const sockets = new Set<import('node:stream').Duplex>()
    rawServer = http.createServer()
    rawServer.on('upgrade', (_req, socket) => {
      sockets.add(socket)
      socket.on('close', () => sockets.delete(socket))
    })
    await new Promise<void>((resolve) => rawServer!.listen(0, '127.0.0.1', resolve))
    const addr = rawServer.address() as import('node:net').AddressInfo
    const stalledUrl = `http://127.0.0.1:${addr.port}/`

    proxy = new Context().intercept('std:logger', { level: 3 })
    await proxy.use(Logger)
    await proxy.use(LoggerConsole)
    await proxy.use(Server, { host: '127.0.0.1', port: 0 })
    await proxy.use(HTTP)
    await proxy.use(Proxy, { target: stalledUrl, timeout: 150 })
    const proxyUrl = proxy.std.server.publicUrl
    const { hostname, port } = new URL(proxyUrl)

    const status = await new Promise<number>((resolve, reject) => {
      const req = http.request({
        hostname,
        port,
        path: '/stalled',
        headers: {
          connection: 'Upgrade',
          upgrade: 'websocket',
          'sec-websocket-version': '13',
          'sec-websocket-key': Buffer.from('cordis-timeout-test!').toString('base64'),
        },
      })
      req.on('response', (res) => {
        res.resume()
        resolve(res.statusCode ?? 0)
      })
      req.on('error', reject)
      req.end()
    })

    for (const sock of sockets) sock.destroy()
    expect(status).toBe(504)
  })

  it('returns 504 Gateway Timeout when an upstream HTTP request stalls past Proxy.Config.timeout', async () => {
    const { upstream, proxyUrl } = await setupStack({ proxyConfig: { timeout: 150 } })

    upstream.std.server.get('/slow', async (_req, res) => {
      await sleep(1000)
      res.text('too late')
    })

    const res = await fetch(`${proxyUrl}/slow`)
    expect(res.status).toBe(504)
  })
})

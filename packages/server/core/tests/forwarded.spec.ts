import { Context } from 'cordis'
import { afterEach, describe, expect, it } from 'vitest'
import { WebSocket } from 'ws'
import Server, {
  compileTrustProxy,
  dropTrustProxy,
  evaluateForwarded,
  isForwardedWasmLoaded,
  Request,
} from '../src/index.ts'

function sleep(ms = 0) {
  return new Promise<void>((resolve) => setTimeout(resolve, ms))
}

async function setup(config: Partial<Server.Config> = {}) {
  const ctx = new Context()
  await ctx.use(Server, {
    host: '127.0.0.1',
    port: 0,
    ...config,
  })
  return { ctx, url: ctx.std.server.publicUrl }
}

describe('@cordisjs/server trustProxy (cordis-forwarded WASM)', () => {
  let ctx: Context
  let url: string

  afterEach(async () => {
    await ctx?.fiber.dispose()
    await sleep()
  })

  it('loads the cordis-forwarded WASM module and evaluates postcard payloads', () => {
    expect(isForwardedWasmLoaded()).toBe(true)

    const handle = compileTrustProxy(['loopback', '10.0.0.0/8'])
    expect(handle).toBeGreaterThan(0)
    try {
      const result = evaluateForwarded({
        policyHandle: handle,
        remoteAddress: '::ffff:127.0.0.1',
        encrypted: false,
        headers: new Headers({
          host: 'internal.local:3000',
          'x-forwarded-for': '1.2.3.4, ::ffff:198.51.100.7, 10.0.0.2',
          'x-forwarded-proto': 'https',
          'x-forwarded-host': 'Public.Example.Com:8443',
        }),
      })
      expect(result.ip).toBe('198.51.100.7')
      expect(result.ips).toEqual(['127.0.0.1', '10.0.0.2', '198.51.100.7'])
      expect(result.protocol).toBe('https')
      expect(result.hostname).toBe('public.example.com')
      expect(result.outboundXForwardedFor).toBe('198.51.100.7, 10.0.0.2, 127.0.0.1')
      expect(result.outboundXForwardedHost).toBe('public.example.com:8443')
      expect(result.outboundXForwardedProto).toBe('https')
    } finally {
      dropTrustProxy(handle)
    }

    expect(() => compileTrustProxy('10.0.0.0/99')).toThrow()
    expect(() => compileTrustProxy('not-an-ip')).toThrow()
  })

  it('ignores forwarded headers by default (trustProxy: false)', async () => {
    ;({ ctx, url } = await setup())
    ctx.std.server.get('/info', async (req, res) => {
      res.json({
        ip: req.ip,
        ips: req.ips,
        protocol: req.protocol,
        hostname: req.hostname,
      })
    })

    const res = await fetch(`${url}/info`, {
      headers: {
        'x-forwarded-for': '203.0.113.50',
        'x-forwarded-proto': 'https',
        'x-forwarded-host': 'spoofed.example.com',
      },
    })
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({
      ip: '127.0.0.1',
      ips: [],
      protocol: 'http',
      hostname: '127.0.0.1',
    })
  })

  it('trusts all hops when trustProxy is true (X-Forwarded-* and RFC 7239 Forwarded)', async () => {
    ;({ ctx, url } = await setup({ trustProxy: true }))
    ctx.std.server.get('/info', async (req, res) => {
      res.json({
        ip: req.ip,
        ips: req.ips,
        protocol: req.protocol,
        hostname: req.hostname,
      })
    })

    const xffRes = await fetch(`${url}/info`, {
      headers: {
        'x-forwarded-for': '203.0.113.10, 10.0.0.5',
        'x-forwarded-proto': 'https',
        'x-forwarded-host': 'api.example.com:8443',
      },
    })
    expect(await xffRes.json()).toEqual({
      ip: '203.0.113.10',
      ips: ['127.0.0.1', '10.0.0.5', '203.0.113.10'],
      protocol: 'https',
      hostname: 'api.example.com',
    })

    const rfcRes = await fetch(`${url}/info`, {
      headers: {
        forwarded: 'for="[2001:db8::42]:4711";proto=https;host="edge.example.com:443"',
      },
    })
    expect(await rfcRes.json()).toEqual({
      ip: '2001:db8::42',
      ips: ['127.0.0.1', '2001:db8::42'],
      protocol: 'https',
      hostname: 'edge.example.com',
    })
  })

  it('prevents spoofing with numeric hop count (trustProxy: 1)', async () => {
    ;({ ctx, url } = await setup({ trustProxy: 1 }))
    ctx.std.server.get('/info', async (req, res) => {
      res.json({
        ip: req.ip,
        ips: req.ips,
        protocol: req.protocol,
        hostname: req.hostname,
      })
    })

    const res = await fetch(`${url}/info`, {
      headers: {
        'x-forwarded-for': '1.1.1.1, 198.51.100.20',
        'x-forwarded-proto': 'https, http',
        'x-forwarded-host': 'evil.example, trusted.example:9000',
      },
    })
    expect(await res.json()).toEqual({
      ip: '198.51.100.20',
      ips: ['127.0.0.1', '198.51.100.20'],
      protocol: 'http',
      hostname: 'trusted.example',
    })
  })

  it('evaluates CIDR lists and named subnets and fails closed on malformed values', async () => {
    ;({ ctx, url } = await setup({ trustProxy: ['loopback', '10.0.0.0/8'] }))
    ctx.std.server.get('/info', async (req, res) => {
      res.json({
        ip: req.ip,
        ips: req.ips,
        protocol: req.protocol,
        hostname: req.hostname,
      })
    })

    const res = await fetch(`${url}/info`, {
      headers: {
        'x-forwarded-for': '9.9.9.9, 203.0.113.88, 10.2.3.4',
        'x-forwarded-proto': 'javascript',
        'x-forwarded-host': 'evil.com/path@good.com',
      },
    })
    expect(await res.json()).toEqual({
      ip: '203.0.113.88',
      ips: ['127.0.0.1', '10.2.3.4', '203.0.113.88'],
      protocol: 'http',
      hostname: '127.0.0.1',
    })
  })

  it('shares cached forwarded metadata across route clones via _self', () => {
    const root = new Request({
      url: '/items/42',
      method: 'GET',
      headers: { host: 'example.com:8080' },
      remoteAddress: '::ffff:192.0.2.5',
      encrypted: true,
      trustProxyHandle: 0,
    })
    const clone = Object.assign(Object.create(root), { params: { id: '42' } }) as Request
    expect(clone.ip).toBe('192.0.2.5')
    expect(clone.protocol).toBe('https')
    expect(clone.hostname).toBe('example.com')
    expect(clone.ips).toEqual([])
    // Root shares the cached evaluation populated via clone
    expect(root.ip).toBe('192.0.2.5')
    expect(root.hostname).toBe('example.com')
  })

  it('resolves ip, ips, protocol, and hostname on WebSocket upgrade requests', async () => {
    ;({ ctx, url } = await setup({ trustProxy: ['loopback', '10.0.0.0/8'] }))
    ctx.std.server.ws('/ws-info', async (req, accept) => {
      const info = {
        ip: req.ip,
        ips: req.ips,
        protocol: req.protocol,
        hostname: req.hostname,
      }
      const ws = await accept()
      ws.send(JSON.stringify(info))
    })

    const wsUrl = url.replace('http://', 'ws://') + '/ws-info'
    const client = new WebSocket(wsUrl, {
      headers: {
        'x-forwarded-for': '198.51.100.77, 10.0.0.9',
        'x-forwarded-proto': 'https',
        'x-forwarded-host': 'ws.example.com:443',
      },
    })

    const received = await new Promise<string>((resolve, reject) => {
      client.once('message', (data) => resolve(data.toString()))
      client.once('error', reject)
    })
    client.close()

    expect(JSON.parse(received)).toEqual({
      ip: '198.51.100.77',
      ips: ['127.0.0.1', '10.0.0.9', '198.51.100.77'],
      protocol: 'https',
      hostname: 'ws.example.com',
    })
  })
})

import { Context } from 'cordis'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import Http from '../src/index.ts'

describe('noProxy', () => {
  const proxy: Http.CustomProxyDescriptor = { type: 'fake', url: 'fake://proxy' }
  let ctx: Context

  beforeEach(async () => {
    ctx = new Context()
    await ctx.use(Http, { proxyAgent: 'fake://proxy' })
    ctx.std.http.proxy(['fake'], () => proxy)
  })

  afterEach(async () => {
    await ctx.fiber.dispose()
  })

  async function isProxied(url: string, noProxy: string[]) {
    let resolvedProxy: unknown
    const dispose = ctx.on('http/fetch', async (url, init) => {
      resolvedProxy = init.proxy
      return new Response()
    })
    await ctx.std.http(url, { noProxy })
    dispose()
    return resolvedProxy === proxy
  }

  it('matches a host and its subdomains', async () => {
    for (const entry of ['example.com', '.example.com', '*.example.com']) {
      expect(await isProxied('http://example.com/', [entry])).toBe(false)
      expect(await isProxied('http://sub.example.com/', [entry])).toBe(false)
      expect(await isProxied('http://notexample.com/', [entry])).toBe(true)
    }
    expect(await isProxied('http://EXAMPLE.com/', ['example.COM'])).toBe(false)
    expect(await isProxied('http://example.com./', ['example.com'])).toBe(false)
    expect(await isProxied('http://example.com/', ['example.com.'])).toBe(false)
  })

  it('ignores an entry that is not a host with an optional port', async () => {
    for (const entry of [
      'example.com:443/',
      'example.com/path',
      'example.com\\path',
      'user@example.com',
      'example.com?',
      'exam\nple.com',
      'example.com:',
    ]) {
      expect(await isProxied('https://example.com:8443/', [entry])).toBe(true)
    }
    expect(await isProxied('https://example.com/', ['example.com:443/', 'example.com'])).toBe(false)
  })

  it('matches a port, including the default port of the protocol', async () => {
    expect(await isProxied('http://localhost:8080/', ['localhost:8080'])).toBe(false)
    expect(await isProxied('http://localhost/', ['localhost:8080'])).toBe(true)
    expect(await isProxied('http://localhost/', ['localhost:80'])).toBe(false)
    expect(await isProxied('https://localhost/', ['localhost:443'])).toBe(false)
    expect(await isProxied('https://localhost/', ['localhost:80'])).toBe(true)
  })

  it('matches an IPv6 address with or without brackets', async () => {
    expect(await isProxied('http://[::1]:8080/', ['::1'])).toBe(false)
    expect(await isProxied('http://[::1]:8080/', ['[0:0::1]'])).toBe(false)
    expect(await isProxied('http://[::1]:8080/', ['[::1]:8080'])).toBe(false)
    expect(await isProxied('http://[::1]:8080/', ['[::1]:80'])).toBe(true)
  })

  it('matches every host with *', async () => {
    expect(await isProxied('http://example.com/', ['*'])).toBe(false)
  })

  it('applies to WebSocket connections', async () => {
    const proxies: unknown[] = []
    ctx.on('http/websocket', (url, init) => {
      proxies.push(init.proxy)
      return Object.assign(new EventTarget(), { close() {} }) as any
    })
    ctx.std.http.ws('http://example.com/', { noProxy: ['example.com'] })
    ctx.std.http.ws('http://other.com/', { noProxy: ['example.com'] })
    expect(proxies).to.deep.equal([undefined, proxy])
  })

  it('does not expose undici on Http instances and resolves built-in HTTP proxy descriptors', async () => {
    expect('undici' in ctx.std.http).toBe(false)
    let captured: Http.FetchInit | undefined
    ctx.on('http/fetch', async (_url, init) => {
      captured = init
      return new Response()
    })
    await ctx.std.http('http://example.com/', { proxyAgent: 'http://127.0.0.1:7890' })
    expect(captured?.proxy).to.deep.equal({ type: 'http', url: 'http://127.0.0.1:7890/' })
    expect('dispatcher' in (captured ?? {})).toBe(false)
  })
})

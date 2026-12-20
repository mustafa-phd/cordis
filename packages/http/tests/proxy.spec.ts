import { Context } from 'cordis'
import { createServer } from 'node:http'
import * as net from 'node:net'
import type { AddressInfo } from 'node:net'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import Http from '../src/index.ts'
import { createNodeHttpTransport, hasAnyHeader } from '../src/transport.ts'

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

  it('reuses compiled noProxy rules safely when the array is mutated in place or frozen', async () => {
    const rules = ['a.example.com']
    expect(await isProxied('http://a.example.com/', rules)).toBe(false)
    expect(await isProxied('http://b.example.com/', rules)).toBe(true)

    // In-place push invalidates the compiled snapshot
    rules.push('b.example.com')
    expect(await isProxied('http://b.example.com/', rules)).toBe(false)

    // In-place element replacement invalidates the compiled snapshot
    rules[0] = 'c.example.com'
    expect(await isProxied('http://a.example.com/', rules)).toBe(true)
    expect(await isProxied('http://c.example.com/', rules)).toBe(false)

    // Frozen array hits the fast path accurately
    const frozen = Object.freeze(['frozen.example.com', 'port.test:8080']) as string[]
    expect(await isProxied('http://sub.frozen.example.com/', frozen)).toBe(false)
    expect(await isProxied('http://port.test:8080/', frozen)).toBe(false)
    expect(await isProxied('http://port.test:9090/', frozen)).toBe(true)
  })

  it('caches resolved proxy descriptors and invalidates on scheme replacement or disposal', async () => {
    let callsA = 0
    let callsB = 0
    const proxyA: Http.CustomProxyDescriptor = { type: 'cached', tag: 'A' }
    const proxyB: Http.CustomProxyDescriptor = { type: 'cached', tag: 'B' }

    const disposeA = ctx.std.http.proxy(['cached'], () => {
      callsA++
      return proxyA
    })

    const seen: unknown[] = []
    ctx.on('http/fetch', async (_url, init) => {
      seen.push(init.proxy)
      return new Response()
    })

    await ctx.std.http('http://example.com/1', { proxyAgent: 'cached://proxy.local:8080' })
    await ctx.std.http('http://example.com/2', { proxyAgent: 'cached://proxy.local:8080' })
    expect(callsA).toBe(1)
    expect(seen).to.deep.equal([proxyA, proxyA])

    // Replacing the scheme handler invalidates the cached descriptor
    const disposeB = ctx.std.http.proxy(['cached'], () => {
      callsB++
      return proxyB
    })
    await ctx.std.http('http://example.com/3', { proxyAgent: 'cached://proxy.local:8080' })
    await ctx.std.http('http://example.com/4', { proxyAgent: 'cached://proxy.local:8080' })
    expect(callsB).toBe(1)
    expect(seen.slice(2)).to.deep.equal([proxyB, proxyB])

    // Disposing the active registration clears the cache and rejects subsequent requests
    disposeB()
    disposeA()
    await expect(
      ctx.std.http('http://example.com/5', { proxyAgent: 'cached://proxy.local:8080' }),
    ).rejects.toThrow('Cannot resolve proxy agent')
  })
})

describe('proxy dispatcher cache', () => {
  function createMockDispatcher(overrides?: Partial<{ close: () => any; destroy: () => any }>) {
    let closeCalls = 0
    let destroyCalls = 0
    const dispatcher = {
      close:
        overrides?.close ??
        (() => {
          closeCalls++
          return Promise.resolve()
        }),
      destroy:
        overrides?.destroy ??
        (() => {
          destroyCalls++
          return Promise.resolve()
        }),
      get closeCalls() {
        return closeCalls
      },
      get destroyCalls() {
        return destroyCalls
      },
    }
    return dispatcher as any
  }

  function createMockUndici(dispatcherFactory?: (kind: 'http' | 'socks', arg: any) => any) {
    const fetchDispatchers: any[] = []
    const wsDispatchers: any[] = []
    const createdHttp: any[] = []
    const createdSocks: any[] = []

    const makeDispatcher = (kind: 'http' | 'socks', arg: any) => {
      const dispatcher = dispatcherFactory ? dispatcherFactory(kind, arg) : createMockDispatcher()
      if (kind === 'http') createdHttp.push(dispatcher)
      else createdSocks.push(dispatcher)
      return dispatcher
    }

    const undici = {
      ProxyAgent: function ProxyAgent(url: string) {
        return makeDispatcher('http', url)
      },
      Agent: function Agent(options: any) {
        return makeDispatcher('socks', options)
      },
      buildConnector() {
        return () => {}
      },
      async fetch(_url: URL, init: any) {
        fetchDispatchers.push(init.dispatcher)
        return new Response('ok')
      },
      WebSocket: function WebSocket(_url: URL, init: any) {
        wsDispatchers.push(init.dispatcher)
        return Object.assign(new EventTarget(), { close() {} })
      },
    } as any

    return { undici, fetchDispatchers, wsDispatchers, createdHttp, createdSocks }
  }

  it('caches HTTP proxy dispatchers by normalized URL across fetch and 20 WebSocket calls', async () => {
    const mock = createMockUndici()
    const transport = createNodeHttpTransport({ undici: mock.undici })

    await transport.fetch(new URL('http://example.com/1'), {
      proxy: { type: 'http', url: 'http://127.0.0.1:8080' },
    })
    await transport.fetch(new URL('http://example.com/2'), {
      proxy: { type: 'http', url: 'http://127.0.0.1:8080/' },
    })
    await transport.fetch(new URL('http://example.com/3'), {
      proxy: { type: 'http', url: 'HTTP://127.0.0.1:8080' },
    })
    for (let i = 0; i < 20; i++) {
      transport.websocket(new URL(`ws://example.com/${i}`), {
        proxy: { type: 'http', url: 'http://127.0.0.1:8080/' },
      })
    }

    expect(mock.createdHttp).to.have.length(1)
    expect(mock.fetchDispatchers).to.have.length(3)
    expect(mock.fetchDispatchers.every((d) => d === mock.createdHttp[0])).to.equal(true)
    expect(mock.wsDispatchers).to.have.length(20)
    expect(mock.wsDispatchers.every((d) => d === mock.createdHttp[0])).to.equal(true)

    transport.close?.()
    expect(mock.createdHttp[0].closeCalls).to.equal(1)
    expect(mock.createdHttp[0].destroyCalls).to.equal(0)
  })

  it('caches SOCKS proxy dispatchers by normalized descriptor across repeated calls', async () => {
    const mock = createMockUndici()
    const transport = createNodeHttpTransport({ undici: mock.undici })

    for (let i = 0; i < 20; i++) {
      await transport.fetch(new URL(`http://example.com/${i}`), {
        proxy: {
          type: 'socks',
          version: 5,
          host: i % 2 === 0 ? 'Proxy.Local' : 'proxy.local',
          port: 1080,
          dns: 'remote',
        },
      })
    }

    expect(mock.createdSocks).to.have.length(1)
    expect(mock.fetchDispatchers).to.have.length(20)
    expect(mock.fetchDispatchers.every((d) => d === mock.createdSocks[0])).to.equal(true)

    transport.close?.()
    expect(mock.createdSocks[0].closeCalls).to.equal(1)
  })

  it('produces collision-free SOCKS proxy cache keys for delimiter-bearing fields and optional values', async () => {
    const mock = createMockUndici()
    const transport = createNodeHttpTransport({ undici: mock.undici })

    const variants: Http.SocksProxyDescriptor[] = [
      { type: 'socks', version: 5, host: 'proxy.local', port: 1080, dns: 'remote' },
      { type: 'socks', version: 5, host: 'proxy.local', port: 1080, dns: 'remote', username: '' },
      {
        type: 'socks',
        version: 5,
        host: 'proxy.local',
        port: 1080,
        dns: 'remote',
        username: 'a|b',
        password: 'c',
      },
      {
        type: 'socks',
        version: 5,
        host: 'proxy.local',
        port: 1080,
        dns: 'remote',
        username: 'a',
        password: 'b|c',
      },
      {
        type: 'socks',
        version: 5,
        host: 'proxy.local',
        port: 1080,
        dns: 'remote',
        username: 'a:b',
        password: 'c',
      },
      {
        type: 'socks',
        version: 5,
        host: 'proxy.local',
        port: 1080,
        dns: 'remote',
        username: 'a',
        password: 'b:c',
      },
      {
        type: 'socks',
        version: 5,
        host: 'proxy.local',
        port: 1080,
        dns: 'remote',
        username: 'a\nb',
        password: 'c',
      },
      { type: 'socks', version: 5, host: 'proxy.local', port: 1080, dns: 'remote', timeout: 0 },
      { type: 'socks', version: 5, host: 'proxy.local', port: 1080, dns: 'remote', username: '-' },
    ]

    for (const proxy of variants) {
      await transport.fetch(new URL('http://example.com/'), { proxy })
    }
    expect(mock.createdSocks).to.have.length(variants.length)

    // Re-fetching an identical descriptor hits the cache
    await transport.fetch(new URL('http://example.com/'), {
      proxy: {
        type: 'socks',
        version: 5,
        host: 'PROXY.LOCAL',
        port: 1080,
        dns: 'remote',
        username: 'a|b',
        password: 'c',
      },
    })
    expect(mock.createdSocks).to.have.length(variants.length)
    transport.close?.()
  })

  it('handles WebSocket header presence checks across Headers, arrays, and plain objects without cloning', () => {
    const receivedHeaders: unknown[] = []
    const mock = createMockUndici()
    mock.undici.WebSocket = function WebSocket(_url: URL, init: any) {
      receivedHeaders.push(init.headers)
      return Object.assign(new EventTarget(), { close() {} })
    }
    const transport = createNodeHttpTransport({ undici: mock.undici })
    const wsUrl = new URL('ws://example.com/ws')

    const emptyHeaders = new Headers()
    const nonEmptyHeaders = new Headers({ 'x-token': 'abc' })
    const plainObj = { 'x-plain': '1' }
    const tupleArr: [string, string][] = [['x-tuple', '2']]

    transport.websocket(wsUrl, {})
    transport.websocket(wsUrl, { headers: {} })
    transport.websocket(wsUrl, { headers: [] })
    transport.websocket(wsUrl, { headers: emptyHeaders })
    transport.websocket(wsUrl, { headers: nonEmptyHeaders })
    transport.websocket(wsUrl, { headers: plainObj })
    transport.websocket(wsUrl, { headers: tupleArr })

    expect(receivedHeaders[0]).toBe(undefined)
    expect(receivedHeaders[3]).toBe(emptyHeaders)
    expect(receivedHeaders[4]).toBe(nonEmptyHeaders)
    expect(receivedHeaders[5]).toBe(plainObj)
    expect(receivedHeaders[6]).toBe(tupleArr)
    transport.close?.()
  })

  it('detects header presence across arrays, iterables, null-prototype objects, and shadowed hasOwnProperty', () => {
    expect(hasAnyHeader(undefined)).toBe(false)
    expect(hasAnyHeader([])).toBe(false)
    expect(hasAnyHeader([['x-tuple', '1']])).toBe(true)
    expect(hasAnyHeader(new Headers())).toBe(false)
    expect(hasAnyHeader(new Headers({ 'x-token': 'abc' }))).toBe(true)

    let returned = false
    const iterable: Iterable<[string, string]> = {
      [Symbol.iterator]() {
        let yielded = false
        return {
          next() {
            if (!yielded) {
              yielded = true
              return { value: ['x-iter', '1'], done: false }
            }
            return { value: undefined, done: true }
          },
          return() {
            returned = true
            return { value: undefined, done: true }
          },
        }
      },
    }
    expect(hasAnyHeader(iterable as any)).toBe(true)
    expect(returned).toBe(true)

    const emptyNullProto = Object.create(null)
    const nonEmptyNullProto = Object.assign(Object.create(null), { 'x-null-proto': '1' })
    const inheritedOnly = Object.create({ 'x-inherited': '1' })
    const shadowed = { hasOwnProperty: '1' }

    expect(hasAnyHeader(emptyNullProto)).toBe(false)
    expect(hasAnyHeader(nonEmptyNullProto)).toBe(true)
    expect(hasAnyHeader(inheritedOnly)).toBe(false)
    expect(hasAnyHeader(shadowed)).toBe(true)
  })

  it('evicts the least recently used entry beyond the cache limit and calls close() once', async () => {
    const created = new Map<string, any>()
    const mock = createMockUndici((_kind, url: string) => {
      const dispatcher = createMockDispatcher()
      created.set(url, dispatcher)
      return dispatcher
    })
    const transport = createNodeHttpTransport({ undici: mock.undici })

    // Fill cache to capacity (64 entries)
    for (let i = 0; i < 64; i++) {
      await transport.fetch(new URL('http://example.com/'), {
        proxy: { type: 'http', url: `http://proxy-${i}.test:8080/` },
      })
    }
    expect(created.size).to.equal(64)

    // Touch proxy-0 to refresh its recency; proxy-1 becomes the least recently used
    await transport.fetch(new URL('http://example.com/'), {
      proxy: { type: 'http', url: 'http://proxy-0.test:8080/' },
    })

    // Insert 65th distinct proxy URL -> should evict proxy-1, not proxy-0
    await transport.fetch(new URL('http://example.com/'), {
      proxy: { type: 'http', url: 'http://proxy-64.test:8080/' },
    })

    const first = created.get('http://proxy-0.test:8080/')
    const second = created.get('http://proxy-1.test:8080/')
    expect(first.closeCalls).to.equal(0)
    expect(second.closeCalls).to.equal(1)
    expect(second.destroyCalls).to.equal(0)

    // Re-requesting proxy-0 is still a cache hit; re-requesting proxy-1 recreates it
    await transport.fetch(new URL('http://example.com/check-0'), {
      proxy: { type: 'http', url: 'http://proxy-0.test:8080/' },
    })
    expect(mock.fetchDispatchers.at(-1)).to.equal(first)

    await transport.fetch(new URL('http://example.com/check-1'), {
      proxy: { type: 'http', url: 'http://proxy-1.test:8080/' },
    })
    expect(mock.fetchDispatchers.at(-1)).to.not.equal(second)

    transport.close?.()
  })

  it('evicts cached dispatchers by registration and scheme without clobbering other scopes', async () => {
    const mock = createMockUndici()
    const transport = createNodeHttpTransport({ undici: mock.undici })

    const scopeA = { registrationId: 1, scheme: 'scheme-a' }
    const scopeB = { registrationId: 1, scheme: 'scheme-b' }
    const scopeA2 = { registrationId: 2, scheme: 'scheme-a' }

    await transport.fetch(
      new URL('http://example.com/'),
      { proxy: { type: 'http', url: 'http://proxy:8080/' } },
      scopeA,
    )
    await transport.fetch(
      new URL('http://example.com/'),
      { proxy: { type: 'http', url: 'http://proxy:8080/' } },
      scopeB,
    )
    expect(mock.createdHttp).to.have.length(2)

    // Replace only scheme-a from registration 1 -> closes scheme-a, keeps scheme-b active
    transport.evictProxy?.(1, 'scheme-a')
    expect(mock.createdHttp[0].closeCalls).to.equal(1)
    expect(mock.createdHttp[1].closeCalls).to.equal(0)

    // Newer registration 2 caches its own scheme-a dispatcher
    await transport.fetch(
      new URL('http://example.com/'),
      { proxy: { type: 'http', url: 'http://proxy:8080/' } },
      scopeA2,
    )
    expect(mock.createdHttp).to.have.length(3)

    // Disposing registration 1 closes scheme-b without touching registration 2's scheme-a
    transport.evictProxy?.(1)
    expect(mock.createdHttp[0].closeCalls).to.equal(1)
    expect(mock.createdHttp[1].closeCalls).to.equal(1)
    expect(mock.createdHttp[2].closeCalls).to.equal(0)

    // Registration 2's entry is still cached
    await transport.fetch(
      new URL('http://example.com/'),
      { proxy: { type: 'http', url: 'http://proxy:8080/' } },
      scopeA2,
    )
    expect(mock.createdHttp).to.have.length(3)

    // Disposing registration 2 closes its dispatcher
    transport.evictProxy?.(2)
    expect(mock.createdHttp[2].closeCalls).to.equal(1)
  })

  it('handles dispatchers without close(), rejected close() promises, and sync close() throws safely', async () => {
    let rejectedCalled = 0
    let throwingCalled = 0
    const mock = createMockUndici((_kind, url: string) => {
      if (url.includes('noclose')) return {}
      if (url.includes('reject')) {
        return {
          close() {
            rejectedCalled++
            return Promise.reject(new Error('close failed'))
          },
        }
      }
      return {
        close() {
          throwingCalled++
          throw new Error('sync close failed')
        },
      }
    })
    const transport = createNodeHttpTransport({ undici: mock.undici })

    await transport.fetch(
      new URL('http://example.com/'),
      { proxy: { type: 'http', url: 'http://noclose.test:8080/' } },
      { registrationId: 1, scheme: 'noclose' },
    )
    await transport.fetch(
      new URL('http://example.com/'),
      { proxy: { type: 'http', url: 'http://reject.test:8080/' } },
      { registrationId: 2, scheme: 'reject' },
    )
    await transport.fetch(
      new URL('http://example.com/'),
      { proxy: { type: 'http', url: 'http://throw.test:8080/' } },
      { registrationId: 3, scheme: 'throw' },
    )

    expect(() => transport.evictProxy?.(1)).to.not.throw()
    expect(() => transport.evictProxy?.(2)).to.not.throw()
    expect(() => transport.evictProxy?.(3)).to.not.throw()
    expect(rejectedCalled).to.equal(1)
    expect(throwingCalled).to.equal(1)
  })

  it('reuses pooled proxy connections across Http and Http.extend() and closes them on disposal', async () => {
    let connectionCount = 0
    const sockets = new Set<any>()
    const proxyServer = createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(req.url)
    })
    proxyServer.on('connection', (socket) => {
      connectionCount++
      sockets.add(socket)
      socket.on('close', () => sockets.delete(socket))
    })
    await new Promise<void>((resolve) => proxyServer.listen(0, '127.0.0.1', resolve))
    const proxyPort = (proxyServer.address() as AddressInfo).port

    const ctx = new Context()
    await ctx.use(Http)
    try {
      const proxyUrl = `http://127.0.0.1:${proxyPort}`
      const childA = ctx.std.http.extend({ proxyAgent: proxyUrl })
      const childB = childA.extend({ headers: { 'x-child': 'b' } })

      for (let i = 0; i < 5; i++) {
        expect(
          await ctx.std.http.get(`http://example.com/root/${i}`, { proxyAgent: proxyUrl }),
        ).to.equal(`http://example.com/root/${i}`)
        expect(await childA.get(`http://example.com/a/${i}`)).to.equal(`http://example.com/a/${i}`)
        expect(await childB.get(`http://example.com/b/${i}`)).to.equal(`http://example.com/b/${i}`)
      }
      // 15 sequential proxied requests across root and extended clients reuse pooled connections
      expect(connectionCount).to.be.lessThanOrEqual(2)

      // Replacing a scheme registration evicts the previous registration's cached dispatcher
      const disposeCustom = ctx.std.http.proxy(['http'], (url) => ({ type: 'http', url: url.href }))
      expect(
        await ctx.std.http.get('http://example.com/after-replace', { proxyAgent: proxyUrl }),
      ).to.equal('http://example.com/after-replace')
      disposeCustom()

      await ctx.fiber.dispose()
      await new Promise((resolve) => setTimeout(resolve, 50))
      expect(sockets.size).to.equal(0)
    } finally {
      await ctx.fiber.dispose()
      proxyServer.closeAllConnections()
      await new Promise((resolve) => proxyServer.close(resolve))
    }
  })

  it('rejects embedded NUL bytes in SOCKS4/4a username and destHost before writing to the proxy', async () => {
    let bytesReceived = 0
    const serverSockets = new Set<net.Socket>()
    const proxyServer = net.createServer((socket) => {
      serverSockets.add(socket)
      socket.on('close', () => serverSockets.delete(socket))
      socket.on('data', (chunk) => {
        bytesReceived += chunk.length
      })
    })
    await new Promise<void>((resolve) => proxyServer.listen(0, '127.0.0.1', resolve))
    const proxyPort = (proxyServer.address() as AddressInfo).port

    const capturedConnectors: ((
      options: any,
      cb: (err: Error | null, socket: any) => void,
    ) => void)[] = []
    const mock = createMockUndici((kind, arg) => {
      if (kind === 'socks' && typeof arg?.connect === 'function') {
        capturedConnectors.push(arg.connect)
      }
      return createMockDispatcher()
    })
    const transport = createNodeHttpTransport({ undici: mock.undici })

    const invokeConnect = (
      connector: (options: any, cb: (err: Error | null, socket: any) => void) => void,
      options: any,
    ) =>
      new Promise<void>((resolve, reject) => {
        connector(options, (err) => (err ? reject(err) : resolve()))
      })

    try {
      const cases: { proxy: Http.SocksProxyDescriptor; destHost: string }[] = [
        {
          proxy: {
            type: 'socks',
            version: 4,
            host: '127.0.0.1',
            port: proxyPort,
            dns: 'remote',
            username: 'user\0injected.invalid',
          },
          destHost: 'intended.invalid',
        },
        {
          proxy: {
            type: 'socks',
            version: 4,
            host: '127.0.0.1',
            port: proxyPort,
            dns: 'local',
            username: 'user\0trailing',
          },
          destHost: '127.0.0.1',
        },
        {
          proxy: {
            type: 'socks',
            version: 4,
            host: '127.0.0.1',
            port: proxyPort,
            dns: 'remote',
            username: 'valid',
          },
          destHost: 'intended\0injected.invalid',
        },
        {
          proxy: {
            type: 'socks',
            version: 4,
            host: '127.0.0.1',
            port: proxyPort,
            dns: 'local',
            username: 'valid',
          },
          destHost: '127.0.0.1\0',
        },
      ]

      for (const testCase of cases) {
        await transport.fetch(new URL('http://intended.invalid/'), { proxy: testCase.proxy })
        const connector = capturedConnectors.at(-1)!

        // Without existing socket
        await expect(
          invokeConnect(connector, {
            protocol: 'http:',
            hostname: testCase.destHost,
            port: '80',
          }),
        ).rejects.toThrow(/NUL/)

        // With an already-connected proxy socket
        const existingSocket = await new Promise<net.Socket>((resolve, reject) => {
          const sock = net.connect({ host: '127.0.0.1', port: proxyPort })
          sock.once('connect', () => resolve(sock))
          sock.once('error', reject)
        })
        await expect(
          invokeConnect(connector, {
            protocol: 'http:',
            hostname: testCase.destHost,
            port: '80',
            httpSocket: existingSocket,
          }),
        ).rejects.toThrow(/NUL/)
      }

      await new Promise((resolve) => setTimeout(resolve, 50))
      expect(bytesReceived).toBe(0)
    } finally {
      transport.close?.()
      for (const socket of serverSockets) socket.destroy()
      await new Promise<void>((resolve) => proxyServer.close(() => resolve()))
    }
  })
})

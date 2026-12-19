import { Context } from 'cordis'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import Http from '../src/index.ts'

describe('noProxy', () => {
  const proxy = {} as any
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
    let dispatcher: unknown
    const dispose = ctx.on('http/fetch', async (url, init) => {
      dispatcher = init.dispatcher
      return new Response()
    })
    await ctx.std.http(url, { noProxy })
    dispose()
    return dispatcher === proxy
  }

  it('matches a host and its subdomains', async () => {
    for (const entry of ['example.com', '.example.com', '*.example.com']) {
      expect(await isProxied('http://example.com/', [entry])).to.be.false
      expect(await isProxied('http://sub.example.com/', [entry])).to.be.false
      expect(await isProxied('http://notexample.com/', [entry])).to.be.true
    }
    expect(await isProxied('http://EXAMPLE.com/', ['example.COM'])).to.be.false
    expect(await isProxied('http://example.com./', ['example.com'])).to.be.false
    expect(await isProxied('http://example.com/', ['example.com.'])).to.be.false
  })

  it('ignores an entry that is not a host with an optional port', async () => {
    for (const entry of ['example.com:443/', 'example.com/path', 'example.com\\path', 'user@example.com', 'example.com?', 'exam\nple.com', 'example.com:']) {
      expect(await isProxied('https://example.com:8443/', [entry])).to.be.true
    }
    expect(await isProxied('https://example.com/', ['example.com:443/', 'example.com'])).to.be.false
  })

  it('matches a port, including the default port of the protocol', async () => {
    expect(await isProxied('http://localhost:8080/', ['localhost:8080'])).to.be.false
    expect(await isProxied('http://localhost/', ['localhost:8080'])).to.be.true
    expect(await isProxied('http://localhost/', ['localhost:80'])).to.be.false
    expect(await isProxied('https://localhost/', ['localhost:443'])).to.be.false
    expect(await isProxied('https://localhost/', ['localhost:80'])).to.be.true
  })

  it('matches an IPv6 address with or without brackets', async () => {
    expect(await isProxied('http://[::1]:8080/', ['::1'])).to.be.false
    expect(await isProxied('http://[::1]:8080/', ['[0:0::1]'])).to.be.false
    expect(await isProxied('http://[::1]:8080/', ['[::1]:8080'])).to.be.false
    expect(await isProxied('http://[::1]:8080/', ['[::1]:80'])).to.be.true
  })

  it('matches every host with *', async () => {
    expect(await isProxied('http://example.com/', ['*'])).to.be.false
  })

  it('applies to WebSocket connections', async () => {
    const dispatchers: unknown[] = []
    ctx.on('http/websocket', (url, init) => {
      dispatchers.push(init.dispatcher)
      return Object.assign(new EventTarget(), { close() {} }) as any
    })
    ctx.std.http.ws('http://example.com/', { noProxy: ['example.com'] })
    ctx.std.http.ws('http://other.com/', { noProxy: ['example.com'] })
    expect(dispatchers).to.deep.equal([undefined, proxy])
  })
})

describe('proxy dispatcher cache', () => {
  let ctx: Context

  function createMockDispatcher(overrides?: Partial<{ close: () => any; destroy: () => any }>) {
    let closeCalls = 0
    let destroyCalls = 0
    const dispatcher = {
      close: overrides?.close ?? (() => {
        closeCalls++
        return Promise.resolve()
      }),
      destroy: overrides?.destroy ?? (() => {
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

  beforeEach(async () => {
    ctx = new Context()
    await ctx.use(Http)
  })

  afterEach(async () => {
    await ctx.fiber.dispose()
  })

  it('caches dispatchers by normalized proxy URL across HTTP and WebSocket calls', async () => {
    let factoryCalls = 0
    const created: any[] = []
    ctx.std.http.proxy(['custom'], () => {
      factoryCalls++
      const dispatcher = createMockDispatcher()
      created.push(dispatcher)
      return dispatcher
    })

    const httpDispatchers: unknown[] = []
    ctx.on('http/fetch', async (url, init) => {
      httpDispatchers.push(init.dispatcher)
      return new Response('ok')
    })

    const wsDispatchers: unknown[] = []
    ctx.on('http/websocket', (url, init) => {
      wsDispatchers.push(init.dispatcher)
      return Object.assign(new EventTarget(), { close() {} }) as any
    })

    await ctx.std.http('http://example.com/1', { proxyAgent: 'custom://127.0.0.1:8080' })
    await ctx.std.http('http://example.com/2', { proxyAgent: 'CUSTOM://127.0.0.1:8080' })
    for (let i = 0; i < 20; i++) {
      ctx.std.http.ws(`ws://example.com/${i}`, { proxyAgent: 'custom://127.0.0.1:8080' })
    }

    expect(factoryCalls).to.equal(1)
    expect(httpDispatchers).to.have.length(2)
    expect(httpDispatchers.every((d) => d === created[0])).to.equal(true)
    expect(wsDispatchers).to.have.length(20)
    expect(wsDispatchers.every((d) => d === created[0])).to.equal(true)
  })

  it('normalizes built-in http proxy URLs and reuses a single ProxyAgent instance', async () => {
    const dispatchers: any[] = []
    ctx.on('http/fetch', async (url, init) => {
      dispatchers.push(init.dispatcher)
      return new Response('ok')
    })

    await ctx.std.http('http://example.com/1', { proxyAgent: 'http://127.0.0.1:8080' })
    await ctx.std.http('http://example.com/2', { proxyAgent: 'http://127.0.0.1:8080/' })
    await ctx.std.http('http://example.com/3', { proxyAgent: 'HTTP://127.0.0.1:8080' })

    expect(dispatchers).to.have.length(3)
    expect(dispatchers[0]).to.not.equal(undefined)
    expect(dispatchers[1]).to.equal(dispatchers[0])
    expect(dispatchers[2]).to.equal(dispatchers[0])
  })

  it('shares the dispatcher cache across Http.extend() child clients', async () => {
    let factoryCalls = 0
    ctx.std.http.proxy(['custom'], () => {
      factoryCalls++
      return createMockDispatcher()
    })

    const dispatchers: unknown[] = []
    ctx.on('http/fetch', async (url, init) => {
      dispatchers.push(init.dispatcher)
      return new Response('ok')
    })

    const childA = ctx.std.http.extend({ proxyAgent: 'custom://proxy.internal:8080' })
    const childB = childA.extend({ headers: { 'x-child': 'b' } })

    await ctx.std.http('http://example.com/root', { proxyAgent: 'custom://proxy.internal:8080' })
    await childA('http://example.com/a')
    await childB('http://example.com/b')

    expect(factoryCalls).to.equal(1)
    expect(dispatchers[0]).to.equal(dispatchers[1])
    expect(dispatchers[1]).to.equal(dispatchers[2])
  })

  it('evicts the least recently used entry beyond the cache limit and calls close() once', async () => {
    const created = new Map<string, any>()
    ctx.std.http.proxy(['lru'], (url) => {
      const dispatcher = createMockDispatcher()
      created.set(url.href, dispatcher)
      return dispatcher
    })

    ctx.on('http/fetch', async () => new Response('ok'))

    // Fill cache to capacity (64 entries)
    for (let i = 0; i < 64; i++) {
      await ctx.std.http('http://example.com/', { proxyAgent: `lru://proxy-${i}.test:8080` })
    }
    expect(created.size).to.equal(64)

    // Touch proxy-0 to refresh its recency; proxy-1 becomes the least recently used
    await ctx.std.http('http://example.com/', { proxyAgent: 'lru://proxy-0.test:8080' })

    // Insert 65th distinct proxy URL -> should evict proxy-1, not proxy-0
    await ctx.std.http('http://example.com/', { proxyAgent: 'lru://proxy-64.test:8080' })

    const first = created.get('lru://proxy-0.test:8080')
    const second = created.get('lru://proxy-1.test:8080')
    expect(first.closeCalls).to.equal(0)
    expect(second.closeCalls).to.equal(1)
    expect(second.destroyCalls).to.equal(0)

    // Re-requesting proxy-0 is still a cache hit; re-requesting proxy-1 recreates it
    let recreated = 0
    const prevFirst = first
    ctx.on('http/fetch', async (url, init) => {
      if (url.pathname === '/check-0') expect(init.dispatcher).to.equal(prevFirst)
      if (url.pathname === '/check-1') {
        expect(init.dispatcher).to.not.equal(second)
        recreated++
      }
      return new Response('ok')
    }, { prepend: true })

    await ctx.std.http('http://example.com/check-0', { proxyAgent: 'lru://proxy-0.test:8080' })
    await ctx.std.http('http://example.com/check-1', { proxyAgent: 'lru://proxy-1.test:8080' })
    expect(recreated).to.equal(1)
  })

  it('closes cached dispatchers on registration disposal and scheme replacement without throwing', async () => {
    const firstDispatchers: any[] = []
    const secondDispatchers: any[] = []

    const disposeFirst = ctx.std.http.proxy(['scheme-a', 'scheme-b'], () => {
      const dispatcher = createMockDispatcher()
      firstDispatchers.push(dispatcher)
      return dispatcher
    })

    ctx.on('http/fetch', async () => new Response('ok'))

    await ctx.std.http('http://example.com/', { proxyAgent: 'scheme-a://proxy:8080' })
    await ctx.std.http('http://example.com/', { proxyAgent: 'scheme-b://proxy:8080' })
    expect(firstDispatchers).to.have.length(2)

    // Replace only scheme-a: closes scheme-a's cached dispatcher, keeps scheme-b active
    const disposeSecond = ctx.std.http.proxy(['scheme-a'], () => {
      const dispatcher = createMockDispatcher()
      secondDispatchers.push(dispatcher)
      return dispatcher
    })
    expect(firstDispatchers[0].closeCalls).to.equal(1)
    expect(firstDispatchers[1].closeCalls).to.equal(0)

    await ctx.std.http('http://example.com/', { proxyAgent: 'scheme-a://proxy:8080' })
    expect(secondDispatchers).to.have.length(1)

    // Disposing first registration closes scheme-b without removing second registration's scheme-a
    disposeFirst()
    expect(firstDispatchers[0].closeCalls).to.equal(1)
    expect(firstDispatchers[1].closeCalls).to.equal(1)
    expect(secondDispatchers[0].closeCalls).to.equal(0)

    await ctx.std.http('http://example.com/', { proxyAgent: 'scheme-a://proxy:8080' })
    expect(secondDispatchers).to.have.length(1)

    // Disposing second registration closes its cached dispatcher
    disposeSecond()
    expect(secondDispatchers[0].closeCalls).to.equal(1)
  })

  it('handles dispatchers without close(), rejected close() promises, and sync close() throws safely', async () => {
    let rejectedCalled = 0
    let throwingCalled = 0

    const disposeNoClose = ctx.std.http.proxy(['noclose'], () => ({} as any))
    const disposeReject = ctx.std.http.proxy(['reject'], () => ({
      close() {
        rejectedCalled++
        return Promise.reject(new Error('close failed'))
      },
    } as any))
    const disposeThrow = ctx.std.http.proxy(['throw'], () => ({
      close() {
        throwingCalled++
        throw new Error('sync close failed')
      },
    } as any))

    ctx.on('http/fetch', async () => new Response('ok'))

    await ctx.std.http('http://example.com/', { proxyAgent: 'noclose://proxy:8080' })
    await ctx.std.http('http://example.com/', { proxyAgent: 'reject://proxy:8080' })
    await ctx.std.http('http://example.com/', { proxyAgent: 'throw://proxy:8080' })

    expect(() => disposeNoClose()).to.not.throw()
    expect(() => disposeReject()).to.not.throw()
    expect(() => disposeThrow()).to.not.throw()
    expect(rejectedCalled).to.equal(1)
    expect(throwingCalled).to.equal(1)
  })

  it('closes all remaining cached dispatchers when the Http service is disposed', async () => {
    const created: any[] = []
    ctx.std.http.proxy(['custom'], () => {
      const dispatcher = createMockDispatcher()
      created.push(dispatcher)
      return dispatcher
    })

    ctx.on('http/fetch', async () => new Response('ok'))

    await ctx.std.http('http://example.com/', { proxyAgent: 'custom://proxy-a:8080' })
    await ctx.std.http('http://example.com/', { proxyAgent: 'custom://proxy-b:8080' })
    expect(created).to.have.length(2)

    await ctx.fiber.dispose()
    expect(created[0].closeCalls).to.equal(1)
    expect(created[1].closeCalls).to.equal(1)
  })
})

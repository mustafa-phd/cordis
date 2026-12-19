import { Context } from 'cordis'
import Http from '@cordisjs/http'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import HttpSocks from '../src/index.ts'

describe('@cordisjs/http-socks dispatcher caching', () => {
  let ctx: Context

  beforeEach(async () => {
    ctx = new Context()
    await ctx.use(Http)
  })

  afterEach(async () => {
    await ctx.fiber.dispose()
  })

  it('reuses a single SOCKS5 dispatcher across 20 calls and closes it on plugin disposal', async () => {
    const fiber = ctx.use(HttpSocks)
    await fiber

    const dispatchers: any[] = []
    ctx.on('http/fetch', async (url, init) => {
      dispatchers.push(init.dispatcher)
      return new Response('ok')
    })

    for (let i = 0; i < 20; i++) {
      await ctx.std.http(`http://example.com/${i}`, { proxyAgent: 'socks5://127.0.0.1:1080' })
    }

    expect(dispatchers).to.have.length(20)
    const first = dispatchers[0]
    expect(first).to.not.equal(undefined)
    expect(dispatchers.every((d) => d === first)).to.equal(true)

    const closeSpy = vi.spyOn(first, 'close')
    await fiber.dispose()
    expect(closeSpy).toHaveBeenCalled()
    expect(closeSpy.mock.calls.filter((args) => args.length === 0)).to.have.length(1)
    expect(first.closed).to.equal(true)
  })
})

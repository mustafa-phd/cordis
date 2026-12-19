import { Context, FiberError } from 'cordis'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { createServer, Server } from 'node:http'
import { AddressInfo } from 'node:net'
import Http, { parseEventStream, ServerSentEvent } from '../src/index.ts'

function encode(chunks: string[]) {
  const encoder = new TextEncoder()
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk))
      controller.close()
    },
  })
}

async function collect(chunks: string[]) {
  const events: ServerSentEvent[] = []
  for await (const event of parseEventStream(encode(chunks))) events.push(event)
  return events
}

describe('parseEventStream()', () => {
  it('parses fields and joins data lines', async () => {
    expect(await collect(['event: update\ndata: foo\ndata:bar\nid: 1\n\n'])).to.deep.equal([
      { event: 'update', data: 'foo\nbar', id: '1' },
    ])
  })

  it('uses `message` as the default event type and keeps the last event ID', async () => {
    expect(await collect(['id: 1\ndata: a\n\ndata: b\n\nid\ndata: c\n\n'])).to.deep.equal([
      { event: 'message', data: 'a', id: '1' },
      { event: 'message', data: 'b', id: '1' },
      { event: 'message', data: 'c', id: '' },
    ])
  })

  it('ignores comments, unknown fields and events without data', async () => {
    expect(await collect([': ping\n\nevent: x\nfoo: bar\n\ndata\n\n'])).to.deep.equal([
      { event: 'message', data: '', id: '' },
    ])
  })

  it('accepts CRLF, CR and LF line ends across chunk boundaries', async () => {
    expect(await collect(['data: a\r', '\n\r', '\ndata: b\r\rdata: c\n', '\n'])).to.deep.equal([
      { event: 'message', data: 'a', id: '' },
      { event: 'message', data: 'b', id: '' },
      { event: 'message', data: 'c', id: '' },
    ])
  })

  it('decodes multi-byte characters split across chunks and removes a byte order mark', async () => {
    const bytes = new TextEncoder().encode('\uFEFFdata: 你好\n\n')
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        for (const byte of bytes) controller.enqueue(new Uint8Array([byte]))
        controller.close()
      },
    })
    const events: ServerSentEvent[] = []
    for await (const event of parseEventStream(body)) events.push(event)
    expect(events).to.deep.equal([{ event: 'message', data: '你好', id: '' }])
  })

  it('reports the last valid reconnection time', async () => {
    expect(await collect(['data: a\n\nretry: 1000\ndata: b\n\nretry: 1s\ndata: c\n\n'])).to.deep.equal([
      { event: 'message', data: 'a', id: '' },
      { event: 'message', data: 'b', id: '', retry: 1000 },
      { event: 'message', data: 'c', id: '', retry: 1000 },
    ])
  })

  it('ignores an ID that contains NULL', async () => {
    expect(await collect(['id: 1\ndata: a\n\nid: 2\0\ndata: b\n\n'])).to.deep.equal([
      { event: 'message', data: 'a', id: '1' },
      { event: 'message', data: 'b', id: '1' },
    ])
  })

  it('discards an unterminated event at the end of the body', async () => {
    expect(await collect(['data: a\n\ndata: b\n'])).to.deep.equal([
      { event: 'message', data: 'a', id: '' },
    ])
  })
})

describe('responseType: event-stream', () => {
  let ctx: Context
  let server: Server
  let url: string
  let closed: Promise<void>

  beforeEach(async () => {
    let onClose!: () => void
    closed = new Promise((resolve) => onClose = resolve)
    server = createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.write('data: first\n\n')
      res.on('close', onClose)
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    ctx = new Context()
    await ctx.use(Http)
  })

  afterEach(async () => {
    await ctx.fiber.dispose()
    server.closeAllConnections()
    await new Promise((resolve) => server.close(resolve))
  })

  it('delivers events before the response ends and closes the connection when cancelled', async () => {
    const stream = await ctx.std.http.get(url, { responseType: 'event-stream' })
    const reader = stream.getReader()
    expect((await reader.read()).value).to.deep.equal({ event: 'message', data: 'first', id: '' })
    await reader.cancel()
    await closed
  })

  it.each([undefined, 5000])('aborts response body reading via caller signal (timeout=%s)', async (timeout) => {
    const controller = new AbortController()
    const stream = await ctx.std.http.get(url, {
      responseType: 'event-stream',
      signal: controller.signal,
      timeout,
    })
    const reader = stream.getReader()
    expect((await reader.read()).value).to.deep.equal({ event: 'message', data: 'first', id: '' })
    const reason = new Error('caller abort')
    const next = reader.read()
    controller.abort(reason)
    await expect(next).rejects.toThrow('caller abort')
    await closed
  })
})

describe('method', () => {
  let ctx: Context
  let server: Server
  let url: string
  let methods: string[]

  beforeEach(async () => {
    methods = []
    server = createServer((req, res) => {
      methods.push(req.method!)
      res.end()
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    ctx = new Context()
    await ctx.use(Http)
  })

  afterEach(async () => {
    await ctx.fiber.dispose()
    server.closeAllConnections()
    await new Promise((resolve) => server.close(resolve))
  })

  it('sends the method of each convenience method', async () => {
    await ctx.std.http.get(url)
    await ctx.std.http.delete(url)
    await ctx.std.http.patch(url, {})
    await ctx.std.http.post(url, {})
    await ctx.std.http.put(url, {})
    expect(methods).to.deep.equal(['GET', 'DELETE', 'PATCH', 'POST', 'PUT'])
  })

  it('normalizes a standard method before the http/fetch listeners', async () => {
    expect(await ctx.std.http.get('data:text/plain,hello')).to.equal('hello')
    const response = await ctx.std.http('data:text/plain,hello', { method: 'get' })
    expect(response.status).to.equal(200)
  })

  it('rejects ws() on a non-running fiber before opening a connection', async () => {
    let created = 0
    ctx.on('http/websocket', () => {
      created++
      return { close() {}, addEventListener() {} } as any
    })
    let error: unknown
    const fiber = ctx.inject(['std:http'], (ctx) => () => {
      try {
        ctx.std.http.ws(url)
      } catch (reason) {
        error = reason
      }
    })
    await fiber
    fiber.restart()
    await fiber
    expect(created).to.equal(0)
    expect(error).to.be.instanceOf(FiberError).with.property('code', 'NOT_RUNNING')
  })
})

describe('headers', () => {
  let ctx: Context
  let server: Server
  let url: string
  let receivedHeaders: Record<string, string | string[] | undefined>[]

  beforeEach(async () => {
    receivedHeaders = []
    server = createServer((req, res) => {
      receivedHeaders.push({ ...req.headers })
      res.end()
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    ctx = new Context()
    await ctx.use(Http, {
      headers: {
        Authorization: 'Bearer old',
        'X-Default': 'default',
      },
    })
  })

  afterEach(async () => {
    await ctx.fiber.dispose()
    server.closeAllConnections()
    await new Promise((resolve) => server.close(resolve))
  })

  it('merges default and per-request headers on HTTP requests', async () => {
    await ctx.std.http.get(url, { headers: { 'X-Custom': '1' } })
    expect(receivedHeaders[0]).to.include({
      authorization: 'Bearer old',
      'x-default': 'default',
      'x-custom': '1',
    })
  })

  it('merges default, intercepted, and per-request headers on WebSocket connections', () => {
    const captured: Headers[] = []
    ctx.on('http/websocket', (url, init) => {
      captured.push(init.headers as unknown as Headers)
      return { close() {}, addEventListener() {} } as any
    })

    const scoped = ctx
      .intercept('std:http', { headers: { 'User-Agent': 'cordis-test' } })
      .intercept('std:http', { headers: { 'X-Scope': 'inner' } })

    scoped.std.http.ws(url, { headers: { 'X-Custom': '1' } })
    scoped.std.http.ws(url, { headers: { authorization: 'Bearer ws-new', 'x-default': null } })

    expect(captured).to.have.length(2)
    expect(captured[0].get('authorization')).to.equal('Bearer old')
    expect(captured[0].get('x-default')).to.equal('default')
    expect(captured[0].get('user-agent')).to.equal('cordis-test')
    expect(captured[0].get('x-scope')).to.equal('inner')
    expect(captured[0].get('x-custom')).to.equal('1')

    expect(captured[1].get('authorization')).to.equal('Bearer ws-new')
    expect(captured[1].has('x-default')).to.equal(false)
    expect(captured[1].get('user-agent')).to.equal('cordis-test')
    expect(captured[1].get('x-scope')).to.equal('inner')
  })

  it('merges nested intercepts from outer to inner without dropping outer keys', async () => {
    const scoped = ctx
      .intercept('std:http', { headers: { 'User-Agent': 'outer-agent', 'X-Layer': 'outer' } })
      .intercept('std:http', { headers: { 'X-Inner': 'inner', 'x-layer': 'inner' } })

    await scoped.std.http.get(url, { headers: { 'X-Request': 'req' } })
    expect(receivedHeaders[0]).to.include({
      authorization: 'Bearer old',
      'x-default': 'default',
      'user-agent': 'outer-agent',
      'x-inner': 'inner',
      'x-layer': 'inner',
      'x-request': 'req',
    })
  })

  it('merges headers case-insensitively through extend()', async () => {
    const extended = ctx.std.http.extend({
      headers: {
        authorization: 'Bearer extended',
        'X-Extended': 'yes',
      },
    })

    await extended.get(url, { headers: { 'X-Custom': '1' } })
    expect(receivedHeaders[0]).to.include({
      authorization: 'Bearer extended',
      'x-default': 'default',
      'x-extended': 'yes',
      'x-custom': '1',
    })
  })

  it('overrides inherited headers case-insensitively without duplicates', async () => {
    await ctx.std.http.get(url, { headers: { authorization: 'Bearer new' } })
    expect(receivedHeaders[0].authorization).to.equal('Bearer new')
    expect(receivedHeaders[0]['x-default']).to.equal('default')

    await ctx.std.http.get(url, { headers: new Headers({ authorization: 'Bearer headers-obj', 'X-Extra': '2' }) })
    expect(receivedHeaders[1].authorization).to.equal('Bearer headers-obj')
    expect(receivedHeaders[1]['x-default']).to.equal('default')
    expect(receivedHeaders[1]['x-extra']).to.equal('2')
  })

  it('omits headers when overridden with undefined or null', async () => {
    await ctx.std.http.get(url, { headers: { Authorization: undefined } })
    expect(receivedHeaders[0]).to.not.have.property('authorization')
    expect(receivedHeaders[0]['x-default']).to.equal('default')

    await ctx.std.http.get(url, { headers: { authorization: null } })
    expect(receivedHeaders[1]).to.not.have.property('authorization')
    expect(receivedHeaders[1]['x-default']).to.equal('default')

    const suppressed = ctx.intercept('std:http', { headers: { authorization: null } })
    await suppressed.std.http.get(url)
    expect(receivedHeaders[2]).to.not.have.property('authorization')
    expect(receivedHeaders[2]['x-default']).to.equal('default')
  })

  it('preserves JSON content-type auto-detection', async () => {
    await ctx.std.http.post(url, { hello: 'world' })
    expect(receivedHeaders[0]['content-type']).to.equal('application/json')

    const custom = ctx.std.http.extend({ headers: { 'Content-Type': 'application/vnd.api+json' } })
    await custom.post(url, { hello: 'world' })
    expect(receivedHeaders[1]['content-type']).to.equal('application/vnd.api+json')

    await custom.post(url, { hello: 'world' }, { headers: { 'content-type': null } })
    expect(receivedHeaders[2]['content-type']).to.equal('application/json')
  })

  it('validates headers against both Http.Config and instance http.Config schemas', () => {
    expect(Http.Config({ headers: { 'X-App': 'demo' } }).headers).to.deep.equal({ 'X-App': 'demo' })
    expect(ctx.std.http.Config({ headers: { 'X-App': 'demo' } }).headers).to.deep.equal({ 'X-App': 'demo' })
    expect(() => Http.Config({ headers: { 'X-App': 123 as any } })).to.throw()
    expect(() => ctx.std.http.Config({ headers: { 'X-App': 123 as any } })).to.throw()
  })
})

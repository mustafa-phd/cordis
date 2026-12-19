import { Context, FiberError } from 'cordis'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { createServer, Server } from 'node:http'
import { AddressInfo } from 'node:net'
import z from 'schemastery'
import Http, { HttpError, parseEventStream, ServerSentEvent } from '../src/index.ts'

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
    expect(
      await collect(['data: a\n\nretry: 1000\ndata: b\n\nretry: 1s\ndata: c\n\n']),
    ).to.deep.equal([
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
    closed = new Promise((resolve) => (onClose = resolve))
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

  it.each([undefined, 5000])(
    'aborts response body reading via caller signal (timeout=%s)',
    async (timeout) => {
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
    },
  )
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

    await ctx.std.http.get(url, {
      headers: new Headers({ authorization: 'Bearer headers-obj', 'X-Extra': '2' }),
    })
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
    expect(ctx.std.http.Config({ headers: { 'X-App': 'demo' } }).headers).to.deep.equal({
      'X-App': 'demo',
    })
    expect(() => Http.Config({ headers: { 'X-App': 123 as any } })).to.throw()
    expect(() => ctx.std.http.Config({ headers: { 'X-App': 123 as any } })).to.throw()
  })
})

describe('HttpError', () => {
  let ctx: Context
  let server: Server
  let url: string

  beforeEach(async () => {
    server = createServer((req, res) => {
      if (req.url === '/not-found') {
        res.writeHead(404, 'Not Found')
        res.end()
      } else if (req.url === '/server-error') {
        res.writeHead(500, 'Internal Server Error')
        res.end()
      } else if (req.url === '/slow') {
        // intentionally keep open until aborted
      } else {
        res.writeHead(200)
        res.end()
      }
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

  it('formats HTTP/1.1 status errors with method, url, status, and statusText', async () => {
    const target = `${url}/not-found`
    let caught: unknown
    try {
      await ctx.std.http.get(target)
    } catch (error) {
      caught = error
    }
    expect(HttpError.is(caught)).to.equal(true)
    const error = caught as HttpError
    expect(error.code).to.equal('STATUS_ERROR')
    expect(error.method).to.equal('GET')
    expect(error.url).to.equal(target)
    expect(error.status).to.equal(404)
    expect(error.response).to.be.instanceOf(Response)
    expect(error.timeout).to.equal(undefined)
    expect(error.message).to.equal(`GET ${target} failed with status 404 Not Found`)
  })

  it('populates normalized method across shorthand methods including post and head', async () => {
    const target = `${url}/server-error`
    let postErr: unknown
    try {
      await ctx.std.http.post(target, { ok: false })
    } catch (error) {
      postErr = error
    }
    expect(HttpError.is(postErr)).to.equal(true)
    expect((postErr as HttpError).method).to.equal('POST')
    expect((postErr as HttpError).status).to.equal(500)
    expect((postErr as HttpError).message).to.equal(
      `POST ${target} failed with status 500 Internal Server Error`,
    )

    let headErr: unknown
    try {
      await ctx.std.http.head(target, { validateStatus: (status) => status < 400 })
    } catch (error) {
      headErr = error
    }
    expect(HttpError.is(headErr)).to.equal(true)
    expect((headErr as HttpError).method).to.equal('HEAD')
    expect((headErr as HttpError).url).to.equal(target)
    expect((headErr as HttpError).status).to.equal(500)
  })

  it('formats HTTP/2 status errors with empty statusText without trailing whitespace', async () => {
    ctx.on('http/fetch', async (reqUrl, init, config, next) => {
      if (reqUrl.pathname === '/h2-empty') {
        return new Response(null, { status: 502, statusText: '' })
      }
      if (reqUrl.pathname === '/h2-spaces') {
        return new Response(null, { status: 503, statusText: '   ' })
      }
      return next()
    })

    const target1 = `${url}/h2-empty`
    let err1: unknown
    try {
      await ctx.std.http.get(target1)
    } catch (error) {
      err1 = error
    }
    expect(HttpError.is(err1)).to.equal(true)
    expect((err1 as HttpError).code).to.equal('STATUS_ERROR')
    expect((err1 as HttpError).method).to.equal('GET')
    expect((err1 as HttpError).url).to.equal(target1)
    expect((err1 as HttpError).status).to.equal(502)
    expect((err1 as HttpError).response?.url).to.equal('')
    expect((err1 as HttpError).message).to.equal(`GET ${target1} failed with status 502`)
    expect((err1 as HttpError).message).to.equal((err1 as HttpError).message.trimEnd())

    const target2 = `${url}/h2-spaces`
    let err2: unknown
    try {
      await ctx.std.http.delete(target2)
    } catch (error) {
      err2 = error
    }
    expect(HttpError.is(err2)).to.equal(true)
    expect((err2 as HttpError).message).to.equal(`DELETE ${target2} failed with status 503`)
  })

  it('reports resolved method and url for synthetic data: error responses', async () => {
    let caught: unknown
    try {
      await ctx.std.http.post('data:text/plain,hello', 'body')
    } catch (error) {
      caught = error
    }
    expect(HttpError.is(caught)).to.equal(true)
    const error = caught as HttpError
    expect(error.code).to.equal('STATUS_ERROR')
    expect(error.method).to.equal('POST')
    expect(error.url).to.equal('data:text/plain,hello')
    expect(error.status).to.equal(405)
    expect(error.message).to.equal(
      'POST data:text/plain,hello failed with status 405 Method Not Allowed',
    )
  })

  it('formats timeout errors with method, url, and timeout duration', async () => {
    const target = `${url}/slow`
    let caught: unknown
    try {
      await ctx.std.http.get(target, { timeout: 50 })
    } catch (error) {
      caught = error
    }
    expect(HttpError.is(caught)).to.equal(true)
    const error = caught as HttpError
    expect(error.code).to.equal('TIMEOUT')
    expect(error.method).to.equal('GET')
    expect(error.url).to.equal(target)
    expect(error.timeout).to.equal(50)
    expect(error.status).to.equal(undefined)
    expect(error.message).to.equal(`GET ${target} timed out after 50ms`)
  })

  it('formats transport failures with method, url, and preserved cause', async () => {
    const rootCause = new Error('ECONNREFUSED')
    ctx.on('http/fetch', async () => {
      throw rootCause
    })

    const target = `${url}/unreachable`
    let caught: unknown
    try {
      await ctx.std.http.put(target, { a: 1 })
    } catch (error) {
      caught = error
    }
    expect(HttpError.is(caught)).to.equal(true)
    const error = caught as HttpError
    expect(error.code).to.equal(undefined)
    expect(error.method).to.equal('PUT')
    expect(error.url).to.equal(target)
    expect(error.cause).to.equal(rootCause)
    expect(error.message).to.equal(`PUT ${target} failed`)
  })

  it('strips embedded URL credentials from error messages and metadata', async () => {
    const port = (server.address() as AddressInfo).port
    const authedUrl = `http://alice:super-secret@127.0.0.1:${port}/secret`
    const sanitizedUrl = `http://127.0.0.1:${port}/secret`

    ctx.on('http/fetch', async (reqUrl, init) => {
      if (reqUrl.searchParams.get('mode') === 'status') {
        return new Response(null, { status: 401, statusText: 'Unauthorized' })
      }
      if (reqUrl.searchParams.get('mode') === 'timeout') {
        return new Promise<Response>((_resolve, reject) => {
          init.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true })
        })
      }
      throw new Error('network down')
    })

    for (const mode of ['status', 'timeout', 'transport'] as const) {
      let caught: unknown
      try {
        await ctx.std.http.get(
          `${authedUrl}?mode=${mode}`,
          mode === 'timeout' ? { timeout: 30 } : undefined,
        )
      } catch (error) {
        caught = error
      }
      expect(HttpError.is(caught)).to.equal(true)
      const error = caught as HttpError
      expect(error.url).to.equal(`${sanitizedUrl}?mode=${mode}`)
      expect(error.message).to.include(`${sanitizedUrl}?mode=${mode}`)
      expect(error.message).to.not.include('alice')
      expect(error.message).to.not.include('super-secret')
    }
  })

  it('preserves backward-compatible HttpError construction and HttpError.is()', () => {
    const response = new Response(null, { status: 418, statusText: "I'm a teapot" })
    const legacy = new HttpError("I'm a teapot", 'STATUS_ERROR', response)
    expect(HttpError.is(legacy)).to.equal(true)
    expect(legacy).to.be.instanceOf(HttpError)
    expect(legacy).to.be.instanceOf(Error)
    expect(legacy.name).to.equal('HttpError')
    expect(legacy.message).to.equal("I'm a teapot")
    expect(legacy.code).to.equal('STATUS_ERROR')
    expect(legacy.response).to.equal(response)
    expect(legacy.status).to.equal(418)
    expect(legacy.method).to.equal(undefined)
    expect(legacy.url).to.equal(undefined)
    expect(legacy.timeout).to.equal(undefined)

    const cause = new Error('boom')
    const structured = new HttpError('custom failure', undefined, undefined, {
      method: 'PATCH',
      url: 'https://user:pass@example.com/resource',
      cause,
    })
    expect(HttpError.is(structured)).to.equal(true)
    expect(structured.method).to.equal('PATCH')
    expect(structured.url).to.equal('https://example.com/resource')
    expect(structured.cause).to.equal(cause)

    const foreign = { [Symbol.for('cordis.http.error')]: true }
    expect(HttpError.is(foreign)).to.equal(true)
    expect(HttpError.is(new Error('plain'))).to.equal(false)
    expect(HttpError.is(null)).to.equal(false)
  })
})

describe('Config schema', () => {
  let ctx: Context

  beforeEach(async () => {
    ctx = new Context()
    await ctx.use(Http)
  })

  afterEach(async () => {
    await ctx.fiber.dispose()
  })

  it('exposes flat object schemas with expected keys and order', () => {
    expect(Http.Config.type).to.equal('object')
    expect(ctx.std.http.Config.type).to.equal('object')
    expect(Object.keys(Http.Config.dict!)).to.deep.equal([
      'headers',
      'timeout',
      'keepAlive',
      'proxyAgent',
      'noProxy',
    ])
    expect(Object.keys(ctx.std.http.Config.dict!)).to.deep.equal([
      'baseUrl',
      'headers',
      'timeout',
      'keepAlive',
      'proxyAgent',
      'noProxy',
    ])
  })

  it('keeps shared field descriptions and definitions synchronized', () => {
    const sharedKeys = ['headers', 'timeout', 'keepAlive', 'proxyAgent', 'noProxy'] as const
    for (const key of sharedKeys) {
      expect(ctx.std.http.Config.dict![key].meta.description).to.equal(
        Http.Config.dict![key].meta.description,
      )
      expect(ctx.std.http.Config.dict![key].toJSON()).to.deep.equal(Http.Config.dict![key].toJSON())
    }
    expect(ctx.std.http.Config.dict!.baseUrl.meta.description).to.equal(
      'The base URL against which relative request URLs are resolved.',
    )
  })

  it('validates shared fields identically on static and instance schemas', () => {
    const valid = {
      headers: { 'X-App': 'demo' },
      timeout: 5000,
      keepAlive: true,
      proxyAgent: 'http://127.0.0.1:7890',
      noProxy: ['localhost', '.example.com'],
    }
    expect(Http.Config(valid)).to.deep.equal(valid)
    expect(ctx.std.http.Config(valid)).to.deep.equal(valid)
    expect(ctx.std.http.Config({ baseUrl: 'https://example.com', ...valid })).to.deep.equal({
      baseUrl: 'https://example.com',
      ...valid,
    })

    for (const invalid of [
      { headers: { 'X-App': 123 } },
      { timeout: -1 },
      { timeout: 1.5 },
      { keepAlive: 'yes' },
      { proxyAgent: 123 },
      { noProxy: [undefined] },
      { noProxy: [123] },
    ]) {
      expect(() => Http.Config(invalid as any)).to.throw()
      expect(() => ctx.std.http.Config(invalid as any)).to.throw()
    }
  })

  it('isolates .set() mutations between static and instance schemas', async () => {
    const customField = z.string().description('Custom field')
    ctx.std.http.Config.set('customField', customField)

    expect(ctx.std.http.Config.dict).to.have.property('customField', customField)
    expect(Http.Config.dict).to.not.have.property('customField')

    const otherCtx = new Context()
    await otherCtx.use(Http)
    try {
      expect(otherCtx.std.http.Config.dict).to.not.have.property('customField')
    } finally {
      await otherCtx.fiber.dispose()
    }
  })
})

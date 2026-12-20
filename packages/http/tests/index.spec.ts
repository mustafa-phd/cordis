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

  it('handles data: and file: URLs while fast-pathing http: and https:', async () => {
    expect(await ctx.std.http.get('data:text/plain,hello%20world')).to.equal('hello world')
    expect(await ctx.std.http.get('data:text/plain;base64,aGVsbG8=')).to.equal('hello')

    const filePost = await ctx.std.http('file:///tmp/example.txt', { method: 'POST' })
    expect(filePost.status).to.equal(405)

    // Malformed percent-encoding in data: URL rejects asynchronously as NETWORK_ERROR
    await expect(ctx.std.http('data:text/plain,%E0%A4%A')).rejects.toMatchObject({
      code: 'NETWORK_ERROR',
    })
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

  it('merges empty and non-empty tuple array headers', async () => {
    await ctx.std.http.get(url, { headers: [] as any })
    expect(receivedHeaders[0]).to.include({
      authorization: 'Bearer old',
      'x-default': 'default',
    })

    await ctx.std.http.get(url, {
      headers: [
        ['authorization', 'Bearer tuple'],
        ['X-Tuple', '1'],
      ] as any,
    })
    expect(receivedHeaders[1]).to.include({
      authorization: 'Bearer tuple',
      'x-default': 'default',
      'x-tuple': '1',
    })

    await ctx.std.http.get(url, { headers: [['Authorization', null]] as any })
    expect(receivedHeaders[2]).to.not.have.property('authorization')
    expect(receivedHeaders[2]['x-default']).to.equal('default')

    const fresh = new Context()
    await fresh.use(Http)
    try {
      await fresh.std.http.get(url, { headers: [] as any })
      expect(receivedHeaders[3]).to.not.have.property('x-single-tuple')

      await fresh.std.http.get(url, { headers: [['X-Single-Tuple', 'ok']] as any })
      expect(receivedHeaders[4]['x-single-tuple']).to.equal('ok')
    } finally {
      await fresh.fiber.dispose()
    }
  })

  it('handles null-prototype header objects and shadowed hasOwnProperty keys', async () => {
    const emptyNullProto = Object.create(null)
    await ctx.std.http.get(url, { headers: emptyNullProto })
    expect(receivedHeaders[0]).to.include({
      authorization: 'Bearer old',
      'x-default': 'default',
    })

    const nullProto = Object.assign(Object.create(null), {
      authorization: 'Bearer null-proto',
      'X-Null-Proto': '1',
    })
    await ctx.std.http.get(url, { headers: nullProto })
    expect(receivedHeaders[1]).to.include({
      authorization: 'Bearer null-proto',
      'x-default': 'default',
      'x-null-proto': '1',
    })

    const inheritedOnly = Object.create({ 'X-Inherited': 'ignored' })
    await ctx.std.http.get(url, { headers: inheritedOnly })
    expect(receivedHeaders[2]).to.not.have.property('x-inherited')
    expect(receivedHeaders[2]).to.include({
      authorization: 'Bearer old',
      'x-default': 'default',
    })

    const shadowed = { hasOwnProperty: 'shadowed', 'X-Shadow': 'ok' }
    await ctx.std.http.get(url, { headers: shadowed })
    expect(receivedHeaders[3]).to.include({
      authorization: 'Bearer old',
      'x-default': 'default',
      hasownproperty: 'shadowed',
      'x-shadow': 'ok',
    })

    const fresh = new Context()
    await fresh.use(Http)
    try {
      const singleNullProto = Object.assign(Object.create(null), { 'X-Solo': 'solo' })
      await fresh.std.http.get(url, { headers: singleNullProto })
      expect(receivedHeaders[4]['x-solo']).to.equal('solo')

      await fresh.std.http.get(url, { headers: { hasOwnProperty: 'single-shadow' } })
      expect(receivedHeaders[5].hasownproperty).to.equal('single-shadow')
    } finally {
      await fresh.fiber.dispose()
    }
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

  it('fast-paths 0 and 1 header sources while preserving nullable omission and deduplication', async () => {
    const bareCtx = new Context()
    await bareCtx.use(Http)
    try {
      // 0 header sources
      await bareCtx.std.http.get(url)
      expect(receivedHeaders[0]).to.not.have.property('x-only')

      // 1 plain-object source with single key
      await bareCtx.std.http.get(url, { headers: { 'X-Only': 'single' } })
      expect(receivedHeaders[1]['x-only']).to.equal('single')

      // 1 plain-object source with single nullable key is omitted
      await bareCtx.std.http.get(url, { headers: { 'X-Null': undefined } })
      expect(receivedHeaders[2]).to.not.have.property('x-null')

      // 1 Headers instance source
      await bareCtx.std.http.get(url, {
        headers: new Headers({ 'X-From-Headers': 'yes', 'X-Second': '2' }),
      })
      expect(receivedHeaders[3]['x-from-headers']).to.equal('yes')
      expect(receivedHeaders[3]['x-second']).to.equal('2')

      // 1 plain-object source with case-insensitive duplicate keys
      await bareCtx.std.http.get(url, {
        headers: { 'x-dup': 'first', 'X-Dup': 'second' },
      })
      expect(receivedHeaders[4]['x-dup']).to.equal('second')
    } finally {
      await bareCtx.fiber.dispose()
    }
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
    expect(error.code).to.equal('NETWORK_ERROR')
    expect(error.method).to.equal('PUT')
    expect(error.url).to.equal(target)
    expect(error.cause).to.equal(rootCause)
    expect(error.message).to.equal(`PUT ${target} failed`)
  })

  it('does not leak sensitive request headers in HttpError messages', async () => {
    ctx.on('http/fetch', async () => {
      return new Response(null, { status: 401, statusText: 'Unauthorized' })
    })

    let caught: unknown
    try {
      await ctx.std.http.get(`${url}/private`, {
        headers: {
          Authorization: 'Bearer super-secret-token',
          Cookie: 'session=top-secret-cookie',
        },
      })
    } catch (error) {
      caught = error
    }
    expect(HttpError.is(caught)).to.equal(true)
    const error = caught as HttpError
    expect(error.message).to.not.include('super-secret-token')
    expect(error.message).to.not.include('top-secret-cookie')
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
      'retry',
    ])
    expect(Object.keys(ctx.std.http.Config.dict!)).to.deep.equal([
      'baseUrl',
      'headers',
      'timeout',
      'keepAlive',
      'proxyAgent',
      'noProxy',
      'retry',
    ])
  })

  it('keeps shared field descriptions and definitions synchronized', () => {
    const sharedKeys = [
      'headers',
      'timeout',
      'keepAlive',
      'proxyAgent',
      'noProxy',
      'retry',
    ] as const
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

    const withRetry = {
      ...valid,
      retry: {
        maxRetries: 3,
        delay: 100,
        maxDelay: 5000,
        backoffFactor: 2,
        methods: ['GET', 'PUT'],
        statusCodes: [429, 503],
      },
    }
    expect(Http.Config(withRetry)).to.deep.equal(withRetry)
    expect(ctx.std.http.Config(withRetry)).to.deep.equal(withRetry)

    for (const invalid of [
      { headers: { 'X-App': 123 } },
      { timeout: -1 },
      { timeout: 1.5 },
      { keepAlive: 'yes' },
      { proxyAgent: 123 },
      { noProxy: [undefined] },
      { noProxy: [123] },
      { retry: { maxRetries: -1 } },
      { retry: { delay: -10 } },
      { retry: { backoffFactor: 0.5 } },
      { retry: { methods: [123] } },
      { retry: { statusCodes: [-1] } },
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

describe('retry', () => {
  let ctx: Context
  let server: Server
  let url: string

  beforeEach(async () => {
    server = createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end('ok')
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

  it('does not retry by default on 503 or transport failure', async () => {
    let attempts = 0
    ctx.on('http/fetch', async () => {
      attempts++
      return new Response(null, { status: 503, statusText: 'Service Unavailable' })
    })

    await expect(ctx.std.http.get(`${url}/flaky`)).rejects.toMatchObject({
      code: 'STATUS_ERROR',
      status: 503,
    })
    expect(attempts).to.equal(1)
  })

  it('retries transient 503 responses and succeeds when configured', async () => {
    let attempts = 0
    ctx.on('http/fetch', async () => {
      attempts++
      if (attempts < 3) {
        return new Response('unavailable', { status: 503, statusText: 'Service Unavailable' })
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    })

    const data = await ctx.std.http.get(`${url}/flaky`, {
      retry: { maxRetries: 2, delay: 5 },
    })
    expect(attempts).to.equal(3)
    expect(data).to.deep.equal({ ok: true })
  })

  it('retries transient connection resets (NETWORK_ERROR) and timeouts (TIMEOUT)', async () => {
    let attempts = 0
    ctx.on('http/fetch', async (_reqUrl, init) => {
      attempts++
      if (attempts === 1) {
        throw new Error('ECONNRESET')
      }
      if (attempts === 2) {
        return new Promise<Response>((_resolve, reject) => {
          init.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true })
        })
      }
      return new Response('recovered', { status: 200, headers: { 'content-type': 'text/plain' } })
    })

    const result = await ctx.std.http.get(`${url}/flaky-net`, {
      timeout: 30,
      retry: { maxRetries: 3, delay: 5 },
    })
    expect(attempts).to.equal(3)
    expect(result).to.equal('recovered')
  })

  it('throws the final HttpError once maxRetries is exhausted', async () => {
    let attempts = 0
    ctx.on('http/fetch', async () => {
      attempts++
      throw new Error('ECONNRESET')
    })

    let caught: unknown
    try {
      await ctx.std.http.get(`${url}/always-down`, {
        retry: { maxRetries: 2, delay: 5 },
      })
    } catch (error) {
      caught = error
    }
    expect(attempts).to.equal(3)
    expect(HttpError.is(caught)).to.equal(true)
    expect((caught as HttpError).code).to.equal('NETWORK_ERROR')
  })

  it('does not retry non-idempotent methods by default unless explicitly listed in retry.methods', async () => {
    let postAttempts = 0
    ctx.on('http/fetch', async () => {
      postAttempts++
      return new Response(null, { status: 503, statusText: 'Service Unavailable' })
    })

    await expect(
      ctx.std.http.post(
        `${url}/submit`,
        { a: 1 },
        {
          retry: { maxRetries: 2, delay: 5 },
        },
      ),
    ).rejects.toMatchObject({ code: 'STATUS_ERROR', status: 503 })
    expect(postAttempts).to.equal(1)

    postAttempts = 0
    await expect(
      ctx.std.http.post(
        `${url}/submit`,
        { a: 1 },
        {
          retry: { maxRetries: 2, delay: 5, methods: ['post'] },
        },
      ),
    ).rejects.toMatchObject({ code: 'STATUS_ERROR', status: 503 })
    expect(postAttempts).to.equal(3)
  })

  it('never retries single-use ReadableStream request bodies', async () => {
    let attempts = 0
    ctx.on('http/fetch', async () => {
      attempts++
      return new Response(null, { status: 503, statusText: 'Service Unavailable' })
    })

    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('chunk'))
        controller.close()
      },
    })

    await expect(
      ctx.std.http.put(`${url}/upload`, stream, {
        retry: { maxRetries: 3, delay: 5 },
      }),
    ).rejects.toMatchObject({ code: 'STATUS_ERROR', status: 503 })
    expect(attempts).to.equal(1)
  })

  it('honors Retry-After headers (delta-seconds and HTTP-date) and caps by maxDelay', async () => {
    let attempts = 0
    const timestamps: number[] = []
    ctx.on('http/fetch', async () => {
      attempts++
      timestamps.push(Date.now())
      if (attempts === 1) {
        return new Response(null, {
          status: 429,
          headers: { 'retry-after': '0' },
        })
      }
      if (attempts === 2) {
        return new Response(null, {
          status: 503,
          headers: { 'retry-after': '60' }, // capped by maxDelay: 25
        })
      }
      if (attempts === 3) {
        return new Response(null, {
          status: 503,
          headers: { 'retry-after': new Date(Date.now() + 20).toUTCString() },
        })
      }
      return new Response('ok', { status: 200, headers: { 'content-type': 'text/plain' } })
    })

    const res = await ctx.std.http.get(`${url}/rate-limited`, {
      retry: { maxRetries: 3, delay: 500, maxDelay: 25 },
    })
    expect(res).to.equal('ok')
    expect(attempts).to.equal(4)
    // First retry honored Retry-After: 0 (much faster than delay: 500)
    expect(timestamps[1] - timestamps[0]).to.be.lessThan(100)
    // Second retry honored maxDelay cap (much faster than 60s)
    expect(timestamps[2] - timestamps[1]).to.be.lessThan(200)
  })

  it('aborts immediately when caller AbortSignal fires during backoff', async () => {
    let attempts = 0
    const controller = new AbortController()
    ctx.on('http/fetch', async () => {
      attempts++
      setTimeout(() => controller.abort(new Error('cancelled during backoff')), 15)
      return new Response(null, { status: 503, statusText: 'Service Unavailable' })
    })

    const start = Date.now()
    await expect(
      ctx.std.http.get(`${url}/slow-backoff`, {
        signal: controller.signal,
        retry: { maxRetries: 3, delay: 5000 },
      }),
    ).rejects.toThrow('cancelled during backoff')
    expect(attempts).to.equal(1)
    expect(Date.now() - start).to.be.lessThan(500)
  })

  it('merges retry config across extend(), intercept(), and per-request overrides', async () => {
    let attempts = 0
    ctx.on('http/fetch', async () => {
      attempts++
      if (attempts < 3) return new Response(null, { status: 503 })
      return new Response('ok', { status: 200, headers: { 'content-type': 'text/plain' } })
    })

    const scoped = ctx.intercept('std:http', { retry: { maxRetries: 2, delay: 5 } })
    expect(await scoped.std.http.get(`${url}/merged`)).to.equal('ok')
    expect(attempts).to.equal(3)

    // Per-request override can disable retries via maxRetries: 0
    attempts = 0
    await expect(
      scoped.std.http.get(`${url}/merged`, { retry: { maxRetries: 0 } }),
    ).rejects.toMatchObject({
      code: 'STATUS_ERROR',
      status: 503,
    })
    expect(attempts).to.equal(1)

    // extend() merges retry config without losing parent delay
    attempts = 0
    const extended = ctx.std.http
      .extend({ retry: { delay: 5 } })
      .extend({ retry: { maxRetries: 2 } })
    expect(await extended.get(`${url}/extended`)).to.equal('ok')
    expect(attempts).to.equal(3)
  })

  it('reuses compiled retry policies safely even when RetryConfig is mutated in place', async () => {
    let attempts = 0
    let status = 503
    ctx.on('http/fetch', async () => {
      attempts++
      return new Response(null, { status })
    })

    const retry: Http.RetryConfig = {
      maxRetries: 2,
      delay: 1,
      methods: ['GET'],
      statusCodes: [503],
    }

    // Initial GET retries 2 times on 503
    await expect(ctx.std.http.get(`${url}/mut`, { retry })).rejects.toMatchObject({ status: 503 })
    expect(attempts).to.equal(3)

    // Repeat with same object (cache hit)
    attempts = 0
    await expect(ctx.std.http.get(`${url}/mut`, { retry })).rejects.toMatchObject({ status: 503 })
    expect(attempts).to.equal(3)

    // Mutate retry.methods in place to allow POST
    retry.methods!.push('post')
    attempts = 0
    await expect(ctx.std.http.post(`${url}/mut`, {}, { retry })).rejects.toMatchObject({
      status: 503,
    })
    expect(attempts).to.equal(3)

    // Mutate retry.statusCodes in place to add 502
    status = 502
    retry.statusCodes!.push(502)
    attempts = 0
    await expect(ctx.std.http.get(`${url}/mut`, { retry })).rejects.toMatchObject({ status: 502 })
    expect(attempts).to.equal(3)

    // Mutate retry.maxRetries in place to disable retries
    retry.maxRetries = 0
    attempts = 0
    await expect(ctx.std.http.get(`${url}/mut`, { retry })).rejects.toMatchObject({ status: 502 })
    expect(attempts).to.equal(1)

    // Frozen methods/statusCodes arrays work across repeated calls
    const frozenRetry: Http.RetryConfig = {
      maxRetries: 1,
      delay: 1,
      methods: Object.freeze(['GET']) as string[],
      statusCodes: Object.freeze([502]) as number[],
    }
    attempts = 0
    await expect(ctx.std.http.get(`${url}/frozen`, { retry: frozenRetry })).rejects.toMatchObject({
      status: 502,
    })
    expect(attempts).to.equal(2)
  })
})

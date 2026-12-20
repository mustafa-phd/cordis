import { Context, ValidationError } from 'cordis'
import { EventEmitter } from 'node:events'
import * as http from 'node:http'
import * as net from 'node:net'
import { Readable } from 'node:stream'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { WebSocket } from 'ws'
import Server, {
  Response as CordisResponse,
  DEFAULT_BODY_LIMIT,
  DEFAULT_HEARTBEAT_INTERVAL,
  DEFAULT_HEARTBEAT_TIMEOUT,
  DEFAULT_MAX_PAYLOAD,
  DEFAULT_REQUEST_ID_HEADER,
  getBlockedHeaders,
  HOP_BY_HOP_HEADERS,
  HttpError,
  Request,
} from '../src/index.ts'
import { listen } from '../src/listen.ts'

function sleep(ms = 0) {
  return new Promise<void>((resolve) => setTimeout(resolve, ms))
}

// Send the request target verbatim.
function rawRequest(url: string, path: string): Promise<number> {
  const { hostname, port } = new URL(url)
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname, port, path }, (res) => {
      res.resume()
      res.on('end', () => resolve(res.statusCode!))
    })
    req.on('error', reject)
    req.end()
  })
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

describe('@cordisjs/server', () => {
  let ctx: Context
  let url: string

  afterEach(async () => {
    await ctx?.fiber.dispose()
    await sleep()
  })

  describe('basic server lifecycle', () => {
    it('should start and listen', async () => {
      ;({ ctx, url } = await setup())
      const res = await fetch(`${url}/`)
      expect(res.status).to.equal(404)
    })

    it('should fallback to next port if configured port is in use', async () => {
      ;({ ctx, url } = await setup({ port: 30010, maxPort: 30020 }))
      const port1 = ctx.std.server.port

      const ctx2 = new Context()
      await ctx2.use(Server, { host: '127.0.0.1', port: 30010, maxPort: 30020 })
      expect(ctx2.std.server.port).to.equal(port1 + 1)
      await ctx2.fiber.dispose()
      await sleep()
    })

    it('should include host, port, error code, and cause when single port is in use', async () => {
      ;({ ctx, url } = await setup())
      const occupiedPort = ctx.std.server.port

      const ctx2 = new Context()
      let caught: unknown
      try {
        await ctx2.use(Server, { host: '127.0.0.1', port: occupiedPort })
      } catch (err) {
        caught = err
      } finally {
        await ctx2.fiber.dispose()
      }
      expect(caught).to.be.instanceOf(Error)
      const error = caught as Error
      expect(error.message).to.include('127.0.0.1')
      expect(error.message).to.include(`${occupiedPort}`)
      expect(error.message).to.include('EADDRINUSE')
      expect((error.cause as NodeJS.ErrnoException)?.code).to.equal('EADDRINUSE')
    })

    it('should include host, port range, error code, and cause when all ports in range are in use', async () => {
      ;({ ctx, url } = await setup({ port: 30030, maxPort: 30040 }))
      const port1 = ctx.std.server.port

      const ctx2 = new Context()
      await ctx2.use(Server, { host: '127.0.0.1', port: port1 + 1, maxPort: port1 + 1 })

      const ctx3 = new Context()
      let caught: unknown
      try {
        await ctx3.use(Server, { host: '127.0.0.1', port: port1, maxPort: port1 + 1 })
      } catch (err) {
        caught = err
      } finally {
        await ctx3.fiber.dispose()
        await ctx2.fiber.dispose()
        await sleep()
      }
      expect(caught).to.be.instanceOf(Error)
      const error = caught as Error
      expect(error.message).to.include('127.0.0.1')
      expect(error.message).to.include(`${port1}-${port1 + 1}`)
      expect(error.message).to.include('EADDRINUSE')
      expect((error.cause as NodeJS.ErrnoException)?.code).to.equal('EADDRINUSE')
    })

    it('should include host, port range, EACCES code, and cause on permission error', async () => {
      const fakeServer = Object.assign(new EventEmitter(), {
        listen() {
          queueMicrotask(() => {
            const err = Object.assign(new Error('permission denied'), { code: 'EACCES' })
            fakeServer.emit('error', err)
          })
        },
      })
      let caught: unknown
      try {
        await listen(fakeServer as any, { host: '0.0.0.0', port: 80, maxPort: 81 })
      } catch (err) {
        caught = err
      }
      expect(caught).to.be.instanceOf(Error)
      const error = caught as Error
      expect(error.message).to.include('0.0.0.0')
      expect(error.message).to.include('80-81')
      expect(error.message).to.include('EACCES')
      expect((error.cause as NodeJS.ErrnoException)?.code).to.equal('EACCES')
    })
  })

  describe('HTTP routing', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should handle GET route', async () => {
      ctx.std.server.get('/hello', async (req, res, next) => {
        res.body = 'world'
      })
      await sleep()

      const res = await fetch(`${url}/hello`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('world')
    })

    it('should handle POST route', async () => {
      ctx.std.server.post('/echo', async (req, res, next) => {
        const text = await req.text()
        res.body = text
      })
      await sleep()

      const res = await fetch(`${url}/echo`, {
        method: 'POST',
        body: 'hello',
      })
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('hello')
    })

    it('should handle route returning Response object', async () => {
      ctx.std.server.get('/response', async (req, res, next) => {
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        })
      })
      await sleep()

      const res = await fetch(`${url}/response`)
      expect(res.status).to.equal(200)
      expect(await res.json()).to.deep.equal({ ok: true })
    })

    it('should extract typed path params', async () => {
      ctx.std.server.get('/users/:id', async (req, res, next) => {
        res.body = req.params.id
      })
      await sleep()

      const res = await fetch(`${url}/users/42`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('42')
    })

    it('should decode path params', async () => {
      ctx.std.server.get('/files/:name', async (req, res, next) => {
        res.body = req.params.name
      })
      await sleep()

      const res = await fetch(`${url}/files/hello%20world`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('hello world')
    })

    it('should keep plus signs in path params', async () => {
      ctx.std.server.get('/files/:name', async (req, res, next) => {
        res.body = req.params.name
      })
      await sleep()

      const res = await fetch(`${url}/files/a+b`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('a+b')
    })

    it('should try the next route when a capture splits an encoded character', async () => {
      // The encoded spelling of é ends in 9, which also starts the first route's literal suffix.
      ctx.std.server.get('/files/:"name"9.txt', async (_req, res) => {
        res.body = 'numbered file'
      })
      ctx.std.server.get('/files/:name', async (req, res) => {
        res.body = req.params.name
      })
      await sleep()

      const res = await fetch(`${url}/files/café.txt`)
      expect(await res.text()).to.equal('café.txt')
    })

    it('should handle wildcard path params', async () => {
      ctx.std.server.get('{/*path}', async (req, res, next) => {
        res.body = req.params.path ?? null
      })
      await sleep()

      const res = await fetch(`${url}/a/b/c`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('a/b/c')
    })

    it('should match route with query string', async () => {
      ctx.std.server.get('/search', async (req, res, next) => {
        res.body = req.query.get('q') ?? ''
      })
      await sleep()

      const res = await fetch(`${url}/search?q=/a?b=1`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('/a?b=1')
    })

    it('should not leak query string into path params', async () => {
      ctx.std.server.get('{/*path}', async (req, res, next) => {
        res.body = req.params.path ?? null
      })
      await sleep()

      const res = await fetch(`${url}/a/b?foo=bar`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('a/b')
    })

    it('should handle regex routes', async () => {
      ctx.std.server.get(/^\/re\/(\d+)$/, async (req, res, next) => {
        res.body = req.params[1]
      })
      await sleep()

      const res = await fetch(`${url}/re/123`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('123')
    })

    it('should support all() to match any method', async () => {
      ctx.std.server.all('/any', async (req, res, next) => {
        res.body = req.method
      })
      await sleep()

      const get = await fetch(`${url}/any`)
      expect(await get.text()).to.equal('GET')

      const post = await fetch(`${url}/any`, { method: 'POST' })
      expect(await post.text()).to.equal('POST')
    })
  })

  describe('status codes', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should return 404 for unmatched path', async () => {
      const res = await fetch(`${url}/nonexistent`)
      expect(res.status).to.equal(404)
    })

    it('should return 405 with Allow header for mismatched method', async () => {
      ctx.std.server.get('/only-get', async (req, res, next) => {
        res.body = 'ok'
      })
      await sleep()

      const res = await fetch(`${url}/only-get`, { method: 'POST' })
      expect(res.status).to.equal(405)
      expect(res.headers.get('allow')).to.equal('GET')
    })

    it('should treat all() as wildcard method in Allow header', async () => {
      ctx.std.server.all('/any', async (req, res, next) => {
        return next()
      })
      await sleep()

      const res = await fetch(`${url}/any`, { method: 'OPTIONS' })
      expect(res.status).to.equal(204)
      expect(res.headers.get('allow')).to.equal('*')
    })

    it('should handle OPTIONS with Allow header', async () => {
      ctx.std.server.get('/resource', async (req, res, next) => {
        res.body = 'ok'
      })
      ctx.std.server.post('/resource', async (req, res, next) => {
        res.body = 'ok'
      })
      await sleep()

      const res = await fetch(`${url}/resource`, { method: 'OPTIONS' })
      expect(res.status).to.equal(204)
      const allow = res.headers.get('allow')
      expect(allow).to.equal('GET, POST')
    })

    it('should allow setting custom status code', async () => {
      ctx.std.server.get('/created', async (req, res, next) => {
        res.status = 201
        res.body = 'created'
      })
      await sleep()

      const res = await fetch(`${url}/created`)
      expect(res.status).to.equal(201)
    })

    it('should preserve status-only response (redirect)', async () => {
      ctx.std.server.get('/redirect', async (req, res, next) => {
        res.status = 302
        res.headers.set('location', '/new')
      })
      await sleep()

      const res = await fetch(`${url}/redirect`, { redirect: 'manual' })
      expect(res.status).to.equal(302)
      expect(res.headers.get('location')).to.equal('/new')
    })

    it('should preserve 204 empty response', async () => {
      ctx.std.server.get('/no-content', async (req, res, next) => {
        res.status = 204
      })
      await sleep()

      const res = await fetch(`${url}/no-content`)
      expect(res.status).to.equal(204)
    })

    it('should preserve custom 404 body', async () => {
      ctx.std.server.get('/nf', async (req, res, next) => {
        res.status = 404
        res.text('custom not found')
      })
      await sleep()

      const res = await fetch(`${url}/nf`)
      expect(res.status).to.equal(404)
      expect(await res.text()).to.equal('custom not found')
    })
  })

  describe('middleware (use)', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should run middleware before routes', async () => {
      const order: string[] = []
      ctx.std.server.use(async (req, res, next) => {
        order.push('middleware')
        await next()
      })
      ctx.std.server.get('/test', async (req, res, next) => {
        order.push('route')
        res.body = 'ok'
      })
      await sleep()

      await fetch(`${url}/test`)
      expect(order).to.deep.equal(['middleware', 'route'])
    })

    it('should allow middleware to short-circuit', async () => {
      ctx.std.server.use(async (req, res, next) => {
        res.status = 403
        res.body = 'forbidden'
      })
      ctx.std.server.get('/test', async (req, res, next) => {
        res.body = 'should not reach'
      })
      await sleep()

      const res = await fetch(`${url}/test`)
      expect(res.status).to.equal(403)
      expect(await res.text()).to.equal('forbidden')
    })

    it('should propagate a Response returned via next() so catch-alls can forward it', async () => {
      ctx.std.server.get('{/*path}', async (req, res, next) => {
        const response = await next()
        if (response || res.claimed) return response
        res.status = 200
        res.headers.set('content-type', 'text/html; charset=utf-8')
        res.body = '<fallback/>'
      })

      ctx.std.server.get('/api/thing', async () => {
        return Response.json({ ok: true })
      })

      await sleep()

      const res = await fetch(`${url}/api/thing`)
      expect(res.status).to.equal(200)
      expect(res.headers.get('content-type')).to.include('application/json')
      expect(await res.json()).to.deep.equal({ ok: true })
    })
  })

  describe('request body parsing', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should parse JSON body', async () => {
      ctx.std.server.post('/json', async (req, res, next) => {
        const data = await req.json()
        res.body = JSON.stringify(data)
        res.headers.set('content-type', 'application/json')
      })
      await sleep()

      const res = await fetch(`${url}/json`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ foo: 'bar' }),
      })
      expect(await res.json()).to.deep.equal({ foo: 'bar' })
    })

    it('should parse text body', async () => {
      ctx.std.server.post('/text', async (req, res, next) => {
        const text = await req.text()
        res.body = text.toUpperCase()
      })
      await sleep()

      const res = await fetch(`${url}/text`, {
        method: 'POST',
        body: 'hello',
      })
      expect(await res.text()).to.equal('HELLO')
    })
  })

  describe('request body validation', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    const stringSchema = {
      '~standard': {
        version: 1 as const,
        vendor: 'test',
        validate(value: unknown) {
          if (typeof value === 'string') return { value }
          return { issues: [{ message: 'expected string', path: [] }] }
        },
        types: { input: '' as string, output: '' as string },
      },
    }

    it('should pass validated body through', async () => {
      ctx.std.server.post('/v', async (req, res, next) => {
        const data = await req.json(stringSchema)
        res.body = data.toUpperCase()
      })
      await sleep()

      const res = await fetch(`${url}/v`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify('hello'),
      })
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('HELLO')
    })

    it('should respond 422 with issues on validation failure', async () => {
      ctx.std.server.post('/v', async (req, res, next) => {
        const data = await req.json(stringSchema)
        res.body = data
      })
      await sleep()

      const res = await fetch(`${url}/v`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ not: 'a string' }),
      })
      expect(res.status).to.equal(422)
      expect(res.headers.get('content-type')).to.match(/application\/json/)
      const body = await res.json()
      expect(body).to.have.property('issues')
      expect(body.issues).to.be.an('array')
      expect(body.issues[0]).to.have.property('message', 'expected string')
    })

    it('should support async validators', async () => {
      const asyncSchema = {
        '~standard': {
          version: 1 as const,
          vendor: 'test',
          async validate(value: unknown) {
            await sleep(1)
            if (typeof value === 'number') return { value }
            return { issues: [{ message: 'expected number' }] }
          },
          types: { input: 0 as number, output: 0 as number },
        },
      }
      ctx.std.server.post('/a', async (req, res, next) => {
        const n = await req.json(asyncSchema)
        res.body = String(n * 2)
      })
      await sleep()

      const ok = await fetch(`${url}/a`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(21),
      })
      expect(ok.status).to.equal(200)
      expect(await ok.text()).to.equal('42')

      const bad = await fetch(`${url}/a`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify('nope'),
      })
      expect(bad.status).to.equal(422)
    })
  })

  describe('response form data', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should serialize a form data body with the boundary of its content type', async () => {
      ctx.std.server.get('/form', async (req, res, next) => {
        const data = new FormData()
        data.append('name', 'value')
        res.formData(data)
      })
      await sleep()

      const res = await fetch(`${url}/form`)
      expect(res.status).to.equal(200)
      expect(res.headers.get('content-type')).to.match(/^multipart\/form-data; boundary=/)
      const data = await res.formData()
      expect(data.get('name')).to.equal('value')
    })

    it('should send the form data body that is read back', async () => {
      let bytes: Uint8Array | undefined
      ctx.std.server.get('/form', async (req, res, next) => {
        const data = new FormData()
        data.append('name', 'value')
        res.formData(data)
        bytes = await res.bytes()
      })
      await sleep()

      const res = await fetch(`${url}/form`)
      expect(new Uint8Array(await res.arrayBuffer())).to.deep.equal(bytes)
    })

    it('should derive the content type from the last written form data', async () => {
      ctx.std.server.get('/form', async (req, res, next) => {
        const first = new FormData()
        first.append('name', 'first')
        res.formData(first)
        const second = new FormData()
        second.append('name', 'second')
        res.formData(second)
      })
      await sleep()

      const res = await fetch(`${url}/form`)
      const data = await res.formData()
      expect(data.get('name')).to.equal('second')
    })

    it('should keep the content type when a form data body is rewritten as bytes', async () => {
      ctx.std.server.get('/form', async (req, res, next) => {
        const data = new FormData()
        data.append('name', 'value')
        res.formData(data)
        res.bytes(await res.bytes())
      })
      await sleep()

      const res = await fetch(`${url}/form`)
      const data = await res.formData()
      expect(data.get('name')).to.equal('value')
    })

    it('should keep a file entry with an empty filename', async () => {
      ctx.std.server.get('/form', async (req, res, next) => {
        const data = new FormData()
        data.append('file', new Blob([new Uint8Array([0xff])]), '')
        res.formData(data)
      })
      await sleep()

      const res = await fetch(`${url}/form`)
      const file = (await res.formData()).get('file')
      expect(file).to.be.instanceOf(File)
      expect((file as File).name).to.equal('')
      expect(new Uint8Array(await (file as File).arrayBuffer())).to.deep.equal(
        new Uint8Array([0xff]),
      )
    })
  })

  describe('response headers', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should set custom response headers', async () => {
      ctx.std.server.get('/headers', async (req, res, next) => {
        res.headers.set('x-custom', 'value')
        res.body = 'ok'
      })
      await sleep()

      const res = await fetch(`${url}/headers`)
      expect(res.headers.get('x-custom')).to.equal('value')
    })

    it('should auto-derive content-type from res.text()', async () => {
      ctx.std.server.get('/t', async (req, res, next) => {
        res.text('hi')
      })
      await sleep()

      const res = await fetch(`${url}/t`)
      expect(res.headers.get('content-type')).to.match(/^text\/plain/)
      expect(await res.text()).to.equal('hi')
    })

    it('should set content-type application/json for res.json()', async () => {
      ctx.std.server.get('/j', async (req, res, next) => {
        res.json({ a: 1 })
      })
      await sleep()

      const res = await fetch(`${url}/j`)
      expect(res.headers.get('content-type')).to.match(/^application\/json/)
      expect(await res.json()).to.deep.equal({ a: 1 })
    })

    it('should preserve user content-type when set before body', async () => {
      ctx.std.server.get('/a', async (req, res, next) => {
        res.headers.set('content-type', 'text/html')
        res.text('<p>hi</p>')
      })
      await sleep()

      const res = await fetch(`${url}/a`)
      expect(res.headers.get('content-type')).to.equal('text/html')
      expect(await res.text()).to.equal('<p>hi</p>')
    })

    it('should preserve user content-type when set after body', async () => {
      ctx.std.server.get('/b', async (req, res, next) => {
        res.text('<p>hi</p>')
        res.headers.set('content-type', 'text/html')
      })
      await sleep()

      const res = await fetch(`${url}/b`)
      expect(res.headers.get('content-type')).to.equal('text/html')
      expect(await res.text()).to.equal('<p>hi</p>')
    })

    it('should overwrite body on subsequent writes', async () => {
      ctx.std.server.get('/overwrite', async (req, res, next) => {
        res.text('first')
        res.text('second')
      })
      await sleep()

      const res = await fetch(`${url}/overwrite`)
      expect(await res.text()).to.equal('second')
    })
  })

  describe('stream body concurrent reads', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    function makeStream(chunks: string[]) {
      return new ReadableStream({
        start(controller) {
          const encoder = new TextEncoder()
          for (const chunk of chunks) {
            controller.enqueue(encoder.encode(chunk))
          }
          controller.close()
        },
      })
    }

    it('should allow method read then flush via _end()', async () => {
      let inspected: string | undefined
      ctx.std.server.get('/stream', async (req, res, next) => {
        res.body = makeStream(['hello', ' ', 'world'])
        inspected = await res.text()
      })
      await sleep()

      const res = await fetch(`${url}/stream`)
      expect(await res.text()).to.equal('hello world')
      expect(inspected).to.equal('hello world')
    })

    it('should allow two concurrent method reads on the same stream body', async () => {
      let a: string | undefined
      let b: string | undefined
      ctx.std.server.get('/stream', async (req, res, next) => {
        res.body = makeStream(['foo', 'bar'])
        const [x, y] = await Promise.all([res.text(), res.text()])
        a = x
        b = y
        res.text('done')
      })
      await sleep()

      const res = await fetch(`${url}/stream`)
      expect(await res.text()).to.equal('done')
      expect(a).to.equal('foobar')
      expect(b).to.equal('foobar')
    })

    it('should allow body getter read then flush via _end()', async () => {
      ctx.std.server.get('/stream', async (req, res, next) => {
        res.body = makeStream(['abc', 'def'])
        const snapshot = res.body
        expect(snapshot).to.be.instanceOf(ReadableStream)
        const consumed = await new globalThis.Response(snapshot).text()
        expect(consumed).to.equal('abcdef')
      })
      await sleep()

      const res = await fetch(`${url}/stream`)
      expect(await res.text()).to.equal('abcdef')
    })
  })

  describe('route disposal', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should remove route on dispose', async () => {
      const route = ctx.std.server.get('/temp', async (req, res, next) => {
        res.body = 'exists'
      })
      await sleep()

      const res1 = await fetch(`${url}/temp`)
      expect(res1.status).to.equal(200)

      route.dispose()
      await sleep()

      const res2 = await fetch(`${url}/temp`)
      expect(res2.status).to.equal(404)
    })
  })

  describe('publicUrl', () => {
    it('should compute publicUrl from host and port', async () => {
      ;({ ctx } = await setup())
      expect(ctx.std.server.publicUrl).to.match(/^http:\/\/127\.0\.0\.1:\d+$/)
    })

    it('should resolve wildcard host to 127.0.0.1', async () => {
      ;({ ctx } = await setup({ host: '0.0.0.0' }))
      expect(ctx.std.server.publicUrl).to.match(/^http:\/\/127\.0\.0\.1:\d+$/)
    })

    it('should bracket an IPv6 host', async () => {
      ;({ ctx } = await setup())
      ctx.std.server.host = '::1'
      ctx.std.server.port = 8080
      expect(ctx.std.server.publicUrl).to.equal('http://[::1]:8080')
    })

    it('should prefer config.publicUrl when set', async () => {
      ;({ ctx } = await setup({ publicUrl: 'https://example.com/' }))
      expect(ctx.std.server.publicUrl).to.equal('https://example.com')
    })
  })

  describe('error handling', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should return 500 when route throws', async () => {
      ctx.std.server.get('/error', async (req, res, next) => {
        throw new Error('test error')
      })
      await sleep()

      const res = await fetch(`${url}/error`)
      expect(res.status).to.equal(500)
    })

    it('should answer a malformed percent-encoded path with 400', async () => {
      ctx.std.server.get('/files/:name', async (req, res, next) => {
        res.body = req.params.name
      })
      await sleep()

      expect(await rawRequest(url, '/files/%')).to.equal(400)
      expect(await rawRequest(url, '/files/%zz')).to.equal(400)
      expect(await rawRequest(url, '/missing/%FF')).to.equal(400)
    })

    it('should not override status if already set before throw', async () => {
      ctx.std.server.get('/error', async (req, res, next) => {
        res.status = 503
        throw new Error('test error')
      })
      await sleep()

      const res = await fetch(`${url}/error`)
      expect(res.status).to.equal(503)
    })
  })

  describe('WebSocket routing', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    function connect(path: string) {
      const wsUrl = url.replace('http', 'ws') + path
      return new Promise<WebSocket>((resolve, reject) => {
        const ws = new WebSocket(wsUrl)
        ws.on('open', () => resolve(ws))
        ws.on('error', reject)
      })
    }

    function connectRaw(
      path: string,
    ): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> {
      const wsUrl = url.replace('http', 'ws') + path
      return new Promise((resolve, reject) => {
        const ws = new WebSocket(wsUrl)
        ws.on('open', () => {
          ws.close()
          resolve({ statusCode: 101, headers: {}, body: '' })
        })
        ws.on('unexpected-response', (_req, res) => {
          const chunks: Buffer[] = []
          res.on('data', (chunk) => chunks.push(Buffer.from(chunk)))
          res.on('end', () => {
            resolve({
              statusCode: res.statusCode!,
              headers: res.headers,
              body: Buffer.concat(chunks).toString('utf8'),
            })
          })
        })
        ws.on('error', reject)
      })
    }

    it('should accept ws connection on matched route', async () => {
      ctx.std.server.ws('/ws')
      await sleep()

      const ws = await connect('/ws')
      expect(ws.readyState).to.equal(WebSocket.OPEN)
      ws.close()
    })

    it('should return 404 for unmatched ws route', async () => {
      const { statusCode } = await connectRaw('/no-such-ws')
      expect(statusCode).to.equal(404)
    })

    it('should answer a malformed percent-encoded path of an upgrade with 400', async () => {
      ctx.std.server.ws('/ws/:name')
      await sleep()

      expect((await connectRaw('/ws/%')).statusCode).to.equal(400)
      expect((await connectRaw('/ws/%zz')).statusCode).to.equal(400)
    })

    it('should track clients and clean up on close', async () => {
      const route = ctx.std.server.ws('/ws')
      await sleep()

      const ws = await connect('/ws')
      expect(route.clients.size).to.equal(1)

      const closed = new Promise<void>((resolve) => {
        for (const client of route.clients) {
          client.addEventListener('close', () => resolve())
        }
      })
      ws.close()
      await closed
      expect(route.clients.size).to.equal(0)
    })

    it('should close clients on route dispose', async () => {
      const route = ctx.std.server.ws('/ws')
      await sleep()

      const ws = await connect('/ws')
      const closed = new Promise<void>((resolve) => ws.on('close', resolve))

      route.dispose()
      await closed
      expect(ws.readyState).to.equal(WebSocket.CLOSED)
    })

    it('should support ws handler with accept', async () => {
      const messages: string[] = []
      ctx.std.server.ws('/ws', async (req, accept) => {
        const ws = await accept()
        ws.addEventListener('message', ({ data }) => {
          messages.push(typeof data === 'string' ? data : new TextDecoder().decode(data))
        })
      })
      await sleep()

      const ws = await connect('/ws')
      ws.send('hello')
      await sleep(50)
      expect(messages).to.deep.equal(['hello'])
      ws.close()
    })

    it('should return 500 when ws handler throws', async () => {
      ctx.std.server.ws('/ws', async (req, accept) => {
        throw new Error('ws error')
      })
      await sleep()

      const { statusCode } = await connectRaw('/ws')
      expect(statusCode).to.equal(500)
    })

    it('should destroy socket when handler does not accept', async () => {
      ctx.std.server.ws('/ws', async (req, accept) => {
        // intentionally not calling accept
      })
      await sleep()

      const result = await new Promise<string>((resolve) => {
        const ws = new WebSocket(url.replace('http', 'ws') + '/ws')
        ws.on('error', (err) => resolve(err.message))
        ws.on('open', () => resolve('open'))
      })
      expect(result).to.not.equal('open')
    })

    it('should return 500 when ws handler does not call accept() or return Response', async () => {
      ctx.std.server.ws('/ws', async () => {
        // intentionally neither accepting nor returning a Response
      })
      await sleep()

      const { statusCode } = await connectRaw('/ws')
      expect(statusCode).to.equal(500)
    })

    it('should send Response status, headers, and body from ws handler and omit hop-by-hop headers', async () => {
      ctx.std.server.ws('/ws', async () => {
        return new Response('forbidden reason', {
          status: 403,
          headers: {
            'x-reason': 'denied',
            'keep-alive': 'timeout=5',
            connection: 'x-hop-only',
            'x-hop-only': 'secret',
          },
        })
      })
      await sleep()

      const res = await connectRaw('/ws')
      expect(res.statusCode).to.equal(403)
      expect(res.headers['x-reason']).to.equal('denied')
      expect(res.headers['keep-alive']).to.equal(undefined)
      expect(res.headers['x-hop-only']).to.equal(undefined)
      expect(res.body).to.equal('forbidden reason')
    })

    it('should allow server/upgrade listener to reject with a Response', async () => {
      ctx.on('server/upgrade', async () => {
        return new Response('unauthorized', {
          status: 401,
          headers: { 'www-authenticate': 'Bearer' },
        })
      })
      ctx.std.server.ws('/ws')
      await sleep()

      const res = await connectRaw('/ws')
      expect(res.statusCode).to.equal(401)
      expect(res.headers['www-authenticate']).to.equal('Bearer')
      expect(res.body).to.equal('unauthorized')
    })

    it('should return 500 when server/upgrade listener throws', async () => {
      ctx.on('server/upgrade', async () => {
        throw new Error('upgrade middleware failure')
      })
      ctx.std.server.ws('/ws')
      await sleep()

      const { statusCode } = await connectRaw('/ws')
      expect(statusCode).to.equal(500)
    })

    it('should return 422 with issues when server/upgrade listener throws ValidationError', async () => {
      ctx.on('server/upgrade', async () => {
        throw new ValidationError([{ message: 'invalid upgrade parameter' }])
      })
      ctx.std.server.ws('/ws')
      await sleep()

      const res = await connectRaw('/ws')
      expect(res.statusCode).to.equal(422)
      expect(res.headers['content-type']).to.match(/application\/json/)
      expect(JSON.parse(res.body)).to.deep.equal({
        issues: [{ message: 'invalid upgrade parameter' }],
      })
    })

    it('should preserve ws handler Response when legacy server/upgrade listener ignores next() return value', async () => {
      ctx.on('server/upgrade', async (_req, next) => {
        await next()
      })
      ctx.std.server.ws('/ws', async () => {
        return new Response('rejected', { status: 418 })
      })
      await sleep()

      const res = await connectRaw('/ws')
      expect(res.statusCode).to.equal(418)
      expect(res.body).to.equal('rejected')
    })

    it('should not write to socket when ws handler returns a Response after calling accept()', async () => {
      ctx.std.server.ws('/ws', async (_req, accept) => {
        const ws = await accept()
        ws.addEventListener('message', ({ data }) => ws.send(data))
        return new Response('too late', { status: 400 })
      })
      await sleep()

      const ws = await connect('/ws')
      const reply = new Promise<string>((resolve) =>
        ws.on('message', (data) => resolve(data.toString())),
      )
      ws.send('ping')
      expect(await reply).to.equal('ping')
      ws.close()
    })
  })

  describe('intercept path prefix', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should scope route under intercept path', async () => {
      const scoped = ctx.intercept('std:server', { path: '/api' })
      scoped.std.server.get('/data', async (req, res, next) => {
        res.body = 'scoped'
      })
      await sleep()

      const res1 = await fetch(`${url}/api/data`)
      expect(res1.status).to.equal(200)
      expect(await res1.text()).to.equal('scoped')

      const res2 = await fetch(`${url}/data`)
      expect(res2.status).to.equal(404)
    })
  })

  describe('Route.Options and server/route-request', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should expose per-route options to server/route-request listeners', async () => {
      const seen: any[] = []
      ctx.on('server/route-request', async (req, res, route, next) => {
        seen.push((route.options as any).tag)
        return next()
      })
      ctx.std.server.get(
        '/opts',
        async (req, res) => {
          res.body = 'ok'
        },
        { tag: 'hello' } as any,
      )
      await sleep()

      const res = await fetch(`${url}/opts`)
      expect(res.status).to.equal(200)
      expect(seen).to.deep.equal(['hello'])
    })

    it('should allow route-request listener to short-circuit before callback', async () => {
      let reached = false
      ctx.on('server/route-request', async (req, res, route, next) => {
        res.status = 401
        res.body = 'blocked'
        // do not call next
      })
      ctx.std.server.get('/guard', async () => {
        reached = true
        return Response.json({ ok: true })
      })
      await sleep()

      const res = await fetch(`${url}/guard`)
      expect(res.status).to.equal(401)
      expect(await res.text()).to.equal('blocked')
      expect(reached).to.equal(false)
    })

    it('intercept.routes should override per-route options on same key', async () => {
      const scoped = ctx.intercept('std:server', {
        routes: { 'GET /items': { tags: ['b', 'c'] } },
      } as any)
      let captured: any
      scoped.on('server/route-request', async (req, res, route, next) => {
        captured = route.options
        return next()
      })
      scoped.std.server.get(
        '/items',
        async (req, res) => {
          res.body = 'ok'
        },
        { tags: ['a', 'b'] } as any,
      )
      await sleep()

      await fetch(`${url}/items`)
      expect(captured.tags).to.deep.equal(['b', 'c'])
    })

    it('intercept scalar should override per-route scalar', async () => {
      const scoped = ctx.intercept('std:server', {
        routes: { 'GET /scalar': { mode: 'strict' } },
      } as any)
      let captured: any
      scoped.on('server/route-request', async (req, res, route, next) => {
        captured = route.options
        return next()
      })
      scoped.std.server.get(
        '/scalar',
        async (req, res) => {
          res.body = 'ok'
        },
        { mode: 'lax' } as any,
      )
      await sleep()

      await fetch(`${url}/scalar`)
      expect(captured.mode).to.equal('strict')
    })

    it('per-route keys absent from intercept are preserved', async () => {
      const scoped = ctx.intercept('std:server', {
        routes: { 'GET /mix': { b: 2 } },
      } as any)
      let captured: any
      scoped.on('server/route-request', async (req, res, route, next) => {
        captured = route.options
        return next()
      })
      scoped.std.server.get(
        '/mix',
        async (req, res) => {
          res.body = 'ok'
        },
        { a: 1 } as any,
      )
      await sleep()

      await fetch(`${url}/mix`)
      expect(captured).to.deep.equal({ a: 1, b: 2 })
    })

    it('intercept key is method-specific', async () => {
      const scoped = ctx.intercept('std:server', {
        routes: { 'POST /same': { kind: 'post-only' } },
      } as any)
      const seen: any[] = []
      scoped.on('server/route-request', async (req, res, route, next) => {
        seen.push({ method: route.method, options: route.options })
        return next()
      })
      scoped.std.server.get('/same', async (req, res) => {
        res.body = 'g'
      })
      scoped.std.server.post('/same', async (req, res) => {
        res.body = 'p'
      })
      await sleep()

      await fetch(`${url}/same`)
      await fetch(`${url}/same`, { method: 'POST' })
      expect(seen).to.have.length(2)
      expect(seen[0]).to.deep.equal({ method: 'get', options: {} })
      expect(seen[1]).to.deep.equal({ method: 'post', options: { kind: 'post-only' } })
    })
  })

  describe('Request.accepts() header-only negotiation', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('negotiates media types, quality weights, specificity, wildcards, and extensions', async () => {
      ctx.std.server.get('/negotiate', async (req, res) => {
        res.json({
          all: req.accepts(),
          jsonOrHtml: req.accepts('json', 'html'),
          arrayMatch: req.accepts(['text/plain', 'application/json']),
          png: req.accepts('image/png'),
        })
      })
      await sleep()

      const res1 = await fetch(`${url}/negotiate`, {
        headers: { accept: 'text/html;q=0.5, application/json;q=0.9, text/*;q=0.8' },
      })
      expect(await res1.json()).to.deep.equal({
        all: ['application/json', 'text/*', 'text/html'],
        jsonOrHtml: 'json',
        arrayMatch: 'application/json',
        png: false,
      })

      const res2 = await fetch(`${url}/negotiate`, {
        headers: { accept: 'text/html, application/json;q=0' },
      })
      expect(await res2.json()).to.deep.equal({
        all: ['text/html'],
        jsonOrHtml: 'html',
        arrayMatch: false,
        png: false,
      })
    })

    it('defaults to */* and first candidate when Accept header is absent', async () => {
      ctx.std.server.get('/no-accept', async (req, res) => {
        req.headers.delete('accept')
        res.json({
          all: req.accepts(),
          first: req.accepts('json', 'html'),
        })
      })
      await sleep()

      const res = await fetch(`${url}/no-accept`)
      expect(await res.json()).to.deep.equal({
        all: ['*/*'],
        first: 'json',
      })
    })
  })

  describe('Route.pattern separation', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('distinguishes portable string route patterns from raw RegExp routes', () => {
      const scoped = ctx.intercept('std:server', { path: '/api' })
      const strRoute = scoped.std.server.get('/users/:id', async () => {})
      const reRoute = scoped.std.server.get(/^\/raw\/(\d+)$/, async () => {})

      expect(strRoute.pattern).to.deep.equal({
        kind: 'pattern',
        prefix: '/api',
        pattern: '/users/:id',
        fullPattern: '/api/users/:id',
      })
      expect(reRoute.pattern.kind).to.equal('regexp')
      if (reRoute.pattern.kind === 'regexp') {
        expect(reRoute.pattern.prefix).to.equal('/api')
        expect(reRoute.pattern.regexp).to.be.instanceOf(RegExp)
      }
    })
  })

  describe('bodyLimit enforcement', () => {
    function sendChunked(
      targetUrl: string,
      chunks: string[],
    ): Promise<{ statusCode: number; body: string }> {
      const { hostname, port, pathname } = new URL(targetUrl)
      return new Promise((resolve, reject) => {
        const req = http.request(
          {
            hostname,
            port,
            path: pathname,
            method: 'POST',
            headers: { 'transfer-encoding': 'chunked' },
          },
          (res) => {
            const out: Buffer[] = []
            res.on('data', (chunk) => out.push(Buffer.from(chunk)))
            res.on('end', () =>
              resolve({
                statusCode: res.statusCode!,
                body: Buffer.concat(out).toString('utf8'),
              }),
            )
          },
        )
        req.on('error', (err: NodeJS.ErrnoException) => {
          // Ignore ECONNRESET/EPIPE if server already sent 413 and closed while we were writing
          if (err.code === 'ECONNRESET' || err.code === 'EPIPE') return
          reject(err)
        })
        for (const chunk of chunks) {
          req.write(chunk)
        }
        req.end()
      })
    }

    it('should default bodyLimit to 1 MiB (1048576 bytes)', () => {
      expect(DEFAULT_BODY_LIMIT).to.equal(1048576)
      const parsed = Server.Config({ host: '127.0.0.1', port: 3000 })
      expect(parsed.bodyLimit).to.equal(1048576)
    })

    it('should reject requests whose Content-Length exceeds bodyLimit with 413', async () => {
      ;({ ctx, url } = await setup({ bodyLimit: 16 }))
      ctx.std.server.post('/limited', async (req, res) => {
        res.text(await req.text())
      })
      await sleep()

      const ok = await fetch(`${url}/limited`, {
        method: 'POST',
        body: '0123456789abcdef', // 16 bytes
      })
      expect(ok.status).to.equal(200)
      expect(await ok.text()).to.equal('0123456789abcdef')

      const tooLarge = await fetch(`${url}/limited`, {
        method: 'POST',
        body: '0123456789abcdef!', // 17 bytes
      })
      expect(tooLarge.status).to.equal(413)
      const body = await tooLarge.json()
      expect(body).to.deep.equal({
        status: 413,
        message: 'Payload Too Large',
        code: 'PAYLOAD_TOO_LARGE',
      })
    })

    it('should reject chunked streamed bodies exceeding bodyLimit with 413 and abort remaining stream reads', async () => {
      ;({ ctx, url } = await setup({ bodyLimit: 10 }))
      ctx.std.server.post('/chunked', async (req, res) => {
        res.text(await req.text())
      })
      await sleep()

      const res = await sendChunked(`${url}/chunked`, ['12345', '67890', 'overflow'])
      expect(res.statusCode).to.equal(413)
      expect(JSON.parse(res.body)).to.deep.equal({
        status: 413,
        message: 'Payload Too Large',
        code: 'PAYLOAD_TOO_LARGE',
      })
    })

    it('should abort remaining pulls on the underlying ReadableStream when bodyLimit is exceeded', async () => {
      let pulls = 0
      let cancelled = false
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          pulls += 1
          controller.enqueue(new Uint8Array(8))
          if (pulls >= 10) controller.close()
        },
        cancel() {
          cancelled = true
        },
      })
      const req = new Request({
        url: '/upload',
        method: 'POST',
        body: stream,
        bodyLimit: 10,
      })

      let caught: unknown
      try {
        await req.bytes()
      } catch (err) {
        caught = err
      }
      expect(HttpError.is(caught)).to.equal(true)
      expect((caught as HttpError).status).to.equal(413)
      expect(cancelled).to.equal(true)
      expect(pulls).to.be.lessThan(10)
    })

    it('should enforce bodyLimit across arrayBuffer, blob, bytes, formData, text, and json', async () => {
      ;({ ctx, url } = await setup({ bodyLimit: 16 }))
      ctx.std.server.post('/arrayBuffer', async (req, res) => {
        res.text(String((await req.arrayBuffer()).byteLength))
      })
      ctx.std.server.post('/blob', async (req, res) => {
        res.text(String((await req.blob()).size))
      })
      ctx.std.server.post('/bytes', async (req, res) => {
        res.text(String((await req.bytes()).byteLength))
      })
      ctx.std.server.post('/formData', async (req, res) => {
        const data = await req.formData()
        res.text(String(data.get('k')))
      })
      ctx.std.server.post('/text', async (req, res) => {
        res.text(await req.text())
      })
      ctx.std.server.post('/json', async (req, res) => {
        res.json(await req.json())
      })
      await sleep()

      const bigText = 'x'.repeat(32)
      for (const ep of ['/arrayBuffer', '/blob', '/bytes', '/text']) {
        const res = await fetch(`${url}${ep}`, { method: 'POST', body: bigText })
        expect(res.status, ep).to.equal(413)
      }

      const bigJsonRes = await fetch(`${url}/json`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ key: 'value-exceeding-16-bytes' }),
      })
      expect(bigJsonRes.status).to.equal(413)

      const form = new FormData()
      form.append('k', 'value-exceeding-16-bytes')
      const bigFormRes = await fetch(`${url}/formData`, {
        method: 'POST',
        body: form,
      })
      expect(bigFormRes.status).to.equal(413)
    })

    it('should allow per-route bodyLimit override in Route.Options', async () => {
      ;({ ctx, url } = await setup({ bodyLimit: 10 }))
      ctx.std.server.post('/default', async (req, res) => {
        res.text(await req.text())
      })
      ctx.std.server.post(
        '/large',
        async (req, res) => {
          res.text(await req.text())
        },
        { bodyLimit: 64 },
      )
      await sleep()

      const payload = 'a'.repeat(32)
      const resDefault = await fetch(`${url}/default`, { method: 'POST', body: payload })
      expect(resDefault.status).to.equal(413)

      const resLarge = await fetch(`${url}/large`, { method: 'POST', body: payload })
      expect(resLarge.status).to.equal(200)
      expect(await resLarge.text()).to.equal(payload)
    })

    it('should allow opting out of bodyLimit with 0 or Infinity', async () => {
      ;({ ctx, url } = await setup({ bodyLimit: 0 }))
      ctx.std.server.post('/unlimited-zero', async (req, res) => {
        res.text(String((await req.bytes()).byteLength))
      })
      await sleep()

      const big = 'z'.repeat(2048)
      const res0 = await fetch(`${url}/unlimited-zero`, { method: 'POST', body: big })
      expect(res0.status).to.equal(200)
      expect(await res0.text()).to.equal('2048')

      await ctx.fiber.dispose()
      await sleep()

      ;({ ctx, url } = await setup({ bodyLimit: 10 }))
      ctx.std.server.post(
        '/unlimited-route',
        async (req, res) => {
          res.text(String((await req.bytes()).byteLength))
        },
        { bodyLimit: Infinity },
      )
      await sleep()

      const resInf = await fetch(`${url}/unlimited-route`, { method: 'POST', body: big })
      expect(resInf.status).to.equal(200)
      expect(await resInf.text()).to.equal('2048')

      await ctx.fiber.dispose()
      await sleep()

      ;({ ctx, url } = await setup({ bodyLimit: Infinity }))
      ctx.std.server.post('/unlimited-server-inf', async (req, res) => {
        res.text(String((await req.bytes()).byteLength))
      })
      await sleep()

      const resServerInf = await fetch(`${url}/unlimited-server-inf`, { method: 'POST', body: big })
      expect(resServerInf.status).to.equal(200)
      expect(await resServerInf.text()).to.equal('2048')
    })

    it('should cache wrapped Request.body stream and preserve bodyUsed and null body semantics', async () => {
      const bodiless = new Request({
        url: '/empty',
        method: 'GET',
        bodyLimit: 64,
      })
      expect(bodiless.body).to.equal(null)
      expect(bodiless.bodyUsed).to.equal(false)

      const req = new Request({
        url: '/stream',
        method: 'POST',
        body: 'hello world',
        bodyLimit: 64,
      })
      const first = req.body
      const second = req.body
      expect(first).to.equal(second)
      expect(first).to.be.instanceOf(ReadableStream)
      expect(req.bodyUsed).to.equal(false)

      const reader = first!.getReader()
      const chunks: Uint8Array[] = []
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        chunks.push(value)
      }
      expect(req.bodyUsed).to.equal(true)
      expect(Buffer.concat(chunks).toString()).to.equal('hello world')
    })

    it('should error Request.body with 413 and cancel underlying reader on oversized Content-Length or stream', async () => {
      let clCancelled = false
      const clStream = new ReadableStream<Uint8Array>({
        pull(controller) {
          controller.enqueue(new Uint8Array(4))
        },
        cancel() {
          clCancelled = true
        },
      })
      const clReq = new Request({
        url: '/cl-stream',
        method: 'POST',
        headers: { 'content-length': '1024' },
        body: clStream,
        bodyLimit: 64,
      })

      let clCaught: unknown
      try {
        await clReq.body!.getReader().read()
      } catch (err) {
        clCaught = err
      }
      expect(HttpError.is(clCaught)).to.equal(true)
      expect((clCaught as HttpError).status).to.equal(413)
      expect((clCaught as HttpError).code).to.equal('PAYLOAD_TOO_LARGE')
      expect(clCancelled).to.equal(true)

      let pulls = 0
      let cancelled = false
      const chunkedStream = new ReadableStream<Uint8Array>({
        pull(controller) {
          pulls += 1
          controller.enqueue(new Uint8Array(20))
        },
        cancel() {
          cancelled = true
        },
      })
      const chunkedReq = new Request({
        url: '/chunked-stream',
        method: 'POST',
        body: chunkedStream,
        bodyLimit: 64,
      })

      const reader = chunkedReq.body!.getReader()
      let chunkedCaught: unknown
      let received = 0
      try {
        while (true) {
          const { done, value } = await reader.read()
          if (done) break
          received += value.byteLength
        }
      } catch (err) {
        chunkedCaught = err
      }
      expect(HttpError.is(chunkedCaught)).to.equal(true)
      expect((chunkedCaught as HttpError).status).to.equal(413)
      expect((chunkedCaught as HttpError).code).to.equal('PAYLOAD_TOO_LARGE')
      expect(cancelled).to.equal(true)
      expect(received).to.equal(60)
      expect(pulls).to.be.lessThan(10)
    })

    it('should enforce bodyLimit on streaming req.body routes with route-level overrides', async () => {
      ;({ ctx, url } = await setup({ bodyLimit: 64 }))
      let defaultHandlerCalled = false
      ctx.std.server.post('/stream-default', async (req, res) => {
        defaultHandlerCalled = true
        const reader = req.body!.getReader()
        let total = 0
        while (true) {
          const { done, value } = await reader.read()
          if (done) break
          total += value.byteLength
        }
        res.text(String(total))
      })
      ctx.std.server.post(
        '/stream-2048',
        async (req, res) => {
          const reader = req.body!.getReader()
          let total = 0
          while (true) {
            const { done, value } = await reader.read()
            if (done) break
            total += value.byteLength
          }
          res.text(String(total))
        },
        { bodyLimit: 2048 },
      )
      ctx.std.server.post(
        '/stream-zero',
        async (req, res) => {
          const reader = req.body!.getReader()
          let total = 0
          while (true) {
            const { done, value } = await reader.read()
            if (done) break
            total += value.byteLength
          }
          res.text(String(total))
        },
        { bodyLimit: 0 },
      )
      ctx.std.server.post(
        '/stream-inf',
        async (req, res) => {
          const reader = req.body!.getReader()
          let total = 0
          while (true) {
            const { done, value } = await reader.read()
            if (done) break
            total += value.byteLength
          }
          res.text(String(total))
        },
        { bodyLimit: Infinity },
      )
      await sleep()

      const payload = 'a'.repeat(1024)

      // Fixed-length exceeding limit is rejected before invoking route callback
      const fixedRes = await fetch(`${url}/stream-default`, { method: 'POST', body: payload })
      expect(fixedRes.status).to.equal(413)
      expect(await fixedRes.json()).to.deep.equal({
        status: 413,
        message: 'Payload Too Large',
        code: 'PAYLOAD_TOO_LARGE',
      })
      expect(defaultHandlerCalled).to.equal(false)

      // Chunked stream without Content-Length aborts with 413 once cumulative bytes exceed 64
      const chunkedRes = await sendChunked(
        `${url}/stream-default`,
        Array.from({ length: 16 }, () => 'a'.repeat(64)),
      )
      expect(chunkedRes.statusCode).to.equal(413)
      expect(JSON.parse(chunkedRes.body)).to.deep.equal({
        status: 413,
        message: 'Payload Too Large',
        code: 'PAYLOAD_TOO_LARGE',
      })

      // Per-route overrides allow 1024-byte body even when server bodyLimit is 64
      for (const path of ['/stream-2048', '/stream-zero', '/stream-inf']) {
        const res = await fetch(`${url}${path}`, { method: 'POST', body: payload })
        expect(res.status).to.equal(200)
        expect(await res.text()).to.equal('1024')
      }
    })
  })

  describe('HttpError, JSON parse errors, and server/error cascade', () => {
    let errorLogs: unknown[]

    beforeEach(async () => {
      ;({ ctx, url } = await setup())
      errorLogs = []
      const fakeLogger = Object.assign(() => fakeLogger, {
        debug: () => {},
        info: () => {},
        warn: () => {},
        error: (...args: unknown[]) => {
          errorLogs.push(args)
        },
      })
      ctx.provide('std:logger', fakeLogger as any)
    })

    it('should return 400 with structured JSON on malformed or empty JSON body without logging an error', async () => {
      const schemaValidate = vi.fn(() => ({ value: 'ok' }))
      const schema = {
        '~standard': {
          version: 1 as const,
          vendor: 'test',
          validate: schemaValidate,
          types: { input: '' as string, output: '' as string },
        },
      }
      ctx.std.server.post('/parse', async (req, res) => {
        res.json(await req.json(schema))
      })
      await sleep()

      const malformed = await fetch(`${url}/parse`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{invalid',
      })
      expect(malformed.status).to.equal(400)
      expect(malformed.headers.get('content-type')).to.match(/application\/json/)
      expect(await malformed.json()).to.deep.equal({
        status: 400,
        message: 'Invalid JSON body',
        code: 'INVALID_JSON',
      })

      const empty = await fetch(`${url}/parse`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '',
      })
      expect(empty.status).to.equal(400)
      expect(await empty.json()).to.deep.equal({
        status: 400,
        message: 'Invalid JSON body',
        code: 'INVALID_JSON',
      })

      expect(schemaValidate).not.toHaveBeenCalled()
      expect(errorLogs).to.have.length(0)
    })

    it('should serialize HttpError with status, message, code, details, and headers', async () => {
      ctx.std.server.get('/not-found', async () => {
        throw new HttpError(404, 'User not found', {
          code: 'USER_NOT_FOUND',
          details: { id: '42' },
          headers: { 'x-error-id': 'err-42' },
        })
      })
      ctx.std.server.get('/rate-limited', async () => {
        throw new HttpError(429, undefined, {
          headers: { 'retry-after': '60' },
        })
      })
      ctx.std.server.get('/upstream-503', async () => {
        throw new HttpError(503, 'Maintenance')
      })
      await sleep()

      const res404 = await fetch(`${url}/not-found`)
      expect(res404.status).to.equal(404)
      expect(res404.headers.get('x-error-id')).to.equal('err-42')
      expect(await res404.json()).to.deep.equal({
        status: 404,
        message: 'User not found',
        code: 'USER_NOT_FOUND',
        details: { id: '42' },
      })

      const res429 = await fetch(`${url}/rate-limited`)
      expect(res429.status).to.equal(429)
      expect(res429.headers.get('retry-after')).to.equal('60')
      expect(await res429.json()).to.deep.equal({
        status: 429,
        message: 'Too Many Requests',
      })

      // 4xx errors must not log at error level
      expect(errorLogs).to.have.length(0)

      // 5xx HttpError logs at error level
      const res503 = await fetch(`${url}/upstream-503`)
      expect(res503.status).to.equal(503)
      expect(await res503.json()).to.deep.equal({
        status: 503,
        message: 'Maintenance',
      })
      expect(errorLogs).to.have.length(1)
    })

    it('should return 500 JSON without leaking stack traces or internal messages for unexpected errors', async () => {
      ctx.std.server.get('/boom', async () => {
        throw new Error('secret database password leaked')
      })
      await sleep()

      const res = await fetch(`${url}/boom`)
      expect(res.status).to.equal(500)
      expect(res.headers.get('content-type')).to.match(/application\/json/)
      const text = await res.text()
      expect(text).not.to.include('secret database password')
      expect(text).not.to.include('Error:')
      expect(JSON.parse(text)).to.deep.equal({
        status: 500,
        message: 'Internal Server Error',
      })
      expect(errorLogs).to.have.length(1)
    })

    it('should support server/error cascade listeners and dispose them with their fiber', async () => {
      ctx.std.server.get('/fail', async () => {
        throw new HttpError(403, 'Denied', { code: 'DENIED' })
      })

      const plugin = ctx.use((subCtx) => {
        subCtx.on('server/error', async (error, req, res) => {
          res.status = HttpError.is(error) ? error.status : 500
          res.headers.set('x-custom-error-handler', 'true')
          res.json({
            handledBy: 'plugin',
            path: req.path,
            code: HttpError.is(error) ? error.code : 'UNKNOWN',
          })
        })
      })
      await plugin
      await sleep()

      const custom = await fetch(`${url}/fail`)
      expect(custom.status).to.equal(403)
      expect(custom.headers.get('x-custom-error-handler')).to.equal('true')
      expect(await custom.json()).to.deep.equal({
        handledBy: 'plugin',
        path: '/fail',
        code: 'DENIED',
      })

      await plugin.dispose()
      await sleep()

      const fallback = await fetch(`${url}/fail`)
      expect(fallback.status).to.equal(403)
      expect(fallback.headers.get('x-custom-error-handler')).to.equal(null)
      expect(await fallback.json()).to.deep.equal({
        status: 403,
        message: 'Denied',
        code: 'DENIED',
      })
    })

    it('should allow server/error listener to observe and delegate to next()', async () => {
      const observed: unknown[] = []
      ctx.on('server/error', async (error, _req, _res, next) => {
        observed.push(error)
        await next()
      })
      ctx.std.server.get('/observe', async () => {
        throw new HttpError(409, 'Conflict')
      })
      await sleep()

      const res = await fetch(`${url}/observe`)
      expect(res.status).to.equal(409)
      expect(await res.json()).to.deep.equal({
        status: 409,
        message: 'Conflict',
      })
      expect(observed).to.have.length(1)
      expect(HttpError.is(observed[0])).to.equal(true)
    })

    it('should not overwrite headers or body when res.claimed is already true', async () => {
      ctx.std.server.get('/claimed-http-error', async (_req, res) => {
        res.status = 202
        res.headers.set('x-preserved', 'yes')
        res.text('already written')
        throw new HttpError(400, 'Too late')
      })
      await sleep()

      const res = await fetch(`${url}/claimed-http-error`)
      expect(res.status).to.equal(202)
      expect(res.headers.get('x-preserved')).to.equal('yes')
      expect(await res.text()).to.equal('already written')
    })
  })

  describe('multiple Set-Cookie headers', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should preserve multiple Set-Cookie headers set via res.headers.append', async () => {
      ctx.std.server.get('/cookies', async (_req, res) => {
        res.headers.append('set-cookie', 'session=abc; Path=/; HttpOnly')
        res.headers.append('set-cookie', 'csrf=xyz; Path=/; SameSite=Strict')
        res.text('ok')
      })
      await sleep()

      const res = await fetch(`${url}/cookies`)
      expect(res.status).to.equal(200)
      expect(res.headers.getSetCookie()).to.deep.equal([
        'session=abc; Path=/; HttpOnly',
        'csrf=xyz; Path=/; SameSite=Strict',
      ])
    })

    it('should preserve multiple Set-Cookie headers from a returned Web Response', async () => {
      ctx.std.server.get('/cookies-response', async () => {
        const headers = new Headers({ 'content-type': 'text/plain' })
        headers.append('set-cookie', 'a=1; Path=/')
        headers.append('set-cookie', 'b=2; Path=/')
        return new Response('ok', { status: 200, headers })
      })
      await sleep()

      const res = await fetch(`${url}/cookies-response`)
      expect(res.status).to.equal(200)
      expect(res.headers.getSetCookie()).to.deep.equal(['a=1; Path=/', 'b=2; Path=/'])
    })
  })

  describe('graceful shutdown and keep-alive drain', () => {
    it('should expose safe shutdown defaults in Server.Config schema', () => {
      const parsed = Server.Config({ host: '127.0.0.1', port: 8080 })
      expect(parsed.forceCloseConnections).to.equal('idle')
      expect(parsed.return503OnClosing).to.equal(true)
      expect(parsed.closeTimeout).to.equal(10000)
    })

    it('should dispose immediately while an HTTP/1.1 client holds an idle keep-alive socket', async () => {
      ;({ ctx, url } = await setup())
      ctx.std.server.get('/ping', async (_req, res) => {
        res.text('pong')
      })
      await sleep()

      const agent = new http.Agent({ keepAlive: true, keepAliveMsecs: 60000 })
      const { hostname, port } = new URL(url)
      try {
        const status = await new Promise<number>((resolve, reject) => {
          const req = http.request({ hostname, port, path: '/ping', agent }, (res) => {
            res.resume()
            res.on('end', () => resolve(res.statusCode!))
          })
          req.on('error', reject)
          req.end()
        })
        expect(status).to.equal(200)

        const startedAt = Date.now()
        await ctx.fiber.dispose()
        expect(Date.now() - startedAt).to.be.lessThan(2000)
      } finally {
        agent.destroy()
      }
    })

    it('should finish an in-flight request while returning 503 with Connection: close for subsequent requests during closing', async () => {
      ;({ ctx, url } = await setup())
      const server = ctx.std.server
      let releaseInFlight!: () => void
      let inFlightStarted!: () => void
      const inFlightGate = new Promise<void>((resolve) => {
        releaseInFlight = resolve
      })
      const startedPromise = new Promise<void>((resolve) => {
        inFlightStarted = resolve
      })

      server.get('/slow', async (_req, res) => {
        inFlightStarted()
        await inFlightGate
        res.text('completed')
      })
      server.get('/fast', async (_req, res) => {
        res.text('ok')
      })
      await sleep()

      const { hostname, port } = new URL(url)
      const socket = net.connect(Number(port), hostname)
      let raw = ''
      const socketEnded = new Promise<void>((resolve, reject) => {
        socket.setEncoding('utf8')
        socket.on('data', (chunk) => (raw += chunk))
        socket.on('end', resolve)
        socket.on('error', reject)
      })

      try {
        await new Promise<void>((resolve) => socket.once('connect', resolve))
        // Start an in-flight request on the keep-alive socket
        socket.write('GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n')
        await startedPromise

        // Begin server disposal while /slow is in flight
        const disposePromise = ctx.fiber.dispose()
        await sleep(20)
        expect(server.closing).to.equal(true)

        // Send a subsequent request on the same active keep-alive socket while closing
        socket.write('GET /fast HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n')
        await sleep(20)

        // Release in-flight request so both responses flush
        releaseInFlight()
        await Promise.all([disposePromise, socketEnded])

        expect(raw).to.include('HTTP/1.1 200 OK')
        expect(raw).to.include('completed')
        expect(raw).to.include('HTTP/1.1 503 Service Unavailable')
        expect(raw.toLowerCase()).to.include('connection: close')
      } finally {
        socket.destroy()
      }
    })

    it('should reject WebSocket upgrades arriving during closing with 503 and Connection: close', async () => {
      ;({ ctx, url } = await setup())
      const server = ctx.std.server
      let releaseInFlight!: () => void
      let inFlightStarted!: () => void
      const inFlightGate = new Promise<void>((resolve) => {
        releaseInFlight = resolve
      })
      const startedPromise = new Promise<void>((resolve) => {
        inFlightStarted = resolve
      })

      server.get('/slow', async (_req, res) => {
        inFlightStarted()
        await inFlightGate
        res.text('done')
      })
      server.ws('/ws')
      await sleep()

      const { hostname, port } = new URL(url)
      const socket = net.connect(Number(port), hostname)
      let raw = ''
      const socketClosed = new Promise<void>((resolve) => {
        socket.setEncoding('utf8')
        socket.on('data', (chunk) => (raw += chunk))
        socket.on('close', () => resolve())
      })

      try {
        await new Promise<void>((resolve) => socket.once('connect', resolve))
        socket.write('GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n')
        await startedPromise

        const disposePromise = ctx.fiber.dispose()
        await sleep(20)

        // Pipeline a WebSocket upgrade request on the active keep-alive socket while closing
        socket.write(
          'GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n',
        )
        await sleep(20)

        releaseInFlight()
        await Promise.all([disposePromise, socketClosed])

        expect(raw).to.include('HTTP/1.1 503 Service Unavailable')
        expect(raw.toLowerCase()).to.include('connection: close')
      } finally {
        socket.destroy()
      }
    })

    it('should allow requests during closing when return503OnClosing is false', async () => {
      ;({ ctx, url } = await setup({ return503OnClosing: false }))
      const server = ctx.std.server
      let releaseInFlight!: () => void
      let inFlightStarted!: () => void
      const inFlightGate = new Promise<void>((resolve) => {
        releaseInFlight = resolve
      })
      const startedPromise = new Promise<void>((resolve) => {
        inFlightStarted = resolve
      })

      server.get('/slow', async (_req, res) => {
        inFlightStarted()
        await inFlightGate
        res.text('done')
      })
      await sleep()

      const { hostname, port } = new URL(url)
      const socket = net.connect(Number(port), hostname)
      let raw = ''
      const socketClosed = new Promise<void>((resolve) => {
        socket.setEncoding('utf8')
        socket.on('data', (chunk) => (raw += chunk))
        socket.on('close', () => resolve())
      })

      try {
        await new Promise<void>((resolve) => socket.once('connect', resolve))
        socket.write('GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n')
        await startedPromise

        const disposePromise = ctx.fiber.dispose()
        await sleep(20)

        socket.write('GET /fast HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
        await sleep(20)

        releaseInFlight()
        await Promise.all([disposePromise, socketClosed])

        expect(raw).to.include('done')
        expect(raw.match(/HTTP\/1\.1 200 OK/g)).to.have.length(2)
        expect(raw).not.to.include('503')
      } finally {
        socket.destroy()
      }
    })

    it('should escalate to closeAllConnections when an active request exceeds closeTimeout', async () => {
      ;({ ctx, url } = await setup({ closeTimeout: 100 }))
      let inFlightStarted!: () => void
      const startedPromise = new Promise<void>((resolve) => {
        inFlightStarted = resolve
      })

      ctx.std.server.get('/hang', async () => {
        inFlightStarted()
        await new Promise(() => {})
      })
      await sleep()

      const hangingRequest = fetch(`${url}/hang`).catch(() => 'aborted')
      await startedPromise

      const startedAt = Date.now()
      await ctx.fiber.dispose()
      const elapsed = Date.now() - startedAt

      expect(elapsed).to.be.greaterThanOrEqual(80)
      expect(elapsed).to.be.lessThan(3000)
      expect(await hangingRequest).to.equal('aborted')
    })

    it('should close active connections immediately when forceCloseConnections is true', async () => {
      ;({ ctx, url } = await setup({ forceCloseConnections: true, closeTimeout: 10000 }))
      let inFlightStarted!: () => void
      const startedPromise = new Promise<void>((resolve) => {
        inFlightStarted = resolve
      })

      ctx.std.server.get('/hang', async () => {
        inFlightStarted()
        await new Promise(() => {})
      })
      await sleep()

      const hangingRequest = fetch(`${url}/hang`).catch(() => 'aborted')
      await startedPromise

      const startedAt = Date.now()
      await ctx.fiber.dispose()
      expect(Date.now() - startedAt).to.be.lessThan(2000)
      expect(await hangingRequest).to.equal('aborted')
    })
  })

  describe('WebSocket safeguards', () => {
    it('should expose WebSocket transport defaults in Server.Config schema', () => {
      expect(DEFAULT_MAX_PAYLOAD).to.equal(1048576)
      expect(DEFAULT_HEARTBEAT_INTERVAL).to.equal(30000)
      expect(DEFAULT_HEARTBEAT_TIMEOUT).to.equal(10000)
      const parsed = Server.Config({ host: '127.0.0.1', port: 8080 })
      expect(parsed.maxPayload).to.equal(1048576)
      expect(parsed.heartbeatInterval).to.equal(30000)
      expect(parsed.heartbeatTimeout).to.equal(10000)
    })

    it('should reject WebSocket messages exceeding maxPayload with close code 1009', async () => {
      ;({ ctx, url } = await setup({ maxPayload: 64 }))
      ctx.std.server.ws('/limited', async (_req, accept) => {
        const ws = await accept()
        ws.addEventListener('message', ({ data }) => ws.send(data))
      })
      await sleep()

      const wsUrl = url.replace('http', 'ws') + '/limited'
      const ws = new WebSocket(wsUrl)
      await new Promise<void>((resolve, reject) => {
        ws.on('open', () => resolve())
        ws.on('error', reject)
      })

      const echo = new Promise<string>((resolve) =>
        ws.once('message', (data) => resolve(data.toString())),
      )
      ws.send('a'.repeat(64))
      expect(await echo).to.equal('a'.repeat(64))

      const closed = new Promise<number>((resolve) => ws.once('close', (code) => resolve(code)))
      ws.send('b'.repeat(65))
      expect(await closed).to.equal(1009)
    })

    it('should allow opting out of maxPayload with 0 or Infinity', async () => {
      for (const maxPayload of [0, Infinity]) {
        ;({ ctx, url } = await setup({ maxPayload }))
        ctx.std.server.ws('/unlimited', async (_req, accept) => {
          const ws = await accept()
          ws.addEventListener('message', ({ data }) => {
            ws.send(String(typeof data === 'string' ? data.length : data.byteLength))
          })
        })
        await sleep()

        const ws = new WebSocket(url.replace('http', 'ws') + '/unlimited')
        await new Promise<void>((resolve, reject) => {
          ws.on('open', () => resolve())
          ws.on('error', reject)
        })
        const reply = new Promise<string>((resolve) =>
          ws.once('message', (data) => resolve(data.toString())),
        )
        const large = 'x'.repeat(1024 * 1024 + 128)
        ws.send(large)
        expect(await reply).to.equal(String(large.length))
        ws.close()
        await ctx.fiber.dispose()
        await sleep()
      }
    })

    it('should negotiate subprotocol and custom headers via accept(options)', async () => {
      ;({ ctx, url } = await setup())
      let serverProtocol = ''
      ctx.std.server.ws('/proto', async (_req, accept) => {
        const ws = await accept({
          protocol: 'graphql-ws',
          headers: {
            'x-ws-version': '2',
            connection: 'ignored',
            'sec-websocket-accept': 'ignored',
          },
        })
        serverProtocol = ws.protocol
      })
      await sleep()

      const ws = new WebSocket(url.replace('http', 'ws') + '/proto', ['chat', 'graphql-ws'])
      let upgradeHeaders: http.IncomingHttpHeaders = {}
      ws.on('upgrade', (res) => {
        upgradeHeaders = res.headers
      })
      await new Promise<void>((resolve, reject) => {
        ws.on('open', () => resolve())
        ws.on('error', reject)
      })

      expect(ws.protocol).to.equal('graphql-ws')
      expect(serverProtocol).to.equal('graphql-ws')
      expect(upgradeHeaders['sec-websocket-protocol']).to.equal('graphql-ws')
      expect(upgradeHeaders['x-ws-version']).to.equal('2')
      ws.close()
    })

    it('should support ping(), pong(), terminate(), and pong events on ServerWebSocket', async () => {
      ;({ ctx, url } = await setup({ heartbeatInterval: 0 }))
      const pongs: string[] = []
      let serverWs!: import('../src/websocket.ts').ServerWebSocket
      const route = ctx.std.server.ws('/ctrl', async (_req, accept) => {
        serverWs = await accept()
      })
      await sleep()

      const ws = new WebSocket(url.replace('http', 'ws') + '/ctrl')
      await new Promise<void>((resolve, reject) => {
        ws.on('open', () => resolve())
        ws.on('error', reject)
      })

      const pongReceived = new Promise<void>((resolve) => {
        const onPong = (event: MessageEvent<ArrayBuffer>) => {
          pongs.push(new TextDecoder().decode(event.data))
          serverWs.removeEventListener('pong', onPong)
          resolve()
        }
        serverWs.addEventListener('pong', onPong)
      })
      serverWs.ping('hb-1')
      await pongReceived
      expect(pongs).to.deep.equal(['hb-1'])

      // Listener was removed so subsequent pongs should not append
      const secondPong = new Promise<string>((resolve) => {
        serverWs.addEventListener(
          'pong',
          (event) => {
            resolve(new TextDecoder().decode(event.data))
          },
          { once: true },
        )
      })
      serverWs.ping('hb-2')
      expect(await secondPong).to.equal('hb-2')
      expect(pongs).to.deep.equal(['hb-1'])

      // Server-initiated pong frame reaches client
      const clientPong = new Promise<string>((resolve) => {
        ws.once('pong', (data) => resolve(data.toString()))
      })
      serverWs.pong('ok')
      expect(await clientPong).to.equal('ok')

      // terminate() forcefully closes socket and removes from route.clients
      const closed = new Promise<number>((resolve) => ws.once('close', (code) => resolve(code)))
      serverWs.terminate()
      expect(await closed).to.equal(1006)
      await sleep(20)
      expect(route.clients.size).to.equal(0)
    })

    it('should keep responsive clients open and terminate stalled clients via heartbeat sweep', async () => {
      ;({ ctx, url } = await setup({ heartbeatInterval: 40, heartbeatTimeout: 30 }))
      const route = ctx.std.server.ws('/hb')
      await sleep()

      const wsUrl = url.replace('http', 'ws') + '/hb'
      const healthy = new WebSocket(wsUrl)
      const stalled = new WebSocket(wsUrl, { autoPong: false })

      await Promise.all([
        new Promise<void>((resolve, reject) => {
          healthy.on('open', () => resolve())
          healthy.on('error', reject)
        }),
        new Promise<void>((resolve, reject) => {
          stalled.on('open', () => resolve())
          stalled.on('error', reject)
        }),
      ])
      expect(route.clients.size).to.equal(2)

      const stalledClosed = new Promise<number>((resolve) =>
        stalled.once('close', (code) => resolve(code)),
      )
      expect(await stalledClosed).to.equal(1006)
      await sleep(60)

      expect(healthy.readyState).to.equal(WebSocket.OPEN)
      expect(route.clients.size).to.equal(1)
      healthy.close()
    })

    it('should terminate stalled clients after one missed pong interval when heartbeatTimeout is disabled', async () => {
      ;({ ctx, url } = await setup({ heartbeatInterval: 40, heartbeatTimeout: 0 }))
      const route = ctx.std.server.ws('/hb-interval')
      await sleep()

      const stalled = new WebSocket(url.replace('http', 'ws') + '/hb-interval', {
        autoPong: false,
      })
      await new Promise<void>((resolve, reject) => {
        stalled.on('open', () => resolve())
        stalled.on('error', reject)
      })
      expect(route.clients.size).to.equal(1)

      const stalledClosed = new Promise<number>((resolve) =>
        stalled.once('close', (code) => resolve(code)),
      )
      expect(await stalledClosed).to.equal(1006)
      await sleep(20)
      expect(route.clients.size).to.equal(0)
    })

    it('should close clients with code 1001 on WsRoute disposal', async () => {
      ;({ ctx, url } = await setup())
      const route = ctx.std.server.ws('/dispose-code')
      await sleep()

      const ws = new WebSocket(url.replace('http', 'ws') + '/dispose-code')
      await new Promise<void>((resolve, reject) => {
        ws.on('open', () => resolve())
        ws.on('error', reject)
      })

      const closed = new Promise<number>((resolve) => ws.once('close', (code) => resolve(code)))
      route.dispose()
      expect(await closed).to.equal(1001)
    })

    it('should close with 1008 on post-accept ValidationError and 1011 on unexpected post-accept error', async () => {
      ;({ ctx, url } = await setup())
      ctx.std.server.ws('/val-err', async (_req, accept) => {
        await accept()
        throw new ValidationError([{ message: 'bad ws payload' }])
      })
      ctx.std.server.ws('/int-err', async (_req, accept) => {
        await accept()
        throw new Error('unexpected ws failure')
      })
      await sleep()

      const ws1 = new WebSocket(url.replace('http', 'ws') + '/val-err')
      const code1 = await new Promise<number>((resolve) =>
        ws1.once('close', (code) => resolve(code)),
      )
      expect(code1).to.equal(1008)

      const ws2 = new WebSocket(url.replace('http', 'ws') + '/int-err')
      const code2 = await new Promise<number>((resolve) =>
        ws2.once('close', (code) => resolve(code)),
      )
      expect(code2).to.equal(1011)
    })

    it('should close open WebSocket clients with code 1001 on server shutdown and force terminate after closeTimeout', async () => {
      ;({ ctx, url } = await setup({ closeTimeout: 100 }))
      ctx.std.server.ws('/shutdown')
      await sleep()

      // Normal client receives 1001 Going Away on shutdown
      const ws = new WebSocket(url.replace('http', 'ws') + '/shutdown')
      await new Promise<void>((resolve, reject) => {
        ws.on('open', () => resolve())
        ws.on('error', reject)
      })

      // Raw TCP client that completes the WS handshake but ignores close frames
      const { hostname, port } = new URL(url)
      const rawSocket = net.connect(Number(port), hostname)
      let rawResponse = ''
      await new Promise<void>((resolve, reject) => {
        rawSocket.once('error', reject)
        rawSocket.once('connect', () => {
          rawSocket.write(
            'GET /shutdown HTTP/1.1\r\n' +
              'Host: localhost\r\n' +
              'Upgrade: websocket\r\n' +
              'Connection: Upgrade\r\n' +
              'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n' +
              'Sec-WebSocket-Version: 13\r\n\r\n',
          )
        })
        rawSocket.on('data', (chunk) => {
          rawResponse += chunk.toString('latin1')
          if (rawResponse.includes('\r\n\r\n')) {
            rawSocket.pause()
            resolve()
          }
        })
      })
      expect(rawResponse).to.include('101 Switching Protocols')

      const closed = new Promise<number>((resolve) => ws.once('close', (code) => resolve(code)))
      const startedAt = Date.now()
      await ctx.fiber.dispose()
      const elapsed = Date.now() - startedAt
      rawSocket.destroy()

      expect(await closed).to.equal(1001)
      expect(elapsed).to.be.greaterThanOrEqual(80)
      expect(elapsed).to.be.lessThan(3000)
    })
  })

  describe('hop-by-hop header helpers', () => {
    it('exports the nine RFC 9110 hop-by-hop header names', () => {
      expect([...HOP_BY_HOP_HEADERS]).to.deep.equal([
        'connection',
        'keep-alive',
        'proxy-authenticate',
        'proxy-authorization',
        'proxy-connection',
        'te',
        'trailer',
        'transfer-encoding',
        'upgrade',
      ])
    })

    it('parses mixed-case Connection tokens, skips empty entries, and adds extra headers without mutating HOP_BY_HOP_HEADERS', () => {
      const headers = new Headers({
        connection: 'keep-alive, , X-Custom-One ,  , x-custom-two,',
      })
      const blocked = getBlockedHeaders(headers, ['Content-Length', 'host'])

      expect(blocked.has('connection')).toBe(true)
      expect(blocked.has('x-custom-one')).toBe(true)
      expect(blocked.has('x-custom-two')).toBe(true)
      expect(blocked.has('content-length')).toBe(true)
      expect(blocked.has('host')).toBe(true)
      expect(blocked.has('')).toBe(false)

      blocked.add('x-caller-mutated')
      expect(HOP_BY_HOP_HEADERS.has('content-length')).toBe(false)
      expect(HOP_BY_HOP_HEADERS.has('host')).toBe(false)
      expect(HOP_BY_HOP_HEADERS.has('x-custom-one')).toBe(false)
      expect(HOP_BY_HOP_HEADERS.has('x-caller-mutated')).toBe(false)
      expect(HOP_BY_HOP_HEADERS.size).toBe(9)
    })

    it('strips CR and LF characters from Connection header tokens', () => {
      const stubHeaders = {
        get(name: string) {
          return name.toLowerCase() === 'connection'
            ? 'keep-alive\r\n, \r\n , \rX-Injected\n, X-Split\r\nHeader'
            : null
        },
      } as Headers
      const blocked = getBlockedHeaders(stubHeaders)

      expect(blocked.has('x-injected')).toBe(true)
      expect(blocked.has('x-splitheader')).toBe(true)
      expect(blocked.has('')).toBe(false)
    })
  })

  describe('request ID propagation, latency logging, and error request context', () => {
    const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

    it('should expose default requestIdHeader in Server.Config schema and default Request.id to UUID', () => {
      const parsed = Server.Config({ host: '127.0.0.1', port: 8080 })
      expect(parsed.requestIdHeader).toBe(DEFAULT_REQUEST_ID_HEADER)
      expect(parsed.requestIdHeader).toBe('x-request-id')

      const reqDefault = new Request({ url: '/a', method: 'GET' })
      expect(reqDefault.id).toMatch(UUID_RE)

      const reqCustom = new Request({ url: '/b', method: 'GET', id: 'req-custom-1' })
      expect(reqCustom.id).toBe('req-custom-1')

      const reqBlank = new Request({ url: '/c', method: 'GET', id: '' })
      expect(reqBlank.id).toMatch(UUID_RE)
    })

    it('should generate a UUID by default, echo x-request-id, and preserve req.id on matched parameterized routes', async () => {
      ;({ ctx, url } = await setup())
      let seenId = ''
      ctx.std.server.get('/items/:itemId', async (req, res) => {
        seenId = req.id
        res.json({ id: req.id, itemId: req.params.itemId })
      })
      await sleep()

      const res = await fetch(`${url}/items/42`)
      expect(res.status).toBe(200)
      const headerId = res.headers.get('x-request-id')
      expect(headerId).toMatch(UUID_RE)
      expect(seenId).toBe(headerId)
      expect(await res.json()).toEqual({ id: headerId, itemId: '42' })
    })

    it('should propagate incoming X-Request-Id and fall back to generated ID for blank or whitespace-only values', async () => {
      ;({ ctx, url } = await setup())
      ctx.std.server.get('/echo-id', async (req, res) => {
        res.text(req.id)
      })
      await sleep()

      const propagated = await fetch(`${url}/echo-id`, {
        headers: { 'X-Request-Id': '  upstream-trace-123  ' },
      })
      expect(propagated.status).toBe(200)
      expect(propagated.headers.get('x-request-id')).toBe('upstream-trace-123')
      expect(await propagated.text()).toBe('upstream-trace-123')

      const blankRes = await fetch(`${url}/echo-id`, {
        headers: { 'X-Request-Id': '   ' },
      })
      expect(blankRes.status).toBe(200)
      const generatedId = blankRes.headers.get('x-request-id')
      expect(generatedId).toMatch(UUID_RE)
      expect(await blankRes.text()).toBe(generatedId)
    })

    it('should support custom requestIdHeader and genReqId options', async () => {
      let counter = 0
      const observedMethods: string[] = []
      const observedPaths: string[] = []
      ;({ ctx, url } = await setup({
        requestIdHeader: 'x-correlation-id',
        genReqId: (req) => {
          counter += 1
          observedMethods.push(req.method)
          observedPaths.push(req.path)
          return `gen-${counter}-${req.method.toLowerCase()}`
        },
      }))
      ctx.std.server.get('/custom', async (req, res) => {
        res.text(req.id)
      })
      await sleep()

      // Custom incoming header is read and echoed as x-request-id without calling genReqId
      const fromHeader = await fetch(`${url}/custom`, {
        headers: { 'x-correlation-id': 'corr-99' },
      })
      expect(fromHeader.headers.get('x-request-id')).toBe('corr-99')
      expect(await fromHeader.text()).toBe('corr-99')
      expect(counter).toBe(0)

      // Standard x-request-id is ignored when requestIdHeader is customized; genReqId is used instead
      const fromGen = await fetch(`${url}/custom`, {
        headers: { 'x-request-id': 'ignored-default' },
      })
      expect(fromGen.headers.get('x-request-id')).toBe('gen-1-get')
      expect(await fromGen.text()).toBe('gen-1-get')
      expect(observedMethods).toEqual(['GET'])
      expect(observedPaths).toEqual(['/custom'])

      // Blank custom header falls back to genReqId
      const fromBlank = await fetch(`${url}/custom`, {
        headers: { 'x-correlation-id': '   ' },
      })
      expect(fromBlank.headers.get('x-request-id')).toBe('gen-2-get')
      expect(await fromBlank.text()).toBe('gen-2-get')
    })

    it('should ignore incoming X-Request-Id when requestIdHeader is false', async () => {
      ;({ ctx, url } = await setup({ requestIdHeader: false }))
      ctx.std.server.get('/disabled', async (req, res) => {
        res.text(req.id)
      })
      await sleep()

      const res = await fetch(`${url}/disabled`, {
        headers: { 'X-Request-Id': 'untrusted-client-id' },
      })
      expect(res.status).toBe(200)
      const echoed = res.headers.get('x-request-id')
      expect(echoed).toMatch(UUID_RE)
      expect(echoed).not.toBe('untrusted-client-id')
      expect(await res.text()).toBe(echoed)
    })

    it('should preserve custom x-request-id set by a route handler', async () => {
      ;({ ctx, url } = await setup())
      ctx.std.server.get('/handler-override', async (_req, res) => {
        res.headers.set('x-request-id', 'handler-custom-id')
        res.text('ok')
      })
      ctx.std.server.get('/response-override', async () => {
        return new globalThis.Response('ok', {
          headers: { 'x-request-id': 'response-custom-id' },
        })
      })
      await sleep()

      const res1 = await fetch(`${url}/handler-override`, {
        headers: { 'x-request-id': 'incoming-1' },
      })
      expect(res1.status).toBe(200)
      expect(res1.headers.get('x-request-id')).toBe('handler-custom-id')

      const res2 = await fetch(`${url}/response-override`, {
        headers: { 'x-request-id': 'incoming-2' },
      })
      expect(res2.status).toBe(200)
      expect(res2.headers.get('x-request-id')).toBe('response-custom-id')
    })

    it('should echo x-request-id on early 400 malformed path and 503 closing responses', async () => {
      ;({ ctx, url } = await setup())
      const { hostname, port } = new URL(url)

      // 400 malformed path
      const badPath = await new Promise<{ status: number; requestId?: string | string[] }>(
        (resolve, reject) => {
          const req = http.request(
            {
              hostname,
              port,
              path: '/%E0%A4%A',
              headers: { 'x-request-id': 'bad-path-req-1' },
            },
            (res) => {
              res.resume()
              res.on('end', () =>
                resolve({ status: res.statusCode!, requestId: res.headers['x-request-id'] }),
              )
            },
          )
          req.on('error', reject)
          req.end()
        },
      )
      expect(badPath.status).toBe(400)
      expect(badPath.requestId).toBe('bad-path-req-1')

      // 503 during closing
      let releaseInFlight!: () => void
      let inFlightStarted!: () => void
      const inFlightGate = new Promise<void>((resolve) => {
        releaseInFlight = resolve
      })
      const startedPromise = new Promise<void>((resolve) => {
        inFlightStarted = resolve
      })

      ctx.std.server.get('/hold', async (_req, res) => {
        inFlightStarted()
        await inFlightGate
        res.text('done')
      })
      await sleep()

      const socket = net.connect(Number(port), hostname)
      let raw = ''
      const socketEnded = new Promise<void>((resolve, reject) => {
        socket.setEncoding('utf8')
        socket.on('data', (chunk) => {
          raw += chunk
        })
        socket.on('end', resolve)
        socket.on('error', reject)
      })

      try {
        await new Promise<void>((resolve) => socket.once('connect', resolve))
        socket.write(
          'GET /hold HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nX-Request-Id: inflight-1\r\n\r\n',
        )
        await startedPromise

        const disposePromise = ctx.fiber.dispose()
        await sleep(20)

        socket.write(
          'GET /after-close HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nX-Request-Id: closing-503-id\r\n\r\n',
        )
        await sleep(20)
        releaseInFlight()

        await Promise.all([disposePromise, socketEnded])
      } finally {
        socket.destroy()
      }

      expect(raw).toContain('HTTP/1.1 200')
      expect(raw.toLowerCase()).toContain('x-request-id: inflight-1')
      expect(raw).toContain('503 Service Unavailable')
      expect(raw.toLowerCase()).toContain('x-request-id: closing-503-id')
    })

    it('should log req.id on server:request, req.id and numeric responseTimeMs on server:response, and request context on 5xx/uncaught errors', async () => {
      ;({ ctx, url } = await setup())
      const debugLogs: { name: string; args: unknown[] }[] = []
      const errorLogs: unknown[][] = []

      const makeLogger = (name: string) => ({
        debug: (...args: unknown[]) => {
          debugLogs.push({ name, args })
        },
        info: () => {},
        warn: () => {},
        error: (...args: unknown[]) => {
          errorLogs.push(args)
        },
      })
      const fakeLogger = Object.assign((name: string) => makeLogger(name), makeLogger('server'))
      ctx.provide('std:logger', fakeLogger as any)

      ctx.std.server.get('/ok', async (_req, res) => {
        await sleep(5)
        res.text('hello')
      })
      ctx.std.server.get('/client-400', async () => {
        throw new HttpError(400, 'Bad input')
      })
      ctx.std.server.get('/validation-422', async () => {
        throw new ValidationError([{ message: 'invalid field' }])
      })
      ctx.std.server.get('/server-503', async () => {
        throw new HttpError(503, 'Downstream unavailable')
      })
      ctx.std.server.post('/uncaught', async () => {
        throw new Error('boom')
      })
      await sleep()

      // Normal request -> server:request and server:response logs
      const okRes = await fetch(`${url}/ok?foo=1`, {
        headers: { 'x-request-id': 'log-req-1' },
      })
      expect(okRes.status).toBe(200)
      expect(okRes.headers.get('x-request-id')).toBe('log-req-1')
      await sleep(10)

      const reqLog = debugLogs.find((entry) => entry.name === 'server:request')
      expect(reqLog).toBeDefined()
      expect(reqLog!.args).toContain('log-req-1')
      expect(reqLog!.args).toContain('GET')
      expect(reqLog!.args).toContain('/ok?foo=1')

      const resLog = debugLogs.find((entry) => entry.name === 'server:response')
      expect(resLog).toBeDefined()
      expect(resLog!.args).toContain('log-req-1')
      expect(resLog!.args).toContain(200)
      const responseTimeMs = resLog!.args.at(-1)
      expect(typeof responseTimeMs).toBe('number')
      expect(Number.isFinite(responseTimeMs as number)).toBe(true)
      expect(responseTimeMs as number).toBeGreaterThanOrEqual(0)

      // 4xx HttpError and ValidationError must not log at error level, but still echo x-request-id
      const res400 = await fetch(`${url}/client-400`, {
        headers: { 'x-request-id': 'err-400-id' },
      })
      expect(res400.status).toBe(400)
      expect(res400.headers.get('x-request-id')).toBe('err-400-id')

      const res422 = await fetch(`${url}/validation-422`, {
        headers: { 'x-request-id': 'err-422-id' },
      })
      expect(res422.status).toBe(422)
      expect(res422.headers.get('x-request-id')).toBe('err-422-id')
      expect(errorLogs).toHaveLength(0)

      // 5xx HttpError logs error with req.id, req.method, req.path
      const res503 = await fetch(`${url}/server-503?debug=true`, {
        headers: { 'x-request-id': 'err-503-id' },
      })
      expect(res503.status).toBe(503)
      expect(res503.headers.get('x-request-id')).toBe('err-503-id')
      expect(errorLogs).toHaveLength(1)
      expect(HttpError.is(errorLogs[0][0])).toBe(true)
      expect(errorLogs[0][1]).toEqual({
        reqId: 'err-503-id',
        method: 'GET',
        path: '/server-503',
      })

      // Uncaught Error logs error with req.id, req.method, req.path
      const res500 = await fetch(`${url}/uncaught?a=1`, {
        method: 'POST',
        headers: { 'x-request-id': 'err-500-id' },
      })
      expect(res500.status).toBe(500)
      expect(res500.headers.get('x-request-id')).toBe('err-500-id')
      expect(errorLogs).toHaveLength(2)
      expect(errorLogs[1][0]).toBeInstanceOf(Error)
      expect(errorLogs[1][1]).toEqual({
        reqId: 'err-500-id',
        method: 'POST',
        path: '/uncaught',
      })
    })
  })

  describe('lazy request body and direct buffered response fast paths', () => {
    it('should never call Readable.toWeb for GET, HEAD, OPTIONS, 404, or POST body reader requests, and lazily convert only on req.body access', async () => {
      ;({ ctx, url } = await setup())
      ctx.std.server.get('/text', async (_req, res) => {
        res.text('hello')
      })
      ctx.std.server.head('/text', async (_req, res) => {
        res.status = 200
      })
      ctx.std.server.post('/json', async (req, res) => {
        res.json(await req.json())
      })
      ctx.std.server.post('/stream-body', async (req, res) => {
        const reader = req.body!.getReader()
        const chunks: Uint8Array[] = []
        while (true) {
          const { done, value } = await reader.read()
          if (done) break
          chunks.push(value)
        }
        res.text(Buffer.concat(chunks).toString('utf8'))
      })
      await sleep()

      const toWebSpy = vi.spyOn(Readable, 'toWeb')
      try {
        const getRes = await fetch(`${url}/text`)
        expect(getRes.status).toBe(200)
        expect(await getRes.text()).toBe('hello')

        const headRes = await fetch(`${url}/text`, { method: 'HEAD' })
        expect(headRes.status).toBe(200)

        const optRes = await fetch(`${url}/text`, { method: 'OPTIONS' })
        expect(optRes.status).toBe(204)

        const notFoundRes = await fetch(`${url}/does-not-exist`)
        expect(notFoundRes.status).toBe(404)

        const postRes = await fetch(`${url}/json`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ fast: true }),
        })
        expect(postRes.status).toBe(200)
        expect(await postRes.json()).toEqual({ fast: true })

        expect(toWebSpy).not.toHaveBeenCalled()

        const streamRes = await fetch(`${url}/stream-body`, {
          method: 'POST',
          body: 'streamed payload',
        })
        expect(streamRes.status).toBe(200)
        expect(await streamRes.text()).toBe('streamed payload')
        expect(toWebSpy).toHaveBeenCalledTimes(1)
      } finally {
        toWebSpy.mockRestore()
      }
    })

    it('should defer URLSearchParams and globalThis.Response creation in Request constructor and cache lazy query', async () => {
      const OrigURLSearchParams = globalThis.URLSearchParams
      const OrigResponse = globalThis.Response
      let urlSearchParamsCalls = 0
      let responseCalls = 0

      const TrackedURLSearchParams = function (
        this: URLSearchParams,
        init?: ConstructorParameters<typeof URLSearchParams>[0],
      ) {
        urlSearchParamsCalls += 1
        return new OrigURLSearchParams(init)
      } as unknown as typeof URLSearchParams
      TrackedURLSearchParams.prototype = OrigURLSearchParams.prototype

      const TrackedResponse = function (
        this: globalThis.Response,
        body?: BodyInit | null,
        init?: ResponseInit,
      ) {
        responseCalls += 1
        return new OrigResponse(body, init)
      } as unknown as typeof globalThis.Response
      TrackedResponse.prototype = OrigResponse.prototype

      vi.stubGlobal('URLSearchParams', TrackedURLSearchParams)
      vi.stubGlobal('Response', TrackedResponse)
      try {
        const noQuery = new Request({ url: '/items', method: 'GET' })
        const withQuery = new Request({
          url: '/items?a=1&b=2',
          method: 'POST',
          body: 'hello',
          bodyLimit: 64,
        })
        const doubleQuestion = new Request({ url: '/items??a=1', method: 'GET' })

        expect(noQuery.path).toBe('/items')
        expect(withQuery.path).toBe('/items')
        expect(urlSearchParamsCalls).toBe(0)
        expect(responseCalls).toBe(0)

        const q1 = withQuery.query
        const q2 = withQuery.query
        expect(q1).toBe(q2)
        expect(q1.get('a')).toBe('1')
        expect(q1.get('b')).toBe('2')
        expect(urlSearchParamsCalls).toBe(1)

        // Matched prototype clone shares cached query and bodyUsed with root Request
        const matched = Object.assign(Object.create(withQuery), { params: { id: '1' } }) as Request
        expect(matched.query).toBe(q1)
        expect(urlSearchParamsCalls).toBe(1)
        expect(await matched.text()).toBe('hello')
        expect(withQuery.bodyUsed).toBe(true)
        expect(matched.bodyUsed).toBe(true)
        expect(responseCalls).toBe(0)

        // Preserve leading ?? semantics
        expect(doubleQuestion.query.get('?a')).toBe('1')
      } finally {
        vi.unstubAllGlobals()
      }
    })

    it('should set default content-type in Response._write without allocating globalThis.Response', () => {
      const OrigResponse = globalThis.Response
      let responseCalls = 0
      const TrackedResponse = function (
        this: globalThis.Response,
        body?: BodyInit | null,
        init?: ResponseInit,
      ) {
        responseCalls += 1
        return new OrigResponse(body, init)
      } as unknown as typeof globalThis.Response
      TrackedResponse.prototype = OrigResponse.prototype

      vi.stubGlobal('Response', TrackedResponse)
      try {
        const rText = new CordisResponse()
        rText.text('hello')
        expect(rText.headers.get('content-type')).toBe('text/plain;charset=UTF-8')

        const rJson = new CordisResponse()
        rJson.json({ a: 1 })
        expect(rJson.headers.get('content-type')).toBe('application/json')

        const rBlobTyped = new CordisResponse()
        rBlobTyped.blob(new Blob(['a,b'], { type: 'text/csv' }))
        expect(rBlobTyped.headers.get('content-type')).toBe('text/csv')

        const rBlobUntyped = new CordisResponse()
        rBlobUntyped.blob(new Blob(['raw']))
        expect(rBlobUntyped.headers.get('content-type')).toBe(null)

        const rBytes = new CordisResponse()
        rBytes.bytes(new Uint8Array([1, 2, 3]))
        expect(rBytes.headers.get('content-type')).toBe(null)

        const rCustom = new CordisResponse()
        rCustom.headers.set('content-type', 'text/html')
        rCustom.text('<p>hi</p>')
        expect(rCustom.headers.get('content-type')).toBe('text/html')

        expect(responseCalls).toBe(0)
      } finally {
        vi.unstubAllGlobals()
      }
    })

    it('should flush buffered responses directly via raw.end without Readable.fromWeb or globalThis.Response, and stream ReadableStream directly', async () => {
      ;({ ctx, url } = await setup())
      ctx.std.server.get('/str', async (_req, res) => {
        res.text('plain text')
      })
      ctx.std.server.get('/u8', async (_req, res) => {
        res.bytes(new Uint8Array([65, 66, 67]))
      })
      ctx.std.server.get('/ab', async (_req, res) => {
        res.arrayBuffer(new Uint8Array([68, 69, 70]).buffer)
      })
      ctx.std.server.get('/view', async (_req, res) => {
        const view = new Int16Array([0x3132])
        res.arrayBuffer(view)
      })
      ctx.std.server.get('/usp', async (_req, res) => {
        res.body = new URLSearchParams({ k: 'v' })
      })
      ctx.std.server.get('/empty', async (_req, res) => {
        res.status = 204
      })
      ctx.std.server.get('/stream', async (_req, res) => {
        res.body = new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('chunk-1-'))
            controller.enqueue(new TextEncoder().encode('chunk-2'))
            controller.close()
          },
        })
      })
      await sleep()

      const fromWebSpy = vi.spyOn(Readable, 'fromWeb')
      try {
        expect(await (await fetch(`${url}/str`)).text()).toBe('plain text')
        expect(await (await fetch(`${url}/u8`)).text()).toBe('ABC')
        expect(await (await fetch(`${url}/ab`)).text()).toBe('DEF')
        expect((await (await fetch(`${url}/view`)).arrayBuffer()).byteLength).toBe(2)
        expect(await (await fetch(`${url}/usp`)).text()).toBe('k=v')
        expect((await fetch(`${url}/empty`)).status).toBe(204)

        expect(fromWebSpy).not.toHaveBeenCalled()

        const streamRes = await fetch(`${url}/stream`)
        expect(streamRes.status).toBe(200)
        expect(await streamRes.text()).toBe('chunk-1-chunk-2')
        expect(fromWebSpy).toHaveBeenCalledTimes(1)
      } finally {
        fromWebSpy.mockRestore()
      }
    })

    it('should read bodyLimit-protected ReadableStream in a single pass without double-wrapping', async () => {
      const OrigResponse = globalThis.Response
      const OrigReadableStream = globalThis.ReadableStream
      let responseCalls = 0
      let streamCalls = 0

      const sourceStream = new OrigReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('single-'))
          controller.enqueue(new TextEncoder().encode('pass'))
          controller.close()
        },
      })

      const TrackedResponse = function (
        this: globalThis.Response,
        body?: BodyInit | null,
        init?: ResponseInit,
      ) {
        responseCalls += 1
        return new OrigResponse(body, init)
      } as unknown as typeof globalThis.Response
      TrackedResponse.prototype = OrigResponse.prototype

      const TrackedReadableStream = function (
        this: ReadableStream,
        underlyingSource?: UnderlyingSource,
        strategy?: QueuingStrategy,
      ) {
        streamCalls += 1
        return new OrigReadableStream(underlyingSource, strategy)
      } as unknown as typeof globalThis.ReadableStream
      TrackedReadableStream.prototype = OrigReadableStream.prototype

      vi.stubGlobal('Response', TrackedResponse)
      vi.stubGlobal('ReadableStream', TrackedReadableStream)
      try {
        const req = new Request({
          url: '/single-pass',
          method: 'POST',
          body: sourceStream,
          bodyLimit: 64,
        })
        expect(await req.text()).toBe('single-pass')
        expect(req.bodyUsed).toBe(true)
        expect(responseCalls).toBe(0)
        expect(streamCalls).toBe(0)

        await expect(req.text()).rejects.toThrow(TypeError)
      } finally {
        vi.unstubAllGlobals()
      }
    })

    it('should escape and normalize special characters in FormData without regexes', async () => {
      ;({ ctx, url } = await setup())
      ctx.std.server.get('/form-special', async (_req, res) => {
        const data = new FormData()
        data.append('field"quote\nline', 'a\nb\rc\r\nd')
        res.formData(data)
      })
      await sleep()

      const res = await fetch(`${url}/form-special`)
      expect(res.status).toBe(200)
      const parsed = await res.formData()
      expect(parsed.get('field"quote\r\nline')).toBe('a\r\nb\r\nc\r\nd')
    })
  })

  describe('indexed route dispatch', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should run server/route-check at most once per matching route on 404, 405, and OPTIONS', async () => {
      const counts = new Map<object, number>()
      ctx.on('server/route-check', (_req, route) => {
        counts.set(route, (counts.get(route) ?? 0) + 1)
      })

      const rGet = ctx.std.server.get('/items/:id', async (_req, res) => {
        res.body = 'get'
      })
      const rPost = ctx.std.server.post('/items/:id', async (_req, res) => {
        res.body = 'post'
      })
      const rOther = ctx.std.server.get('/other', async (_req, res) => {
        res.body = 'other'
      })
      await sleep()

      // 404 miss: zero route-check calls
      const res404 = await fetch(`${url}/missing`)
      expect(res404.status).toBe(404)
      expect(counts.size).toBe(0)

      // 405 wrong method: each path-matching route checked at most once, unrelated routes 0
      const res405 = await fetch(`${url}/items/42`, { method: 'DELETE' })
      expect(res405.status).toBe(405)
      expect(res405.headers.get('allow')).toBe('GET, POST')
      expect(counts.get(rGet)).toBe(1)
      expect(counts.get(rPost)).toBe(1)
      expect(counts.get(rOther)).toBeUndefined()

      counts.clear()

      // OPTIONS preflight: each path-matching route checked at most once
      const resOpt = await fetch(`${url}/items/42`, { method: 'OPTIONS' })
      expect(resOpt.status).toBe(204)
      expect(resOpt.headers.get('allow')).toBe('GET, POST')
      expect(counts.get(rGet)).toBe(1)
      expect(counts.get(rPost)).toBe(1)
      expect(counts.get(rOther)).toBeUndefined()
    })

    it('should preserve registration-order precedence across static, param, wildcard, all, and RegExp routes with next() fallthrough', async () => {
      const order: string[] = []

      ctx.std.server.get('{/*path}', async (req, _res, next) => {
        order.push(`wildcard:${req.params.path}`)
        return next()
      })
      ctx.std.server.get('/mix/item', async (_req, _res, next) => {
        order.push('static')
        return next()
      })
      ctx.std.server.get('/mix/:name', async (req, _res, next) => {
        order.push(`param:${req.params.name}`)
        return next()
      })
      ctx.std.server.get(/^\/mix\/(item)$/, async (req, _res, next) => {
        order.push(`regexp:${req.params[1]}`)
        return next()
      })
      ctx.std.server.all('/mix/item', async (_req, res) => {
        order.push('all')
        res.body = order.join('>')
      })
      await sleep()

      const res = await fetch(`${url}/mix/item`)
      expect(res.status).toBe(200)
      expect(await res.text()).toBe('wildcard:mix/item>static>param:item>regexp:item>all')
    })

    it('should handle dynamic route disposal during a request and on subsequent requests', async () => {
      const hits: string[] = []
      const first = ctx.std.server.get('/dynamic', async (_req, _res, next) => {
        hits.push('first')
        first.dispose()
        return next()
      })
      const second = ctx.std.server.get('/dynamic', async (_req, res) => {
        hits.push('second')
        res.body = 'from-second'
      })
      await sleep()

      const res1 = await fetch(`${url}/dynamic`)
      expect(res1.status).toBe(200)
      expect(await res1.text()).toBe('from-second')
      expect(hits).toEqual(['first', 'second'])

      // First route was disposed; second request goes directly to second
      hits.length = 0
      const res2 = await fetch(`${url}/dynamic`)
      expect(res2.status).toBe(200)
      expect(await res2.text()).toBe('from-second')
      expect(hits).toEqual(['second'])

      // Disposing a route that falls through unclaimed should not leave it in Allow header
      second.dispose()
      const selfDisposing = ctx.std.server.get('/vanish', async (_req, _res, next) => {
        selfDisposing.dispose()
        return next()
      })
      await sleep()

      const res3 = await fetch(`${url}/vanish`)
      expect(res3.status).toBe(404)
    })

    it('should reuse the same matched request wrapper across route-check, route-request, and callback', async () => {
      let checkReq: Request | undefined
      let middlewareReq: Request | undefined
      let handlerReq: Request | undefined

      ctx.on('server/route-check', (req) => {
        checkReq = req
        ;(req as any)._sharedTag = 'single-wrapper'
      })
      ctx.on('server/route-request', async (req, _res, _route, next) => {
        middlewareReq = req
        return next()
      })
      ctx.std.server.post('/wrap/:id', async (req, res) => {
        handlerReq = req
        const text = await req.text()
        res.body = `${req.params.id}:${req.query.get('k')}:${text}`
      })
      await sleep()

      const res = await fetch(`${url}/wrap/99?k=v`, {
        method: 'POST',
        body: 'payload',
      })
      expect(res.status).toBe(200)
      expect(await res.text()).toBe('99:v:payload')
      expect(checkReq).toBeDefined()
      expect(middlewareReq).toBe(checkReq)
      expect((handlerReq as any)._sharedTag).toBe('single-wrapper')
      expect((handlerReq as any).params).toBe((checkReq as any).params)
      expect(checkReq!.bodyUsed).toBe(true)
    })

    it('should preserve case-insensitive matching, trailing slash rules, and case-sensitive prefixes', async () => {
      const scoped = ctx.intercept('std:server', { path: '/CasePrefix' })
      scoped.std.server.get('/Users/:id', async (req, res) => {
        res.body = req.params.id
      })
      ctx.std.server.get('/strict/', async (_req, res) => {
        res.body = 'strict'
      })
      await sleep()

      const ok1 = await fetch(`${url}/CasePrefix/users/AbC`)
      expect(ok1.status).toBe(200)
      expect(await ok1.text()).toBe('AbC')

      const okTrailing = await fetch(`${url}/CasePrefix/USERS/AbC/`)
      expect(okTrailing.status).toBe(200)
      expect(await okTrailing.text()).toBe('AbC')

      const doubleSlash = await fetch(`${url}/CasePrefix/users/AbC//`)
      expect(doubleSlash.status).toBe(404)

      const wrongPrefixCase = await fetch(`${url}/caseprefix/users/AbC`)
      expect(wrongPrefixCase.status).toBe(404)

      const missingSlash = await fetch(`${url}/strict`)
      expect(missingSlash.status).toBe(404)

      const withSlash = await fetch(`${url}/strict/`)
      expect(withSlash.status).toBe(200)
      expect(await withSlash.text()).toBe('strict')
    })

    it('should preserve WebSocket registration-order precedence across static, param, wildcard, and RegExp routes', async () => {
      const wsUrl = url.replace(/^http/, 'ws')
      ctx.std.server.ws('/ws/:name', async (req, accept) => {
        const ws = await accept()
        ws.send(`param:${req.params.name}`)
        ws.close()
      })
      ctx.std.server.ws('/ws/special', async (_req, accept) => {
        const ws = await accept()
        ws.send('static')
        ws.close()
      })
      await sleep()

      const msg = await new Promise<string>((resolve, reject) => {
        const client = new WebSocket(`${wsUrl}/ws/special`)
        client.on('message', (data) => resolve(data.toString()))
        client.on('error', reject)
      })
      // Parameterized route was registered first, so it must win over later static route
      expect(msg).toBe('param:special')
    })
  })
})

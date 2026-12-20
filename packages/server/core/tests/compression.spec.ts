import { Context } from 'cordis'
import * as http from 'node:http'
import * as zlib from 'node:zlib'
import { afterEach, describe, expect, it } from 'vitest'
import {
  appendVary,
  hasNoTransform,
  isCompressibleContentType,
  weakenEtag,
} from '../src/compression.ts'
import Server, { Request } from '../src/index.ts'

function sleep(ms = 0) {
  return new Promise<void>((resolve) => setTimeout(resolve, ms))
}

interface RawResponse {
  status: number
  headers: http.IncomingHttpHeaders
  body: Buffer
}

function rawRequest(
  baseUrl: string,
  path: string,
  options: { method?: string; headers?: http.OutgoingHttpHeaders } = {},
): Promise<RawResponse> {
  const { hostname, port } = new URL(baseUrl)
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname,
        port,
        path,
        method: options.method ?? 'GET',
        headers: options.headers,
      },
      (res) => {
        const chunks: Buffer[] = []
        res.on('data', (chunk: Buffer) => chunks.push(chunk))
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks),
          })
        })
      },
    )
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

function makeRequest(acceptEncoding?: string) {
  const headers = new Headers()
  if (acceptEncoding !== undefined) {
    headers.set('accept-encoding', acceptEncoding)
  }
  return new Request({ url: '/', method: 'GET', headers })
}

describe('@cordisjs/server compression', () => {
  let ctx: Context | undefined
  let url: string

  afterEach(async () => {
    await ctx?.fiber.dispose()
    ctx = undefined
    await sleep()
  })

  describe('Accept-Encoding negotiation', () => {
    it('returns identity only when Accept-Encoding is absent or empty', () => {
      const missing = makeRequest()
      expect(missing.acceptsEncodings()).toEqual(['identity'])
      expect(missing.acceptsEncodings('br', 'gzip')).toBe(false)
      expect(missing.acceptsEncodings(['br', 'gzip', 'identity'])).toBe('identity')

      const empty = makeRequest('   ')
      expect(empty.acceptsEncodings()).toEqual(['identity'])
      expect(empty.acceptsEncodings('br', 'gzip')).toBe(false)
      expect(empty.acceptsEncodings('gzip', 'identity')).toBe('identity')
    })

    it('breaks equal-quality ties using server preference order', () => {
      const req = makeRequest('gzip, deflate, br')
      expect(req.acceptsEncodings('br', 'gzip', 'deflate')).toBe('br')
      expect(req.acceptsEncodings('gzip', 'br', 'deflate')).toBe('gzip')
      expect(req.acceptsEncodings(['deflate', 'gzip'])).toBe('deflate')
    })

    it('respects RFC 9110 quality values over server preference order', () => {
      const req = makeRequest('br;q=0.5, gzip;q=0.9, deflate;q=0.8')
      expect(req.acceptsEncodings('br', 'gzip', 'deflate')).toBe('gzip')
      expect(req.acceptsEncodings('br', 'deflate')).toBe('deflate')
      expect(req.acceptsEncodings()).toEqual(['gzip', 'deflate', 'br', 'identity'])
    })

    it('excludes encodings with q=0 and q=0.000', () => {
      const req = makeRequest('br;q=0, gzip;q=0.000, deflate;q=0.5')
      expect(req.acceptsEncodings('br', 'gzip')).toBe(false)
      expect(req.acceptsEncodings('br', 'gzip', 'deflate')).toBe('deflate')
      expect(req.acceptsEncodings('br', 'gzip', 'identity')).toBe('identity')
    })

    it('supports * wildcard and explicit q=0 override', () => {
      const wildcard = makeRequest('*, br;q=0')
      expect(wildcard.acceptsEncodings('br', 'gzip', 'deflate')).toBe('gzip')

      const rejectAll = makeRequest('*;q=0')
      expect(rejectAll.acceptsEncodings('br', 'gzip', 'identity')).toBe(false)
      expect(rejectAll.acceptsEncodings()).toEqual([])

      const explicitOverWildcard = makeRequest('*;q=0.5, gzip;q=0.5')
      expect(explicitOverWildcard.acceptsEncodings('br', 'gzip')).toBe('gzip')
    })

    it('treats x-gzip as an alias for gzip and ignores malformed qvalues', () => {
      const xgzip = makeRequest('x-gzip')
      expect(xgzip.acceptsEncodings('br', 'gzip')).toBe('gzip')

      const malformed = makeRequest('br;q=1.5, deflate;q=abc, gzip;q=0.75')
      expect(malformed.acceptsEncodings('br', 'gzip', 'deflate')).toBe('gzip')
    })

    it('handles explicit identity;q=0 exclusion', () => {
      const req = makeRequest('br;q=0.8, identity;q=0')
      expect(req.acceptsEncodings()).toEqual(['br'])
      expect(req.acceptsEncodings('identity')).toBe(false)
    })
  })

  describe('compression helpers', () => {
    it('detects Cache-Control no-transform without false positives', () => {
      expect(hasNoTransform(null)).toBe(false)
      expect(hasNoTransform('public, max-age=60')).toBe(false)
      expect(hasNoTransform('public, x-no-transform')).toBe(false)
      expect(hasNoTransform('no-transform')).toBe(true)
      expect(hasNoTransform('public, NO-TRANSFORM, max-age=60')).toBe(true)
    })

    it('weakens strong ETags and preserves weak ETags', () => {
      expect(weakenEtag('"abc123"')).toBe('W/"abc123"')
      expect(weakenEtag('W/"abc123"')).toBe('W/"abc123"')
      expect(weakenEtag('  "spaced"  ')).toBe('W/"spaced"')
    })

    it('merges Vary without duplicating tokens or mutating wildcard', () => {
      const h1 = new Headers()
      appendVary(h1, 'Accept-Encoding')
      expect(h1.get('vary')).toBe('Accept-Encoding')
      appendVary(h1, 'Accept-Encoding')
      expect(h1.get('vary')).toBe('Accept-Encoding')

      const h2 = new Headers({ vary: 'Origin, accept-encoding' })
      appendVary(h2, 'Accept-Encoding')
      expect(h2.get('vary')).toBe('Origin, accept-encoding')

      const h3 = new Headers({ vary: 'Origin' })
      appendVary(h3, 'Accept-Encoding')
      expect(h3.get('vary')).toBe('Origin, Accept-Encoding')

      const h4 = new Headers({ vary: '*' })
      appendVary(h4, 'Accept-Encoding')
      expect(h4.get('vary')).toBe('*')
    })

    it('classifies compressible vs incompressible MIME types', () => {
      expect(isCompressibleContentType('application/json; charset=utf-8')).toBe(true)
      expect(isCompressibleContentType('text/html')).toBe(true)
      expect(isCompressibleContentType('image/svg+xml')).toBe(true)
      expect(isCompressibleContentType('application/ld+json')).toBe(true)
      expect(isCompressibleContentType('application/octet-stream')).toBe(false)
      expect(isCompressibleContentType('image/png')).toBe(false)
      expect(isCompressibleContentType('video/mp4')).toBe(false)
      expect(isCompressibleContentType('text/event-stream')).toBe(false)
      expect(isCompressibleContentType(null)).toBe(false)
      expect(
        isCompressibleContentType('application/octet-stream', ['application/octet-stream']),
      ).toBe(true)
      expect(
        isCompressibleContentType('application/x-custom', (mime) =>
          mime.startsWith('application/x-'),
        ),
      ).toBe(true)
    })
  })

  describe('dynamic HTTP response compression', () => {
    const largeText = 'hello cordis compression! '.repeat(80) // > 1024 bytes

    it('compresses with br, gzip, and deflate according to Accept-Encoding', async () => {
      ;({ ctx, url } = await setup())
      ctx.std.server.get('/data', async (_req, res) => {
        res.headers.set('etag', '"strong-1"')
        res.json({ message: largeText })
      })
      await sleep()

      const expected = JSON.stringify({ message: largeText })

      const brRes = await rawRequest(url, '/data', {
        headers: { 'accept-encoding': 'gzip, br, deflate' },
      })
      expect(brRes.status).toBe(200)
      expect(brRes.headers['content-encoding']).toBe('br')
      expect(brRes.headers['vary']).toBe('Accept-Encoding')
      expect(brRes.headers['content-length']).toBeUndefined()
      expect(brRes.headers['etag']).toBe('W/"strong-1"')
      expect(zlib.brotliDecompressSync(brRes.body).toString('utf8')).toBe(expected)

      const gzipRes = await rawRequest(url, '/data', {
        headers: { 'accept-encoding': 'gzip' },
      })
      expect(gzipRes.headers['content-encoding']).toBe('gzip')
      expect(gzipRes.headers['vary']).toBe('Accept-Encoding')
      expect(zlib.gunzipSync(gzipRes.body).toString('utf8')).toBe(expected)

      const deflateRes = await rawRequest(url, '/data', {
        headers: { 'accept-encoding': 'deflate' },
      })
      expect(deflateRes.headers['content-encoding']).toBe('deflate')
      expect(zlib.inflateSync(deflateRes.body).toString('utf8')).toBe(expected)

      const identityRes = await rawRequest(url, '/data', {
        headers: { 'accept-encoding': 'identity' },
      })
      expect(identityRes.headers['content-encoding']).toBeUndefined()
      expect(identityRes.headers['etag']).toBe('"strong-1"')
      expect(identityRes.body.toString('utf8')).toBe(expected)

      const rejectedRes = await rawRequest(url, '/data', {
        headers: { 'accept-encoding': 'br;q=0, gzip;q=0, deflate;q=0' },
      })
      expect(rejectedRes.headers['content-encoding']).toBeUndefined()
      expect(rejectedRes.body.toString('utf8')).toBe(expected)
    })

    it('respects threshold boundary and preserves headers when below threshold', async () => {
      ;({ ctx, url } = await setup())
      const below = 'a'.repeat(1023)
      const atThreshold = 'b'.repeat(1024)

      ctx.std.server.get('/below', async (_req, res) => {
        res.headers.set('content-length', String(below.length))
        res.headers.set('etag', '"small"')
        res.text(below)
      })
      ctx.std.server.get('/at', async (_req, res) => {
        res.headers.set('content-length', String(atThreshold.length))
        res.headers.set('etag', '"exact"')
        res.text(atThreshold)
      })
      await sleep()

      const resBelow = await rawRequest(url, '/below', {
        headers: { 'accept-encoding': 'br, gzip' },
      })
      expect(resBelow.headers['content-encoding']).toBeUndefined()
      expect(resBelow.headers['content-length']).toBe('1023')
      expect(resBelow.headers['etag']).toBe('"small"')
      expect(resBelow.body.toString('utf8')).toBe(below)

      const resAt = await rawRequest(url, '/at', {
        headers: { 'accept-encoding': 'br, gzip' },
      })
      expect(resAt.headers['content-encoding']).toBe('br')
      expect(resAt.headers['content-length']).toBeUndefined()
      expect(resAt.headers['etag']).toBe('W/"exact"')
      expect(zlib.brotliDecompressSync(resAt.body).toString('utf8')).toBe(atThreshold)
    })

    it('buffers unknown-length streams up to threshold before deciding whether to compress', async () => {
      ;({ ctx, url } = await setup())

      ctx.std.server.get('/stream-small', async (_req, res) => {
        res.headers.set('content-type', 'text/plain')
        res.headers.set('etag', '"stream-small"')
        res.body = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('x'.repeat(300)))
            controller.enqueue(new TextEncoder().encode('y'.repeat(300)))
            controller.close()
          },
        })
      })

      ctx.std.server.get('/stream-large', async (_req, res) => {
        res.headers.set('content-type', 'text/plain')
        res.headers.set('etag', '"stream-large"')
        res.body = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('a'.repeat(600)))
            controller.enqueue(new TextEncoder().encode('b'.repeat(600)))
            controller.enqueue(new TextEncoder().encode('c'.repeat(600)))
            controller.close()
          },
        })
      })
      await sleep()

      const smallRes = await rawRequest(url, '/stream-small', {
        headers: { 'accept-encoding': 'gzip' },
      })
      expect(smallRes.headers['content-encoding']).toBeUndefined()
      expect(smallRes.headers['etag']).toBe('"stream-small"')
      expect(smallRes.body.toString('utf8')).toBe('x'.repeat(300) + 'y'.repeat(300))

      const largeRes = await rawRequest(url, '/stream-large', {
        headers: { 'accept-encoding': 'gzip' },
      })
      expect(largeRes.headers['content-encoding']).toBe('gzip')
      expect(largeRes.headers['vary']).toBe('Accept-Encoding')
      expect(largeRes.headers['etag']).toBe('W/"stream-large"')
      expect(zlib.gunzipSync(largeRes.body).toString('utf8')).toBe(
        'a'.repeat(600) + 'b'.repeat(600) + 'c'.repeat(600),
      )
    })

    it('merges Vary without duplicating Accept-Encoding', async () => {
      ;({ ctx, url } = await setup())
      ctx.std.server.get('/vary-origin', async (_req, res) => {
        res.headers.set('vary', 'Origin')
        res.text(largeText)
      })
      ctx.std.server.get('/vary-existing', async (_req, res) => {
        res.headers.set('vary', 'Origin, Accept-Encoding')
        res.text(largeText)
      })
      await sleep()

      const r1 = await rawRequest(url, '/vary-origin', {
        headers: { 'accept-encoding': 'gzip' },
      })
      expect(r1.headers['vary']).toBe('Origin, Accept-Encoding')

      const r2 = await rawRequest(url, '/vary-existing', {
        headers: { 'accept-encoding': 'gzip' },
      })
      expect(r2.headers['vary']).toBe('Origin, Accept-Encoding')
    })

    it('skips compression for HEAD, 204, 304, 206, no-transform, existing Content-Encoding, and incompressible MIME', async () => {
      ;({ ctx, url } = await setup())

      ctx.std.server.head('/head', async (_req, res) => {
        res.text(largeText)
      })
      ctx.std.server.get('/204', async (_req, res) => {
        res.status = 204
      })
      ctx.std.server.get('/304', async (_req, res) => {
        res.status = 304
        res.headers.set('etag', '"cached"')
      })
      ctx.std.server.get('/206', async (_req, res) => {
        res.status = 206
        res.headers.set('content-range', `bytes 0-${largeText.length - 1}/${largeText.length}`)
        res.text(largeText)
      })
      ctx.std.server.get('/no-transform', async (_req, res) => {
        res.headers.set('cache-control', 'public, no-transform, max-age=60')
        res.text(largeText)
      })
      ctx.std.server.get('/pre-encoded', async (_req, res) => {
        res.headers.set('content-type', 'text/plain')
        res.headers.set('content-encoding', 'gzip')
        res.bytes(zlib.gzipSync(largeText))
      })
      ctx.std.server.get('/binary', async (_req, res) => {
        res.headers.set('content-type', 'application/octet-stream')
        res.bytes(new Uint8Array(2048).fill(65))
      })
      ctx.std.server.get('/png', async (_req, res) => {
        res.headers.set('content-type', 'image/png')
        res.bytes(new Uint8Array(2048).fill(7))
      })
      await sleep()

      const ae = { 'accept-encoding': 'br, gzip' }

      const headRes = await rawRequest(url, '/head', { method: 'HEAD', headers: ae })
      expect(headRes.headers['content-encoding']).toBeUndefined()
      expect(headRes.body.byteLength).toBe(0)

      const res204 = await rawRequest(url, '/204', { headers: ae })
      expect(res204.status).toBe(204)
      expect(res204.headers['content-encoding']).toBeUndefined()

      const res304 = await rawRequest(url, '/304', { headers: ae })
      expect(res304.status).toBe(304)
      expect(res304.headers['content-encoding']).toBeUndefined()

      const res206 = await rawRequest(url, '/206', { headers: ae })
      expect(res206.status).toBe(206)
      expect(res206.headers['content-encoding']).toBeUndefined()
      expect(res206.body.toString('utf8')).toBe(largeText)

      const noTransformRes = await rawRequest(url, '/no-transform', { headers: ae })
      expect(noTransformRes.headers['content-encoding']).toBeUndefined()
      expect(noTransformRes.body.toString('utf8')).toBe(largeText)

      const preEncodedRes = await rawRequest(url, '/pre-encoded', { headers: ae })
      expect(preEncodedRes.headers['content-encoding']).toBe('gzip')
      expect(zlib.gunzipSync(preEncodedRes.body).toString('utf8')).toBe(largeText)

      const binaryRes = await rawRequest(url, '/binary', { headers: ae })
      expect(binaryRes.headers['content-encoding']).toBeUndefined()
      expect(binaryRes.body.byteLength).toBe(2048)

      const pngRes = await rawRequest(url, '/png', { headers: ae })
      expect(pngRes.headers['content-encoding']).toBeUndefined()
      expect(pngRes.body.byteLength).toBe(2048)
    })

    it('supports server-wide config, custom MIME filter, and per-route compression overrides', async () => {
      ;({ ctx, url } = await setup({
        compression: {
          encodings: ['gzip', 'br'],
          threshold: 512,
          filter: (mime) => mime === 'application/octet-stream' || mime.startsWith('text/'),
        },
      }))

      const payload = 'c'.repeat(600)
      ctx.std.server.get('/enabled', async (_req, res) => {
        res.text(payload)
      })
      ctx.std.server.get(
        '/disabled',
        async (_req, res) => {
          res.text(payload)
        },
        { compression: false },
      )
      ctx.std.server.get('/opted-in-binary', async (_req, res) => {
        res.headers.set('content-type', 'application/octet-stream')
        res.bytes(Buffer.from(payload))
      })
      await sleep()

      const ae = { 'accept-encoding': 'br, gzip' }

      const enabledRes = await rawRequest(url, '/enabled', { headers: ae })
      expect(enabledRes.headers['content-encoding']).toBe('gzip')
      expect(zlib.gunzipSync(enabledRes.body).toString('utf8')).toBe(payload)

      const disabledRes = await rawRequest(url, '/disabled', { headers: ae })
      expect(disabledRes.headers['content-encoding']).toBeUndefined()
      expect(disabledRes.body.toString('utf8')).toBe(payload)

      const optedInRes = await rawRequest(url, '/opted-in-binary', { headers: ae })
      expect(optedInRes.headers['content-encoding']).toBe('gzip')
      expect(zlib.gunzipSync(optedInRes.body).toString('utf8')).toBe(payload)
    })

    it('disables compression server-wide when compression: false', async () => {
      ;({ ctx, url } = await setup({ compression: false }))
      ctx.std.server.get('/raw', async (_req, res) => {
        res.text(largeText)
      })
      await sleep()

      const res = await rawRequest(url, '/raw', {
        headers: { 'accept-encoding': 'br, gzip' },
      })
      expect(res.headers['content-encoding']).toBeUndefined()
      expect(res.body.toString('utf8')).toBe(largeText)
    })
  })
})

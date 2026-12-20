import { Context, ValidationError } from 'cordis'
import { afterEach, describe, expect, it } from 'vitest'
import * as http from 'node:http'
import Server, { HttpError } from '@cordisjs/server'
import Cors, { compileCorsPolicy, mergeVary, validateCorsConfig } from '../src/index.ts'

function sleep(ms = 0) {
  return new Promise<void>((resolve) => setTimeout(resolve, ms))
}

interface RequestResult {
  status: number
  headers: http.IncomingHttpHeaders
  body: string
}

async function sendRequest(
  port: number,
  method: string,
  path: string,
  headers: Record<string, string> = {},
): Promise<RequestResult> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path,
        method,
        headers,
      },
      (res) => {
        let body = ''
        res.on('data', (chunk) => {
          body += chunk
        })
        res.on('end', () =>
          resolve({
            status: res.statusCode!,
            headers: res.headers,
            body,
          }),
        )
      },
    )
    req.on('error', reject)
    req.end()
  })
}

async function setup(config?: Cors.Config) {
  const ctx = new Context()
  await ctx.use(Server, { host: '127.0.0.1', port: 0 })
  if (config !== undefined) {
    await ctx.use(Cors, config)
  }
  return ctx
}

describe('@cordisjs/server-cors', () => {
  let ctx: Context

  afterEach(async () => {
    await ctx?.fiber.dispose()
    await sleep()
  })

  describe('config validation and helpers', () => {
    it('rejects wildcard origin "*" combined with credentials: true', async () => {
      expect(() => validateCorsConfig({ origin: '*', credentials: true })).toThrow()
      expect(() => validateCorsConfig({ credentials: true })).toThrow()
      expect(() =>
        validateCorsConfig({ origin: ['https://a.com', '*'], credentials: true }),
      ).toThrow()
      expect(() => compileCorsPolicy({ origin: '*', credentials: true })).toThrow()

      ctx = await setup()
      await expect(ctx.use(Cors, { origin: '*', credentials: true })).rejects.toThrow()
    })

    it('rejects CRLF / NUL characters in configured origins and headers', () => {
      expect(() => validateCorsConfig({ origin: 'https://a.com\r\nX-Evil: 1' })).toThrow()
      expect(() => validateCorsConfig({ allowedHeaders: ['X-Ok', 'X-Bad\nInject'] })).toThrow()
      expect(() => validateCorsConfig({ exposedHeaders: ['X-Bad\0Null'] })).toThrow()
    })

    it('merges Vary headers case-insensitively without duplicates', () => {
      expect(mergeVary(null, ['Origin'])).toBe('Origin')
      expect(mergeVary('Accept-Encoding', ['Origin', 'Access-Control-Request-Method'])).toBe(
        'Accept-Encoding, Origin, Access-Control-Request-Method',
      )
      expect(
        mergeVary('accept-encoding, origin', ['Origin', 'Access-Control-Request-Headers']),
      ).toBe('accept-encoding, origin, Access-Control-Request-Headers')
      expect(mergeVary('*', ['Origin'])).toBe('*')
    })
  })

  describe('preflight OPTIONS requests', () => {
    it('returns 204 with CORS headers and Vary for default wildcard config', async () => {
      ctx = await setup({})
      ctx.std.server.post('/items', async (req, res) => {
        res.body = 'created'
      })
      await sleep()

      const res = await sendRequest(ctx.std.server.port, 'OPTIONS', '/items', {
        origin: 'https://app.example.com',
        'access-control-request-method': 'POST',
        'access-control-request-headers': 'Content-Type, X-Custom',
      })

      expect(res.status).toBe(204)
      expect(res.headers['access-control-allow-origin']).toBe('*')
      expect(res.headers['access-control-allow-methods']).toBe(
        'GET, HEAD, PUT, PATCH, POST, DELETE',
      )
      expect(res.headers['access-control-allow-headers']).toBe('Content-Type, X-Custom')
      expect(res.headers['vary']).toBe(
        'Origin, Access-Control-Request-Method, Access-Control-Request-Headers',
      )
    })

    it('uses explicit methods, allowedHeaders, maxAge, credentials, and optionsSuccessStatus', async () => {
      ctx = await setup({
        origin: 'https://app.example.com',
        methods: ['GET', 'POST'],
        allowedHeaders: ['Authorization', 'Content-Type'],
        credentials: true,
        maxAge: 600,
        optionsSuccessStatus: 200,
      })
      ctx.std.server.post('/secure', async (req, res) => {
        res.body = 'ok'
      })
      await sleep()

      const res = await sendRequest(ctx.std.server.port, 'OPTIONS', '/secure', {
        origin: 'https://app.example.com',
        'access-control-request-method': 'POST',
      })

      expect(res.status).toBe(200)
      expect(res.headers['access-control-allow-origin']).toBe('https://app.example.com')
      expect(res.headers['access-control-allow-credentials']).toBe('true')
      expect(res.headers['access-control-allow-methods']).toBe('GET, POST')
      expect(res.headers['access-control-allow-headers']).toBe('Authorization, Content-Type')
      expect(res.headers['access-control-max-age']).toBe('600')
      expect(res.headers['vary']).toBe('Origin, Access-Control-Request-Method')
    })

    it('omits Access-Control-Allow-Origin on preflight for disallowed origins', async () => {
      ctx = await setup({
        origin: ['https://allowed.example.com'],
        credentials: true,
      })
      ctx.std.server.post('/api', async (req, res) => {
        res.body = 'ok'
      })
      await sleep()

      const res = await sendRequest(ctx.std.server.port, 'OPTIONS', '/api', {
        origin: 'https://evil.example.com',
        'access-control-request-method': 'POST',
      })

      expect(res.status).toBe(204)
      expect(res.headers['access-control-allow-origin']).toBeUndefined()
      expect(res.headers['access-control-allow-credentials']).toBeUndefined()
      expect(res.headers['access-control-allow-methods']).toBeUndefined()
      expect(res.headers['vary']).toBe(
        'Origin, Access-Control-Request-Method, Access-Control-Request-Headers',
      )
    })

    it('supports preflightContinue passing through to server.options handler', async () => {
      ctx = await setup({
        origin: 'https://app.example.com',
        preflightContinue: true,
      })
      ctx.std.server.options('/custom', async (req, res) => {
        res.status = 200
        res.body = 'custom-options'
      })
      await sleep()

      const res = await sendRequest(ctx.std.server.port, 'OPTIONS', '/custom', {
        origin: 'https://app.example.com',
        'access-control-request-method': 'POST',
      })

      expect(res.status).toBe(200)
      expect(res.body).toBe('custom-options')
      expect(res.headers['access-control-allow-origin']).toBe('https://app.example.com')
    })
  })

  describe('actual cross-origin requests', () => {
    it('attaches allow-origin, credentials, expose-headers, and merges Vary', async () => {
      ctx = await setup({
        origin: ['https://a.example.com', 'https://b.example.com'],
        credentials: true,
        exposedHeaders: ['X-Request-Id', 'X-RateLimit-Remaining'],
      })
      ctx.std.server.get('/data', async (req, res) => {
        res.headers.set('vary', 'Accept-Encoding')
        res.body = 'payload'
      })
      await sleep()

      const allowed = await sendRequest(ctx.std.server.port, 'GET', '/data', {
        origin: 'https://b.example.com',
      })
      expect(allowed.status).toBe(200)
      expect(allowed.body).toBe('payload')
      expect(allowed.headers['access-control-allow-origin']).toBe('https://b.example.com')
      expect(allowed.headers['access-control-allow-credentials']).toBe('true')
      expect(allowed.headers['access-control-expose-headers']).toBe(
        'X-Request-Id, X-RateLimit-Remaining',
      )
      expect(allowed.headers['vary']).toBe('Accept-Encoding, Origin')

      const disallowed = await sendRequest(ctx.std.server.port, 'GET', '/data', {
        origin: 'https://evil.example.com',
      })
      expect(disallowed.status).toBe(200)
      expect(disallowed.headers['access-control-allow-origin']).toBeUndefined()
      expect(disallowed.headers['access-control-allow-credentials']).toBeUndefined()
      expect(disallowed.headers['vary']).toBe('Accept-Encoding, Origin')
    })

    it('supports origin: true reflection and predicate functions', async () => {
      ctx = await setup({
        origin: (origin) => origin.endsWith('.trusted.dev'),
        credentials: true,
      })
      ctx.std.server.get('/fn', async (req, res) => {
        res.body = 'ok'
      })
      await sleep()

      const ok = await sendRequest(ctx.std.server.port, 'GET', '/fn', {
        origin: 'https://sub.trusted.dev',
      })
      expect(ok.headers['access-control-allow-origin']).toBe('https://sub.trusted.dev')
      expect(ok.headers['access-control-allow-credentials']).toBe('true')

      const denied = await sendRequest(ctx.std.server.port, 'GET', '/fn', {
        origin: 'https://untrusted.org',
      })
      expect(denied.headers['access-control-allow-origin']).toBeUndefined()
    })
  })

  describe('per-route cors overrides', () => {
    it('supports cors: false, custom route config, and intercept overrides', async () => {
      ctx = await setup({
        origin: 'https://default.example.com',
        credentials: true,
      })

      ctx.std.server.get(
        '/no-cors',
        async (req, res) => {
          res.body = 'no-cors'
        },
        { cors: false },
      )

      ctx.std.server.get(
        '/public',
        async (req, res) => {
          res.body = 'public'
        },
        { cors: { origin: '*', credentials: false } },
      )

      const scoped = ctx.intercept('std:server', {
        routes: {
          'GET /scoped': { cors: { origin: 'https://partner.example.com', credentials: true } },
        },
      })
      scoped.std.server.get('/scoped', async (req, res) => {
        res.body = 'scoped'
      })
      await sleep()

      // Route with cors: false gets no CORS headers on actual or preflight
      const noCors = await sendRequest(ctx.std.server.port, 'GET', '/no-cors', {
        origin: 'https://default.example.com',
      })
      expect(noCors.status).toBe(200)
      expect(noCors.headers['access-control-allow-origin']).toBeUndefined()

      const noCorsPreflight = await sendRequest(ctx.std.server.port, 'OPTIONS', '/no-cors', {
        origin: 'https://default.example.com',
        'access-control-request-method': 'GET',
      })
      expect(noCorsPreflight.status).toBe(204)
      expect(noCorsPreflight.headers['access-control-allow-origin']).toBeUndefined()
      expect(noCorsPreflight.headers['allow']).toBe('GET')

      // Route with custom wildcard override
      const pub = await sendRequest(ctx.std.server.port, 'GET', '/public', {
        origin: 'https://anywhere.example.com',
      })
      expect(pub.status).toBe(200)
      expect(pub.headers['access-control-allow-origin']).toBe('*')
      expect(pub.headers['access-control-allow-credentials']).toBeUndefined()

      const pubPreflight = await sendRequest(ctx.std.server.port, 'OPTIONS', '/public', {
        origin: 'https://anywhere.example.com',
        'access-control-request-method': 'GET',
      })
      expect(pubPreflight.status).toBe(204)
      expect(pubPreflight.headers['access-control-allow-origin']).toBe('*')

      // Intercept route override
      const scopedRes = await sendRequest(ctx.std.server.port, 'GET', '/scoped', {
        origin: 'https://partner.example.com',
      })
      expect(scopedRes.status).toBe(200)
      expect(scopedRes.headers['access-control-allow-origin']).toBe('https://partner.example.com')
      expect(scopedRes.headers['access-control-allow-credentials']).toBe('true')
    })
  })

  describe('error-path CORS header preservation', () => {
    it('preserves CORS headers when downstream handlers throw HttpError, Error, or ValidationError', async () => {
      ctx = await setup({
        origin: 'https://app.example.com',
        credentials: true,
        exposedHeaders: ['X-Request-Id'],
      })

      ctx.std.server.get('/http-error', async () => {
        throw new HttpError(403, 'Forbidden')
      })
      ctx.std.server.get('/boom', async () => {
        throw new Error('unexpected failure')
      })
      ctx.std.server.get('/invalid', async () => {
        throw new ValidationError([{ message: 'bad input' }])
      })
      await sleep()

      for (const [path, expectedStatus] of [
        ['/http-error', 403],
        ['/boom', 500],
        ['/invalid', 422],
      ] as const) {
        const res = await sendRequest(ctx.std.server.port, 'GET', path, {
          origin: 'https://app.example.com',
        })
        expect(res.status).toBe(expectedStatus)
        expect(res.headers['access-control-allow-origin']).toBe('https://app.example.com')
        expect(res.headers['access-control-allow-credentials']).toBe('true')
        expect(res.headers['access-control-expose-headers']).toBe('X-Request-Id')
        expect(res.headers['vary']).toBe('Origin')
      }
    })
  })

  describe('server.options direct route registration', () => {
    it('allows registering OPTIONS handlers directly on std:server', async () => {
      ctx = await setup()
      ctx.std.server.options('/direct', async (req, res) => {
        res.status = 200
        res.headers.set('x-options-handled', 'yes')
        res.body = 'options-ok'
      })
      await sleep()

      const res = await sendRequest(ctx.std.server.port, 'OPTIONS', '/direct')
      expect(res.status).toBe(200)
      expect(res.headers['x-options-handled']).toBe('yes')
      expect(res.body).toBe('options-ok')
    })
  })
})

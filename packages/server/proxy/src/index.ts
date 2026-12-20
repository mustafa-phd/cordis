import { Component, Service } from 'cordis'
import type {} from '@cordisjs/logger'
import { HttpError } from '@cordisjs/http'
import {
  getBlockedHeaders,
  HOP_BY_HOP_HEADERS,
  type Request,
  resolveOutboundForwarded,
  HttpError as ServerHttpError,
} from '@cordisjs/server'
import z from 'schemastery'

namespace Proxy {
  export interface Config {
    /** Upstream URL prefix (ending with `/`), scheme (such as `https:`), or empty string for any HTTP(S) URL. */
    target: string
    /** Filter incoming `Cookie`, strip `Set-Cookie`/`Clear-Site-Data`, and sandbox upstream responses. */
    isolateOrigin?: boolean
    /** Map each upstream request header name to the incoming header name to forward from. */
    requestHeaders?: Record<string, string>
    /** Maximum time in milliseconds to wait for an upstream HTTP response or WebSocket handshake before returning 504 Gateway Timeout. */
    timeout?: number
  }
}

const headerName = z
  .string()
  .pattern(/^[!#$%&'*+.^_`|~\w-]+$/)
  .required()

const Config: z<Proxy.Config> = z.object({
  target: z
    .string()
    .pattern(/^(?:https?:(?:\/\/[^/?#]+(?:\/[^?#]*)?\/)?)?$/i)
    .required()
    .description(
      'The prefix of the forwarded URLs: a URL ending with `/`, a scheme such as `https:`, or the empty string for every HTTP URL. A request is forwarded to the prefix followed by its path under the routes, such as `https://example.com/api/` with `/users` to `https://example.com/api/users`.',
    ),
  isolateOrigin: z
    .boolean()
    .default(false)
    .description(
      'Filter the incoming Cookie header, remove Set-Cookie and Clear-Site-Data from upstream responses, and sandbox upstream documents.',
    ),
  requestHeaders: z
    .dict(headerName, headerName)
    .description(
      'Maps each upstream request header to its sole incoming source. Source headers are consumed. A missing source omits the upstream header. Names are case-insensitive. Headers reserved by the proxy cannot be mapped.',
    ),
  timeout: z
    .number()
    .min(0)
    .description(
      'Maximum time in milliseconds to wait for an upstream HTTP response or WebSocket handshake before returning 504 Gateway Timeout.',
    ),
})

const schemeRegExp = /^[a-z][a-z\d+.-]*:$/i

// The upstream client supplies its own Host and handles the request body.
const reservedRequestHeaders = new Set([...HOP_BY_HOP_HEADERS, 'host', 'expect'])
const FORWARDED_REQUEST_HEADERS = new Set([
  'forwarded',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
])
const wsHandshakeHeaders = [
  ...reservedRequestHeaders,
  'sec-websocket-key',
  'sec-websocket-version',
  'sec-websocket-extensions',
  'sec-websocket-accept',
  'content-length',
]
// Undici decodes the body, so its upstream encoding and length no longer describe it.
const reservedResponseHeaders = [...HOP_BY_HOP_HEADERS, 'content-encoding', 'content-length']

function findServerHttpError(error: unknown): ServerHttpError | undefined {
  const seen = new Set<unknown>()
  let current: unknown = error
  while (current && !seen.has(current)) {
    if (ServerHttpError.is(current)) return current
    seen.add(current)
    if (typeof current === 'object' && 'cause' in current) {
      current = (current as { cause?: unknown }).cause
    } else {
      break
    }
  }
}

interface Policy {
  target: string
  isolateOrigin: boolean
  timeout?: number
  contains: (url: URL) => boolean
  headerSources: ReadonlyMap<string, string>
  skipPassthrough: ReadonlySet<string>
}

// Whether a URL lies under the target, as `ctx.std.fs.mount()` matches a prefix:
// the empty string contains every URL, a scheme the URLs of that scheme, and
// a URL the URLs that start with it. Below a URL, the forwarded URL and the
// target are also compared with their encoded separators decoded, as an
// upstream that decodes them before it normalizes the path would take
// `..%2F` out of the target.
function createPolicy({
  target,
  isolateOrigin = false,
  requestHeaders,
  timeout,
}: Proxy.Config): Policy {
  let contains: (url: URL) => boolean
  if (target === '') {
    contains = () => true
  } else if (schemeRegExp.test(target)) {
    const protocol = target.toLowerCase()
    contains = (url) => url.protocol === protocol
  } else {
    const decode = (url: URL) => new URL(url.origin + url.pathname.replace(/%2f|%5c/gi, '/')).href
    const base = new URL(target)
    const decoded = decode(base)
    contains = (url) => url.href.startsWith(base.href) && decode(url).startsWith(decoded)
  }

  const headerSources = new Map<string, string>()
  for (const [name, source] of Object.entries(requestHeaders ?? {})) {
    const output = name.toLowerCase()
    const input = source.toLowerCase()
    const reserved = [output, input].find((field) => reservedRequestHeaders.has(field))
    if (reserved) {
      throw new TypeError(
        `Invalid requestHeaders mapping "${name}" from "${source}": "${reserved}" is reserved by the proxy.`,
      )
    }
    if (input === 'cookie' && isolateOrigin) {
      throw new TypeError(
        `Invalid requestHeaders mapping "${name}" from "${source}": isolateOrigin filters the incoming Cookie header.`,
      )
    }
    headerSources.set(output, input)
  }
  const skipPassthrough = new Set([...headerSources.keys(), ...headerSources.values()])
  if (isolateOrigin) skipPassthrough.add('cookie')

  return { target, isolateOrigin, timeout, contains, headerSources, skipPassthrough }
}

/** Reverse-proxy HTTP and WebSocket requests from `std:server` to an upstream target. */
const Proxy = Component.define({
  name: 'server:proxy',
  inject: ['std:http', 'std:server'],
  Config,
  apply(ctx, config: Proxy.Config) {
    let currentPolicy = createPolicy(config)
    ctx.fiber.on('update', (next: Proxy.Config) => {
      currentPolicy = createPolicy(next)
    })

    // the path prefix of the routes, which the router removes before it matches them
    const prefix = ctx.std.server[Service.resolveIntercept]().path ?? ''

    // The URL of a request under the target with one of `protocols`, or
    // `undefined` otherwise. The path is taken as the client sent it, without
    // decoding, and the forwarded URL is the target followed by the path under
    // the routes, without its leading `/`, and the query. The parser removes dot
    // segments, which may lead out of the target.
    function locate(req: Request, protocols: string[], policy: Policy) {
      const path = req.path.slice(prefix.length).replace(/^\//, '')
      let url: URL
      try {
        url = new URL(policy.target + path + req.url.slice(req.path.length))
      } catch {
        return
      }
      if (policy.contains(url) && protocols.includes(url.protocol)) return url
    }

    const bodyMethods = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

    function forwardRequestHeaders(
      req: Request,
      policy: Policy,
      reserved: Iterable<string> = reservedRequestHeaders,
    ) {
      const incoming = req.headers
      const blocked = getBlockedHeaders(incoming, reserved)
      const headers = new Headers()
      for (const [name, value] of incoming) {
        if (
          !blocked.has(name) &&
          !FORWARDED_REQUEST_HEADERS.has(name) &&
          !policy.skipPassthrough.has(name)
        ) {
          headers.append(name, value)
        }
      }
      const forwarded = resolveOutboundForwarded(req)
      if (forwarded.outboundXForwardedFor && !policy.headerSources.has('x-forwarded-for')) {
        headers.set('x-forwarded-for', forwarded.outboundXForwardedFor)
      }
      if (forwarded.outboundXForwardedHost && !policy.headerSources.has('x-forwarded-host')) {
        headers.set('x-forwarded-host', forwarded.outboundXForwardedHost)
      }
      if (!policy.headerSources.has('x-forwarded-proto')) {
        headers.set('x-forwarded-proto', forwarded.outboundXForwardedProto)
      }
      // Read all mappings from the original request so their order has no effect.
      for (const [name, source] of policy.headerSources) {
        if (blocked.has(name) || blocked.has(source)) continue
        const value = incoming.get(source)
        if (value !== null) headers.set(name, value)
      }
      return headers
    }

    ctx.std.server.all('{/*path}', async (req) => {
      const policy = currentPolicy
      const url = locate(req, ['http:', 'https:'], policy)
      if (!url) return new Response(null, { status: 400, statusText: 'Bad Request' })
      ctx.get('std:logger')?.debug('%s %s -> %s', req.method, req.url, url.href)
      let response: Response
      const timeout =
        typeof policy.timeout === 'number' && policy.timeout > 0 && Number.isFinite(policy.timeout)
          ? policy.timeout
          : undefined
      try {
        response = (await ctx.std.http(url.href, {
          method: req.method as any,
          headers: forwardRequestHeaders(req, policy),
          data: bodyMethods.has(req.method) ? req.body : undefined,
          ...(timeout !== undefined ? { timeout } : {}),
          // a redirect is the upstream's answer, which the caller follows by itself
          redirect: 'manual',
        })) as unknown as Response
      } catch (error) {
        const serverError = findServerHttpError(error)
        if (serverError) throw serverError
        if (HttpError.is(error)) {
          ctx.get('std:logger')?.warn(error)
          if (error.code === 'TIMEOUT') {
            return new Response(null, { status: 504, statusText: 'Gateway Timeout' })
          }
          return new Response(null, { status: 502, statusText: 'Bad Gateway' })
        }
        throw error
      }
      const blocked = getBlockedHeaders(response.headers, reservedResponseHeaders)
      const headers = new Headers()
      for (const [name, value] of response.headers) {
        if (!blocked.has(name)) headers.append(name, value)
      }
      if (policy.isolateOrigin) {
        headers.delete('set-cookie')
        headers.delete('clear-site-data')
        // A document of the upstream runs in an opaque origin.
        headers.append('content-security-policy', 'sandbox')
        headers.set('x-content-type-options', 'nosniff')
      }
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers,
      })
    })

    ctx.std.server.ws('{/*path}', async (req, accept) => {
      const policy = currentPolicy
      const wsUrl = locate(req, ['http:', 'https:', 'ws:', 'wss:'], policy)
      if (!wsUrl) {
        ctx.get('std:logger')?.debug('WS %s is outside the target', req.url)
        return new Response(null, { status: 400, statusText: 'Bad Request' })
      }
      wsUrl.protocol = wsUrl.protocol.replace(/^http/, 'ws')
      ctx.get('std:logger')?.debug('WS %s -> %s', req.url, wsUrl.href)

      const headers = forwardRequestHeaders(req, policy, wsHandshakeHeaders)
      const upstream = ctx.std.http.ws(wsUrl.href, { headers })
      upstream.binaryType = 'arraybuffer'

      // WebSocket.close() spec: only 1000 or 3000-4999 are allowed from user code;
      // 1001-1015 are protocol-reserved and throw InvalidAccessError.
      const sanitizeCode = (code: number) =>
        code === 1000 || (code >= 3000 && code < 5000) ? code : 1000

      let timedOut = false
      const wsTimeout =
        typeof policy.timeout === 'number' && policy.timeout > 0 && Number.isFinite(policy.timeout)
          ? policy.timeout
          : undefined

      try {
        await new Promise<void>((resolve, reject) => {
          let timer: ReturnType<typeof setTimeout> | undefined
          const onOpen = () => {
            cleanup()
            resolve()
          }
          const onError = () => {
            cleanup()
            reject(new Error('upstream WebSocket error'))
          }
          const onClose = (e: CloseEvent) => {
            cleanup()
            reject(new Error(`upstream closed before open (code ${e.code})`))
          }
          const cleanup = () => {
            if (timer !== undefined) {
              clearTimeout(timer)
              timer = undefined
            }
            upstream.removeEventListener('open', onOpen)
            upstream.removeEventListener('error', onError)
            upstream.removeEventListener('close', onClose)
          }
          if (wsTimeout !== undefined) {
            timer = setTimeout(() => {
              timedOut = true
              cleanup()
              try {
                upstream.close()
              } catch {}
              reject(new Error(`upstream WebSocket handshake timed out after ${wsTimeout}ms`))
            }, wsTimeout)
          }
          upstream.addEventListener('open', onOpen)
          upstream.addEventListener('error', onError)
          upstream.addEventListener('close', onClose)
        })
      } catch (error) {
        ctx.get('std:logger')?.warn(error)
        if (timedOut) {
          return new Response(null, { status: 504, statusText: 'Gateway Timeout' })
        }
        return new Response(null, { status: 502, statusText: 'Bad Gateway' })
      }

      const acceptOptions = upstream.protocol
        ? { protocol: upstream.protocol }
        : req.headers.has('sec-websocket-protocol')
          ? { protocol: '' }
          : undefined
      const downstream = await accept(acceptOptions)
      downstream.binaryType = 'arraybuffer'

      // Both sockets have opened, so forwarding never calls send() on a connecting socket.
      downstream.addEventListener('message', ({ data }) => {
        upstream.send(data)
      })

      downstream.addEventListener('close', ({ code, reason }) => {
        upstream.close(sanitizeCode(code), reason)
      })

      downstream.addEventListener('error', ({ error }) => {
        ctx.get('std:logger')?.warn(error)
      })

      upstream.addEventListener('message', ({ data }) => {
        downstream.send(data)
      })

      upstream.addEventListener('close', ({ code, reason }) => {
        downstream.close(sanitizeCode(code), reason)
      })

      upstream.addEventListener('error', () => {
        downstream.close(1011, 'upstream error')
      })
    })
  },
})

export default Proxy

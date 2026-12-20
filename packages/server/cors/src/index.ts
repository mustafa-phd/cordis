import { Component } from 'cordis'
import type {} from '@cordisjs/logger'
import type { Request, Response, Server } from '@cordisjs/server'
import z from 'schemastery'

declare module '@cordisjs/server' {
  namespace Route {
    interface Options {
      /** Override CORS policy for this route (`false` disables CORS, `true` uses plugin defaults, or a `Cors.Config` object overrides plugin defaults). */
      cors?: boolean | Cors.Config
    }
  }
}

export const DEFAULT_CORS_METHODS: readonly string[] = [
  'GET',
  'HEAD',
  'PUT',
  'PATCH',
  'POST',
  'DELETE',
]

export const DEFAULT_OPTIONS_SUCCESS_STATUS = 204

/** Returns `true` if `value` contains no CR, LF, or NUL control characters. */
export function isValidHeaderValue(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code === 13 || code === 10 || code === 0) return false
  }
  return true
}

/** Trim ASCII spaces (0x20) and horizontal tabs (0x09) from a slice of `input`. */
function trimAsciiSlice(input: string, start: number, end: number): string {
  while (start < end) {
    const c = input.charCodeAt(start)
    if (c !== 32 && c !== 9) break
    start++
  }
  while (end > start) {
    const c = input.charCodeAt(end - 1)
    if (c !== 32 && c !== 9) break
    end--
  }
  return input.slice(start, end)
}

/**
 * Merges `additions` into an existing `Vary` header value without duplicates (case-insensitive)
 * and without using regular expressions. Preserves `Vary: *` if already present.
 */
export function mergeVary(
  existing: string | null | undefined,
  additions: readonly string[],
): string {
  if (additions.length === 0) return existing ?? ''

  const tokens: string[] = []
  const seen = new Set<string>()

  if (existing) {
    let start = 0
    for (let i = 0; i <= existing.length; i++) {
      if (i === existing.length || existing.charCodeAt(i) === 44) {
        const token = trimAsciiSlice(existing, start, i)
        if (token.length > 0) {
          if (token === '*') return '*'
          const lower = token.toLowerCase()
          if (!seen.has(lower)) {
            seen.add(lower)
            tokens.push(token)
          }
        }
        start = i + 1
      }
    }
  }

  for (let i = 0; i < additions.length; i++) {
    const token = additions[i]
    if (token.length === 0) continue
    if (token === '*') return '*'
    const lower = token.toLowerCase()
    if (!seen.has(lower)) {
      seen.add(lower)
      tokens.push(token)
    }
  }

  return tokens.join(', ')
}

function normalizeTokenList(value: string | readonly string[]): string[] {
  const out: string[] = []
  if (typeof value === 'string') {
    let start = 0
    for (let i = 0; i <= value.length; i++) {
      if (i === value.length || value.charCodeAt(i) === 44) {
        const token = trimAsciiSlice(value, start, i)
        if (token.length > 0) out.push(token)
        start = i + 1
      }
    }
    return out
  }
  for (let i = 0; i < value.length; i++) {
    const token = trimAsciiSlice(value[i], 0, value[i].length)
    if (token.length > 0) out.push(token)
  }
  return out
}

function hasWildcardOrigin(origin: Cors.Origin | undefined): boolean {
  if (origin === undefined || origin === '*') return true
  if (Array.isArray(origin)) {
    for (let i = 0; i < origin.length; i++) {
      if (origin[i] === '*') return true
    }
  }
  return false
}

/** Validates a CORS configuration, rejecting wildcard `*` combined with `credentials: true` and unsafe header values. */
export function validateCorsConfig(config: Cors.Config): void {
  const credentials = config.credentials ?? false
  if (credentials && hasWildcardOrigin(config.origin)) {
    throw new TypeError(
      'Invalid CORS configuration: wildcard origin "*" cannot be combined with credentials: true',
    )
  }
  if (typeof config.origin === 'string' && !isValidHeaderValue(config.origin)) {
    throw new TypeError('Invalid CORS configuration: origin contains invalid header characters')
  }
  if (Array.isArray(config.origin)) {
    for (let i = 0; i < config.origin.length; i++) {
      if (!isValidHeaderValue(config.origin[i])) {
        throw new TypeError('Invalid CORS configuration: origin contains invalid header characters')
      }
    }
  }
  if (config.methods !== undefined) {
    const methods = normalizeTokenList(config.methods)
    for (let i = 0; i < methods.length; i++) {
      if (!isValidHeaderValue(methods[i])) {
        throw new TypeError('Invalid CORS configuration: methods contain invalid header characters')
      }
    }
  }
  if (config.allowedHeaders !== undefined) {
    const headers = normalizeTokenList(config.allowedHeaders)
    for (let i = 0; i < headers.length; i++) {
      if (!isValidHeaderValue(headers[i])) {
        throw new TypeError(
          'Invalid CORS configuration: allowedHeaders contain invalid header characters',
        )
      }
    }
  }
  if (config.exposedHeaders !== undefined) {
    const headers = normalizeTokenList(config.exposedHeaders)
    for (let i = 0; i < headers.length; i++) {
      if (!isValidHeaderValue(headers[i])) {
        throw new TypeError(
          'Invalid CORS configuration: exposedHeaders contain invalid header characters',
        )
      }
    }
  }
  if (
    config.maxAge !== undefined &&
    (!Number.isFinite(config.maxAge) || config.maxAge < 0 || !Number.isInteger(config.maxAge))
  ) {
    throw new TypeError('Invalid CORS configuration: maxAge must be a non-negative integer')
  }
  if (
    config.optionsSuccessStatus !== undefined &&
    (!Number.isInteger(config.optionsSuccessStatus) ||
      config.optionsSuccessStatus < 200 ||
      config.optionsSuccessStatus > 599)
  ) {
    throw new TypeError(
      'Invalid CORS configuration: optionsSuccessStatus must be an HTTP status code (200-599)',
    )
  }
}

export interface CompiledCorsPolicy {
  readonly raw: Cors.Config
  readonly originMode: 'wildcard' | 'reflect' | 'disabled' | 'exact' | 'set' | 'fn'
  readonly exactOrigin?: string
  readonly originSet?: ReadonlySet<string>
  readonly originFn?: Cors.OriginPredicate
  readonly methodsHeader: string
  readonly allowedHeadersHeader?: string
  readonly exposedHeadersHeader?: string
  readonly credentials: boolean
  readonly maxAgeHeader?: string
  readonly optionsSuccessStatus: number
  readonly preflightContinue: boolean
}

/** Validates and compiles a `Cors.Config` into pre-formatted header values for fast per-request evaluation. */
export function compileCorsPolicy(config: Cors.Config = {}): CompiledCorsPolicy {
  validateCorsConfig(config)

  let originMode: CompiledCorsPolicy['originMode'] = 'wildcard'
  let exactOrigin: string | undefined
  let originSet: ReadonlySet<string> | undefined
  let originFn: Cors.OriginPredicate | undefined

  const origin = config.origin
  if (origin === undefined || origin === '*') {
    originMode = 'wildcard'
  } else if (origin === true) {
    originMode = 'reflect'
  } else if (origin === false) {
    originMode = 'disabled'
  } else if (typeof origin === 'string') {
    originMode = 'exact'
    exactOrigin = origin
  } else if (Array.isArray(origin)) {
    if (origin.includes('*')) {
      originMode = 'wildcard'
    } else {
      originMode = 'set'
      originSet = new Set(origin)
    }
  } else {
    originMode = 'fn'
    originFn = origin
  }

  const methodsList =
    config.methods !== undefined
      ? normalizeTokenList(config.methods).map((m) => m.toUpperCase())
      : DEFAULT_CORS_METHODS
  const methodsHeader = methodsList.join(', ')

  const allowedHeadersHeader =
    config.allowedHeaders !== undefined
      ? normalizeTokenList(config.allowedHeaders).join(', ')
      : undefined

  const exposedList =
    config.exposedHeaders !== undefined ? normalizeTokenList(config.exposedHeaders) : []
  const exposedHeadersHeader = exposedList.length > 0 ? exposedList.join(', ') : undefined

  const credentials = config.credentials ?? false
  const maxAgeHeader = config.maxAge !== undefined ? String(config.maxAge) : undefined
  const optionsSuccessStatus = config.optionsSuccessStatus ?? DEFAULT_OPTIONS_SUCCESS_STATUS
  const preflightContinue = config.preflightContinue ?? false

  return {
    raw: config,
    originMode,
    exactOrigin,
    originSet,
    originFn,
    methodsHeader,
    allowedHeadersHeader,
    exposedHeadersHeader,
    credentials,
    maxAgeHeader,
    optionsSuccessStatus,
    preflightContinue,
  }
}

function resolveAllowedOrigin(
  policy: CompiledCorsPolicy,
  requestOrigin: string,
  req: Request,
): string | undefined {
  if (!requestOrigin || !isValidHeaderValue(requestOrigin)) return undefined

  switch (policy.originMode) {
    case 'wildcard':
      return '*'
    case 'reflect':
      return requestOrigin
    case 'disabled':
      return undefined
    case 'exact':
      return policy.exactOrigin === requestOrigin ? requestOrigin : undefined
    case 'set':
      return policy.originSet!.has(requestOrigin) ? requestOrigin : undefined
    case 'fn': {
      const result = policy.originFn!(requestOrigin, req)
      if (result === true) return requestOrigin
      if (typeof result === 'string' && result.length > 0 && isValidHeaderValue(result)) {
        if (result === '*' && policy.credentials) return undefined
        return result
      }
      return undefined
    }
  }
}

function applyVary(headers: Headers, additions: readonly string[]): void {
  if (additions.length === 0) return
  const merged = mergeVary(headers.get('vary'), additions)
  if (merged.length > 0) {
    headers.set('vary', merged)
  }
}

function applyPreflightHeaders(
  policy: CompiledCorsPolicy,
  req: Request,
  res: Response,
  requestOrigin: string,
): void {
  const varyAdditions: string[] = ['Origin', 'Access-Control-Request-Method']
  const requestHeaders = req.headers.get('access-control-request-headers')
  if (policy.allowedHeadersHeader === undefined) {
    varyAdditions.push('Access-Control-Request-Headers')
  }
  applyVary(res.headers, varyAdditions)

  const allowOrigin = resolveAllowedOrigin(policy, requestOrigin, req)
  if (!allowOrigin) return

  res.headers.set('access-control-allow-origin', allowOrigin)
  if (policy.credentials) {
    res.headers.set('access-control-allow-credentials', 'true')
  }
  if (policy.methodsHeader.length > 0) {
    res.headers.set('access-control-allow-methods', policy.methodsHeader)
  }
  if (policy.allowedHeadersHeader !== undefined) {
    if (policy.allowedHeadersHeader.length > 0) {
      res.headers.set('access-control-allow-headers', policy.allowedHeadersHeader)
    }
  } else if (requestHeaders && isValidHeaderValue(requestHeaders)) {
    res.headers.set('access-control-allow-headers', requestHeaders)
  }
  if (policy.maxAgeHeader !== undefined) {
    res.headers.set('access-control-max-age', policy.maxAgeHeader)
  }
}

function applyActualHeaders(
  policy: CompiledCorsPolicy,
  req: Request,
  res: Response,
  requestOrigin: string | null,
): void {
  if (policy.originMode !== 'wildcard') {
    applyVary(res.headers, ['Origin'])
  }
  if (!requestOrigin) return

  const allowOrigin = resolveAllowedOrigin(policy, requestOrigin, req)
  if (!allowOrigin) return

  res.headers.set('access-control-allow-origin', allowOrigin)
  if (policy.credentials) {
    res.headers.set('access-control-allow-credentials', 'true')
  }
  if (policy.exposedHeadersHeader !== undefined) {
    res.headers.set('access-control-expose-headers', policy.exposedHeadersHeader)
  }
}

function mergeRoutePolicy(
  base: CompiledCorsPolicy,
  override: boolean | Cors.Config | undefined,
  cache: WeakMap<Cors.Config, CompiledCorsPolicy>,
): CompiledCorsPolicy | null {
  if (override === false) return null
  if (override === undefined || override === true) return base
  let compiled = cache.get(override)
  if (!compiled) {
    compiled = compileCorsPolicy({ ...base.raw, ...override })
    cache.set(override, compiled)
  }
  return compiled
}

function findMatchingRouteCors(
  server: Server,
  req: Request,
  methodLower: string,
): boolean | Cors.Config | undefined {
  for (const route of server.httpRoutes) {
    if (route.method !== 'all' && route.method !== methodLower) continue
    if (route.check(req) !== undefined) {
      return route.options.cors
    }
  }
  return undefined
}

interface RouteMatchTracker {
  matched: boolean
  cors?: boolean | Cors.Config
}

namespace Cors {
  export type OriginPredicate = (
    origin: string,
    req: Request,
  ) => boolean | string | null | undefined

  export type Origin = boolean | string | string[] | OriginPredicate

  export interface Config {
    /** Allowed origin(s): `'*'` (default), `true` (reflect request origin), `false` (disallow), exact origin string, list of origin strings, or predicate function. */
    origin?: Origin
    /** Allowed HTTP methods for preflight responses. Defaults to `GET, HEAD, PUT, PATCH, POST, DELETE`. */
    methods?: string | string[]
    /** Allowed request headers for preflight responses. When omitted, reflects `Access-Control-Request-Headers`. */
    allowedHeaders?: string | string[]
    /** Response headers exposed to browser JavaScript via `Access-Control-Expose-Headers`. */
    exposedHeaders?: string | string[]
    /** Whether to send `Access-Control-Allow-Credentials: true`. Cannot be combined with `origin: '*'`. */
    credentials?: boolean
    /** Preflight cache duration in seconds (`Access-Control-Max-Age`). */
    maxAge?: number
    /** HTTP status code returned for preflight responses. Defaults to `204`. */
    optionsSuccessStatus?: number
    /** Pass preflight `OPTIONS` requests to downstream handlers instead of ending with `optionsSuccessStatus`. Defaults to `false`. */
    preflightContinue?: boolean
  }
}

const Config: z<Cors.Config> = z.object({
  origin: z
    .union([z.boolean(), z.string(), z.array(z.string()), z.function()])
    .description(
      'Allowed origin(s). Defaults to `"*"`. Use `true` to reflect the request origin, `false` to disallow all cross-origin requests, a string or string array for exact matches, or a predicate function.',
    ),
  methods: z
    .union([z.string(), z.array(z.string())])
    .description('Allowed HTTP methods for CORS preflight responses.'),
  allowedHeaders: z
    .union([z.string(), z.array(z.string())])
    .description(
      'Allowed request headers for CORS preflight responses. Reflects `Access-Control-Request-Headers` when omitted.',
    ),
  exposedHeaders: z
    .union([z.string(), z.array(z.string())])
    .description(
      'Response headers exposed to browser clients via `Access-Control-Expose-Headers`.',
    ),
  credentials: z
    .boolean()
    .default(false)
    .description(
      'Set `Access-Control-Allow-Credentials: true`. Cannot be combined with wildcard `origin: "*"`.',
    ),
  maxAge: z
    .natural()
    .description(
      'Maximum age in seconds to cache CORS preflight responses (`Access-Control-Max-Age`).',
    ),
  optionsSuccessStatus: z
    .natural()
    .default(DEFAULT_OPTIONS_SUCCESS_STATUS)
    .description('HTTP status code used for successful CORS preflight responses.'),
  preflightContinue: z
    .boolean()
    .default(false)
    .description('Pass CORS preflight `OPTIONS` requests to downstream handlers.'),
})

/** Enforce CORS and preflight `OPTIONS` handling on `std:server`. */
const Cors = Component.define({
  name: 'server:cors',
  inject: ['std:server'],
  Config,
  apply(ctx, config: Cors.Config) {
    const basePolicy = compileCorsPolicy(config)
    const server = ctx['std:server']
    const routePolicyCache = new WeakMap<Cors.Config, CompiledCorsPolicy>()
    const trackers = new WeakMap<Response, RouteMatchTracker>()

    ctx.on('server/route-request', async (req, res, route, next) => {
      const tracker = trackers.get(res)
      if (tracker) {
        tracker.matched = true
        tracker.cors = route.options.cors
      }
      return next()
    })

    server.use(async (req, res, next) => {
      const requestOrigin = req.headers.get('origin')
      const requestMethod = req.headers.get('access-control-request-method')

      if (req.method === 'OPTIONS' && requestOrigin !== null && requestMethod !== null) {
        const targetMethod = requestMethod.trim().toLowerCase()
        let routeCors = findMatchingRouteCors(server, req, targetMethod)
        if (routeCors === undefined) {
          routeCors = findMatchingRouteCors(server, req, 'options')
        }
        const effective = mergeRoutePolicy(basePolicy, routeCors, routePolicyCache)
        if (!effective) {
          return next()
        }
        applyPreflightHeaders(effective, req, res, requestOrigin)
        if (effective.preflightContinue) {
          return next()
        }
        res.status = effective.optionsSuccessStatus
        return
      }

      const tracker: RouteMatchTracker = { matched: false }
      trackers.set(res, tracker)
      try {
        await next()
      } finally {
        const routeCors = tracker.matched
          ? tracker.cors
          : findMatchingRouteCors(server, req, req.method.toLowerCase())
        const effective = mergeRoutePolicy(basePolicy, routeCors, routePolicyCache)
        if (effective) {
          applyActualHeaders(effective, req, res, requestOrigin)
        }
      }
    })
  },
})

export default Cors

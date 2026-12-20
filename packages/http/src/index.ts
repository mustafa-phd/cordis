import { Context, Service } from 'cordis'
import type {} from '@cordisjs/logger'
import { Awaitable, Binary, defineProperty, Dict, isNullable } from 'cosmokit'
import fetchFile from '@cordisjs/fetch-file'
import z from 'schemastery'
import { parseEventStream } from './event-stream.ts'
import type { ServerSentEvent } from './event-stream.ts'
import { createNodeHttpTransport } from './transport.ts'
import type { HttpProxyScope, HttpTransport } from './transport.ts'

export * from './event-stream.ts'

declare module 'cordis' {
  interface Context {
    /**
     * HTTP and WebSocket client service.
     * @rename std.http
     */
    'std:http': Http
  }

  interface Intercept {
    http: Http.Intercept
  }

  interface Events {
    /**
     * Dispatched around outgoing HTTP requests before calling the HTTP transport.
     * @experimental
     * @dispatch cascade
     */
    'http/fetch'(
      this: Http,
      url: URL,
      init: Http.FetchInit,
      config: Http.Config,
      next: () => Promise<Response>,
    ): Promise<Response>
    /**
     * Dispatched around outgoing WebSocket connections before creating a WebSocket via the HTTP transport.
     * @experimental
     * @dispatch cascade
     */
    'http/websocket'(
      this: Http,
      url: URL,
      init: Http.WebSocketInit,
      config: Http.Config,
      next: () => WebSocket,
    ): WebSocket
  }
}

const kHttpError = Symbol.for('cordis.http.error')
const kHttpConfig = Symbol.for('cordis.http.config')
const kHttpMeta = Symbol.for('cordis.http.meta')

interface HttpRequestMeta {
  method: string
  url: string
}

let nextProxyRegistrationId = 0

interface ProxyRegistration {
  id: number
  resolver: Http.ProxyResolver
}

function sanitizeUrl(url: string | URL): string {
  if (typeof url === 'string') {
    try {
      return sanitizeUrl(new URL(url))
    } catch {
      return url
    }
  }
  if (!url.username && !url.password) return url.href
  const sanitized = new URL(url.href)
  sanitized.username = ''
  sanitized.password = ''
  return sanitized.href
}

const defaultPorts: Dict<string> = { 'http:': '80', 'https:': '443', 'ws:': '80', 'wss:': '443' }
const NO_PROXY_RE = /^(\[[\da-f:.]+\]|[\w.*\-\u0080-\uffff]+)(?::(\d+))?$/i
const DATA_URL_RE = /^data:([^,]*),(.*)$/
const PROXY_RESOLUTION_CACHE_LIMIT = 128

interface CompiledNoProxyRule {
  domain: string
  dotDomain: string
  port: number | undefined
}

interface CompiledNoProxy {
  frozen: boolean
  snapshot?: readonly string[]
  hasWildcard: boolean
  rules: readonly CompiledNoProxyRule[]
}

const compiledNoProxyCache = new WeakMap<readonly string[], CompiledNoProxy>()

function arraysEqual<T>(a: readonly T[] | undefined, b: readonly T[]): boolean {
  if (!a || a.length !== b.length) return false
  for (let i = 0; i < b.length; i++) {
    if (a[i] !== b[i]) return false
  }
  return true
}

function compileNoProxy(noProxy: readonly string[]): CompiledNoProxy {
  const cached = compiledNoProxyCache.get(noProxy)
  if (cached && (cached.frozen || arraysEqual(cached.snapshot, noProxy))) {
    return cached
  }
  const rules: CompiledNoProxyRule[] = []
  let hasWildcard = false
  for (let i = 0; i < noProxy.length; i++) {
    let entry = noProxy[i]
    if (entry === '*') {
      hasWildcard = true
      break
    }
    if (entry.indexOf(':') !== entry.lastIndexOf(':') && !entry.startsWith('[')) {
      entry = `[${entry}]`
    }
    const capture = NO_PROXY_RE.exec(entry)
    if (!capture) continue
    let domain: string
    try {
      domain = new URL(`http://${capture[1]}`).hostname.replace(/^\*?\./, '').replace(/\.$/, '')
    } catch {
      continue
    }
    rules.push({
      domain,
      dotDomain: `.${domain}`,
      port: capture[2] ? +capture[2] : undefined,
    })
  }
  const frozen = Object.isFrozen(noProxy)
  const compiled: CompiledNoProxy = {
    frozen,
    snapshot: frozen ? undefined : noProxy.slice(),
    hasWildcard,
    rules,
  }
  compiledNoProxyCache.set(noProxy, compiled)
  return compiled
}

function bypassProxy(url: URL, noProxy?: readonly string[]) {
  if (!noProxy || noProxy.length === 0) return false
  const compiled = compileNoProxy(noProxy)
  if (compiled.hasWildcard) return true
  const rawHostname = url.hostname
  const hostname = rawHostname.endsWith('.') ? rawHostname.slice(0, -1) : rawHostname
  const port = +(url.port || defaultPorts[url.protocol])
  const { rules } = compiled
  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i]
    if (rule.port !== undefined && rule.port !== port) continue
    if (hostname === rule.domain || hostname.endsWith(rule.dotDomain)) return true
  }
  return false
}

/**
 * Error thrown by `Http` on request timeouts, transport failures or rejected HTTP status codes.
 * @experimental
 */
export class HttpError extends Error {
  /** Test whether `error` is an `HttpError`, including across separate copies of `@cordisjs/http`. */
  static is(error: any): error is HttpError {
    return !!error?.[kHttpError]
  }

  /** Normalized HTTP method of the failed request, if known. */
  readonly method?: string
  /** Sanitized request URL of the failed request, if known. */
  readonly url?: string
  /** Numeric HTTP response status code, if a response was received. */
  readonly status?: number
  /** Configured request timeout in milliseconds, if the request timed out. */
  readonly timeout?: number

  constructor(
    message?: string,
    /** Error classification code, if applicable. */
    public code?: HttpError.Code,
    /** Fetch response associated with a status error, if any. */
    public response?: Response,
    options?: HttpError.Options,
  ) {
    super(message, options)
    if (options?.method !== undefined) this.method = options.method
    const url =
      options?.url !== undefined
        ? sanitizeUrl(options.url)
        : response?.url
          ? sanitizeUrl(response.url)
          : undefined
    if (url !== undefined) this.url = url
    const status = options?.status ?? response?.status
    if (status !== undefined) this.status = status
    if (options?.timeout !== undefined) this.timeout = options.timeout
  }
}

export namespace HttpError {
  /** Error classification code for `HttpError`. */
  export type Code = 'TIMEOUT' | 'STATUS_ERROR' | 'NETWORK_ERROR'

  /** Structured request and failure metadata attached to an `HttpError`. */
  export interface Metadata {
    /** Normalized HTTP method of the failed request. */
    method?: string
    /** Sanitized request URL of the failed request. */
    url?: string
    /** Numeric HTTP response status code, when a response was received. */
    status?: number
    /** Configured request timeout in milliseconds, when aborted due to timeout. */
    timeout?: number
  }

  /** Options accepted by `new HttpError()`. */
  export interface Options extends ErrorOptions, Metadata {}
}

Object.defineProperties(HttpError.prototype, {
  name: { value: 'HttpError', writable: true, configurable: true },
  [kHttpError]: { value: true },
})

/**
 * @see https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API/Using_Fetch
 */
function encodeRequest(data: any): [string | null, any] {
  if (data instanceof URLSearchParams) return [null, data]
  if (data instanceof ArrayBuffer) return [null, data]
  if (ArrayBuffer.isView(data)) return [null, data]
  if (data instanceof Blob) return [null, data]
  if (data instanceof FormData) return [null, data]
  if (data instanceof ReadableStream) return [null, data]
  return ['application/json', JSON.stringify(data)]
}

export namespace Http {
  export interface ResponseTypes {
    json: any
    text: string
    stream: ReadableStream
    'event-stream': ReadableStream<ServerSentEvent>
    blob: Blob
    formdata: FormData
    arraybuffer: ArrayBuffer
    headers: Headers
  }

  export interface Request1 {
    <K extends keyof ResponseTypes>(
      url: string | URL,
      config: Http.RequestConfig & { responseType: K },
    ): Promise<ResponseTypes[K]>
    <T = any>(
      url: string | URL,
      config: Http.RequestConfig & { responseType: Decoder<T> },
    ): Promise<T>
    <T = any>(url: string | URL, config?: Http.RequestConfig): Promise<T>
  }

  export interface Request2 {
    <K extends keyof ResponseTypes>(
      url: string | URL,
      data: any,
      config: Http.RequestConfig & { responseType: K },
    ): Promise<ResponseTypes[K]>
    <T = any>(
      url: string | URL,
      data: any,
      config: Http.RequestConfig & { responseType: Decoder<T> },
    ): Promise<T>
    <T = any>(url: string | URL, data?: any, config?: Http.RequestConfig): Promise<T>
  }

  /**
   * Opt-in retry policy for transient HTTP transport failures, timeouts, and retryable status codes.
   * @experimental
   */
  export interface RetryConfig {
    /** Maximum number of retry attempts after the initial request (0 disables retries). */
    maxRetries?: number
    /** Initial backoff delay in milliseconds before the first retry. Defaults to `200`. */
    delay?: number
    /** Maximum backoff delay in milliseconds (also caps `Retry-After` waits). Defaults to `10000`. */
    maxDelay?: number
    /** Exponential backoff multiplier applied per retry attempt. Defaults to `2`. */
    backoffFactor?: number
    /** HTTP methods eligible for automatic retry. Defaults to `['GET', 'HEAD', 'OPTIONS', 'PUT', 'DELETE']`. */
    methods?: string[]
    /** HTTP status codes eligible for automatic retry. Defaults to `[408, 429, 500, 502, 503, 504]`. */
    statusCodes?: number[]
  }

  export interface Intercept {
    /** Base URL against which relative request URLs are resolved. */
    baseUrl?: string
    /** Default request headers merged into outgoing requests. */
    headers?: Dict
    /** Request timeout in milliseconds before aborting with `HttpError('TIMEOUT')`. */
    timeout?: number
    /**
     * Proxy server URL whose scheme must be registered via `Http.proxy()`.
     * @experimental
     */
    proxyAgent?: string
    /**
     * Host patterns (such as `localhost`, `.example.com`, `127.0.0.1:8080`, or `*`) that bypass `proxyAgent`.
     * @experimental
     */
    noProxy?: string[]
    /**
     * Opt-in retry policy for transient HTTP failures. Disabled by default.
     * @experimental
     */
    retry?: RetryConfig
  }

  export interface Config extends Intercept {}

  /**
   * Per-request options accepted by `Http` calls and shorthand methods.
   * @experimental
   */
  export interface RequestConfig extends Config {
    /** HTTP method name; defaults to `'GET'`. */
    method?: string
    /** Query parameters appended to the resolved request URL. */
    params?: Dict
    /** Request payload; plain objects are JSON-encoded unless already a Fetch `BodyInit`. */
    data?: any
    /** Enable Fetch `keepalive` so the request may outlive the calling context. */
    keepAlive?: boolean
    /** Fetch redirect handling mode. */
    redirect?: RequestRedirect
    /** Abort signal to cancel the outgoing request. */
    signal?: AbortSignal
    /** Registered response decoder key or custom decoder function. */
    responseType?: keyof ResponseTypes | Decoder
    /** Predicate deciding whether an HTTP status code is accepted by shorthand methods (`get`, `post`, etc.). */
    validateStatus?: (status: number) => boolean
  }

  export interface Response<T = any> {
    url: string
    data: T
    status: number
    statusText: string
    headers: Headers
  }

  export interface HttpProxyDescriptor {
    type: 'http'
    url: string
  }

  export interface SocksProxyDescriptor {
    type: 'socks'
    version: 4 | 5
    host: string
    port: number
    dns: 'local' | 'remote'
    username?: string
    password?: string
    timeout?: number
  }

  export interface CustomProxyDescriptor {
    type: string
    [key: string]: unknown
  }

  export type ProxyDescriptor = HttpProxyDescriptor | SocksProxyDescriptor | CustomProxyDescriptor

  export type ProxyResolver = (url: URL) => ProxyDescriptor

  export interface FetchInit extends globalThis.RequestInit {
    /** Declarative proxy descriptor resolved from `proxyAgent` and `noProxy`, if any. */
    proxy?: ProxyDescriptor
    /** Fetch streaming request body duplex mode. */
    duplex?: 'half'
  }

  export interface WebSocketInit {
    /** Request headers sent during the WebSocket handshake. */
    headers?: globalThis.HeadersInit
    /** Subprotocols requested during the WebSocket handshake. */
    protocols?: string | string[]
    /** Declarative proxy descriptor resolved from `proxyAgent` and `noProxy`, if any. */
    proxy?: ProxyDescriptor
  }

  export interface AfterFetch {
    url: URL
    init: FetchInit
    config: RequestConfig
    response?: globalThis.Response
    error?: any
  }

  export type Decoder<T = any> = (raw: globalThis.Response) => Awaitable<T>
}

export interface FileOptions {
  timeout?: number | string
}

export interface Http {
  /** Perform an HTTP request and return the raw Fetch `Response`. */
  (url: string | URL, config?: Http.RequestConfig): Promise<Response>
  /** Send an HTTP GET request and decode the response body. */
  get: Http.Request1
  /** Send an HTTP DELETE request and decode the response body. */
  delete: Http.Request1
  /** Send an HTTP PATCH request with `data` and decode the response body. */
  patch: Http.Request2
  /** Send an HTTP POST request with `data` and decode the response body. */
  post: Http.Request2
  /** Send an HTTP PUT request with `data` and decode the response body. */
  put: Http.Request2
}

const normalizedMethods = new Set(['DELETE', 'GET', 'HEAD', 'OPTIONS', 'POST', 'PUT'])

/**
 * Normalize a method as `fetch()` does, so that the `http/fetch` listeners
 * receive the method that is sent.
 *
 * @see https://fetch.spec.whatwg.org/#concept-method-normalize
 */
function normalizeMethod(method: string) {
  const upper = method.toUpperCase()
  return normalizedMethods.has(upper) ? upper : method
}

// we don't use `raw.ok` because it may be a 3xx redirect
const validateStatus = (status: number) => status < 400

function isEmptyHeaders(source: Dict | Headers | undefined): boolean {
  if (!source) return true
  if (typeof (source as any)[Symbol.iterator] === 'function') {
    const iterator = (source as Iterable<unknown>)[Symbol.iterator]()
    const first = iterator.next()
    if (!first.done) {
      iterator.return?.()
      return false
    }
    return true
  }
  for (const key in source) {
    if (Object.prototype.hasOwnProperty.call(source, key)) return false
  }
  return true
}

function mergeSingleHeaders(source: Dict | Headers): Dict {
  if (source instanceof Headers) {
    const result: Dict = {}
    for (const [key, value] of source) {
      result[key] = value
    }
    return result
  }
  if (typeof (source as any)[Symbol.iterator] === 'function') {
    return mergeHeaders([source])
  }
  let firstKey: string | undefined
  let multi = false
  for (const key in source) {
    if (!Object.prototype.hasOwnProperty.call(source, key)) continue
    if (firstKey === undefined) {
      firstKey = key
    } else {
      multi = true
      break
    }
  }
  if (firstKey === undefined) return {}
  if (!multi) {
    const value = source[firstKey]
    return isNullable(value) ? {} : { [firstKey]: value }
  }
  return mergeHeaders([source])
}

function mergeHeaders(sources: readonly (Dict | Headers | undefined)[]): Dict {
  const result: Dict = {}
  const keys = new Map<string, string>()
  for (let i = 0; i < sources.length; i++) {
    const source = sources[i]
    if (!source) continue
    if (typeof (source as any)[Symbol.iterator] === 'function') {
      for (const [key, value] of source as Iterable<[string, any]>) {
        const lower = key.toLowerCase()
        const prev = keys.get(lower)
        if (prev !== undefined) {
          delete result[prev]
          keys.delete(lower)
        }
        if (!isNullable(value)) {
          result[key] = value
          keys.set(lower, key)
        }
      }
    } else {
      for (const key in source) {
        if (!Object.prototype.hasOwnProperty.call(source, key)) continue
        const value = source[key]
        const lower = key.toLowerCase()
        const prev = keys.get(lower)
        if (prev !== undefined) {
          delete result[prev]
          keys.delete(lower)
        }
        if (!isNullable(value)) {
          result[key] = value
          keys.set(lower, key)
        }
      }
    }
  }
  return result
}

const DEFAULT_RETRY_DELAY = 200
const DEFAULT_RETRY_MAX_DELAY = 10_000
const DEFAULT_RETRY_BACKOFF_FACTOR = 2
const DEFAULT_RETRY_METHODS = ['GET', 'HEAD', 'OPTIONS', 'PUT', 'DELETE'] as const
const DEFAULT_RETRY_STATUS_CODES = [408, 429, 500, 502, 503, 504] as const
const DEFAULT_RETRY_METHOD_SET: ReadonlySet<string> = new Set(DEFAULT_RETRY_METHODS)
const DEFAULT_RETRY_STATUS_CODE_SET: ReadonlySet<number> = new Set(DEFAULT_RETRY_STATUS_CODES)

interface ResolvedRetryPolicy {
  readonly maxRetries: number
  readonly delay: number
  readonly maxDelay: number
  readonly backoffFactor: number
  readonly statusCodes: ReadonlySet<number>
}

const DISABLED_RETRY_POLICY: ResolvedRetryPolicy = Object.freeze({
  maxRetries: 0,
  delay: DEFAULT_RETRY_DELAY,
  maxDelay: DEFAULT_RETRY_MAX_DELAY,
  backoffFactor: DEFAULT_RETRY_BACKOFF_FACTOR,
  statusCodes: Object.freeze(new Set<number>()),
})

interface CompiledRetryPolicy extends ResolvedRetryPolicy {
  readonly methods: ReadonlySet<string>
  readonly rawMaxRetries: number | undefined
  readonly rawDelay: number | undefined
  readonly rawMaxDelay: number | undefined
  readonly rawBackoffFactor: number | undefined
  readonly rawMethods: readonly string[] | undefined
  readonly methodsFrozen: boolean
  readonly methodsSnapshot?: readonly string[]
  readonly rawStatusCodes: readonly number[] | undefined
  readonly statusCodesFrozen: boolean
  readonly statusCodesSnapshot?: readonly number[]
}

const retryPolicyCache = new WeakMap<Http.RetryConfig, CompiledRetryPolicy>()

function compileRetryConfig(retry: Http.RetryConfig): CompiledRetryPolicy {
  const cached = retryPolicyCache.get(retry)
  if (
    cached &&
    cached.rawMaxRetries === retry.maxRetries &&
    cached.rawDelay === retry.delay &&
    cached.rawMaxDelay === retry.maxDelay &&
    cached.rawBackoffFactor === retry.backoffFactor &&
    cached.rawMethods === retry.methods &&
    cached.rawStatusCodes === retry.statusCodes &&
    (retry.methods === undefined ||
      cached.methodsFrozen ||
      arraysEqual(cached.methodsSnapshot, retry.methods)) &&
    (retry.statusCodes === undefined ||
      cached.statusCodesFrozen ||
      arraysEqual(cached.statusCodesSnapshot, retry.statusCodes))
  ) {
    return cached
  }
  const rawMax = retry.maxRetries ?? 0
  const maxRetries = Number.isFinite(rawMax) && rawMax > 0 ? Math.floor(rawMax) : 0
  const delay = Math.max(0, retry.delay ?? DEFAULT_RETRY_DELAY)
  const maxDelay = Math.max(0, retry.maxDelay ?? DEFAULT_RETRY_MAX_DELAY)
  const backoffFactor = Math.max(1, retry.backoffFactor ?? DEFAULT_RETRY_BACKOFF_FACTOR)
  let methods: ReadonlySet<string>
  if (retry.methods === undefined) {
    methods = DEFAULT_RETRY_METHOD_SET
  } else {
    const set = new Set<string>()
    for (let i = 0; i < retry.methods.length; i++) {
      set.add(retry.methods[i].toUpperCase())
    }
    methods = set
  }
  const statusCodes: ReadonlySet<number> =
    retry.statusCodes === undefined ? DEFAULT_RETRY_STATUS_CODE_SET : new Set(retry.statusCodes)
  const methodsFrozen = retry.methods !== undefined && Object.isFrozen(retry.methods)
  const statusCodesFrozen = retry.statusCodes !== undefined && Object.isFrozen(retry.statusCodes)
  const compiled: CompiledRetryPolicy = Object.freeze({
    maxRetries,
    delay,
    maxDelay,
    backoffFactor,
    methods,
    statusCodes,
    rawMaxRetries: retry.maxRetries,
    rawDelay: retry.delay,
    rawMaxDelay: retry.maxDelay,
    rawBackoffFactor: retry.backoffFactor,
    rawMethods: retry.methods,
    methodsFrozen,
    methodsSnapshot:
      retry.methods !== undefined && !methodsFrozen ? retry.methods.slice() : undefined,
    rawStatusCodes: retry.statusCodes,
    statusCodesFrozen,
    statusCodesSnapshot:
      retry.statusCodes !== undefined && !statusCodesFrozen ? retry.statusCodes.slice() : undefined,
  })
  retryPolicyCache.set(retry, compiled)
  return compiled
}

function resolveRetryPolicy(
  retry: Http.RetryConfig | undefined,
  method: string,
  body: unknown,
): ResolvedRetryPolicy {
  if (!retry || body instanceof ReadableStream) {
    return DISABLED_RETRY_POLICY
  }
  const compiled = compileRetryConfig(retry)
  if (compiled.maxRetries <= 0) {
    return DISABLED_RETRY_POLICY
  }
  if (!compiled.methods.has(method) && !compiled.methods.has(method.toUpperCase())) {
    return DISABLED_RETRY_POLICY
  }
  return compiled
}

function parseRetryAfter(value: string | null): number | undefined {
  if (!value) return undefined
  const trimmed = value.trim()
  if (!trimmed) return undefined
  if (/^\d+$/.test(trimmed)) {
    return Number.parseInt(trimmed, 10) * 1000
  }
  const dateMs = Date.parse(trimmed)
  if (!Number.isNaN(dateMs)) {
    return Math.max(0, dateMs - Date.now())
  }
  return undefined
}

function computeBackoffDelay(
  attempt: number,
  policy: ResolvedRetryPolicy,
  retryAfterHeader?: string | null,
): number {
  const retryAfterMs = parseRetryAfter(retryAfterHeader ?? null)
  if (retryAfterMs !== undefined) {
    return Math.min(retryAfterMs, policy.maxDelay)
  }
  return Math.min(policy.delay * policy.backoffFactor ** attempt, policy.maxDelay)
}

function sleepWithSignal(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.reject(signal.reason)
  if (ms <= 0) return Promise.resolve()
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer)
      reject(signal!.reason)
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

function mergeConfig<T extends Http.Config>(...configs: (T | undefined)[]): T {
  const result = Object.assign({}, ...configs) as T
  let headerCount = 0
  let singleHeaders: Dict | Headers | undefined
  let retry: Http.RetryConfig | undefined
  let retryCount = 0
  for (let i = 0; i < configs.length; i++) {
    const config = configs[i]
    if (!config) continue
    if (!isEmptyHeaders(config.headers)) {
      headerCount++
      singleHeaders = config.headers
    }
    if (config.retry) {
      retryCount++
      retry = retryCount === 1 ? config.retry : { ...retry, ...config.retry }
    }
  }
  if (headerCount === 0) {
    result.headers = {}
  } else if (headerCount === 1) {
    result.headers = mergeSingleHeaders(singleHeaders!)
  } else {
    const headerSources: (Dict | Headers | undefined)[] = []
    for (let i = 0; i < configs.length; i++) {
      const headers = configs[i]?.headers
      if (headers) headerSources.push(headers)
    }
    result.headers = mergeHeaders(headerSources)
  }
  if (retry !== undefined) {
    result.retry = retry
  } else {
    delete result.retry
  }
  return result
}

async function handleDataUrl(capture: RegExpExecArray, init: Http.FetchInit): Promise<Response> {
  if (init.method !== 'GET') {
    return new Response(null, { status: 405, statusText: 'Method Not Allowed' })
  }
  let [, type, data] = capture
  let bodyInit: BodyInit = data
  if (type.endsWith(';base64')) {
    type = type.slice(0, -7)
    bodyInit = Binary.fromBase64(data)
  } else {
    bodyInit = decodeURIComponent(data)
  }
  return new Response(bodyInit, {
    status: 200,
    statusText: 'OK',
    headers: { 'content-type': type },
  })
}

interface ResolvedProxyCacheEntry {
  registrationId: number
  scheme: string
  proxy: Http.ProxyDescriptor
  scope: HttpProxyScope
}

const retryConfigSchema: z<Http.RetryConfig> = z
  .object({
    maxRetries: z
      .natural()
      .description(
        'Maximum number of retry attempts after the initial request (0 disables retries).',
      ),
    delay: z
      .natural()
      .role('ms')
      .description('Initial backoff delay in milliseconds before the first retry.'),
    maxDelay: z.natural().role('ms').description('Maximum backoff delay in milliseconds.'),
    backoffFactor: z
      .number()
      .min(1)
      .description('Exponential backoff multiplier applied per retry attempt.'),
    methods: z
      .array(z.string().required())
      .description('HTTP methods eligible for automatic retry.'),
    statusCodes: z
      .array(z.natural())
      .description('HTTP status codes eligible for automatic retry.'),
  })
  .default(undefined as any)
  .description('Opt-in retry policy for transient HTTP failures.')

const baseConfigSchema = {
  headers: z.dict(z.string()).description('Default request headers merged into outgoing requests.'),
  timeout: z
    .natural()
    .role('ms')
    .description('The time to wait for a response before the request is aborted, in milliseconds.'),
  keepAlive: z
    .boolean()
    .description(
      'Set the `keepalive` option of `fetch()`, which allows the request to outlive the context that sends it.',
    ),
  proxyAgent: z
    .string()
    .description(
      'The URL of the proxy server, such as `http://127.0.0.1:7890`. Its protocol requires a proxy agent registered through `ctx.std.http.proxy()`.',
    ),
  noProxy: z
    .array(z.string().required())
    .description(
      'The hosts that bypass the proxy, such as `localhost`, `.example.com` or `127.0.0.1:8080`. A host matches its subdomains, and `*` matches every host.',
    ),
  retry: retryConfigSchema,
}

/** Callable HTTP and WebSocket client service supporting interceptable defaults, response decoders and custom proxy agents. */
export class Http extends Service<Http.Intercept> {
  static {
    for (const method of ['get', 'delete'] as const) {
      defineProperty(
        Http.prototype,
        method,
        async function (this: Http, url: string | URL, config?: Http.Config) {
          const response = await this(url, {
            method: method.toUpperCase(),
            validateStatus,
            ...config,
          })
          return this._decode(response)
        },
      )
    }

    for (const method of ['patch', 'post', 'put'] as const) {
      defineProperty(
        Http.prototype,
        method,
        async function (this: Http, url: string | URL, data?: any, config?: Http.Config) {
          const response = await this(url, {
            method: method.toUpperCase(),
            data,
            validateStatus,
            ...config,
          })
          return this._decode(response)
        },
      )
    }
  }

  /** Configuration schema for the `Http` service. */
  static Config: z<Http.Config> = z.object({
    ...baseConfigSchema,
  })

  /** Schema for `std:http` intercept configuration. */
  Config: z<Http.Config> = z.object({
    baseUrl: z
      .string()
      .description('The base URL against which relative request URLs are resolved.'),
    ...baseConfigSchema,
  })

  private _decoders: Dict = Object.create(null)
  private _proxies: Dict<ProxyRegistration> = Object.create(null)
  private _proxyCache = new Map<string, ResolvedProxyCacheEntry>()
  private _transport: HttpTransport

  constructor(
    ctx: Context,
    private config: Http.Config = {},
  ) {
    super(ctx, 'std:http')
    this._transport = createNodeHttpTransport()

    this.ctx.effect(
      () => () => {
        this._proxyCache.clear()
        this._transport.close?.()
      },
      'ctx.std.http.transport',
    )

    this.decoder('json', (raw) => raw.json())
    this.decoder('text', (raw) => raw.text())
    this.decoder('blob', (raw) => raw.blob())
    this.decoder('arraybuffer', (raw) => raw.arrayBuffer())
    this.decoder('formdata', (raw) => raw.formData())
    this.decoder('stream', (raw) => raw.body!)
    this.decoder('event-stream', (raw) => parseEventStream(raw.body))
    this.decoder('headers', (raw) => raw.headers)

    this.proxy(['http', 'https'], (url) => ({
      type: 'http',
      url: url.href,
    }))

    // file: and data: URLs
    // https://developer.mozilla.org/en-US/docs/Web/URI/Reference/Schemes/data
    this.ctx.on(
      'http/fetch',
      (url, init, _config, next) => {
        const { protocol } = url
        if (protocol === 'http:' || protocol === 'https:') return next()
        if (protocol === 'file:') {
          if (init.method !== 'GET') {
            return Promise.resolve(
              new Response(null, { status: 405, statusText: 'Method Not Allowed' }),
            )
          }
          return fetchFile(url, init, {
            download: true,
            onError: (error) => ctx.get('std:logger')?.error(error),
          })
        }
        if (protocol === 'data:') {
          // data:[<media-type>][;base64],<data>
          const capture = DATA_URL_RE.exec(url.href)
          if (!capture) return next()
          return handleDataUrl(capture, init)
        }
        return next()
      },
      { prepend: true },
    )
  }

  /**
   * Register a response decoder for `responseType`, returning a disposer.
   * @experimental
   */
  decoder<K extends keyof Http.ResponseTypes>(
    type: K,
    decoder: Http.Decoder<Http.ResponseTypes[K]>,
  ) {
    return this.ctx.effect(() => {
      this._decoders[type] = decoder
      return () => delete this._decoders[type]
    }, 'ctx.std.http.decoder()')
  }

  /**
   * Register a declarative proxy descriptor resolver for one or more URL schemes (without trailing `:`), returning a disposer.
   * @experimental
   */
  proxy(name: readonly string[], resolver: Http.ProxyResolver) {
    return this.ctx.effect(() => {
      const registration: ProxyRegistration = {
        id: ++nextProxyRegistrationId,
        resolver,
      }
      for (const key of name) {
        const prev = this._proxies[key]
        if (prev && prev !== registration) {
          this._evictProxyCache(prev.id, key)
          this._transport.evictProxy?.(prev.id, key)
        }
        this._proxies[key] = registration
      }
      return () => {
        this._evictProxyCache(registration.id)
        this._transport.evictProxy?.(registration.id)
        for (const key of name) {
          if (this._proxies[key] === registration) {
            delete this._proxies[key]
          }
        }
      }
    }, 'ctx.std.http.proxy()')
  }

  private _evictProxyCache(registrationId: number, scheme?: string) {
    for (const [key, entry] of this._proxyCache) {
      if (entry.registrationId !== registrationId) continue
      if (scheme !== undefined && entry.scheme !== scheme) continue
      this._proxyCache.delete(key)
    }
  }

  /**
   * Derive a child `Http` client with `config` merged over this instance's defaults.
   * @experimental
   */
  extend(config: Http.Config = {}) {
    return this[Service.extend]({
      config: mergeConfig(this.config, config),
    })
  }

  [Service.mergeIntercept](...values: Http.Intercept[]): Http.Intercept {
    return mergeConfig(this.config, ...values)
  }

  private resolveConfig(init?: Http.RequestConfig): Http.RequestConfig {
    return mergeConfig<Http.RequestConfig>(this[Service.resolveIntercept](), init)
  }

  private resolveURL(url: string | URL, config: Http.RequestConfig, isWebSocket = false) {
    try {
      url = new URL(url, config.baseUrl)
    } catch {
      // prettify the error message
      throw new TypeError(`Invalid URL: ${url}`)
    }
    if (isWebSocket) url.protocol = url.protocol.replace(/^http/, 'ws')
    for (const [key, value] of Object.entries(config.params ?? {})) {
      if (isNullable(value)) continue
      url.searchParams.append(key, value)
    }
    return url
  }

  private defaultDecoder(response: Response) {
    const type = response.headers.get('content-type')
    if (type?.startsWith('application/json')) {
      return response.json()
    } else if (type?.startsWith('text/')) {
      return response.text()
    } else {
      return response.arrayBuffer()
    }
  }

  async [Service.invoke](...args: any[]) {
    let method: string | undefined
    if (typeof args[1] === 'string' || args[1] instanceof URL) {
      method = args.shift()
    }
    const config = this.resolveConfig(args[1])
    const url = this.resolveURL(args[0], config)
    const displayUrl = sanitizeUrl(url)
    method = normalizeMethod(method ?? config.method ?? 'GET')

    if (config.signal?.aborted) {
      throw config.signal.reason
    }

    let encodedType: string | null = null
    let body: any = config.data
    if (config.data && typeof config.data === 'object') {
      ;[encodedType, body] = encodeRequest(config.data)
    }

    const retryPolicy = resolveRetryPolicy(config.retry, method, body)
    const resolvedProxy = this._resolveProxy(url, config)

    for (let attempt = 0; ; attempt++) {
      if (config.signal?.aborted) {
        throw config.signal.reason
      }

      let timer: ReturnType<typeof setTimeout> | undefined
      let signal = config.signal
      if (config.timeout) {
        const controller = new AbortController()
        timer = setTimeout(() => {
          controller.abort(
            new HttpError(
              `${method} ${displayUrl} timed out after ${config.timeout}ms`,
              'TIMEOUT',
              undefined,
              { method, url: displayUrl, timeout: config.timeout },
            ),
          )
        }, config.timeout)
        signal = signal ? AbortSignal.any([signal, controller.signal]) : controller.signal
      }

      let response: Response
      try {
        const headers = new Headers(config.headers)
        if (encodedType && !headers.has('content-type')) {
          headers.append('content-type', encodedType)
        }
        const init: Http.FetchInit = {
          method,
          headers,
          body,
          keepalive: config.keepAlive,
          redirect: config.redirect,
          signal,
        }

        if (init.body) {
          init.duplex = 'half'
        }

        if (resolvedProxy) init.proxy = resolvedProxy.proxy

        response = await this.ctx
          .cascade(this, 'http/fetch', url, init, config, () => {
            this.ctx.get('std:logger')?.('http:request').debug('%C %s', method, displayUrl)
            const scope =
              resolvedProxy && init.proxy === resolvedProxy.proxy ? resolvedProxy.scope : undefined
            return this._transport.fetch(url, init, scope)
          })
          .catch((cause) => {
            this.ctx
              .get('std:logger')?.('http:request')
              .debug('%C %s failed: %o', method, displayUrl, cause)
            if (config.signal?.aborted) throw config.signal.reason
            if (HttpError.is(cause)) throw cause
            throw new HttpError(`${method} ${displayUrl} failed`, 'NETWORK_ERROR', undefined, {
              method,
              url: displayUrl,
              cause,
            })
          })
      } catch (error) {
        clearTimeout(timer)
        if (
          !config.signal?.aborted &&
          attempt < retryPolicy.maxRetries &&
          HttpError.is(error) &&
          (error.code === 'NETWORK_ERROR' || error.code === 'TIMEOUT')
        ) {
          const waitMs = computeBackoffDelay(attempt, retryPolicy)
          this.ctx
            .get('std:logger')?.('http:request')
            .debug(
              '%C %s retrying in %dms (attempt %d/%d)',
              method,
              displayUrl,
              waitMs,
              attempt + 1,
              retryPolicy.maxRetries,
            )
          await sleepWithSignal(waitMs, config.signal)
          continue
        }
        throw error
      } finally {
        clearTimeout(timer)
      }

      this.ctx
        .get('std:logger')?.('http:response')
        .debug('%C %s %s %s', method, displayUrl, response.status, response.statusText)
      if (attempt < retryPolicy.maxRetries && retryPolicy.statusCodes.has(response.status)) {
        const waitMs = computeBackoffDelay(
          attempt,
          retryPolicy,
          response.headers.get('retry-after'),
        )
        response.body?.cancel().catch(() => {})
        this.ctx
          .get('std:logger')?.('http:request')
          .debug(
            '%C %s received %d, retrying in %dms (attempt %d/%d)',
            method,
            displayUrl,
            response.status,
            waitMs,
            attempt + 1,
            retryPolicy.maxRetries,
          )
        await sleepWithSignal(waitMs, config.signal)
        continue
      }
      response[kHttpConfig] = config
      response[kHttpMeta] = { method, url: displayUrl } satisfies HttpRequestMeta
      return response
    }
  }

  private _resolveProxy(
    url: URL,
    config: Http.Config,
  ): { proxy: Http.ProxyDescriptor; scope: HttpProxyScope } | undefined {
    const { proxyAgent } = config
    if (!proxyAgent || bypassProxy(url, config.noProxy)) return
    const cached = this._proxyCache.get(proxyAgent)
    if (cached && this._proxies[cached.scheme]?.id === cached.registrationId) {
      return cached
    }
    const proxyURL = new URL(proxyAgent)
    const scheme = proxyURL.protocol.slice(0, -1)
    const registration = this._proxies[scheme]
    if (!registration) throw new Error(`Cannot resolve proxy agent ${proxyURL}`)
    const entry: ResolvedProxyCacheEntry = {
      registrationId: registration.id,
      scheme,
      proxy: registration.resolver(proxyURL),
      scope: { registrationId: registration.id, scheme },
    }
    if (this._proxyCache.size >= PROXY_RESOLUTION_CACHE_LIMIT) {
      const oldestKey = this._proxyCache.keys().next().value
      if (oldestKey !== undefined) this._proxyCache.delete(oldestKey)
    }
    this._proxyCache.set(proxyAgent, entry)
    return entry
  }

  private async _decode(response: Response) {
    const config: Http.RequestConfig = response[kHttpConfig]
    const validateStatus = config.validateStatus ?? (() => true)
    if (!validateStatus(response.status)) {
      const meta: HttpRequestMeta | undefined = response[kHttpMeta]
      const method = meta?.method
      const displayUrl = meta?.url ?? (response.url ? sanitizeUrl(response.url) : undefined)
      const statusText = response.statusText.trim()
      const status = statusText ? `${response.status} ${statusText}` : `${response.status}`
      const message =
        method && displayUrl
          ? `${method} ${displayUrl} failed with status ${status}`
          : `HTTP request failed with status ${status}`
      throw new HttpError(message, 'STATUS_ERROR', response, {
        method,
        url: displayUrl,
        status: response.status,
      })
    }

    if (!config.responseType) {
      return this.defaultDecoder(response)
    }

    let decoder: Http.Decoder
    if (typeof config.responseType === 'function') {
      decoder = config.responseType
    } else {
      decoder = this._decoders[config.responseType]
      if (!decoder) {
        throw new TypeError(`Unknown responseType: ${config.responseType}`)
      }
    }
    return decoder(response)
  }

  /** Send an HTTP HEAD request and return the response `Headers`. */
  async head(url: string | URL, config?: Http.RequestConfig) {
    const response = await this(url, { method: 'HEAD', responseType: 'headers', ...config })
    return this._decode(response)
  }

  /** Open a context-scoped WebSocket connection that closes automatically when the calling fiber is disposed. */
  ws(url: string | URL, _config?: Http.Config) {
    const config = this.resolveConfig(_config)
    url = this.resolveURL(url, config, true)
    const headers = new Headers(config.headers)
    const init: Http.WebSocketInit = {
      headers,
    }

    const resolvedProxy = this._resolveProxy(url, config)
    if (resolvedProxy) init.proxy = resolvedProxy.proxy

    let socket!: WebSocket
    const dispose = this.ctx.effect(() => {
      socket = this.ctx.cascade(this, 'http/websocket', url, init, config, () => {
        this.ctx.get('std:logger')?.('http:ws').debug('connect %s', url.href)
        const scope =
          resolvedProxy && init.proxy === resolvedProxy.proxy ? resolvedProxy.scope : undefined
        return this._transport.websocket(url, init, scope)
      })
      return () => socket.close(1000, 'context disposed')
    }, 'new WebSocket()')
    socket.addEventListener('close', () => {
      dispose()
    })
    return socket
  }
}

export default Http

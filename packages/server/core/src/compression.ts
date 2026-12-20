import * as zlib from 'node:zlib'

/** Supported dynamic HTTP content encodings. */
export type ContentEncoding = 'br' | 'gzip' | 'deflate'

/** Default minimum response size in bytes before dynamic compression is applied. */
export const DEFAULT_COMPRESSION_THRESHOLD = 1024

/** Default preferred content encodings in server preference order. */
export const DEFAULT_COMPRESSION_ENCODINGS: readonly ContentEncoding[] = ['br', 'gzip', 'deflate']

export interface CompressionOptions {
  /** Minimum response size in bytes before dynamic compression is applied. Defaults to `1024`. */
  threshold?: number
  /** Preferred content encodings in server preference order. Defaults to `['br', 'gzip', 'deflate']`. */
  encodings?: ContentEncoding[]
  /**
   * Custom MIME type filter for compressible responses.
   * - Function receiving the normalized lowercase media type without parameters (e.g. `'application/json'`).
   * - Array of MIME types, type prefixes ending in `'/'` (e.g. `'text/'`), or structured syntax suffixes starting with `'+'` (e.g. `'+json'`).
   */
  filter?: ((contentType: string) => boolean) | string[]
}

/** Server-wide or per-route HTTP response compression configuration. */
export type CompressionConfig = boolean | CompressionOptions

export interface ResolvedCompressionConfig {
  readonly threshold: number
  readonly encodings: readonly ContentEncoding[]
  readonly filter?: ((contentType: string) => boolean) | readonly string[]
}

const VALID_ENCODINGS: ReadonlySet<string> = new Set<ContentEncoding>(['br', 'gzip', 'deflate'])

const COMPRESSIBLE_MIME_TYPES: ReadonlySet<string> = new Set([
  'application/ecmascript',
  'application/graphql',
  'application/javascript',
  'application/json',
  'application/ndjson',
  'application/rtf',
  'application/toml',
  'application/vnd.ms-fontobject',
  'application/wasm',
  'application/x-javascript',
  'application/x-ndjson',
  'application/x-www-form-urlencoded',
  'application/x-yaml',
  'application/xml',
  'application/yaml',
  'font/eot',
  'font/otf',
  'font/ttf',
  'image/bmp',
  'image/vnd.microsoft.icon',
  'image/x-icon',
])

const DEFAULT_RESOLVED_CONFIG: ResolvedCompressionConfig = {
  threshold: DEFAULT_COMPRESSION_THRESHOLD,
  encodings: DEFAULT_COMPRESSION_ENCODINGS,
}

function normalizeEncodings(
  encodings: readonly ContentEncoding[] | undefined,
): readonly ContentEncoding[] {
  if (!encodings) return DEFAULT_COMPRESSION_ENCODINGS
  const out: ContentEncoding[] = []
  for (let i = 0; i < encodings.length; i++) {
    const enc = encodings[i]
    if (VALID_ENCODINGS.has(enc) && !out.includes(enc)) {
      out.push(enc)
    }
  }
  return out
}

function normalizeThreshold(threshold: number | undefined, fallback: number): number {
  if (typeof threshold === 'number' && Number.isFinite(threshold) && threshold >= 0) {
    return threshold
  }
  return fallback
}

/** Resolve effective compression settings from server-wide and optional per-route config. */
export function resolveCompressionConfig(
  serverConfig: CompressionConfig | undefined,
  routeConfig?: CompressionConfig,
): ResolvedCompressionConfig | null {
  if (routeConfig === false) return null
  if (routeConfig === undefined) {
    if (serverConfig === false) return null
    if (serverConfig === undefined || serverConfig === true) return DEFAULT_RESOLVED_CONFIG
    const encodings = normalizeEncodings(serverConfig.encodings)
    if (encodings.length === 0) return null
    return {
      threshold: normalizeThreshold(serverConfig.threshold, DEFAULT_COMPRESSION_THRESHOLD),
      encodings,
      filter: serverConfig.filter,
    }
  }

  const base = typeof serverConfig === 'object' && serverConfig !== null ? serverConfig : undefined
  if (routeConfig === true) {
    if (!base) return DEFAULT_RESOLVED_CONFIG
    const encodings = normalizeEncodings(base.encodings)
    if (encodings.length === 0) return null
    return {
      threshold: normalizeThreshold(base.threshold, DEFAULT_COMPRESSION_THRESHOLD),
      encodings,
      filter: base.filter,
    }
  }

  const encodings = normalizeEncodings(routeConfig.encodings ?? base?.encodings)
  if (encodings.length === 0) return null
  return {
    threshold: normalizeThreshold(
      routeConfig.threshold,
      normalizeThreshold(base?.threshold, DEFAULT_COMPRESSION_THRESHOLD),
    ),
    encodings,
    filter: routeConfig.filter ?? base?.filter,
  }
}

/** Extract the normalized lowercase media type (without parameters) from a `Content-Type` header. */
export function extractMediaType(contentType: string): string {
  const semi = contentType.indexOf(';')
  const raw = semi === -1 ? contentType : contentType.slice(0, semi)
  return raw.trim().toLowerCase()
}

/** Determine whether a response `Content-Type` is eligible for dynamic compression. */
export function isCompressibleContentType(
  contentType: string | null,
  filter?: ((contentType: string) => boolean) | readonly string[],
  isStringBody = false,
): boolean {
  const mediaType = contentType ? extractMediaType(contentType) : isStringBody ? 'text/plain' : ''
  if (!mediaType) return false

  if (typeof filter === 'function') {
    return Boolean(filter(mediaType))
  }
  if (Array.isArray(filter)) {
    for (let i = 0; i < filter.length; i++) {
      const rule = filter[i].trim().toLowerCase()
      if (!rule) continue
      if (rule === mediaType) return true
      if (rule.charCodeAt(rule.length - 1) === 47 && mediaType.startsWith(rule)) return true
      if (rule.charCodeAt(0) === 43 && mediaType.endsWith(rule)) return true
    }
    return false
  }

  if (mediaType === 'text/event-stream') return false
  if (mediaType.startsWith('text/')) return true
  if (mediaType.endsWith('+json') || mediaType.endsWith('+xml')) return true
  return COMPRESSIBLE_MIME_TYPES.has(mediaType)
}

/** Check whether a `Cache-Control` header contains the `no-transform` directive (case-insensitive). */
export function hasNoTransform(cacheControl: string | null): boolean {
  if (!cacheControl) return false
  const len = cacheControl.length
  let start = 0
  while (start < len) {
    let comma = cacheControl.indexOf(',', start)
    if (comma === -1) comma = len

    let s = start
    let e = comma
    while (s < e && (cacheControl.charCodeAt(s) === 32 || cacheControl.charCodeAt(s) === 9)) s++
    const eq = cacheControl.indexOf('=', s)
    if (eq !== -1 && eq < e) e = eq
    while (
      e > s &&
      (cacheControl.charCodeAt(e - 1) === 32 || cacheControl.charCodeAt(e - 1) === 9)
    ) {
      e--
    }

    if (e - s === 12 && cacheControl.slice(s, e).toLowerCase() === 'no-transform') {
      return true
    }
    start = comma + 1
  }
  return false
}

/** Convert a strong ETag (`"..."`) to a weak ETag (`W/"..."`), leaving weak ETags unchanged. */
export function weakenEtag(etag: string): string {
  const trimmed = etag.trim()
  if (trimmed.length >= 2 && trimmed.charCodeAt(0) === 34) {
    return 'W/' + trimmed
  }
  return etag
}

/** Append a header field name to `Vary` without duplicating existing tokens or mutating `Vary: *`. */
export function appendVary(headers: Headers, field: string): void {
  const existing = headers.get('vary')
  if (!existing) {
    headers.set('vary', field)
    return
  }
  const target = field.toLowerCase()
  const len = existing.length
  let start = 0
  while (start < len) {
    let comma = existing.indexOf(',', start)
    if (comma === -1) comma = len

    let s = start
    let e = comma
    while (s < e && (existing.charCodeAt(s) === 32 || existing.charCodeAt(s) === 9)) s++
    while (e > s && (existing.charCodeAt(e - 1) === 32 || existing.charCodeAt(e - 1) === 9)) e--

    const tokenLen = e - s
    if (tokenLen === 1 && existing.charCodeAt(s) === 42) {
      return
    }
    if (tokenLen === target.length && existing.slice(s, e).toLowerCase() === target) {
      return
    }
    start = comma + 1
  }
  headers.set('vary', `${existing}, ${field}`)
}

/** Apply response header updates required before sending a dynamically compressed body. */
export function applyCompressionHeaders(headers: Headers, encoding: ContentEncoding): void {
  headers.delete('content-length')
  const etag = headers.get('etag')
  if (etag) {
    const weakened = weakenEtag(etag)
    if (weakened !== etag) {
      headers.set('etag', weakened)
    }
  }
  headers.set('content-encoding', encoding)
  appendVary(headers, 'Accept-Encoding')
}

/** Compress an in-memory buffer with the negotiated `node:zlib` algorithm. */
export function compressBuffer(
  encoding: ContentEncoding,
  data: Uint8Array | string,
  callback: (err: Error | null, result: Buffer) => void,
): void {
  if (encoding === 'br') {
    zlib.brotliCompress(data, callback)
  } else if (encoding === 'gzip') {
    zlib.gzip(data, callback)
  } else {
    zlib.deflate(data, callback)
  }
}

/** Create a streaming `node:zlib` compressor for the negotiated encoding. */
export function createCompressor(encoding: ContentEncoding) {
  if (encoding === 'br') {
    return zlib.createBrotliCompress()
  }
  if (encoding === 'gzip') {
    return zlib.createGzip()
  }
  return zlib.createDeflate()
}

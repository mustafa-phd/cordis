import { Component } from 'cordis'
import type {} from '@cordisjs/logger'
import { FsError, type Stats } from '@cordisjs/fs'
import type { Request } from '@cordisjs/server'
import { Dict } from 'cosmokit'
import { fileTypeFromStream } from 'file-type'
import { contentType } from 'mime-types'
import picomatch from 'picomatch'
import z from 'schemastery'

namespace Static {
  export interface Config {
    /** Root directory to serve, resolved against `ctx.std.fs.baseUrl`. */
    root: string
    /** `Content-Disposition` mode (`'attachment'` or `'inline'`); omitted when unset. */
    disposition?: 'attachment' | 'inline'
    /** Pass requests for missing files to the next route instead of responding with 404. */
    fallthrough?: boolean
    /** Glob patterns relative to `root` for files to exclude from serving. */
    exclude: string[]
    /** Index filenames tried in order when serving a directory. */
    index: string[]
    /** Redirect directory requests without a trailing slash with HTTP 301. */
    redirect: boolean
    /** Fallback extensions appended in order when a requested file is missing. */
    extensions: string[]
    /** Custom error pages relative to `root`, keyed by HTTP status code. */
    errorPages: Dict<string>
    /** Emit weak `ETag` headers and evaluate `If-None-Match` conditional requests. */
    etag: boolean
    /** Emit `Last-Modified` headers and evaluate `If-Modified-Since` conditional requests. */
    lastModified: boolean
    /** Emit `Cache-Control` headers using `maxAge` and `immutable`. */
    cacheControl: boolean
    /** `max-age` directive for `Cache-Control` in seconds. */
    maxAge: number
    /** Append the `immutable` directive to `Cache-Control`. */
    immutable: boolean
    /** Advertise `Accept-Ranges: bytes` and serve single byte-range requests with `206 Partial Content`. */
    acceptRanges: boolean
    /** Serve precompressed `.br` or `.gz` sibling files when accepted by the client. */
    preCompressed: boolean
    /** Fallback file relative to `root` served with status `200 OK` when a `GET` or `HEAD` request misses a file. */
    spaFallback?: string
  }
}

const Config: z<Static.Config> = z.object({
  root: z
    .string()
    .required()
    .description('The directory to serve, resolved against `ctx.std.fs.baseUrl`.'),
  disposition: z
    .union(['attachment', 'inline'])
    .description(
      'The `Content-Disposition` of the files: `attachment` for a download, and `inline` for display. Without it, none is sent.',
    ),
  fallthrough: z
    .boolean()
    .description(
      'Pass a request for a missing file to the next route, instead of responding with 404.',
    ),
  exclude: z
    .array(String)
    .description(
      'Files that are not served, in glob patterns relative to `root`. A request for such a file is answered as for a missing one.',
    ),
  index: z
    .array(String)
    .default(['index.html', 'index.htm'])
    .description('The files to serve for a request for a directory, in the order they are tried.'),
  redirect: z
    .boolean()
    .default(true)
    .description(
      'Redirect a request for a directory without a trailing slash to the path with one.',
    ),
  extensions: z
    .array(String)
    .description(
      'Extensions to append to the path of a missing file, in the order they are tried, such as `.html`.',
    ),
  errorPages: z
    .dict(String)
    .description(
      'The pages to serve for error statuses, keyed by status, in paths relative to `root`. A page is served with the status it stands for.',
    ),
  etag: z
    .boolean()
    .default(true)
    .description('Emit weak `ETag` headers and evaluate `If-None-Match` conditional requests.'),
  lastModified: z
    .boolean()
    .default(true)
    .description(
      'Emit `Last-Modified` headers and evaluate `If-Modified-Since` conditional requests.',
    ),
  cacheControl: z
    .boolean()
    .default(true)
    .description('Emit `Cache-Control` headers using `maxAge` and `immutable`.'),
  maxAge: z
    .natural()
    .default(0)
    .description('The `max-age` directive of `Cache-Control` in seconds.'),
  immutable: z
    .boolean()
    .default(false)
    .description('Append the `immutable` directive to `Cache-Control`.'),
  acceptRanges: z
    .boolean()
    .default(true)
    .description(
      'Advertise `Accept-Ranges: bytes` and serve single byte-range requests with `206 Partial Content`.',
    ),
  preCompressed: z
    .boolean()
    .default(true)
    .description('Serve precompressed `.br` or `.gz` sibling files when accepted by the client.'),
  spaFallback: z
    .string()
    .description(
      'Fallback file relative to `root` served with status `200 OK` when a `GET` or `HEAD` request misses a file.',
    ),
})

// encodes each segment of a decoded path, keeping `.` and `..` as dot segments
function encodePath(path: string) {
  return path.split('/').map(encodeURIComponent).join('/')
}

// collapses consecutive slashes while preserving a leading or single trailing slash
function collapseSlashes(path: string) {
  return path.replace(/\/{2,}/g, '/')
}

// normalizes a mounted route prefix to '' or a single-leading-slash path without trailing slashes
function normalizeRoutePrefix(prefix: string) {
  const collapsed = collapseSlashes(prefix).replace(/\/+$/, '')
  if (!collapsed) return ''
  return collapsed.startsWith('/') ? collapsed : '/' + collapsed
}

// builds a root-relative directory redirect Location from a route prefix and an already-encoded relative path
function buildRedirectLocation(prefix: string, relativePathname: string) {
  const normalizedPrefix = normalizeRoutePrefix(prefix)
  const normalizedRelative = collapseSlashes(relativePathname)
    .replace(/^\/+/, '')
    .replace(/\/+$/, '')
  const raw = normalizedRelative
    ? `${normalizedPrefix}/${normalizedRelative}/`
    : `${normalizedPrefix}/`
  const location = collapseSlashes(raw.replace(/\\/g, '%5C')).replace(/^\/+/, '/')
  if (!location.startsWith('/') || location.startsWith('//') || location.startsWith('/\\')) {
    return '/'
  }
  return location
}

// The status of a location that cannot be served. A location that is excluded
// or that names no readable file has no error.
function getStatus(error?: FsError): [status: number, statusText: string] {
  switch (error?.code) {
    case undefined:
    case 'NotFound':
    case 'NotADirectory':
    case 'IsADirectory':
    case 'InvalidPath':
      return [404, 'Not Found']
    case 'PermissionDenied':
      return [403, 'Forbidden']
    default:
      return [500, 'Internal Server Error']
  }
}

// Computes a weak ETag from `Stats.version` when available, or from `size` and `mtime`.
function computeEtag(stats: Stats, encoding?: string): string {
  const suffix = encoding ? `-${encoding}` : ''
  if (stats.version !== undefined) {
    return `W/"${encodeURIComponent(stats.version)}${suffix}"`
  }
  const mtimeMs = Number.isNaN(stats.mtime.getTime()) ? 0 : stats.mtime.getTime()
  return `W/"${stats.size.toString(16)}-${mtimeMs.toString(16)}${suffix}"`
}

interface PreCompressedCandidate {
  readonly encoding: 'br' | 'gzip'
  readonly ext: '.br' | '.gz'
}

const PRE_COMPRESSED_BR: PreCompressedCandidate = { encoding: 'br', ext: '.br' }
const PRE_COMPRESSED_GZIP: PreCompressedCandidate = { encoding: 'gzip', ext: '.gz' }

// Returns accepted precompressed candidates (`.br`, `.gz`) in negotiated client/server preference order.
function getPreCompressedCandidates(req: Request): readonly PreCompressedCandidate[] {
  const first = req.acceptsEncodings('br', 'gzip')
  if (!first) return []
  if (first === 'br') {
    return req.acceptsEncodings('gzip')
      ? [PRE_COMPRESSED_BR, PRE_COMPRESSED_GZIP]
      : [PRE_COMPRESSED_BR]
  }
  return req.acceptsEncodings('br')
    ? [PRE_COMPRESSED_GZIP, PRE_COMPRESSED_BR]
    : [PRE_COMPRESSED_GZIP]
}

// Appends `field` to `Vary` without duplicating existing tokens or mutating `Vary: *`.
function appendVary(headers: Headers, field: string): void {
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

// Formats a `Cache-Control` header value from `maxAge` (seconds) and `immutable`.
function buildCacheControl(maxAge: number, immutable: boolean): string {
  const seconds = Number.isFinite(maxAge) ? Math.max(0, Math.floor(maxAge)) : 0
  return immutable ? `public, max-age=${seconds}, immutable` : `public, max-age=${seconds}`
}

// Evaluates `If-None-Match` and `If-Modified-Since` per RFC 9110 Section 13.1.2-13.1.3.
function isFresh(reqHeaders: Headers, etag: string | undefined, mtime: Date | undefined): boolean {
  const ifNoneMatch = reqHeaders.get('if-none-match')
  if (ifNoneMatch !== null) {
    if (!etag) return false
    const trimmed = ifNoneMatch.trim()
    if (trimmed === '*') return true
    const targetOpaque = etag.replace(/^W\//, '')
    const tokens = trimmed.match(/(?:W\/)?"[^"]*"/g)
    if (!tokens) return false
    return tokens.some((token) => token.replace(/^W\//, '') === targetOpaque)
  }
  const ifModifiedSince = reqHeaders.get('if-modified-since')
  if (ifModifiedSince !== null && mtime && !Number.isNaN(mtime.getTime())) {
    const sinceMs = Date.parse(ifModifiedSince)
    if (!Number.isNaN(sinceMs)) {
      return Math.floor(mtime.getTime() / 1000) <= Math.floor(sinceMs / 1000)
    }
  }
  return false
}

type ParsedRange = { start: number; end: number } | 'unsatisfiable' | 'ignore'

// Parses a single byte-range from a `Range` header against `size` per RFC 9110 Section 14.1.2.
function parseRange(header: string, size: number): ParsedRange {
  const trimmed = header.trim()
  if (!/^bytes=/i.test(trimmed)) return 'ignore'
  const spec = trimmed.slice(6).trim()
  // Multi-range responses are out of scope; fall back to serving the full representation.
  if (spec.includes(',')) return 'ignore'
  const match = /^(\d*)-(\d*)$/.exec(spec)
  if (!match || (!match[1] && !match[2])) return 'unsatisfiable'
  if (size <= 0) return 'unsatisfiable'
  const [, startStr, endStr] = match
  if (startStr === '') {
    const suffix = Number(endStr)
    if (!Number.isSafeInteger(suffix) || suffix <= 0) return 'unsatisfiable'
    const start = Math.max(0, size - suffix)
    return { start, end: size - 1 }
  }
  const start = Number(startStr)
  if (!Number.isSafeInteger(start) || start < 0 || start >= size) return 'unsatisfiable'
  if (endStr === '') {
    return { start, end: size - 1 }
  }
  const end = Number(endStr)
  if (!Number.isSafeInteger(end) || end < start) return 'unsatisfiable'
  return { start, end: Math.min(end, size - 1) }
}

// Whether a missing request is an HTML navigation route eligible for `spaFallback`.
function isSpaRoute(req: Request, url: URL): boolean {
  if (!req.accepts('text/html')) return false
  const pathname = url.pathname
  if (pathname.endsWith('/')) return true
  const lastSegment = decodeURIComponent(pathname.slice(pathname.lastIndexOf('/') + 1))
  const mime = contentType(lastSegment)
  if (!mime) return true
  return mime.startsWith('text/html')
}

// Maximum bytes buffered while probing MIME type from the first open stream.
const MAX_PROBE_BYTES = 1024 * 1024

// Maximum number of concurrent filesystem metadata probes per request.
const MAX_PROBE_CONCURRENCY = 8

// Executes `tasks` with at most `limit` in-flight promises while preserving
// input index order in the returned array. When `shouldStop` returns `true`,
// no further queued tasks are started and all already in-flight tasks settle.
async function runBounded<T>(
  tasks: readonly (() => Promise<T>)[],
  limit: number,
  shouldStop?: (results: (T | undefined)[]) => boolean,
): Promise<(T | undefined)[]> {
  if (tasks.length === 0) return []
  if (tasks.length === 1) return [await tasks[0]()]

  const results: (T | undefined)[] = new Array(tasks.length)
  let nextIndex = 0
  let stopped = false
  let fatalError: unknown
  let hasFatalError = false

  const workerCount = Math.min(Math.max(1, limit), tasks.length)
  const workers = Array.from({ length: workerCount }, async () => {
    while (!stopped) {
      const index = nextIndex++
      if (index >= tasks.length) return
      try {
        results[index] = await tasks[index]()
      } catch (error) {
        if (!hasFatalError) {
          hasFatalError = true
          fatalError = error
        }
        stopped = true
        return
      }
      if (!stopped && shouldStop?.(results)) {
        stopped = true
        return
      }
    }
  })

  await Promise.all(workers)
  if (hasFatalError) throw fatalError
  return results
}

interface StreamProbeResult {
  mime?: string
  buffered: (Uint8Array | undefined)[]
  eof: boolean
  hasError: boolean
  error?: unknown
}

// Sniffs the MIME type from an already-opened stream reader without opening a
// second file stream. Pulled chunks are buffered up to `maxProbeBytes` for
// replay into the HTTP response body, and `reader` is intentionally kept open.
async function probeStreamMime(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  firstChunk: Uint8Array,
  maxProbeBytes = MAX_PROBE_BYTES,
): Promise<StreamProbeResult> {
  const buffered: (Uint8Array | undefined)[] = [firstChunk]
  let bufferedBytes = firstChunk.byteLength
  let eof = false
  let hasError = false
  let streamError: unknown
  let firstFed = false
  let cancelled = false
  let pendingRead: Promise<void> | undefined

  const probe = new ReadableStream<Uint8Array>(
    {
      pull(controller) {
        if (!firstFed) {
          firstFed = true
          controller.enqueue(firstChunk)
          return
        }
        if (bufferedBytes >= maxProbeBytes) {
          controller.close()
          return
        }
        const task = (async () => {
          let result: ReadableStreamReadResult<Uint8Array>
          try {
            result = await reader.read()
          } catch (error) {
            hasError = true
            streamError = error
            if (!cancelled) controller.error(error)
            return
          }
          if (result.done) {
            eof = true
            if (!cancelled) controller.close()
            return
          }
          buffered.push(result.value)
          bufferedBytes += result.value.byteLength
          if (!cancelled) controller.enqueue(result.value)
        })()
        pendingRead = task
        return task
      },
      cancel() {
        cancelled = true
      },
    },
    { highWaterMark: 0 },
  )

  let mime: string | undefined
  try {
    mime = (await fileTypeFromStream(probe))?.mime
  } catch {
    mime = undefined
  } finally {
    await pendingRead
  }

  return { mime, buffered, eof, hasError, error: streamError }
}

// Builds a response body stream that replays buffered probe chunks in order
// before surfacing any recorded probe error, EOF, or live chunks from `reader`.
function createReplayStream(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  probe: StreamProbeResult,
): ReadableStream<Uint8Array> {
  const { buffered } = probe
  let index = 0
  let { eof, hasError, error: streamError } = probe

  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (index < buffered.length) {
        const chunk = buffered[index]!
        buffered[index++] = undefined
        controller.enqueue(chunk)
        if (index === buffered.length && eof && !hasError) {
          controller.close()
        }
        return
      }
      if (hasError) {
        controller.error(streamError)
        return
      }
      if (eof) {
        controller.close()
        return
      }
      try {
        const { done, value } = await reader.read()
        if (done) {
          eof = true
          controller.close()
          return
        }
        controller.enqueue(value)
      } catch (error) {
        hasError = true
        streamError = error
        controller.error(error)
      }
    },
    cancel(reason) {
      buffered.length = 0
      index = 0
      if (!eof && !hasError) {
        return reader.cancel(reason)
      }
    },
  })
}

/** Serve static files from `std:fs` over `std:server`. */
const Static = Component.define({
  name: 'server:static',
  inject: ['std:server', 'std:fs'],
  Config,
  apply(ctx, config: Static.Config) {
    // the root as a base URL of `ctx.std.fs`, which names the directory that contains every location served
    // set by the intercept, which fails on a path without an outer base URL
    const root = ctx.intercept('std:fs', { baseUrl: config.root }).std.fs.baseUrl!
    root.pathname = collapseSlashes(root.pathname)
    const isExcluded = config.exclude.length
      ? picomatch(config.exclude, { dot: true })
      : () => false
    const cacheControlHeader = config.cacheControl
      ? buildCacheControl(config.maxAge, config.immutable)
      : undefined
    const encodedExtensions = config.extensions.map((ext) => encodeURIComponent(ext))

    // The location of a path under the root, or `undefined` outside of it. The
    // URL parser removes dot segments, and collapsing consecutive slashes ensures
    // every returned URL is canonical before containment, exclude checks, and reads.
    function locate(path: string, base = root) {
      const url = new URL(encodePath(path), base)
      url.pathname = collapseSlashes(url.pathname)
      if (url.href.startsWith(root.href)) return url
    }

    // the canonical path of a location relative to `base`, which the exclude patterns match
    function relativePath(url: URL, base = root) {
      if (url.href + '/' === base.href) return ''
      return collapseSlashes(
        decodeURIComponent(url.pathname.slice(base.pathname.length)).replace(/^\/+/, ''),
      )
    }

    const spaFallbackLocation = config.spaFallback ? locate(config.spaFallback) : undefined
    const spaFallbackEligible =
      spaFallbackLocation !== undefined && !isExcluded(relativePath(spaFallbackLocation))

    // whether `candidate` is `base` (with or without a trailing slash) or lies below it
    function isWithinRoot(candidate: URL, base: URL) {
      return candidate.href.startsWith(base.href) || candidate.href + '/' === base.href
    }

    // resolves `root` to its canonical directory URL with a trailing slash
    async function resolveCanonicalRoot() {
      const canonical = new URL(await ctx.std.fs.realpath(root))
      canonical.pathname = collapseSlashes(canonical.pathname)
      if (!canonical.pathname.endsWith('/')) canonical.pathname += '/'
      return canonical
    }

    // Component-scoped canonical root cache; cleared on rejection or stale mount/symlink errors.
    let canonicalRootPromise: Promise<URL> | undefined

    function invalidateCanonicalRoot(expected?: Promise<URL>) {
      if (!expected || canonicalRootPromise === expected) {
        canonicalRootPromise = undefined
      }
    }

    function getCanonicalRoot(): Promise<URL> {
      if (!canonicalRootPromise) {
        const promise = resolveCanonicalRoot().catch((error) => {
          invalidateCanonicalRoot(promise)
          throw error
        })
        canonicalRootPromise = promise
      }
      return canonicalRootPromise
    }

    // Rethrows non-`FsError` values, invalidates cached root and logs on 500-class errors, and returns the `FsError`.
    function handleFsError(error: unknown, expectedRoot?: Promise<URL>): FsError {
      if (!(error instanceof FsError)) throw error
      if (getStatus(error)[0] === 500) {
        invalidateCanonicalRoot(expectedRoot)
        ctx.get('std:logger')?.warn(error)
      }
      return error
    }

    // Resolves `url` to its canonical location and enforces canonical root
    // containment (and `config.exclude` when `checkExclude` is true).
    async function resolveTarget(
      url: URL,
      checkExclude: boolean,
    ): Promise<URL | FsError | undefined> {
      const rootPromise = getCanonicalRoot()
      const targetPromise = ctx.std.fs.realpath(url)
      let canonicalRoot: URL
      let canonical: URL
      try {
        const [resolvedRoot, resolvedTarget] = await Promise.all([rootPromise, targetPromise])
        canonicalRoot = resolvedRoot
        canonical = new URL(resolvedTarget)
      } catch (error) {
        rootPromise.catch(() => {})
        targetPromise.catch(() => {})
        const fsError = handleFsError(error, rootPromise)
        if (url.href === root.href) {
          invalidateCanonicalRoot(rootPromise)
        }
        return fsError
      }
      canonical.pathname = collapseSlashes(canonical.pathname)
      if (!isWithinRoot(canonical, canonicalRoot)) {
        // Re-verify canonical root once in case root itself is a symlink whose target changed.
        invalidateCanonicalRoot(rootPromise)
        try {
          canonicalRoot = await getCanonicalRoot()
        } catch (error) {
          return handleFsError(error)
        }
        if (!isWithinRoot(canonical, canonicalRoot)) {
          return new FsError(
            'PermissionDenied',
            url,
            `canonical path ${canonical.href} escapes root ${canonicalRoot.href}`,
          )
        }
      }
      if (checkExclude && isExcluded(relativePath(canonical, canonicalRoot))) {
        return undefined
      }
      return canonical
    }

    type ProbeOutcome =
      | { kind: 'file'; canonical: URL; stats: Stats }
      | { kind: 'excluded' }
      | { kind: 'error'; error: FsError }

    // Metadata-only probe (`realpath` + `stat`) that never opens a file stream.
    async function probeCandidate(url: URL, checkExclude: boolean): Promise<ProbeOutcome> {
      if (checkExclude && isExcluded(relativePath(url))) {
        return { kind: 'excluded' }
      }
      const target = await resolveTarget(url, checkExclude)
      if (target === undefined) {
        return { kind: 'excluded' }
      }
      if (target instanceof FsError) {
        return { kind: 'error', error: target }
      }
      let stats: Stats
      try {
        stats = await ctx.std.fs.stat(target)
      } catch (error) {
        return { kind: 'error', error: handleFsError(error) }
      }
      if (stats.type === 'directory') {
        return {
          kind: 'error',
          error: new FsError('IsADirectory', target, `is a directory: ${target.href}`),
        }
      }
      if (stats.type !== 'file') {
        return {
          kind: 'error',
          error: new FsError('InvalidPath', target, `not a regular file: ${target.href}`),
        }
      }
      return { kind: 'file', canonical: target, stats }
    }

    interface ReadOptions {
      disposition?: Static.Config['disposition']
      head?: boolean
      cache?: boolean
      range?: boolean
      checkExclude?: boolean
    }

    // Builds the HTTP response for a probed regular file, opening a stream only
    // when required (conditional 304, 416, and known-extension/empty HEAD perform zero reads).
    async function serveFile(
      url: URL,
      stats: Stats,
      req: Request,
      options: ReadOptions = {},
    ): Promise<Response | FsError> {
      const {
        disposition,
        head = false,
        cache = true,
        range: allowRange = true,
        checkExclude = true,
      } = options

      const filename = decodeURIComponent(url.pathname.slice(url.pathname.lastIndexOf('/') + 1))
      const hasRangeHeader = req.headers.get('range') !== null

      let servedUrl = url
      let servedStats = stats
      let preCompressedEncoding: 'br' | 'gzip' | undefined

      if (
        config.preCompressed &&
        !hasRangeHeader &&
        !filename.endsWith('.br') &&
        !filename.endsWith('.gz')
      ) {
        const candidates = getPreCompressedCandidates(req)
        for (let i = 0; i < candidates.length; i++) {
          const candidate = candidates[i]
          const siblingUrl = new URL(url.href + candidate.ext)
          const outcome = await probeCandidate(siblingUrl, checkExclude)
          if (outcome.kind === 'file') {
            servedUrl = outcome.canonical
            servedStats = outcome.stats
            preCompressedEncoding = candidate.encoding
            break
          }
        }
      }

      const headers = new Headers()
      if (preCompressedEncoding) {
        headers.set('content-encoding', preCompressedEncoding)
        appendVary(headers, 'Accept-Encoding')
      }
      if (cache) {
        const etag = config.etag ? computeEtag(servedStats, preCompressedEncoding) : undefined
        if (etag) headers.set('etag', etag)
        const hasValidMtime = !Number.isNaN(servedStats.mtime.getTime())
        if (config.lastModified && hasValidMtime) {
          headers.set('last-modified', servedStats.mtime.toUTCString())
        }
        if (cacheControlHeader !== undefined) {
          headers.set('cache-control', cacheControlHeader)
        }
        if (isFresh(req.headers, etag, config.lastModified ? servedStats.mtime : undefined)) {
          return new Response(null, { status: 304, statusText: 'Not Modified', headers })
        }
      }

      let byteRange: { start: number; end: number } | undefined
      if (allowRange && config.acceptRanges) {
        headers.set('accept-ranges', 'bytes')
        const rangeHeader = req.headers.get('range')
        if (rangeHeader !== null) {
          const parsed = parseRange(rangeHeader, servedStats.size)
          if (parsed === 'unsatisfiable') {
            headers.set('content-range', `bytes */${servedStats.size}`)
            return new Response(null, {
              status: 416,
              statusText: 'Range Not Satisfiable',
              headers,
            })
          }
          if (parsed !== 'ignore') {
            byteRange = parsed
          }
        }
      }

      const knownMime = contentType(filename)
      const contentLength = byteRange ? byteRange.end - byteRange.start + 1 : servedStats.size
      headers.set('content-length', String(contentLength))
      if (byteRange) {
        headers.set(
          'content-range',
          `bytes ${byteRange.start}-${byteRange.end}/${servedStats.size}`,
        )
      }
      if (disposition === 'attachment') {
        headers.set(
          'content-disposition',
          `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`,
        )
      } else if (disposition === 'inline') {
        headers.set('content-disposition', 'inline')
      }

      const status = byteRange ? 206 : 200
      const statusText = byteRange ? 'Partial Content' : 'OK'
      const fileRef = byteRange
        ? ctx.std.fs.file(servedUrl).slice(byteRange.start, byteRange.end + 1)
        : ctx.std.fs.file(servedUrl)

      if (knownMime) {
        headers.set('content-type', knownMime)
        return new Response(head ? null : fileRef.stream(), { status, statusText, headers })
      }
      if (preCompressedEncoding) {
        headers.set('content-type', 'application/octet-stream')
        return new Response(head ? null : fileRef.stream(), { status, statusText, headers })
      }
      if (head && contentLength === 0) {
        headers.set('content-type', 'application/octet-stream')
        return new Response(null, { status, statusText, headers })
      }

      let reader: ReadableStreamDefaultReader<Uint8Array>
      let first: ReadableStreamReadResult<Uint8Array>
      try {
        reader = fileRef.stream().getReader()
        first = await reader.read()
      } catch (error) {
        return handleFsError(error)
      }

      const probe = first.done ? undefined : await probeStreamMime(reader, first.value)
      headers.set('content-type', probe?.mime || 'application/octet-stream')

      if (head) {
        if (probe && !probe.eof && !probe.hasError) {
          await reader.cancel().catch(() => {})
        }
        return new Response(null, { status, statusText, headers })
      }

      const body = probe
        ? createReplayStream(reader, probe)
        : new ReadableStream<Uint8Array>({
            start(controller) {
              controller.close()
            },
          })
      return new Response(body, { status, statusText, headers })
    }

    // Builds the ordered candidate URLs for `url` and its configured extensions.
    function buildExtensionCandidates(url: URL): URL[] {
      const candidates: URL[] = [url]
      for (const encodedExt of encodedExtensions) {
        candidates.push(new URL(url.href + encodedExt))
      }
      return candidates
    }

    // Probes a file and its configured extension alternatives (plus an optional
    // speculative SPA fallback) in bounded parallel, then resolves the winner in
    // strict precedence order so only the winning candidate opens a file stream.
    async function tryFile(
      url: URL,
      req: Request,
      isHead: boolean,
      includeSpaFallback: boolean,
    ): Promise<{
      result: Response | FsError | undefined
      excluded: boolean
      spaFallbackOutcome?: ProbeOutcome
    }> {
      const candidates = buildExtensionCandidates(url)
      const extCount = candidates.length
      const hasSpaProbe =
        includeSpaFallback &&
        spaFallbackEligible &&
        spaFallbackLocation !== undefined &&
        !candidates.some((candidate) => candidate.href === spaFallbackLocation.href)
      if (hasSpaProbe) {
        candidates.push(spaFallbackLocation!)
      }

      const outcomes = await runBounded(
        candidates.map((candidate) => () => probeCandidate(candidate, true)),
        MAX_PROBE_CONCURRENCY,
        (results) => {
          const base = results[0]
          if (!base) return false
          if (base.kind === 'file') return true
          if (base.kind === 'error' && base.error.code === 'IsADirectory') return true
          for (let i = 1; i < extCount; i++) {
            const extOutcome = results[i]
            if (!extOutcome) return false
            if (extOutcome.kind === 'file') return true
          }
          return false
        },
      )

      const baseOutcome = outcomes[0]!
      let result: Response | FsError | undefined
      let excluded = false
      if (baseOutcome.kind === 'excluded') {
        excluded = true
      } else if (baseOutcome.kind === 'file') {
        result = await serveFile(baseOutcome.canonical, baseOutcome.stats, req, {
          disposition: config.disposition,
          head: isHead,
        })
        if (result instanceof Response) return { result, excluded: false }
      } else {
        result = baseOutcome.error
        if (result.code === 'IsADirectory') {
          return {
            result,
            excluded: false,
            spaFallbackOutcome: hasSpaProbe ? outcomes[extCount] : undefined,
          }
        }
      }

      for (let i = 1; i < extCount; i++) {
        const extOutcome = outcomes[i] ?? (await probeCandidate(candidates[i], true))
        if (extOutcome.kind !== 'file') continue
        const response = await serveFile(extOutcome.canonical, extOutcome.stats, req, {
          disposition: config.disposition,
          head: isHead,
        })
        if (response instanceof Response) return { result: response, excluded: false }
      }

      return {
        result,
        excluded,
        spaFallbackOutcome: hasSpaProbe ? outcomes[extCount] : undefined,
      }
    }

    const handle = async (
      req: Request & { params: { path?: string } },
      _res: unknown,
      next: () => Promise<Response | void>,
    ) => {
      const isHead = req.method === 'HEAD'
      const url = locate(req.params.path?.replace(/^\/+/, '') ?? '')
      let status: number, statusText: string
      let excluded = false
      let spaFallbackOutcome: ProbeOutcome | undefined
      const canSpaRoute = Boolean(spaFallbackEligible && url && isSpaRoute(req, url))

      if (!url) {
        status = 403
        statusText = 'Forbidden'
      } else if (url.pathname.endsWith('/')) {
        ;[status, statusText] = getStatus()
        const rel = relativePath(url)
        if (rel && isExcluded(rel)) {
          excluded = true
        } else {
          interface IndexGroup {
            valid: boolean
            start: number
            end: number
          }
          const groups: IndexGroup[] = []
          const probeUrls: URL[] = []
          for (const index of config.index) {
            const location = locate(index, url)
            if (!location) {
              groups.push({ valid: false, start: 0, end: 0 })
              continue
            }
            const start = probeUrls.length
            probeUrls.push(...buildExtensionCandidates(location))
            groups.push({ valid: true, start, end: probeUrls.length })
          }
          const hasSpaProbe =
            canSpaRoute &&
            spaFallbackLocation !== undefined &&
            !probeUrls.some((candidate) => candidate.href === spaFallbackLocation.href)
          const spaProbeIndex = hasSpaProbe ? probeUrls.length : -1
          if (hasSpaProbe) {
            probeUrls.push(spaFallbackLocation!)
          }

          const outcomes = await runBounded(
            probeUrls.map((candidate) => () => probeCandidate(candidate, true)),
            MAX_PROBE_CONCURRENCY,
            (results) => {
              for (const group of groups) {
                if (!group.valid) continue
                const base = results[group.start]
                if (!base) return false
                if (base.kind === 'file') return true
                if (base.kind === 'error' && base.error.code === 'IsADirectory') continue
                for (let i = group.start + 1; i < group.end; i++) {
                  const extOutcome = results[i]
                  if (!extOutcome) return false
                  if (extOutcome.kind === 'file') return true
                }
              }
              return false
            },
          )

          let allExcluded = config.index.length > 0
          for (const group of groups) {
            if (!group.valid) {
              allExcluded = false
              continue
            }
            const baseOutcome =
              outcomes[group.start] ?? (await probeCandidate(probeUrls[group.start], true))
            let groupExcluded = false
            if (baseOutcome.kind === 'file') {
              const response = await serveFile(baseOutcome.canonical, baseOutcome.stats, req, {
                disposition: config.disposition,
                head: isHead,
              })
              if (response instanceof Response) return response
            } else if (baseOutcome.kind === 'error' && baseOutcome.error.code === 'IsADirectory') {
              allExcluded = false
              continue
            } else if (baseOutcome.kind === 'excluded') {
              groupExcluded = true
            }

            for (let i = group.start + 1; i < group.end; i++) {
              const extOutcome = outcomes[i] ?? (await probeCandidate(probeUrls[i], true))
              if (extOutcome.kind !== 'file') continue
              const response = await serveFile(extOutcome.canonical, extOutcome.stats, req, {
                disposition: config.disposition,
                head: isHead,
              })
              if (response instanceof Response) return response
            }
            if (!groupExcluded) allExcluded = false
          }
          if (allExcluded) excluded = true
          if (hasSpaProbe) spaFallbackOutcome = outcomes[spaProbeIndex]
        }
      } else {
        const attempt = await tryFile(
          url,
          req,
          isHead,
          canSpaRoute && !isExcluded(relativePath(url)),
        )
        if (attempt.result instanceof Response) return attempt.result
        excluded = attempt.excluded
        spaFallbackOutcome = attempt.spaFallbackOutcome
        ;[status, statusText] = getStatus(attempt.result)
        if (attempt.result?.code === 'IsADirectory' && config.redirect && !req.path.endsWith('/')) {
          const location = buildRedirectLocation(
            route.config.path ?? '',
            url.pathname.slice(root.pathname.length),
          )
          return new Response(null, {
            status: 301,
            statusText: 'Moved Permanently',
            headers: { Location: location },
          })
        }
      }
      if (status === 404 && !excluded && canSpaRoute && spaFallbackLocation) {
        const fallbackOutcome =
          spaFallbackOutcome ?? (await probeCandidate(spaFallbackLocation, true))
        if (fallbackOutcome.kind === 'file') {
          const fallback = await serveFile(fallbackOutcome.canonical, fallbackOutcome.stats, req, {
            head: isHead,
          })
          if (fallback instanceof Response) return fallback
        }
      }
      if (status === 404 && config.fallthrough) return next()
      const errorPagePath = config.errorPages[status]
      if (errorPagePath) {
        const errorPageLocation = locate(errorPagePath)
        const errorPageOutcome =
          errorPageLocation && (await probeCandidate(errorPageLocation, false))
        const errorPage =
          errorPageOutcome?.kind === 'file'
            ? await serveFile(errorPageOutcome.canonical, errorPageOutcome.stats, req, {
                head: isHead,
                cache: false,
                range: false,
                checkExclude: false,
              })
            : undefined
        if (errorPage instanceof Response) {
          return new Response(isHead ? null : errorPage.body, {
            status,
            statusText,
            headers: errorPage.headers,
          })
        }
      }
      return new Response(null, { status, statusText })
    }

    const route = ctx.std.server.get('{/*path}', handle)
    ctx.std.server.head('{/*path}', handle)
  },
})

export default Static

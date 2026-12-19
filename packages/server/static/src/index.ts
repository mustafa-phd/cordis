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
function computeEtag(stats: Stats): string {
  if (stats.version !== undefined) {
    return `W/"${encodeURIComponent(stats.version)}"`
  }
  const mtimeMs = Number.isNaN(stats.mtime.getTime()) ? 0 : stats.mtime.getTime()
  return `W/"${stats.size.toString(16)}-${mtimeMs.toString(16)}"`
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

    // Resolves `url` to its canonical location and enforces canonical root
    // containment (and `config.exclude` when `checkExclude` is true).
    async function resolveTarget(
      url: URL,
      getCanonicalRoot: () => Promise<URL>,
      checkExclude: boolean,
    ): Promise<URL | FsError | undefined> {
      let canonicalRoot: URL
      let canonical: URL
      try {
        canonicalRoot = await getCanonicalRoot()
        canonical = new URL(await ctx.std.fs.realpath(url))
      } catch (error) {
        if (!(error instanceof FsError)) throw error
        if (getStatus(error)[0] === 500) ctx.get('std:logger')?.warn(error)
        return error
      }
      canonical.pathname = collapseSlashes(canonical.pathname)
      if (!isWithinRoot(canonical, canonicalRoot)) {
        return new FsError(
          'PermissionDenied',
          url,
          `canonical path ${canonical.href} escapes root ${canonicalRoot.href}`,
        )
      }
      if (checkExclude && isExcluded(relativePath(canonical, canonicalRoot))) {
        return undefined
      }
      return canonical
    }

    interface ReadOptions {
      disposition?: Static.Config['disposition']
      head?: boolean
      cache?: boolean
      range?: boolean
    }

    // The response of a file, or the error that prevents reading it. Metadata is
    // queried with `ctx.std.fs.stat()` before opening any stream so conditional
    // 304, 416, and known-extension HEAD requests perform zero file reads.
    async function read(
      url: URL,
      req: Request,
      options: ReadOptions = {},
    ): Promise<Response | FsError> {
      const { disposition, head = false, cache = true, range: allowRange = true } = options
      let stats: Stats
      try {
        stats = await ctx.std.fs.stat(url)
      } catch (error) {
        if (!(error instanceof FsError)) throw error
        if (getStatus(error)[0] === 500) ctx.get('std:logger')?.warn(error)
        return error
      }
      if (stats.type === 'directory') {
        return new FsError('IsADirectory', url, `is a directory: ${url.href}`)
      }
      if (stats.type !== 'file') {
        return new FsError('InvalidPath', url, `not a regular file: ${url.href}`)
      }

      const headers = new Headers()
      if (cache) {
        const etag = config.etag ? computeEtag(stats) : undefined
        if (etag) headers.set('etag', etag)
        const hasValidMtime = !Number.isNaN(stats.mtime.getTime())
        if (config.lastModified && hasValidMtime) {
          headers.set('last-modified', stats.mtime.toUTCString())
        }
        if (config.cacheControl) {
          headers.set('cache-control', buildCacheControl(config.maxAge, config.immutable))
        }
        if (isFresh(req.headers, etag, config.lastModified ? stats.mtime : undefined)) {
          return new Response(null, { status: 304, statusText: 'Not Modified', headers })
        }
      }

      let byteRange: { start: number; end: number } | undefined
      if (allowRange && config.acceptRanges) {
        headers.set('accept-ranges', 'bytes')
        const rangeHeader = req.headers.get('range')
        if (rangeHeader !== null) {
          const parsed = parseRange(rangeHeader, stats.size)
          if (parsed === 'unsatisfiable') {
            headers.set('content-range', `bytes */${stats.size}`)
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

      const filename = decodeURIComponent(url.pathname.slice(url.pathname.lastIndexOf('/') + 1))
      const knownMime = contentType(filename)
      const contentLength = byteRange ? byteRange.end - byteRange.start + 1 : stats.size
      headers.set('content-length', String(contentLength))
      if (byteRange) {
        headers.set('content-range', `bytes ${byteRange.start}-${byteRange.end}/${stats.size}`)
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
        ? ctx.std.fs.file(url).slice(byteRange.start, byteRange.end + 1)
        : ctx.std.fs.file(url)

      if (head) {
        if (knownMime || contentLength === 0) {
          headers.set('content-type', knownMime || 'application/octet-stream')
          return new Response(null, { status, statusText, headers })
        }
        let reader: ReadableStreamDefaultReader<Uint8Array>
        let first: ReadableStreamReadResult<Uint8Array>
        try {
          reader = fileRef.stream().getReader()
          first = await reader.read()
        } catch (error) {
          if (!(error instanceof FsError)) throw error
          if (getStatus(error)[0] === 500) ctx.get('std:logger')?.warn(error)
          return error
        }
        let mime: string | undefined
        if (!first.done) {
          const probe = await probeStreamMime(reader, first.value)
          mime = probe.mime
          if (!probe.eof && !probe.hasError) {
            await reader.cancel().catch(() => {})
          }
        }
        headers.set('content-type', mime || 'application/octet-stream')
        return new Response(null, { status, statusText, headers })
      }

      if (knownMime) {
        headers.set('content-type', knownMime)
        return new Response(fileRef.stream(), { status, statusText, headers })
      }

      let reader: ReadableStreamDefaultReader<Uint8Array>
      let first: ReadableStreamReadResult<Uint8Array>
      try {
        reader = fileRef.stream().getReader()
        first = await reader.read()
      } catch (error) {
        if (!(error instanceof FsError)) throw error
        if (getStatus(error)[0] === 500) ctx.get('std:logger')?.warn(error)
        return error
      }
      let mime: string | undefined
      let body: ReadableStream<Uint8Array>
      if (first.done) {
        body = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.close()
          },
        })
      } else {
        const probe = await probeStreamMime(reader, first.value)
        mime = probe.mime
        body = createReplayStream(reader, probe)
      }
      headers.set('content-type', mime || 'application/octet-stream')
      return new Response(body, { status, statusText, headers })
    }

    // A file and its alternatives with the configured extensions, which apply to
    // a missing file but not to a directory. The error is that of the file
    // itself, and absent if it is excluded.
    async function tryFile(
      url: URL,
      req: Request,
      isHead: boolean,
      getCanonicalRoot: () => Promise<URL>,
    ): Promise<{ result: Response | FsError | undefined; excluded: boolean }> {
      let result: Response | FsError | undefined
      let excluded = false
      if (isExcluded(relativePath(url))) {
        excluded = true
      } else {
        const target = await resolveTarget(url, getCanonicalRoot, true)
        if (target === undefined) {
          excluded = true
        } else {
          result =
            target instanceof URL
              ? await read(target, req, { disposition: config.disposition, head: isHead })
              : target
          if (result instanceof Response) return { result, excluded: false }
          if (result?.code === 'IsADirectory') return { result, excluded: false }
        }
      }
      for (const ext of config.extensions) {
        const candidate = new URL(url.href + encodeURIComponent(ext))
        if (isExcluded(relativePath(candidate))) continue
        const target = await resolveTarget(candidate, getCanonicalRoot, true)
        const response =
          target instanceof URL
            ? await read(target, req, { disposition: config.disposition, head: isHead })
            : undefined
        if (response instanceof Response) return { result: response, excluded: false }
      }
      return { result, excluded }
    }

    const handle = async (
      req: Request & { params: { path?: string } },
      _res: unknown,
      next: () => Promise<Response | void>,
    ) => {
      const isHead = req.method === 'HEAD'
      const url = locate(req.params.path?.replace(/^\/+/, '') ?? '')
      let canonicalRootPromise: Promise<URL> | undefined
      const getCanonicalRoot = () => (canonicalRootPromise ??= resolveCanonicalRoot())
      let status: number, statusText: string
      let excluded = false
      if (!url) {
        status = 403
        statusText = 'Forbidden'
      } else if (url.pathname.endsWith('/')) {
        ;[status, statusText] = getStatus()
        const rel = relativePath(url)
        if (rel && isExcluded(rel)) {
          excluded = true
        } else {
          let allExcluded = config.index.length > 0
          for (const index of config.index) {
            const location = locate(index, url)
            if (!location) {
              allExcluded = false
              continue
            }
            const attempt = await tryFile(location, req, isHead, getCanonicalRoot)
            if (attempt.result instanceof Response) return attempt.result
            if (!attempt.excluded) allExcluded = false
          }
          if (allExcluded) excluded = true
        }
      } else {
        const attempt = await tryFile(url, req, isHead, getCanonicalRoot)
        if (attempt.result instanceof Response) return attempt.result
        excluded = attempt.excluded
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
      if (status === 404 && !excluded && config.spaFallback && url && isSpaRoute(req, url)) {
        const fallbackLocation = locate(config.spaFallback)
        if (fallbackLocation && !isExcluded(relativePath(fallbackLocation))) {
          const fallbackTarget = await resolveTarget(fallbackLocation, getCanonicalRoot, true)
          const fallback =
            fallbackTarget instanceof URL
              ? await read(fallbackTarget, req, { head: isHead })
              : undefined
          if (fallback instanceof Response) return fallback
        }
      }
      if (status === 404 && config.fallthrough) return next()
      const errorPagePath = config.errorPages[status]
      if (errorPagePath) {
        const errorPageLocation = locate(errorPagePath)
        const errorPageTarget =
          errorPageLocation && (await resolveTarget(errorPageLocation, getCanonicalRoot, false))
        const errorPage =
          errorPageTarget instanceof URL
            ? await read(errorPageTarget, req, {
                head: isHead,
                cache: false,
                range: false,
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

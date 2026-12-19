import { Component } from 'cordis'
import type {} from '@cordisjs/logger'
import { FsError } from '@cordisjs/fs'
import type {} from '@cordisjs/server'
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

    // The response of a file, or the error that prevents reading it. The status is
    // known only after the first chunk, since a provider reports a failure through
    // the stream. `disposition` sets the content disposition when it is given.
    async function read(
      url: URL,
      disposition?: Static.Config['disposition'],
    ): Promise<Response | FsError> {
      let reader: ReadableStreamDefaultReader<Uint8Array>
      let first: ReadableStreamReadResult<Uint8Array>
      try {
        reader = ctx.std.fs.file(url).stream().getReader()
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
      const filename = decodeURIComponent(url.pathname.slice(url.pathname.lastIndexOf('/') + 1))
      const headers = new Headers({
        'content-type': mime || contentType(filename) || 'application/octet-stream',
      })
      if (disposition === 'attachment') {
        headers.set(
          'content-disposition',
          `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`,
        )
      } else if (disposition === 'inline') {
        headers.set('content-disposition', 'inline')
      }
      return new Response(body, { status: 200, statusText: 'OK', headers })
    }

    // A file and its alternatives with the configured extensions, which apply to
    // a missing file but not to a directory. The error is that of the file
    // itself, and absent if it is excluded.
    async function tryFile(
      url: URL,
      getCanonicalRoot: () => Promise<URL>,
    ): Promise<Response | FsError | undefined> {
      let result: Response | FsError | undefined
      if (!isExcluded(relativePath(url))) {
        const target = await resolveTarget(url, getCanonicalRoot, true)
        result = target instanceof URL ? await read(target, config.disposition) : target
        if (result instanceof Response) return result
        if (result?.code === 'IsADirectory') return result
      }
      for (const ext of config.extensions) {
        const candidate = new URL(url.href + encodeURIComponent(ext))
        if (isExcluded(relativePath(candidate))) continue
        const target = await resolveTarget(candidate, getCanonicalRoot, true)
        const response = target instanceof URL ? await read(target, config.disposition) : undefined
        if (response instanceof Response) return response
      }
      return result
    }

    const route = ctx.std.server.get('{/*path}', async (req, res, next) => {
      const url = locate(req.params.path?.replace(/^\/+/, '') ?? '')
      let canonicalRootPromise: Promise<URL> | undefined
      const getCanonicalRoot = () => (canonicalRootPromise ??= resolveCanonicalRoot())
      let status: number, statusText: string
      if (!url) {
        status = 403
        statusText = 'Forbidden'
      } else if (url.pathname.endsWith('/')) {
        ;[status, statusText] = getStatus()
        for (const index of config.index) {
          const location = locate(index, url)
          const response = location && (await tryFile(location, getCanonicalRoot))
          if (response instanceof Response) return response
        }
      } else {
        const result = await tryFile(url, getCanonicalRoot)
        if (result instanceof Response) return result
        ;[status, statusText] = getStatus(result)
        if (result?.code === 'IsADirectory' && config.redirect && !req.path.endsWith('/')) {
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
      if (status === 404 && config.fallthrough) return next()
      const errorPagePath = config.errorPages[status]
      if (errorPagePath) {
        const errorPageLocation = locate(errorPagePath)
        const errorPageTarget =
          errorPageLocation && (await resolveTarget(errorPageLocation, getCanonicalRoot, false))
        const errorPage = errorPageTarget instanceof URL ? await read(errorPageTarget) : undefined
        if (errorPage instanceof Response) {
          return new Response(errorPage.body, {
            status,
            statusText,
            headers: errorPage.headers,
          })
        }
      }
      return new Response(null, { status, statusText })
    })
  },
})

export default Static

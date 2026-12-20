import { Context } from 'cordis'
import * as fs from 'node:fs/promises'
import * as http from 'node:http'
import * as os from 'node:os'
import * as path from 'node:path'
import { pathToFileURL } from 'node:url'
import * as zlib from 'node:zlib'
import { afterEach, describe, expect, it } from 'vitest'
import Fs from '@cordisjs/fs'
import MemoryFs from '@cordisjs/fs-memory'
import NodeFs from '@cordisjs/fs-node'
import Server from '@cordisjs/server'
import Static from '../src/index.ts'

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
  requestPath: string,
  options: { method?: string; headers?: http.OutgoingHttpHeaders } = {},
): Promise<RawResponse> {
  const { hostname, port } = new URL(baseUrl)
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname,
        port,
        path: requestPath,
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

async function setupMemory(files: MemoryFs.Tree, config: Partial<Static.Config> = {}) {
  const ctx = new Context()
  await ctx.use(Fs, { baseUrl: 'memory:///' })
  await ctx.use(MemoryFs, { files: { site: files } })
  await ctx.use(Server, {
    host: '127.0.0.1',
    port: 0,
  })
  await ctx.use(Static, {
    root: 'memory:///site/',
    ...config,
  } as Static.Config)
  return { ctx, url: ctx.std.server.publicUrl }
}

describe('@cordisjs/server-static preCompressed', () => {
  let ctx: Context | undefined
  let tmpDir: string | undefined

  afterEach(async () => {
    await ctx?.fiber.dispose()
    ctx = undefined
    if (tmpDir) {
      await fs.rm(tmpDir, { recursive: true, force: true })
      tmpDir = undefined
    }
    await sleep()
  })

  it('serves .br and .gz sibling files in negotiated order without double-compressing', async () => {
    const jsSource = 'export const greeting = "hello precompressed static assets";\n'.repeat(40)
    const brBytes = zlib.brotliCompressSync(Buffer.from(jsSource))
    const gzBytes = zlib.gzipSync(Buffer.from(jsSource))

    const setupResult = await setupMemory({
      'app.js': jsSource,
      'app.js.br': brBytes,
      'app.js.gz': gzBytes,
      'only-gz.js': jsSource,
      'only-gz.js.gz': gzBytes,
    })
    ctx = setupResult.ctx
    const { url } = setupResult

    // Prefer br when br and gzip have equal quality
    const brRes = await rawRequest(url, '/app.js', {
      headers: { 'accept-encoding': 'gzip, br' },
    })
    expect(brRes.status).toBe(200)
    expect(brRes.headers['content-type']).toBe('application/javascript; charset=utf-8')
    expect(brRes.headers['content-encoding']).toBe('br')
    expect(brRes.headers['content-length']).toBe(String(brBytes.byteLength))
    expect(brRes.headers['vary']).toBe('Accept-Encoding')
    expect(brRes.body.equals(brBytes)).toBe(true)
    expect(zlib.brotliDecompressSync(brRes.body).toString('utf8')).toBe(jsSource)

    // Respect higher client qvalue for gzip over br
    const gzRes = await rawRequest(url, '/app.js', {
      headers: { 'accept-encoding': 'gzip;q=1.0, br;q=0.5' },
    })
    expect(gzRes.status).toBe(200)
    expect(gzRes.headers['content-type']).toBe('application/javascript; charset=utf-8')
    expect(gzRes.headers['content-encoding']).toBe('gzip')
    expect(gzRes.headers['content-length']).toBe(String(gzBytes.byteLength))
    expect(gzRes.headers['vary']).toBe('Accept-Encoding')
    expect(gzRes.body.equals(gzBytes)).toBe(true)
    expect(zlib.gunzipSync(gzRes.body).toString('utf8')).toBe(jsSource)

    // Fall back to .gz when .br does not exist
    const fallbackGzRes = await rawRequest(url, '/only-gz.js', {
      headers: { 'accept-encoding': 'br, gzip' },
    })
    expect(fallbackGzRes.status).toBe(200)
    expect(fallbackGzRes.headers['content-encoding']).toBe('gzip')
    expect(fallbackGzRes.body.equals(gzBytes)).toBe(true)

    // Serve uncompressed when Accept-Encoding is identity, with distinct ETag
    const rawRes = await rawRequest(url, '/app.js', {
      headers: { 'accept-encoding': 'identity' },
    })
    expect(rawRes.status).toBe(200)
    expect(rawRes.headers['content-encoding']).toBeUndefined()
    expect(rawRes.body.toString('utf8')).toBe(jsSource)

    // Distinct ETags across br, gzip, and uncompressed
    expect(brRes.headers['etag']).toBeTruthy()
    expect(gzRes.headers['etag']).toBeTruthy()
    expect(rawRes.headers['etag']).toBeTruthy()
    expect(brRes.headers['etag']).not.toBe(gzRes.headers['etag'])
    expect(brRes.headers['etag']).not.toBe(rawRes.headers['etag'])
    expect(gzRes.headers['etag']).not.toBe(rawRes.headers['etag'])

    // Conditional 304 matches compressed ETag
    const notModified = await rawRequest(url, '/app.js', {
      headers: {
        'accept-encoding': 'br',
        'if-none-match': brRes.headers['etag'] as string,
      },
    })
    expect(notModified.status).toBe(304)
    expect(notModified.headers['vary']).toBe('Accept-Encoding')
  })

  it('skips precompressed siblings for Range requests so byte ranges apply to uncompressed bytes', async () => {
    const content = '0123456789abcdefghijklmnopqrstuvwxyz'.repeat(40)
    const brBytes = zlib.brotliCompressSync(Buffer.from(content))

    const setupResult = await setupMemory({
      'data.txt': content,
      'data.txt.br': brBytes,
    })
    ctx = setupResult.ctx
    const { url } = setupResult

    const rangeRes = await rawRequest(url, '/data.txt', {
      headers: {
        'accept-encoding': 'br, gzip',
        range: 'bytes=0-9',
      },
    })
    expect(rangeRes.status).toBe(206)
    expect(rangeRes.headers['content-encoding']).toBeUndefined()
    expect(rangeRes.headers['content-range']).toBe(`bytes 0-9/${content.length}`)
    expect(rangeRes.headers['content-length']).toBe('10')
    expect(rangeRes.body.toString('utf8')).toBe('0123456789')
  })

  it('enforces exclude rules on precompressed sibling files', async () => {
    const content = 'console.log("excluded br");\n'
    const brBytes = zlib.brotliCompressSync(Buffer.from(content))
    const gzBytes = zlib.gzipSync(Buffer.from(content))

    const setupResult = await setupMemory(
      {
        'app.js': content,
        'app.js.br': brBytes,
        'app.js.gz': gzBytes,
      },
      { exclude: ['**/*.br'] },
    )
    ctx = setupResult.ctx
    const { url } = setupResult

    const res = await rawRequest(url, '/app.js', {
      headers: { 'accept-encoding': 'br, gzip' },
    })
    expect(res.status).toBe(200)
    expect(res.headers['content-encoding']).toBe('gzip')
    expect(res.body.equals(gzBytes)).toBe(true)
  })

  it('rejects precompressed sibling symlinks escaping root', async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cordis-static-precomp-'))
    const rootDir = path.join(tmpDir, 'public')
    await fs.mkdir(rootDir, { recursive: true })

    const secretPath = path.join(tmpDir, 'secret.txt')
    const secretContent = 'TOP_SECRET_OUTSIDE_ROOT'
    await fs.writeFile(secretPath, secretContent)

    const jsContent = 'console.log("safe");\n'
    const gzBytes = zlib.gzipSync(Buffer.from(jsContent))
    await fs.writeFile(path.join(rootDir, 'app.js'), jsContent)
    await fs.symlink(secretPath, path.join(rootDir, 'app.js.br'))
    await fs.writeFile(path.join(rootDir, 'app.js.gz'), gzBytes)

    ctx = new Context()
    const baseUrl = pathToFileURL(tmpDir + path.sep).href
    await ctx.use(Fs, { baseUrl })
    await ctx.use(NodeFs)
    await ctx.use(Server, {
      host: '127.0.0.1',
      port: 0,
    })
    await ctx.use(Static, {
      root: pathToFileURL(rootDir + path.sep).href,
    } as Static.Config)

    const url = ctx.std.server.publicUrl
    const res = await rawRequest(url, '/app.js', {
      headers: { 'accept-encoding': 'br, gzip' },
    })
    expect(res.status).toBe(200)
    // Escaping .br symlink must be rejected; falls back to safe .gz sibling
    expect(res.headers['content-encoding']).toBe('gzip')
    expect(res.body.equals(gzBytes)).toBe(true)
    expect(res.body.toString('utf8')).not.toContain(secretContent)
  })

  it('disables precompressed sibling lookup when preCompressed is false', async () => {
    const content = 'short body\n'
    const brBytes = zlib.brotliCompressSync(Buffer.from(content))

    const setupResult = await setupMemory(
      {
        'small.txt': content,
        'small.txt.br': brBytes,
      },
      { preCompressed: false },
    )
    ctx = setupResult.ctx
    const { url } = setupResult

    const res = await rawRequest(url, '/small.txt', {
      headers: { 'accept-encoding': 'br, gzip' },
    })
    expect(res.status).toBe(200)
    expect(res.headers['content-encoding']).toBeUndefined()
    expect(res.body.toString('utf8')).toBe(content)
  })
})

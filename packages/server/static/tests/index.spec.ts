import { Context } from 'cordis'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import * as fs from 'node:fs/promises'
import * as http from 'node:http'
import * as os from 'node:os'
import * as path from 'node:path'
import { pathToFileURL } from 'node:url'
import Fs, { FsError } from '@cordisjs/fs'
import MemoryFs from '@cordisjs/fs-memory'
import NodeFs from '@cordisjs/fs-node'
import Server from '@cordisjs/server'
import Static from '../src/index.ts'

function sleep(ms = 0) {
  return new Promise<void>((resolve) => setTimeout(resolve, ms))
}

function rawGet(port: number, requestPath: string) {
  return new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }>(
    (resolve, reject) => {
      http
        .get({ host: '127.0.0.1', port, path: requestPath }, (res) => {
          const chunks: Buffer[] = []
          res.on('data', (chunk) => chunks.push(chunk))
          res.on('end', () =>
            resolve({
              status: res.statusCode ?? 0,
              headers: res.headers,
              body: Buffer.concat(chunks).toString('utf8'),
            }),
          )
        })
        .on('error', reject)
    },
  )
}

const site: MemoryFs.Tree = {
  '.secret': 'sensitive data\n',
  'errors/404.html': '<h1>Not Found</h1>\n',
  'hello.html': '<h1>Hello</h1>\n',
  'index.html': '<h1>Index</h1>\n',
  noext: 'plain text\n',
  page: '<h1>Page without extension</h1>\n',
  'page.html': '<h1>Page with extension</h1>\n',
  'sub/index.html': '<h1>Sub Index</h1>\n',
}

interface Options {
  /** the entries of `memory:///site/`, `site` by default */
  files?: MemoryFs.Tree
  Provider?: typeof MemoryFs
}

async function setup(
  config: Partial<Static.Config> = {},
  { files = site, Provider = MemoryFs }: Options = {},
) {
  const ctx = new Context()
  await ctx.use(Fs, { baseUrl: 'memory:///' })
  await ctx.use(Provider, { files: { site: files } })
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

describe('@cordisjs/server-static', () => {
  let ctx: Context
  let url: string

  afterEach(async () => {
    await ctx?.fiber.dispose()
    await sleep()
  })

  describe('root', () => {
    it('should resolve a relative root against the base URL of fs', async () => {
      ;({ ctx, url } = await setup({ root: 'site' }))
      const res = await fetch(`${url}/hello.html`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('<h1>Hello</h1>\n')
    })

    it('should take a root without a trailing slash as a directory', async () => {
      ;({ ctx, url } = await setup({ root: 'memory:///site' }))
      const res = await fetch(`${url}/sub/`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('<h1>Sub Index</h1>\n')
    })
  })

  describe('serving files', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should serve an existing file', async () => {
      const res = await fetch(`${url}/hello.html`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('<h1>Hello</h1>\n')
    })

    it('should return 404 for missing file', async () => {
      const res = await fetch(`${url}/nonexistent.html`)
      expect(res.status).to.equal(404)
    })

    it('should serve file without extension', async () => {
      const res = await fetch(`${url}/noext`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('plain text\n')
    })
  })

  describe('extension fallback', () => {
    it('should not try extensions by default', async () => {
      ;({ ctx, url } = await setup())
      const res = await fetch(`${url}/hello`)
      expect(res.status).to.equal(404)
    })

    it('should try .html extension when configured', async () => {
      ;({ ctx, url } = await setup({ extensions: ['.html'] }))
      const res = await fetch(`${url}/hello`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('<h1>Hello</h1>\n')
    })

    it('should redirect a directory before trying an extension that is a file', async () => {
      ;({ ctx, url } = await setup(
        { extensions: ['.html'] },
        { files: { ...site, 'sub.html': 'SUB FILE' } },
      ))
      const res = await fetch(`${url}/sub`, { redirect: 'manual' })
      expect(res.status).to.equal(301)
      expect(res.headers.get('location')).to.equal('/sub/')
    })

    it('should not try extensions for a directory when redirect is disabled', async () => {
      ;({ ctx, url } = await setup(
        { extensions: ['.html'], redirect: false },
        { files: { ...site, 'sub.html': 'SUB FILE' } },
      ))
      const res = await fetch(`${url}/sub`, { redirect: 'manual' })
      expect(res.status).to.equal(404)
    })

    it('should prefer exact file over extension fallback', async () => {
      ;({ ctx, url } = await setup({ extensions: ['.html'] }))
      const res = await fetch(`${url}/page`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('<h1>Page without extension</h1>\n')
    })
  })

  describe('index files', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should serve index file for root', async () => {
      const res = await fetch(`${url}/`, { redirect: 'manual' })
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('<h1>Index</h1>\n')
    })

    it('should serve index file for subdirectory with trailing slash', async () => {
      const res = await fetch(`${url}/sub/`, { redirect: 'manual' })
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('<h1>Sub Index</h1>\n')
    })
  })

  describe('directory redirect', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should redirect directory without trailing slash', async () => {
      const res = await fetch(`${url}/sub`, { redirect: 'manual' })
      expect(res.status).to.equal(301)
      expect(res.headers.get('location')).to.include('/sub/')
    })

    it('should not redirect when redirect is disabled', async () => {
      ;({ ctx, url } = await setup({ redirect: false }))
      const res = await fetch(`${url}/sub`, { redirect: 'manual' })
      expect(res.status).to.not.equal(301)
    })

    it('should not emit a protocol-relative Location for encoded traversal requests', async () => {
      const requestUrl = `${url}//example.invalid/..%2fsub`
      const res = await fetch(requestUrl, { redirect: 'manual' })
      expect(res.status).to.equal(301)
      const loc = res.headers.get('location')
      expect(loc).to.equal('/sub/')
      expect(loc?.startsWith('//')).to.equal(false)
      expect(loc?.startsWith('/\\')).to.equal(false)
      const resolved = new URL(loc!, requestUrl)
      expect(resolved.origin).to.equal(new URL(url).origin)
    })

    it('should not emit a protocol-relative Location for raw double-slash traversal requests', async () => {
      const res = await rawGet(ctx.std.server.port, '//example.invalid/../sub')
      expect(res.status).to.equal(301)
      expect(res.headers.location).to.equal('/sub/')
      expect(res.headers.location?.startsWith('//')).to.equal(false)
      expect(res.headers.location?.startsWith('/\\')).to.equal(false)
    })

    it('should preserve the mounted route prefix in directory redirects', async () => {
      await ctx.fiber.dispose()
      const prefixedCtx = new Context()
      await prefixedCtx.use(Fs, { baseUrl: 'memory:///' })
      await prefixedCtx.use(MemoryFs, { files: { site } })
      await prefixedCtx.use(Server, { host: '127.0.0.1', port: 0 })
      await prefixedCtx.intercept('std:server', { path: '/prefix' }).use(Static, {
        root: 'memory:///site/',
      } as Static.Config)
      ctx = prefixedCtx
      url = prefixedCtx.std.server.publicUrl

      const res = await fetch(`${url}/prefix/sub`, { redirect: 'manual' })
      expect(res.status).to.equal(301)
      expect(res.headers.get('location')).to.equal('/prefix/sub/')

      const traversal = await fetch(`${url}/prefix//example.invalid/..%2fsub`, {
        redirect: 'manual',
      })
      expect(traversal.status).to.equal(301)
      expect(traversal.headers.get('location')).to.equal('/prefix/sub/')
    })

    it('should normalize duplicate and trailing slashes in mounted route prefixes', async () => {
      await ctx.fiber.dispose()
      const prefixedCtx = new Context()
      await prefixedCtx.use(Fs, { baseUrl: 'memory:///' })
      await prefixedCtx.use(MemoryFs, { files: { site } })
      await prefixedCtx.use(Server, { host: '127.0.0.1', port: 0 })
      await prefixedCtx.intercept('std:server', { path: '//prefix/' }).use(Static, {
        root: 'memory:///site/',
      } as Static.Config)
      ctx = prefixedCtx

      const res = await rawGet(prefixedCtx.std.server.port, '//prefix//sub')
      expect(res.status).to.equal(301)
      expect(res.headers.location).to.equal('/prefix/sub/')
    })

    it('should preserve percent-encoding for directory names with spaces or non-ASCII characters', async () => {
      await ctx.fiber.dispose()
      ;({ ctx, url } = await setup(
        {},
        {
          files: {
            ...site,
            'my dir/index.html': '<h1>Space Dir</h1>\n',
            '目录/index.html': '<h1>Unicode Dir</h1>\n',
          },
        },
      ))

      const spaceRes = await fetch(`${url}/my%20dir`, { redirect: 'manual' })
      expect(spaceRes.status).to.equal(301)
      expect(spaceRes.headers.get('location')).to.equal('/my%20dir/')

      const unicodeRes = await fetch(`${url}/${encodeURIComponent('目录')}`, { redirect: 'manual' })
      expect(unicodeRes.status).to.equal(301)
      expect(unicodeRes.headers.get('location')).to.equal(`/${encodeURIComponent('目录')}/`)
    })
  })

  describe('path traversal protection', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup())
    })

    it('should return 403 for path traversal', async () => {
      // fetch() normalizes URLs, so we use raw http.get to preserve ..
      const port = ctx.std.server.port
      const res = await new Promise<http.IncomingMessage>((resolve) => {
        http.get({ host: '127.0.0.1', port, path: '/..%2F..%2F..%2Fetc/passwd' }, resolve)
      })
      expect(res.statusCode).to.equal(403)
    })
  })

  describe('symlink containment (NodeFs)', () => {
    let baseDir: string | undefined

    async function setupNodeStatic(rootDir: string, config: Partial<Static.Config> = {}) {
      const nodeCtx = new Context()
      const rootUrl = pathToFileURL(rootDir + path.sep).href
      await nodeCtx.use(Fs, { baseUrl: rootUrl })
      await nodeCtx.use(NodeFs)
      await nodeCtx.use(Server, { host: '127.0.0.1', port: 0 })
      await nodeCtx.use(Static, {
        root: rootUrl,
        ...config,
      } as Static.Config)
      ctx = nodeCtx
      url = nodeCtx.std.server.publicUrl
      return { ctx: nodeCtx, url }
    }

    beforeEach(async () => {
      baseDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cordis-static-symlink-'))
    })

    afterEach(async () => {
      if (baseDir) {
        const dir = baseDir
        baseDir = undefined
        await fs.rm(dir, { recursive: true, force: true })
      }
    })

    it('should block file symlinks outside root, directory symlinks outside root, and symlinks to excluded files while serving in-root symlinks', async () => {
      const rootDir = path.join(baseDir!, 'root')
      const outsideDir = path.join(baseDir!, 'outside-dir')
      await fs.mkdir(path.join(rootDir, 'private'), { recursive: true })
      await fs.mkdir(outsideDir, { recursive: true })

      await fs.writeFile(path.join(baseDir!, 'outside-marker.txt'), 'OUTSIDE FILE\n')
      await fs.writeFile(path.join(outsideDir, 'nested-marker.txt'), 'OUTSIDE NESTED\n')
      await fs.writeFile(path.join(outsideDir, 'index.html'), '<h1>Outside Index</h1>\n')
      await fs.writeFile(path.join(rootDir, '.secret'), 'TOP SECRET\n')
      await fs.writeFile(path.join(rootDir, 'private', 'hidden.txt'), 'PRIVATE SECRET\n')
      await fs.writeFile(path.join(rootDir, 'public.txt'), 'PUBLIC CONTENT\n')

      await fs.symlink('../outside-marker.txt', path.join(rootDir, 'link-outside.txt'))
      await fs.symlink('../outside-dir', path.join(rootDir, 'dir-link'))
      await fs.symlink('.secret', path.join(rootDir, 'public-alias.txt'))
      await fs.symlink('private', path.join(rootDir, 'private-link'))
      await fs.symlink('public.txt', path.join(rootDir, 'in-root-link.txt'))

      await setupNodeStatic(rootDir, { exclude: ['**/.*', 'private/**'] })

      const fileEscape = await fetch(`${url}/link-outside.txt`)
      expect(fileEscape.status).to.be.oneOf([403, 404])
      expect(await fileEscape.text()).to.equal('')

      const dirEscapeFile = await fetch(`${url}/dir-link/nested-marker.txt`)
      expect(dirEscapeFile.status).to.be.oneOf([403, 404])
      expect(await dirEscapeFile.text()).to.equal('')

      const dirEscapeIndex = await fetch(`${url}/dir-link/`)
      expect(dirEscapeIndex.status).to.be.oneOf([403, 404])
      expect(await dirEscapeIndex.text()).to.equal('')

      const dirEscapeNoSlash = await fetch(`${url}/dir-link`, { redirect: 'manual' })
      expect(dirEscapeNoSlash.status).to.be.oneOf([403, 404])

      const excludeFileBypass = await fetch(`${url}/public-alias.txt`)
      expect(excludeFileBypass.status).to.equal(404)
      expect(await excludeFileBypass.text()).to.equal('')

      const excludeDirBypass = await fetch(`${url}/private-link/hidden.txt`)
      expect(excludeDirBypass.status).to.equal(404)
      expect(await excludeDirBypass.text()).to.equal('')

      const inRootLink = await fetch(`${url}/in-root-link.txt`)
      expect(inRootLink.status).to.equal(200)
      expect(await inRootLink.text()).to.equal('PUBLIC CONTENT\n')
    })

    it('should serve files when root itself sits beneath a symlinked parent directory', async () => {
      const realParent = path.join(baseDir!, 'real-parent')
      const linkParent = path.join(baseDir!, 'link-parent')
      const realRoot = path.join(realParent, 'site')
      await fs.mkdir(realRoot, { recursive: true })
      await fs.writeFile(path.join(realRoot, 'hello.txt'), 'HELLO FROM SYMLINKED ROOT\n')
      await fs.writeFile(path.join(realParent, 'outside.txt'), 'OUTSIDE\n')
      await fs.symlink('../outside.txt', path.join(realRoot, 'escape.txt'))
      await fs.symlink(realParent, linkParent)

      await setupNodeStatic(path.join(linkParent, 'site'))

      const ok = await fetch(`${url}/hello.txt`)
      expect(ok.status).to.equal(200)
      expect(await ok.text()).to.equal('HELLO FROM SYMLINKED ROOT\n')

      const escaped = await fetch(`${url}/escape.txt`)
      expect(escaped.status).to.be.oneOf([403, 404])
    })

    it('should return 404 for dangling and cyclic symlinks', async () => {
      const rootDir = path.join(baseDir!, 'root')
      await fs.mkdir(rootDir, { recursive: true })
      await fs.symlink('missing-target.txt', path.join(rootDir, 'dangling-local.txt'))
      await fs.symlink('missing-dir/target.txt', path.join(rootDir, 'dangling-deep.txt'))
      await fs.symlink('cycle-b.txt', path.join(rootDir, 'cycle-a.txt'))
      await fs.symlink('cycle-a.txt', path.join(rootDir, 'cycle-b.txt'))

      await setupNodeStatic(rootDir)

      expect((await fetch(`${url}/dangling-local.txt`)).status).to.equal(404)
      expect((await fetch(`${url}/dangling-deep.txt`)).status).to.equal(404)
      expect((await fetch(`${url}/cycle-a.txt`)).status).to.equal(404)
    })

    it('should enforce canonical root containment on errorPages lookups', async () => {
      const rootDir = path.join(baseDir!, 'root')
      await fs.mkdir(path.join(rootDir, 'errors'), { recursive: true })
      await fs.writeFile(path.join(baseDir!, 'outside-404.html'), '<h1>LEAKED ERROR PAGE</h1>\n')
      await fs.symlink('../../outside-404.html', path.join(rootDir, 'errors', '404.html'))

      await setupNodeStatic(rootDir, { errorPages: { 404: 'errors/404.html' } })

      const res = await fetch(`${url}/does-not-exist`)
      expect(res.status).to.equal(404)
      expect(await res.text()).to.equal('')
    })
  })

  describe('fallthrough', () => {
    it('should not fallthrough by default', async () => {
      ;({ ctx, url } = await setup())
      const res = await fetch(`${url}/missing`)
      expect(res.status).to.equal(404)
    })

    it('should fallthrough when enabled', async () => {
      ;({ ctx, url } = await setup({ fallthrough: true }))
      ctx.std.server.get('{/*path}', async (req, res, next) => {
        res.body = 'fallback'
      })
      await sleep()

      const res = await fetch(`${url}/missing`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('fallback')
    })
  })

  describe('error pages', () => {
    beforeEach(async () => {
      ;({ ctx, url } = await setup({ errorPages: { 404: 'errors/404.html' } }))
    })

    it('should serve custom error page with original status', async () => {
      const res = await fetch(`${url}/nonexistent`)
      expect(res.status).to.equal(404)
      expect(await res.text()).to.equal('<h1>Not Found</h1>\n')
    })

    it('should display the error page regardless of disposition', async () => {
      ;({ ctx, url } = await setup({
        disposition: 'attachment',
        errorPages: { 404: 'errors/404.html' },
      }))
      const res = await fetch(`${url}/nonexistent`)
      expect(res.status).to.equal(404)
      expect(res.headers.get('content-disposition')).to.equal(null)
    })
  })

  describe('exclude', () => {
    it('should block files matching exclude pattern', async () => {
      ;({ ctx, url } = await setup({ exclude: ['**/.*'] }))
      const res = await fetch(`${url}/.secret`)
      expect(res.status).to.equal(404)
    })

    it('should serve files not matching exclude pattern', async () => {
      ;({ ctx, url } = await setup({ exclude: ['**/.*'] }))
      const res = await fetch(`${url}/hello.html`)
      expect(res.status).to.equal(200)
    })

    it('should support multiple exclude patterns', async () => {
      ;({ ctx, url } = await setup({ exclude: ['*.html', 'noext'] }))
      const res1 = await fetch(`${url}/hello.html`)
      expect(res1.status).to.equal(404)
      const res2 = await fetch(`${url}/noext`)
      expect(res2.status).to.equal(404)
    })

    it('should match exclude patterns against paths separated by slashes', async () => {
      ;({ ctx, url } = await setup({ exclude: ['sub/**'] }))
      const res1 = await fetch(`${url}/sub/index.html`)
      expect(res1.status).to.equal(404)
      const res2 = await fetch(`${url}/hello.html`)
      expect(res2.status).to.equal(200)
    })

    for (const backend of ['MemoryFs', 'NodeFs'] as const) {
      describe(`path normalization (${backend})`, () => {
        let tempDir: string | undefined

        async function setupBackend(config: Partial<Static.Config>, files: Record<string, string>) {
          if (backend === 'MemoryFs') {
            return setup(config, { files })
          }
          tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cordis-static-'))
          for (const [relative, content] of Object.entries(files)) {
            const fullPath = path.join(tempDir, relative)
            await fs.mkdir(path.dirname(fullPath), { recursive: true })
            await fs.writeFile(fullPath, content)
          }
          const nodeCtx = new Context()
          await nodeCtx.use(Fs, { baseUrl: pathToFileURL(tempDir + path.sep).href })
          await nodeCtx.use(NodeFs)
          await nodeCtx.use(Server, { host: '127.0.0.1', port: 0 })
          await nodeCtx.use(Static, {
            root: pathToFileURL(tempDir + path.sep).href,
            ...config,
          } as Static.Config)
          return { ctx: nodeCtx, url: nodeCtx.std.server.publicUrl }
        }

        afterEach(async () => {
          if (tempDir) {
            const dir = tempDir
            tempDir = undefined
            await fs.rm(dir, { recursive: true, force: true })
          }
        })

        it('should block excluded files requested with duplicate slashes, dot-segment collapse, and percent-encoded slashes', async () => {
          ;({ ctx, url } = await setupBackend(
            { exclude: ['**/.*', 'sub/**', 'blocked-root.txt', 'private/*'] },
            {
              '.secret': 'sensitive data\n',
              'blocked-root.txt': 'blocked root\n',
              'private/blocked-nested.txt': 'blocked nested\n',
              'sub/index.html': '<h1>Sub Index</h1>\n',
              'public.txt': 'public content\n',
              'my file #1.txt': 'encoded filename\n',
            },
          ))
          const port = ctx.std.server.port

          // Normal allowed files and encoded filenames continue to work
          const pub = await rawGet(port, '/public.txt')
          expect(pub.status).to.equal(200)
          expect(pub.body).to.equal('public content\n')

          const encoded = await rawGet(port, '/my%20file%20%231.txt')
          expect(encoded.status).to.equal(200)
          expect(encoded.body).to.equal('encoded filename\n')

          // Direct excluded paths
          expect((await rawGet(port, '/blocked-root.txt')).status).to.equal(404)
          expect((await rawGet(port, '/private/blocked-nested.txt')).status).to.equal(404)
          expect((await rawGet(port, '/.secret')).status).to.equal(404)
          expect((await rawGet(port, '/sub/index.html')).status).to.equal(404)

          // Raw double slashes
          expect((await rawGet(port, '/sub//index.html')).status).to.equal(404)
          expect((await rawGet(port, '/private//blocked-nested.txt')).status).to.equal(404)
          expect((await rawGet(port, '/sub//')).status).to.equal(404)

          // Dot-segment collapse producing duplicate slashes
          expect((await rawGet(port, '/x/..//.secret')).status).to.equal(404)
          expect((await rawGet(port, '/x/..//blocked-root.txt')).status).to.equal(404)

          // Percent-encoded slashes
          expect((await rawGet(port, '/sub%2F%2Findex.html')).status).to.equal(404)
          expect((await rawGet(port, '/x/..%2F%2F.secret')).status).to.equal(404)
        })

        it('should preserve trailing slash for directory index requests with duplicate slashes', async () => {
          ;({ ctx, url } = await setupBackend({}, { 'sub/index.html': '<h1>Sub Index</h1>\n' }))
          const res = await rawGet(ctx.std.server.port, '/sub//')
          expect(res.status).to.equal(200)
          expect(res.body).to.equal('<h1>Sub Index</h1>\n')
        })
      })
    }
  })

  describe('disposition', () => {
    it('should set an attachment disposition', async () => {
      ;({ ctx, url } = await setup({ disposition: 'attachment' }))
      const res = await fetch(`${url}/hello.html`)
      expect(res.status).to.equal(200)
      const disposition = res.headers.get('content-disposition')
      expect(disposition).to.include('attachment')
    })

    it('should set an inline disposition', async () => {
      ;({ ctx, url } = await setup({ disposition: 'inline' }))
      const res = await fetch(`${url}/hello.html`)
      expect(res.status).to.equal(200)
      const disposition = res.headers.get('content-disposition')
      expect(disposition).to.include('inline')
    })
  })

  describe('content type', () => {
    // a 1x1 PNG image
    const png = Buffer.from(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==',
      'base64',
    )

    // a ZIP archive with one stored entry of `size` bytes
    function zip(name: string, size: number) {
      const filename = Buffer.from(name)
      const local = Buffer.alloc(30)
      local.writeUInt32LE(0x04034b50, 0)
      local.writeUInt16LE(10, 4)
      local.writeUInt32LE(size, 18)
      local.writeUInt32LE(size, 22)
      local.writeUInt16LE(filename.length, 26)
      const central = Buffer.alloc(46)
      central.writeUInt32LE(0x02014b50, 0)
      central.writeUInt16LE(10, 4)
      central.writeUInt16LE(10, 6)
      central.writeUInt32LE(size, 20)
      central.writeUInt32LE(size, 24)
      central.writeUInt16LE(filename.length, 28)
      const end = Buffer.alloc(22)
      end.writeUInt32LE(0x06054b50, 0)
      end.writeUInt16LE(1, 8)
      end.writeUInt16LE(1, 10)
      end.writeUInt32LE(central.length + filename.length, 12)
      end.writeUInt32LE(local.length + filename.length + size, 16)
      return Buffer.concat([local, filename, Buffer.alloc(size), central, filename, end])
    }

    // the number of streams that are neither closed, errored nor cancelled
    let active = 0
    // the number of provider.read() calls made
    let reads = 0

    // serves `files` in chunks of `chunkSize` bytes, and counts reads and active streams
    async function setupChunked(
      files: MemoryFs.Tree,
      chunkSize: number,
      options: { failAtChunk?: number } = {},
    ) {
      active = 0
      reads = 0
      class ChunkedFs extends MemoryFs {
        async read(url: URL) {
          reads++
          const reader = (await super.read(url)).stream.getReader()
          let rest: Uint8Array = new Uint8Array()
          let chunkIndex = 0
          active++
          const stream = new ReadableStream<Uint8Array>({
            async pull(controller) {
              if (options.failAtChunk !== undefined && chunkIndex === options.failAtChunk) {
                active--
                await reader.cancel().catch(() => {})
                throw new Error('simulated mid-stream read error')
              }
              if (!rest.byteLength) {
                const result = await reader.read().catch((error) => {
                  active--
                  throw error
                })
                if (result.done) {
                  active--
                  return controller.close()
                }
                rest = result.value
              }
              chunkIndex++
              controller.enqueue(rest.subarray(0, chunkSize))
              rest = rest.subarray(chunkSize)
            },
            cancel(reason) {
              active--
              return reader.cancel(reason)
            },
          })
          return { stream }
        }
      }
      ;({ ctx, url } = await setup({}, { files, Provider: ChunkedFs }))
    }

    it('should open a text file only once', async () => {
      await setupChunked({ 'hello.html': '<h1>Hello</h1>\n', 'noext': 'plain text\n' }, 8)
      const htmlRes = await fetch(`${url}/hello.html`)
      expect(htmlRes.status).to.equal(200)
      expect(htmlRes.headers.get('content-type')).to.equal('text/html; charset=utf-8')
      expect(await htmlRes.text()).to.equal('<h1>Hello</h1>\n')
      expect(reads).to.equal(1)
      expect(active).to.equal(0)

      reads = 0
      const noextRes = await fetch(`${url}/noext`)
      expect(noextRes.status).to.equal(200)
      expect(noextRes.headers.get('content-type')).to.equal('application/octet-stream')
      expect(await noextRes.text()).to.equal('plain text\n')
      expect(reads).to.equal(1)
      expect(active).to.equal(0)
    })

    it('should detect the type of content split into small chunks with a single read', async () => {
      await setupChunked({ image: png }, 8)
      const res = await fetch(`${url}/image`)
      expect(res.status).to.equal(200)
      expect(res.headers.get('content-type')).to.equal('image/png')
      expect(Buffer.from(await res.arrayBuffer())).to.deep.equal(png)
      expect(reads).to.equal(1)
      expect(active).to.equal(0)
    })

    it('should detect the type of content beyond the first chunk with a single read', async () => {
      const archive = zip('data.bin', 192 * 1024)
      await setupChunked({ archive }, 64 * 1024)
      const res = await fetch(`${url}/archive`)
      expect(res.status).to.equal(200)
      expect(res.headers.get('content-type')).to.equal('application/zip')
      const body = Buffer.from(await res.arrayBuffer())
      expect(body.byteLength).to.equal(archive.length)
      expect(body.equals(archive)).to.equal(true)
      expect(reads).to.equal(1)
      expect(active).to.equal(0)
    })

    it('should serve empty files with a single read and no stream leaks', async () => {
      await setupChunked({ 'empty.txt': '', 'empty': '' }, 64)
      const txtRes = await fetch(`${url}/empty.txt`)
      expect(txtRes.status).to.equal(200)
      expect(txtRes.headers.get('content-type')).to.equal('text/plain; charset=utf-8')
      expect(await txtRes.text()).to.equal('')
      expect(reads).to.equal(1)
      expect(active).to.equal(0)

      reads = 0
      const rawRes = await fetch(`${url}/empty`)
      expect(rawRes.status).to.equal(200)
      expect(rawRes.headers.get('content-type')).to.equal('application/octet-stream')
      expect(await rawRes.text()).to.equal('')
      expect(reads).to.equal(1)
      expect(active).to.equal(0)
    })

    it('should enforce the probe buffer cap and still replay all bytes from a single read', async () => {
      const largeArchive = zip('big.bin', 1200 * 1024)
      await setupChunked({ 'large.zip': largeArchive, 'large': largeArchive }, 64 * 1024)

      const namedRes = await fetch(`${url}/large.zip`)
      expect(namedRes.status).to.equal(200)
      expect(namedRes.headers.get('content-type')).to.equal('application/zip')
      const namedBody = Buffer.from(await namedRes.arrayBuffer())
      expect(namedBody.equals(largeArchive)).to.equal(true)
      expect(reads).to.equal(1)
      expect(active).to.equal(0)

      reads = 0
      const unnamedRes = await fetch(`${url}/large`)
      expect(unnamedRes.status).to.equal(200)
      expect(unnamedRes.headers.get('content-type')).to.equal('application/octet-stream')
      const unnamedBody = Buffer.from(await unnamedRes.arrayBuffer())
      expect(unnamedBody.equals(largeArchive)).to.equal(true)
      expect(reads).to.equal(1)
      expect(active).to.equal(0)
    })

    it('should surface mid-stream probe errors without leaking active streams', async () => {
      await setupChunked({ image: png, 'ok.txt': 'ok' }, 8, { failAtChunk: 2 })
      await expect(fetch(`${url}/image`).then((res) => res.arrayBuffer())).rejects.toThrow()
      await sleep(20)
      expect(reads).to.equal(1)
      expect(active).to.equal(0)
    })

    it('should cancel the underlying reader on early client cancellation', async () => {
      const payload = Buffer.alloc(2 * 1024 * 1024, 0x61)
      await setupChunked({ 'big.bin': payload }, 16 * 1024)
      const port = ctx.std.server.port
      await new Promise<void>((resolve, reject) => {
        const req = http.get({ host: '127.0.0.1', port, path: '/big.bin' }, (res) => {
          expect(res.statusCode).to.equal(200)
          res.destroy()
          req.destroy()
          resolve()
        })
        req.on('error', (err: NodeJS.ErrnoException) => {
          if (err.code === 'ECONNRESET') resolve()
          else reject(err)
        })
      })
      for (let i = 0; i < 20; i++) {
        if (active <= 0) break
        await sleep(10)
      }
      expect(reads).to.equal(1)
      expect(active).to.equal(0)
    })
  })

  describe('caching and conditional requests', () => {
    it('should emit ETag, Last-Modified, Cache-Control, Content-Length, and Accept-Ranges by default', async () => {
      ;({ ctx, url } = await setup())
      const res = await fetch(`${url}/hello.html`)
      expect(res.status).to.equal(200)
      const body = await res.text()
      expect(body).to.equal('<h1>Hello</h1>\n')
      expect(res.headers.get('etag')).to.match(/^W\/".+"$/)
      expect(res.headers.get('last-modified')).to.be.a('string')
      expect(Number.isNaN(Date.parse(res.headers.get('last-modified')!))).to.equal(false)
      expect(res.headers.get('cache-control')).to.equal('public, max-age=0')
      expect(res.headers.get('content-length')).to.equal(String(Buffer.byteLength(body)))
      expect(res.headers.get('accept-ranges')).to.equal('bytes')
    })

    it('should format Cache-Control with maxAge and immutable and allow disabling headers', async () => {
      ;({ ctx, url } = await setup({ maxAge: 31536000, immutable: true }))
      const res1 = await fetch(`${url}/hello.html`)
      expect(res1.status).to.equal(200)
      expect(res1.headers.get('cache-control')).to.equal('public, max-age=31536000, immutable')

      await ctx.fiber.dispose()
      ;({ ctx, url } = await setup({
        etag: false,
        lastModified: false,
        cacheControl: false,
        acceptRanges: false,
      }))
      const res2 = await fetch(`${url}/hello.html`)
      expect(res2.status).to.equal(200)
      expect(res2.headers.get('etag')).to.equal(null)
      expect(res2.headers.get('last-modified')).to.equal(null)
      expect(res2.headers.get('cache-control')).to.equal(null)
      expect(res2.headers.get('accept-ranges')).to.equal(null)
      expect(res2.headers.get('content-length')).to.equal('15')
    })

    it('should derive weak ETag from size and mtime when Stats.version is absent', async () => {
      class NoVersionFs extends MemoryFs {
        async stat(target: URL, options: { follow: boolean }) {
          const stats = await super.stat(target, options)
          delete stats.version
          return stats
        }
      }
      ;({ ctx, url } = await setup({}, { Provider: NoVersionFs }))
      const res = await fetch(`${url}/hello.html`)
      expect(res.status).to.equal(200)
      const etag = res.headers.get('etag')
      expect(etag).to.match(/^W\/"[0-9a-f]+-[0-9a-f]+"$/)

      const notModified = await fetch(`${url}/hello.html`, {
        headers: { 'if-none-match': etag! },
      })
      expect(notModified.status).to.equal(304)
      expect(await notModified.text()).to.equal('')
    })

    it('should return 304 Not Modified with zero stream opens on matching If-None-Match or fresh If-Modified-Since', async () => {
      let reads = 0
      class CountingFs extends MemoryFs {
        async read(target: URL, options?: Parameters<MemoryFs['read']>[1]) {
          reads++
          return super.read(target, options)
        }
      }
      ;({ ctx, url } = await setup({ maxAge: 60 }, { Provider: CountingFs }))

      const first = await fetch(`${url}/hello.html`)
      expect(first.status).to.equal(200)
      expect(await first.text()).to.equal('<h1>Hello</h1>\n')
      expect(reads).to.equal(1)

      const etag = first.headers.get('etag')!
      const lastModified = first.headers.get('last-modified')!
      const strongEtag = etag.replace(/^W\//, '')

      // Exact weak ETag match
      reads = 0
      const matchWeak = await fetch(`${url}/hello.html`, {
        headers: { 'if-none-match': etag },
      })
      expect(matchWeak.status).to.equal(304)
      expect(matchWeak.headers.get('etag')).to.equal(etag)
      expect(matchWeak.headers.get('last-modified')).to.equal(lastModified)
      expect(matchWeak.headers.get('cache-control')).to.equal('public, max-age=60')
      expect(await matchWeak.text()).to.equal('')
      expect(reads).to.equal(0)

      // Weak comparison against strong ETag in a comma-separated list
      reads = 0
      const matchList = await fetch(`${url}/hello.html`, {
        headers: { 'if-none-match': `"other", ${strongEtag}` },
      })
      expect(matchList.status).to.equal(304)
      expect(reads).to.equal(0)

      // Wildcard If-None-Match
      reads = 0
      const matchStar = await fetch(`${url}/hello.html`, {
        headers: { 'if-none-match': '*' },
      })
      expect(matchStar.status).to.equal(304)
      expect(reads).to.equal(0)

      // Non-matching If-None-Match must ignore fresh If-Modified-Since per RFC 9110
      reads = 0
      const mismatchEtag = await fetch(`${url}/hello.html`, {
        headers: {
          'if-none-match': 'W/"stale"',
          'if-modified-since': lastModified,
        },
      })
      expect(mismatchEtag.status).to.equal(200)
      expect(await mismatchEtag.text()).to.equal('<h1>Hello</h1>\n')
      expect(reads).to.equal(1)

      // Fresh If-Modified-Since without If-None-Match
      reads = 0
      const freshMtime = await fetch(`${url}/hello.html`, {
        headers: { 'if-modified-since': lastModified },
      })
      expect(freshMtime.status).to.equal(304)
      expect(await freshMtime.text()).to.equal('')
      expect(reads).to.equal(0)

      // Stale If-Modified-Since returns 200
      reads = 0
      const staleMtime = await fetch(`${url}/hello.html`, {
        headers: { 'if-modified-since': 'Thu, 01 Jan 1970 00:00:00 GMT' },
      })
      expect(staleMtime.status).to.equal(200)
      expect(await staleMtime.text()).to.equal('<h1>Hello</h1>\n')
      expect(reads).to.equal(1)
    })
  })

  describe('range requests', () => {
    const content = '0123456789abcdef'

    it('should serve single byte ranges with 206 Partial Content and Content-Range', async () => {
      ;({ ctx, url } = await setup({}, { files: { 'data.txt': content, 'empty.txt': '' } }))

      // Explicit start-end
      const r1 = await fetch(`${url}/data.txt`, { headers: { range: 'bytes=2-5' } })
      expect(r1.status).to.equal(206)
      expect(r1.headers.get('content-range')).to.equal('bytes 2-5/16')
      expect(r1.headers.get('content-length')).to.equal('4')
      expect(r1.headers.get('accept-ranges')).to.equal('bytes')
      expect(await r1.text()).to.equal('2345')

      // Open-ended start-
      const r2 = await fetch(`${url}/data.txt`, { headers: { range: 'bytes=12-' } })
      expect(r2.status).to.equal(206)
      expect(r2.headers.get('content-range')).to.equal('bytes 12-15/16')
      expect(r2.headers.get('content-length')).to.equal('4')
      expect(await r2.text()).to.equal('cdef')

      // Suffix -length
      const r3 = await fetch(`${url}/data.txt`, { headers: { range: 'bytes=-4' } })
      expect(r3.status).to.equal(206)
      expect(r3.headers.get('content-range')).to.equal('bytes 12-15/16')
      expect(r3.headers.get('content-length')).to.equal('4')
      expect(await r3.text()).to.equal('cdef')

      // End clamped past EOF
      const r4 = await fetch(`${url}/data.txt`, { headers: { range: 'bytes=10-999' } })
      expect(r4.status).to.equal(206)
      expect(r4.headers.get('content-range')).to.equal('bytes 10-15/16')
      expect(r4.headers.get('content-length')).to.equal('6')
      expect(await r4.text()).to.equal('abcdef')
    })

    it('should return 416 Range Not Satisfiable with zero stream opens for invalid or out-of-bounds ranges', async () => {
      let reads = 0
      class CountingFs extends MemoryFs {
        async read(target: URL, options?: Parameters<MemoryFs['read']>[1]) {
          reads++
          return super.read(target, options)
        }
      }
      ;({ ctx, url } = await setup(
        {},
        { files: { 'data.txt': content, 'empty.txt': '' }, Provider: CountingFs },
      ))

      for (const range of ['bytes=16-20', 'bytes=10-5', 'bytes=-0', 'bytes=-', 'bytes=abc-def']) {
        reads = 0
        const res = await fetch(`${url}/data.txt`, { headers: { range } })
        expect(res.status).to.equal(416)
        expect(res.headers.get('content-range')).to.equal('bytes */16')
        expect(await res.text()).to.equal('')
        expect(reads).to.equal(0)
      }

      // Any range on an empty file is unsatisfiable
      reads = 0
      const emptyRange = await fetch(`${url}/empty.txt`, { headers: { range: 'bytes=0-0' } })
      expect(emptyRange.status).to.equal(416)
      expect(emptyRange.headers.get('content-range')).to.equal('bytes */0')
      expect(reads).to.equal(0)
    })

    it('should fall back to 200 OK for multi-range, non-bytes units, or when acceptRanges is disabled', async () => {
      ;({ ctx, url } = await setup({}, { files: { 'data.txt': content } }))

      const multi = await fetch(`${url}/data.txt`, { headers: { range: 'bytes=0-2, 4-6' } })
      expect(multi.status).to.equal(200)
      expect(await multi.text()).to.equal(content)

      const otherUnit = await fetch(`${url}/data.txt`, { headers: { range: 'items=0-2' } })
      expect(otherUnit.status).to.equal(200)
      expect(await otherUnit.text()).to.equal(content)

      await ctx.fiber.dispose()
      ;({ ctx, url } = await setup({ acceptRanges: false }, { files: { 'data.txt': content } }))
      const disabled = await fetch(`${url}/data.txt`, { headers: { range: 'bytes=0-3' } })
      expect(disabled.status).to.equal(200)
      expect(disabled.headers.get('accept-ranges')).to.equal(null)
      expect(await disabled.text()).to.equal(content)
    })
  })

  describe('HEAD requests', () => {
    const png = Buffer.from(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==',
      'base64',
    )

    it('should return matching headers with empty body and zero reads for known extensions', async () => {
      let reads = 0
      class CountingFs extends MemoryFs {
        async read(target: URL, options?: Parameters<MemoryFs['read']>[1]) {
          reads++
          return super.read(target, options)
        }
      }
      ;({ ctx, url } = await setup(
        { errorPages: { 404: 'errors/404.html' } },
        { files: { ...site, image: png }, Provider: CountingFs },
      ))

      // Compare GET vs HEAD headers for an existing file
      const getRes = await fetch(`${url}/hello.html`)
      const getBody = await getRes.text()
      expect(reads).to.equal(1)

      reads = 0
      const headRes = await fetch(`${url}/hello.html`, { method: 'HEAD' })
      expect(headRes.status).to.equal(200)
      expect(await headRes.text()).to.equal('')
      expect(reads).to.equal(0)
      expect(headRes.headers.get('content-type')).to.equal(getRes.headers.get('content-type'))
      expect(headRes.headers.get('content-length')).to.equal(String(Buffer.byteLength(getBody)))
      expect(headRes.headers.get('etag')).to.equal(getRes.headers.get('etag'))
      expect(headRes.headers.get('last-modified')).to.equal(getRes.headers.get('last-modified'))
      expect(headRes.headers.get('cache-control')).to.equal(getRes.headers.get('cache-control'))
      expect(headRes.headers.get('accept-ranges')).to.equal(getRes.headers.get('accept-ranges'))

      // Conditional HEAD -> 304
      reads = 0
      const head304 = await fetch(`${url}/hello.html`, {
        method: 'HEAD',
        headers: { 'if-none-match': headRes.headers.get('etag')! },
      })
      expect(head304.status).to.equal(304)
      expect(await head304.text()).to.equal('')
      expect(reads).to.equal(0)

      // Range HEAD -> 206
      reads = 0
      const head206 = await fetch(`${url}/hello.html`, {
        method: 'HEAD',
        headers: { range: 'bytes=0-3' },
      })
      expect(head206.status).to.equal(206)
      expect(head206.headers.get('content-range')).to.equal('bytes 0-3/15')
      expect(head206.headers.get('content-length')).to.equal('4')
      expect(await head206.text()).to.equal('')
      expect(reads).to.equal(0)

      // Directory redirect HEAD -> 301
      const head301 = await fetch(`${url}/sub`, { method: 'HEAD', redirect: 'manual' })
      expect(head301.status).to.equal(301)
      expect(head301.headers.get('location')).to.equal('/sub/')
      expect(await head301.text()).to.equal('')

      // Missing file HEAD -> 404 with errorPage headers and empty body
      const head404 = await fetch(`${url}/missing`, { method: 'HEAD' })
      expect(head404.status).to.equal(404)
      expect(head404.headers.get('content-type')).to.equal('text/html; charset=utf-8')
      expect(await head404.text()).to.equal('')

      // Extensionless binary file HEAD sniffs content-type to match GET
      reads = 0
      const headPng = await fetch(`${url}/image`, { method: 'HEAD' })
      expect(headPng.status).to.equal(200)
      expect(headPng.headers.get('content-type')).to.equal('image/png')
      expect(headPng.headers.get('content-length')).to.equal(String(png.length))
      expect(await headPng.text()).to.equal('')
      expect(reads).to.equal(1)
    })

    it('should match GET headers for unknown-MIME files, avoid reads on zero-byte HEAD, and cancel HEAD probe streams', async () => {
      let reads = 0
      let active = 0
      const largePng = Buffer.concat([png, Buffer.alloc(64 * 1024, 0x42)])
      class ChunkedCountingFs extends MemoryFs {
        async read(target: URL, options?: Parameters<MemoryFs['read']>[1]) {
          reads++
          const { stream } = await super.read(target, options)
          const reader = stream.getReader()
          const chunks: Uint8Array[] = []
          for (;;) {
            const { done, value } = await reader.read()
            if (done) break
            chunks.push(value)
          }
          const data = Buffer.concat(chunks)
          let offset = 0
          active++
          let closed = false
          const release = () => {
            if (!closed) {
              closed = true
              active--
            }
          }
          return {
            stream: new ReadableStream<Uint8Array>({
              pull(controller) {
                if (offset >= data.length) {
                  release()
                  controller.close()
                  return
                }
                const end = Math.min(offset + 1024, data.length)
                controller.enqueue(data.subarray(offset, end))
                offset = end
              },
              cancel() {
                release()
              },
            }),
          }
        }
      }

      ;({ ctx, url } = await setup(
        {},
        { files: { image: largePng, empty: '' }, Provider: ChunkedCountingFs },
      ))

      // Extensionless binary file: GET vs HEAD parity and reader cancellation on HEAD
      const getRes = await fetch(`${url}/image`)
      expect(getRes.status).to.equal(200)
      expect(getRes.headers.get('content-type')).to.equal('image/png')
      expect(Buffer.from(await getRes.arrayBuffer())).to.deep.equal(largePng)
      expect(reads).to.equal(1)
      expect(active).to.equal(0)

      reads = 0
      const headRes = await fetch(`${url}/image`, { method: 'HEAD' })
      expect(headRes.status).to.equal(200)
      expect(headRes.headers.get('content-type')).to.equal(getRes.headers.get('content-type'))
      expect(headRes.headers.get('content-length')).to.equal(String(largePng.length))
      expect(headRes.headers.get('etag')).to.equal(getRes.headers.get('etag'))
      expect(await headRes.text()).to.equal('')
      expect(reads).to.equal(1)
      expect(active).to.equal(0)

      // Zero-byte extensionless file: HEAD performs zero reads, GET returns empty closed stream
      reads = 0
      const headEmpty = await fetch(`${url}/empty`, { method: 'HEAD' })
      expect(headEmpty.status).to.equal(200)
      expect(headEmpty.headers.get('content-type')).to.equal('application/octet-stream')
      expect(headEmpty.headers.get('content-length')).to.equal('0')
      expect(await headEmpty.text()).to.equal('')
      expect(reads).to.equal(0)

      reads = 0
      const getEmpty = await fetch(`${url}/empty`)
      expect(getEmpty.status).to.equal(200)
      expect(getEmpty.headers.get('content-type')).to.equal('application/octet-stream')
      expect(getEmpty.headers.get('content-length')).to.equal('0')
      expect(await getEmpty.text()).to.equal('')
      expect(reads).to.equal(1)
      expect(active).to.equal(0)
    })
  })

  describe('SPA fallback', () => {
    it('should serve spaFallback with 200 OK for missing navigation routes on GET and HEAD', async () => {
      ;({ ctx, url } = await setup({ spaFallback: 'index.html' }))

      const deepGet = await fetch(`${url}/dashboard/settings`)
      expect(deepGet.status).to.equal(200)
      expect(deepGet.headers.get('content-type')).to.equal('text/html; charset=utf-8')
      expect(await deepGet.text()).to.equal('<h1>Index</h1>\n')

      const deepHead = await fetch(`${url}/dashboard/settings`, { method: 'HEAD' })
      expect(deepHead.status).to.equal(200)
      expect(deepHead.headers.get('content-type')).to.equal('text/html; charset=utf-8')
      expect(deepHead.headers.get('content-length')).to.equal('15')
      expect(await deepHead.text()).to.equal('')

      // Existing files are still served normally
      const existing = await fetch(`${url}/hello.html`)
      expect(existing.status).to.equal(200)
      expect(await existing.text()).to.equal('<h1>Hello</h1>\n')
    })

    it('should preserve 404, errorPages, fallthrough, and exclude for non-SPA or excluded paths', async () => {
      ;({ ctx, url } = await setup({
        spaFallback: 'index.html',
        exclude: ['**/.*', 'private/**'],
        errorPages: { 404: 'errors/404.html' },
      }))

      // Excluded paths must not receive SPA fallback
      const excludedSecret = await fetch(`${url}/.secret`)
      expect(excludedSecret.status).to.equal(404)
      expect(await excludedSecret.text()).to.equal('<h1>Not Found</h1>\n')

      const excludedMissing = await fetch(`${url}/private/dashboard`)
      expect(excludedMissing.status).to.equal(404)
      expect(await excludedMissing.text()).to.equal('<h1>Not Found</h1>\n')

      // Missing non-HTML asset extensions return 404
      const missingAsset = await fetch(`${url}/assets/chunk.js`)
      expect(missingAsset.status).to.equal(404)

      // API requests not accepting text/html return 404
      const apiReq = await fetch(`${url}/api/users`, {
        headers: { accept: 'application/json' },
      })
      expect(apiReq.status).to.equal(404)

      // With fallthrough enabled, non-SPA routes fall through to the next handler
      await ctx.fiber.dispose()
      ;({ ctx, url } = await setup({
        spaFallback: 'index.html',
        fallthrough: true,
      }))
      ctx.std.server.get('/api/users', async () => {
        return new Response(JSON.stringify({ ok: true }), {
          headers: { 'content-type': 'application/json' },
        })
      })
      await sleep()

      const apiRes = await fetch(`${url}/api/users`, {
        headers: { accept: 'application/json' },
      })
      expect(apiRes.status).to.equal(200)
      expect(await apiRes.json()).to.deep.equal({ ok: true })

      const spaRes = await fetch(`${url}/app/profile`, {
        headers: { accept: 'text/html' },
      })
      expect(spaRes.status).to.equal(200)
      expect(await spaRes.text()).to.equal('<h1>Index</h1>\n')
    })

    it('should enforce root containment and exclude rules on the spaFallback target itself', async () => {
      ;({ ctx, url } = await setup({ spaFallback: '../outside.html' }))
      const escaped = await fetch(`${url}/dashboard`)
      expect(escaped.status).to.equal(404)

      await ctx.fiber.dispose()
      ;({ ctx, url } = await setup({
        spaFallback: '.secret',
        exclude: ['**/.*'],
      }))
      const excludedTarget = await fetch(`${url}/dashboard`)
      expect(excludedTarget.status).to.equal(404)
      expect(await excludedTarget.text()).to.equal('')

      // Symlink escape on spaFallback target (NodeFs)
      await ctx.fiber.dispose()
      const baseDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cordis-static-spa-'))
      try {
        const rootDir = path.join(baseDir, 'root')
        await fs.mkdir(rootDir, { recursive: true })
        await fs.writeFile(path.join(baseDir, 'outside.html'), '<h1>OUTSIDE</h1>\n')
        await fs.symlink('../outside.html', path.join(rootDir, 'index.html'))
        const nodeCtx = new Context()
        const rootUrl = pathToFileURL(rootDir + path.sep).href
        await nodeCtx.use(Fs, { baseUrl: rootUrl })
        await nodeCtx.use(NodeFs)
        await nodeCtx.use(Server, { host: '127.0.0.1', port: 0 })
        await nodeCtx.use(Static, {
          root: rootUrl,
          spaFallback: 'index.html',
        } as Static.Config)
        ctx = nodeCtx
        url = nodeCtx.std.server.publicUrl

        const res = await fetch(`${url}/dashboard`)
        expect(res.status).to.equal(404)
        expect(await res.text()).to.equal('')
      } finally {
        await ctx.fiber.dispose()
        await fs.rm(baseDir, { recursive: true, force: true })
      }
    })
  })

  describe('canonical root caching and parallel candidate probing', () => {
    it('should cache canonical root across GET, 304, HEAD, and 404 requests', async () => {
      let realpathRootCalls = 0
      const realpathTargets: string[] = []
      class TrackingFs extends MemoryFs {
        async realpath(target: URL) {
          realpathTargets.push(target.href)
          if (target.href === 'memory:///site/') {
            realpathRootCalls++
          }
          return { url: target }
        }
      }
      ;({ ctx, url } = await setup({}, { Provider: TrackingFs }))

      const r1 = await fetch(`${url}/hello.html`)
      expect(r1.status).to.equal(200)
      expect(await r1.text()).to.equal('<h1>Hello</h1>\n')
      expect(realpathRootCalls).to.equal(1)

      const etag = r1.headers.get('etag')!
      const r2 = await fetch(`${url}/hello.html`, { headers: { 'if-none-match': etag } })
      expect(r2.status).to.equal(304)
      expect(realpathRootCalls).to.equal(1)

      const r3 = await fetch(`${url}/hello.html`, { method: 'HEAD' })
      expect(r3.status).to.equal(200)
      expect(realpathRootCalls).to.equal(1)

      const r4 = await fetch(`${url}/missing-file.txt`)
      expect(r4.status).to.equal(404)
      expect(realpathRootCalls).to.equal(1)
    })

    it('should clear failed canonical root promise so transient startup failures recover', async () => {
      let realpathRootCalls = 0
      let failRootOnce = true
      class TransientRootFs extends MemoryFs {
        async realpath(target: URL) {
          if (target.href === 'memory:///site/') {
            realpathRootCalls++
            if (failRootOnce) {
              failRootOnce = false
              throw new FsError('NotFound', target, 'transient root unavailable')
            }
          }
          return { url: target }
        }
      }
      ;({ ctx, url } = await setup({}, { Provider: TransientRootFs }))

      const first = await fetch(`${url}/hello.html`)
      expect(first.status).to.equal(404)
      expect(realpathRootCalls).to.equal(1)

      const second = await fetch(`${url}/hello.html`)
      expect(second.status).to.equal(200)
      expect(await second.text()).to.equal('<h1>Hello</h1>\n')
      expect(realpathRootCalls).to.equal(2)

      const third = await fetch(`${url}/hello.html`)
      expect(third.status).to.equal(200)
      expect(realpathRootCalls).to.equal(2)
    })

    it('should refresh cached canonical root when a symlinked root target changes while still blocking escapes (NodeFs)', async () => {
      const baseDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cordis-static-retarget-'))
      try {
        const v1Dir = path.join(baseDir, 'v1')
        const v2Dir = path.join(baseDir, 'v2')
        const currentLink = path.join(baseDir, 'current')
        await fs.mkdir(v1Dir, { recursive: true })
        await fs.mkdir(v2Dir, { recursive: true })
        await fs.writeFile(path.join(v1Dir, 'app.txt'), 'VERSION 1\n')
        await fs.writeFile(path.join(v2Dir, 'app.txt'), 'VERSION 2\n')
        await fs.writeFile(path.join(baseDir, 'secret.txt'), 'OUTSIDE SECRET\n')
        await fs.symlink('../secret.txt', path.join(v2Dir, 'escape.txt'))
        await fs.symlink(v1Dir, currentLink)

        const nodeCtx = new Context()
        const rootUrl = pathToFileURL(currentLink + path.sep).href
        await nodeCtx.use(Fs, { baseUrl: rootUrl })
        await nodeCtx.use(NodeFs)
        await nodeCtx.use(Server, { host: '127.0.0.1', port: 0 })
        await nodeCtx.use(Static, { root: rootUrl } as Static.Config)
        ctx = nodeCtx
        url = nodeCtx.std.server.publicUrl

        const res1 = await fetch(`${url}/app.txt`)
        expect(res1.status).to.equal(200)
        expect(await res1.text()).to.equal('VERSION 1\n')

        // Atomically retarget the symlinked root to v2
        const nextLink = path.join(baseDir, 'current-next')
        await fs.symlink(v2Dir, nextLink)
        await fs.rename(nextLink, currentLink)

        const res2 = await fetch(`${url}/app.txt`)
        expect(res2.status).to.equal(200)
        expect(await res2.text()).to.equal('VERSION 2\n')

        // Symlink escapes must still be rejected after root refresh
        const escaped = await fetch(`${url}/escape.txt`)
        expect(escaped.status).to.be.oneOf([403, 404])
        expect(await escaped.text()).to.equal('')
      } finally {
        await ctx?.fiber.dispose()
        await fs.rm(baseDir, { recursive: true, force: true })
      }
    })

    it('should preserve extension and index precedence under out-of-order async completion and open only the winning stream', async () => {
      let inFlight = 0
      let maxConcurrent = 0
      const openedStreams: string[] = []
      const delays: Record<string, number> = {
        'memory:///site/doc.first': 35,
        'memory:///site/doc.second': 2,
        'memory:///site/dir/first.html': 35,
        'memory:///site/dir/second.html': 2,
        'memory:///site/index.html': 2,
      }

      class DelayedProbeFs extends MemoryFs {
        async realpath(target: URL) {
          inFlight++
          maxConcurrent = Math.max(maxConcurrent, inFlight)
          try {
            const delay = delays[target.href] ?? 10
            await sleep(delay)
            return { url: target }
          } finally {
            inFlight--
          }
        }

        async read(target: URL, options?: Parameters<MemoryFs['read']>[1]) {
          openedStreams.push(target.href)
          return super.read(target, options)
        }
      }

      ;({ ctx, url } = await setup(
        {
          extensions: ['.first', '.second'],
          index: ['first.html', 'second.html'],
          spaFallback: 'index.html',
        },
        {
          files: {
            'doc.first': 'FIRST EXTENSION\n',
            'doc.second': 'SECOND EXTENSION\n',
            'dir/first.html': 'FIRST INDEX\n',
            'dir/second.html': 'SECOND INDEX\n',
            'index.html': 'SPA FALLBACK\n',
          },
          Provider: DelayedProbeFs,
        },
      ))

      // Extension fallback: .first resolves slower than .second and spaFallback, but .first must win
      maxConcurrent = 0
      openedStreams.length = 0
      const extRes = await fetch(`${url}/doc`)
      expect(extRes.status).to.equal(200)
      expect(await extRes.text()).to.equal('FIRST EXTENSION\n')
      expect(maxConcurrent).to.be.greaterThan(1)
      expect(openedStreams).to.deep.equal(['memory:///site/doc.first'])

      // Directory index: first.html resolves slower than second.html, but first.html must win
      maxConcurrent = 0
      openedStreams.length = 0
      const dirRes = await fetch(`${url}/dir/`)
      expect(dirRes.status).to.equal(200)
      expect(await dirRes.text()).to.equal('FIRST INDEX\n')
      expect(maxConcurrent).to.be.greaterThan(1)
      expect(openedStreams).to.deep.equal(['memory:///site/dir/first.html'])

      // SPA fallback: missing route probes candidates and spaFallback in parallel, opening only index.html
      maxConcurrent = 0
      openedStreams.length = 0
      const spaRes = await fetch(`${url}/app/route`, { headers: { accept: 'text/html' } })
      expect(spaRes.status).to.equal(200)
      expect(await spaRes.text()).to.equal('SPA FALLBACK\n')
      expect(maxConcurrent).to.be.greaterThan(1)
      expect(openedStreams).to.deep.equal(['memory:///site/index.html'])
    })

    it('should bound concurrent candidate probes for large index and extension lists', async () => {
      let inFlight = 0
      let maxConcurrent = 0
      class ConcurrencyFs extends MemoryFs {
        async realpath(target: URL) {
          inFlight++
          maxConcurrent = Math.max(maxConcurrent, inFlight)
          try {
            await sleep(5)
            return { url: target }
          } finally {
            inFlight--
          }
        }
      }

      const manyExtensions = Array.from({ length: 20 }, (_, i) => `.ext${i}`)
      ;({ ctx, url } = await setup(
        { extensions: manyExtensions },
        { files: { 'target.ext19': 'FOUND LAST\n' }, Provider: ConcurrencyFs },
      ))

      // Warm canonical root cache
      await fetch(`${url}/target.ext19`)

      maxConcurrent = 0
      const res = await fetch(`${url}/target`)
      expect(res.status).to.equal(200)
      expect(await res.text()).to.equal('FOUND LAST\n')
      expect(maxConcurrent).to.be.greaterThan(1)
      expect(maxConcurrent).to.be.at.most(8)
    })

    it('should still reject symlink escapes when canonical root is cached and probed alongside extensions (NodeFs)', async () => {
      const baseDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cordis-static-cached-escape-'))
      try {
        const rootDir = path.join(baseDir, 'root')
        await fs.mkdir(rootDir, { recursive: true })
        await fs.writeFile(path.join(rootDir, 'ok.txt'), 'OK\n')
        await fs.writeFile(path.join(baseDir, 'outside.html'), 'OUTSIDE HTML\n')
        await fs.symlink('../outside.html', path.join(rootDir, 'escaped.html'))
        await fs.symlink('../outside.html', path.join(rootDir, 'index.html'))

        const nodeCtx = new Context()
        const rootUrl = pathToFileURL(rootDir + path.sep).href
        await nodeCtx.use(Fs, { baseUrl: rootUrl })
        await nodeCtx.use(NodeFs)
        await nodeCtx.use(Server, { host: '127.0.0.1', port: 0 })
        await nodeCtx.use(Static, {
          root: rootUrl,
          extensions: ['.html'],
          index: ['index.html'],
        } as Static.Config)
        ctx = nodeCtx
        url = nodeCtx.std.server.publicUrl

        // Warm cached canonical root with a legitimate request
        const warm = await fetch(`${url}/ok.txt`)
        expect(warm.status).to.equal(200)
        expect(await warm.text()).to.equal('OK\n')

        // Direct symlink escape
        const directEscape = await fetch(`${url}/escaped.html`)
        expect(directEscape.status).to.be.oneOf([403, 404])
        expect(await directEscape.text()).to.equal('')

        // Extension fallback pointing to a symlink escape
        const extEscape = await fetch(`${url}/escaped`)
        expect(extEscape.status).to.be.oneOf([403, 404])
        expect(await extEscape.text()).to.equal('')

        // Directory index pointing to a symlink escape
        const indexEscape = await fetch(`${url}/`)
        expect(indexEscape.status).to.be.oneOf([403, 404])
        expect(await indexEscape.text()).to.equal('')
      } finally {
        await ctx?.fiber.dispose()
        await fs.rm(baseDir, { recursive: true, force: true })
      }
    })
  })

  describe('FsError logging and root invalidation', () => {
    it('should log 500-status FsErrors via std:logger and invalidate cached root across realpath, stat, and stream reads', async () => {
      const warnings: unknown[] = []
      let realpathRootCalls = 0
      let failRealpath = false
      let failStat = false
      let failRead = false

      class FailingFs extends MemoryFs {
        async realpath(target: URL) {
          if (target.href === 'memory:///site/') {
            realpathRootCalls++
          }
          if (failRealpath && target.href.endsWith('/noext')) {
            throw new FsError('Unknown', target, 'realpath failure')
          }
          return { url: target }
        }

        async stat(target: URL, options: Parameters<MemoryFs['stat']>[1]) {
          if (failStat && target.href.endsWith('/noext')) {
            throw new FsError('Unknown', target, 'stat failure')
          }
          return super.stat(target, options)
        }

        async read(target: URL, options?: Parameters<MemoryFs['read']>[1]) {
          if (failRead && target.href.endsWith('/noext')) {
            throw new FsError('Unknown', target, 'read failure')
          }
          return super.read(target, options)
        }
      }

      const localCtx = new Context()
      const fakeLogger = Object.assign(() => fakeLogger, {
        debug: () => {},
        info: () => {},
        warn: (err: unknown) => {
          warnings.push(err)
        },
        error: () => {},
      })
      localCtx.provide('std:logger', fakeLogger as any)
      await localCtx.use(Fs, { baseUrl: 'memory:///' })
      await localCtx.use(FailingFs, { files: { site } })
      await localCtx.use(Server, { host: '127.0.0.1', port: 0 })
      await localCtx.use(Static, { root: 'memory:///site/' } as Static.Config)
      ctx = localCtx
      url = localCtx.std.server.publicUrl

      // Warm canonical root cache
      expect((await fetch(`${url}/hello.html`)).status).to.equal(200)
      expect(realpathRootCalls).to.equal(1)

      // 404 does not log a warning
      expect((await fetch(`${url}/does-not-exist`)).status).to.equal(404)
      expect(warnings).to.have.lengthOf(0)

      // 500 from realpath logs warning and invalidates cached root
      failRealpath = true
      expect((await fetch(`${url}/noext`)).status).to.equal(500)
      failRealpath = false
      expect(warnings).to.have.lengthOf(1)
      expect(warnings[0]).to.be.instanceOf(FsError)
      expect((await fetch(`${url}/hello.html`)).status).to.equal(200)
      expect(realpathRootCalls).to.equal(2)

      // 500 from stat logs warning and invalidates cached root
      failStat = true
      expect((await fetch(`${url}/noext`)).status).to.equal(500)
      failStat = false
      expect(warnings).to.have.lengthOf(2)
      expect((await fetch(`${url}/hello.html`)).status).to.equal(200)
      expect(realpathRootCalls).to.equal(3)

      // 500 from stream read on unknown-MIME GET and HEAD logs warning for both
      failRead = true
      expect((await fetch(`${url}/noext`)).status).to.equal(500)
      expect((await fetch(`${url}/noext`, { method: 'HEAD' })).status).to.equal(500)
      failRead = false
      expect(warnings).to.have.lengthOf(4)
    })
  })
})

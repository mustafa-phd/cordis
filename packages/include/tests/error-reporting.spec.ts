import { afterEach, describe, expect, it, vi } from 'vitest'
import { Context, Fiber } from 'cordis'
import Fs, { FsError } from '@cordisjs/fs'
import MemoryFs from '@cordisjs/fs-memory'
import Group from '@cordisjs/group'
import Logger, { Message } from '@cordisjs/logger'
import { getImporter, setImporter, Spec } from '@cordisjs/spec'
import Include, { ConfigFileError } from '../src/index.ts'
import { component, dump, settleAll } from './utils.ts'

const fixtures = new URL('./fixtures/', import.meta.url)
const initialImporter = getImporter()

class ReadOnlyFs extends MemoryFs {
  readOnly = false
  failRename = false

  async access(url: URL, mode: 'write') {
    if (this.readOnly && mode === 'write') {
      throw new FsError('PermissionDenied', url, `read-only: ${url.href}`)
    }
    return super.access(url, mode)
  }

  async rename(src: URL, dest: URL) {
    if (this.failRename) {
      throw new FsError('PermissionDenied', src, `rename failed: ${src.href}`)
    }
    return super.rename(src, dest)
  }
}

describe('Include error reporting fallback', () => {
  let fiber: Fiber | undefined

  afterEach(async () => {
    vi.restoreAllMocks()
    await fiber?.dispose()
    fiber = undefined
    setImporter(initialImporter)
  })

  async function setupWithoutLogger(
    name: string,
    data: any[] | string,
    options: { withLogger?: boolean; patches?: any[] } = {},
  ) {
    setImporter(async (specifier, parent, attributes) => {
      if (specifier === '@cordisjs/group') return { default: Group }
      if (specifier === '@cordisjs/include') return { default: Include }
      return initialImporter!(specifier, parent, attributes)
    })

    const ctx = new Context()
    const messages: Message[] = []
    if (options.withLogger) {
      await ctx.use(Logger)
      ctx.get('std:logger')!.exporter({ export: (msg) => messages.push(msg) })
    }
    await ctx.use(Fs, { baseUrl: new URL('.', import.meta.url).href })
    const fsFiber = await ctx.use(ReadOnlyFs, {
      mount: fixtures.href,
      files: { [name]: typeof data === 'string' ? data : dump(data) },
    })
    const fsProvider = fsFiber as unknown as ReadOnlyFs

    const current = (fiber = ctx[Context.components].use(
      Include,
      {
        path: `./fixtures/${name}`,
        patches: options.patches,
      },
      { getStack: () => [] },
    ))
    await current.then(
      () => {},
      () => {},
    )

    const include = () => current.ctx[Spec.hostKey] as Include
    const file = (path = name) => ctx.std.fs.file(new URL(path, fixtures))
    const settle = async () => {
      await include().refresh()
      await settleAll(include())
    }
    await settle()

    return { ctx, include, file, settle, messages, fsProvider }
  }

  it('forwards config validation errors to custom error listeners and falls back to console.error without std:logger', async () => {
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const app = await setupWithoutLogger('err-validate.yml', [component('a', 1)])

    // Without custom listener: console.error receives ConfigFileError
    await fiber!.update({
      path: './fixtures/err-validate.yml',
      patches: [{ insert: [{ name: './component.ts' }] }],
    })
    await app.settle()
    expect(consoleError).toHaveBeenCalledTimes(1)
    expect(consoleError.mock.calls[0][1]).toBeInstanceOf(ConfigFileError)

    // With custom listener: listener receives ConfigFileError and suppresses console.error
    consoleError.mockClear()
    const captured: unknown[] = []
    app.ctx[Context.components].on('error', (_, error) => {
      captured.push(error)
    })
    await fiber!.update({
      path: './fixtures/err-validate.yml',
      patches: [{ insert: [{ name: './component.ts', id: '' }] }],
    })
    await app.settle()
    expect(captured).toHaveLength(1)
    expect(captured[0]).toBeInstanceOf(ConfigFileError)
    expect(consoleError).not.toHaveBeenCalled()
  })

  it('reports config conflicts via core error pipeline without raw %C placeholders', async () => {
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const app = await setupWithoutLogger('err-conflict.yml', [component('a', 1)])

    // Make a pending in-memory change while file is also modified externally on the same key
    app.include().update('a', { config: { tag: 'a', value: 2 } })
    await app.file().write(dump([component('a', 3)]))
    await app.settle()

    expect(consoleError).toHaveBeenCalledTimes(1)
    const reported = String(consoleError.mock.calls[0][1])
    expect(reported).toContain('config conflict in')
    expect(reported).toContain('entry a')
    expect(reported).not.toContain('%C')
  })

  it('emits readable console.warn without raw %C placeholders for missing and read-only config files', async () => {
    // oxlint-disable-next-line no-console
    const consoleWarn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const app = await setupWithoutLogger('warn-files.yml', [component('a', 1)])

    // Read-only file warning
    app.fsProvider.readOnly = true
    app.include().update('a', { config: { tag: 'a', value: 2 } })
    await app.settle()

    expect(consoleWarn).toHaveBeenCalledTimes(1)
    expect(String(consoleWarn.mock.calls[0][1])).toContain(
      'is read-only, 1 pending change(s) kept in memory',
    )
    expect(String(consoleWarn.mock.calls[0][1])).not.toContain('%C')
    expect(String(consoleWarn.mock.calls[0][1])).not.toContain('%d')

    // Missing file warning during write (without triggering a read first)
    consoleWarn.mockClear()
    app.fsProvider.readOnly = false
    await app.ctx.std.fs.remove(new URL('warn-files.yml', fixtures))
    app.include().update('a', { config: { tag: 'a', value: 3 } })
    await (app.include() as any).flush()

    expect(consoleWarn).toHaveBeenCalledTimes(1)
    expect(String(consoleWarn.mock.calls[0][1])).toContain(
      'is missing, 1 pending change(s) kept in memory',
    )
    expect(String(consoleWarn.mock.calls[0][1])).not.toContain('%C')
    expect(String(consoleWarn.mock.calls[0][1])).not.toContain('%d')
  })

  it('reports write failures through console.warn and core error reporting when std:logger is absent', async () => {
    // oxlint-disable-next-line no-console
    const consoleWarn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const app = await setupWithoutLogger('err-write.yml', [component('a', 1)])

    app.fsProvider.failRename = true
    app.include().update('a', { config: { tag: 'a', value: 2 } })
    await app.settle()

    expect(consoleWarn).toHaveBeenCalledTimes(1)
    expect(String(consoleWarn.mock.calls[0][1])).toContain('failed to write config file')
    expect(String(consoleWarn.mock.calls[0][1])).not.toContain('%C')
    expect(consoleError).toHaveBeenCalledTimes(1)
    expect(consoleError.mock.calls[0][1]).toBeInstanceOf(FsError)

    app.fsProvider.failRename = false
  })

  it('produces no duplicate console output when std:logger is installed', async () => {
    // oxlint-disable-next-line no-console
    const consoleWarn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const app = await setupWithoutLogger('with-logger.yml', [component('a', 1)], {
      withLogger: true,
    })

    app.fsProvider.readOnly = true
    app.include().update('a', { config: { tag: 'a', value: 2 } })
    await app.settle()

    expect(app.messages.some((m) => m.type === 'warn')).toBe(true)
    expect(consoleWarn).not.toHaveBeenCalled()
    expect(consoleError).not.toHaveBeenCalled()

    app.fsProvider.readOnly = false
  })
})

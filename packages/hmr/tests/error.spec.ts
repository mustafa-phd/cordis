import { Context } from 'cordis'
import Logger from '@cordisjs/logger'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { format } from 'node:util'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { handleError, reportWarn } from '../src/error.ts'
import { ModuleLoader } from '../src/runtime/index.ts'

// eslint-disable-next-line no-control-regex
const stripAnsi = (text: string) => text.replace(/\x1b\[[0-9;]*m/g, '')

describe('handleError', () => {
  let dir: string
  let ctx: Context
  let warnings: string[]
  let rawWarnings: unknown[]

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'hmr-error-'))
  })

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true })
  })

  beforeEach(async () => {
    ctx = new Context()
    await ctx.use(Logger)
    warnings = []
    rawWarnings = []
    ctx.get('std:logger')!.exporter({
      export(message) {
        if (message.type === 'warn') {
          rawWarnings.push(message.args[0])
          warnings.push(stripAnsi(format(...message.args)))
        }
      },
    })
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('renders code frames for esbuild BuildFailure errors with zero-based columns converted to one-based', () => {
    const file = join(dir, 'build-failure.ts')
    writeFileSync(file, ['const a = 1', 'const b = ;', 'export { a }'].join('\n'))

    handleError(ctx, {
      errors: [
        {
          text: 'Unexpected ";"',
          location: { file, line: 2, column: 10 },
        },
      ],
    })

    expect(warnings).toHaveLength(1)
    expect(warnings[0]).toContain(`File: ${file}:2:11`)
    expect(warnings[0]).toContain('const b = ;')
    expect(warnings[0]).toContain('Unexpected ";"')
  })

  it('converts esbuild BuildFailure column 0 to one-based column 1', () => {
    const file = join(dir, 'build-failure-col0.ts')
    writeFileSync(file, ['const a = 1', ';broken', 'export { a }'].join('\n'))

    handleError(ctx, {
      errors: [
        {
          text: 'Unexpected ";"',
          location: { file, line: 2, column: 0 },
        },
      ],
    })

    expect(warnings).toHaveLength(1)
    expect(warnings[0]).toContain(`File: ${file}:2:1`)
    expect(warnings[0]).toContain(';broken')
    expect(warnings[0]).toContain('Unexpected ";"')
  })

  it('includes file, line, and converted one-based column when BuildFailure code frame cannot be rendered', () => {
    const missingFile = join(dir, 'missing-build-failure.ts')

    handleError(ctx, {
      errors: [
        {
          text: 'Unexpected end of file',
          location: { file: missingFile, line: 4, column: 0 },
        },
      ],
    })

    expect(warnings).toHaveLength(1)
    expect(warnings[0]).toContain(`${missingFile}:4:1`)
    expect(warnings[0]).toContain('Unexpected end of file')
  })

  it('renders code frames for Node.js SyntaxError from importing a malformed module', async () => {
    const file = join(dir, 'syntax-error.mjs')
    writeFileSync(file, ['export const ok = 1', 'export const broken = ;', ''].join('\n'))

    let caught: unknown
    try {
      await ModuleLoader.fromInternal()!.import(pathToFileURL(file).href, import.meta.url, {})
    } catch (error) {
      caught = error
    }
    expect(caught).toBeInstanceOf(SyntaxError)

    handleError(ctx, caught)

    expect(warnings).toHaveLength(1)
    expect(warnings[0]).toContain(`File: ${file}:2`)
    expect(warnings[0]).toContain('export const broken = ;')
    expect(warnings[0]).toContain('SyntaxError')
  })

  it('renders code frames for missing module import errors (ERR_MODULE_NOT_FOUND)', async () => {
    const file = join(dir, 'missing-import.mjs')
    writeFileSync(
      file,
      [
        'const prefix = 1',
        "import { missing } from './does-not-exist-hmr.mjs'",
        'export { prefix }',
      ].join('\n'),
    )

    let caught: unknown
    try {
      await ModuleLoader.fromInternal()!.import(pathToFileURL(file).href, import.meta.url, {})
    } catch (error) {
      caught = error
    }
    expect(caught).toBeDefined()

    handleError(ctx, caught)

    expect(warnings).toHaveLength(1)
    expect(warnings[0]).toContain(`File: ${file}:2:`)
    expect(warnings[0]).toContain('./does-not-exist-hmr.mjs')
  })

  it('renders code frames for top-level runtime ReferenceError during module evaluation', async () => {
    const file = join(dir, 'runtime-ref-error.mjs')
    writeFileSync(
      file,
      ['const a = 1', 'const b = undeclaredIdentifier + a', 'export { b }'].join('\n'),
    )

    let caught: unknown
    try {
      await ModuleLoader.fromInternal()!.import(pathToFileURL(file).href, import.meta.url, {})
    } catch (error) {
      caught = error
    }
    expect(caught).toBeInstanceOf(ReferenceError)

    handleError(ctx, caught)

    expect(warnings).toHaveLength(1)
    expect(warnings[0]).toContain(`File: ${file}:2:`)
    expect(warnings[0]).toContain('undeclaredIdentifier')
    expect(warnings[0]).toContain('ReferenceError')
  })

  it('renders code frames from explicit error location metadata and transform error messages', () => {
    const file = join(dir, 'meta-error.ts')
    writeFileSync(
      file,
      ['export const first = 1', 'export const second: number = "bad"'].join('\n'),
    )

    handleError(ctx, {
      name: 'TransformError',
      message: `Transform failed with 1 error:\n${file}:2:31: ERROR: Type mismatch`,
    })

    expect(warnings).toHaveLength(1)
    expect(warnings[0]).toContain(`File: ${file}:2:31`)
    expect(warnings[0]).toContain('export const second: number = "bad"')
  })

  it('falls back safely to logger.warn(error) when source files are missing or non-local', () => {
    const missing = new Error('boom')
    missing.stack = `Error: boom\n    at eval (${join(dir, 'nonexistent.ts')}:3:5)`
    handleError(ctx, missing)
    expect(rawWarnings[0]).toBe(missing)

    const remote = new Error('remote error')
    remote.stack = 'Error: remote error\n    at remote (https://example.com/app.js:1:1)'
    handleError(ctx, remote)
    expect(rawWarnings[1]).toBe(remote)

    const internal = new Error('internal error')
    internal.stack =
      'Error: internal error\n    at internal (node:internal/modules/esm/loader:10:5)'
    handleError(ctx, internal)
    expect(rawWarnings[2]).toBe(internal)
  })

  it('falls back to console.warn with [cordis:hmr] prefix when std:logger is absent', () => {
    // oxlint-disable-next-line no-console
    const consoleWarn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const bareCtx = new Context()
    const missingFile = join(dir, 'absent-logger-missing.ts')

    handleError(bareCtx, {
      errors: [
        {
          text: 'Build failed',
          location: { file: missingFile, line: 3, column: 0 },
        },
      ],
    })
    reportWarn(bareCtx, 'failed to reload component at %C', 'src/plugin.ts')

    expect(consoleWarn).toHaveBeenCalledTimes(2)
    expect(consoleWarn).toHaveBeenNthCalledWith(
      1,
      '[cordis:hmr]',
      `${missingFile}:3:1: Build failed`,
    )
    expect(consoleWarn).toHaveBeenNthCalledWith(
      2,
      '[cordis:hmr]',
      'failed to reload component at src/plugin.ts',
    )
  })

  it('routes warnings through std:logger without duplicate console.warn when Logger is installed', () => {
    // oxlint-disable-next-line no-console
    const consoleWarn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const missingFile = join(dir, 'present-logger-missing.ts')

    handleError(ctx, {
      errors: [
        {
          text: 'Build failed',
          location: { file: missingFile, line: 2, column: 0 },
        },
      ],
    })
    reportWarn(ctx, 'failed to reload component at %C', 'src/plugin.ts')

    expect(warnings).toHaveLength(2)
    expect(warnings[0]).toContain(`${missingFile}:2:1`)
    expect(warnings[1]).toContain('src/plugin.ts')
    expect(consoleWarn).not.toHaveBeenCalled()
  })
})

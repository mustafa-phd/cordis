import { Context } from 'cordis'
import Logger from '@cordisjs/logger'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { format } from 'node:util'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { handleError } from '../src/error.ts'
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

  it('renders code frames for esbuild BuildFailure errors', () => {
    const file = join(dir, 'build-failure.ts')
    writeFileSync(file, ['const a = 1', 'const b = ;', 'export { a }'].join('\n'))

    handleError(ctx, {
      errors: [
        {
          text: 'Unexpected ";"',
          location: { file, line: 2, column: 11 },
        },
      ],
    })

    expect(warnings).toHaveLength(1)
    expect(warnings[0]).toContain(`File: ${file}:2:11`)
    expect(warnings[0]).toContain('const b = ;')
    expect(warnings[0]).toContain('Unexpected ";"')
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
})

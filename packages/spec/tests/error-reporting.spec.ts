import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { Context, Fiber } from 'cordis'
import Logger, { Message } from '@cordisjs/logger'
import Fs from '@cordisjs/fs'
import { Spec, SpecHost } from '../src/index.ts'
import { getImporter, setImporter } from '../src/import.ts'
import { callHost, reportWarn } from '../src/runtime.ts'

describe('Spec error reporting fallback', () => {
  const initialImporter = getImporter()
  let root!: Context

  beforeEach(async () => {
    root = new Context()
    await root.use(Fs, { baseUrl: 'file:///app/' })
    setImporter(async (specifier) => {
      throw Object.assign(new Error(`Cannot find module '${specifier}'`), {
        code: 'ERR_MODULE_NOT_FOUND',
      })
    })
  })

  afterEach(async () => {
    vi.restoreAllMocks()
    setImporter(initialImporter)
    await root.fiber.dispose()
  })

  it('falls back to console.error on module import failure when std:logger is absent', async () => {
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const host: SpecHost = { ctx: root }
    const fiber = root.extend({ [Spec.hostKey]: host }).use(Spec, { name: 'missing-plugin' })
    await expect(fiber).rejects.toThrow('missing-plugin')

    expect(consoleError).toHaveBeenCalledTimes(1)
    expect(String(consoleError.mock.calls[0][1])).toContain('missing-plugin')
  })

  it('forwards import, expression, and host callback errors to custom error listeners without console.error', async () => {
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const captured: { fiber: Fiber; error: unknown }[] = []
    root[Context.components].on('error', (fiber, error) => {
      captured.push({ fiber, error })
    })

    const host: SpecHost = {
      ctx: root,
      report() {
        throw new Error('host report boom')
      },
    }

    // 1. inject expression error (Spec._resolveInject)
    const badInject = root.extend({ [Spec.hostKey]: host }).use(Spec, {
      name: 'ignored',
      inject: { __jsExpr: '123' } as any,
    })
    await badInject.then(
      () => {},
      () => {},
    )

    // 2. disabled expression error (SpecRuntime._fail)
    const badDisabled = root.extend({ [Spec.hostKey]: host }).use(Spec, {
      name: 'ignored',
      disabled: { __jsExpr: '(() => { throw new Error("expr boom") })()' } as any,
    })
    await badDisabled.then(
      () => {},
      () => {},
    )

    // 3. host callback error (callHost)
    callHost(host, host.report, 'apply', root.fiber, badDisabled.ctx[Spec.key]!)

    expect(captured).toHaveLength(3)
    expect(String(captured[0].error)).toContain('inject must evaluate to an array or an object')
    expect(String(captured[1].error)).toContain('expr boom')
    expect(String(captured[2].error)).toContain('host report boom')
    expect(consoleError).not.toHaveBeenCalled()
  })

  it('logs once through std:logger without duplicate console.error when Logger is installed', async () => {
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    await root.use(Logger)
    const messages: Message[] = []
    root.get('std:logger')!.exporter({ export: (msg) => messages.push(msg) })

    const host: SpecHost = { ctx: root }
    const fiber = root.extend({ [Spec.hostKey]: host }).use(Spec, { name: 'missing-with-logger' })
    await expect(fiber).rejects.toThrow('missing-with-logger')

    expect(messages.filter((m) => m.type === 'error')).toHaveLength(1)
    expect(consoleError).not.toHaveBeenCalled()
  })

  it('emits plain-text console.warn for non-fatal warnings when std:logger is absent', () => {
    // oxlint-disable-next-line no-console
    const consoleWarn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    reportWarn(root, new Error('expected service foo to be implemented'))

    expect(consoleWarn).toHaveBeenCalledTimes(1)
    expect(consoleWarn).toHaveBeenCalledWith(
      '[cordis:root]',
      'expected service foo to be implemented',
    )
  })
})

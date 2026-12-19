import { Context, Fiber } from '../src/index.ts'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { event, sleep } from './utils.ts'

describe('Error reporting and console fallback', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('falls back to console.error when a fiber fails to load without error listeners', async () => {
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const root = new Context()
    const reason = new Error('load failed')

    const fiber = root.use(function broken() {
      throw reason
    })
    await fiber.then(
      () => {},
      () => {},
    )

    expect(consoleError).toHaveBeenCalledTimes(1)
    expect(consoleError.mock.calls[0][0]).toBe('[cordis:broken]')
    expect(consoleError.mock.calls[0][1]).toBe(reason)
  })

  it('falls back to console.error on disposal error without error listeners', async () => {
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const root = new Context()
    const reason = new Error('dispose failed')

    const fiber = root.use({
      name: 'failingDispose',
      apply: () => () => {
        throw reason
      },
    })
    await fiber
    await fiber.dispose()

    expect(consoleError).toHaveBeenCalledTimes(1)
    expect(consoleError.mock.calls[0][0]).toBe('[cordis:failingDispose]')
    expect(consoleError.mock.calls[0][1]).toBe(reason)
  })

  it('falls back to console.error on rejected async event listener without error listeners', async () => {
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const root = new Context()
    const reason = new Error('async listener failed')

    root.on(event, async () => {
      throw reason
    })
    root.emit(event)
    await sleep(0)

    expect(consoleError).toHaveBeenCalledTimes(1)
    expect(consoleError.mock.calls[0][0]).toBe('[cordis:root]')
    expect(consoleError.mock.calls[0][1]).toBe(reason)
  })

  it('suppresses console.error when an error listener handles the error', async () => {
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const root = new Context()
    const captured: { fiber: Fiber; error: unknown }[] = []
    root[Context.components].on('error', (fiber, error) => {
      captured.push({ fiber, error })
    })

    const reason = new Error('handled error')
    root[Context.components].reportError(reason)

    expect(captured).toHaveLength(1)
    expect(captured[0].fiber).toBe(root.fiber)
    expect(captured[0].error).toBe(reason)
    expect(consoleError).not.toHaveBeenCalled()
  })

  it('falls back to console.error when all registered error listeners return false', () => {
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const root = new Context()
    const declined = vi.fn(() => false)
    root[Context.components].on('error', declined)

    const reason = new Error('unhandled in realm')
    root[Context.components].reportError(reason)

    expect(declined).toHaveBeenCalledTimes(1)
    expect(consoleError).toHaveBeenCalledTimes(1)
    expect(consoleError).toHaveBeenCalledWith('[cordis:root]', reason)
  })

  it('suppresses console.error if at least one listener handles while another returns false', () => {
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const root = new Context()
    const declined = vi.fn(() => false)
    const handled = vi.fn()
    root[Context.components].on('error', declined)
    root[Context.components].on('error', handled)

    const reason = new Error('partially handled')
    root[Context.components].reportError(reason)

    expect(declined).toHaveBeenCalledTimes(1)
    expect(handled).toHaveBeenCalledTimes(1)
    expect(consoleError).not.toHaveBeenCalled()
  })

  it('drops errors thrown by error listeners without crashing or duplicating', async () => {
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const root = new Context()
    root[Context.components].on('error', () => {
      throw new Error('sync listener error')
    })
    root[Context.components].on('error', async () => {
      throw new Error('async listener error')
    })

    expect(() => root[Context.components].reportError(new Error('boom'))).not.toThrow()
    await sleep(0)
    expect(consoleError).not.toHaveBeenCalled()
  })

  it('does not throw if console is unavailable or console.error throws', () => {
    const root = new Context()
    // oxlint-disable-next-line no-console
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {
      throw new Error('console broken')
    })
    expect(() => root[Context.components].reportError(new Error('boom'))).not.toThrow()
    spy.mockRestore()

    const descriptor = Object.getOwnPropertyDescriptor(globalThis, 'console')
    Object.defineProperty(globalThis, 'console', {
      value: undefined,
      configurable: true,
      writable: true,
    })
    try {
      expect(() =>
        root[Context.components].reportError(new Error('boom without console')),
      ).not.toThrow()
    } finally {
      if (descriptor) Object.defineProperty(globalThis, 'console', descriptor)
    }
  })

  it('supports reporting errors with an explicit fiber via ComponentRegistry.reportError', async () => {
    const root = new Context()
    const captured: { fiber: Fiber; error: unknown }[] = []
    root[Context.components].on('error', (fiber, error) => {
      captured.push({ fiber, error })
    })

    const child = root.use(function childComp() {})
    await child
    const reason = new Error('explicit fiber')
    root[Context.components].reportError(reason, child)

    expect(captured).toHaveLength(1)
    expect(captured[0].fiber).toBe(child)
    expect(captured[0].error).toBe(reason)
  })
})

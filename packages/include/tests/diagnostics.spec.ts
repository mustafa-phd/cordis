import { describe, expect, it } from 'vitest'
import { Context, FiberState, Service } from 'cordis'
import Logger, { Message } from '@cordisjs/logger'
import Fs from '@cordisjs/fs'
import MemoryFs from '@cordisjs/fs-memory'
import { getImporter, setImporter } from '@cordisjs/spec'
import { Group } from '@cordisjs/group'
import Include from '../src/index.ts'
import { GROUP_NAME } from '../src/journal.ts'
import { dump, fixtures, harness } from './utils.ts'

describe('Include pending diagnostics', () => {
  const { setup } = harness()

  it('resolves Include.settle() without throwing on pending specs and exposes pending diagnostics', async () => {
    const { ctx, include, logs } = await setup('pending.yml', [
      { id: 'consumer', name: './test-component', inject: ['databse'] },
    ])

    // Provide a closely named service to verify typo suggestions
    ctx.provide('database', { ok: true })

    // settle() must resolve without throwing even though `consumer` is PENDING
    await expect(include().settle()).resolves.toBeUndefined()

    const pending = include().getPendingSpecs()
    expect(pending).toHaveLength(1)
    expect(pending[0]).toMatchObject({
      id: 'consumer',
      name: './test-component',
      missing: ['databse'],
      suggestions: { databse: ['database'] },
    })

    // With logger disabled (default), no pending summary warning is emitted
    expect(logs('warn')).toHaveLength(0)
  })

  it('logs a concise warning summary once on initial settle when logger is enabled', async () => {
    const { include, logs } = await setup(
      'pending-log.yml',
      [{ id: 'blocked', name: './test-component', inject: ['std:f'] }],
      { logger: true },
    )

    const warnings = logs('warn')
    expect(warnings).toHaveLength(1)
    expect(warnings[0]).toContain('1 component(s) still pending')
    expect(warnings[0]).toContain('./test-component')
    expect(warnings[0]).toContain('std:f')
    expect(warnings[0]).toContain('did you mean "std:fs"?')

    // Subsequent settle() calls must not duplicate the initial summary warning
    await include().settle()
    expect(logs('warn')).toHaveLength(1)
  })

  it('keeps late-loaded plugins working after Include.settle() resolves', async () => {
    const { ctx, include } = await setup('late.yml', [
      { id: 'late-consumer', name: './test-component', inject: ['lateService'] },
    ])

    expect(include().getPendingSpecs()).toHaveLength(1)
    expect(include().resolve('late-consumer')?.state).toBe(FiberState.PENDING)

    // Register the missing service at runtime
    ctx.provide('lateService', { value: 42 })
    await include().settle()

    expect(include().getPendingSpecs()).toHaveLength(0)
    expect(include().resolve('late-consumer')?.state).toBe(FiberState.ACTIVE)
  })

  it('reports circular dependency chains for pending declarative components', async () => {
    const initialImporter = getImporter()
    const ctx = new Context()
    const messages: Message[] = []

    class CycleA extends Service {
      static inject = ['cycleB']
      constructor(c: Context) {
        super(c, 'cycleA')
      }
    }

    class CycleB extends Service {
      static inject = ['cycleA']
      constructor(c: Context) {
        super(c, 'cycleB')
      }
    }

    try {
      setImporter(async (specifier, parent, attributes) => {
        if (specifier === GROUP_NAME) return { default: Group }
        if (specifier === '@cordisjs/include') return { default: Include }
        if (specifier === 'mock-cycle-a') return { default: CycleA }
        if (specifier === 'mock-cycle-b') return { default: CycleB }
        return initialImporter!(specifier, parent, attributes)
      })

      await ctx.use(Logger)
      ctx.get('std:logger')!.exporter({ export: (message) => messages.push(message) })
      await ctx.use(Fs, { baseUrl: new URL('.', import.meta.url).href })
      await ctx.use(MemoryFs, {
        mount: fixtures.href,
        files: {
          'cycle.yml': dump([
            { id: 'a', name: 'mock-cycle-a' },
            { id: 'b', name: 'mock-cycle-b' },
          ]),
        },
      })

      const inc = await ctx.use(Include, { path: './fixtures/cycle.yml', logger: true })
      await expect(inc.settle()).resolves.toBeUndefined()

      const pending = inc.getPendingSpecs()
      expect(pending).toHaveLength(2)
      expect(pending).toContainEqual(
        expect.objectContaining({
          id: 'a',
          name: 'mock-cycle-a',
          component: 'CycleA',
          missing: ['cycleB'],
          cycle: ['CycleA', 'CycleB', 'CycleA'],
        }),
      )
      expect(pending).toContainEqual(
        expect.objectContaining({
          id: 'b',
          name: 'mock-cycle-b',
          component: 'CycleB',
          missing: ['cycleA'],
          cycle: ['CycleB', 'CycleA', 'CycleB'],
        }),
      )

      const warnings = messages.filter((m) => m.type === 'warn').map((m) => m.args.join(' '))
      expect(warnings).toHaveLength(1)
      expect(warnings[0]).toContain('CycleA -> CycleB -> CycleA')
    } finally {
      await ctx.fiber.dispose()
      setImporter(initialImporter)
    }
  })
})

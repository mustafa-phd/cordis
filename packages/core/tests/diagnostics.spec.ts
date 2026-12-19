import { describe, expect, it } from 'vitest'
import { Context, FiberError, FiberState, levenshtein, Service } from '../src/index.ts'

describe('DI diagnostics', () => {
  it('computes bounded Levenshtein edit distance accurately', () => {
    expect(levenshtein('database', 'database')).toBe(0)
    expect(levenshtein('databse', 'database')).toBe(1)
    expect(levenshtein('datbse', 'database')).toBe(2)
    expect(levenshtein('db', 'database')).toBeGreaterThan(2)
    expect(levenshtein('cache', 'cach')).toBe(1)
    expect(levenshtein('loggr', 'logger')).toBe(1)
  })

  it('enriches PENDING FiberError with component name, missing tokens, and typo suggestions (edit distance <= 2)', async () => {
    const root = new Context()
    root.provide('database', { query: () => [] })
    root.provide('logger', { info: () => {} })

    const Consumer = {
      name: 'UserService',
      inject: ['databse', 'loggr', 'unrelated'],
      apply() {},
    }

    const fiber = root.use(Consumer)
    const error = await fiber.then(undefined, (reason) => reason)
    expect(FiberError.is(error)).toBe(true)
    if (!FiberError.is(error)) throw new Error('expected FiberError')
    expect(error).toMatchObject({
      code: 'PENDING',
      component: 'UserService',
      missing: ['databse', 'loggr', 'unrelated'],
      suggestions: {
        databse: ['database'],
        loggr: ['logger'],
      },
    })
    expect(error.message).toContain('UserService')
    expect(error.message).toContain('databse (did you mean "database"?)')
    expect(error.message).toContain('loggr (did you mean "logger"?)')
    expect(error.message).toContain('unrelated')
    expect(error.suggestions?.unrelated).toBeUndefined()
  })

  it('detects circular dependencies between pending components in FiberError and ComponentRegistry', async () => {
    const root = new Context()

    class ServiceA extends Service {
      static inject = ['serviceB']
      constructor(ctx: Context) {
        super(ctx, 'serviceA')
      }
    }

    class ServiceB extends Service {
      static inject = ['serviceA']
      constructor(ctx: Context) {
        super(ctx, 'serviceB')
      }
    }

    const fiberA = root.use(ServiceA)
    const fiberB = root.use(ServiceB)

    const errorA = await fiberA.then(undefined, (reason) => reason)
    expect(FiberError.is(errorA)).toBe(true)
    if (!FiberError.is(errorA)) throw new Error('expected FiberError')
    expect(errorA.code).toBe('PENDING')
    expect(errorA.component).toBe('ServiceA')
    expect(errorA.missing).toEqual(['serviceB'])
    expect(errorA.cycle).toEqual(['ServiceA', 'ServiceB', 'ServiceA'])
    expect(errorA.message).toContain('ServiceA -> ServiceB -> ServiceA')

    const diagnostics = root[Context.components].getPendingDiagnostics()
    expect(diagnostics).toHaveLength(2)
    expect(diagnostics).toContainEqual(
      expect.objectContaining({
        fiber: fiberA,
        name: 'ServiceA',
        missing: ['serviceB'],
        cycle: ['ServiceA', 'ServiceB', 'ServiceA'],
      }),
    )
    expect(diagnostics).toContainEqual(
      expect.objectContaining({
        fiber: fiberB,
        name: 'ServiceB',
        missing: ['serviceA'],
        cycle: ['ServiceB', 'ServiceA', 'ServiceB'],
      }),
    )

    // Querying diagnostics must be read-only and leave fiber states unchanged
    expect(fiberA.state).toBe(FiberState.PENDING)
    expect(fiberB.state).toBe(FiberState.PENDING)
  })

  it('detects 3-node cycles and explicit provide declarations', async () => {
    const root = new Context()

    const alpha = {
      name: 'AlphaPlugin',
      provide: 'svc:alpha',
      inject: ['svc:beta'],
      apply() {},
    }
    const beta = {
      name: 'BetaPlugin',
      provide: 'svc:beta',
      inject: ['svc:gamma'],
      apply() {},
    }
    const gamma = {
      name: 'GammaPlugin',
      provide: 'svc:gamma',
      inject: ['svc:alpha'],
      apply() {},
    }

    const fiberAlpha = root.use(alpha)
    root.use(beta)
    root.use(gamma)

    const error = await fiberAlpha.then(undefined, (reason) => reason)
    expect(FiberError.is(error)).toBe(true)
    if (!FiberError.is(error)) throw new Error('expected FiberError')
    expect(error.cycle).toEqual(['AlphaPlugin', 'BetaPlugin', 'GammaPlugin', 'AlphaPlugin'])
    expect(error.message).toContain('AlphaPlugin -> BetaPlugin -> GammaPlugin -> AlphaPlugin')
  })

  it('avoids false-positive cycles and typo suggestions across isolated realms', async () => {
    const root = new Context()
    const realm1 = root.isolate('serviceA').isolate('serviceB').isolate('database')
    const realm2 = root.isolate('serviceA').isolate('serviceB').isolate('database')

    // Provide `database` only in realm1
    realm1.provide('database', {})

    class ServiceA extends Service {
      static inject = ['serviceB']
      constructor(ctx: Context) {
        super(ctx, 'serviceA')
      }
    }

    class ServiceB extends Service {
      static inject = ['serviceA']
      constructor(ctx: Context) {
        super(ctx, 'serviceB')
      }
    }

    const fiberA = realm1.use(ServiceA)
    const fiberB = realm2.use(ServiceB)
    const consumerInRealm2 = realm2.use({
      name: 'Realm2Consumer',
      inject: ['databse'],
      apply() {},
    })

    const errorA = await fiberA.then(undefined, (reason) => reason)
    expect(FiberError.is(errorA)).toBe(true)
    if (!FiberError.is(errorA)) throw new Error('expected FiberError')
    expect(errorA.cycle).toBeUndefined()

    const errorB = await fiberB.then(undefined, (reason) => reason)
    expect(FiberError.is(errorB)).toBe(true)
    if (!FiberError.is(errorB)) throw new Error('expected FiberError')
    expect(errorB.cycle).toBeUndefined()

    // Typo suggestion must not leak `database` from realm1 into realm2
    const errorConsumer = await consumerInRealm2.then(undefined, (reason) => reason)
    expect(FiberError.is(errorConsumer)).toBe(true)
    if (!FiberError.is(errorConsumer)) throw new Error('expected FiberError')
    expect(errorConsumer.suggestions).toEqual({})

    // Whereas two pending fibers inside the SAME isolated realm DO report a cycle
    const fiberBInRealm1 = realm1.use(ServiceB)
    const diagA = root[Context.components].getPendingDiagnostic(fiberA)
    expect(diagA?.cycle).toEqual(['ServiceA', 'ServiceB', 'ServiceA'])
    expect(fiberBInRealm1.state).toBe(FiberState.PENDING)
  })

  it('preserves late-loading plugin activation after querying diagnostics', async () => {
    const root = new Context()
    let activated = false

    const fiber = root.use({
      name: 'LateConsumer',
      inject: ['lateService'],
      apply() {
        activated = true
      },
    })

    const diagnostics = root[Context.components].getPendingDiagnostics()
    expect(diagnostics).toHaveLength(1)
    expect(diagnostics[0].name).toBe('LateConsumer')
    expect(diagnostics[0].missing).toEqual(['lateService'])
    expect(activated).toBe(false)

    root.provide('lateService', { ready: true })
    await fiber
    expect(fiber.state).toBe(FiberState.ACTIVE)
    expect(activated).toBe(true)
    expect(root[Context.components].getPendingDiagnostics()).toHaveLength(0)
  })
})

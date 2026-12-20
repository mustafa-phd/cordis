import { composeError, Context, Fiber, FiberError, FiberState, Inject } from 'cordis'
import type {} from '@cordisjs/logger'
import type {} from '@cordisjs/fs'
import type { StandardSchemaV1 } from '@standard-schema/spec'
import { deepEqual, Dict, isNullable, noop } from 'cosmokit'
import {
  evaluate,
  formatLocation,
  interpolate,
  isJsExpr,
  isRawValue,
  JsExpr,
  SourceLocation,
  swap,
} from './expression.ts'
import { callHost, isObject, reportError, reportWarn, SpecRuntime } from './runtime.ts'
import { planIsolateViaWasm } from './bridge.ts'

export { isJsExpr, isRawValue } from './expression.ts'
export type { JsExpr, RawValue, SourceLocation } from './expression.ts'
export { getImporter, importModule, setImporter, unwrapExports } from './import.ts'
export type { Importer } from './import.ts'
export {
  ConfigValueCodec,
  diffGroupViaWasm,
  getConfigCoreWasm,
  isConfigCoreWasmLoaded,
  planIsolateViaWasm,
} from './bridge.ts'
export type { ConfigCoreWasm, GroupDiffAction, WasmIsolatePlan } from './bridge.ts'
export { defaultJsHostAdapter } from './host.ts'
export type { SpecHostBoundary } from './host.ts'

declare module 'cordis' {
  interface Context {
    /**
     * The nearest `Spec` instance of this context.
     * `Spec` is a thenable, so awaiting it or returning it from an async function settles with its declaration.
     * @experimental
     */
    spec: Spec
    /**
     * Active `Spec` instance bound to this context, if any.
     * @experimental
     */
    [Spec.key]?: Spec
    /**
     * Host capabilities provided to specs within this context.
     * @experimental
     */
    [Spec.hostKey]?: SpecHost
  }
}

export interface SpecConfig {
  id?: string
  name: string
  config?: any
  disabled?: boolean | JsExpr | null
  intercept?: Dict | null
  inject?: Inject | JsExpr | null
  isolate?: Dict<true | string> | null
}

/**
 * The capabilities that a container provides to the specs within its context through `ctx[Spec.hostKey]`.
 * @experimental
 */
export interface SpecHost {
  /** Host context whose `std:fs` resolves relative `name` values and whose `std:logger` reports errors. */
  ctx: Context
  /** Locate a value (or an offset inside a JS expression) of the declaration of `spec` in its source. */
  locate?(spec: Spec, path: readonly PropertyKey[], offset?: number): SourceLocation | undefined
  /** Report a lifecycle step of the inner fiber of `spec`. */
  report?(type: 'apply' | 'reload' | 'unload', fiber: Fiber, spec: Spec): void
  /**
   * Persist a change written back by the component of `spec`:
   * - `{ config }` for a self-update;
   * - `{ disabled: true }` for a self-disposal.
   */
  commit?(spec: Spec, patch: Partial<SpecConfig>): void
  /** Register `spec`, called on its construction. */
  attach?(spec: Spec): void
  /** Notify that `spec` is unloading, where `task` settles once it has unloaded. */
  detach?(spec: Spec, task: Promise<void>): void
  /** Wait until every declaration of the host has settled. */
  settle?(): Promise<void>
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return isObject(value) && !isJsExpr(value) && !isRawValue(value)
}

/**
 * Validate `value` against the `SpecConfig` structure and return any {@link https://standardschema.dev/ | Standard Schema} issues.
 * @experimental
 */
export function validateSpecConfig(value: unknown): StandardSchemaV1.Issue[] {
  if (!isObject(value)) return [{ message: 'spec must be an object', path: [] }]
  const issues: StandardSchemaV1.Issue[] = []
  const check = (key: string, expected: string, valid: (val: any) => boolean, required = false) => {
    const field = value[key]
    if (field === undefined || field === null) {
      if (required) issues.push({ message: `${key} is required`, path: [key] })
    } else if (!valid(field)) {
      issues.push({ message: `${key} must be ${expected}`, path: [key] })
    }
  }
  check('id', 'a non-empty string', (val) => typeof val === 'string' && !!val)
  check('name', 'a string', (val) => typeof val === 'string', true)
  check('disabled', 'a boolean', (val) => typeof val === 'boolean' || isJsExpr(val))
  check('intercept', 'an object', isObject)
  check('inject', 'an array or an object', (val) => Array.isArray(val) || isObject(val))
  if (Array.isArray(value.inject)) {
    // indexed, so that the holes of a sparse array are reported
    for (let index = 0; index < value.inject.length; index++) {
      if (typeof value.inject[index] === 'string') continue
      issues.push({ message: `inject.${index} must be a string`, path: ['inject', index] })
    }
  }
  check('isolate', 'an object', isPlainObject)
  if (isPlainObject(value.isolate)) {
    for (const [name, label] of Object.entries(value.isolate)) {
      if (label === true || typeof label === 'string') continue
      issues.push({ message: `isolate.${name} must be true or a string`, path: ['isolate', name] })
    }
  }
  return issues
}

function quote(value: string) {
  return /^\w*$/.test(value) ? value : JSON.stringify(value)
}

/** The symbol of a service in a global realm, shared by every declaration isolating the same service under the same label. */
function accessGlobal(key: string, label: string) {
  return Symbol.for(`cordis.isolate.${quote(key)}@${quote(label)}`)
}

/**
 * Whether `table` resolves `name` through `boundary`, that is, `boundary` is
 * in the prototype chain of `table` and no table between them maps `name`.
 */
function within(table: Dict<symbol> | null, boundary: Dict<symbol>, name: string) {
  while (table) {
    if (table === boundary) return true
    if (Object.hasOwn(table, name)) return false
    table = Object.getPrototypeOf(table)
  }
  return false
}

/**
 * Realizes the declaration of a component within the lifecycle of its spec fiber,
 * exposing `update()` to reconcile it and `then()` to await its settlement.
 */
export class Spec {
  /**
   * Context property symbol binding a `Spec` instance to its fiber context.
   * @experimental
   */
  static readonly key: unique symbol = Symbol.for('cordis.spec')
  /**
   * Context property symbol providing a `SpecHost` to descendant specs.
   * @experimental
   */
  static readonly hostKey: unique symbol = Symbol.for('cordis.spec.host')

  /** {@link https://standardschema.dev/ | Standard Schema} validator for `SpecConfig`. */
  static Config: StandardSchemaV1<SpecConfig> = {
    '~standard': {
      version: 1,
      vendor: 'cordis',
      validate(value) {
        const issues = validateSpecConfig(value)
        // Write-back changes the resolved declaration without mutating the caller’s input.
        return issues.length ? { issues } : { value: { ...(value as SpecConfig) } }
      },
    },
  }

  /** The host of this spec, read from `ctx[Spec.hostKey]` on construction. */
  readonly host: SpecHost

  /**
   * The context of this declaration, which is the isolation boundary: it owns
   * the isolate map of the declaration, and its `fiber` is the spec fiber.
   * @experimental
   */
  ctx: Context
  private _baseUrl?: string
  /** The local realm: the symbol of each service isolated with `true`. */
  private _realm: Dict<symbol> = Object.create(null)
  /** The realm in which this spec provides itself as the `spec` service. */
  private _specRealm: symbol
  /** The resolved `inject`. */
  private _inject?: Dict
  /**
   * The current `SpecRuntime`, which is constructed
   * - by the `apply` of the outer fiber, if there is one, and is absent until then;
   * - otherwise, on `ctx` by `_start()`.
   */
  private _runtime?: SpecRuntime
  /** The fiber that declares the services of `inject`, present whenever `_inject` is non-empty. */
  private _outerFiber?: Fiber
  /**
   * The inner fiber of this declaration:
   * - before disposal starts, it belongs to `_runtime`;
   * - otherwise, it is unloading, and is cleared once it settles.
   */
  private _innerFiber?: Fiber
  private _failure?: { error: unknown }
  private _locate?: (path: PropertyKey[], offset?: number) => SourceLocation | undefined

  constructor(
    ctx: Context,
    /** Current declaration configuration managed by this spec. */
    public config: SpecConfig,
  ) {
    const host = ctx[Spec.hostKey]
    if (!host) throw new TypeError('spec host is not available on the context')
    this.host = host
    this._baseUrl = host.ctx.get('std:fs')?.baseUrl?.href
    if (host.locate) {
      this._locate = (path, offset) => host.locate!(this, path, offset)
    }

    this._specRealm = Symbol('spec')
    const isolate = Object.create(ctx[Context.isolate])
    isolate.spec = this._specRealm
    this.ctx = ctx.extend({ [Context.isolate]: isolate })

    // The disposers of an effect iterator are drained serially in reverse order,
    // so the `spec` service is withdrawn after the inner fiber has unloaded.
    ctx.effect(
      function* (this: Spec) {
        yield this.ctx[Context.services].provide('spec', this)
        // on the context of the spec fiber, so that `fiber.ctx[Spec.key]` reads it
        ctx[Spec.key] = this
        // before the first evaluation, whose errors the host may locate
        callHost(host, host.attach, this)
        yield () => {
          if (ctx[Spec.key] === this) delete ctx[Spec.key]
          this._failure = undefined
          this._stop()
          const task = this._innerFiber?.settle().then(noop) ?? Promise.resolve()
          callHost(host, host.detach, this, task)
          return task
        }
      }.bind(this),
      'spec',
    )

    ctx.fiber.on('update', (next: SpecConfig) => {
      this._update(next)
    })

    this._updateIsolate()
    this._update(config)
  }

  /** The `id` of the declaration, if any. */
  get id() {
    return this.config.id
  }

  /**
   * Get the specs from the outermost one to this spec, through the specs that contain their hosts.
   * - The ids of the returned specs locate this spec under the host of the first one.
   * - The walk stops before a spec without an id.
   * - Returns `undefined` if this spec has no id.
   * @experimental
   */
  path(): Spec[] | undefined {
    if (this.id === undefined) return
    const outer = this.host.ctx.get('spec')
    return [...(outer?.path() ?? []), this]
  }

  /**
   * The inner fiber of this spec, which runs the component specified by `name`.
   * @experimental
   */
  get fiber(): Fiber | undefined {
    return this._innerFiber
  }

  /**
   * The lifecycle state of this spec, which is `snapshot?.state`.
   * @experimental
   */
  get state(): FiberState | undefined {
    return this.snapshot?.state
  }

  /**
   * Snapshot of the lifecycle state of this spec, which is the first that applies of:
   * - the snapshot of the spec fiber, if it is not `ACTIVE`;
   * - the snapshot of `fiber`, if disposal has started but not finished (e.g. `UNLOADING` after the component is disabled);
   * - `FAILED`, if `inject` fails to evaluate;
   * - the snapshot of the fiber that declares the services of `inject`, if it is not `ACTIVE` (e.g. `PENDING` while waiting for them);
   * - `FAILED`, if any other field of the config fails to evaluate, or the component fails to import;
   * - `LOADING`, while the component specified by `name` is being imported;
   * - the snapshot of `fiber`, if disposal has not started;
   * - `undefined` otherwise, as no component is running.
   *
   * A settled state implies that no work of this spec is in flight.
   * @experimental
   */
  get snapshot(): Fiber.Snapshot | undefined {
    // The result is the snapshot of the first stage, from the outermost, that is not `ACTIVE`.
    // Two requirements of fibers determine the order:
    // - a settled state is reported only when no work is in flight;
    // - a stage takes precedence over the stages that it creates on load and releases on unload.
    // Branches that never hold at the same time are unordered.

    // the spec fiber, which creates every stage and waits for a detached inner fiber on unload
    const specFiber = this.ctx.fiber
    if (specFiber.state !== FiberState.ACTIVE) return specFiber.snapshot

    // A detached inner fiber that has not settled is in flight, while the stages below
    // may already report a settled state, e.g. a failure or the outer fiber in `PENDING`.
    // It never coexists with a live inner fiber.
    const inner = this._innerFiber
    if (inner && !inner.runtime!.fibers.has(inner) && inner.state !== FiberState.DISPOSED) {
      return inner.snapshot
    }

    // The failure of `inject`, settled, hence after a detached inner fiber.
    // It removes the outer fiber and the runtime, so it excludes the stages below.
    if (this._failure) return { state: FiberState.FAILED, reason: this._failure.error }

    // the outer fiber, which creates the runtime
    const outer = this._outerFiber
    if (outer && outer.state !== FiberState.ACTIVE) return outer.snapshot

    // The runtime and the inner fiber that it creates, hence after the outer fiber.
    // They are mutually exclusive:
    // - a failure stops the import and the inner fiber;
    // - an import starts without a live inner fiber, and ends as it creates one.
    const runtime = this._runtime
    if (runtime?.['_failure']) {
      return { state: FiberState.FAILED, reason: runtime['_failure'].error }
    }
    if (runtime?.['_importTask']) {
      return { state: FiberState.LOADING, inertia: runtime['_importTask'].promise }
    }
    if (inner && inner.runtime!.fibers.has(inner)) return inner.snapshot
  }

  /**
   * Evaluate a JavaScript expression in the context where this spec evaluates `disabled`, `intercept` and `config`.
   * Errors of the expression are thrown as is.
   * - Throws a `FiberError` with code `DISPOSED` if this spec is disposed.
   * - Throws a `FiberError` with code `NOT_RUNNING` while the services of `inject` are unavailable.
   * @experimental
   */
  evaluate(expr: string): unknown {
    if (this.ctx[Spec.key] !== this) throw new FiberError('DISPOSED')
    // The outer fiber declares the services of `inject`, and constructs the runtime on its context when applied.
    const ctx = this._outerFiber ? this._runtime?.ctx : this.ctx
    if (!ctx) throw new FiberError('NOT_RUNNING', 'the services of inject are unavailable')
    return evaluate(ctx, expr)
  }

  /** Update the declaration through the spec fiber. */
  update(options: SpecConfig): Promise<void> {
    if (this.ctx[Spec.key] !== this) {
      return Promise.reject(new FiberError('DISPOSED'))
    }
    return this.ctx.fiber.update(options)
  }

  /**
   * The frames of this declaration: the frame located by the host, if any,
   * followed by the frames of the spec fiber.
   */
  private _getStack = (): string[] => {
    const location = this._locate?.([])
    const label = this.config.id ?? this.config.name
    const frames = location ? [`    at ${label} (${formatLocation(location)})`] : []
    return [...frames, ...(this.ctx.fiber.options.getStack?.() ?? [])]
  }

  private _update(next: SpecConfig) {
    const prev = this.config
    this.config = next
    this._failure = undefined

    // step 1: isolate, before anything that evaluates or creates a fiber;
    // the constructor applies the initial isolation
    if (!deepEqual(next.isolate, prev.isolate)) this._updateIsolate()

    // step 2: a literal `disabled: true` needs no service
    if (next.disabled === true) {
      this._stop()
      this._inject = undefined
      return
    }

    // step 3: only a transition between empty and non-empty declarations changes the context
    const outer = this._outerFiber
    if (!this._inject || !deepEqual(next.inject, prev.inject)) {
      const initialized = !!this._inject
      this._resolveInject(next.inject)
      if (!initialized || !this._inject || !outer !== !Object.keys(this._inject).length) {
        this._stop()
        if (this._inject) this._start()
        return
      }
      if (outer) {
        const loading = outer.state === FiberState.LOADING
        outer.setInject(this._inject)
        // An in-flight outer load could evaluate the new declaration with its old bindings.
        // Restarting may repeat an import, but this load has not yet created an inner fiber.
        if (loading) return outer.restart()
      }
    }

    // step 4: the rest of the declaration; without a `SpecRuntime`,
    // the one that the outer fiber constructs later reads `this.config`
    if (outer?.state === FiberState.UNLOADING) return
    this._runtime?.update(next)
  }

  /** Evaluate `inject` into `_inject`, which is `undefined` on failure. */
  private _resolveInject(inject: SpecConfig['inject']) {
    try {
      const value = composeError(
        () => interpolate(this.ctx, inject, ['inject'], this._locate, this._getStack),
        this._getStack,
      )
      if (!isNullable(value) && typeof value !== 'object') {
        throw new TypeError('inject must evaluate to an array or an object')
      }
      this._inject = Inject.resolve(value)
    } catch (error) {
      reportError(this.host.ctx, error)
      this._failure = { error }
      this._inject = undefined
    }
  }

  private _start() {
    if (!Object.keys(this._inject!).length) {
      new SpecRuntime(this.ctx)
      return
    }
    this._outerFiber = this.ctx[Context.components].use(
      {
        name: 'spec:inner',
        inject: this._inject,
        apply: (ctx: Context) => {
          const runtime = new SpecRuntime(ctx)
          return () => runtime.dispose()
        },
      },
      undefined,
      { getStack: this._getStack },
    ).ctx.fiber
  }

  private _stop() {
    // the inner fiber is detached before the outer fiber waits for it
    this._runtime?.dispose()
    const fiber = this._outerFiber
    this._outerFiber = undefined
    fiber?.dispose()
  }

  /**
   * Apply `isolate` to the isolation boundary: delegate isolation map diffing and
   * realm transfer planning to `cordis-config-core` over WASM, then apply the
   * returned instructions to the live isolate map, service registry, and fibers.
   * The change is completed synchronously, so that a later change of the
   * isolation computes its diff from a consistent registry.
   */
  private _updateIsolate() {
    const ctx = this.ctx
    const parent = this.ctx.fiber.ctx
    const oldMap = ctx[Context.isolate]
    const parentIsolate = parent[Context.isolate]

    // Assign ephemeral numeric RealmIds to live JS Symbols for serializable WASM snapshot.
    const symbolToId = new Map<symbol, number>()
    const idToSymbol = new Map<number, symbol>()
    let nextRealmId = 1
    const intern = (sym: symbol): number => {
      let id = symbolToId.get(sym)
      if (id === undefined) {
        id = nextRealmId++
        symbolToId.set(sym, id)
        idToSymbol.set(id, sym)
      }
      return id
    }

    const parentMap: Record<string, number> = Object.create(null)
    for (const name in parentIsolate) {
      if (parentIsolate[name]) parentMap[name] = intern(parentIsolate[name])
    }

    const oldMapSnapshot: Record<string, number> = Object.create(null)
    for (const name in oldMap) {
      if (oldMap[name]) oldMapSnapshot[name] = intern(oldMap[name])
    }

    const specIsolate: Record<string, 'Local' | { Global: string }> = Object.create(null)
    const existingLocalRealms: Record<string, number> = Object.create(null)
    const existingGlobalRealms = new Map<[string, string], number>()

    for (const [name, sym] of Object.entries(this._realm)) {
      existingLocalRealms[name] = intern(sym)
    }

    // Pre-register global symbols referenced by `this.config.isolate` so their identity
    // matches existing providers in `ServiceRegistry.store`.
    const candidateNames = new Set<string>([
      ...Object.keys(oldMapSnapshot),
      ...Object.keys(parentMap),
    ])
    for (const [name, label] of Object.entries(this.config.isolate ?? {})) {
      candidateNames.add(name)
      if (label === true) {
        specIsolate[name] = 'Local'
      } else {
        specIsolate[name] = { Global: label }
        existingGlobalRealms.set([name, label], intern(accessGlobal(name, label)))
      }
    }

    const specRealmId = intern(this._specRealm)

    // Snapshot active service providers for every candidate `(name, realmId)`.
    const providers = new Map<[string, number], { has_fiber: boolean; inside: boolean }>()
    const seenProviders = new Set<string>()
    for (const name of candidateNames) {
      const candidateSyms = new Set<symbol>()
      if (oldMap[name]) candidateSyms.add(oldMap[name])
      if (parentIsolate[name]) candidateSyms.add(parentIsolate[name])
      if (this._realm[name]) candidateSyms.add(this._realm[name])
      const declared = this.config.isolate?.[name]
      if (typeof declared === 'string') candidateSyms.add(accessGlobal(name, declared))
      for (const sym of candidateSyms) {
        const impl = ctx[Context.services].store[sym]
        if (!impl) continue
        const realmId = intern(sym)
        const dedupeKey = `${name}\0${realmId}`
        if (seenProviders.has(dedupeKey)) continue
        seenProviders.add(dedupeKey)
        const hasFiber = (impl.ctx.fiber as unknown) != null
        providers.set([name, realmId], {
          has_fiber: hasFiber,
          inside: hasFiber ? within(impl.ctx[Context.isolate], oldMap, name) : false,
        })
      }
    }

    const plan = planIsolateViaWasm({
      parent_map: parentMap,
      old_map: oldMapSnapshot,
      spec_isolate: specIsolate,
      existing_local_realms: existingLocalRealms,
      existing_global_realms: existingGlobalRealms,
      spec_realm: specRealmId,
      next_realm_id: nextRealmId,
      providers,
    })

    if (plan) {
      for (const warning of plan.warnings) {
        reportWarn(this.host.ctx, new Error(warning))
      }

      // Instantiate newly requested local and global symbols.
      for (const { name, realm_id } of plan.new_local_realms) {
        const sym = Symbol(`${name}#${this.config.id ?? this.config.name}`)
        this._realm[name] = sym
        idToSymbol.set(realm_id, sym)
      }
      for (const { name, label, realm_id } of plan.new_global_realms) {
        idToSymbol.set(realm_id, accessGlobal(name, label))
      }

      // step 3: set prototype and swap own isolate entries in place
      const newOwn: Dict<symbol> = Object.create(null)
      for (const [name, realmId] of Object.entries(plan.new_own_entries)) {
        const sym = idToSymbol.get(realmId)
        if (sym) newOwn[name] = sym
      }
      Object.setPrototypeOf(ctx[Context.isolate], parentIsolate)
      swap(ctx[Context.isolate], newOwn)

      // step 4: apply explicit realm transfers to ServiceRegistry.store
      for (const transfer of plan.transfers) {
        const sym1 = idToSymbol.get(transfer.from_realm)
        const sym2 = idToSymbol.get(transfer.to_realm)
        if (!sym1 || !sym2) continue
        const impl = ctx[Context.services].store[sym1]
        if (impl && !ctx[Context.services].store[sym2]) {
          ctx[Context.services].store[sym2] = impl
          delete ctx[Context.services].store[sym1]
          impl.isolate = sym2
        }
      }

      // step 5: reflect notify on both sides of the transfer
      const diffEntries = plan.notifications.map((n) => ({
        name: n.name,
        symbols: [
          n.old_realm != null ? idToSymbol.get(n.old_realm) : undefined,
          n.new_realm != null ? idToSymbol.get(n.new_realm) : undefined,
        ] as const,
        inside: n.inside,
      }))
      const diffByName = new Map(diffEntries.map((entry) => [entry.name, entry]))
      const diffNames = diffEntries.map((entry) => entry.name)

      for (const side of [0, 1] as const) {
        let notifier = ctx
        for (const entry of diffEntries) {
          const sym = entry.symbols[side]
          if (sym) notifier = notifier.isolate(entry.name, sym)
        }
        notifier[Context.services].notify(diffNames, (targetCtx, name) => {
          const entry = diffByName.get(name)!
          const symbol = entry.symbols[side]
          return (
            !!symbol &&
            targetCtx[Context.isolate][name] === symbol &&
            within(targetCtx[Context.isolate], oldMap, name) !== entry.inside
          )
        })
      }
      return
    }

    // Fallback when WASM artifact is unavailable.
    const newMap: Dict<symbol> = Object.create(parentIsolate)
    for (const [name, label] of Object.entries(this.config.isolate ?? {})) {
      newMap[name] =
        label === true
          ? (this._realm[name] ??= Symbol(`${name}#${this.config.id ?? this.config.name}`))
          : accessGlobal(name, label)
    }
    newMap.spec = this._specRealm

    const diff: Dict<[symbol, symbol, boolean]> = Object.create(null)
    const names = new Set<string>()
    for (const name in oldMap) names.add(name)
    for (const name in newMap) names.add(name)
    for (const name of names) {
      if (newMap[name] === oldMap[name]) continue
      for (const symbol of [oldMap[name], newMap[name]]) {
        const impl = symbol && ctx[Context.services].store[symbol]
        if (!impl) continue
        if (!impl.ctx.fiber) {
          reportWarn(this.host.ctx, new Error(`expected service ${name} to be implemented`))
          continue
        }
        const inside = within(impl.ctx[Context.isolate], oldMap, name)
        diff[name] = [oldMap[name], newMap[name], inside]
        if (!inside) break
      }
    }

    Object.setPrototypeOf(ctx[Context.isolate], parentIsolate)
    swap(ctx[Context.isolate], newMap)

    for (const [symbol1, symbol2, inside] of Object.values(diff)) {
      const impl = ctx[Context.services].store[symbol1]
      if (inside && impl && !ctx[Context.services].store[symbol2]) {
        ctx[Context.services].store[symbol2] = impl
        delete ctx[Context.services].store[symbol1]
        impl.isolate = symbol2
      }
    }

    for (const side of [0, 1] as const) {
      let notifier = ctx
      for (const [name, symbols] of Object.entries(diff)) {
        if (symbols[side]) notifier = notifier.isolate(name, symbols[side])
      }
      notifier[Context.services].notify(Object.keys(diff), (targetCtx, name) => {
        const [, , inside] = diff[name]
        const symbol = diff[name][side]
        return (
          !!symbol &&
          targetCtx[Context.isolate][name] === symbol &&
          within(targetCtx[Context.isolate], oldMap, name) !== inside
        )
      })
    }
  }

  /**
   * The pending work of this declaration, or `undefined` when it is idle.
   * @experimental
   */
  get inertia(): Promise<unknown> | undefined {
    const inner = this._innerFiber
    return (
      this.ctx.fiber.inertia ??
      this._outerFiber?.inertia ??
      // a detached inner fiber stays in place for a few microtasks after it settles
      (inner && !inner.runtime!.fibers.has(inner) && inner.state !== FiberState.DISPOSED
        ? inner.settle()
        : undefined) ??
      this._runtime?._pending()
    )
  }

  private async _settle(): Promise<Fiber.Snapshot | undefined> {
    while (this.inertia) {
      await this.inertia
    }
    // a spec without pending work is in a settled state
    return this.snapshot
  }

  /**
   * Wait until this spec settles, then call:
   * - `onRejected` with the failure, if `state` is `FAILED`;
   * - `onFulfilled` with the component instance, if `state` is `ACTIVE` and the component is a class;
   * - `onFulfilled` with `undefined` otherwise.
   *
   * Unlike a `Promise`, `onFulfilled` receives a thenable instance as is without unwrapping it;
   * `await spec` and `spec.then()` without `onFulfilled` still unwrap it through `Promise` resolution.
   * @experimental
   */
  then<R1 = unknown, R2 = never>(
    onFulfilled?: ((value: unknown) => R1) | null,
    onRejected?: ((reason: unknown) => R2) | null,
  ): Promise<Awaited<R1 | R2>> {
    // returning a thenable from a callback resolves the returned promise, hence `Awaited`
    return this._settle().then((snapshot) => {
      if (snapshot?.state === FiberState.FAILED) {
        if (!onRejected) throw snapshot.reason
        return onRejected(snapshot.reason)
      }
      const value = snapshot?.state === FiberState.ACTIVE ? snapshot.value : undefined
      return onFulfilled ? onFulfilled(value) : (value as R1)
    }) as Promise<Awaited<R1 | R2>>
  }
}

export default Spec

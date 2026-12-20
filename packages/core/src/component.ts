import { Awaitable, defineProperty, Dict } from 'cosmokit'
import { StandardSchemaV1 } from '@standard-schema/spec'
import { Context } from './context.ts'
import { EventEmitter } from './events.ts'
import {
  collectPendingDiagnostic,
  collectPendingDiagnostics,
  PendingDiagnostic,
} from './diagnostics.ts'
import { Fiber, FiberState } from './fiber.ts'
import { buildStack, getTraceable, isObject, isTraceable, symbols, withProps } from './utils.ts'

const emptyOptions: Fiber.Options = Object.freeze({})

function isApplicable(object: Component) {
  return object && typeof object === 'object' && typeof object.apply === 'function'
}

function reportToConsole(fiber: Fiber, error: unknown) {
  try {
    const label = fiber?.name ? `[cordis:${fiber.name}]` : '[cordis]'
    // oxlint-disable-next-line no-console
    globalThis.console?.error?.(label, error)
  } catch {}
}

export type Inject<M = Dict> = readonly (keyof M)[] | { readonly [K in keyof M]?: M[K] }

export type InjectKey = keyof {
  [K in keyof Context & string as Context[K] extends { [symbols.metadata]: any } ? K : never]: any
}

/**
 * Decorator declaring a required service on a class component or class method.
 *
 * - On a class: adds `name` (with optional intercept metadata `config`) to the static `inject` map, preserving inheritance.
 * - On a method: defers execution through `ctx.inject()` during component initialization until the declared services are available.
 * @experimental
 */
export function Inject<K extends InjectKey>(
  name: K,
  config?: Context[K] extends { [symbols.metadata]: infer T } ? T : never,
) {
  return function (
    value: any,
    decorator: ClassDecoratorContext<any> | ClassMethodDecoratorContext<any>,
  ) {
    if (decorator.kind === 'class') {
      if (!Object.hasOwn(value, 'inject')) {
        defineProperty(value, 'inject', Object.create(Object.getPrototypeOf(value).inject ?? null))
        defineProperty(value.inject, symbols.checkProto, true)
      }
      value.inject[name] = config
    } else if (decorator.kind === 'method') {
      const meta = (value[symbols.decorator] ??= {})
      const inject = (meta.inject ??= Object.create(null))
      inject[name] = config
      if (!meta.initialized) {
        meta.initialized = true
        decorator.addInitializer(function () {
          const property = this[symbols.tracker]?.property
          ;(this[symbols.initHooks] ??= []).push(() => {
            ;(this.ctx as Context).inject(inject, (ctx) => {
              return value.call(property ? withProps(this, { [property]: ctx }) : this)
            })
          })
        })
      }
    } else {
      throw new Error('@Inject() can only be used on class or class methods')
    }
  }
}

export namespace Inject {
  /**
   * Normalize an array, object or decorator-inherited `Inject` declaration into
   * a plain map from service name to intercept metadata (or `null`).
   */
  export function resolve(inject: Inject | null | undefined, result: Dict = Object.create(null)) {
    if (!inject) return result
    if (Array.isArray(inject)) {
      for (const name of inject) {
        result[name] = null
      }
    } else if (Reflect.has(inject, symbols.checkProto)) {
      Object.assign(result, resolve(Object.getPrototypeOf(inject)))
      for (const name of Object.keys(inject)) {
        result[name] = inject[name] ?? null
      }
    } else {
      for (const name of Object.keys(inject)) {
        result[name] = inject[name] ?? null
      }
    }
    return result
  }
}

/**
 * A component definition passed to {@link Context.use}: a function, a class or an object with an `apply` method.
 *
 * - All three shapes receive `(ctx, config)` and accept the metadata properties of {@link Component.Base}.
 * - A function or `apply` method may return an effect (such as a cleanup function) that is reverted on unload; a class component can define `[Service.init]()` for the same purpose.
 * @expandType Component.Function code
 * @expandType Component.Constructor code
 * @expandType Component.Object code
 * @expandType Component.Base section
 */
export type Component<T = any> =
  | Component.Function<T>
  | Component.Constructor<T>
  | Component.Object<T>

export namespace Component {
  /**
   * Shared metadata properties accepted on any {@link Component} shape.
   * @instance component
   */
  export interface Base<T = any> {
    /** Display name used for fiber diagnostics and default logger names. */
    name?: string
    /** {@link https://standardschema.dev/ | Standard Schema} validator applied to configuration before activation or update. */
    Config?: StandardSchemaV1<any, T>
    /** Services required before the component activates, as an array of service names or a map from service name to interception metadata. */
    inject?: Inject
    /** Optional service name(s) declared as provided by this component, used for pending dependency diagnostics. */
    provide?: string | readonly string[]
  }

  export interface Transform<S, T> {
    schema?: true
    Config: (config: S) => T
  }

  export interface Function<T = any> extends Base<T> {
    (ctx: Context, config: T): any
  }

  export interface Constructor<T = any> extends Base<T> {
    new (ctx: Context, config: T): any
  }

  export interface Object<T = any> extends Base<T> {
    apply(ctx: Context, config: T): any
  }

  /**
   * Shared runtime record tracking all live fibers for a registered component callback.
   * @experimental
   * @hidden
   */
  export interface Runtime {
    /** Display name copied from the first registered component shape. */
    name?: string
    /** Live fibers currently associated with this component runtime. */
    fibers: Set<Fiber>
    /** Executable function identifying this runtime in the registry. */
    callback: globalThis.Function
    /** Standard Schema validator applied to each fiber's configuration. */
    Config?: StandardSchemaV1
    /** Optional declared service name(s) provided by this component, used for pending dependency diagnostics. */
    provide?: readonly string[]
  }

  export type Parameters<P> = P extends (ctx: Context, ...args: infer R) => any
    ? R
    : P extends new (ctx: Context, ...args: infer R) => any
      ? R
      : P extends { apply(ctx: Context, ...args: infer R): any }
        ? R
        : never

  export type Config<P> = P extends Transform<infer S, any> ? S : Parameters<P>[0]

  // the value that an awaited fiber of the component resolves to when it is active
  export type Instance<P> = P extends new (...args: any) => infer I
    ? I
    : P extends { apply: new (...args: any) => infer I }
      ? I
      : void

  export type Args<P> = undefined extends Config<P> ? [config?: Config<P>] : [config: Config<P>]

  /** Define an object component with contextual typing and preserved component shape. */
  export function define<const P extends Component.Object>(component: P): P {
    return component
  }
}

declare module './context.ts' {
  interface Context extends Pick<ComponentRegistry, 'inject' | 'use' | 'plugin'> {}
}

export namespace ComponentRegistry {
  export interface Events {
    /**
     * A component fiber was registered in the registry, or removed on disposal.
     * Listeners must not change the fiber's state.
     * @experimental
     * @dispatch emit
     */
    fiber(fiber: Fiber): void
    /**
     * A fiber was reassigned to a replacement component by {@link ComponentRegistry.replace},
     * after its dependencies are re-checked and before the fiber restarts.
     * Listeners must not change the fiber's state.
     * @experimental
     * @dispatch emit
     */
    replace(fiber: Fiber): void
    /**
     * A fiber transitioned to a new {@linkcode FiberState}.
     * Listeners must not change the fiber's state.
     * @experimental
     * @dispatch emit
     */
    status(fiber: Fiber, oldValue: FiberState): void
    /**
     * An error that cannot be thrown to a caller occurred in `fiber`, such as a failed disposal or a rejected asynchronous listener.
     * Returning `false` indicates that the listener did not handle the error.
     * Errors thrown and promises rejected by the listeners of this event are dropped.
     * @experimental
     * @dispatch emit
     */
    error(fiber: Fiber, error: unknown): Awaitable<boolean | void>
  }
}

export interface ComponentRegistry extends Pick<EventEmitter<ComponentRegistry.Events>, 'on'> {}

/**
 * Component registry installed as `ctx[Context.components]`, managing registered components and their fibers.
 * @instance components
 */
export class ComponentRegistry {
  /**
   * Whether `use()` and `plugin()` capture caller stack traces when `options.getStack` is not provided.
   * @experimental
   */
  captureStack = true
  private _counter = 0
  private _internal = new Map<Function, Component.Runtime>()
  private _aliases = new WeakMap<Function, Component>()
  private _events: EventEmitter<ComponentRegistry.Events>

  static {
    EventEmitter.mixin(this.prototype, '_events', ['on'])
  }

  /** @internal */
  constructor(private ctx: Context) {
    defineProperty(this, symbols.tracker, {
      property: 'ctx',
      noShadow: true,
    })

    this._events = new EventEmitter(ctx, { label: 'ctx[Context.components]' })
  }

  /**
   * Report an unobserved error associated with `fiber` (defaulting to the current context's fiber)
   * through registered `error` listeners, falling back to `console.error` when no listener handles it.
   * @experimental
   */
  reportError(error: unknown, fiber: Fiber = this.ctx.fiber): void {
    this._reportError(fiber, error)
  }

  // Dispatch the `error` event without the error handling of `emit()`,
  // which would report a failure of a listener as another `error` event.
  /** @internal */
  _reportError(fiber: Fiber, error: unknown) {
    const hooks = this._events._getHooks('error')
    let handled = false
    if (hooks) {
      const fiberTraceable = isTraceable(fiber)
      const errorTraceable = isTraceable(error)
      for (const hook of hooks) {
        if (hook.removed) continue
        try {
          const tracedFiber = fiberTraceable ? getTraceable(hook.ctx, fiber) : fiber
          const tracedError = errorTraceable ? getTraceable(hook.ctx, error) : error
          const result: unknown = hook.callback(tracedFiber, tracedError)
          if (result !== false) handled = true
          if (isObject(result)) Promise.resolve(result).catch(() => {})
        } catch {
          handled = true
        }
      }
    }
    if (!handled) {
      reportToConsole(fiber, error)
    }
  }

  /** @internal */
  _allocateId() {
    return ++this._counter
  }

  /**
   * Extract the identifying executable function from `component`.
   * @returns the executable function, or `undefined` if `component` is invalid.
   * @experimental
   * @hidden
   */
  resolve(component: Component): Function | undefined {
    // component.apply may throw
    try {
      if (typeof component === 'function') return component
      if (isApplicable(component)) return component.apply
    } catch {}
  }

  private _forward(component: Component): [key: Function, component: Component] | undefined {
    let key = this.resolve(component)
    while (key) {
      const next = this._aliases.get(key)
      if (!next) return [key, component]
      component = next
      key = this.resolve(next)
    }
  }

  private _create(callback: Function, component: Component) {
    let name = component.name
    if (name === 'apply') name = undefined
    const provide = component.provide
      ? Array.isArray(component.provide)
        ? [...component.provide]
        : [component.provide as string]
      : undefined
    const runtime: Component.Runtime = {
      name,
      callback,
      fibers: new Set(),
      Config: component.Config,
      ...(provide ? { provide } : {}),
    }
    this._internal.set(callback, runtime)
    return runtime
  }

  /**
   * Return the runtime record for `component` (following replacement aliases), or `undefined` if not registered.
   * @experimental
   * @hidden
   */
  get(component: Component) {
    const key = this._forward(component)?.[0]
    return key && this._internal.get(key)
  }

  /**
   * Return whether `component` (or its replacement alias) has a registered runtime.
   * @experimental
   * @hidden
   */
  has(component: Component) {
    const key = this._forward(component)?.[0]
    return !!key && this._internal.has(key)
  }

  /** @internal */
  _unregister(runtime: Component.Runtime) {
    this._internal.delete(runtime.callback)
  }

  /**
   * Replace `oldComponent` with `newComponent`.
   *
   * - Reassigns and restarts all live fibers of `oldComponent` under `newComponent`.
   * - Redirects subsequent calls using `oldComponent` (such as `ctx.use(oldComponent)`) to `newComponent`.
   * @returns the live fibers that were reassigned.
   * @experimental
   */
  replace(oldComponent: Component, newComponent: Component): Fiber[] {
    const source = this._forward(oldComponent)
    if (!source) {
      throw new Error(
        'invalid component, expect function or object with an "apply" method, received ' +
          typeof oldComponent,
      )
    }
    const key = this.resolve(newComponent)
    if (!key) {
      throw new Error(
        'invalid component, expect function or object with an "apply" method, received ' +
          typeof newComponent,
      )
    }

    // `next` is an implementation of its own again
    this._aliases.delete(key)
    const [oldKey] = source
    const runtime = this._internal.get(oldKey)
    let target = this._internal.get(key)
    if (oldKey !== key) {
      this._internal.delete(oldKey)
      this._aliases.set(oldKey, newComponent)
    }

    const fibers = runtime ? [...runtime.fibers] : []
    if (!fibers.length) return fibers
    target ??= this._create(key, newComponent)

    for (const fiber of fibers) {
      fiber._replace(target, Inject.resolve(newComponent.inject))
    }
    return fibers
  }

  /**
   * Iterate the identifying callback functions of registered runtimes.
   * @experimental
   * @hidden
   */
  keys() {
    return this._internal.keys()
  }

  /**
   * Iterate the registered `Component.Runtime` records.
   * @experimental
   * @hidden
   */
  values() {
    return this._internal.values()
  }

  /**
   * Iterate `[callback, runtime]` pairs of registered runtimes.
   * @experimental
   * @hidden
   */
  entries() {
    return this._internal.entries()
  }

  /**
   * Invoke `callback` for each registered runtime and its identifying callback.
   * @experimental
   * @hidden
   */
  forEach(callback: (value: Component.Runtime, key: Function) => void) {
    return this._internal.forEach(callback)
  }

  /**
   * Return read-only diagnostic records for all live fibers currently in {@link FiberState.PENDING},
   * including component names, missing services, typo suggestions, and realm-aware dependency cycles.
   * @experimental
   */
  getPendingDiagnostics(): PendingDiagnostic[] {
    return collectPendingDiagnostics(this)
  }

  /**
   * Return a read-only diagnostic record for `fiber` if it is currently in {@link FiberState.PENDING}.
   * @experimental
   */
  getPendingDiagnostic(fiber: Fiber): PendingDiagnostic | undefined {
    return collectPendingDiagnostic(this, fiber)
  }

  /** @internal */
  _inject(ctx: Context, deps: Inject, callback: Component.Function<void>): Fiber<void> {
    return this._use(ctx, { inject: deps, apply: callback, name: callback.name })
  }

  /** @internal */
  _plugin(ctx: Context, component: Component, config?: any, options: Fiber.Options = emptyOptions) {
    const resolvedOptions =
      options.getStack || !this.captureStack || Error.stackTraceLimit === 0
        ? options
        : { ...options, getStack: buildStack(1) }
    return this._use(ctx, component, config, resolvedOptions, true)
  }

  /** @internal */
  _use(
    ctx: Context,
    component: Component,
    config?: any,
    options: Fiber.Options = emptyOptions,
    skipStack = false,
  ): Fiber<any> {
    // check if it's a valid component
    const forwarded = this._forward(component)
    if (!forwarded) {
      throw new Error(
        'invalid component, expect function or object with an "apply" method, received ' +
          typeof component,
      )
    }
    ctx.fiber.assertRunning()

    const [callback, target] = forwarded
    const runtime = this._internal.get(callback) ?? this._create(callback, target)
    const resolvedOptions =
      skipStack || options.getStack || !this.captureStack || Error.stackTraceLimit === 0
        ? options
        : { ...options, getStack: buildStack(1) }
    return new Fiber(ctx, config, Inject.resolve(target.inject), runtime, resolvedOptions)
  }

  /**
   * Run `callback` as a child component whenever all services in `deps` are
   * available, unloading and re-running it when a dependency changes.
   * Shorthand for `ctx.use({ inject: deps, apply: callback })`.
   */
  inject(deps: Inject, callback: Component.Function<void>): Fiber<void> {
    return this._inject(this.ctx, deps, callback)
  }

  /**
   * @deprecated Use {@linkcode Context.use} instead.
   * @hidden
   */
  plugin<P extends Component>(
    component: P,
    ...args: Component.Args<P>
  ): Fiber<Component.Instance<P>>
  /**
   * @deprecated Use {@linkcode Context.use} instead.
   * @hidden
   */
  plugin<P extends Component>(
    component: P,
    config: any,
    options: Fiber.Options | undefined,
  ): Fiber<Component.Instance<P>>
  plugin(component: Component, config?: any, options?: Fiber.Options) {
    return this._plugin(this.ctx, component, config, options)
  }

  /**
   * Instantiate `component` in the current context and return its {@linkcode Fiber}.
   * Awaiting the returned fiber waits until it settles; see {@link Fiber.then}.
   * @hidden
   */
  use<P extends Component>(component: P, ...args: Component.Args<P>): Fiber<Component.Instance<P>>
  use<P extends Component>(
    component: P,
    config: any,
    /**
     * lifecycle hooks and stack-capture options for the fiber.
     * @experimental
     * @hidden
     */
    options: Fiber.Options | undefined,
  ): Fiber<Component.Instance<P>>
  use(component: Component, config?: any, options?: Fiber.Options) {
    return this._use(this.ctx, component, config, options)
  }
}

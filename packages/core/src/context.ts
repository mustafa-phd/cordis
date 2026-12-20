import { defineProperty, Dict } from 'cosmokit'
import { EventEmitter, EventOptions, Events, forwardInternal } from './events.ts'
import { ServiceRegistry } from './reflect.ts'
import { ComponentRegistry, InjectKey } from './component.ts'
import { getTraceable, getUseSite, symbols } from './utils.ts'
import { Fiber } from './fiber.ts'

/**
 * The properties `N:foo` of `C`, as the properties `foo` of an object.
 * Properties whose remaining names contain a colon are excluded.
 */
export type Namespace<C, N extends string> = {
  [
    K in keyof C as K extends `${N}:${infer R}`
      ? R extends `${string}:${string}`
        ? never
        : R
      : never
  ]: C[K]
}

// oxlint-disable-next-line typescript/no-unsafe-declaration-merging
export interface Context {
  /** The root context of the application, shared by all child contexts. */
  [symbols.root]: this
  /** Isolation map from service name to realm symbol. */
  [symbols.isolate]: Dict<symbol>
  /** Interception map from service name to interception metadata. */
  [symbols.intercept]: Dict
  /**
   * Event bus, whose dispatch and subscription methods are mixed onto the context.
   * @experimental
   * @hidden
   */
  [symbols.events]: EventEmitter<Events>
  /**
   * Service registry.
   * @experimental
   */
  [symbols.services]: ServiceRegistry
  /**
   * Component registry.
   * @experimental
   */
  [symbols.components]: ComponentRegistry
  /** Namespace proxy exposing `std:*` services. */
  std: Namespace<this, 'std'>
}

/**
 * The context through which a component interacts with its environment.
 * @instance ctx
 */
export class Context {
  /** Symbol key for the root context ({@linkcode ctx[Context.root]}). */
  static readonly root: unique symbol = symbols.root
  /**
   * Symbol key for a context's listener filter predicate consulted during event dispatch.
   * @experimental
   * @hidden
   */
  static readonly filter: unique symbol = symbols.filter
  /** Symbol key for the service isolation map ({@linkcode ctx[Context.isolate]}). */
  static readonly isolate: unique symbol = symbols.isolate
  /** Symbol key for the service interception map ({@linkcode ctx[Context.intercept]}). */
  static readonly intercept: unique symbol = symbols.intercept
  /**
   * Symbol key for the event bus ({@linkcode ctx[Context.events]}).
   * @experimental
   * @hidden
   */
  static readonly events: unique symbol = symbols.events
  /**
   * Symbol key for the service registry ({@linkcode ctx[Context.services]}).
   * @experimental
   */
  static readonly services: unique symbol = symbols.services
  /**
   * Symbol key for the component registry ({@linkcode ctx[Context.components]}).
   * @experimental
   */
  static readonly components: unique symbol = symbols.components

  /** Test whether `value` is a Cordis context. */
  static is(value: any): value is Context {
    return !!value?.[Context.is as any]
  }

  static {
    Context.is[Symbol.toPrimitive] = () => Symbol.for('cordis.is')
    Context.prototype[Context.is as any] = true

    const getEvents = (ctx: Context): EventEmitter<Events> => {
      return ((ctx as any)[symbols.original] ?? ctx)[symbols.events]
    }

    const getComponents = (ctx: Context): ComponentRegistry => {
      return ((ctx as any)[symbols.original] ?? ctx)[symbols.components]
    }

    defineProperty(
      Context.prototype,
      'use',
      function use(this: Context, component: any, config?: any, options?: any) {
        return getComponents(this)._use(getUseSite(this), component, config, options)
      },
    )
    defineProperty(
      Context.prototype,
      'plugin',
      function plugin(this: Context, component: any, config?: any, options?: any) {
        return getComponents(this)._plugin(getUseSite(this), component, config, options)
      },
    )
    defineProperty(
      Context.prototype,
      'inject',
      function inject(this: Context, deps: any, callback: any) {
        return getComponents(this)._inject(getUseSite(this), deps, callback)
      },
    )

    defineProperty(
      Context.prototype,
      'on',
      function on(this: Context, name: keyof any, listener: any, options?: EventOptions) {
        return getEvents(this)._on(getUseSite(this), name, listener, options)
      },
    )
    defineProperty(
      Context.prototype,
      'once',
      function once(this: Context, name: keyof any, listener: any, options?: EventOptions) {
        return getEvents(this)._once(getUseSite(this), name, listener, options)
      },
    )
    defineProperty(Context.prototype, 'emit', function emit(this: Context) {
      return getEvents(this)._emit(arguments)
    })
    defineProperty(Context.prototype, 'emitAsync', function emitAsync(this: Context) {
      return getEvents(this)._emitAsync(arguments)
    })
    defineProperty(Context.prototype, 'bail', function bail(this: Context) {
      return getEvents(this)._bail(arguments)
    })
    defineProperty(Context.prototype, 'bailAsync', function bailAsync(this: Context) {
      return getEvents(this)._bailAsync(arguments)
    })
    defineProperty(Context.prototype, 'cascade', function cascade(this: Context) {
      return getEvents(this)._cascade(arguments)
    })
    defineProperty(Context.prototype, 'parallel', function parallel(this: Context) {
      return getEvents(this)._emitAsync(arguments)
    })
    defineProperty(Context.prototype, 'serial', function serial(this: Context) {
      return getEvents(this)._bailAsync(arguments)
    })
    defineProperty(Context.prototype, 'waterfall', function waterfall(this: Context) {
      return getEvents(this)._cascade(arguments)
    })
  }

  /** Create a root context. */
  constructor() {
    this[symbols.isolate] = Object.create(null)
    this[symbols.intercept] = Object.create(null)
    const self = new Proxy<this>(this, ServiceRegistry._handler)
    this[symbols.root] = self
    this.fiber = new Fiber(self, {}, Object.create(null), null)
    this[symbols.services] = new ServiceRegistry(self)
    this[symbols.components] = new ComponentRegistry(self)
    this[symbols.events] = new EventEmitter(self, { register: forwardInternal })
    this[symbols.services].namespace('std')
    this.fiber['_disposables'].clear()
    return self
  }

  /** @hidden */
  [Symbol.for('nodejs.util.inspect.custom')]() {
    return `Context <${this.fiber.name}>`
  }

  /**
   * Create a child context inheriting from this context with own properties of
   * `meta` shadowing inherited ones, without mutating the parent.
   */
  extend(meta = {}): this {
    const shadow = Reflect.getOwnPropertyDescriptor(this, symbols.shadow)?.value
    const self = Object.create(getTraceable(this, this))
    for (const prop of Reflect.ownKeys(meta)) {
      Object.defineProperty(self, prop, Reflect.getOwnPropertyDescriptor(meta, prop)!)
    }
    if (!shadow) return self
    return Object.assign(Object.create(self), { [symbols.shadow]: shadow })
  }

  /**
   * Create a child context with an isolated realm for service `name`.
   *
   * - Reads, writes and provisions of `name` beneath the returned context resolve against `label` (a fresh unique symbol when omitted).
   * - Passing the same `label` to separate `isolate()` calls joins their realms.
   */
  isolate(name: string, label?: symbol) {
    const shadow = Object.create(this[symbols.isolate])
    shadow[name] = label ?? Symbol(name)
    return this.extend({ [symbols.isolate]: shadow })
  }

  /**
   * Create a child context that adds interception metadata for service `name`
   * for components instantiated beneath it, without mutating the parent.
   */
  intercept<K extends InjectKey>(
    name: K,
    config: Context[K] extends { [symbols.metadata]: infer T } ? T : never,
  ): this
  /** @hidden */
  intercept(name: string, config: any): this
  intercept(name: string, config: any) {
    const intercept = Object.create(this[symbols.intercept])
    intercept[name] = config
    return this.extend({ [symbols.intercept]: intercept })
  }
}

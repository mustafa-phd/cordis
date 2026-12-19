import { Awaitable, defineProperty, isNullable, Promisify } from 'cosmokit'
import type { Context } from './context.ts'
import type { Disposable, Fiber, FiberState } from './fiber.ts'
import { getTraceable, getUseSite, isObject, isTraceable, symbols } from './utils.ts'

function aggregate(name: string | symbol, errors: any[]) {
  if (!errors.length) return
  const label = typeof name === 'symbol' ? String(name) : `"${name}"`
  throw new AggregateError(errors, `one or more listeners of event ${label} failed`)
}

function hasTraceableArgs(args: ArrayLike<any>, start: number, end: number): boolean {
  for (let i = start; i < end; i++) {
    if (isTraceable(args[i])) return true
  }
  return false
}

function sliceArgs(args: ArrayLike<any>, start: number, end: number): any[] {
  const len = end - start
  const result = new Array(len)
  for (let i = 0; i < len; i++) {
    result[i] = args[start + i]
  }
  return result
}

function invokeUntracked(
  callback: (...args: any[]) => any,
  thisArg: any,
  args: ArrayLike<any>,
  offset: number,
  argc: number,
  callArgs: any[] | undefined,
) {
  if (callArgs) return Reflect.apply(callback, thisArg, callArgs)
  switch (argc) {
    case 0:
      return callback.call(thisArg)
    case 1:
      return callback.call(thisArg, args[offset])
    case 2:
      return callback.call(thisArg, args[offset], args[offset + 1])
    case 3:
      return callback.call(thisArg, args[offset], args[offset + 1], args[offset + 2])
    default:
      return Reflect.apply(callback, thisArg, sliceArgs(args, offset, offset + argc))
  }
}

function invokeHook(
  hook: Hook,
  thisArg: any,
  args: ArrayLike<any>,
  offset: number,
  argc: number,
  callArgs: any[] | undefined,
  thisTraceable: boolean,
  anyArgTraceable: boolean,
  tracedArgs: any[] | undefined,
) {
  const tracedThis = thisTraceable ? getTraceable(hook.ctx, thisArg) : thisArg
  if (!anyArgTraceable) {
    return invokeUntracked(hook.callback, tracedThis, args, offset, argc, callArgs)
  }
  for (let i = 0; i < argc; i++) {
    tracedArgs![i] = getTraceable(hook.ctx, args[offset + i])
  }
  return Reflect.apply(hook.callback, tracedThis, tracedArgs!)
}

function createTracedListener(ctx: Context, listener: (...args: any[]) => any) {
  return function (this: any, ...args: any[]) {
    const tracedThis = getTraceable(ctx, this)
    let tracedArgs: any[] | undefined
    for (let i = 0; i < args.length; i++) {
      const arg = args[i]
      if (isTraceable(arg)) {
        tracedArgs ??= args.slice()
        tracedArgs[i] = getTraceable(ctx, arg)
      }
    }
    return Reflect.apply(listener, tracedThis, tracedArgs ?? args)
  }
}

export type Parameters<F> = F extends (...args: infer P) => any ? P : never
export type ReturnType<F> = F extends (...args: any) => infer R ? R : never
export type ThisType<F> = F extends (this: infer T, ...args: any) => any ? T : never

declare module './context.ts' {
  export interface Context extends Pick<
    EventEmitter<Events>,
    EventEmitter.Method | 'parallel' | 'serial' | 'waterfall'
  > {}
}

/**
 * Options of an event listener, accepted by `on()` and `once()`.
 * @instance options
 */
export interface EventOptions {
  /** Insert the listener before existing listeners for the same event. */
  prepend?: boolean
  /**
   * Receive dispatches regardless of the receiver's `[Context.filter]`.
   * @experimental
   * @hidden
   */
  global?: boolean
}

export interface Hook extends EventOptions {
  ctx: Context
  callback: (...args: any[]) => any
  removed?: boolean
  /** @internal */
  prev?: Hook
  /** @internal */
  next?: Hook
}

interface HookList {
  head?: Hook
  tail?: Hook
  length: number
  snapshot?: Hook[]
}

function getHookSnapshot(bucket: HookList): readonly Hook[] {
  if (bucket.snapshot) return bucket.snapshot
  const hooks = new Array<Hook>(bucket.length)
  let i = 0
  for (let curr = bucket.head; curr; curr = curr.next) {
    hooks[i++] = curr
  }
  bucket.snapshot = hooks
  return hooks
}

export namespace EventEmitter {
  export type Method = 'on' | 'once' | 'emit' | 'emitAsync' | 'bail' | 'bailAsync' | 'cascade'

  export interface Options {
    /**
     * Prefix of the effect labels of registered listeners, defaulting to `'ctx'`.
     * @experimental
     */
    label?: string
    /**
     * Intercept listener registration, called with the owner context as `this`.
     *
     * - `next()` performs the default registration and returns its disposer.
     * - Returning without calling `next()` replaces the default registration.
     * @experimental
     */
    register?: (
      this: Context,
      name: keyof any,
      listener: (...args: any[]) => any,
      options: EventOptions,
      next: (listener?: (...args: any[]) => any, options?: EventOptions) => Disposable<void>,
    ) => Disposable<void>
  }
}

/**
 * Typed event subscription and dispatch with automatic listener cleanup when a component unloads.
 *
 * - Each listener is removed automatically when the fiber of its owner context unloads.
 * - When reached through a traced object (such as a service), the owner context is the use-site context; otherwise it is `ctx`.
 * @instance events
 */
export class EventEmitter<E = Events> {
  private _hooks: Record<keyof any, HookList> = Object.create(null)

  /**
   * Create an `EventEmitter` scoped to `ctx`.
   * @expandType EventEmitter.Options section
   */
  constructor(
    private ctx: Context,
    private options: EventEmitter.Options = {},
  ) {
    defineProperty(this, symbols.tracker, {
      property: 'ctx',
      noShadow: true,
    })

    // a service method passes a shadow, whose prototype is the use site
    this.ctx = getUseSite(ctx)
  }

  /**
   * Define `methods` on `proto`, each forwarding to the emitter held in `property` of the receiver.
   * Throws if `proto` already defines one of `methods`.
   * @experimental
   * @expandType EventEmitter.Method
   */
  static mixin(proto: {}, property: string, methods: readonly EventEmitter.Method[]) {
    for (const key of methods) {
      if (key in proto) throw new Error(`property "${key}" is already defined on the prototype`)
      // reading the emitter through a traced receiver traces it with the use site
      defineProperty(proto, key, function (this: any, ...args: any[]) {
        return this[property][key](...args)
      })
    }
  }

  /** @internal */
  _hasHooks(name: keyof any): boolean {
    const hooks = this._hooks[name]
    return !!hooks && hooks.length > 0
  }

  /** @internal */
  _getHooks(name: keyof any): readonly Hook[] | undefined {
    const bucket = this._hooks[name]
    if (!bucket || !bucket.length) return
    return getHookSnapshot(bucket)
  }

  /** @internal */
  _emit(args: ArrayLike<any>) {
    const hasThisArg = typeof args[0] === 'object' || typeof args[0] === 'function'
    const name: string | symbol = hasThisArg ? args[1] : args[0]
    const bucket = this._hooks[name]
    if (!bucket || !bucket.length) return
    const hooks = getHookSnapshot(bucket)

    const thisArg = hasThisArg ? args[0] : null
    const offset = hasThisArg ? 2 : 1
    const argc = args.length - offset
    const filter = thisArg?.[symbols.filter]
    const thisTraceable = isTraceable(thisArg)
    const anyArgTraceable = hasTraceableArgs(args, offset, args.length)
    const callArgs = !anyArgTraceable && argc > 3 ? sliceArgs(args, offset, args.length) : undefined
    const tracedArgs = anyArgTraceable ? new Array(argc) : undefined

    let errors: any[] | undefined
    for (let i = 0; i < hooks.length; i++) {
      const hook = hooks[i]
      if (hook.removed) continue
      if (!hook.global && filter && !filter.call(thisArg, hook.ctx)) continue
      try {
        const result = invokeHook(
          hook,
          thisArg,
          args,
          offset,
          argc,
          callArgs,
          thisTraceable,
          anyArgTraceable,
          tracedArgs,
        )
        if (isObject(result)) {
          Promise.resolve(result).catch((error) =>
            hook.ctx[symbols.components]._reportError(hook.ctx.fiber, error),
          )
        }
      } catch (error) {
        ;(errors ??= []).push(error)
      }
    }
    if (errors) aggregate(name, errors)
  }

  /**
   * Dispatch an event synchronously to all matching listeners.
   *
   * - Every matching listener still registered when reached runs even if an earlier listener throws.
   * - Thrown errors are collected and rethrown together as an `AggregateError`.
   */
  emit<K extends keyof E>(name: K, ...args: Parameters<E[K]>): void
  /** @hidden */
  emit<K extends keyof E>(
    thisArg: NoInfer<ThisType<E[K]>>,
    name: K,
    ...args: Parameters<E[K]>
  ): void
  emit() {
    this._emit(arguments)
  }

  /** @internal */
  async _emitAsync(args: ArrayLike<any>) {
    const hasThisArg = typeof args[0] === 'object' || typeof args[0] === 'function'
    const name: string | symbol = hasThisArg ? args[1] : args[0]
    const bucket = this._hooks[name]
    if (!bucket || !bucket.length) return
    const hooks = getHookSnapshot(bucket)

    const thisArg = hasThisArg ? args[0] : null
    const offset = hasThisArg ? 2 : 1
    const argc = args.length - offset
    const filter = thisArg?.[symbols.filter]
    const thisTraceable = isTraceable(thisArg)
    const anyArgTraceable = hasTraceableArgs(args, offset, args.length)
    const callArgs = !anyArgTraceable && argc > 3 ? sliceArgs(args, offset, args.length) : undefined
    const tracedArgs = anyArgTraceable ? new Array(argc) : undefined

    const promises: Promise<any>[] = []
    for (let i = 0; i < hooks.length; i++) {
      const hook = hooks[i]
      if (hook.removed) continue
      if (!hook.global && filter && !filter.call(thisArg, hook.ctx)) continue
      try {
        const result = invokeHook(
          hook,
          thisArg,
          args,
          offset,
          argc,
          callArgs,
          thisTraceable,
          anyArgTraceable,
          tracedArgs,
        )
        promises.push(Promise.resolve(result))
      } catch (error) {
        promises.push(Promise.reject(error))
      }
    }
    if (!promises.length) return
    const results = await Promise.allSettled(promises)
    let errors: any[] | undefined
    for (let i = 0; i < results.length; i++) {
      const result = results[i]
      if (result.status === 'rejected') (errors ??= []).push(result.reason)
    }
    if (errors) aggregate(name, errors)
  }

  /**
   * Dispatch an event asynchronously to all matching listeners concurrently.
   *
   * - Every matching listener still registered when reached runs even if an earlier listener fails.
   * - Failures are collected and rejected together as an `AggregateError` after all listeners settle.
   */
  emitAsync<K extends keyof E>(name: K, ...args: Parameters<E[K]>): Promise<void>
  /** @hidden */
  emitAsync<K extends keyof E>(
    thisArg: NoInfer<ThisType<E[K]>>,
    name: K,
    ...args: Parameters<E[K]>
  ): Promise<void>
  emitAsync() {
    return this._emitAsync(arguments)
  }

  /** @internal */
  _bail(args: ArrayLike<any>) {
    const hasThisArg = typeof args[0] === 'object' || typeof args[0] === 'function'
    const name: string | symbol = hasThisArg ? args[1] : args[0]
    const bucket = this._hooks[name]
    if (!bucket || !bucket.length) return
    const hooks = getHookSnapshot(bucket)

    const thisArg = hasThisArg ? args[0] : null
    const offset = hasThisArg ? 2 : 1
    const argc = args.length - offset
    const filter = thisArg?.[symbols.filter]
    const thisTraceable = isTraceable(thisArg)
    const anyArgTraceable = hasTraceableArgs(args, offset, args.length)
    const callArgs = !anyArgTraceable && argc > 3 ? sliceArgs(args, offset, args.length) : undefined
    const tracedArgs = anyArgTraceable ? new Array(argc) : undefined

    for (let i = 0; i < hooks.length; i++) {
      const hook = hooks[i]
      if (hook.removed) continue
      if (!hook.global && filter && !filter.call(thisArg, hook.ctx)) continue
      const result = invokeHook(
        hook,
        thisArg,
        args,
        offset,
        argc,
        callArgs,
        thisTraceable,
        anyArgTraceable,
        tracedArgs,
      )
      if (!isNullable(result)) return result
    }
  }

  /**
   * Dispatch an event synchronously in order until a matching listener
   * returns a non-nullish value.
   * @returns the first non-nullish return value, or `undefined` if none bails.
   */
  bail<K extends keyof E>(name: K, ...args: Parameters<E[K]>): ReturnType<E[K]>
  /** @hidden */
  bail<K extends keyof E>(
    thisArg: NoInfer<ThisType<E[K]>>,
    name: K,
    ...args: Parameters<E[K]>
  ): ReturnType<E[K]>
  bail() {
    return this._bail(arguments)
  }

  /** @internal */
  async _bailAsync(args: ArrayLike<any>) {
    const hasThisArg = typeof args[0] === 'object' || typeof args[0] === 'function'
    const name: string | symbol = hasThisArg ? args[1] : args[0]
    const bucket = this._hooks[name]
    if (!bucket || !bucket.length) return
    const hooks = getHookSnapshot(bucket)

    const thisArg = hasThisArg ? args[0] : null
    const offset = hasThisArg ? 2 : 1
    const argc = args.length - offset
    const filter = thisArg?.[symbols.filter]
    const thisTraceable = isTraceable(thisArg)
    const anyArgTraceable = hasTraceableArgs(args, offset, args.length)
    const callArgs = !anyArgTraceable && argc > 3 ? sliceArgs(args, offset, args.length) : undefined
    const tracedArgs = anyArgTraceable ? new Array(argc) : undefined

    for (let i = 0; i < hooks.length; i++) {
      const hook = hooks[i]
      if (hook.removed) continue
      if (!hook.global && filter && !filter.call(thisArg, hook.ctx)) continue
      const result = await invokeHook(
        hook,
        thisArg,
        args,
        offset,
        argc,
        callArgs,
        thisTraceable,
        anyArgTraceable,
        tracedArgs,
      )
      if (!isNullable(result)) return result
    }
  }

  /**
   * Dispatch an event asynchronously in order, awaiting each matching
   * listener until one returns a non-nullish value.
   * @returns the first non-nullish return value, or `undefined` if none bails.
   */
  bailAsync<K extends keyof E>(name: K, ...args: Parameters<E[K]>): Promisify<ReturnType<E[K]>>
  /** @hidden */
  bailAsync<K extends keyof E>(
    thisArg: NoInfer<ThisType<E[K]>>,
    name: K,
    ...args: Parameters<E[K]>
  ): Promisify<ReturnType<E[K]>>
  bailAsync() {
    return this._bailAsync(arguments)
  }

  /** @internal */
  _cascade(args: ArrayLike<any>) {
    const hasThisArg = typeof args[0] === 'object' || typeof args[0] === 'function'
    const name: string | symbol = hasThisArg ? args[1] : args[0]
    const inner = args[args.length - 1]
    const bucket = this._hooks[name]
    if (!bucket || !bucket.length) return inner()
    const hooks = getHookSnapshot(bucket)

    const thisArg = hasThisArg ? args[0] : null
    const offset = hasThisArg ? 2 : 1
    const end = args.length - 1
    const argc = end - offset
    const filter = thisArg?.[symbols.filter]
    const thisTraceable = isTraceable(thisArg)
    const anyArgTraceable = hasTraceableArgs(args, offset, end)
    const useCallArgs = anyArgTraceable || argc > 2
    const callArgs = useCallArgs ? new Array(argc + 1) : undefined
    const origArgs = anyArgTraceable ? sliceArgs(args, offset, end) : undefined
    const arg0 = !useCallArgs && argc >= 1 ? args[offset] : undefined
    const arg1 = !useCallArgs && argc >= 2 ? args[offset + 1] : undefined
    if (callArgs && !anyArgTraceable) {
      for (let i = 0; i < argc; i++) {
        callArgs[i] = args[offset + i]
      }
    }

    let index = 0
    const dispatch = () => {
      while (index < hooks.length) {
        const hook = hooks[index++]
        if (hook.removed) continue
        if (!hook.global && filter && !filter.call(thisArg, hook.ctx)) continue
        let called = false
        const next = () => {
          if (called) throw new Error('next() called multiple times')
          called = true
          return dispatch()
        }
        const tracedThis = thisTraceable ? getTraceable(hook.ctx, thisArg) : thisArg
        if (callArgs) {
          if (origArgs) {
            for (let i = 0; i < argc; i++) {
              callArgs[i] = getTraceable(hook.ctx, origArgs[i])
            }
          }
          callArgs[argc] = next
          return Reflect.apply(hook.callback, tracedThis, callArgs)
        }
        switch (argc) {
          case 0:
            return hook.callback.call(tracedThis, next)
          case 1:
            return hook.callback.call(tracedThis, arg0, next)
          default:
            return hook.callback.call(tracedThis, arg0, arg1, next)
        }
      }
      return inner()
    }
    return dispatch()
  }

  /**
   * Dispatch an event whose final argument is a `next` continuation.
   *
   * - Listeners wrap the remaining chain outermost-first; calling `next()` invokes the next listener and finally the supplied callback.
   * - Omitting `next()` short-circuits the remainder of the chain.
   */
  cascade<K extends keyof E>(name: K, ...args: Parameters<E[K]>): ReturnType<E[K]>
  /** @hidden */
  cascade<K extends keyof E>(
    thisArg: NoInfer<ThisType<E[K]>>,
    name: K,
    ...args: Parameters<E[K]>
  ): ReturnType<E[K]>
  cascade() {
    return this._cascade(arguments)
  }

  /**
   * @deprecated Use `emitAsync()` instead.
   * @hidden
   */
  parallel<K extends keyof E>(name: K, ...args: Parameters<E[K]>): Promise<void>
  /**
   * @deprecated Use `emitAsync()` instead.
   * @hidden
   */
  parallel<K extends keyof E>(
    thisArg: NoInfer<ThisType<E[K]>>,
    name: K,
    ...args: Parameters<E[K]>
  ): Promise<void>
  parallel() {
    return this._emitAsync(arguments)
  }

  /**
   * @deprecated Use `bailAsync()` instead.
   * @hidden
   */
  serial<K extends keyof E>(name: K, ...args: Parameters<E[K]>): Promisify<ReturnType<E[K]>>
  /**
   * @deprecated Use `bailAsync()` instead.
   * @hidden
   */
  serial<K extends keyof E>(
    thisArg: NoInfer<ThisType<E[K]>>,
    name: K,
    ...args: Parameters<E[K]>
  ): Promisify<ReturnType<E[K]>>
  serial() {
    return this._bailAsync(arguments)
  }

  /**
   * @deprecated Use `cascade()` instead.
   * @hidden
   */
  waterfall<K extends keyof E>(name: K, ...args: Parameters<E[K]>): ReturnType<E[K]>
  /**
   * @deprecated Use `cascade()` instead.
   * @hidden
   */
  waterfall<K extends keyof E>(
    thisArg: NoInfer<ThisType<E[K]>>,
    name: K,
    ...args: Parameters<E[K]>
  ): ReturnType<E[K]>
  waterfall() {
    return this._cascade(arguments)
  }

  private _register(
    ctx: Context,
    label: string,
    name: keyof any,
    callback: any,
    options: EventOptions,
  ): Disposable<void> {
    return ctx.fiber.effect(() => {
      const hook: Hook = {
        ctx,
        callback,
        prepend: options.prepend,
        global: options.global,
        removed: false,
        prev: undefined,
        next: undefined,
      }
      const bucket = this._hooks[name]
      if (!bucket) {
        this._hooks[name] = { head: hook, tail: hook, length: 1, snapshot: undefined }
      } else {
        if (options.prepend) {
          const head = bucket.head
          hook.next = head
          if (head) head.prev = hook
          bucket.head = hook
          if (!bucket.tail) bucket.tail = hook
        } else {
          const tail = bucket.tail
          hook.prev = tail
          if (tail) tail.next = hook
          bucket.tail = hook
          if (!bucket.head) bucket.head = hook
        }
        bucket.length++
        bucket.snapshot = undefined
      }
      return () => this._unregister(name, hook)
    }, label)
  }

  private _unregister(name: keyof any, hook: Hook) {
    if (hook.removed) return
    hook.removed = true
    const bucket = this._hooks[name]
    if (!bucket) return
    const { prev, next } = hook
    if (prev) {
      prev.next = next
    } else {
      bucket.head = next
    }
    if (next) {
      next.prev = prev
    } else {
      bucket.tail = prev
    }
    hook.prev = undefined
    hook.next = undefined
    bucket.length--
    bucket.snapshot = undefined
    if (bucket.length === 0) {
      delete this._hooks[name]
    }
    return true
  }

  /** @internal */
  _on(ctx: Context, name: keyof any, listener: any, options: EventOptions = {}) {
    ctx.fiber.assertRunning()
    const label = `${this.options.label ?? 'ctx'}.on(${typeof name === 'symbol' ? name.toString() : JSON.stringify(name)})`
    if (!this.options.register) {
      return this._register(ctx, label, name, listener, options)
    }
    if (this.options.register === forwardInternal) {
      const next = (callback = listener, _options = options) =>
        this._register(ctx, label, name, callback, _options)
      return forwardInternal.call(ctx, name, listener, options, next)
    }
    const tracedListener = createTracedListener(ctx, listener)
    const next = (callback = listener, _options = options) => {
      return this._register(
        ctx,
        label,
        name,
        callback === tracedListener ? listener : callback,
        _options,
      )
    }
    return this.options.register.call(ctx, name, tracedListener, options, next)
  }

  /**
   * Register an event listener that is removed when the fiber of its owner context unloads.
   * @returns a disposer that unregisters the listener.
   */
  on<K extends keyof E>(name: K, listener: E[K], options?: EventOptions): Disposable<void>
  on(name: keyof any, listener: any, options?: EventOptions) {
    return this._on(this.ctx, name, listener, options)
  }

  /** @internal */
  _once(ctx: Context, name: keyof any, listener: any, options?: EventOptions) {
    let called = false
    let registering = true
    const dispose = this._on(
      ctx,
      name,
      function (this: any, ...args: any[]) {
        if (called) return
        called = true
        if (!registering) dispose()
        return listener.apply(this, args)
      },
      options,
    )
    registering = false
    // the listener was called during registration, e.g. by a replay in `register`
    if (called) dispose()
    return dispose
  }

  /**
   * Register an event listener that unregisters itself upon its first invocation.
   * @returns a disposer that unregisters the listener before it fires.
   */
  once<K extends keyof E>(name: K, listener: E[K], options?: EventOptions): Disposable<void>
  once(name: keyof any, listener: any, options?: EventOptions) {
    return this._once(this.ctx, name, listener, options)
  }
}

const forwarded: Record<
  string,
  [host: 'fiber' | typeof symbols.components | typeof symbols.services, name: string]
> = {
  'internal/update': ['fiber', 'update'],
  'internal/fiber': [symbols.components, 'fiber'],
  'internal/replace': [symbols.components, 'replace'],
  'internal/status': [symbols.components, 'status'],
  'internal/get': [symbols.services, 'get'],
  'internal/set': [symbols.services, 'set'],
  'internal/service': [symbols.services, 'service'],
}

/**
 * Forward a listener of a deprecated `internal/*` event to the host that dispatches the event.
 * @internal
 */
export function forwardInternal(
  this: Context,
  name: keyof any,
  listener: any,
  options: EventOptions,
  next: () => Disposable<void>,
) {
  if (typeof name !== 'string' || !Object.hasOwn(forwarded, name)) return next()
  const [host, event] = forwarded[name]
  return (this[host] as any).on(event, listener, options)
}

export interface Events {
  /**
   * @experimental
   * @deprecated Use `ctx[Context.components].on('fiber')` instead.
   * @dispatch emit
   * @hidden
   */
  'internal/fiber'(fiber: Fiber): void
  /**
   * @experimental
   * @deprecated Use `ctx[Context.components].on('replace')` instead.
   * @dispatch emit
   * @hidden
   */
  'internal/replace'(fiber: Fiber): void
  /**
   * @experimental
   * @deprecated Use `ctx[Context.components].on('status')` instead.
   * @dispatch emit
   * @hidden
   */
  'internal/status'(fiber: Fiber, oldValue: FiberState): void
  /**
   * @experimental
   * @deprecated Use `ctx[Context.services].on('service')` instead.
   * @dispatch emit
   * @hidden
   */
  'internal/service'(this: Context, name: string, value: any): void
  /**
   * @experimental
   * @deprecated Use `ctx.fiber.on('update')` instead.
   * @dispatch cascade
   * @hidden
   */
  'internal/update'(this: Fiber, config: any, next: () => Awaitable<void>): Awaitable<void>
  /**
   * @experimental
   * @deprecated Use `ctx[Context.services].on('get')` instead.
   * @dispatch cascade
   * @hidden
   */
  'internal/get'(ctx: Context, name: string, error: Error, next: () => any): any
  /**
   * @experimental
   * @deprecated Use `ctx[Context.services].on('set')` instead.
   * @dispatch cascade
   * @hidden
   */
  'internal/set'(ctx: Context, name: string, value: any, error: Error, next: () => boolean): boolean
}

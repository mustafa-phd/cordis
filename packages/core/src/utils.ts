import { defineProperty } from 'cosmokit'
import type { StandardSchemaV1 } from '@standard-schema/spec'
import type { Context } from './context.ts'
import type { Service } from './service.ts'

const kValidationError = Symbol.for('ValidationError')

function formatPath(path: StandardSchemaV1.Issue['path']) {
  return ValidationError.normalizePath(path).map(String).join('.')
}

/**
 * Error thrown when a value fails {@link https://standardschema.dev/ | Standard Schema} validation.
 * @experimental
 * @instance error
 */
export class ValidationError extends TypeError {
  /**
   * Create a `ValidationError` from {@link https://standardschema.dev/ | Standard Schema} validation issues.
   * @param message - summary prefix prepended to the formatted issue list (defaults to `'invalid config'`).
   */
  constructor(
    /** {@link https://standardschema.dev/ | Standard Schema} validation issues reported for the value. */
    public issues: readonly StandardSchemaV1.Issue[],
    message = 'invalid config',
  ) {
    super(
      `${message}:\n` +
        issues
          .map((issue) => {
            if (issue.path?.length) {
              return `  - ${issue.message} (at ${formatPath(issue.path)})`
            } else {
              return `  - ${issue.message}`
            }
          })
          .join('\n'),
    )
  }

  /** Test whether `error` is a `ValidationError`. */
  static is(error: unknown): error is ValidationError {
    return !!error?.[kValidationError]
  }

  /**
   * Extract plain property keys from a Standard Schema issue path.
   * @hidden
   */
  static normalizePath(path: StandardSchemaV1.Issue['path'] = []) {
    return path.map((segment) => (typeof segment === 'object' ? segment.key : segment))
  }
}

Object.defineProperties(ValidationError.prototype, {
  name: { value: 'ValidationError', writable: true, configurable: true },
  [kValidationError]: { value: true },
})

export interface Tracker {
  associate?: string
  property?: string
  noShadow?: boolean
}

/**
 * Shared global symbols used internally and re-exposed as static constants on `Context` and `Service`.
 * @experimental
 */
export const symbols = {
  // internal symbols
  shadow: Symbol.for('cordis.shadow'),
  caller: Symbol.for('cordis.caller'),
  receiver: Symbol.for('cordis.receiver'),
  original: Symbol.for('cordis.original'),
  decorator: Symbol.for('cordis.decorator'),
  initHooks: Symbol.for('cordis.initHooks'),
  checkProto: Symbol.for('cordis.checkProto'),

  // context symbols
  root: Symbol.for('cordis.root') as typeof Context.root,
  filter: Symbol.for('cordis.filter') as typeof Context.filter,
  isolate: Symbol.for('cordis.isolate') as typeof Context.isolate,
  intercept: Symbol.for('cordis.intercept') as typeof Context.intercept,
  events: Symbol.for('cordis.events') as typeof Context.events,
  services: Symbol.for('cordis.services') as typeof Context.services,
  components: Symbol.for('cordis.components') as typeof Context.components,

  // service symbols
  init: Symbol.for('cordis.init') as typeof Service.init,
  check: Symbol.for('cordis.check') as typeof Service.check,
  invoke: Symbol.for('cordis.invoke') as typeof Service.invoke,
  metadata: Symbol.for('cordis.metadata') as typeof Service.metadata,
  extend: Symbol.for('cordis.extend') as typeof Service.extend,
  tracker: Symbol.for('cordis.tracker') as typeof Service.tracker,
  mergeIntercept: Symbol.for('cordis.mergeIntercept') as typeof Service.mergeIntercept,
  resolveIntercept: Symbol.for('cordis.resolveIntercept') as typeof Service.resolveIntercept,
}

/** @internal */
export function isConstructor(func: any): func is new (...args: any) => any {
  return (
    typeof func === 'function' &&
    Object.getOwnPropertyDescriptor(func, 'prototype')?.writable === false
  )
}

/** @internal */
export function joinPrototype(proto1: {}, proto2: {}) {
  if (proto1 === Object.prototype) return proto2
  const result = Object.create(joinPrototype(Object.getPrototypeOf(proto1), proto2))
  for (const key of Reflect.ownKeys(proto1)) {
    Object.defineProperty(result, key, Object.getOwnPropertyDescriptor(proto1, key)!)
  }
  return result
}

/** @internal */
export function isObject(value: any): value is {} {
  return value && (typeof value === 'object' || typeof value === 'function')
}

/** @internal */
export function getPropertyDescriptor(target: any, prop: string | symbol) {
  let proto = target
  while (proto) {
    const desc = Reflect.getOwnPropertyDescriptor(proto, prop)
    if (desc) return desc
    proto = Object.getPrototypeOf(proto)
  }
}

/** @internal */
export function isTraceable(value: any): boolean {
  if (!isObject(value)) return false
  return Object.hasOwn(value, symbols.shadow) || !!value[symbols.tracker]
}

/** @internal */
export function getTraceable<T>(ctx: Context, value: T): T {
  if (!isObject(value)) return value
  if (Object.hasOwn(value, symbols.shadow)) {
    return Object.getPrototypeOf(value)
  }
  const tracker = value[symbols.tracker]
  if (!tracker) return value
  return createTraceable(ctx, value, tracker)
}

/** @internal */
export function withProps(target: any, props?: {}) {
  if (!props) return target
  return new Proxy(target, {
    get: (target, prop, receiver) => {
      if (prop in props && prop !== 'constructor') return Reflect.get(props, prop, receiver)
      return Reflect.get(target, prop, receiver)
    },
    set: (target, prop, value, receiver) => {
      if (prop in props && prop !== 'constructor') return Reflect.set(props, prop, value, receiver)
      return Reflect.set(target, prop, value, receiver)
    },
  })
}

function withProp(target: any, prop: string | symbol, value: any) {
  return withProps(
    target,
    Object.defineProperty(Object.create(null), prop, {
      value,
      writable: false,
    }),
  )
}

/**
 * Resolve the use site of `ctx`, which is the prototype of `ctx` if `ctx` is a shadow.
 * @internal
 */
export function getUseSite(ctx: Context): Context {
  return ctx[symbols.shadow] ? Object.getPrototypeOf(ctx) : ctx
}

function createShadow(useSite: Context, target: any, property: string | undefined, receiver: any) {
  if (!property) return receiver
  const value = getPropertyDescriptor(target, property)?.value
  if (!value) return receiver
  const defSite = (value[symbols.shadow] as Context | undefined) ?? value
  return withProp(receiver, property, useSite.extend({ [symbols.shadow]: defSite }))
}

function createShadowMethod(ctx: Context, value: any, outer: any, shadow: {}) {
  return new Proxy(value, {
    apply: (target, thisArg, args) => {
      if (thisArg === outer) thisArg = shadow
      return getTraceable(ctx, Reflect.apply(target, thisArg, args))
    },
  })
}

interface TraceableCacheEntry {
  tracker: Tracker
  proxy: any
}

const traceableCache = new WeakMap<Context, WeakMap<object, TraceableCacheEntry>>()

// `ctx` may be a shadow, i.e. a pair of:
// - def site: where the accessing code was defined, governs service resolution
// - use site: where the service is consumed, governs intercept, isolate and effects
function createTraceable(ctx: Context, value: any, tracker: Tracker) {
  let byTarget = traceableCache.get(ctx)
  const cached = byTarget?.get(value)
  if (cached && cached.tracker === tracker) {
    return cached.proxy
  }

  const defSite = (ctx[symbols.shadow] as Context | undefined) ?? ctx
  const useSite = getUseSite(ctx)
  const associatePrefix = tracker.associate ? `${tracker.associate}:` : undefined
  const serviceProps = associatePrefix
    ? ((useSite[symbols.original] as Context | undefined) ?? useSite)[symbols.services]?.['props']
    : undefined

  let hasCachedShadow = false
  let cachedPropValue: any
  let cachedShadow: any
  let methodCache: WeakMap<Function, any> | undefined

  const getShadow = (target: any, receiver: any) => {
    if (!tracker.property) return receiver
    if (receiver !== proxy) {
      return createShadow(useSite, target, tracker.property, receiver)
    }
    const propValue = getPropertyDescriptor(target, tracker.property)?.value
    if (hasCachedShadow && propValue === cachedPropValue) {
      return cachedShadow
    }
    cachedPropValue = propValue
    hasCachedShadow = true
    methodCache = undefined
    if (!propValue) {
      cachedShadow = proxy
    } else {
      const targetDefSite = (propValue[symbols.shadow] as Context | undefined) ?? propValue
      cachedShadow = withProp(
        proxy,
        tracker.property,
        useSite.extend({ [symbols.shadow]: targetDefSite }),
      )
    }
    return cachedShadow
  }

  const proxy = new Proxy(value, {
    get: (target, prop, receiver) => {
      if (prop === symbols.original) return target
      if (prop === symbols.caller) return defSite
      if (prop === tracker.property) return useSite
      if (typeof prop === 'symbol') {
        return Reflect.get(target, prop, receiver)
      }
      // `ctx` rather than `useSite`, so that `ctx.foo.bar` and `ctx['foo:bar']` are
      // governed by the same def site
      if (associatePrefix && serviceProps?.[`${associatePrefix}${prop}`]) {
        return Reflect.get(
          ctx,
          `${associatePrefix}${prop}`,
          withProp(ctx, symbols.receiver, receiver),
        )
      }
      let shadow: any, innerValue: any
      const desc = getPropertyDescriptor(target, prop)
      if (desc && 'value' in desc) {
        innerValue = desc.value
      } else {
        shadow = getShadow(target, receiver)
        innerValue = Reflect.get(target, prop, shadow)
      }
      const innerTracker = innerValue?.[symbols.tracker]
      if (innerTracker) {
        return createTraceable(useSite, innerValue, innerTracker)
      } else if (!tracker.noShadow && typeof innerValue === 'function') {
        shadow ??= getShadow(target, receiver)
        if (receiver === proxy) {
          methodCache ??= new WeakMap()
          let methodProxy = methodCache.get(innerValue)
          if (!methodProxy) {
            methodProxy = createShadowMethod(useSite, innerValue, receiver, shadow)
            methodCache.set(innerValue, methodProxy)
          }
          return methodProxy
        }
        return createShadowMethod(useSite, innerValue, receiver, shadow)
      } else {
        return innerValue
      }
    },
    set: (target, prop, value, receiver) => {
      if (prop === symbols.original) return false
      if (prop === symbols.caller) return false
      if (prop === tracker.property) return false
      if (typeof prop === 'symbol') {
        return Reflect.set(target, prop, value, receiver)
      }
      if (associatePrefix && serviceProps?.[`${associatePrefix}${prop}`]) {
        return Reflect.set(
          ctx,
          `${associatePrefix}${prop}`,
          value,
          withProp(ctx, symbols.receiver, receiver),
        )
      }
      const shadow = getShadow(target, receiver)
      return Reflect.set(target, prop, value, shadow)
    },
    apply: (target, thisArg, args) => {
      const receiver = tracker.noShadow ? proxy : getShadow(target, proxy)
      return applyTraceable(receiver, target, thisArg, args)
    },
  })

  if (!byTarget) {
    byTarget = new WeakMap()
    traceableCache.set(ctx, byTarget)
  }
  byTarget.set(value, { tracker, proxy })
  return proxy
}

function applyTraceable(proxy: any, value: any, thisArg: any, args: any[]) {
  if (!value[symbols.invoke]) return Reflect.apply(value, thisArg, args)
  return value[symbols.invoke].apply(proxy, args)
}

/** @internal */
export function createCallable(name: string, proto: {}, tracker: Tracker) {
  const self = function (this: any, ...args: any[]) {
    const proxy = createTraceable(self['ctx'], self, tracker)
    return Reflect.apply(proxy, this, args)
  }
  defineProperty(self, 'name', name)
  return Object.setPrototypeOf(self, proto)
}

/** @experimental */
export interface StackInfo {
  offset: number
  error: Error
}

function handleError(info: StackInfo, reason: any, getStack: () => string[]): never {
  // a value without a stack is thrown as it is, and wrapped by `formatError()` when reported
  if (typeof reason?.stack !== 'string') throw reason

  // long stack trace
  const innerLines = info.error.stack!.split('\n')
  const lines: string[] = reason.stack.split('\n')
  let index = lines.indexOf(innerLines[2])
  if (index === -1) throw reason

  index -= info.offset
  while (index > 0) {
    if (!lines[index - 1].endsWith(' (<anonymous>)')) break
    index -= 1
  }
  lines.splice(index, Infinity, ...getStack())
  reason.stack = lines.join('\n')
  throw reason
}

/** @internal */
export function spliceErrorStack(reason: unknown, getStack: () => string[], ...frames: string[]) {
  if (typeof (reason as any)?.stack !== 'string') return
  const lines: string[] = (reason as any).stack.split('\n')
  let index = -1
  for (const frame of frames) {
    const syncMarker = `    at ${frame} (`
    const asyncMarker = `    at async ${frame} (`
    index = lines.findIndex((line) => line.startsWith(syncMarker) || line.startsWith(asyncMarker))
    if (index !== -1) break
  }
  if (index === -1) return
  while (index > 0) {
    if (!lines[index - 1].endsWith(' (<anonymous>)')) break
    index -= 1
  }
  lines.splice(index, Infinity, ...getStack())
  ;(reason as any).stack = lines.join('\n')
}

/**
 * Run `callback` and splice outer stack frames from `getStack` into any
 * synchronous or asynchronous error carrying a `stack` property.
 * @experimental
 */
export function composeError<T>(callback: (info: StackInfo) => T, getStack?: () => string[]): T {
  let error: Error | undefined
  const info: StackInfo = {
    offset: 1,
    get error() {
      return (error ??= new Error())
    },
    set error(value: Error) {
      error = value
    },
  }

  try {
    const result: any = callback(info)
    if (isObject(result) && 'then' in result) {
      const outer = getStack ?? buildStack()
      error ??= new Error()
      return (result as any).then(undefined, (reason: any) => handleError(info, reason, outer)) as T
    } else {
      return result
    }
  } catch (reason: any) {
    const outer = getStack ?? buildStack()
    error ??= new Error()
    handleError(info, reason, outer)
  }
}

/** @internal */
export function formatError(reason: unknown, getStack: () => string[]) {
  if (typeof (reason as any)?.stack === 'string') return reason
  // `new Error()` cannot convert a symbol
  const error = new Error(typeof reason === 'symbol' ? reason.toString() : (reason as any))
  const lines = error.stack!.split('\n')
  lines.splice(1, Infinity, ...getStack())
  error.stack = lines.join('\n')
  return error
}

/** @internal */
export interface SuppressedError extends Error {
  error: any
  suppressed: any
}

/** @internal */
export interface SuppressedErrorConstructor {
  new (error: any, suppressed: any, message?: string): SuppressedError
  (error: any, suppressed: any, message?: string): SuppressedError
  readonly prototype: SuppressedError
}

function createSuppressedError(): SuppressedErrorConstructor {
  const data = (value: unknown) => ({
    value,
    writable: true,
    configurable: true,
    enumerable: false,
  })

  function SuppressedError(error: unknown, suppressed: unknown, message?: string) {
    const result = Reflect.construct(Error, [message], new.target ?? SuppressedError)
    return Object.defineProperties(result, {
      error: data(error),
      suppressed: data(suppressed),
    })
  }

  Object.setPrototypeOf(SuppressedError, Error)
  Object.setPrototypeOf(SuppressedError.prototype, Error.prototype)
  Object.defineProperties(SuppressedError.prototype, {
    name: data('SuppressedError'),
    message: data(''),
  })
  Object.defineProperty(SuppressedError, 'prototype', { writable: false })

  return SuppressedError as unknown as SuppressedErrorConstructor
}

/** @internal */
export const SuppressedError: SuppressedErrorConstructor =
  (globalThis as any).SuppressedError ?? createSuppressedError()

/** @internal */
export function buildStack(offset = 0) {
  const outerError = new Error()
  return () => outerError.stack!.split('\n').slice(3 + offset)
}

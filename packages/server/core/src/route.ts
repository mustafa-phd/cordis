import { Keys, pathToRegexp } from 'path-to-regexp-typed'

/** Portable string route pattern that can be compiled natively by non-JS routers (e.g. Rust `hyper`). */
export interface StringRoutePattern {
  readonly kind: 'pattern'
  readonly prefix: string
  readonly pattern: string
  readonly fullPattern: string
}

/** Raw JavaScript `RegExp` route pattern evaluated on the JS host. */
export interface RegExpRoutePattern {
  readonly kind: 'regexp'
  readonly prefix: string
  readonly regexp: RegExp
}

/** Discriminated route pattern separating portable string patterns from raw JavaScript `RegExp` routes. */
export type RoutePattern = StringRoutePattern | RegExpRoutePattern

export interface CompiledRoute {
  readonly pattern: RoutePattern
  match(pathname: string): any
}

function compileStringRoute(prefix: string, pattern: string): CompiledRoute {
  const { regexp, keys } = pathToRegexp(pattern)
  const descriptor: StringRoutePattern = {
    kind: 'pattern',
    prefix,
    pattern,
    fullPattern: prefix + pattern,
  }
  return {
    pattern: descriptor,
    match(pathname: string) {
      if (prefix) {
        if (!pathname.startsWith(prefix)) return
        pathname = pathname.slice(prefix.length)
      }
      const capture = regexp.exec(pathname)
      if (!capture) return
      return decodeParams(capture, keys)
    },
  }
}

function compileRegExpRoute(prefix: string, regexp: RegExp): CompiledRoute {
  const descriptor: RegExpRoutePattern = {
    kind: 'regexp',
    prefix,
    regexp,
  }
  return {
    pattern: descriptor,
    match(pathname: string) {
      if (prefix) {
        if (!pathname.startsWith(prefix)) return
        pathname = pathname.slice(prefix.length)
      }
      return regexp.exec(pathname) ?? undefined
    },
  }
}

function decodeParams(capture: RegExpExecArray, keys: Keys) {
  const params: Record<string, string> = {}
  for (const [index, { name }] of keys.entries()) {
    const value = capture[index + 1]
    if (value === undefined) continue
    try {
      params[name] = decodeURIComponent(value)
    } catch {
      // A route literal can split a percent escape or a UTF-8 sequence
      // at the capture boundary, so the route does not match the request.
      return
    }
  }
  return params
}

export function compileRoute(path: string | RegExp, prefix = ''): CompiledRoute {
  if (typeof path === 'string') {
    return compileStringRoute(prefix, path)
  }
  return compileRegExpRoute(prefix, path)
}

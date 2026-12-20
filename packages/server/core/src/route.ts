/** Portable string route pattern that can be compiled natively by non-JS routers (e.g. Rust `ntex`). */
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

type RawToken =
  | { type: 'text'; value: string }
  | { type: 'param'; name: string }
  | { type: 'wildcard'; name: string }
  | { type: 'group'; tokens: RawToken[] }

type FlatToken =
  | { type: 'text'; value: string; lower: string }
  | { type: 'param'; name: string }
  | { type: 'wildcard'; name: string }

type RadixSegment =
  | { kind: 'static'; value: string }
  | { kind: 'param'; name: string }
  | { kind: 'wildcard'; name: string }

type CompiledBranch =
  | { kind: 'static'; lowerPath: string; prefix?: string }
  | { kind: 'radix'; segments: RadixSegment[]; prefix?: string }
  | { kind: 'complex'; tokens: FlatToken[]; prefix: string }

/** @internal */
export interface InternalCompiledRoute extends CompiledRoute {
  readonly _branches?: readonly CompiledBranch[]
  readonly _regexp?: { readonly prefix: string; readonly regexp: RegExp }
}

const MAX_COMBINATIONS = 256

function isIdStart(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95 ||
    code === 36 ||
    code > 127
  )
}

function isIdContinue(code: number): boolean {
  return isIdStart(code) || (code >= 48 && code <= 57)
}

function hasUpperCase(str: string): boolean {
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i)
    if (code >= 65 && code <= 90) return true
  }
  return false
}

function decodeParam(value: string): string | undefined {
  if (value.indexOf('%') === -1) return value
  try {
    return decodeURIComponent(value)
  } catch {
    // A route literal can split a percent escape or a UTF-8 sequence
    // at the capture boundary, so the route does not match the request.
    return undefined
  }
}

function parsePattern(str: string): RawToken[] {
  let index = 0
  const len = str.length

  function consumeUntil(endCode: number): RawToken[] {
    const output: RawToken[] = []
    let text = ''

    const flushText = () => {
      if (text) {
        output.push({ type: 'text', value: text })
        text = ''
      }
    }

    while (index < len) {
      const code = str.charCodeAt(index++)
      if (endCode && code === endCode) {
        flushText()
        return output
      }
      if (code === 92) {
        // '\'
        if (index === len) {
          throw new TypeError(`Unexpected end after \\ at index ${index}: ${str}`)
        }
        text += str[index++]
        continue
      }
      if (code === 58 || code === 42) {
        // ':' or '*'
        const type = code === 58 ? 'param' : 'wildcard'
        let name = ''
        if (index < len && isIdStart(str.charCodeAt(index))) {
          const start = index++
          while (index < len && isIdContinue(str.charCodeAt(index))) {
            index++
          }
          name = str.slice(start, index)
        } else if (index < len && str.charCodeAt(index) === 34) {
          // '"'
          const quoteStart = index
          let closed = false
          while (++index < len) {
            const c = str.charCodeAt(index)
            if (c === 34) {
              index++
              closed = true
              break
            }
            if (c === 92) {
              index++
              if (index >= len) break
            }
            name += str[index]
          }
          if (!closed) {
            throw new TypeError(`Unterminated quote at index ${quoteStart}: ${str}`)
          }
        }
        if (!name) {
          throw new TypeError(`Missing parameter name at index ${index}: ${str}`)
        }
        flushText()
        output.push({ type, name })
        continue
      }
      if (code === 123) {
        // '{'
        flushText()
        output.push({ type: 'group', tokens: consumeUntil(125) })
        continue
      }
      if (
        code === 125 || // '}'
        code === 40 || // '('
        code === 41 || // ')'
        code === 91 || // '['
        code === 93 || // ']'
        code === 43 || // '+'
        code === 63 || // '?'
        code === 33 // '!'
      ) {
        throw new TypeError(`Unexpected ${str[index - 1]} at index ${index - 1}: ${str}`)
      }
      text += str[index - 1]
    }

    if (endCode) {
      throw new TypeError(
        `Unexpected end at index ${index}, expected ${String.fromCharCode(endCode)}: ${str}`,
      )
    }
    flushText()
    return output
  }

  return consumeUntil(0)
}

function flattenTokens(tokens: RawToken[], originalPath: string): FlatToken[][] {
  const branches: FlatToken[][] = []

  function expand(
    list: RawToken[],
    idx: number,
    acc: FlatToken[],
    onDone: (seq: FlatToken[]) => void,
  ) {
    while (idx < list.length) {
      const token = list[idx++]
      if (token.type === 'group') {
        const savedLen = acc.length
        const prevLast = savedLen > 0 ? acc[savedLen - 1] : undefined
        const savedText = prevLast?.type === 'text' ? prevLast.value : undefined
        expand(token.tokens, 0, acc, (seq) => expand(list, idx, seq, onDone))
        acc.length = savedLen
        if (savedText !== undefined) {
          acc[savedLen - 1] = {
            type: 'text',
            value: savedText,
            lower: savedText.toLowerCase(),
          }
        }
        continue
      }
      if (token.type === 'text') {
        const last = acc.length > 0 ? acc[acc.length - 1] : undefined
        if (last?.type === 'text') {
          const merged = last.value + token.value
          acc[acc.length - 1] = { type: 'text', value: merged, lower: merged.toLowerCase() }
        } else {
          acc.push({ type: 'text', value: token.value, lower: token.value.toLowerCase() })
        }
      } else {
        const last = acc.length > 0 ? acc[acc.length - 1] : undefined
        if (last && last.type !== 'text') {
          throw new TypeError(`Missing text before "${token.name}" ${token.type}: ${originalPath}`)
        }
        acc.push(token)
      }
    }
    onDone(acc)
  }

  expand(tokens, 0, [], (seq) => {
    if (branches.length >= MAX_COMBINATIONS) {
      throw new TypeError(`Too many path combinations: ${originalPath}`)
    }
    branches.push(seq.slice())
  })
  return branches
}

function classifyBranch(
  prefix: string,
  tokens: FlatToken[],
  caseSensitivePrefix: boolean,
): CompiledBranch {
  // Check if purely static
  if (tokens.length === 0) {
    return {
      kind: 'static',
      lowerPath: prefix.toLowerCase(),
      prefix: caseSensitivePrefix ? prefix : undefined,
    }
  }
  if (tokens.length === 1 && tokens[0].type === 'text') {
    return {
      kind: 'static',
      lowerPath: (prefix + tokens[0].value).toLowerCase(),
      prefix: caseSensitivePrefix ? prefix : undefined,
    }
  }

  // Build full token list with prefix prepended for radix classification
  const full: FlatToken[] = prefix
    ? tokens[0].type === 'text'
      ? [
          {
            type: 'text',
            value: prefix + tokens[0].value,
            lower: (prefix + tokens[0].value).toLowerCase(),
          },
          ...tokens.slice(1),
        ]
      : [{ type: 'text', value: prefix, lower: prefix.toLowerCase() }, ...tokens]
    : tokens

  // Check if it fits cleanly into the segment radix tree:
  // - Must start with '/'
  // - Every param must occupy an entire segment (preceded by '/' and followed by '/' or end)
  // - Any wildcard must be the final token and immediately preceded by '/'
  const first = full[0]
  if (first.type === 'text' && first.lower.charCodeAt(0) === 47) {
    const segments: RadixSegment[] = []
    let valid = true
    for (let i = 0; i < full.length; i++) {
      const tok = full[i]
      if (tok.type === 'text') {
        const text = tok.lower
        const isFirst = i === 0
        const isLast = i === full.length - 1
        // After a capture, text must start with '/'
        if (!isFirst && text.charCodeAt(0) !== 47) {
          valid = false
          break
        }
        // Before a capture, text must end with '/'
        if (!isLast && text.charCodeAt(text.length - 1) !== 47) {
          valid = false
          break
        }
        // Extract static segments between slashes
        // Start after the leading '/' (index 1)
        const start = 1
        const end = isLast ? text.length : text.length - 1
        if (start <= end) {
          // If isLast and text === '/' (i.e. start === 1, end === 1), push empty segment ''
          // only when not preceded by capture or when explicit trailing slash is present.
          if (isLast && !isFirst && start === end) {
            // Pattern ended with '/' after a capture (e.g. /users/:id/) -> trailing empty segment
            segments.push({ kind: 'static', value: '' })
          } else if (start < end || (isLast && start === end)) {
            let pos = start
            while (true) {
              const slash = text.indexOf('/', pos)
              if (slash === -1 || slash >= end) {
                segments.push({ kind: 'static', value: text.slice(pos, end) })
                break
              }
              segments.push({ kind: 'static', value: text.slice(pos, slash) })
              pos = slash + 1
            }
          }
        }
      } else if (tok.type === 'param') {
        segments.push({ kind: 'param', name: tok.name })
      } else {
        // Wildcard must be the final token
        if (i !== full.length - 1) {
          valid = false
          break
        }
        segments.push({ kind: 'wildcard', name: tok.name })
      }
    }
    if (valid) {
      return {
        kind: 'radix',
        segments,
        prefix: caseSensitivePrefix ? prefix : undefined,
      }
    }
  }

  return { kind: 'complex', tokens, prefix }
}

function matchComplexTokens(
  pathname: string,
  prefix: string,
  tokens: readonly FlatToken[],
): Record<string, string> | undefined {
  let rest = pathname
  if (prefix) {
    if (!pathname.startsWith(prefix)) return undefined
    rest = pathname.slice(prefix.length)
  }
  const lower = rest.toLowerCase()
  const restLen = rest.length
  const tokenCount = tokens.length
  const captures: (string | undefined)[] = new Array(tokenCount)

  function step(ti: number, pos: number): boolean {
    if (ti === tokenCount) {
      return pos === restLen || (pos === restLen - 1 && rest.charCodeAt(pos) === 47)
    }
    const tok = tokens[ti]
    if (tok.type === 'text') {
      if (!lower.startsWith(tok.lower, pos)) return false
      return step(ti + 1, pos + tok.lower.length)
    }
    if (tok.type === 'param') {
      const slash = rest.indexOf('/', pos)
      const segEnd = slash === -1 ? restLen : slash
      if (segEnd <= pos) return false
      const next = ti + 1 < tokenCount ? tokens[ti + 1] : undefined
      if (!next) {
        // Param at end of pattern: take whole segment (greedy)
        const decoded = decodeParam(rest.slice(pos, segEnd))
        if (decoded === undefined) return false
        captures[ti] = decoded
        return step(ti + 1, segEnd)
      }
      if (next.type === 'text') {
        const needle = next.lower
        const needleLen = needle.length
        // If needle contains '/', it can only match starting at segEnd (the '/')
        if (needle.indexOf('/') !== -1) {
          if (segEnd === restLen) return false
          const decoded = decodeParam(rest.slice(pos, segEnd))
          if (decoded === undefined) return false
          captures[ti] = decoded
          return step(ti + 1, segEnd)
        }
        // Try occurrences of needle inside (pos, segEnd] from right to left (greedy)
        let searchFrom = segEnd - needleLen
        while (searchFrom > pos) {
          const hit = lower.lastIndexOf(needle, searchFrom)
          if (hit <= pos) break
          const decoded = decodeParam(rest.slice(pos, hit))
          if (decoded !== undefined) {
            captures[ti] = decoded
            if (step(ti + 1, hit)) return true
          }
          searchFrom = hit - 1
        }
        return false
      }
      return false
    }
    // wildcard
    if (pos >= restLen) return false
    const next = ti + 1 < tokenCount ? tokens[ti + 1] : undefined
    if (!next) {
      const decoded = decodeParam(rest.slice(pos))
      if (decoded === undefined) return false
      captures[ti] = decoded
      return true
    }
    if (next.type === 'text') {
      const needle = next.lower
      const needleLen = needle.length
      let searchFrom = restLen - needleLen
      while (searchFrom > pos) {
        const hit = lower.lastIndexOf(needle, searchFrom)
        if (hit <= pos) break
        const decoded = decodeParam(rest.slice(pos, hit))
        if (decoded !== undefined) {
          captures[ti] = decoded
          if (step(ti + 1, hit)) return true
        }
        searchFrom = hit - 1
      }
      return false
    }
    return false
  }

  if (!step(0, 0)) return undefined
  const params: Record<string, string> = {}
  for (let i = 0; i < tokenCount; i++) {
    const tok = tokens[i]
    if (tok.type !== 'text') {
      const val = captures[i]
      if (val !== undefined) params[tok.name] = val
    }
  }
  return params
}

function matchRadixBranch(
  pathname: string,
  lowerPath: string,
  branch: Extract<CompiledBranch, { kind: 'radix' }>,
): Record<string, string> | undefined {
  if (branch.prefix && !pathname.startsWith(branch.prefix)) return undefined
  if (pathname.charCodeAt(0) !== 47) return undefined
  const segments = branch.segments
  const segCount = segments.length
  const len = pathname.length
  let pos = 1
  const params: Record<string, string> = {}

  for (let i = 0; i < segCount; i++) {
    const seg = segments[i]
    if (seg.kind === 'wildcard') {
      if (pos >= len) return undefined
      const decoded = decodeParam(pathname.slice(pos))
      if (decoded === undefined) return undefined
      params[seg.name] = decoded
      return params
    }
    if (pos > len) return undefined
    const slash = pathname.indexOf('/', pos)
    const end = slash === -1 ? len : slash
    if (seg.kind === 'static') {
      if (end - pos !== seg.value.length) return undefined
      if (lowerPath.slice(pos, end) !== seg.value) return undefined
    } else {
      // param: must be non-empty
      if (end === pos) return undefined
      const decoded = decodeParam(pathname.slice(pos, end))
      if (decoded === undefined) return undefined
      params[seg.name] = decoded
    }
    if (slash === -1) {
      // Reached end of pathname
      return i === segCount - 1 ? params : undefined
    }
    pos = slash + 1
  }
  // All segments matched and there was a trailing '/'
  return pos === len ? params : undefined
}

function compileStringRoute(prefix: string, pattern: string): InternalCompiledRoute {
  const rawTokens = parsePattern(pattern)
  const flatBranches = flattenTokens(rawTokens, pattern)
  const caseSensitivePrefix = prefix.length > 0 && hasUpperCase(prefix)
  const branches: CompiledBranch[] = flatBranches.map((tokens) =>
    classifyBranch(prefix, tokens, caseSensitivePrefix),
  )
  const descriptor: StringRoutePattern = {
    kind: 'pattern',
    prefix,
    pattern,
    fullPattern: prefix + pattern,
  }
  return {
    pattern: descriptor,
    _branches: branches,
    match(pathname: string) {
      const lowerPath = pathname.toLowerCase()
      const hasTrailingSlash =
        lowerPath.length > 0 && lowerPath.charCodeAt(lowerPath.length - 1) === 47
      const trimmedLower = hasTrailingSlash ? lowerPath.slice(0, -1) : undefined
      for (let i = 0; i < branches.length; i++) {
        const branch = branches[i]
        if (branch.kind === 'static') {
          if (branch.lowerPath === lowerPath || branch.lowerPath === trimmedLower) {
            if (branch.prefix && !pathname.startsWith(branch.prefix)) continue
            return {}
          }
        } else if (branch.kind === 'radix') {
          const params = matchRadixBranch(pathname, lowerPath, branch)
          if (params) return params
        } else {
          const params = matchComplexTokens(pathname, branch.prefix, branch.tokens)
          if (params) return params
        }
      }
      return undefined
    },
  }
}

function compileRegExpRoute(prefix: string, regexp: RegExp): InternalCompiledRoute {
  const descriptor: RegExpRoutePattern = {
    kind: 'regexp',
    prefix,
    regexp,
  }
  return {
    pattern: descriptor,
    _regexp: { prefix, regexp },
    match(pathname: string) {
      if (prefix) {
        if (!pathname.startsWith(prefix)) return
        pathname = pathname.slice(prefix.length)
      }
      return regexp.exec(pathname) ?? undefined
    },
  }
}

export function compileRoute(path: string | RegExp, prefix = ''): CompiledRoute {
  if (typeof path === 'string') {
    return compileStringRoute(prefix, path)
  }
  return compileRegExpRoute(prefix, path)
}

/** @internal */
export interface RouteMatch<T> {
  readonly route: T
  readonly params: any
}

interface InternalMatch<T> {
  readonly route: T
  readonly params: any
  readonly seq: number
  readonly branch: number
}

interface StaticEntry<T> {
  readonly route: T
  readonly seq: number
  readonly branch: number
  readonly prefix?: string
}

interface RadixLeaf<T> {
  readonly route: T
  readonly seq: number
  readonly branch: number
  readonly paramNames: readonly string[]
  readonly prefix?: string
}

interface RadixNode<T> {
  statics?: Map<string, RadixNode<T>>
  param?: RadixNode<T>
  wildcards?: RadixLeaf<T>[]
  leaves?: RadixLeaf<T>[]
}

type FallbackEntry<T> =
  | {
      readonly kind: 'complex'
      readonly route: T
      readonly seq: number
      readonly branch: number
      readonly prefix: string
      readonly tokens: readonly FlatToken[]
    }
  | {
      readonly kind: 'regexp'
      readonly route: T
      readonly seq: number
      readonly branch: number
      readonly prefix: string
      readonly regexp: RegExp
    }

const EMPTY_MATCHES: readonly RouteMatch<any>[] = Object.freeze([])

/** @internal */
export class RouteIndex<T> {
  private _staticMap = new Map<string, StaticEntry<T>[]>()
  private _radixRoot?: RadixNode<T>
  private _fallbacks: FallbackEntry<T>[] = []

  add(route: T, compiled: CompiledRoute, seq: number): void {
    const internal = compiled as InternalCompiledRoute
    if (internal._branches) {
      const branches = internal._branches
      for (let b = 0; b < branches.length; b++) {
        const branch = branches[b]
        if (branch.kind === 'static') {
          let list = this._staticMap.get(branch.lowerPath)
          if (!list) {
            list = []
            this._staticMap.set(branch.lowerPath, list)
          }
          list.push({ route, seq, branch: b, prefix: branch.prefix })
        } else if (branch.kind === 'radix') {
          this._insertRadix(route, seq, b, branch.segments, branch.prefix)
        } else {
          this._fallbacks.push({
            kind: 'complex',
            route,
            seq,
            branch: b,
            prefix: branch.prefix,
            tokens: branch.tokens,
          })
        }
      }
      return
    }
    if (internal._regexp) {
      this._fallbacks.push({
        kind: 'regexp',
        route,
        seq,
        branch: 0,
        prefix: internal._regexp.prefix,
        regexp: internal._regexp.regexp,
      })
    }
  }

  private _insertRadix(
    route: T,
    seq: number,
    branch: number,
    segments: readonly RadixSegment[],
    prefix: string | undefined,
  ): void {
    let node = (this._radixRoot ??= {})
    const paramNames: string[] = []
    for (let i = 0; i < segments.length; i++) {
      const seg = segments[i]
      if (seg.kind === 'static') {
        const map = (node.statics ??= new Map())
        let child = map.get(seg.value)
        if (!child) {
          child = {}
          map.set(seg.value, child)
        }
        node = child
      } else if (seg.kind === 'param') {
        paramNames.push(seg.name)
        node = node.param ??= {}
      } else {
        paramNames.push(seg.name)
        const wildcards = (node.wildcards ??= [])
        wildcards.push({ route, seq, branch, paramNames, prefix })
        return
      }
    }
    const leaves = (node.leaves ??= [])
    leaves.push({ route, seq, branch, paramNames, prefix })
  }

  match(pathname: string): readonly RouteMatch<T>[] {
    const lowerPath = pathname.toLowerCase()
    let matches: InternalMatch<T>[] | undefined

    // 1. Static map lookup (exact + optional trailing '/')
    const exactStatic = this._staticMap.get(lowerPath)
    if (exactStatic) {
      for (let i = 0; i < exactStatic.length; i++) {
        const entry = exactStatic[i]
        if (entry.prefix && !pathname.startsWith(entry.prefix)) continue
        ;(matches ??= []).push({
          route: entry.route,
          params: {},
          seq: entry.seq,
          branch: entry.branch,
        })
      }
    }
    if (lowerPath.length > 0 && lowerPath.charCodeAt(lowerPath.length - 1) === 47) {
      const trimmedStatic = this._staticMap.get(lowerPath.slice(0, -1))
      if (trimmedStatic) {
        for (let i = 0; i < trimmedStatic.length; i++) {
          const entry = trimmedStatic[i]
          if (entry.prefix && !pathname.startsWith(entry.prefix)) continue
          ;(matches ??= []).push({
            route: entry.route,
            params: {},
            seq: entry.seq,
            branch: entry.branch,
          })
        }
      }
    }

    // 2. Segment radix tree lookup
    if (this._radixRoot && pathname.charCodeAt(0) === 47) {
      const captured: string[] = []
      const collectLeaves = (leaves: readonly RadixLeaf<T>[]) => {
        for (let i = 0; i < leaves.length; i++) {
          const leaf = leaves[i]
          if (leaf.prefix && !pathname.startsWith(leaf.prefix)) continue
          const names = leaf.paramNames
          const params: Record<string, string> = {}
          let ok = true
          for (let k = 0; k < names.length; k++) {
            const decoded = decodeParam(captured[k])
            if (decoded === undefined) {
              ok = false
              break
            }
            params[names[k]] = decoded
          }
          if (ok) {
            ;(matches ??= []).push({
              route: leaf.route,
              params,
              seq: leaf.seq,
              branch: leaf.branch,
            })
          }
        }
      }

      const len = pathname.length
      const walk = (node: RadixNode<T>, pos: number, atEnd: boolean) => {
        if (atEnd) {
          if (node.leaves) collectLeaves(node.leaves)
          return
        }
        // Trailing wildcard matches any non-empty remainder starting at pos
        if (node.wildcards && pos < len) {
          captured.push(pathname.slice(pos))
          collectLeaves(node.wildcards)
          captured.pop()
        }
        if (pos === len) {
          // Arrived here right after a trailing '/':
          // matches leaves at this node (trailing=true) AND static '' child (explicit trailing '/')
          if (node.leaves) collectLeaves(node.leaves)
          const emptyChild = node.statics?.get('')
          if (emptyChild?.leaves) collectLeaves(emptyChild.leaves)
          return
        }
        const slash = pathname.indexOf('/', pos)
        const end = slash === -1 ? len : slash
        const nextAtEnd = slash === -1
        const nextPos = nextAtEnd ? len : slash + 1

        if (node.statics) {
          const child = node.statics.get(lowerPath.slice(pos, end))
          if (child) walk(child, nextPos, nextAtEnd)
        }
        if (node.param && end > pos) {
          captured.push(pathname.slice(pos, end))
          walk(node.param, nextPos, nextAtEnd)
          captured.pop()
        }
      }

      walk(this._radixRoot, 1, false)
    }

    // 3. Compact fallback list (complex string patterns & RegExpRoutePattern)
    if (this._fallbacks.length > 0) {
      for (let i = 0; i < this._fallbacks.length; i++) {
        const fb = this._fallbacks[i]
        let params: any
        if (fb.kind === 'complex') {
          params = matchComplexTokens(pathname, fb.prefix, fb.tokens)
        } else {
          let target = pathname
          if (fb.prefix) {
            if (!pathname.startsWith(fb.prefix)) continue
            target = pathname.slice(fb.prefix.length)
          }
          params = fb.regexp.exec(target) ?? undefined
        }
        if (params) {
          ;(matches ??= []).push({ route: fb.route, params, seq: fb.seq, branch: fb.branch })
        }
      }
    }

    if (!matches) return EMPTY_MATCHES
    if (matches.length === 1) return matches

    matches.sort((a, b) => a.seq - b.seq || a.branch - b.branch)
    // Deduplicate multi-branch matches for the same route sequence number
    let write = 1
    for (let read = 1; read < matches.length; read++) {
      if (matches[read].seq !== matches[write - 1].seq) {
        matches[write++] = matches[read]
      }
    }
    if (write < matches.length) matches.length = write
    return matches
  }
}

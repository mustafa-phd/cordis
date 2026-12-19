import { Dict } from 'cosmokit'
import { symbols } from './utils.ts'
import type { ComponentRegistry } from './component.ts'
import type { Fiber } from './fiber.ts'
import { FiberState } from './fiber.ts'

/**
 * Structured diagnostic record for a fiber currently in {@link FiberState.PENDING}.
 * @experimental
 */
export interface PendingDiagnostic {
  /** The pending fiber. */
  fiber: Fiber
  /** Display name of the component (`fiber.name`). */
  name: string
  /** Required service tokens currently unavailable in the fiber's isolation realm. */
  missing: string[]
  /** Closest registered service names (within edit distance 2) for each missing token with matches. */
  suggestions: Dict<string[]>
  /** Detected circular dependency chain across blocked components, if any. */
  cycle?: string[]
}

/**
 * Compute the Levenshtein edit distance between `a` and `b`, stopping early
 * and returning `maxDistance + 1` once the distance is guaranteed to exceed `maxDistance`.
 */
export function levenshtein(a: string, b: string, maxDistance = 2): number {
  if (a === b) return 0
  const m = a.length
  const n = b.length
  if (Math.abs(m - n) > maxDistance) return maxDistance + 1
  if (m === 0) return n
  if (n === 0) return m

  let prev = new Array<number>(n + 1)
  let curr = new Array<number>(n + 1)
  for (let j = 0; j <= n; j++) prev[j] = j

  for (let i = 1; i <= m; i++) {
    curr[0] = i
    let rowMin = curr[0]
    const ca = a.charCodeAt(i - 1)
    for (let j = 1; j <= n; j++) {
      const cost = ca === b.charCodeAt(j - 1) ? 0 : 1
      const val = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
      curr[j] = val
      if (val < rowMin) rowMin = val
    }
    if (rowMin > maxDistance) return maxDistance + 1
    const tmp = prev
    prev = curr
    curr = tmp
  }
  return prev[n]
}

/**
 * Find candidate service names within `maxDistance` edits of `missing`,
 * excluding exact self-matches and sorted by ascending edit distance then lexicographically.
 */
export function findClosestServices(
  missing: string,
  candidates: Iterable<string>,
  maxDistance = 2,
): string[] {
  const matches: [name: string, distance: number][] = []
  for (const candidate of candidates) {
    if (candidate === missing) continue
    const distance = levenshtein(missing, candidate, maxDistance)
    if (distance <= maxDistance) {
      matches.push([candidate, distance])
    }
  }
  matches.sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0]))
  return matches.map(([name]) => name)
}

/** Collect all registered service names visible in `fiber`'s isolation realm. */
function getRegisteredServicesForFiber(fiber: Fiber): string[] {
  const services = fiber.ctx[symbols.services]
  const isolate = fiber.ctx[symbols.isolate]
  const names = new Set<string>()
  for (const sym of Object.getOwnPropertySymbols(services.store)) {
    const impl = services.store[sym]
    if (!impl) continue
    if (isolate[impl.name] === impl.isolate) {
      names.add(impl.name)
    }
  }
  return [...names]
}

/** Return the list of required service names currently missing on `fiber`. */
function getMissingServices(fiber: Fiber): string[] {
  const staged = fiber['_staged']
  return Object.keys(fiber.inject).filter((name) => !staged[name])
}

/**
 * Determine whether `provider` can provide `serviceName` in `consumer`'s isolation realm.
 * Checks runtime provisions first, then explicit `runtime.provide`, then `runtime.name`
 * (exact or case-insensitive, matching Cordis `Service` class naming conventions).
 */
function canProvideInRealm(consumer: Fiber, provider: Fiber, serviceName: string): boolean {
  const consumerRealm = consumer.ctx[symbols.isolate][serviceName]

  // 1. Runtime provisions already registered by the provider fiber (e.g. while LOADING/ACTIVE)
  const provisions = provider['_provisions'][serviceName]
  if (provisions) {
    for (const impl of provisions) {
      if (consumerRealm === impl.isolate) return true
    }
  }

  // 2. Declared provisions or component name on the provider's runtime
  const runtime = provider.runtime
  if (!runtime) return false

  const providerRealm = provider.ctx[symbols.isolate][serviceName]
  if (consumerRealm !== providerRealm) return false

  if (runtime.provide?.includes(serviceName)) return true
  if (runtime.name) {
    if (runtime.name === serviceName || runtime.name.toLowerCase() === serviceName.toLowerCase()) {
      return true
    }
  }
  return false
}

/**
 * Detect a circular dependency chain reachable from `start` among pending fibers
 * within matching isolation realms, without mutating any fiber state.
 */
function detectDependencyCycle(
  start: Fiber,
  pendingFibers: readonly Fiber[],
  missingByFiber: Map<Fiber, string[]>,
): string[] | undefined {
  const path: Fiber[] = [start]
  const pathIndex = new Map<Fiber, number>([[start, 0]])
  const visited = new Set<Fiber>()

  const dfs = (current: Fiber): string[] | undefined => {
    const missing = missingByFiber.get(current)
    if (!missing?.length) return

    for (const serviceName of missing) {
      for (const candidate of pendingFibers) {
        if (!canProvideInRealm(current, candidate, serviceName)) continue
        const existingIndex = pathIndex.get(candidate)
        if (existingIndex !== undefined) {
          return [...path.slice(existingIndex), candidate].map((f) => f.name)
        }
        if (visited.has(candidate)) continue
        pathIndex.set(candidate, path.length)
        path.push(candidate)
        const found = dfs(candidate)
        if (found) return found
        path.pop()
        pathIndex.delete(candidate)
      }
    }
    visited.add(current)
  }

  return dfs(start)
}

function collectPendingState(registry: ComponentRegistry) {
  const pendingFibers: Fiber[] = []
  const missingByFiber = new Map<Fiber, string[]>()
  for (const runtime of registry.values()) {
    for (const fiber of runtime.fibers) {
      if (fiber.state !== FiberState.PENDING) continue
      pendingFibers.push(fiber)
      missingByFiber.set(fiber, getMissingServices(fiber))
    }
  }
  return { pendingFibers, missingByFiber }
}

function buildDiagnostic(
  fiber: Fiber,
  missing: string[],
  pendingFibers: readonly Fiber[],
  missingByFiber: Map<Fiber, string[]>,
): PendingDiagnostic {
  const registered = getRegisteredServicesForFiber(fiber)
  const suggestions: Dict<string[]> = Object.create(null)
  for (const token of missing) {
    const matches = findClosestServices(token, registered)
    if (matches.length) {
      suggestions[token] = matches
    }
  }
  const cycle = detectDependencyCycle(fiber, pendingFibers, missingByFiber)
  return {
    fiber,
    name: fiber.name,
    missing,
    suggestions,
    ...(cycle ? { cycle } : {}),
  }
}

/**
 * Collect structured diagnostics for every fiber currently in {@link FiberState.PENDING}
 * across `registry`. Purely read-only.
 * @internal
 */
export function collectPendingDiagnostics(registry: ComponentRegistry): PendingDiagnostic[] {
  const { pendingFibers, missingByFiber } = collectPendingState(registry)
  return pendingFibers.map((fiber) =>
    buildDiagnostic(fiber, missingByFiber.get(fiber)!, pendingFibers, missingByFiber),
  )
}

/**
 * Collect a structured diagnostic for a single fiber if it is currently in {@link FiberState.PENDING}.
 * Purely read-only.
 * @internal
 */
export function collectPendingDiagnostic(
  registry: ComponentRegistry,
  fiber: Fiber,
): PendingDiagnostic | undefined {
  if (fiber.state !== FiberState.PENDING) return
  const { pendingFibers, missingByFiber } = collectPendingState(registry)
  if (!missingByFiber.has(fiber)) {
    pendingFibers.push(fiber)
    missingByFiber.set(fiber, getMissingServices(fiber))
  }
  return buildDiagnostic(fiber, missingByFiber.get(fiber)!, pendingFibers, missingByFiber)
}

/**
 * Format missing service tokens along with inline typo suggestions and optional cycle chain.
 * @experimental
 */
export function formatPendingDetails(
  missing: readonly string[],
  suggestions?: Readonly<Dict<readonly string[]>>,
  cycle?: readonly string[],
): string {
  const missingPart = missing
    .map((token) => {
      const hints = suggestions?.[token]
      if (!hints?.length) return token
      const formatted = hints.map((name) => `"${name}"`).join(' or ')
      return `${token} (did you mean ${formatted}?)`
    })
    .join(', ')
  const cyclePart = cycle?.length ? `; dependency cycle: ${cycle.join(' -> ')}` : ''
  return `missing ${missingPart}${cyclePart}`
}

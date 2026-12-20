import { Context, Fiber, FiberState, formatPendingDetails, Service, ValidationError } from 'cordis'
import type {} from '@cordisjs/logger'
import { FsError } from '@cordisjs/fs'
import { deepEqual, Dict, omit } from 'cosmokit'
import { extname } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import {
  isJsExpr,
  isRawValue,
  ParsedYamlHandle,
  SourceLocation,
  Spec,
  SpecConfig,
  SpecHost,
  validateSpecConfig,
} from '@cordisjs/spec'
import { Group } from '@cordisjs/group'
import {
  applyChanges,
  applyJournal,
  diffOptions,
  findEntry,
  FlatEntry,
  flatten,
  GROUP_NAME,
  Journal,
  members,
  merge,
} from './journal.ts'
import { applyPatches, embeddedList, PatchIndex, PatchOptions, PatchResult } from './patch.ts'
import {
  createParsedYamlHandle,
  disposeParsedYamlHandle,
  reconcileViaWasm,
  routeJournalResultViaWasm,
  seekExprWithHandle,
  seekWithHandle,
} from './wasm-bridge.ts'
import {
  dumpYaml,
  LineCounter,
  parseSyntax,
  Syntax,
  unresolvedAliases,
  YamlDiagnostic,
} from './yaml.ts'

export type { PatchOptions } from './patch.ts'

const types: Record<string, string> = {
  '.json': 'application/json',
  '.yaml': 'application/yaml',
  '.yml': 'application/yaml',
}

/**
 * Pipeline stage at which loading a configuration file can fail.
 * @experimental
 */
export type ConfigStage = 'read' | 'parse' | 'validate'

interface Snapshot {
  /** The text of the file. */
  content: string
  /** The entries parsed from the text. */
  data: SpecConfig[]
  /** Parsed on first use. */
  syntax?: Syntax
  /** Lazily created stateful WASM handle for seek / seekExpr. */
  yamlHandle?: ParsedYamlHandle
}

interface PrecomputedPatches {
  snapshot: Snapshot
  patches: PatchOptions[]
  result: PatchResult
  warnings: [string, any[]][]
}

// e.g. `at position 17 (line 2 column 16)`
const jsonPosition = /\s+at position (\d+)(?: \(line \d+ column \d+\))?$/

/**
 * Structured issue reported by `ConfigFileError`.
 * @experimental
 */
export interface ConfigIssue {
  message: string
  /** Absent when the issue cannot be located, e.g. in a patch without an outer declaration. */
  location?: SourceLocation
}

/**
 * Diagnostic record for a declarative spec currently settled in {@link FiberState.PENDING}.
 * @experimental
 */
export interface PendingSpecDiagnostic {
  /** Declaration id, if present. */
  id?: string
  /** Declared component or module name from `spec.config.name`. */
  name: string
  /** The pending `Spec` instance. */
  spec: Spec
  /** The underlying pending fiber waiting for missing services. */
  fiber: Fiber
  /** Component display name from the pending fiber. */
  component: string
  /** Required service tokens currently unavailable. */
  missing: readonly string[]
  /** Closest registered service names (within edit distance 2) for missing tokens. */
  suggestions: Readonly<Dict<readonly string[]>>
  /** Detected circular dependency chain, if any. */
  cycle?: readonly string[]
}

/**
 * Error thrown when reading, parsing or validating an included configuration file fails.
 * @experimental
 */
export class ConfigFileError extends Error {
  constructor(
    /** Pipeline stage at which the failure occurred. */
    readonly stage: ConfigStage,
    path: string,
    cause: unknown,
    /** Structured issues with optional source locations associated with the failure. */
    readonly issues: readonly ConfigIssue[] = [],
  ) {
    super(
      [
        `failed to ${stage} config file ${path}`,
        ...issues.map(({ message, location }) => {
          if (!location) return `  - ${message}`
          return `  - ${message} (at ${location.filename}:${location.line}:${location.column})`
        }),
      ].join('\n'),
      { cause },
    )
  }
}

Object.defineProperty(ConfigFileError.prototype, 'name', {
  value: 'ConfigFileError',
  writable: true,
  configurable: true,
})

/** The file changed or disappeared between the pre-check and the rename. */
class StaleWriteError extends Error {}

Object.defineProperty(StaleWriteError.prototype, 'name', {
  value: 'StaleWriteError',
  writable: true,
  configurable: true,
})

function isNotFound(error: unknown) {
  return error instanceof FsError && error.code === 'NotFound'
}

const RENAME_RETRIES = 10
const RENAME_BACKOFF = 20

/**
 * On Windows a rename over a file that another process holds open (typically
 * an antivirus scanning what we just wrote) fails as busy; the lock is
 * normally gone within milliseconds. A bounded retry is cheap enough to apply
 * on every platform.
 */
function isTransientRenameError(error: unknown) {
  return error instanceof FsError && error.code === 'Busy'
}

interface Issue {
  message: string
  path: PropertyKey[]
  /** The id that the issue reports as duplicate. */
  duplicate?: string
}

function safeString(value: unknown): string {
  try {
    return String(value)
  } catch {
    return '[unformattable]'
  }
}

function formatMessage(format: string, args: unknown[]): string {
  let index = 0
  let result = format.replace(/%([a-zA-Z%])/g, (match, char) => {
    if (match === '%%') return '%'
    if (index >= args.length) return match
    if (
      char === 'C' ||
      char === 's' ||
      char === 'd' ||
      char === 'c' ||
      char === 'f' ||
      char === 'i' ||
      char === 'o' ||
      char === 'O'
    ) {
      return safeString(args[index++])
    }
    return match
  })
  while (index < args.length) {
    result += ' ' + safeString(args[index++])
  }
  return result
}

function warnToConsole(ctx: Context, format: unknown, ...args: unknown[]) {
  try {
    const label = ctx.fiber?.name ? `[cordis:${ctx.fiber.name}]` : '[cordis]'
    if (typeof format === 'string') {
      // oxlint-disable-next-line no-console
      globalThis.console?.warn?.(label, formatMessage(format, args))
    } else {
      // oxlint-disable-next-line no-console
      globalThis.console?.warn?.(label, format, ...args)
    }
  } catch {}
}

/** Whether `value` is an object that an entry or a patch can be read from. */
function isObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}

/** The paths of the entries, members included, that are not objects. */
function findInvalidEntries(entries: unknown[], prefix: PropertyKey[] = []): PropertyKey[][] {
  return entries.flatMap((options, index) => {
    if (!isObject(options)) return [[...prefix, index]]
    const list = members(options as any)
    return list ? findInvalidEntries(list, [...prefix, index, 'config']) : []
  })
}

/** Check a list of entries, members included; `seen` holds the ids that occur before it. */
function validateTree(tree: SpecConfig[], prefix: PropertyKey[] = [], seen = new Set<string>()) {
  const issues: Issue[] = []
  const walk = (list: SpecConfig[], prefix: PropertyKey[]) =>
    list.forEach((options, index) => {
      const path = [...prefix, index]
      for (const issue of validateSpecConfig(options)) {
        if (issue.path?.[0] === 'id') continue
        issues.push({
          message: issue.message,
          path: [...path, ...((issue.path as PropertyKey[]) ?? [])],
        })
      }
      if (!isObject(options)) return
      if (typeof options.id !== 'string' || !options.id) {
        issues.push({ message: 'id is required', path: [...path, 'id'] })
      } else if (seen.has(options.id)) {
        issues.push({
          message: `duplicate id "${options.id}"`,
          path: [...path, 'id'],
          duplicate: options.id,
        })
      } else {
        seen.add(options.id)
      }
      if (options.name !== GROUP_NAME) return
      const children = members(options)
      if (!children) {
        issues.push({
          message: 'config of a group must be a !!raw array',
          path: [...path, 'config'],
        })
      } else {
        walk(children, [...path, 'config'])
      }
    })
  walk(tree, prefix)
  return issues
}

/** Check the entry lists of `patches`, as one source; paths are relative to `patches`. */
function validatePatches(patches: unknown): Issue[] {
  if (!Array.isArray(patches)) return [{ message: 'patches must be an array', path: [] }]
  const issues: Issue[] = []
  const seen = new Set<string>()
  patches.forEach((patch, index) => {
    if (!isObject(patch)) return issues.push({ message: 'patch must be an object', path: [index] })
    if (!('insert' in patch)) return
    if (!Array.isArray(patch.insert)) {
      return issues.push({ message: 'insert must be an array', path: [index, 'insert'] })
    }
    issues.push(...validateTree(patch.insert, [index, 'insert'], seen))
  })
  return issues
}

/** The entries on `path`, from the outermost, with the index of `path` after each of them. */
function entriesOn(tree: SpecConfig[], path: PropertyKey[]) {
  const chain: { options: SpecConfig; end: number }[] = []
  let list: SpecConfig[] | undefined = tree
  for (
    let i = 0;
    list && typeof path[i] === 'number' && isObject(list[path[i] as number]);
    i += 2
  ) {
    const options: SpecConfig = list[path[i] as number]
    chain.push({ options, end: i + 1 })
    if (path[i + 1] !== 'config') break
    list = members(options)
  }
  return chain
}

/**
 * Give every group entry its own list of members. An alias in YAML shares the
 * list between occurrences, while each occurrence is edited apart.
 */
function separateMembers(list: SpecConfig[], seen = new Set<SpecConfig[]>()) {
  for (const options of list) {
    let children = members(options)
    if (!children) continue
    if (seen.has(children)) options.config = { __rawValue: (children = structuredClone(children)) }
    seen.add(children)
    separateMembers(children, seen)
  }
}

/** The value at `path`, entering `RawValue` wrappers. */
function valueAt(data: unknown, path: PropertyKey[]) {
  let node: any = data
  for (const key of path) {
    if (isRawValue(node) && key !== '__rawValue') node = node.__rawValue
    node = node?.[key]
  }
  return node
}

function mergeOptions(options: SpecConfig, patch: Dict) {
  const result: Dict = { ...options }
  for (const [key, value] of Object.entries(patch)) {
    if (value === null || value === undefined) {
      delete result[key]
    } else {
      result[key] = value
    }
  }
  return result as SpecConfig
}

/** A location in this file, or in the declaration of this include in the outer file. */
interface Route {
  outer: boolean
  path: PropertyKey[]
}

/** Minimal indexed view of an entry used for synchronous lookups and validation. */
interface EntryState {
  parent: string | null
  position: number
  options: SpecConfig
}

export namespace Include {
  export interface Config {
    /** Path to the YAML or JSON configuration file, resolved against `ctx.std.fs.baseUrl`. */
    path: string
    /** Initial declarations written to disk if the configuration file does not yet exist. */
    initial?: SpecConfig[]
    /** Patches applied on top of the file declarations without modifying the underlying file. */
    patches?: PatchOptions[]
    /** Log component lifecycle transitions (`apply`, `reload`, `unload`). */
    logger?: boolean
    /** Watch the configuration file for external changes and reconcile automatically. */
    watch?: boolean
  }
}

/**
 * Realizes the declarations of a config file as a root group, and writes the
 * changes made at runtime back to the file. It is the spec host of these
 * declarations.
 */
export class Include implements SpecHost {
  /** Services required by `Include`. */
  static inject = ['std:fs']

  /** The host context, whose `std:fs` resolves against the directory of the file. */
  ctx: Context
  /** Resolved URL of the included configuration file. */
  readonly url: URL
  private filename: string
  private type: string

  /** The last file state we read or wrote. */
  private cache?: Snapshot
  /** Changes that have not reached the file yet. */
  private journal: Journal = new Map()
  /** Changes that are being written; merged into `cache` on success, and back into `journal` on failure. */
  private _writing?: Journal
  /** The last accepted effective tree, with its flat index, owner index and the patches it is built from. */
  private _applied?: {
    tree: SpecConfig[]
    flat: Map<string, FlatEntry>
    index: PatchIndex
    patches: PatchOptions[]
  }
  /** Pending synchronous mutations layered over `_applied.flat` before the coalesced apply runs. */
  private _overlay = new Map<string, EntryState | undefined>()
  /** Parent group id -> child ids currently tracked in `_overlay`. */
  private _overlayChildren = new Map<string, Set<string>>()
  /** Whether a coalesced microtask apply has been scheduled. */
  private _pendingApply = false

  private dirtyRead = false
  private dirtyWrite = false
  private _draining?: Promise<void>
  private _seq = 0
  /** `stop()` has begun, and the root group is not reconciled anymore. */
  private _disposed = false
  /** Whether the initial reconciliation settle check has completed. */
  private _initialSettled = false

  private _rootFiber?: Fiber
  /** Incremented on each update of the root group. */
  private _revision = 0
  /** The live declarations: id → the current `Spec` of the id. */
  private _specs = new Map<string, Spec>()
  /** The unloading of the dying declarations, removed once settled. */
  private _dying = new Set<Promise<void>>()

  constructor(
    ctx: Context,
    /** Configuration options for this include instance. */
    protected config: Include.Config,
  ) {
    this.url = ctx.std.fs.resolve(config.path)
    this.filename = this.url.protocol === 'file:' ? fileURLToPath(this.url) : this.url.href
    const ext = extname(this.url.pathname)
    if (!types[ext]) throw new Error(`extension "${ext}" not supported`)
    this.type = types[ext]
    // on the context of the fiber, so that `fiber.ctx[Spec.hostKey]` reads it
    ctx[Spec.hostKey] = this
    this.ctx = ctx.intercept('std:fs', { baseUrl: new URL('.', this.url).href })

    ctx.fiber.on('update', (config: Include.Config, next) => {
      if (config.path !== this.config.path || !config.watch !== !this.config.watch) return next()
      this.config = config
      const patches = config.patches ?? []
      if (!deepEqual(patches, this._applied?.patches ?? [])) {
        if (!this._scheduleApply(patches)) this._flushApply()
      } else {
        this._flushApply()
      }
    })

    if (config.watch) {
      ctx.std.fs.watch(this.url).on('change', () => this.refresh())
    }
  }

  private get _logger() {
    return this.ctx[Context.root].get('std:logger')?.('spec')
  }

  private warn = (format: string, ...args: any[]) => {
    const logger = this._logger
    if (logger) {
      logger.warn(format, ...args)
    } else {
      warnToConsole(this.ctx, format, ...args)
    }
  }

  private _reportError(error: unknown) {
    const logger = this.ctx.get('std:logger')
    if (logger) {
      logger.error(error)
    } else {
      this.ctx[Context.components].reportError(error)
    }
  }

  private _reportFormattedError(format: string, ...args: unknown[]) {
    const logger = this.ctx.get('std:logger')
    if (logger) {
      logger.error(format, ...args)
    } else {
      this.ctx[Context.components].reportError(new Error(formatMessage(format, args)))
    }
  }

  private _reportWarn(format: unknown, ...args: unknown[]) {
    const logger = this.ctx.get('std:logger')
    if (logger) {
      logger.warn(format, ...args)
    } else {
      warnToConsole(this.ctx, format, ...args)
    }
  }

  async *[Service.init]() {
    const issues = this._checkPatches(this.config.patches ?? [])
    if (issues.length) throw new ConfigFileError('validate', this.filename, undefined, issues)
    const precomputed = await this._readInitial()
    // the file changed during the initial read
    if (this.dirtyRead) this._drain()
    const fiber = this.ctx[Context.components].use(Group, [], {
      getStack: this.ctx.fiber.options.getStack,
    }).ctx.fiber
    // the root group is disposed by `stop()`, after the pending changes are written
    this.ctx.fiber.leak(fiber.dispose)
    this._rootFiber = fiber
    this._scheduleApply(undefined, precomputed)
    yield () => this.stop()
  }

  private async stop() {
    this._disposed = true
    this._pendingApply = false
    this._clearOverlay()
    // the last attempt for the changes that a failed write left in the journal
    if (this.journal.size) {
      this.dirtyWrite = true
      this._drain()
    }
    await this.flush()
    await this._rootFiber?.dispose()
    this._disposeSnapshot(this.cache)
    this.cache = undefined
  }

  /**
   * Wait until the running read and write loop has finished. After a failed
   * read, the loop stops with any pending write retained for the next trigger.
   */
  protected async flush() {
    while (this._draining) await this._draining
  }

  /**
   * Re-read the file, reconcile the tree with it, and wait for the read and write loop to finish.
   * @experimental
   */
  refresh() {
    this.dirtyRead = true
    // before the initial read completes, the read is left to `[Service.init]()`
    if (this.cache) this._drain()
    return this.flush()
  }

  /** @experimental */
  locate(spec: Spec, path: readonly PropertyKey[], offset?: number): SourceLocation | undefined {
    const id = spec.config.id
    if (!id || this._specs.get(id) !== spec || !this.cache || !this._applied) return
    // values changed at runtime are not written anywhere yet
    for (const journal of [this._writing, this.journal]) {
      const record = journal?.get(id)
      if (record?.kind === 'remove') return
      if (path.length && record && String(path[0]) in record.changes) return
    }
    const route = this._route(id, path, this.cache.data, this._applied.patches, this._applied.index)
    return route && this._at(route, this.cache, offset)
  }

  /** @experimental */
  report(type: 'apply' | 'reload' | 'unload', fiber: Fiber, spec: Spec) {
    if (!this.config.logger || spec.config.name === GROUP_NAME) return
    this._logger?.info('%s component %C', type, spec.config.name)
  }

  /** @experimental */
  commit(spec: Spec, patch: Partial<SpecConfig>) {
    const id = spec.config.id
    if (!id || this._specs.get(id) !== spec) return
    const flat = this._lookup(id)
    if (!flat) return
    merge(this.journal, id, {
      kind: 'upsert',
      created: false,
      parent: undefined,
      position: flat.position,
      changes: patch,
    })
    const options = { ...flat.options }
    applyChanges(options, patch)
    this._overlayUpsert(id, flat, options, flat.parent, flat.position)
    this._commit()
  }

  /** @experimental */
  attach(spec: Spec) {
    const id = spec.config.id
    if (id && this._owns(spec)) this._specs.set(id, spec)
  }

  /** @experimental */
  detach(spec: Spec, task: Promise<void>) {
    const id = spec.config.id
    if (id && this._specs.get(id) === spec) this._specs.delete(id)
    this._dying.add(task)
    task.then(() => this._dying.delete(task))
  }

  /**
   * Wait until the read and write loop has finished, the root group has no
   * pending update, the dying declarations have unloaded, and every current
   * declaration has settled in the last round in which the tree did not
   * change. Rejects with the failures of the current declarations.
   */
  async settle(): Promise<void> {
    while (true) {
      this._flushApply()
      await this.flush()
      if (this._pendingApply) continue
      const root = this._rootFiber
      if (root?.inertia) {
        await root.inertia
        continue
      }
      if (this._dying.size) {
        await Promise.allSettled(this._dying)
        continue
      }
      const revision = this._revision
      const specs = [...this._specs.values()]
      const results = await Promise.allSettled(specs)
      if (
        this._pendingApply ||
        this._draining ||
        root?.inertia ||
        this._dying.size ||
        this._revision !== revision
      ) {
        continue
      }
      const current = [...this._specs.values()]
      if (
        current.length !== specs.length ||
        current.some((spec) => !specs.includes(spec) || spec.inertia)
      ) {
        continue
      }
      const errors = results.flatMap((result) =>
        result.status === 'rejected' ? [result.reason] : [],
      )
      if (!this._initialSettled && !this._disposed) {
        this._initialSettled = true
        if (this.config.logger) {
          this._logPendingSummary()
        }
      }
      if (errors.length) {
        throw new AggregateError(errors, `${errors.length} of ${specs.length} specs failed`)
      }
      return
    }
  }

  /**
   * Return diagnostic records for all declarative specs managed by this include
   * that are currently settled in {@link FiberState.PENDING}.
   * @experimental
   */
  getPendingSpecs(): PendingSpecDiagnostic[] {
    const result: PendingSpecDiagnostic[] = []
    for (const spec of this._specs.values()) {
      if (spec.config.name === GROUP_NAME) continue
      const snapshot = spec.snapshot
      if (snapshot?.state !== FiberState.PENDING) continue
      const outer = spec['_outerFiber'] as Fiber | undefined
      const fiber =
        spec.ctx.fiber.state === FiberState.PENDING
          ? spec.ctx.fiber
          : outer?.state === FiberState.PENDING
            ? outer
            : spec.fiber?.state === FiberState.PENDING
              ? spec.fiber
              : undefined
      if (!fiber) continue
      const diagnostic = this.ctx[Context.components].getPendingDiagnostic(fiber)
      if (!diagnostic) continue
      result.push({
        id: spec.id,
        name: spec.config.name,
        spec,
        fiber,
        component: diagnostic.name,
        missing: diagnostic.missing,
        suggestions: diagnostic.suggestions,
        ...(diagnostic.cycle ? { cycle: diagnostic.cycle } : {}),
      })
    }
    return result
  }

  private _logPendingSummary() {
    const pending = this.getPendingSpecs()
    if (!pending.length) return
    const lines = pending.map((item) => {
      const parts = [item.name]
      if (
        item.component &&
        item.component !== item.name &&
        item.component !== 'spec:inner' &&
        item.component !== 'root' &&
        item.component !== 'Spec'
      ) {
        parts.push(`[${item.component}]`)
      }
      if (item.id && item.id !== item.name && item.id !== item.component) {
        parts.push(`(${item.id})`)
      }
      const details = formatPendingDetails(item.missing, item.suggestions, item.cycle)
      return `  - ${parts.join(' ')}: ${details}`
    })
    const message = `${pending.length} component(s) still pending (waiting for missing services):\n${lines.join('\n')}`
    const logger = this.ctx.get('std:logger')?.('spec')
    if (logger) {
      logger.warn(message)
    } else {
      warnToConsole(this.ctx, message)
    }
  }

  /** Return the live `Spec` instance with the given declaration `id`, if present. */
  resolve(id: string) {
    return this._specs.get(id)
  }

  /**
   * Add a new declaration to the configuration, reconcile the runtime tree and
   * schedule a file write, returning its assigned `id`.
   */
  create(
    config: Omit<SpecConfig, 'id'> & { id?: string },
    parent: string | null = null,
    position = Infinity,
  ) {
    const id = config.id ?? this._generateId()
    const options = { ...config, id } as SpecConfig
    this._validate(options, parent, true)
    merge(this.journal, id, {
      kind: 'upsert',
      created: true,
      parent,
      position,
      changes: omit(options, ['id']),
    })
    this._overlayUpsert(id, undefined, options, parent, position)
    this._commit()
    return id
  }

  /**
   * Patch an existing declaration by `id` (optionally moving it to `parent` at
   * `position`), reconcile the runtime tree and schedule a file write.
   */
  update(
    id: string,
    patch: Omit<Partial<SpecConfig>, 'id'>,
    parent?: string | null,
    position = Infinity,
  ) {
    const flat = this._lookup(id)
    if (!flat) throw new Error(`cannot resolve declaration ${id}`)
    const options = mergeOptions(flat.options, patch)
    const nextParent = parent === undefined ? flat.parent : parent
    const nextPosition = parent === undefined ? flat.position : position
    this._validate(options, nextParent, false)
    merge(this.journal, id, {
      kind: 'upsert',
      created: false,
      parent,
      position: nextPosition,
      changes: diffOptions(flat.options, options),
    })
    this._overlayUpsert(id, flat, options, nextParent, nextPosition)
    this._commit()
  }

  /** Remove the declaration with the given `id`, reconcile the runtime tree and schedule a file write. */
  remove(id: string) {
    const flat = this._lookup(id)
    if (!flat) throw new Error(`cannot resolve declaration ${id}`)
    merge(this.journal, id, { kind: 'remove' })
    this._overlayDelete(id, flat.options)
    this._commit()
  }

  private _commit() {
    if (!this._pendingApply) {
      this._pendingApply = true
      queueMicrotask(() => this._flushApply())
    }
    this.dirtyWrite = true
    this._drain()
  }

  private _flushApply() {
    if (!this._pendingApply) return
    this._pendingApply = false
    this._scheduleApply()
  }

  private _lookup(id: string): EntryState | undefined {
    if (this._overlay.has(id)) return this._overlay.get(id)
    return this._applied?.flat.get(id)
  }

  private _overlayLink(id: string, parent: string | null) {
    if (parent === null) return
    let children = this._overlayChildren.get(parent)
    if (!children) this._overlayChildren.set(parent, (children = new Set()))
    children.add(id)
  }

  private _overlayUnlink(id: string, parent: string | null) {
    if (parent === null) return
    const children = this._overlayChildren.get(parent)
    if (!children) return
    children.delete(id)
    if (!children.size) this._overlayChildren.delete(parent)
  }

  private _overlaySetSubtree(options: SpecConfig, parent: string | null, position: number) {
    if (options?.id) {
      const prev = this._overlay.get(options.id)
      if (prev) this._overlayUnlink(options.id, prev.parent)
      this._overlay.set(options.id, { parent, position, options })
      this._overlayLink(options.id, parent)
    }
    const list = members(options)
    if (list) {
      const groupId = options.id ?? null
      list.forEach((child, index) => this._overlaySetSubtree(child, groupId, index))
    }
  }

  private _overlayUpsert(
    id: string,
    previous: EntryState | undefined,
    options: SpecConfig,
    parent: string | null,
    position: number,
  ) {
    const oldMembers = previous ? members(previous.options) : undefined
    const newMembers = members(options)
    if (previous && oldMembers !== newMembers) {
      this._overlayDeleteChildren(id, oldMembers)
    }
    const prevOverlay = this._overlay.get(id)
    if (prevOverlay) this._overlayUnlink(id, prevOverlay.parent)
    const cloned =
      previous && oldMembers && oldMembers === newMembers
        ? { ...options }
        : structuredClone(options)
    this._overlay.set(id, { parent, position, options: cloned })
    this._overlayLink(id, parent)
    if (!previous || oldMembers !== newMembers) {
      const clonedMembers = members(cloned)
      if (clonedMembers) {
        clonedMembers.forEach((child, index) => this._overlaySetSubtree(child, id, index))
      }
    }
  }

  private _overlayDeleteChildren(groupId: string, list: SpecConfig[] | undefined) {
    if (list) {
      for (const child of list) {
        if (child?.id) {
          this._overlayDelete(child.id, child)
        } else {
          const nested = members(child)
          if (nested) this._overlayDeleteChildren('', nested)
        }
      }
    }
    const tracked = this._overlayChildren.get(groupId)
    if (tracked) {
      for (const childId of [...tracked]) {
        const entry = this._overlay.get(childId)
        this._overlayDelete(childId, entry?.options)
      }
      this._overlayChildren.delete(groupId)
    }
  }

  private _overlayDelete(id: string, options?: SpecConfig) {
    const prev = this._overlay.get(id)
    if (prev) this._overlayUnlink(id, prev.parent)
    const base = this._applied?.flat.get(id)
    if (base) {
      this._overlay.set(id, undefined)
    } else {
      this._overlay.delete(id)
    }
    const list = members(options ?? prev?.options ?? (base?.options as SpecConfig))
    this._overlayDeleteChildren(id, list)
  }

  private _clearOverlay() {
    this._overlay.clear()
    this._overlayChildren.clear()
  }

  private _generateId() {
    let id: string
    do {
      id = Math.floor(Math.random() * 2 ** 32)
        .toString(16)
        .padStart(8, '0')
    } while (this._lookup(id) || this.journal.has(id))
    return id
  }

  private _validate(options: SpecConfig, parent: string | null, created: boolean) {
    const issues = validateTree([options]).map(({ message, path }) => ({
      message,
      path: path.slice(1),
    }))
    if (!issues.length) {
      for (const id of flatten([options]).keys()) {
        const existing = this._lookup(id)
        if (!existing) continue
        // the entry itself, and the members that stay in it
        if (!created && (id === options.id || this._isWithin(id, options.id!))) continue
        issues.push({
          message: `duplicate id "${id}"`,
          path: [...findEntry([options], id)!.slice(1), 'id'],
        })
      }
    }
    if (issues.length) throw new ValidationError(issues)
    if (parent === null) return
    const group = this._lookup(parent)
    if (!group || !members(group.options)) throw new Error(`cannot resolve group ${parent}`)
    if (!created && (parent === options.id || this._isWithin(parent, options.id!))) {
      throw new Error(`cannot transfer ${options.id} into itself`)
    }
  }

  /** Whether the entry `id` is a member of `ancestor`, directly or not. */
  private _isWithin(id: string, ancestor: string) {
    for (let parent = this._lookup(id)?.parent; parent; parent = this._lookup(parent)?.parent) {
      if (parent === ancestor) return true
    }
    return false
  }

  /** Whether `spec` is created by the root group, or by the group of a registered group entry. */
  private _owns(spec: Spec) {
    const parent = spec.ctx.fiber.parent.fiber
    if (parent === this._rootFiber) return true
    const group = parent.ctx[Spec.key]
    return (
      !!group && group.config.name === GROUP_NAME && this._specs.get(group.config.id!) === group
    )
  }

  /**
   * Reconcile the root group with the accepted input. With `patches`, try
   * them in place of the accepted patches first, which keeps the accepted
   * input if they are rejected. Returns whether the root group is updated.
   */
  private _scheduleApply(patches?: PatchOptions[], precomputed?: PrecomputedPatches) {
    if (this._disposed || !this.cache || !this._rootFiber) return false
    if (patches && this._logIssues(this._checkPatches(patches))) return false
    const input = patches ?? this._applied?.patches ?? this.config.patches ?? []
    let data: SpecConfig[]
    let index: PatchIndex
    if (precomputed && precomputed.snapshot === this.cache && precomputed.patches === input) {
      for (const [format, args] of precomputed.warnings) {
        this.warn(format, ...args)
      }
      ;({ data, index } = precomputed.result)
    } else {
      ;({ data, index } = applyPatches(this.cache.data, input, this.warn))
    }
    if (this._writing?.size) applyJournal(data, this._writing, this.warn)
    const tree = this.journal.size ? applyJournal(data, this.journal, this.warn) : data
    if (patches && this._logIssues(this._checkTree(tree, index, 'patches', this.cache, input))) {
      return false
    }
    this._applied = { tree, flat: flatten(tree), index, patches: input }
    this._pendingApply = false
    this._clearOverlay()
    this._revision++
    this._rootFiber.update(tree)
    return true
  }

  /** Check the entry lists of `patches` (3.8, step 1). */
  private _checkPatches(patches: PatchOptions[]): ConfigIssue[] {
    return validatePatches(patches).map(({ message, path }) => ({
      message,
      location: this._at({ outer: true, path }, this.cache),
    }))
  }

  /** Check an effective tree whose sources are valid on their own (3.8, step 2). */
  private _checkTree(
    tree: SpecConfig[],
    index: PatchIndex,
    newcomer: 'file' | 'patches',
    snapshot: Snapshot,
    patches: PatchOptions[],
  ) {
    return validateTree(tree).map(({ message, path, duplicate }): ConfigIssue => {
      let route: Route | undefined
      if (duplicate) {
        // located at the occurrence of the input under check
        if (newcomer === 'file') {
          const prefix = findEntry(snapshot.data, duplicate)
          route = prefix && { outer: false, path: [...prefix, 'id'] }
        } else {
          // the occurrence mounted last, which is the one written in a patch
          const owner = index.entry(duplicate)
          if (owner.type === 'embedded') {
            const prefix = findEntry(embeddedList(patches, owner) ?? [], duplicate)
            route = prefix && { outer: true, path: [owner.index, owner.key, ...prefix, 'id'] }
          }
        }
      } else {
        // the nearest entry with an id, and the path within it
        const anchor = entriesOn(tree, path).findLast(
          ({ options }) => typeof options.id === 'string' && options.id,
        )
        route =
          anchor &&
          this._route(anchor.options.id!, path.slice(anchor.end), snapshot.data, patches, index)
      }
      return { message, location: route && this._at(route, snapshot) }
    })
  }

  /** Log `issues` and return `true`, or return `false` if there is none. */
  private _logIssues(issues: ConfigIssue[]) {
    if (!issues.length) return false
    this._reportError(new ConfigFileError('validate', this.filename, undefined, issues))
    return true
  }

  /** Where the value at `path` of the entry `id` is written. */
  private _route(
    id: string,
    path: readonly PropertyKey[],
    data: SpecConfig[],
    patches: PatchOptions[],
    index: PatchIndex,
  ): Route | undefined {
    const owner = path.length ? index.key(id, String(path[0])) : index.entry(id)
    if (owner.type === 'patch') return { outer: true, path: [owner.index, ...path] }
    if (owner.type === 'embedded') {
      const prefix = findEntry(embeddedList(patches, owner) ?? [], id)
      return prefix && { outer: true, path: [owner.index, owner.key, ...prefix, ...path] }
    }
    const prefix = findEntry(data, id)
    return prefix && { outer: false, path: [...prefix, ...path] }
  }

  private _yamlHandle(snapshot: Snapshot): ParsedYamlHandle {
    return (snapshot.yamlHandle ??= createParsedYamlHandle(snapshot.content, snapshot))
  }

  private _disposeSnapshot(snapshot?: Snapshot) {
    if (!snapshot?.yamlHandle) return
    const handle = snapshot.yamlHandle
    snapshot.yamlHandle = undefined
    disposeParsedYamlHandle(snapshot, handle)
  }

  /** The location of a route; a route into the outer declaration is located by the outer host. */
  private _at(route: Route, snapshot?: Snapshot, offset?: number): SourceLocation | undefined {
    if (route.outer) {
      const outer = this.ctx[Spec.key]
      return outer?.host.locate?.(outer, ['config', 'patches', ...route.path], offset)
    }
    if (!snapshot) return
    const { lines } = (snapshot.syntax ??= parseSyntax(snapshot.content))
    const handle = this._yamlHandle(snapshot)
    if (offset === undefined) {
      const range = seekWithHandle(handle, route.path)
      return range ? this._locate(lines, range[0]) : undefined
    }
    const expr = valueAt(snapshot.data, route.path)
    if (!isJsExpr(expr)) return
    const position = seekExprWithHandle(handle, route.path, expr.__jsExpr, offset)
    if (position !== undefined) return this._locate(lines, position)
  }

  private _locate(lines: LineCounter, offset: number): SourceLocation {
    const { line, col } = lines.linePos(offset)
    return { filename: this.filename, line, column: col }
  }

  private async _readInitial(): Promise<PrecomputedPatches | undefined> {
    try {
      return await this._read()
    } catch (error) {
      // only a missing file falls back to `initial`
      const cause =
        error instanceof ConfigFileError && error.stage === 'read' ? error.cause : undefined
      if (!isNotFound(cause)) throw error
      if (!this.config.initial) throw new Error(`config file not found: ${this.filename}`)
      await this._writeText(this.dump(structuredClone(this.config.initial)))
      return await this._read()
    }
  }

  private _drain() {
    if (this._draining) return
    this._draining = this._loop()
  }

  private async _loop() {
    // `_draining` is set before the loop can end, and cleared in the same
    // step as the last check, so that a later change starts a new loop
    await Promise.resolve()
    try {
      while (this.dirtyRead || this.dirtyWrite) {
        if (this.dirtyRead) {
          this.dirtyRead = false
          try {
            await this._read()
          } catch (error) {
            // Half-written files are routine while the user is editing, hence
            // only a warning. With the file in an unknown state there is nothing
            // safe to write: unless another read is due, stop here and leave
            // `dirtyWrite` set for the next trigger.
            this._reportWarn(error)
            if (this.dirtyRead) continue
            return
          }
        }
        if (this.dirtyWrite) {
          this.dirtyWrite = false
          try {
            await this._write()
          } catch (error) {
            this._reportError(error)
          }
        }
      }
    } finally {
      this._draining = undefined
    }
  }

  private async _read() {
    let content: string
    try {
      content = await this.ctx.std.fs.file(this.url).text()
    } catch (error) {
      throw new ConfigFileError('read', this.filename, error)
    }
    if (content === this.cache?.content) {
      this._flushApply()
      return
    }

    let data: any
    let syntax: Syntax | undefined
    if (this.type === 'application/yaml') {
      syntax = parseSyntax(content)
      const { document, lines } = syntax
      // unknown tags are only warnings to the parser, but leave the data incomplete
      const errors: YamlDiagnostic[] = [
        ...document.errors,
        ...document.warnings,
        ...unresolvedAliases(document),
      ]
      if (errors.length) {
        const issues = errors.map((error) => ({
          message: error.message,
          location: this._locate(lines, error.pos[0]),
        }))
        throw new ConfigFileError('parse', this.filename, undefined, issues)
      }
      data = document.toJS()
    } else {
      try {
        data = JSON.parse(content)
      } catch (error) {
        if (!(error instanceof SyntaxError)) {
          throw new ConfigFileError('parse', this.filename, error)
        }
        // a truncated input is reported without a position, at its end
        const match = error.message.match(jsonPosition)
        const message = match ? error.message.slice(0, match.index) : error.message
        const location = this._locate(
          parseSyntax(content).lines,
          match ? +match[1] : content.length,
        )
        throw new ConfigFileError('parse', this.filename, undefined, [{ message, location }])
      }
    }
    const snapshot: Snapshot = { content, data, syntax }
    const fail = (issues: ConfigIssue[]) =>
      new ConfigFileError('validate', this.filename, undefined, issues)

    let precomputed: PrecomputedPatches
    try {
      // An empty, `null` or truncated file (routine mid-edit) parses to a non-array
      // value, so every non-array shape is rejected here as one "invalid file" signal.
      if (!Array.isArray(data)) {
        const message = 'config file must be a top-level array'
        const range = (snapshot.syntax ??= parseSyntax(content)).document.contents?.range
        if (!range) throw new ConfigFileError('validate', this.filename, new TypeError(message))
        throw fail([{ message, location: this._locate(snapshot.syntax.lines, range[0]) }])
      }
      const invalid = findInvalidEntries(data)
      if (invalid.length) {
        throw fail(
          invalid.map((path) => ({
            message: 'entry must be an object',
            location: this._at({ outer: false, path }, snapshot),
          })),
        )
      }

      separateMembers(data)

      // step 1: the file on its own
      const fileIssues = validateTree(data)
      if (fileIssues.length) {
        throw fail(
          fileIssues.map(({ message, path }) => ({
            message,
            location: this._at({ outer: false, path }, snapshot),
          })),
        )
      }
      // step 2: the file under the accepted patches
      const patches = this._applied?.patches ?? this.config.patches ?? []
      const patchWarnings: [string, any[]][] = []
      const applied = applyPatches(data, patches, (format, ...args) => {
        patchWarnings.push([format, args])
      })
      const treeIssues = this._checkTree(applied.data, applied.index, 'file', snapshot, patches)
      if (treeIssues.length) throw fail(treeIssues)
      precomputed = { snapshot, patches, result: applied, warnings: patchWarnings }
    } catch (error) {
      this._disposeSnapshot(snapshot)
      throw error
    }

    if (this.cache) {
      const conflicts = reconcileViaWasm(
        this.journal,
        this.cache.data,
        data,
        precomputed.result.index,
      )
      for (const { id, reason } of conflicts) {
        this._reportFormattedError(
          'config conflict in %C: entry %C %s; file wins',
          this.filename,
          id,
          reason,
        )
      }
    }

    this._disposeSnapshot(this.cache)
    this.cache = snapshot
    const applied = this._scheduleApply(undefined, precomputed)
    // the file changed while changes were pending: write the merge
    if (this.journal.size) this.dirtyWrite = true
    return applied ? undefined : precomputed
  }

  private async _readText() {
    return this.ctx.std.fs
      .file(this.url)
      .text()
      .catch((error) => {
        if (isNotFound(error)) return undefined
        throw error
      })
  }

  private async _write() {
    if (!this.cache || !this.journal.size) return
    const current = await this._readText()
    if (current === undefined) {
      this._reportWarn(
        'config file %C is missing, %d pending change(s) kept in memory',
        this.filename,
        this.journal.size,
      )
      return
    }
    if (current !== this.cache.content) {
      // someone else wrote the file: merge first, then come back
      this.dirtyRead = true
      this.dirtyWrite = true
      return
    }

    const batch = (this._writing = this.journal)
    this.journal = new Map()
    const restore = () => {
      for (const [id, record] of this.journal) merge(batch, id, record)
      this.journal = batch
      this._writing = undefined
    }

    // the file before this write, which routing starts from
    const before = this.cache.data
    const base = this._applied?.patches ?? this.config.patches ?? []
    const routed = routeJournalResultViaWasm(batch, before, base, this.warn)
    const data = routed.data
    let patches = routed.patches
    const patched = routed.patched
    // the file data and the patches are accepted together, once the batch has reached both
    const accept = () => {
      this._writing = undefined
      if (!patched) {
        // the written data may let a patch apply that skipped the earlier data
        this._scheduleApply()
        return
      }
      // Patches accepted during the write are newer: route the batch from the
      // same file onto them again. Where the newer patches leave a change to
      // the file that is not written, the batch is written once more.
      const accepted = this._applied?.patches ?? base
      if (accepted !== base) {
        const rerouted = routeJournalResultViaWasm(batch, before, accepted, this.warn)
        patches = rerouted.patches
        if (!deepEqual(rerouted.data, this.cache!.data)) {
          const later = this.journal
          this.journal = new Map(batch)
          for (const [id, record] of later) merge(this.journal, id, record)
          this.dirtyWrite = true
        }
      }
      if (this._scheduleApply(patches)) {
        this._persistPatches(patches)
      } else {
        this._flushApply()
      }
    }

    // nothing for the file itself
    if (deepEqual(data, this.cache.data)) return accept()
    const text = this.dump(data)

    // A rename replaces a read-only file on POSIX, so the permission is checked first.
    try {
      await this.ctx.std.fs.access(this.url, 'write')
    } catch {
      restore()
      this._reportWarn(
        'config file %C is read-only, %d pending change(s) kept in memory',
        this.filename,
        this.journal.size,
      )
      return
    }

    try {
      await this._writeText(text, this.cache.content)
    } catch (error) {
      restore()
      if (error instanceof StaleWriteError) {
        this.dirtyRead = true
        this.dirtyWrite = true
        return
      }
      this._reportWarn(
        'failed to write config file %C, %d pending change(s) kept in memory',
        this.filename,
        this.journal.size,
      )
      throw error
    }
    this._disposeSnapshot(this.cache)
    this.cache = { content: text, data }
    accept()
  }

  /** Persist the patches through the outer declaration, keeping the `RawValue` wrapper of `patches`. */
  private _persistPatches(patches: PatchOptions[]) {
    const fiber = this.ctx.fiber
    const raw = fiber.config
    fiber.update({ ...raw, patches: isRawValue(raw?.patches) ? { __rawValue: patches } : patches })
  }

  /**
   * Write through a temp file and a rename, so that no reader ever sees a
   * truncated file. When `expected` is given, the rename (and every retry of
   * it) only goes ahead while the file still holds that content.
   */
  private async _writeText(text: string, expected?: string) {
    const name = this.ctx.std.fs.file(this.url).name
    const tmp = new URL(`.${encodeURIComponent(name)}.${process.pid}.${this._seq++}.tmp`, this.url)
    try {
      await this.ctx.std.fs.file(tmp).write(text)
      for (let attempt = 0; ; attempt++) {
        if (expected !== undefined && (await this._readText()) !== expected) {
          throw new StaleWriteError()
        }
        try {
          await this.ctx.std.fs.rename(tmp, this.url)
          return
        } catch (error) {
          if (attempt >= RENAME_RETRIES || !isTransientRenameError(error)) throw error
        }
        await sleep(RENAME_BACKOFF * (attempt + 1))
      }
    } catch (error) {
      await this.ctx.std.fs.remove(tmp, { force: true }).catch(() => {})
      throw error
    }
  }

  private dump(data: SpecConfig[]) {
    return this.type === 'application/yaml' ? dumpYaml(data) : JSON.stringify(data, null, 2)
  }
}

export default Include

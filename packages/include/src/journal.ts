import { deepEqual, Dict } from 'cosmokit'
import { isRawValue, SpecConfig } from '@cordisjs/spec'
import { applyJournalViaWasm } from './wasm-bridge.ts'

/** The name of the component by which an entry is a group. */
export const GROUP_NAME = '@cordisjs/group'

/** The members of a group entry, or `undefined` for any other entry. */
export function members(options: SpecConfig): SpecConfig[] | undefined {
  if (options?.name !== GROUP_NAME) return
  const config = options.config
  if (isRawValue(config) && Array.isArray(config.__rawValue)) return config.__rawValue
}

/** One change that has not reached the file yet, keyed by entry id. */
export type JournalRecord = JournalRecord.Remove | JournalRecord.Upsert

export namespace JournalRecord {
  export interface Remove {
    kind: 'remove'
  }

  export interface Upsert {
    kind: 'upsert'
    /** The entry was created at runtime and is not in the file yet. */
    created: boolean
    /** The group to place the entry in (`null` for the root list), or `undefined` when it stays in place. */
    parent: string | null | undefined
    /** The index within `parent`, used on creation and transfer. */
    position: number
    /** The changed keys; a key whose value is `undefined` is deleted. */
    changes: Dict
  }
}

export type Journal = Map<string, JournalRecord>

/** The changed keys of `options` relative to `legacy`, without `id`. */
export function diffOptions(legacy: SpecConfig, options: SpecConfig) {
  const changes: Dict = {}
  for (const key of new Set([...Object.keys(legacy), ...Object.keys(options)])) {
    if (key === 'id') continue
    if (deepEqual(legacy[key], options[key])) continue
    changes[key] = options[key]
  }
  return changes
}

/** Fold a later record into an earlier one for the same entry. */
export function mergeRecords(
  older: JournalRecord | undefined,
  newer: JournalRecord,
): JournalRecord | undefined {
  if (!older) return newer
  if (newer.kind === 'remove') {
    // an entry created and removed before ever being written leaves no trace
    return older.kind === 'upsert' && older.created ? undefined : newer
  }
  if (older.kind === 'remove') {
    return { ...newer, created: false }
  }
  const relocated = newer.parent !== undefined
  return {
    kind: 'upsert',
    created: older.created,
    parent: relocated ? newer.parent : older.parent,
    position: relocated ? newer.position : older.position,
    changes: { ...older.changes, ...newer.changes },
  }
}

export function merge(journal: Journal, id: string, record: JournalRecord) {
  const merged = mergeRecords(journal.get(id), record)
  if (merged) {
    journal.set(id, merged)
  } else {
    journal.delete(id)
  }
}

export interface FlatEntry {
  /** The id of the parent group, or `null` for the root list. */
  parent: string | null
  position: number
  options: SpecConfig
  /** The list that holds the entry. */
  list: SpecConfig[]
}

/** Index every entry, members included, by id. */
export function flatten(
  data: SpecConfig[],
  parent: string | null = null,
  result = new Map<string, FlatEntry>(),
) {
  data.forEach((options, position) => {
    if (options?.id) result.set(options.id, { parent, position, options, list: data })
    const list = members(options)
    if (list) flatten(list, options.id ?? null, result)
  })
  return result
}

/** The index path of an entry in a list, entering group entries only. */
export function findEntry(list: SpecConfig[], id: string): PropertyKey[] | undefined {
  for (const [index, options] of list.entries()) {
    if (options?.id === id) return [index]
    const children = members(options)
    if (!children) continue
    const path = findEntry(children, id)
    if (path) return [index, 'config', ...path]
  }
}

export function applyChanges(
  options: SpecConfig,
  changes: Dict,
  filter?: (key: string) => boolean,
) {
  for (const [key, value] of Object.entries(changes)) {
    if (filter && !filter(key)) continue
    if (value === undefined) {
      delete options[key]
    } else {
      // the journal keeps its own copy, apart from every tree it is applied to
      options[key] = structuredClone(value)
    }
  }
}

/**
 * Overlay a journal onto `data` in place.
 */
export function applyJournal(
  data: SpecConfig[],
  journal: Journal,
  warn: (format: string, ...args: any[]) => void = () => {},
) {
  return applyJournalViaWasm(data, journal, warn)
}

export interface Conflict {
  id: string
  reason: string
}

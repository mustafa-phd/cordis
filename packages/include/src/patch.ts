import { isRawValue, SpecConfig } from '@cordisjs/spec'
import { Journal } from './journal.ts'
import { applyPatchesViaWasm, routeJournalViaWasm } from './wasm-bridge.ts'

export interface PatchOptions {
  /** The id of the target entry. */
  id?: string
  /** Entries appended to the members of the target group, or to the root list without `id`. */
  insert?: SpecConfig[]
  /** The patch is skipped unless the target has this name; it does not override `name`. */
  name?: string
  /** Every other key overrides the key of the target. */
  [key: string]: any
}

export type Warn = (format: string, ...args: any[]) => void

/**
 * Who supplies an entry, or one key of it, in the patched tree: the file, a
 * patch that overrides that key, or the patch the entry is written in.
 */
export type EntryOwner = EntryOwner.File | EntryOwner.Patch | EntryOwner.Embedded

export namespace EntryOwner {
  export interface File {
    type: 'file'
  }

  export interface Patch {
    type: 'patch'
    /** Index into the patch list. */
    index: number
  }

  /** An entry written in `patches[index][key]`. */
  export interface Embedded {
    type: 'embedded'
    /** Index into the patch list. */
    index: number
    key: 'insert' | 'config'
  }
}

const FILE: EntryOwner.File = { type: 'file' }

/** The entries written in `patches[index][key]`. */
export function embeddedList(
  patches: PatchOptions[],
  owner: EntryOwner.Embedded,
): SpecConfig[] | undefined {
  const value = patches[owner.index]?.[owner.key]
  const list = owner.key === 'config' ? (isRawValue(value) ? value.__rawValue : undefined) : value
  return Array.isArray(list) ? list : undefined
}

/** Where every entry and key of a patched tree comes from. */
export class PatchIndex {
  constructor(
    private owners: Map<string, EntryOwner.File | EntryOwner.Embedded>,
    private keys: Map<string, Map<string, number>>,
  ) {}

  /** Owner of the entry as a whole. */
  entry(id: string | null) {
    if (id === null) return FILE
    return this.owners.get(id) ?? FILE
  }

  /** Owner of one key of an entry. */
  key(id: string, key: string): EntryOwner {
    const index = this.keys.get(id)?.get(key)
    return index === undefined ? this.entry(id) : { type: 'patch', index }
  }

  fileOwned(id: string, key: string | null) {
    return (key === null ? this.entry(id) : this.key(id, key)).type === 'file'
  }
}

export interface PatchResult {
  data: SpecConfig[]
  index: PatchIndex
}

/**
 * Overlay `patches` onto a fresh clone of `data`. Entry lists from patches
 * are cloned too, so the tree owns every entry it mounts. The index is built
 * in the same pass, so a patch that does not apply owns nothing.
 */
export function applyPatches(
  data: SpecConfig[],
  patches: PatchOptions[],
  warn: Warn = () => {},
): PatchResult {
  return applyPatchesViaWasm(data, patches, warn)
}

/**
 * Route a journal to its owners: file-owned changes are applied to `data`,
 * patch-owned ones to `patches`. Both are mutated in place, so pass clones.
 * Returns whether any patch changed.
 */
export function routeJournal(
  journal: Journal,
  data: SpecConfig[],
  patches: PatchOptions[],
  warn: Warn,
) {
  return routeJournalViaWasm(journal, data, patches, warn)
}

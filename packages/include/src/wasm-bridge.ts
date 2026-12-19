import { ConfigValueCodec, getConfigCoreWasm, SpecConfig } from '@cordisjs/spec'
import { Conflict, Journal, JournalRecord } from './journal.ts'
import { EntryOwner, PatchIndex, PatchOptions, Warn } from './patch.ts'

interface WasmWarning {
  format: string
  args: string[]
}

function emitWarnings(warnings: WasmWarning[], warn: Warn) {
  for (const w of warnings) {
    warn(w.format, ...w.args)
  }
}

function encodeJournal(journal: Journal, codec: ConfigValueCodec) {
  const entries: [string, unknown][] = []
  for (const [id, record] of journal) {
    if (record.kind === 'remove') {
      entries.push([id, 'Remove'])
    } else {
      const parent =
        record.parent === undefined
          ? 'Unchanged'
          : record.parent === null
            ? 'Root'
            : { Group: record.parent }
      const position =
        Number.isFinite(record.position) && record.position >= 0
          ? Math.floor(record.position)
          : null
      const changes: [string, unknown][] = Object.entries(record.changes).map(([k, v]) => [
        k,
        v === undefined ? 'Delete' : { Set: codec.encode(v) },
      ])
      entries.push([
        id,
        {
          Upsert: {
            created: record.created,
            parent,
            position,
            changes,
          },
        },
      ])
    }
  }
  return { entries }
}

function decodeJournal(
  wire: { entries: [string, any][] },
  codec: ConfigValueCodec,
  target: Journal,
) {
  target.clear()
  for (const [id, rec] of wire.entries) {
    if (rec === 'Remove') {
      target.set(id, { kind: 'remove' })
    } else if (rec && typeof rec === 'object' && 'Upsert' in rec) {
      const u = rec.Upsert
      const parent =
        u.parent === 'Unchanged'
          ? undefined
          : u.parent === 'Root'
            ? null
            : typeof u.parent === 'object' && 'Group' in u.parent
              ? u.parent.Group
              : undefined
      const position = u.position === null || u.position === undefined ? Infinity : u.position
      const changes: Record<string, any> = {}
      for (const [k, v] of u.changes as [string, any][]) {
        changes[k] = v === 'Delete' ? undefined : codec.decode(v.Set)
      }
      const record: JournalRecord.Upsert = {
        kind: 'upsert',
        created: u.created,
        parent,
        position,
        changes,
      }
      target.set(id, record)
    }
  }
}

function encodePatches(patches: PatchOptions[], codec: ConfigValueCodec) {
  return patches.map((patch) => {
    const { id, insert, name, ...rest } = patch
    const overrides: [string, unknown][] = []
    for (const [k, v] of Object.entries(rest)) {
      if (v !== undefined) overrides.push([k, codec.encode(v)])
    }
    return {
      id: id ?? null,
      insert: Array.isArray(insert) ? insert.map((item) => codec.encode(item)) : null,
      name: name ?? null,
      overrides,
    }
  })
}

function decodePatches(wire: any[], codec: ConfigValueCodec): PatchOptions[] {
  return wire.map((p) => {
    const result: PatchOptions = {}
    if (p.id !== null && p.id !== undefined) result.id = p.id
    if (p.insert !== null && p.insert !== undefined) {
      result.insert = (p.insert as any[]).map((item) => codec.decode(item))
    }
    if (p.name !== null && p.name !== undefined) result.name = p.name
    for (const [k, v] of p.overrides as [string, any][]) {
      result[k] = codec.decode(v)
    }
    return result
  })
}

function encodePatchIndex(index: PatchIndex) {
  const ownersObj: Record<string, unknown> = {}
  const ownersMap = (index as any).owners as Map<string, EntryOwner.File | EntryOwner.Embedded>
  for (const [id, owner] of ownersMap) {
    if (owner.type === 'file') {
      ownersObj[id] = 'File'
    } else {
      ownersObj[id] = {
        Embedded: {
          index: owner.index,
          key: owner.key === 'insert' ? 'Insert' : 'Config',
        },
      }
    }
  }
  const keysObj: Record<string, Record<string, number>> = {}
  const keysMap = (index as any).keys as Map<string, Map<string, number>>
  for (const [id, inner] of keysMap) {
    const innerObj: Record<string, number> = {}
    for (const [k, idx] of inner) innerObj[k] = idx
    keysObj[id] = innerObj
  }
  return { owners: ownersObj, keys: keysObj }
}

function decodePatchIndex(wire: {
  owners: Record<string, any>
  keys: Record<string, Record<string, number>>
}) {
  const owners = new Map<string, EntryOwner.File | EntryOwner.Embedded>()
  for (const [id, owner] of Object.entries(wire.owners ?? {})) {
    if (owner === 'File') {
      owners.set(id, { type: 'file' })
    } else if (owner && typeof owner === 'object' && 'Embedded' in owner) {
      owners.set(id, {
        type: 'embedded',
        index: owner.Embedded.index,
        key: owner.Embedded.key === 'Insert' ? 'insert' : 'config',
      })
    }
  }
  const keys = new Map<string, Map<string, number>>()
  for (const [id, inner] of Object.entries(wire.keys ?? {})) {
    const map = new Map<string, number>()
    for (const [k, idx] of Object.entries(inner)) {
      map.set(k, idx)
    }
    keys.set(id, map)
  }
  return new PatchIndex(owners, keys)
}

export function applyJournalViaWasm(
  data: SpecConfig[],
  journal: Journal,
  warn: Warn,
): SpecConfig[] | undefined {
  const wasm = getConfigCoreWasm()
  if (!wasm) return undefined
  const codec = new ConfigValueCodec()
  const res = wasm.apply_journal_wasm({
    data: data.map((item) => codec.encode(item)),
    journal: encodeJournal(journal, codec),
    patch_index: null,
    file_owned_only: false,
  }) as { data: any[]; warnings: WasmWarning[] }
  emitWarnings(res.warnings, warn)
  const decoded = res.data.map((item) => codec.decode(item)) as SpecConfig[]
  data.splice(0, data.length, ...decoded)
  return data
}

export function reconcileViaWasm(
  journal: Journal,
  baseData: SpecConfig[],
  theirsData: SpecConfig[],
  index: PatchIndex,
): Conflict[] | undefined {
  const wasm = getConfigCoreWasm()
  if (!wasm) return undefined
  const codec = new ConfigValueCodec()
  const res = wasm.reconcile_journal_wasm({
    journal: encodeJournal(journal, codec),
    base: baseData.map((item) => codec.encode(item)),
    theirs: theirsData.map((item) => codec.encode(item)),
    patch_index: encodePatchIndex(index),
  }) as { journal: { entries: [string, any][] }; conflicts: Conflict[] }
  decodeJournal(res.journal, codec, journal)
  return res.conflicts
}

export function applyPatchesViaWasm(
  data: SpecConfig[],
  patches: PatchOptions[],
  warn: Warn,
): { data: SpecConfig[]; index: PatchIndex } | undefined {
  const wasm = getConfigCoreWasm()
  if (!wasm) return undefined
  const codec = new ConfigValueCodec()
  const res = wasm.apply_patches_wasm({
    data: data.map((item) => codec.encode(item)),
    patches: encodePatches(patches, codec),
  }) as { data: any[]; index: any; warnings: WasmWarning[] }
  emitWarnings(res.warnings, warn)
  return {
    data: res.data.map((item) => codec.decode(item)) as SpecConfig[],
    index: decodePatchIndex(res.index),
  }
}

export function routeJournalViaWasm(
  journal: Journal,
  data: SpecConfig[],
  patches: PatchOptions[],
  warn: Warn,
): boolean | undefined {
  const wasm = getConfigCoreWasm()
  if (!wasm) return undefined
  const codec = new ConfigValueCodec()
  const res = wasm.route_journal_wasm({
    journal: encodeJournal(journal, codec),
    data: data.map((item) => codec.encode(item)),
    patches: encodePatches(patches, codec),
  }) as { data: any[]; patches: any[]; patched: boolean; warnings: WasmWarning[] }
  emitWarnings(res.warnings, warn)
  const decodedData = res.data.map((item) => codec.decode(item)) as SpecConfig[]
  const decodedPatches = decodePatches(res.patches, codec)
  data.splice(0, data.length, ...decodedData)
  patches.splice(0, patches.length, ...decodedPatches)
  return res.patched
}

export function encodePathSegments(path: PropertyKey[]) {
  return path.map((seg) => (typeof seg === 'number' ? { Index: seg } : { Key: String(seg) }))
}

export function seekExprViaWasm(
  content: string,
  path: PropertyKey[],
  expr: string,
  offset: number,
): { handled: true; value: number | undefined } | { handled: false } {
  const wasm = getConfigCoreWasm()
  if (!wasm) return { handled: false }
  const pos = wasm.seek_expr_wasm({
    content,
    path: encodePathSegments(path),
    expr,
    offset,
  }) as number | null | undefined
  return { handled: true, value: pos === null || pos === undefined ? undefined : pos }
}

export function dumpYamlViaWasm(data: unknown): string | undefined {
  const wasm = getConfigCoreWasm()
  if (!wasm) return undefined
  const codec = new ConfigValueCodec()
  return wasm.dump_yaml_wasm(codec.encode(data))
}

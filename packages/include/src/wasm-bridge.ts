import {
  ParsedYamlHandle,
  PostcardConfigCodec,
  PostcardReader,
  PostcardWriter,
  requireConfigCoreWasm,
  SpecConfig,
} from '@cordisjs/spec'
import { Conflict, Journal, JournalRecord } from './journal.ts'
import { EntryOwner, PatchIndex, PatchOptions, Warn } from './patch.ts'

interface WasmWarning {
  format: string
  args: string[]
}

function readWarnings(reader: PostcardReader): WasmWarning[] {
  const len = reader.readU32()
  const warnings: WasmWarning[] = new Array(len)
  for (let i = 0; i < len; i++) {
    const format = reader.readString()
    const argsLen = reader.readU32()
    const args: string[] = new Array(argsLen)
    for (let j = 0; j < argsLen; j++) {
      args[j] = reader.readString()
    }
    warnings[i] = { format, args }
  }
  return warnings
}

function emitWarnings(warnings: WasmWarning[], warn: Warn) {
  for (const w of warnings) {
    warn(w.format, ...w.args)
  }
}

export function writeJournal(writer: PostcardWriter, journal: Journal, codec: PostcardConfigCodec) {
  writer.writeU32(journal.size)
  for (const [id, record] of journal) {
    writer.writeString(id)
    if (record.kind === 'remove') {
      writer.writeByte(0) // JournalRecord::Remove
    } else {
      writer.writeByte(1) // JournalRecord::Upsert
      writer.writeBool(record.created)
      if (record.parent === undefined) {
        writer.writeByte(0) // ParentTarget::Unchanged
      } else if (record.parent === null) {
        writer.writeByte(1) // ParentTarget::Root
      } else {
        writer.writeByte(2) // ParentTarget::Group(String)
        writer.writeString(record.parent)
      }
      if (Number.isFinite(record.position) && record.position >= 0) {
        writer.writeByte(1)
        writer.writeU32(Math.floor(record.position))
      } else {
        writer.writeByte(0)
      }
      const changeKeys = Object.keys(record.changes)
      writer.writeU32(changeKeys.length)
      for (let i = 0; i < changeKeys.length; i++) {
        const k = changeKeys[i]
        const v = record.changes[k]
        writer.writeString(k)
        if (v === undefined) {
          writer.writeByte(0) // ChangeValue::Delete
        } else {
          writer.writeByte(1) // ChangeValue::Set(ConfigValue)
          codec.writeValue(writer, v)
        }
      }
    }
  }
}

export function readJournal(
  reader: PostcardReader,
  codec: PostcardConfigCodec,
  target: Journal,
): Journal {
  target.clear()
  const len = reader.readU32()
  for (let i = 0; i < len; i++) {
    const id = reader.readString()
    const tag = reader.readU32()
    if (tag === 0) {
      target.set(id, { kind: 'remove' })
    } else if (tag === 1) {
      const created = reader.readBool()
      const parentTag = reader.readU32()
      let parent: string | null | undefined
      if (parentTag === 0) {
        parent = undefined
      } else if (parentTag === 1) {
        parent = null
      } else if (parentTag === 2) {
        parent = reader.readString()
      } else {
        throw new RangeError(`Unknown ParentTarget variant tag: ${parentTag}`)
      }
      const posOpt = reader.readOption(() => reader.readU32())
      const position = posOpt === undefined ? Infinity : posOpt
      const changesLen = reader.readU32()
      const changes: Record<string, any> = {}
      for (let j = 0; j < changesLen; j++) {
        const k = reader.readString()
        const changeTag = reader.readU32()
        if (changeTag === 0) {
          changes[k] = undefined
        } else if (changeTag === 1) {
          changes[k] = codec.readValue(reader)
        } else {
          throw new RangeError(`Unknown ChangeValue variant tag: ${changeTag}`)
        }
      }
      const record: JournalRecord.Upsert = {
        kind: 'upsert',
        created,
        parent,
        position,
        changes,
      }
      target.set(id, record)
    } else {
      throw new RangeError(`Unknown JournalRecord variant tag: ${tag}`)
    }
  }
  return target
}

export function writePatches(
  writer: PostcardWriter,
  patches: readonly PatchOptions[],
  codec: PostcardConfigCodec,
) {
  writer.writeU32(patches.length)
  for (let i = 0; i < patches.length; i++) {
    const patch = patches[i]
    writer.writeOption(patch.id, (id) => writer.writeString(id))
    writer.writeOption(Array.isArray(patch.insert) ? patch.insert : undefined, (insert) => {
      writer.writeU32(insert.length)
      for (let j = 0; j < insert.length; j++) {
        codec.writeValue(writer, insert[j])
      }
    })
    writer.writeOption(patch.name, (name) => writer.writeString(name))

    const keys = Object.keys(patch)
    let overrideCount = 0
    for (let j = 0; j < keys.length; j++) {
      const k = keys[j]
      if (k !== 'id' && k !== 'insert' && k !== 'name' && patch[k] !== undefined) {
        overrideCount++
      }
    }
    writer.writeU32(overrideCount)
    for (let j = 0; j < keys.length; j++) {
      const k = keys[j]
      if (k !== 'id' && k !== 'insert' && k !== 'name' && patch[k] !== undefined) {
        writer.writeString(k)
        codec.writeValue(writer, patch[k])
      }
    }
  }
}

export function readPatches(reader: PostcardReader, codec: PostcardConfigCodec): PatchOptions[] {
  const len = reader.readU32()
  const patches: PatchOptions[] = new Array(len)
  for (let i = 0; i < len; i++) {
    const result: PatchOptions = {}
    const id = reader.readOption(() => reader.readString())
    if (id !== undefined) result.id = id
    const insert = reader.readOption(() => {
      const n = reader.readU32()
      const items = new Array(n)
      for (let j = 0; j < n; j++) items[j] = codec.readValue(reader)
      return items
    })
    if (insert !== undefined) result.insert = insert
    const name = reader.readOption(() => reader.readString())
    if (name !== undefined) result.name = name
    const overrideCount = reader.readU32()
    for (let j = 0; j < overrideCount; j++) {
      const k = reader.readString()
      result[k] = codec.readValue(reader)
    }
    patches[i] = result
  }
  return patches
}

export function writePatchIndex(writer: PostcardWriter, index: PatchIndex) {
  const ownersMap = (index as any).owners as Map<string, EntryOwner>
  writer.writeU32(ownersMap.size)
  for (const [id, owner] of ownersMap) {
    writer.writeString(id)
    if (owner.type === 'file') {
      writer.writeByte(0) // EntryOwner::File
    } else if (owner.type === 'patch') {
      writer.writeByte(1) // EntryOwner::Patch { index }
      writer.writeU32(owner.index)
    } else {
      writer.writeByte(2) // EntryOwner::Embedded { index, key }
      writer.writeU32(owner.index)
      writer.writeByte(owner.key === 'insert' ? 0 : 1)
    }
  }

  const keysMap = (index as any).keys as Map<string, Map<string, number>>
  writer.writeU32(keysMap.size)
  for (const [id, inner] of keysMap) {
    writer.writeString(id)
    writer.writeU32(inner.size)
    for (const [k, idx] of inner) {
      writer.writeString(k)
      writer.writeU32(idx)
    }
  }
}

export function readPatchIndex(reader: PostcardReader): PatchIndex {
  const owners = new Map<string, EntryOwner.File | EntryOwner.Embedded>()
  const ownersLen = reader.readU32()
  for (let i = 0; i < ownersLen; i++) {
    const id = reader.readString()
    const tag = reader.readU32()
    if (tag === 0) {
      owners.set(id, { type: 'file' })
    } else if (tag === 1) {
      reader.readU32() // EntryOwner::Patch (not stored in owners map in JS)
    } else if (tag === 2) {
      const index = reader.readU32()
      const keyTag = reader.readU32()
      owners.set(id, {
        type: 'embedded',
        index,
        key: keyTag === 0 ? 'insert' : 'config',
      })
    } else {
      throw new RangeError(`Unknown EntryOwner variant tag: ${tag}`)
    }
  }

  const keys = new Map<string, Map<string, number>>()
  const keysLen = reader.readU32()
  for (let i = 0; i < keysLen; i++) {
    const id = reader.readString()
    const innerLen = reader.readU32()
    const map = new Map<string, number>()
    for (let j = 0; j < innerLen; j++) {
      map.set(reader.readString(), reader.readU32())
    }
    keys.set(id, map)
  }
  return new PatchIndex(owners, keys)
}

export function writePathSegments(writer: PostcardWriter, path: readonly PropertyKey[]) {
  writer.writeU32(path.length)
  for (let i = 0; i < path.length; i++) {
    const seg = path[i]
    if (typeof seg === 'number') {
      writer.writeByte(1) // PathSegment::Index(usize)
      writer.writeU32(seg)
    } else {
      writer.writeByte(0) // PathSegment::Key(String)
      writer.writeString(String(seg))
    }
  }
}

function writeConfigArray(
  writer: PostcardWriter,
  items: readonly unknown[],
  codec: PostcardConfigCodec,
) {
  writer.writeU32(items.length)
  for (let i = 0; i < items.length; i++) {
    codec.writeValue(writer, items[i])
  }
}

function readConfigArray(reader: PostcardReader, codec: PostcardConfigCodec): SpecConfig[] {
  const len = reader.readU32()
  const items: SpecConfig[] = new Array(len)
  for (let i = 0; i < len; i++) {
    items[i] = codec.readValue(reader)
  }
  return items
}

export function applyJournalViaWasm(
  data: SpecConfig[],
  journal: Journal,
  warn: Warn,
): SpecConfig[] {
  if (journal.size === 0) return data
  const wasm = requireConfigCoreWasm()
  const codec = new PostcardConfigCodec()
  const writer = new PostcardWriter()

  writeConfigArray(writer, data, codec)
  writeJournal(writer, journal, codec)
  writer.writeByte(0) // patch_index: None
  writer.writeBool(false) // file_owned_only: false

  const reader = new PostcardReader(wasm.apply_journal_bytes(writer.finish()))
  const decoded = readConfigArray(reader, codec)
  const warnings = readWarnings(reader)
  emitWarnings(warnings, warn)
  data.splice(0, data.length, ...decoded)
  return data
}

export function reconcileViaWasm(
  journal: Journal,
  baseData: SpecConfig[],
  theirsData: SpecConfig[],
  index: PatchIndex,
): Conflict[] {
  const wasm = requireConfigCoreWasm()
  const codec = new PostcardConfigCodec()
  const writer = new PostcardWriter()

  writeJournal(writer, journal, codec)
  writeConfigArray(writer, baseData, codec)
  writeConfigArray(writer, theirsData, codec)
  writePatchIndex(writer, index)

  const reader = new PostcardReader(wasm.reconcile_journal_bytes(writer.finish()))
  readJournal(reader, codec, journal)
  const conflictsLen = reader.readU32()
  const conflicts: Conflict[] = new Array(conflictsLen)
  for (let i = 0; i < conflictsLen; i++) {
    conflicts[i] = {
      id: reader.readString(),
      reason: reader.readString(),
    }
  }
  return conflicts
}

export function applyPatchesViaWasm(
  data: SpecConfig[],
  patches: PatchOptions[],
  warn: Warn,
): { data: SpecConfig[]; index: PatchIndex } {
  if (patches.length === 0) {
    return {
      data: structuredClone(data),
      index: new PatchIndex(new Map(), new Map()),
    }
  }
  const wasm = requireConfigCoreWasm()
  const codec = new PostcardConfigCodec()
  const writer = new PostcardWriter()

  writeConfigArray(writer, data, codec)
  writePatches(writer, patches, codec)

  const reader = new PostcardReader(wasm.apply_patches_bytes(writer.finish()))
  const decodedData = readConfigArray(reader, codec)
  const index = readPatchIndex(reader)
  const warnings = readWarnings(reader)
  emitWarnings(warnings, warn)
  return { data: decodedData, index }
}

export interface RouteJournalResult {
  data: SpecConfig[]
  patches: PatchOptions[]
  patched: boolean
}

export function routeJournalResultViaWasm(
  journal: Journal,
  data: readonly SpecConfig[],
  patches: readonly PatchOptions[],
  warn: Warn,
): RouteJournalResult {
  const wasm = requireConfigCoreWasm()
  const codec = new PostcardConfigCodec()
  const writer = new PostcardWriter()

  writeJournal(writer, journal, codec)
  writeConfigArray(writer, data, codec)
  writePatches(writer, patches, codec)

  const reader = new PostcardReader(wasm.route_journal_bytes(writer.finish()))
  const decodedData = readConfigArray(reader, codec)
  const decodedPatches = readPatches(reader, codec)
  const patched = reader.readBool()
  const warnings = readWarnings(reader)
  emitWarnings(warnings, warn)
  return { data: decodedData, patches: decodedPatches, patched }
}

export function routeJournalViaWasm(
  journal: Journal,
  data: SpecConfig[],
  patches: PatchOptions[],
  warn: Warn,
): boolean {
  const result = routeJournalResultViaWasm(journal, data, patches, warn)
  data.splice(0, data.length, ...result.data)
  patches.splice(0, patches.length, ...result.patches)
  return result.patched
}

export function seekViaWasm(
  content: string,
  path: readonly PropertyKey[],
): [number, number] | undefined {
  const wasm = requireConfigCoreWasm()
  const writer = new PostcardWriter()
  writer.writeString(content)
  writePathSegments(writer, path)

  const reader = new PostcardReader(wasm.seek_bytes(writer.finish()))
  return reader.readOption(() => [reader.readU32(), reader.readU32()] as [number, number])
}

export function seekExprViaWasm(
  content: string,
  path: readonly PropertyKey[],
  expr: string,
  offset: number,
): number | undefined {
  const wasm = requireConfigCoreWasm()
  const writer = new PostcardWriter()
  writer.writeString(content)
  writePathSegments(writer, path)
  writer.writeString(expr)
  writer.writeU32(offset)

  const reader = new PostcardReader(wasm.seek_expr_bytes(writer.finish()))
  return reader.readOption(() => reader.readU32())
}

export type WasmYamlNode =
  | {
      kind: 'scalar'
      value: any
      rawText: string
      style: number
      anchor?: string
      range: [number, number]
    }
  | {
      kind: 'seq'
      items: WasmYamlNode[]
      raw: boolean
      anchor?: string
      range: [number, number]
    }
  | {
      kind: 'map'
      entries: [WasmYamlNode, WasmYamlNode][]
      raw: boolean
      anchor?: string
      range: [number, number]
    }
  | {
      kind: 'alias'
      name: string
      range: [number, number]
    }

export interface WasmYamlError {
  message: string
  range: [number, number]
}

export interface WasmParsedDocument {
  root?: WasmYamlNode
  value: any
  lineStarts: number[]
  errors: WasmYamlError[]
}

function readYamlNode(reader: PostcardReader, codec: PostcardConfigCodec): WasmYamlNode {
  const tag = reader.readU32()
  if (tag === 0) {
    const value = codec.readValue(reader)
    const rawText = reader.readString()
    const style = reader.readU32()
    const anchor = reader.readOption(() => reader.readString())
    const range: [number, number] = [reader.readU32(), reader.readU32()]
    return { kind: 'scalar', value, rawText, style, anchor, range }
  }
  if (tag === 1) {
    const len = reader.readU32()
    const items: WasmYamlNode[] = new Array(len)
    for (let i = 0; i < len; i++) {
      items[i] = readYamlNode(reader, codec)
    }
    const raw = reader.readBool()
    const anchor = reader.readOption(() => reader.readString())
    const range: [number, number] = [reader.readU32(), reader.readU32()]
    return { kind: 'seq', items, raw, anchor, range }
  }
  if (tag === 2) {
    const len = reader.readU32()
    const entries: [WasmYamlNode, WasmYamlNode][] = new Array(len)
    for (let i = 0; i < len; i++) {
      entries[i] = [readYamlNode(reader, codec), readYamlNode(reader, codec)]
    }
    const raw = reader.readBool()
    const anchor = reader.readOption(() => reader.readString())
    const range: [number, number] = [reader.readU32(), reader.readU32()]
    return { kind: 'map', entries, raw, anchor, range }
  }
  if (tag === 3) {
    const name = reader.readString()
    const range: [number, number] = [reader.readU32(), reader.readU32()]
    return { kind: 'alias', name, range }
  }
  throw new RangeError(`Unknown YamlNode variant tag: ${tag}`)
}

export function parseYamlViaWasm(content: string): WasmParsedDocument {
  const wasm = requireConfigCoreWasm()
  const codec = new PostcardConfigCodec()
  const writer = new PostcardWriter()
  writer.writeString(content)

  const reader = new PostcardReader(wasm.parse_yaml_bytes(writer.finish()))
  const root = reader.readOption(() => readYamlNode(reader, codec))
  const value = codec.readValue(reader)
  const lineStartsLen = reader.readU32()
  const lineStarts: number[] = new Array(lineStartsLen)
  for (let i = 0; i < lineStartsLen; i++) {
    lineStarts[i] = reader.readU32()
  }
  const errorsLen = reader.readU32()
  const errors: WasmYamlError[] = new Array(errorsLen)
  for (let i = 0; i < errorsLen; i++) {
    errors[i] = {
      message: reader.readString(),
      range: [reader.readU32(), reader.readU32()],
    }
  }
  return { root, value, lineStarts, errors }
}

export function dumpYamlViaWasm(data: unknown): string {
  const wasm = requireConfigCoreWasm()
  const codec = new PostcardConfigCodec()
  const writer = new PostcardWriter()
  codec.writeValue(writer, data)

  const reader = new PostcardReader(wasm.dump_yaml_bytes(writer.finish()))
  return reader.readString()
}

const yamlHandleRegistry =
  typeof FinalizationRegistry !== 'undefined'
    ? new FinalizationRegistry<ParsedYamlHandle>((handle) => {
        try {
          handle.free()
        } catch {}
      })
    : undefined

export function createParsedYamlHandle(content: string, owner?: object): ParsedYamlHandle {
  const wasm = requireConfigCoreWasm()
  const handle = new wasm.ParsedYamlHandle(content)
  if (owner && yamlHandleRegistry) {
    yamlHandleRegistry.register(owner, handle, owner)
  }
  return handle
}

export function disposeParsedYamlHandle(
  owner: object | undefined,
  handle: ParsedYamlHandle | undefined,
): void {
  if (!handle) return
  if (owner && yamlHandleRegistry) {
    yamlHandleRegistry.unregister(owner)
  }
  try {
    handle.free()
  } catch {}
}

export function seekWithHandle(
  handle: ParsedYamlHandle,
  path: readonly PropertyKey[],
): [number, number] | undefined {
  const writer = new PostcardWriter()
  writePathSegments(writer, path)
  const reader = new PostcardReader(handle.seek_bytes(writer.finish()))
  return reader.readOption(() => [reader.readU32(), reader.readU32()] as [number, number])
}

export function seekExprWithHandle(
  handle: ParsedYamlHandle,
  path: readonly PropertyKey[],
  expr: string,
  offset: number,
): number | undefined {
  const writer = new PostcardWriter()
  writePathSegments(writer, path)
  writer.writeString(expr)
  writer.writeU32(offset)
  const reader = new PostcardReader(handle.seek_expr_bytes(writer.finish()))
  return reader.readOption(() => reader.readU32())
}

export function seekExprBatchWithHandle(
  handle: ParsedYamlHandle,
  requests: readonly { path: readonly PropertyKey[]; expr: string; offset: number }[],
): (number | undefined)[] {
  const writer = new PostcardWriter()
  writer.writeU32(requests.length)
  for (let i = 0; i < requests.length; i++) {
    const req = requests[i]
    writePathSegments(writer, req.path)
    writer.writeString(req.expr)
    writer.writeU32(req.offset)
  }
  const reader = new PostcardReader(handle.seek_expr_batch_bytes(writer.finish()))
  const len = reader.readU32()
  const results: (number | undefined)[] = new Array(len)
  for (let i = 0; i < len; i++) {
    results[i] = reader.readOption(() => reader.readU32())
  }
  return results
}

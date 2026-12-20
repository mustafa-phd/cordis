import { ParsedYamlHandle } from '@cordisjs/spec'
import {
  dumpYamlViaWasm,
  parseYamlViaWasm,
  seekExprViaWasm,
  seekExprWithHandle,
  seekViaWasm,
  seekWithHandle,
  WasmParsedDocument,
  WasmYamlNode,
} from './wasm-bridge.ts'

export type Range = [number, number, number]

export interface YamlDiagnostic {
  message: string
  pos: [number, number]
}

export class LineCounter {
  readonly lineStarts: readonly number[]

  constructor(lineStarts: readonly number[]) {
    this.lineStarts = lineStarts
  }

  linePos(offset: number): { line: number; col: number } {
    const starts = this.lineStarts
    if (starts.length === 0) return { line: 1, col: offset + 1 }
    let lo = 0
    let hi = starts.length - 1
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1
      if (starts[mid] <= offset) {
        lo = mid + 1
      } else {
        hi = mid - 1
      }
    }
    const idx = Math.max(0, hi)
    return { line: idx + 1, col: offset - starts[idx] + 1 }
  }
}

function keyString(node: WasmYamlNode): string {
  if (node.kind === 'scalar') {
    const v = node.value
    if (v === null || v === undefined) return 'null'
    if (typeof v === 'object') return node.rawText
    return String(v)
  }
  return ''
}

function materializeNode(node: WasmYamlNode, anchors: Map<string, any>): any {
  switch (node.kind) {
    case 'scalar': {
      const val = node.value
      if (node.anchor) anchors.set(node.anchor, val)
      return val
    }
    case 'seq': {
      if (node.raw) {
        const wrapper: { __rawValue: any } = { __rawValue: undefined }
        if (node.anchor) anchors.set(node.anchor, wrapper)
        wrapper.__rawValue = node.items.map((item) => materializeNode(item, anchors))
        return wrapper
      }
      const arr: any[] = []
      if (node.anchor) anchors.set(node.anchor, arr)
      for (let i = 0; i < node.items.length; i++) {
        arr.push(materializeNode(node.items[i], anchors))
      }
      return arr
    }
    case 'map': {
      if (node.raw) {
        const wrapper: { __rawValue: any } = { __rawValue: undefined }
        if (node.anchor) anchors.set(node.anchor, wrapper)
        const obj: Record<string, any> = {}
        for (let i = 0; i < node.entries.length; i++) {
          const [kNode, vNode] = node.entries[i]
          obj[keyString(kNode)] = materializeNode(vNode, anchors)
        }
        wrapper.__rawValue = obj
        return wrapper
      }
      const obj: Record<string, any> = {}
      if (node.anchor) anchors.set(node.anchor, obj)
      for (let i = 0; i < node.entries.length; i++) {
        const [kNode, vNode] = node.entries[i]
        obj[keyString(kNode)] = materializeNode(vNode, anchors)
      }
      return obj
    }
    case 'alias':
      return anchors.get(node.name)
  }
}

export interface SyntaxDocument {
  readonly content: string
  readonly contents?: { range: Range }
  readonly errors: YamlDiagnostic[]
  readonly warnings: YamlDiagnostic[]
  toJS(): any
}

export function dumpYaml(data: unknown) {
  return dumpYamlViaWasm(data)
}

/** JSON is parsed as YAML too, for node ranges and line positions. */
export interface Syntax {
  document: SyntaxDocument
  lines: LineCounter
}

function buildDocument(content: string, parsed: WasmParsedDocument): SyntaxDocument {
  const contents = parsed.root
    ? { range: [parsed.root.range[0], parsed.root.range[1], parsed.root.range[1]] as Range }
    : undefined
  const errors: YamlDiagnostic[] = parsed.errors.map((err) => {
    let pos = err.range
    const prefix = 'Unresolved tag: '
    if (err.message.startsWith(prefix)) {
      const tag = err.message.slice(prefix.length)
      if (tag.length > 0) {
        const tagStart = content.lastIndexOf(tag, err.range[0])
        if (tagStart >= 0) {
          pos = [tagStart, tagStart + tag.length]
        }
      }
    }
    return {
      message: err.message,
      pos,
    }
  })
  return {
    content,
    contents,
    errors,
    warnings: [],
    toJS() {
      if (!parsed.root) return parsed.value
      return materializeNode(parsed.root, new Map())
    },
  }
}

export function parseSyntax(content: string): Syntax {
  const parsed = parseYamlViaWasm(content)
  return {
    document: buildDocument(content, parsed),
    lines: new LineCounter(parsed.lineStarts),
  }
}

/**
 * Rust `parse_yaml_bytes` already validates unresolved and forward aliases and
 * reports them in `document.errors`.
 */
export function unresolvedAliases(_document: SyntaxDocument): YamlDiagnostic[] {
  return []
}

export function seek(
  document: SyntaxDocument,
  path: PropertyKey[],
  handle?: ParsedYamlHandle,
): Range | null | undefined {
  const range = handle ? seekWithHandle(handle, path) : seekViaWasm(document.content, path)
  return range ? [range[0], range[1], range[1]] : undefined
}

/** The position of the `offset`-th character of the expression `expr` written at `path`. */
export function seekExpr(
  content: string,
  _document: SyntaxDocument,
  path: PropertyKey[],
  expr: string,
  offset: number,
  handle?: ParsedYamlHandle,
) {
  if (handle) {
    return seekExprWithHandle(handle, path, expr, offset)
  }
  return seekExprViaWasm(content, path, expr, offset)
}

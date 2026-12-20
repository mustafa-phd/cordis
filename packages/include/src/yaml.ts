import {
  Alias,
  CollectionTag,
  Document,
  isAlias,
  isMap,
  isNode,
  isScalar,
  isSeq,
  LineCounter,
  parseDocument,
  Range,
  Scalar,
  ScalarTag,
  Schema,
  SchemaOptions,
  visit,
  YAMLMap,
  YAMLParseError,
  YAMLSeq,
} from 'yaml'
import { stringifyString } from 'yaml/util'
import { isJsExpr, isRawValue, ParsedYamlHandle } from '@cordisjs/spec'
import {
  dumpYamlViaWasm,
  seekExprViaWasm,
  seekExprWithHandle,
  seekWithHandle,
} from './wasm-bridge.ts'

const RAW = 'tag:yaml.org,2002:raw'

const JsExpr: ScalarTag = {
  tag: 'tag:yaml.org,2002:js',
  identify: isJsExpr,
  resolve: (source) => ({ __jsExpr: source }),
  // quoted like any other string
  stringify: (item, ctx, onComment, onChompKeep) => {
    const scalar = new Scalar((item.value as any).__jsExpr)
    return stringifyString(Object.assign(scalar, { type: item.type }), ctx, onComment, onChompKeep)
  },
}

// an alias of an anchored node resolves to what `onCreate` receives, so it receives the wrapper
function createRawCollectionTag(
  collection: CollectionTag['collection'],
  Base: typeof YAMLSeq | typeof YAMLMap,
  identify: (value: unknown) => boolean,
): CollectionTag {
  class RawCollection extends (Base as typeof YAMLSeq) {
    toJSON(_?: unknown, ctx?: any): any {
      const result: any = {}
      ctx?.onCreate?.(result)
      result.__rawValue = super.toJSON(_, ctx)
      return result
    }
  }

  return {
    tag: RAW,
    collection,
    default: false,
    nodeClass: RawCollection,
    identify,
    createNode: (schema: Schema, value: any, ctx: any) => {
      const node = Base.from(schema, value.__rawValue, ctx)
      return Object.assign(new RawCollection(schema), node, { tag: RAW })
    },
    resolve: (node: any) => Object.assign(new RawCollection(), node),
  }
}

const RawSeqTag = createRawCollectionTag(
  'seq',
  YAMLSeq,
  (value) => isRawValue(value) && Array.isArray(value.__rawValue),
)

const RawMapTag = createRawCollectionTag(
  'map',
  YAMLMap,
  (value) =>
    isRawValue(value) &&
    !!value.__rawValue &&
    typeof value.__rawValue === 'object' &&
    !Array.isArray(value.__rawValue),
)

const RawScalarTag: ScalarTag = {
  tag: RAW,
  identify: (value) =>
    isRawValue(value) && (value.__rawValue === null || typeof value.__rawValue !== 'object'),
  resolve: (source) => ({ __rawValue: source }),
  // the tags share a name, so a node carries the unwrapped value and is stringified by its type
  createNode: (_, value: any) => Object.assign(new Scalar(value.__rawValue), { tag: RAW }),
}

export const yamlOptions: SchemaOptions = {
  schema: 'core',
  customTags: [JsExpr, RawSeqTag, RawMapTag, RawScalarTag],
}

export function dumpYaml(data: unknown) {
  return dumpYamlViaWasm(data)
}

/** JSON is parsed as YAML too, for node ranges and line positions. */
export interface Syntax {
  document: Document
  lines: LineCounter
}

export function parseSyntax(content: string): Syntax {
  const lines = new LineCounter()
  const document = parseDocument(content, {
    ...yamlOptions,
    prettyErrors: false,
    lineCounter: lines,
  })
  return { document, lines }
}

/**
 * The parser accepts an alias without a preceding anchor, which only fails in
 * `toJS()` with an unlocated `ReferenceError`. Nodes are visited in document
 * order, so an anchor is known exactly when it precedes the alias.
 */
export function unresolvedAliases(document: Document) {
  const anchors = new Set<string>()
  const unresolved: Alias[] = []
  visit(document, (_, node) => {
    if (isAlias(node)) {
      if (!anchors.has(node.source)) unresolved.push(node)
    } else if (isNode(node) && node.anchor) {
      anchors.add(node.anchor)
    }
  })
  // every anchor is known once the scan ends
  return unresolved.map((node) => {
    const [start, end] = node.range!
    const message = anchors.has(node.source)
      ? `Alias *${node.source} must follow its anchor`
      : `Unresolved alias: *${node.source}`
    return new YAMLParseError([start, end], 'BAD_ALIAS', message)
  })
}

function keyOf(pair: { key: unknown }) {
  return String(isScalar(pair.key) ? pair.key.value : pair.key)
}

/**
 * Walk `path` from the root of `document`. A mapping that holds only
 * `__rawValue` (a `RawValue` written in JSON) is entered transparently, so
 * that a path addresses the same value in YAML and JSON.
 */
function walk(document: Document, path: PropertyKey[]) {
  let node: unknown = document.contents
  let anchor = isNode(node) ? node.range : undefined
  let complete = true
  for (const key of path) {
    if (isAlias(node)) node = node.resolve(document)
    if (
      isMap(node) &&
      String(key) !== '__rawValue' &&
      node.items.length === 1 &&
      keyOf(node.items[0]) === '__rawValue'
    ) {
      node = node.items[0].value
      if (isAlias(node)) node = node.resolve(document)
    }
    if (isMap(node)) {
      const pair = node.items.find((pair) => keyOf(pair) === String(key))
      if (!pair) {
        complete = false
        break
      }
      node = pair.value
      if (isNode(pair.key)) anchor = pair.key.range
    } else if (isSeq(node)) {
      const item = node.items[key as number]
      if (!isNode(item)) {
        complete = false
        break
      }
      node = item
      anchor = item.range
    } else {
      complete = false
      break
    }
  }
  // a value written through an alias is located at its anchor
  if (isAlias(node)) node = node.resolve(document)
  if (isScalar(node)) anchor = node.range
  return { node, anchor, complete }
}

export function seek(
  document: Document,
  path: PropertyKey[],
  handle?: ParsedYamlHandle,
): Range | null | undefined {
  if (handle) {
    const range = seekWithHandle(handle, path)
    return range ? [range[0], range[1], range[1]] : undefined
  }
  return walk(document, path).anchor
}

/** The position of the `offset`-th character of the expression `expr` written at `path`. */
export function seekExpr(
  content: string,
  document: Document,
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

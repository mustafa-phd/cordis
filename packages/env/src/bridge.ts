import { createWasmLoader } from '@cordisjs/wasm-loader'

export type EnvValueType = 'string' | 'int' | 'float' | 'bool'

export interface EnvFieldSchema {
  type?: EnvValueType
  required?: boolean
  default?: string
  enum?: string[]
  secret?: boolean
}

export type EnvSchema = Record<string, EnvFieldSchema>

export interface EnvLoadOptions {
  populate?: boolean
  mode?: string
  envDir?: string
  envFilePath?: string | string[]
  schema?: EnvSchema
}

export interface EnvValidationIssue {
  key: string
  path: string
  message: string
}

export class EnvValidationError extends Error {
  readonly issues: readonly EnvValidationIssue[]

  constructor(issues: readonly EnvValidationIssue[]) {
    const lines = issues.map((issue) => `  - ${issue.key} (${issue.path}): ${issue.message}`)
    super(`environment validation failed:\n${lines.join('\n')}`)
    this.name = 'EnvValidationError'
    this.issues = issues
  }
}

export interface EnvLoadResult {
  env: Record<string, string>
  fileKeys: string[]
  typed: Record<string, string | number | boolean>
}

export interface EnvWasm {
  parse_dotenv_bytes(bytes: Uint8Array): Uint8Array
  resolve_env_files_bytes(bytes: Uint8Array): Uint8Array
  expand_env_bytes(bytes: Uint8Array): Uint8Array
  validate_env_bytes(bytes: Uint8Array): Uint8Array
  load_env_bytes(bytes: Uint8Array): Uint8Array
  env_version(): string
}

const envLoader = createWasmLoader<EnvWasm>('cordis_env', import.meta.url)

/** Lazily loads the compiled `cordis_env` WASM module. */
export function getEnvWasm(): EnvWasm | undefined {
  return envLoader.get()
}

/** Returns whether the Rust `cordis-env` WASM module is loaded. */
export function isEnvWasmLoaded(): boolean {
  return envLoader.isLoaded()
}

/** Returns the cached `cordis-env` WASM module, throwing if not built. */
export function requireEnvWasm(): EnvWasm {
  return envLoader.require()
}

const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()

class PostcardWriter {
  private buf: Uint8Array
  private pos = 0

  constructor(initialCapacity = 256) {
    this.buf = new Uint8Array(initialCapacity)
  }

  private ensure(extra: number) {
    const needed = this.pos + extra
    if (needed <= this.buf.length) return
    let nextCap = this.buf.length * 2
    while (nextCap < needed) nextCap *= 2
    const next = new Uint8Array(nextCap)
    next.set(this.buf.subarray(0, this.pos))
    this.buf = next
  }

  writeByte(b: number) {
    this.ensure(1)
    this.buf[this.pos++] = b
  }

  writeBool(value: boolean) {
    this.writeByte(value ? 1 : 0)
  }

  writeU32(value: number) {
    if (value < 0x80) {
      this.writeByte(value)
      return
    }
    this.ensure(5)
    let v = value >>> 0
    while (v >= 0x80) {
      this.buf[this.pos++] = (v & 0x7f) | 0x80
      v >>>= 7
    }
    this.buf[this.pos++] = v
  }

  writeString(value: string) {
    const len = value.length
    if (len === 0) {
      this.writeByte(0)
      return
    }
    let ascii = true
    for (let i = 0; i < len; i++) {
      if (value.charCodeAt(i) >= 0x80) {
        ascii = false
        break
      }
    }
    if (ascii) {
      this.writeU32(len)
      this.ensure(len)
      for (let i = 0; i < len; i++) {
        this.buf[this.pos++] = value.charCodeAt(i)
      }
      return
    }
    const bytes = textEncoder.encode(value)
    this.writeU32(bytes.length)
    this.ensure(bytes.length)
    this.buf.set(bytes, this.pos)
    this.pos += bytes.length
  }

  writeOption<T>(value: T | null | undefined, writeInner: (inner: T) => void) {
    if (value === null || value === undefined) {
      this.writeByte(0)
    } else {
      this.writeByte(1)
      writeInner(value)
    }
  }

  finish(): Uint8Array {
    return this.buf.subarray(0, this.pos)
  }
}

class PostcardReader {
  private readonly buf: Uint8Array
  private view?: DataView
  private pos = 0

  constructor(bytes: Uint8Array) {
    this.buf = bytes
  }

  readByte(): number {
    if (this.pos >= this.buf.length) {
      throw new RangeError('Unexpected end of postcard buffer')
    }
    return this.buf[this.pos++]
  }

  readBool(): boolean {
    const b = this.readByte()
    if (b === 0) return false
    if (b === 1) return true
    throw new RangeError(`Invalid postcard bool byte: ${b}`)
  }

  readU32(): number {
    const first = this.readByte()
    if (first < 0x80) return first
    let result = first & 0x7f
    let shift = 7
    while (true) {
      const b = this.readByte()
      result |= (b & 0x7f) << shift
      if (b < 0x80) return result >>> 0
      shift += 7
      if (shift > 35) throw new RangeError('Postcard u32 varint overflow')
    }
  }

  readI64(): number {
    const first = this.readByte()
    if (first < 0x80) {
      return (first & 1) === 0 ? first >>> 1 : -((first >>> 1) + 1)
    }
    let z = BigInt(first & 0x7f)
    let shift = 7n
    while (true) {
      const b = this.readByte()
      z |= BigInt(b & 0x7f) << shift
      if (b < 0x80) break
      shift += 7n
      if (shift > 70n) throw new RangeError('Postcard i64 varint overflow')
    }
    const decoded = (z & 1n) === 0n ? z >> 1n : -((z >> 1n) + 1n)
    return Number(decoded)
  }

  readF64(): number {
    if (this.pos + 8 > this.buf.length) {
      throw new RangeError('Unexpected end of postcard buffer reading f64')
    }
    this.view ??= new DataView(this.buf.buffer, this.buf.byteOffset, this.buf.byteLength)
    const val = this.view.getFloat64(this.pos, true)
    this.pos += 8
    return val
  }

  readString(): string {
    const len = this.readU32()
    if (len === 0) return ''
    if (this.pos + len > this.buf.length) {
      throw new RangeError('Unexpected end of postcard buffer reading string')
    }
    const start = this.pos
    this.pos += len
    return textDecoder.decode(this.buf.subarray(start, this.pos))
  }
}

function encodeValueTypeTag(valueType: EnvValueType | undefined): number {
  switch (valueType ?? 'string') {
    case 'string':
      return 0
    case 'int':
      return 1
    case 'float':
      return 2
    case 'bool':
      return 3
  }
}

function writeStringMap(writer: PostcardWriter, map: Record<string, string | undefined>) {
  const entries: [string, string][] = []
  for (const [k, v] of Object.entries(map)) {
    if (v !== undefined) entries.push([k, v])
  }
  writer.writeU32(entries.length)
  for (let i = 0; i < entries.length; i++) {
    writer.writeString(entries[i][0])
    writer.writeString(entries[i][1])
  }
}

function writeEnvSchema(writer: PostcardWriter, schema: EnvSchema) {
  const entries = Object.entries(schema)
  writer.writeU32(entries.length)
  for (let i = 0; i < entries.length; i++) {
    const [key, field] = entries[i]
    writer.writeString(key)
    writer.writeU32(encodeValueTypeTag(field.type))
    writer.writeBool(Boolean(field.required))
    writer.writeOption(field.default, (val) => writer.writeString(val))
    const allowed = field.enum ?? []
    writer.writeU32(allowed.length)
    for (let j = 0; j < allowed.length; j++) {
      writer.writeString(allowed[j])
    }
    writer.writeBool(Boolean(field.secret))
  }
}

function writeEnvConfig(writer: PostcardWriter, config: EnvLoadOptions) {
  writer.writeBool(Boolean(config.populate))
  writer.writeOption(config.mode, (m) => writer.writeString(m))
  writer.writeOption(config.envDir, (d) => writer.writeString(d))
  const paths =
    config.envFilePath === undefined
      ? []
      : typeof config.envFilePath === 'string'
        ? [config.envFilePath]
        : config.envFilePath
  writer.writeU32(paths.length)
  for (let i = 0; i < paths.length; i++) {
    writer.writeString(paths[i])
  }
  writer.writeOption(config.schema, (s) => writeEnvSchema(writer, s))
}

function readStringMap(reader: PostcardReader): Record<string, string> {
  const len = reader.readU32()
  const result: Record<string, string> = {}
  for (let i = 0; i < len; i++) {
    const k = reader.readString()
    result[k] = reader.readString()
  }
  return result
}

function readCoercedValue(reader: PostcardReader): string | number | boolean {
  const tag = reader.readU32()
  switch (tag) {
    case 0:
      return reader.readString()
    case 1:
      return reader.readI64()
    case 2:
      return reader.readF64()
    case 3:
      return reader.readBool()
    default:
      throw new RangeError(`Unknown EnvCoercedValue variant tag: ${tag}`)
  }
}

/** Resolves ordered candidate `.env` file paths via `cordis-env` WASM over binary `postcard`. */
export function resolveEnvFilesViaWasm(
  config: EnvLoadOptions,
  processEnv: Record<string, string | undefined>,
): string[] {
  const wasm = requireEnvWasm()
  const writer = new PostcardWriter()
  writeEnvConfig(writer, config)
  writeStringMap(writer, processEnv)
  const resBytes = wasm.resolve_env_files_bytes(writer.finish())
  const reader = new PostcardReader(resBytes)
  const len = reader.readU32()
  const files: string[] = new Array(len)
  for (let i = 0; i < len; i++) {
    files[i] = reader.readString()
  }
  return files
}

/** Parses `.env` text via `cordis-env` WASM over binary `postcard`. */
export function parseDotenvViaWasm(source: string): [string, string][] {
  const wasm = requireEnvWasm()
  const writer = new PostcardWriter()
  writer.writeString(source)
  const resBytes = wasm.parse_dotenv_bytes(writer.finish())
  const reader = new PostcardReader(resBytes)
  const len = reader.readU32()
  const entries: [string, string][] = new Array(len)
  for (let i = 0; i < len; i++) {
    entries[i] = [reader.readString(), reader.readString()]
  }
  return entries
}

/** Runs cascade loading, expansion, and schema validation via `cordis-env` WASM over binary `postcard`. */
export function loadEnvViaWasm(
  config: EnvLoadOptions,
  processEnv: Record<string, string | undefined>,
  files: Record<string, string>,
): EnvLoadResult {
  const wasm = requireEnvWasm()
  const writer = new PostcardWriter()
  writeEnvConfig(writer, config)
  writeStringMap(writer, processEnv)
  writeStringMap(writer, files)

  const resBytes = wasm.load_env_bytes(writer.finish())
  const reader = new PostcardReader(resBytes)
  const resultTag = reader.readU32()

  if (resultTag === 0) {
    const env = readStringMap(reader)
    const fileKeysLen = reader.readU32()
    const fileKeys: string[] = new Array(fileKeysLen)
    for (let i = 0; i < fileKeysLen; i++) {
      fileKeys[i] = reader.readString()
    }
    const typedLen = reader.readU32()
    const typed: Record<string, string | number | boolean> = {}
    for (let i = 0; i < typedLen; i++) {
      const k = reader.readString()
      typed[k] = readCoercedValue(reader)
    }
    return { env, fileKeys, typed }
  }

  if (resultTag === 1) {
    const errTag = reader.readU32()
    switch (errTag) {
      case 0:
        throw new Error(`file not found: ${reader.readString()}`)
      case 1:
        throw new Error(`permission denied: ${reader.readString()}`)
      case 2:
        throw new Error(`io error: ${reader.readString()}`)
      case 3: {
        const count = reader.readU32()
        const issues: EnvValidationIssue[] = new Array(count)
        for (let i = 0; i < count; i++) {
          issues[i] = {
            key: reader.readString(),
            path: reader.readString(),
            message: reader.readString(),
          }
        }
        throw new EnvValidationError(issues)
      }
      default:
        throw new RangeError(`Unknown EnvError variant tag: ${errTag}`)
    }
  }

  throw new RangeError(`Unknown Result tag from load_env_bytes: ${resultTag}`)
}

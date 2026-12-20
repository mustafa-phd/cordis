import { PostcardReader, PostcardWriter } from '@cordisjs/postcard'
import { createWasmLoader } from '@cordisjs/wasm-loader'

/**
 * Trust-proxy configuration matching Fastify / `cordis-forwarded` semantics:
 * - `false` (default): ignore all forwarded headers
 * - `true`: trust all proxy hops
 * - `number`: trust up to `n` rightmost proxy hops (`0` disables trust)
 * - `string` or `string[]`: trust IPs, CIDR ranges, or named subnets (`loopback`, `linklocal`, `uniquelocal`)
 */
export type TrustProxyConfig = boolean | number | string | string[]

/** Resolved client metadata and sanitized outbound proxy headers produced by `cordis-forwarded`. */
export interface ForwardedEvalResult {
  readonly ip: string
  readonly ips: readonly string[]
  readonly protocol: string
  readonly hostname: string
  readonly outboundXForwardedFor?: string
  readonly outboundXForwardedHost?: string
  readonly outboundXForwardedProto: string
}

export interface ForwardedEvalInput {
  policyHandle: number
  remoteAddress?: string
  encrypted: boolean
  headers: Headers
}

export interface ForwardedWasm {
  forwarded_version(): string
  compile_trust_policy_bytes(bytes: Uint8Array): number
  drop_trust_policy(handle: number): void
  evaluate_forwarded_bytes(bytes: Uint8Array): Uint8Array
}

const forwardedLoader = createWasmLoader<ForwardedWasm>('cordis_forwarded', import.meta.url)

/** Lazily loads the compiled `cordis_forwarded` WASM module. */
export function getForwardedWasm(): ForwardedWasm | undefined {
  return forwardedLoader.get()
}

/** Returns whether the Rust `cordis-forwarded` WASM module is loaded. */
export function isForwardedWasmLoaded(): boolean {
  return forwardedLoader.isLoaded()
}

/** Returns the cached `cordis-forwarded` WASM module, throwing if not built. */
export function requireForwardedWasm(): ForwardedWasm {
  return forwardedLoader.require()
}

function writeStringList(writer: PostcardWriter, values: readonly string[]) {
  writer.writeU32(values.length)
  for (let i = 0; i < values.length; i++) {
    writer.writeString(values[i])
  }
}

function writeHeaderList(writer: PostcardWriter, value: string | null) {
  if (value === null || value.length === 0) {
    writer.writeU32(0)
  } else {
    writer.writeU32(1)
    writer.writeString(value)
  }
}

function readStringList(reader: PostcardReader): string[] {
  const len = reader.readU32()
  const out: string[] = new Array(len)
  for (let i = 0; i < len; i++) {
    out[i] = reader.readString()
  }
  return out
}

/**
 * Compiles and caches a `TrustProxyConfig` inside the `cordis-forwarded` WASM module instance,
 * returning an opaque numeric handle (`0` represents `false` / disabled).
 */
export function compileTrustProxy(config: TrustProxyConfig | undefined): number {
  if (config === undefined || config === false || config === 0) {
    return 0
  }
  const wasm = requireForwardedWasm()
  const writer = new PostcardWriter(64)
  if (config === true) {
    // TrustProxyConfig::All
    writer.writeU32(1)
  } else if (typeof config === 'number') {
    if (!Number.isInteger(config) || config < 0) {
      throw new TypeError(`Invalid trustProxy hop count: ${config}`)
    }
    // TrustProxyConfig::Hops(usize)
    writer.writeU32(2)
    writer.writeU32(config)
  } else if (typeof config === 'string') {
    // TrustProxyConfig::Ranges(Vec<String>)
    writer.writeU32(3)
    writer.writeU32(1)
    writer.writeString(config)
  } else if (Array.isArray(config)) {
    writer.writeU32(3)
    writeStringList(writer, config)
  } else {
    throw new TypeError(`Invalid trustProxy configuration: ${String(config)}`)
  }
  return wasm.compile_trust_policy_bytes(writer.finish())
}

/** Releases a compiled trust-proxy policy handle from the WASM module cache. */
export function dropTrustProxy(handle: number): void {
  if (handle > 0) {
    getForwardedWasm()?.drop_trust_policy(handle)
  }
}

/**
 * Evaluates incoming request peer metadata and forwarded headers via the `cordis-forwarded`
 * WASM module over binary `postcard` serialization.
 */
export function evaluateForwarded(input: ForwardedEvalInput): ForwardedEvalResult {
  const wasm = requireForwardedWasm()
  const writer = new PostcardWriter(256)
  writer.writeU32(input.policyHandle)
  writer.writeOption(input.remoteAddress, (addr) => writer.writeString(addr))
  writer.writeBool(input.encrypted)
  writer.writeOption(input.headers.get('host'), (host) => writer.writeString(host))
  writeHeaderList(writer, input.headers.get('forwarded'))
  writeHeaderList(writer, input.headers.get('x-forwarded-for'))
  writeHeaderList(writer, input.headers.get('x-forwarded-host'))
  writeHeaderList(writer, input.headers.get('x-forwarded-proto'))

  const resBytes = wasm.evaluate_forwarded_bytes(writer.finish())
  const reader = new PostcardReader(resBytes)
  const ip = reader.readString()
  const ips = readStringList(reader)
  const protocol = reader.readString()
  const hostname = reader.readString()
  const outboundXForwardedFor = reader.readOption(() => reader.readString())
  const outboundXForwardedHost = reader.readOption(() => reader.readString())
  const outboundXForwardedProto = reader.readString()

  return {
    ip,
    ips,
    protocol,
    hostname,
    outboundXForwardedFor,
    outboundXForwardedHost,
    outboundXForwardedProto,
  }
}

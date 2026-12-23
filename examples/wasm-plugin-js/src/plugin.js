// Minimal JavaScript WebAssembly Component Model plugin for Cordis
// (`cordis:plugin@1.0.0`) built with `jco componentize`.
//
// Implements `guest` (`apply`, `on-event`, `on-call`, `dispose`) with
// binary `postcard` framing over the `host` byte-bus (zero JSON across WIT).

import { call, emit, provide } from 'cordis:plugin/host@1.0.0'

const PLUGIN_NAME = 'cordis-example-wasm-plugin-js'
const MAX_U32 = 0xffff_ffff
const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true })

let configuredGreeting = 'Hello'

function encodeVarint(value) {
  let n = value >>> 0
  const bytes = []
  do {
    let byte = n & 0x7f
    n >>>= 7
    if (n !== 0) byte |= 0x80
    bytes.push(byte)
  } while (n !== 0)
  return bytes
}

function decodeVarint(bytes, offset) {
  let result = 0
  let shift = 0
  while (offset < bytes.length && shift < 35) {
    const byte = bytes[offset++]
    if (shift === 28 && byte > 0x0f) {
      throw new Error('postcard u32 varint overflow')
    }
    result |= (byte & 0x7f) << shift
    if ((byte & 0x80) === 0) {
      return [result >>> 0, offset]
    }
    shift += 7
  }
  throw new Error('truncated or malformed postcard varint')
}

function encodePostcardString(text) {
  const utf8 = encoder.encode(text)
  return [...encodeVarint(utf8.length), ...utf8]
}

function decodePostcardString(bytes, offset) {
  const [len, nextOffset] = decodeVarint(bytes, offset)
  const end = nextOffset + len
  if (end > bytes.length) {
    throw new Error('truncated postcard string')
  }
  return [decoder.decode(bytes.subarray(nextOffset, end)), end]
}

function decodePluginRequest(bytes) {
  const [name, offset] = decodePostcardString(bytes, 0)
  const [count, end] = decodeVarint(bytes, offset)
  if (end !== bytes.length) {
    throw new Error('trailing bytes in postcard PluginRequest')
  }
  return { name, count }
}

function encodePluginResponse(resp) {
  return Uint8Array.from([
    ...encodePostcardString(resp.greeting),
    ...encodeVarint(resp.count),
    ...encodePostcardString(resp.plugin),
  ])
}

export const guest = {
  apply(config) {
    configuredGreeting = 'Hello'
    if (config && config.length > 0) {
      const [rawGreeting, end] = decodePostcardString(config, 0)
      if (end !== config.length) {
        throw new Error('trailing bytes in postcard PluginConfig')
      }
      const trimmed = rawGreeting.trim()
      configuredGreeting = trimmed.length > 0 ? trimmed : 'Hello'
    }
    provide('example')
  },

  onEvent(_topic, _payload) {},

  onCall(service, method, payload) {
    if (service !== 'example') {
      throw new Error(`unknown service: ${service}`)
    }
    if (method === 'request') {
      const req = decodePluginRequest(payload)
      const name = req.name.trim() || 'world'
      const nextCount = req.count < MAX_U32 ? req.count + 1 : MAX_U32
      return encodePluginResponse({
        greeting: `${configuredGreeting}, ${name}!`,
        count: nextCount,
        plugin: PLUGIN_NAME,
      })
    }
    if (method === 'host_greet') {
      return call('greeter', 'greet', payload)
    }
    throw new Error(`unknown method: ${method}`)
  },

  dispose() {
    try {
      emit('lifecycle:disposed', Uint8Array.from(encodePostcardString(PLUGIN_NAME)))
    } catch {
      // Ignore host emit errors during unload so dispose never traps.
    }
  },
}

// Standalone JavaScript/TypeScript WebAssembly Component Model plugin example
// for Cordis (`cordis:plugin@0.1.0`) built with `jco componentize`.
//
// Mirrors `PluginConfig`, `PluginRequest`, and `PluginResponse` from `examples/wasm-plugin`
// using compact binary `postcard` framing (zero JSON across the WIT boundary).

import { call as callService } from 'cordis:plugin/service@0.1.0';
import { emit as emitEvent } from 'cordis:plugin/events@0.1.0';

const PLUGIN_NAME = 'cordis-example-wasm-plugin-js';
const MAX_U32 = 0xffff_ffff;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

let configuredGreeting = 'Hello';

function encodeVarint(value) {
  let n = value >>> 0;
  const bytes = [];
  do {
    let byte = n & 0x7f;
    n >>>= 7;
    if (n !== 0) byte |= 0x80;
    bytes.push(byte);
  } while (n !== 0);
  return bytes;
}

function decodeVarint(bytes, offset) {
  let result = 0;
  let shift = 0;
  while (offset < bytes.length && shift < 35) {
    const byte = bytes[offset++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return [result >>> 0, offset];
    }
    shift += 7;
  }
  throw new Error('truncated or malformed postcard varint');
}

function encodePostcardString(text) {
  const utf8 = encoder.encode(text);
  return [...encodeVarint(utf8.length), ...utf8];
}

function decodePostcardString(bytes, offset) {
  const [len, nextOffset] = decodeVarint(bytes, offset);
  const end = nextOffset + len;
  if (end > bytes.length) {
    throw new Error('truncated postcard string');
  }
  return [decoder.decode(bytes.subarray(nextOffset, end)), end];
}

function decodePluginConfig(bytes) {
  const [greeting] = decodePostcardString(bytes, 0);
  return { greeting };
}

function decodePluginRequest(bytes) {
  const [name, offset] = decodePostcardString(bytes, 0);
  const [count] = decodeVarint(bytes, offset);
  return { name, count };
}

function encodePluginResponse(resp) {
  return Uint8Array.from([
    ...encodePostcardString(resp.greeting),
    ...encodeVarint(resp.count),
    ...encodePostcardString(resp.plugin),
  ]);
}

export const lifecycle = {
  init(config) {
    if (config && config.length > 0) {
      const parsed = decodePluginConfig(config);
      const trimmed = parsed.greeting.trim();
      configuredGreeting = trimmed.length > 0 ? trimmed : 'Hello';
    }
    return new Uint8Array(0);
  },

  onEvent(eventName, payload) {
    if (eventName === 'request') {
      const req = decodePluginRequest(payload);
      const name = req.name.trim() || 'world';
      const nextCount = req.count < MAX_U32 ? req.count + 1 : MAX_U32;
      return encodePluginResponse({
        greeting: `${configuredGreeting}, ${name}!`,
        count: nextCount,
        plugin: PLUGIN_NAME,
      });
    }
    if (eventName === 'host_greet') {
      return callService('greeter', 'greet', payload);
    }
    return new Uint8Array(0);
  },

  dispose() {
    emitEvent('lifecycle:disposed', Uint8Array.from(encodePostcardString(PLUGIN_NAME)));
  },
};

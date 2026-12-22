// Minimal JavaScript WebAssembly Component Model plugin for Cordis
// (`cordis:plugin@0.2.0`) built with `jco componentize`.
//
// Reads typed `config-entry` values directly during `lifecycle.init` and uses
// binary `postcard` framing for custom event payloads (zero JSON across WIT).

import { call as callService } from 'cordis:plugin/service@0.2.0';
import { emit as emitEvent } from 'cordis:plugin/events@0.2.0';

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
    configuredGreeting = 'Hello';
    for (const entry of config ?? []) {
      if (entry.key === 'greeting' && entry.value?.tag === 'string-val') {
        const trimmed = entry.value.val.trim();
        configuredGreeting = trimmed.length > 0 ? trimmed : 'Hello';
        break;
      }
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

  onHttpRequest(_eventName, _request) {
    return {
      status: 404,
      statusText: 'Not Found',
      headers: [],
      body: new Uint8Array(0),
    };
  },

  onFsWatch(_eventName, _event) {},

  onSsrHead(_eventName, _page) {
    return [];
  },

  onSsrSlot(_eventName, _slotName, _props) {
    return '';
  },

  dispose() {
    emitEvent('lifecycle:disposed', Uint8Array.from(encodePostcardString(PLUGIN_NAME)));
  },
};

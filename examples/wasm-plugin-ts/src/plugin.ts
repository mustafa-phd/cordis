// Minimal TypeScript WebAssembly Component Model plugin for Cordis
// (`cordis:plugin@0.2.0`) compiled with `tsc` + `jco componentize`.
//
// Reads typed `config-entry` values directly during `lifecycle.init` and uses
// binary `postcard` framing for custom event payloads (zero JSON across WIT).

// @ts-expect-error WIT host import resolved by `jco componentize`
import { call as callService } from 'cordis:plugin/service@0.2.0';
// @ts-expect-error WIT host import resolved by `jco componentize`
import { emit as emitEvent } from 'cordis:plugin/events@0.2.0';

export type ConfigValue =
  | { tag: 'null-val' }
  | { tag: 'bool-val'; val: boolean }
  | { tag: 'int-val'; val: bigint }
  | { tag: 'float-val'; val: number }
  | { tag: 'string-val'; val: string }
  | { tag: 'array-val'; val: Uint32Array }
  | { tag: 'object-val'; val: Array<{ key: string; node: number }> };

export interface ConfigEntry {
  key: string;
  value: ConfigValue;
  nodes: ConfigValue[];
}

export interface Header {
  name: string;
  value: string;
}

export interface KeyValue {
  key: string;
  value: string;
}

export interface HttpRequestEnvelope {
  method: string;
  url: string;
  path: string;
  query: KeyValue[];
  headers: Header[];
  params: KeyValue[];
  body: Uint8Array;
}

export interface HttpResponseEnvelope {
  status: number;
  statusText: string;
  headers: Header[];
  body: Uint8Array;
}

export interface WatchEvent {
  path: string;
  kind: 'create' | 'modify' | 'remove' | 'any' | 'create-dir' | 'remove-dir';
}

export interface PageInfo {
  path: string;
  title: string;
}

export type HeadElement =
  | { tag: 'meta'; val: { name: string; content: string } }
  | { tag: 'link'; val: { rel: string; href: string } }
  | { tag: 'style'; val: string };

interface PluginRequest {
  name: string;
  count: number;
}

interface PluginResponse {
  greeting: string;
  count: number;
  plugin: string;
}

const PLUGIN_NAME = 'cordis-example-wasm-plugin-ts';
const MAX_U32 = 0xffff_ffff;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

let configuredGreeting = 'Hello';

function encodeVarint(value: number): number[] {
  let n = value >>> 0;
  const bytes: number[] = [];
  do {
    let byte = n & 0x7f;
    n >>>= 7;
    if (n !== 0) byte |= 0x80;
    bytes.push(byte);
  } while (n !== 0);
  return bytes;
}

function decodeVarint(bytes: Uint8Array, offset: number): [number, number] {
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

function encodePostcardString(text: string): number[] {
  const utf8 = encoder.encode(text);
  return [...encodeVarint(utf8.length), ...utf8];
}

function decodePostcardString(bytes: Uint8Array, offset: number): [string, number] {
  const [len, nextOffset] = decodeVarint(bytes, offset);
  const end = nextOffset + len;
  if (end > bytes.length) {
    throw new Error('truncated postcard string');
  }
  return [decoder.decode(bytes.subarray(nextOffset, end)), end];
}

function decodePluginRequest(bytes: Uint8Array): PluginRequest {
  const [name, offset] = decodePostcardString(bytes, 0);
  const [count] = decodeVarint(bytes, offset);
  return { name, count };
}

function encodePluginResponse(resp: PluginResponse): Uint8Array {
  return Uint8Array.from([
    ...encodePostcardString(resp.greeting),
    ...encodeVarint(resp.count),
    ...encodePostcardString(resp.plugin),
  ]);
}

export const lifecycle = {
  init(config: ConfigEntry[]): Uint8Array {
    configuredGreeting = 'Hello';
    for (const entry of config ?? []) {
      if (entry.key === 'greeting' && entry.value.tag === 'string-val') {
        const trimmed = entry.value.val.trim();
        configuredGreeting = trimmed.length > 0 ? trimmed : 'Hello';
        break;
      }
    }
    return new Uint8Array(0);
  },

  onEvent(eventName: string, payload: Uint8Array): Uint8Array {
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
      return callService('greeter', 'greet', payload) as Uint8Array;
    }
    return new Uint8Array(0);
  },

  onHttpRequest(_eventName: string, _request: HttpRequestEnvelope): HttpResponseEnvelope {
    return {
      status: 404,
      statusText: 'Not Found',
      headers: [],
      body: new Uint8Array(0),
    };
  },

  onFsWatch(_eventName: string, _event: WatchEvent): void {},

  onSsrHead(_eventName: string, _page: PageInfo): HeadElement[] {
    return [];
  },

  onSsrSlot(_eventName: string, _slotName: string, _props: ConfigEntry[]): string {
    return '';
  },

  dispose(): void {
    emitEvent('lifecycle:disposed', Uint8Array.from(encodePostcardString(PLUGIN_NAME)));
  },
};

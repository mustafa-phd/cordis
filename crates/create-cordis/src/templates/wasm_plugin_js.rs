use super::catalog::{CANONICAL_CORDIS_PLUGIN_WIT, TemplateFile};

pub(super) const WASM_PLUGIN_JS_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "wit/cordis-plugin.wit",
        contents: CANONICAL_CORDIS_PLUGIN_WIT,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: r#"# Cordis configuration for {{project_name}} (cordis:plugin@0.1.0, JS/TS / jco componentize)
# Build, sign with ML-DSA-65, and run under strict trust verification:
#   npm run build
#   cordis keygen
#   cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk
#   cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk
#   cordis run --trust-key ./cordis.ml-dsa-65.pk
- id: {{project_name}}
  name: ./build/{{crate_name}}.wasm
  config:
    greeting: Hello
"#,
    },
    TemplateFile {
        path: "package.json",
        contents: r#"{
  "name": "{{project_name}}",
  "version": "0.1.0",
  "private": true,
  "type": "module",
  "scripts": {
    "build": "mkdir -p build && npx jco componentize src/plugin.js --wit wit --world-name plugin -o build/{{crate_name}}.wasm"
  },
  "devDependencies": {
    "@bytecodealliance/componentize-js": "^0.18.0",
    "@bytecodealliance/jco": "^1.11.0"
  }
}
"#,
    },
    TemplateFile {
        path: "src/plugin.js",
        contents: r#"// Minimal JavaScript/TypeScript WebAssembly Component Model plugin for Cordis
// (`cordis:plugin@0.1.0`) built with `jco componentize` and binary `postcard` framing
// (zero JSON across the WIT boundary).

import { call as callService } from 'cordis:plugin/service@0.1.0';
import { emit as emitEvent } from 'cordis:plugin/events@0.1.0';

const PLUGIN_NAME = '{{project_name}}';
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
"#,
    },
    TemplateFile {
        path: ".gitignore",
        contents: "/build\n/node_modules\n*.wasm.sig\n*.sk\n*.pk\n",
    },
    TemplateFile {
        path: "README.md",
        contents: r#"# {{project_name}}

Minimal JavaScript/TypeScript WebAssembly Component Model plugin (`cordis:plugin@0.1.0`) targeting WASI Preview 2 via [`jco componentize`](https://bytecodealliance.github.io/jco/) with binary `postcard` framing (zero JSON across the WIT boundary).

## Prerequisites

- Node.js `>=22` with `@bytecodealliance/jco` and `@bytecodealliance/componentize-js`
- `cordis` CLI (`cordis keygen`, `cordis sign-wasm`, `cordis verify-wasm`, `cordis run`)

## Binary `postcard` Contract

All payloads crossing `cordis:plugin@0.1.0` use compact binary `postcard` encoding (never JSON):

- `PluginConfig { greeting: String }`
- `PluginRequest { name: String, count: u32 }`
- `PluginResponse { greeting: String, count: u32, plugin: String }`

## Build, Sign, and Run

```bash
# 1. Install dev dependencies and compile to a WASI Preview 2 component
npm install
npm run build

# 2. Generate an ML-DSA-65 signing keypair and sign the .wasm component
cordis keygen
cordis sign-wasm ./build/{{crate_name}}.wasm --key ./cordis.ml-dsa-65.sk
cordis verify-wasm ./build/{{crate_name}}.wasm --trust-key ./cordis.ml-dsa-65.pk

# 3. Run under strict ML-DSA-65 verification
cordis run --trust-key ./cordis.ml-dsa-65.pk
```
"#,
    },
];

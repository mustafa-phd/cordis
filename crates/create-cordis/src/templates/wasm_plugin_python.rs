use super::catalog::{CANONICAL_CORDIS_PLUGIN_WIT, TemplateFile};

pub(super) const WASM_PLUGIN_PYTHON_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "wit/cordis-plugin.wit",
        contents: CANONICAL_CORDIS_PLUGIN_WIT,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: r#"# Cordis configuration for {{project_name}} (cordis:plugin@0.1.0, Python / componentize-py)
# Build, sign with ML-DSA-65, and run under strict trust verification:
#   componentize-py -d wit -w plugin componentize app -o ./build/{{crate_name}}.wasm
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
        path: "pyproject.toml",
        contents: r#"[project]
name = "{{project_name}}"
version = "0.1.0"
description = "Cordis WebAssembly Component Model plugin (cordis:plugin@0.1.0) built with componentize-py"
requires-python = ">=3.11"
dependencies = []

[project.optional-dependencies]
dev = ["componentize-py>=0.16"]
"#,
    },
    TemplateFile {
        path: "app.py",
        contents: r#""""Minimal Python WebAssembly Component Model plugin for Cordis (`cordis:plugin@0.1.0`).

Exchanges compact binary `postcard` payloads (varint length-prefixed UTF-8 strings +
unsigned LEB128 varint u32) across the WIT boundary — never JSON.
"""

from __future__ import annotations

from dataclasses import dataclass

import plugin
from plugin.imports import events, service

PLUGIN_NAME = "{{project_name}}"
MAX_U32 = 0xFFFF_FFFF


@dataclass
class PluginConfig:
    greeting: str


@dataclass
class PluginRequest:
    name: str
    count: int


@dataclass
class PluginResponse:
    greeting: str
    count: int
    plugin: str


def encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("postcard varint must be non-negative")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def decode_varint(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while offset < len(data) and shift < 35:
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, offset
        shift += 7
    raise ValueError("truncated or malformed postcard varint")


def encode_postcard_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    return encode_varint(len(raw)) + raw


def decode_postcard_str(data: bytes, offset: int) -> tuple[str, int]:
    length, offset = decode_varint(data, offset)
    end = offset + length
    if end > len(data):
        raise ValueError("truncated postcard string")
    return data[offset:end].decode("utf-8"), end


def decode_plugin_config(data: bytes) -> PluginConfig:
    greeting, _ = decode_postcard_str(data, 0)
    return PluginConfig(greeting=greeting)


def decode_plugin_request(data: bytes) -> PluginRequest:
    name, offset = decode_postcard_str(data, 0)
    count, _ = decode_varint(data, offset)
    if count > MAX_U32:
        raise ValueError("postcard u32 overflow")
    return PluginRequest(name=name, count=count)


def encode_plugin_response(resp: PluginResponse) -> bytes:
    return (
        encode_postcard_str(resp.greeting)
        + encode_varint(resp.count)
        + encode_postcard_str(resp.plugin)
    )


class Lifecycle(plugin.exports.Lifecycle):
    def __init__(self) -> None:
        self._greeting = "Hello"

    def init(self, config: bytes) -> bytes:
        if config:
            parsed = decode_plugin_config(config)
            trimmed = parsed.greeting.strip()
            self._greeting = trimmed if trimmed else "Hello"
        return b""

    def on_event(self, event_name: str, payload: bytes) -> bytes:
        if event_name == "request":
            req = decode_plugin_request(payload)
            name = req.name.strip() or "world"
            next_count = min(req.count + 1, MAX_U32)
            resp = PluginResponse(
                greeting=f"{self._greeting}, {name}!",
                count=next_count,
                plugin=PLUGIN_NAME,
            )
            return encode_plugin_response(resp)
        if event_name == "host_greet":
            return service.call("greeter", "greet", payload)
        return b""

    def dispose(self) -> None:
        events.emit("lifecycle:disposed", encode_postcard_str(PLUGIN_NAME))
"#,
    },
    TemplateFile {
        path: ".gitignore",
        contents: "/build\n/__pycache__\n/plugin\n*.wasm.sig\n*.sk\n*.pk\n",
    },
    TemplateFile {
        path: "README.md",
        contents: r#"# {{project_name}}

Minimal Python WebAssembly Component Model plugin (`cordis:plugin@0.1.0`) targeting WASI Preview 2 via [`componentize-py`](https://github.com/bytecodealliance/componentize-py) with binary `postcard` framing (zero JSON across the WIT boundary).

## Prerequisites

- Python `>=3.11` and `componentize-py` (`pip install componentize-py`)
- `cordis` CLI (`cordis keygen`, `cordis sign-wasm`, `cordis verify-wasm`, `cordis run`)

## Binary `postcard` Contract

All payloads crossing `cordis:plugin@0.1.0` use compact binary `postcard` encoding (never JSON):

- `PluginConfig { greeting: String }`
- `PluginRequest { name: String, count: u32 }`
- `PluginResponse { greeting: String, count: u32, plugin: String }`

## Build, Sign, and Run

```bash
# 1. Generate Python WIT bindings (optional for type checking) and compile to a WASI Preview 2 component
mkdir -p build
componentize-py -d wit -w plugin bindings .
componentize-py -d wit -w plugin componentize app -o ./build/{{crate_name}}.wasm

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

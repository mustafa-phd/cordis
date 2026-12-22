"""Minimal Python WebAssembly Component Model plugin for Cordis (`cordis:plugin@0.2.0`).

Reads typed `config-entry` values directly during `lifecycle.init` and exchanges
compact binary `postcard` payloads for custom events across the WIT boundary — never JSON.
"""

from __future__ import annotations

from dataclasses import dataclass

import plugin
from plugin.imports import events, fs, service, ssr, types

PLUGIN_NAME = "cordis-example-wasm-plugin-python"
MAX_U32 = 0xFFFF_FFFF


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

    def init(self, config: list[types.ConfigEntry]) -> bytes:
        self._greeting = "Hello"
        for entry in config:
            if entry.key == "greeting" and isinstance(
                entry.value, types.ConfigValue_StringVal
            ):
                trimmed = entry.value.value.strip()
                self._greeting = trimmed if trimmed else "Hello"
                break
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

    def on_http_request(
        self,
        event_name: str,
        request: types.HttpRequestEnvelope,
    ) -> types.HttpResponseEnvelope:
        del event_name, request
        return types.HttpResponseEnvelope(
            status=404,
            status_text="Not Found",
            headers=[],
            body=b"",
        )

    def on_fs_watch(self, event_name: str, event: fs.WatchEvent) -> None:
        del event_name, event

    def on_ssr_head(
        self, event_name: str, page: ssr.PageInfo
    ) -> list[ssr.HeadElement]:
        del event_name, page
        return []

    def on_ssr_slot(
        self,
        event_name: str,
        slot_name: str,
        props: list[types.ConfigEntry],
    ) -> str:
        del event_name, slot_name, props
        return ""

    def dispose(self) -> None:
        events.emit("lifecycle:disposed", encode_postcard_str(PLUGIN_NAME))

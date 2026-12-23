"""Minimal Python WebAssembly Component Model plugin for Cordis (`cordis:plugin@1.0.0`).

Implements `guest` (`apply`, `on-event`, `on-call`, `dispose`) with compact
binary `postcard` framing over the `host` byte-bus — never JSON.
"""

from __future__ import annotations

from dataclasses import dataclass

import plugin
from plugin.imports import host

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
        if shift == 28 and byte > 0x0F:
            raise ValueError("postcard u32 varint overflow")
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
    if length > MAX_U32:
        raise ValueError("postcard string length overflow")
    end = offset + length
    if end > len(data):
        raise ValueError("truncated postcard string")
    return data[offset:end].decode("utf-8"), end


def decode_plugin_request(data: bytes) -> PluginRequest:
    name, offset = decode_postcard_str(data, 0)
    count, end = decode_varint(data, offset)
    if end != len(data):
        raise ValueError("trailing bytes in postcard PluginRequest")
    if count > MAX_U32:
        raise ValueError("postcard u32 overflow")
    return PluginRequest(name=name, count=count)


def encode_plugin_response(resp: PluginResponse) -> bytes:
    return (
        encode_postcard_str(resp.greeting)
        + encode_varint(resp.count)
        + encode_postcard_str(resp.plugin)
    )


class Guest(plugin.exports.Guest):
    def __init__(self) -> None:
        self._greeting = "Hello"

    def apply(self, config: bytes) -> None:
        self._greeting = "Hello"
        if config:
            try:
                raw_greeting, end = decode_postcard_str(config, 0)
            except (ValueError, UnicodeDecodeError) as exc:
                raise plugin.types.Err(str(exc)) from exc
            if end != len(config):
                raise plugin.types.Err("trailing bytes in postcard PluginConfig")
            trimmed = raw_greeting.strip()
            self._greeting = trimmed if trimmed else "Hello"
        host.provide("example")

    def on_event(self, topic: str, payload: bytes) -> None:
        del topic, payload

    def on_call(self, service: str, method: str, payload: bytes) -> bytes:
        if service != "example":
            raise plugin.types.Err(f"unknown service: {service}")
        if method == "request":
            try:
                req = decode_plugin_request(payload)
            except (ValueError, UnicodeDecodeError) as exc:
                raise plugin.types.Err(str(exc)) from exc
            name = req.name.strip() or "world"
            next_count = min(req.count + 1, MAX_U32)
            resp = PluginResponse(
                greeting=f"{self._greeting}, {name}!",
                count=next_count,
                plugin=PLUGIN_NAME,
            )
            return encode_plugin_response(resp)
        if method == "host_greet":
            return host.call("greeter", "greet", payload)
        raise plugin.types.Err(f"unknown method: {method}")

    def dispose(self) -> None:
        try:
            host.emit("lifecycle:disposed", encode_postcard_str(PLUGIN_NAME))
        except Exception:
            pass

# `cordis:plugin@1.0.0` Binary Wire Format (`postcard`)

This document specifies the binary wire framing carried inside `list<u8>` payloads across the [`plugin.wit`](./plugin.wit) (`cordis:plugin@1.0.0`) WebAssembly Component Model ABI. It is intended for non-Rust WASM plugin authors (Go, TinyGo, Zig, C/C++, AssemblyScript, TypeScript/ComponentizeJS, Python, etc.) who cannot import `cordis-package-sdk` directly.

## 1. Codec Overview

All structured payloads exchanged over `cordis:plugin@1.0.0` use raw **[postcard v1](https://postcard.jamesmunns.com/wire-format.html)** (without COBS framing, without length prefixes around the outer message, and without trailing bytes):

| Type                                 | Postcard v1 Encoding                                                        |
| ------------------------------------ | --------------------------------------------------------------------------- |
| `bool`                               | 1 byte: `0x00` (`false`) or `0x01` (`true`)                                 |
| `u8` / `i8`                          | 1 byte (raw / two's complement)                                             |
| `u16`, `u32`, `u64`, `u128`, `usize` | Unsigned LEB128 varint (7 data bits per byte, MSB = continuation)           |
| `i16`, `i32`, `i64`, `i128`, `isize` | ZigZag-encoded (`(n << 1) ^ (n >> (bits - 1))`) then unsigned LEB128 varint |
| `f32` / `f64`                        | IEEE 754 little-endian (4 / 8 bytes)                                        |
| `string` (`UTF-8`)                   | `varint(byte_len)` followed by `byte_len` UTF-8 bytes                       |
| `list<u8>` / `Vec<u8>`               | `varint(len)` followed by `len` raw bytes                                   |
| `list<T>` / `Vec<T>`                 | `varint(count)` followed by `count` encoded `T` elements                    |
| `Option<T>`                          | `0x00` (`None`) or `0x01` followed by encoded `T` (`Some(T)`)               |
| `struct` / `tuple`                   | Fields concatenated in declaration order with no field names or tags        |
| `enum`                               | `varint(variant_index)` (0-based) followed by variant payload (if any)      |
| `()` (unit)                          | 0 bytes (empty `list<u8>`)                                                  |

> **Strict decoding:** The host rejects trailing bytes after a decoded value and enforces `max_payload_bytes` (default `1 MiB`) on both inbound and outbound payloads.

## 2. ABI Entry Points (`plugin.wit`)

- **`guest.apply(config: list<u8>) -> result<_, string>`**
  - Empty `config` (`[]`) represents no configuration (`()` / `None`).
  - When the plugin manifest declares a `config_schema`, non-empty `config` bytes must decode as either `ConfigValue` or `Vec<WasmConfigEntry>`.
  - Without a `config_schema`, `config` carries whatever `postcard`-encoded configuration struct the plugin and host agree upon.
- **`host.emit(topic: string, payload: list<u8>) -> u32`** and **`guest.on-event(topic: string, payload: list<u8>) -> result<_, string>`**
  - `payload` is raw `postcard`-encoded bytes for the event topic (not wrapped in an extra envelope inside the guest ABI).
  - Events are subject to `allowed_events`, `max_payload_bytes`, and `max_event_hops` (default `8`).
- **`host.call(service: string, method: string, payload: list<u8>) -> result<list<u8>, string>`** and **`guest.on-call(service: string, method: string, payload: list<u8>) -> result<list<u8>, string>`**
  - `payload` and the `Ok(list<u8>)` return value are raw `postcard`-encoded request and response structs for `(service, method)`.
  - Calls are subject to `inject` capability checks, `max_payload_bytes`, re-entrancy cycle detection, and `max_call_duration` wall-clock timeouts.

## 3. Built-in Host Services (`host.call`)

Built-in host services use reserved service names (plugins cannot register them via `host.provide`):

| Service     | Methods                                                                                                                                  | Request -> Response (`postcard` structs)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `env`       | `get`, `list`                                                                                                                            | `EnvGetRequest { key: String }` -> `EnvGetResponse { value: Option<String> }`; `()` -> `EnvListResponse { keys: Vec<String> }`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `kv`        | `get`, `set`, `set_with_ttl`, `delete`, `exists`, `list_keys`                                                                            | `KvGetRequest { store: String, key: String }` -> `KvGetResponse { value: Option<Vec<u8>> }`; `KvSetRequest { store, key, value: Vec<u8> }` -> `()`; `KvDeleteRequest { store, key }` -> `KvDeleteResponse { deleted: bool }`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `http`      | `request`, `stream_open`, `stream_read`, `stream_close`, `stream_request_open`, `stream_write`, `stream_finish`                          | Buffered `HttpRequest` -> `HttpResponse`; bounded streaming (`>1 MiB` bodies in `max_payload_bytes`-bounded chunks, subject to host timeout caps and `max_open_http_streams` quota): `HttpStreamOpenRequest` -> `HttpStreamOpenResponse { stream_id, status, headers }`, `HttpStreamReadRequest { stream_id, max_bytes }` -> `HttpStreamReadResponse { chunk, eof }`, `HttpStreamCloseRequest { stream_id }` -> `HttpStreamCloseResponse { closed }`, and upload `HttpStreamRequestOpenRequest` -> `HttpStreamRequestOpenResponse { stream_id }`, `HttpStreamWriteRequest { stream_id, chunk }` -> `HttpStreamWriteResponse { written }`, `HttpStreamFinishRequest { stream_id }` -> `HttpStreamOpenResponse` |
| `fs`        | `read_file`, `write_file`, `stat`, `read_dir`, `mkdir`, `remove`, `rename`                                                               | Path-confined virtual filesystem DTOs (e.g., `ReadFileRequest { path: String }` -> `ReadFileResponse { data: Vec<u8> }`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `logger`    | `log`                                                                                                                                    | `LogEntry { level: LogLevel, message: String, target: Option<String> }` -> `()` (`LogLevel`: `0=Trace, 1=Debug, 2=Info, 3=Warn, 4=Error`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `variables` | `get`, `list`                                                                                                                            | `VariableGetRequest { key: String }` -> `VariableGetResponse { value: Option<String> }`; `()` -> `VariableListResponse { keys: Vec<String> }`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `timer`     | `schedule`, `schedule_cron`, `cancel`, `schedule_named`, `get_named`, `list_named`, `pause_named`, `resume_named`                        | Scoped timer scheduling and management DTOs (delivers ticks to `guest.on-event`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `server`    | `register_route`, `register_streaming_route`, `unregister_route`                                                                         | HTTP route registration DTOs (buffered routes dispatch `HttpRequestEnvelope` -> `HttpResponseEnvelope` via `guest.on-call`; streaming routes return `HttpStreamRouteResponse` and pull subsequent bounded chunks via `guest.on-call("server", "stream_chunk", HttpStreamChunkRequest)` with best-effort `guest.on-call("server", "stream_close", HttpStreamRouteCloseRequest)` on disconnect)                                                                                                                                                                                                                                                                                                                 |
| `ssr`       | `register_slot_provider`, `unregister_slot_provider`, `register_head_hook`, `unregister_head_hook`, `render_fragment`, `render_template` | Server-side rendering hook and fragment DTOs                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |

For exact field definitions of every built-in service DTO, see `examples/cordis-package-sdk/src/services.rs` and `examples/cordis-package-sdk/src/fs.rs`.

## 4. Concrete Byte-Level Example

Encoding `EnvGetRequest { key: "APP_ENV" }` for `host.call("env", "get", payload)`:

```text
0x07                          # varint(7) — byte length of "APP_ENV"
0x41 0x50 0x50 0x5F 0x45 0x4E 0x56   # UTF-8 bytes of "APP_ENV"
```

Decoding `EnvGetResponse { value: Some("prod") }`:

```text
0x01                          # Option::Some discriminant
0x04                          # varint(4) — byte length of "prod"
0x70 0x72 0x6F 0x64           # UTF-8 bytes of "prod"
```

Decoding `EnvGetResponse { value: None }`:

```text
0x00                          # Option::None discriminant
```

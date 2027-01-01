# Cordis WebAssembly WIT Contracts & Wire Specification

This directory provides the `cordis:plugin@1.0.0` WIT world for the polyglot examples and indexes the canonical WIT and binary wire contracts maintained in `crates/cordis-package-wasm/wit/` (without duplicating those files).

## Canonical Contracts

- [`cordis-plugin.wit`](./cordis-plugin.wit) — Core `cordis:plugin@1.0.0` Component Model world (`plugin`, importing `host` and exporting `guest`), matching [`crates/cordis-package-wasm/wit/plugin.wit`](../../crates/cordis-package-wasm/wit/plugin.wit).
- [`crates/cordis-package-wasm/wit/wire-format.md`](../../crates/cordis-package-wasm/wit/wire-format.md) — Canonical binary `postcard` wire format specification (`WireConfigValue`, event payloads, RPC payloads, and built-in host services).
- [`crates/cordis-package-wasm/wit/wasi-http/proxy.wit`](../../crates/cordis-package-wasm/wit/wasi-http/proxy.wit) — Canonical `wasi:http@0.2.0` proxy WIT contract for HTTP handler components.
- [`crates/cordis-package-wasm/wit/wasi-cloud/world.wit`](../../crates/cordis-package-wasm/wit/wasi-cloud/world.wit) — Canonical `cordis:wasi-cloud@0.1.0` WIT worlds (`wasi-cloud`, `wasi-cloud-plugin`, `wasi-cloud-sdk`, and `wasi-messaging-handler`) covering `wasi:config`, `wasi:keyvalue`, `wasi:logging`, `wasi:otel`, `wasi:blobstore`, `wasi:messaging` (`types`, `producer`, `request-reply`, and `incoming-handler`), and `cordis:sql/store@0.1.0`.

# cordis-package-sdk

`#![no_std]` + `alloc` WebAssembly Component Model guest SDK for authoring sandboxed Cordis plugins (`cordis:plugin@1.0.0`) targeting `wasm32-wasip2`.

## Highlights

- `CordisPlugin` trait and `export_plugin!` / `plugin!` macros with binary `postcard` wire framing (`encode`, `decode`, `decode_bounded`, `decode_bounded_with_depth`, `GuestError`).
- Ergonomic `prelude` and host primitives (`call`, `call_raw`, `emit`, `emit_raw`, `on`, `on_raw`, `on_dispose`, `provide`, `ServiceRouter`, `log`/`trace`/`debug`/`info`/`warn`/`error`).
- Typed host service wrappers in `rpc` (`KvStore`, `Logger`, `HttpRequestStream`, `HttpResponseStream`) and service DTO modules (`fs`, `http`, `timer`, `logger`, `env`, `server`, `kv`, `variables`, and optional `ssr` feature).
- Buffered and streaming WASI HTTP (`wasi:http/proxy@0.2.0`) handler support (`HttpHandler`, `StreamingHttpHandler`, `export_streaming_http_handler!`, `streaming_http_handler!`, `IncomingBodyStream`, `OutgoingBodyWriter`).

## Verification

```bash
cargo test --locked -p cordis-package-sdk --all-targets
cargo clippy --locked -p cordis-package-sdk --target wasm32-wasip2 -- -D warnings
```

# cordis-server

Native Rust HTTP server for Cordis built on `ntex`, `tokio`, `serde`, and `futures-util` (Rust port of [`@cordisjs/server`](../../packages/server/core)).

## Highlights

- `#![forbid(unsafe_code)]`.
- `Server` (`ntex::web::HttpServer`) dispatching into fiber-scoped `HttpRoute` and `RouteGroup` tables on `cordis-core`, with `Request` / `Response`, `sse`, `cookie`, and `accept` helpers.
- Streaming `body_limit` (`BodyLimit`) enforcement, `405 Method Not Allowed` with `Allow` header, `port..=max_port` bind retry, graceful keep-alive drain, optional middleware features (`cors`, `acl`, `forwarded`, `rate-limit`, `static-files`, `tls`, `compression`, `ssr`), and `WasmHttpHandler` / `WasmPluginHandler` with binary `postcard` envelopes (`wasm32-unknown-unknown` compatible).

## Related

- Rust runnable example: [`examples/rust-server`](../../examples/rust-server)
- Guide: [HTTP Server](../../docs/guide/essentials/http-server.md)

## Verification

```bash
cargo test --locked -p cordis-server --all-targets
```

# cordis-server

Native Rust HTTP server for Cordis built on `ntex`, `tokio`, `serde`, and `futures-util` (Rust port of [`@cordisjs/server`](../../packages/server/core)).

## Highlights

- `#![forbid(unsafe_code)]`.
- Single catch-all `ntex::web::HttpServer` service dispatching into fiber-scoped HTTP route tables on `cordis-core`.
- Streaming `bodyLimit` enforcement, `405 Method Not Allowed` with `Allow` header, `OPTIONS 204`, `port..=max_port` bind retry, graceful keep-alive drain, and binary `postcard` + `serde` envelopes for WASM-only plugins (`wasm32-unknown-unknown` compatible).

## Related

- Rust runnable example: [`examples/rust-server`](../../examples/rust-server)
- Guide: [HTTP Server](../../docs/guide/essentials/http-server.md)

## Verification

```bash
cargo test --locked -p cordis-server --all-targets
```

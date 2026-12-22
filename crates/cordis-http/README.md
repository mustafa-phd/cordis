# cordis-http

Pure-Rust HTTP, WebSocket, and Server-Sent Events (SSE) client service (`std:http`) for Cordis built on `ntex` and `futures-util` (Rust port of [`@cordisjs/http`](../../packages/http)).

## Highlights

- `#![forbid(unsafe_code)]`, powered by `ntex::client::Client` and `ntex::ws::WsClient`.
- Scoped config/intercept merging, credential-stripping `sanitize_url`, `Retry-After` / backoff retries, SSRF protection, and TLS/mTLS support.
- WHATWG `parse_event_stream` SSE parser, `file:`/`data:` URL handlers, and `postcard`-serializable `HttpError` metadata.

## Verification

```bash
cargo test --locked -p cordis-http --all-targets
```

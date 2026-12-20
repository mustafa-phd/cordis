# cordis-http

Pure-Rust HTTP, WebSocket, Server-Sent Events (SSE), and proxy client service (`std:http`) for Cordis built on `ntex` and `futures-util` (Rust port of [`@cordisjs/http`](../../packages/http)).

## Highlights

- `#![forbid(unsafe_code)]`, powered by `ntex::client::Client` and `ntex::ws::WsClient`.
- Scoped config/intercept merging, `noProxy` matching, credential-stripping `sanitize_url`, `Retry-After` / backoff retries, and 64-entry LRU proxy connector pool (HTTP CONNECT and SOCKS4/4a/5/5h).
- WHATWG `parse_event_stream` SSE parser, `file:`/`data:` URL handlers, and `postcard`-serializable `HttpError` metadata.

## Verification

```bash
cargo test --locked -p cordis-http --all-targets
```

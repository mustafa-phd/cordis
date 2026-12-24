# cordis-http

Pure-Rust HTTP client service (`std:http`) for Cordis built on `ntex` and `futures-util` (Rust port of [`@cordisjs/http`](../../packages/http)).

## Highlights

- `#![forbid(unsafe_code)]`, powered by `NtexHttpTransport` (`ntex::client::Client`) on native targets and `WasmStubTransport` on `wasm32-unknown-unknown`.
- `Http` service and `RequestBuilder`, scoped `HttpConfig` / `RequestConfig` merging, credential-stripping `sanitize_url`, `RetryConfig` / `parse_retry_after` backoff retries, SSRF protection (`security` / `ssrf`), and optional `tls` and `compression` (`codec`) features.
- `postcard`-serializable `HttpError` / `HttpErrorMeta` and `to_postcard_bytes` / `from_postcard_bytes` helpers.

## Verification

```bash
cargo test --locked -p cordis-http --all-targets
```

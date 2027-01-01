# cordis-package-sdk

`#![no_std]` + `alloc` WebAssembly Component Model guest SDK for authoring sandboxed Cordis plugins (`cordis:plugin@1.0.0`) targeting `wasm32-wasip2`.

## Highlights

- **Plugin authoring & framing**: `CordisPlugin` trait and `export_plugin!` / `plugin!` macros with binary `postcard` wire framing (`encode`, `decode`, `decode_bounded`, `decode_bounded_with_depth`, `GuestError`).
- **Ergonomic `prelude` & host primitives**: `call`, `call_raw`, `emit`, `emit_raw`, `on`, `on_raw`, `on_dispose`, `provide`, `ServiceRouter`, host logging helpers (`log`, `log_fmt`, `trace`, `debug`, `info`, `warn`, `error`), and formatted logging macros (`trace!`, `debug!`, `info!`, `warn!`, `error!`, `rpc_log!`, `wasi_log!`).
- **Declarative config schemas (`config`)**: `ConfigSchema`, `ConfigFieldSchema`, `ConfigFieldType`, `WireConfigValue`, `decode_wire_config`, and `MAX_CONFIG_DECODE_DEPTH` for typed plugin configuration validation and deserialization.
- **Typed `rpc` host service bridges (`feature = "runtime"`)**:
  - `rpc::fs` (sandboxed file read/write/range/streaming, `stat`, `read_dir`, `mkdir`, `remove`, `rename`)
  - `rpc::timer` (`schedule`, `schedule_cron`, `schedule_named`, `after`/`every`, pause/resume/trigger/cancel/list)
  - `rpc::env` (`get`, `list`) and `rpc::variables` (`get`, `list`)
  - `rpc::server` (buffered, streaming, inbound-streaming, and duplex-streaming HTTP route handlers and `on_route` / `register_route_handler` helpers)
  - `rpc::kv` (`KvStore`, atomic `compare_and_swap`, batch `get_many`/`set_many`/`delete_many`, `postcard` helpers), `rpc::logger` (`Logger`, `log_fmt`, `rpc_log!`), and `rpc::http` (`HttpRequestStream`, `HttpResponseStream`)
  - `rpc::ssr` (feature-gated behind `ssr`: head hooks, slot providers, fragment/template rendering, and template helpers)
- **WASI HTTP (`wasi_http`, `feature = "wasi-http"`)**:
  - Inbound handlers: `HttpHandler`, `StreamingHttpHandler`, `export_http_handler!`, `http_handler!`, `export_streaming_http_handler!`, `streaming_http_handler!`, `ResponseWriter`, `IncomingBodyStream`, and `OutgoingBodyWriter` (implementing `std::io::{Read, Write}` and `core::fmt::Write`).
  - Router & typed extractors: `Router` (O(1) static dispatch, `:param` / `*wildcard` matching with linear-time memoized wildcard resolution, path percent-decoding & traversal normalization, method backtracking with automatic `404`/`405` `Allow` and `HEAD` body stripping, and `Next` middleware), `Params`, `FromRequest` (zero-clone owned extraction via `from_request_owned` / `Request::into_extract`), `ExtractError`, `Postcard`, and bounded `Json` (`DEFAULT_MAX_JSON_BODY_BYTES`, `Request::json_bounded`, `feature = "json"`).
  - Standard `http` crate interop (`feature = "http"`, `http_interop`): re-exports `wasi_http::http` with bidirectional `TryFrom` conversions for `Method`, `Scheme`, `Request<B>`, and `Response<B>` (validating HTTP `100..=599` status codes), `headers_from_http_map` / `headers_to_http_map`, and `IntoResponse` for `http::StatusCode` and `http::Response<B>`.
  - Outbound client: `send`, `send_with_options`, `send_streaming`, `send_streaming_with_options`, and concurrent fan-in (`start_request`, `PendingOutgoingResponse`, `poll_ready`, `wait_any`, `wait_all`) with `Request`, `RequestOptions`, `Response`, and `StreamingResponse`.
- **WASI Cloud (`wasi_cloud`, `feature = "wasi-cloud"`)**:
  - `wasi_cloud::kv`: `Store` (`open`, `open_default`, `get`/`set`/`delete`/`exists`/`list_keys`, `increment`, `get_many`/`set_many`/`delete_many`, `postcard`/JSON helpers) and optimistic-concurrency `Cas` (`Store::cas`, `current`, `swap`).
  - `wasi_cloud::sql`: portable relational SQL (`cordis:sql/store@0.1.0`) with `open` / `Connection::open`, parameterized `query`/`execute`, `query_rows`/`query_one`/`query_scalar`, `Transaction` (`begin`, `commit`, `rollback`, `Connection::in_transaction`, `run_transaction_with`), named/indexed row views (`Rows`, `Row`, `OwnedRow`, `ColumnIndex`), and typed value helpers (`SqlValue`, `SqlValueExt`, `FromSqlValue`, `opt_param`, `sql_params!`).
  - `wasi_cloud::config`: runtime config lookup (`get`, `get_all`, `get_or`, `get_required`).
  - `wasi_cloud::logging`: structured WASI logging (`Level`, `log`, `log_fmt`, `trace`/`debug`/`info`/`warn`/`error`/`critical`, `wasi_log!`).
  - `wasi_cloud::blobstore`: object storage containers and streaming transfers (`Container`, `ObjectId`, `ContainerMetadata`, `ObjectMetadata`, `ObjectNameStream`, `IncomingValue`, `IncomingValueStream`, `OutgoingValue`, `OutgoingValueWriter`, `BlobError`).
  - `wasi_cloud::messaging`: publish/subscribe and request-reply messaging (`Client`, `Message`, `RequestOptions`, `MessagingHandler`, `export_messaging_handler!`, `messaging_handler!`, `MessagingError`).
  - `wasi_cloud::tracing`: WASI OpenTelemetry tracing (`outer_span_context`, `on_start`, `on_end`, `SpanGuard`, `SpanContext`, `SpanData`, `SpanKind`, `SpanEvent`, `SpanStatus`).
  - `wasi_cloud::metrics` & `wasi_cloud::logs`: WASI OpenTelemetry metrics export (`export`, `ResourceMetrics`, `Metric`, `MetricData`) and structured log emission (`on_emit`, `OtelLogRecord`).

## Feature Gates

- `default = ["runtime", "std"]`
- `std`: enables `std` support in `cordis-package-wasm` and optional `serde_json/std`; disable with `--no-default-features` for `#![no_std]` + `alloc` builds.
- `runtime`: enables `plugin`, `rpc`, `runtime`, `prelude`, and `wit-bindgen` guest bindings for `cordis:plugin@1.0.0` (implies `std`).
- `ssr`: enables `ssr` DTOs and `rpc::ssr` host service wrappers.
- `json`: enables `serde_json` body/KV helpers (`Request::json`, `Request::json_bounded`, `Response::json`, `Json` extractor, `wasi_cloud::kv` JSON helpers).
- `http`: enables optional `http` crate interop (`http_interop`: `wasi_http::http`, `TryFrom` conversions, `headers_from_http_map`, `headers_to_http_map`, and `IntoResponse` impls; implies `std`).
- `wasi-http`: enables `wasi:http/proxy@0.2.0` WIT bindings on `wasm32` targets for inbound handlers and outbound requests.
- `wasi-cloud`: enables `wasi:keyvalue`, `cordis:sql`, `wasi:config`, `wasi:logging`, `wasi:blobstore`, `wasi:messaging`, and `wasi:otel` (`tracing`, `metrics`, `logs`) WIT bindings on `wasm32` targets.

## Verification

```bash
cargo test --locked -p cordis-package-sdk --all-targets
cargo clippy --locked -p cordis-package-sdk --target wasm32-wasip2 --all-features -- -D warnings
cargo clippy --locked -p cordis-package-sdk --no-default-features --target wasm32-wasip2 --lib -- -D warnings
```

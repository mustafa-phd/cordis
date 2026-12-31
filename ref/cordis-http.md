# `crates/cordis-http` — Line-by-Line Reference Documentation

> **Crate**: `cordis-http` (`crates/cordis-http/`)
> **Safety**: `#![forbid(unsafe_code)]` (`crates/cordis-http/src/lib.rs:1`)
> **Role**: Asynchronous HTTP/1.1 & HTTP/2 client service (`std:http`) built on `ntex`, providing SSRF-protected DNS/IP pinning, post-quantum-ready `rustls` TLS/mTLS, HTTP/HTTPS/SOCKS4/SOCKS4a/SOCKS5/SOCKS5h proxies, Unix domain sockets, streaming request/response bodies and trailers, bounded compression/decompression, retries with sharded budgets, SSE parsing, and `wasm32` compilation compatibility.

---

## Submodule Documentation Index

| Document | Covered Files | Scope |
| --- | --- | --- |
| [`ref/cordis-http/primitives.md`](./cordis-http/primitives.md) | `src/addr.rs`, `src/error.rs`, `src/url.rs`, `src/headers.rs`, `src/settings.rs` | Zero-alloc IP/port parsing, typed error taxonomy, URL resolution & redaction, `HttpHeaders`/`HeaderPatch`/`HeaderReplay`, `HttpConfig`/`RequestConfig` & validation |
| [`ref/cordis-http/body-multipart-sse.md`](./cordis-http/body-multipart-sse.md) | `src/body/{mod,request,response}.rs`, `src/multipart.rs`, `src/sse.rs` | `RequestBody`, `ResponseBody`, `HttpResponse`, `ChunkBatch`, zero-copy `bytes`↔`ntex::util::Bytes`, multipart builder/streamer, WHATWG SSE parser |
| [`ref/cordis-http/client-retry-proxy.md`](./cordis-http/client-retry-proxy.md) | `src/client.rs`, `src/retry.rs`, `src/proxy.rs` | `Http` service (`std:http`), `RequestBuilder`, `HttpFetchEvent` cascade, redirects, retries/backoff/sharded budget, proxy URL parsing, CIDR & `HostPatternSet` |
| [`ref/cordis-http/security.md`](./cordis-http/security.md) | `src/security/{mod,ssrf,dns,tls}.rs` | SSRF policy/hostname checks, singleflight `SsrfDnsCache` & custom `DnsResolver`, `HttpTlsConfig`, `SecretBytes`, PQ `rustls` provider & multi-tier TLS cache |
| [`ref/cordis-http/codec.md`](./cordis-http/codec.md) | `src/codec/{mod,compress,decoders}.rs` | Pooled gzip/deflate/brotli/zstd compression & decompression, multi-layer streaming, bomb/ratio/frame budgets, `spawn_blocking` offload |
| [`ref/cordis-http/transport.md`](./cordis-http/transport.md) | `src/transport/{mod,h1_wire,proxy_wire}.rs`, `src/transport/trailer_wire/{mod,framing}.rs`, `src/transport/native/{mod,connect,errors,fetch,pool}.rs` | `HttpTransport` trait, `WasmStubTransport`, H1 framing state machine, HTTP/CONNECT/SOCKS wire connectors, H1/H2 trailer wire filter & SipHash registry, ntex worker pool, Happy Eyeballs, UDS, h2c, error classification |
| [`ref/cordis-http/tests.md`](./cordis-http/tests.md) | `tests/perf_bench.rs`, `tests/suite/{main,common,core,insights_regression,security_and_proxy,socks_and_perf,sse,trailers,transport}.rs` | Test harnesses, mock servers/proxies, PKI fixtures, performance benchmarks, and full coverage map across all 9 integration suites |

---

## Crate Manifest, README, and Entry Point

### `crates/cordis-http/Cargo.toml` (50 lines)
- **Package**: `cordis-http` v0.1.0, edition 2024.
- **Features**:
  - `default = ["tls", "compression"]`
  - `tls = ["dep:rustls", "dep:rustls-pemfile", "dep:rustls-native-certs", "dep:webpki-roots", "ntex?/rustls"]`
  - `compression = ["dep:flate2", "dep:brotli", "dep:zstd"]`
  - `json = ["dep:serde_json"]`
- **Core dependencies (all targets)**: `cordis-core`, `cordis-integrity`, `cordis-spec`, `base64`, `bytes`, `futures-util`, `httpdate`, `postcard`, `serde`, `serde_urlencoded`, `url`, `zeroize` (with `derive`), plus optional `flate2`, `brotli`, `zstd`, `serde_json`.
- **Native-only dependencies (`[target.'cfg(not(target_arch = "wasm32"))'.dependencies]`)**: `getrandom`, `ntex` (`tokio` feature, `default-features = false`), `ntex-httparse`, `socket2`, `tokio` (`rt`, `sync`, `time`, `net`), plus optional `rustls` (`aws_lc_rs`, `std`, `tls12`), `rustls-pemfile`, `rustls-native-certs`, `webpki-roots`.
- **Dev-dependencies**: `tokio` (`full`), `serde_json`, `rcgen`, `flate2`, `brotli`, `zstd`.
- **Rationale**: Keeping `ntex`, `tokio`, `socket2`, and `rustls` under `not(target_arch = "wasm32")` allows `cordis-package-wasm` and guest WASM crates to reuse `HttpHeaders`, `HttpConfig`, `HttpError`, `RequestBody`, `ResponseBody`, `ProxyConfig`, and URL/SSRF helpers without pulling native networking into `wasm32`.

### `crates/cordis-http/README.md` (16 lines)
- Concise overview of `cordis-http` (`std:http` service), feature flags (`default`, `tls`, `compression`, `json`), and key capabilities (ntex worker pool, SSRF/DNS pinning, PQ-ready TLS/mTLS, proxies, UDS, trailers, decompression budgets, retries, SSE).

### `crates/cordis-http/src/lib.rs` (208 lines)
- **Crate attribute**: `#![forbid(unsafe_code)]` (`L1`).
- **Internal macros & utilities**:
  - `byte_table!` (`L3-12`): `const`-evaluates `[bool; 256]` lookup tables at compile time for zero-branch ASCII validation in `url.rs` and `headers.rs`.
  - `builder_opt!` (`L14-27`), `builder_val!` (`L29-37`), `builder_str!` (`L39-44`): Declarative macros generating repetitive fluent setter methods on `HttpConfig`, `RequestConfig`, `RequestBuilder`, `HttpTlsConfig`, `RetryConfig`, `ProxyConfig`, and `NtexTransportConfig`.
  - `select_either` (`L46-52`): Lightweight `poll_fn` racing two pinned futures without `tokio::select!` macro overhead; used for abort/timeout racing in `client.rs`, `body/response.rs`, `security/dns.rs`, and `transport/native/*`.
  - `trim_ascii_fast` (`L54-60`): Byte-indexed ASCII whitespace trimmer avoiding UTF-8 char boundary scanning on hot paths.
  - `define_key_lookup!` (`L62-101`): Generates trait-object-based zero-allocation `HashMap`/`LruCache` lookup (`Borrow<dyn Trait + 'a>`) for owned/borrowed composite keys (`BudgetKey`/`BudgetKeyRef`, `ClientPoolKey`/`ClientPoolKeyRef`, `AuthorityKey`/`AuthorityKeyRef`).
  - `AsciiStr<'a>` (`L103-113`) & `hash_ascii_lower` (`L115-124`): Case-insensitive ASCII equality/hashing without allocating a lowercased `String` (used by `BudgetKeyRef` and `AuthorityKeyRef`).
- **Module tree** (`L126-140`): `addr`, `body`, `client`, `pub mod codec` (`cfg(feature = "compression")`), `error`, `headers`, `pub mod multipart`, `proxy`, `retry`, `pub mod security`, `settings`, `sse`, `transport`, `url`.
- **Re-exports** (`L141-169`):
  - Flattens the public API at crate root (`Http`, `HttpConfig`, `RequestConfig`, `RequestBuilder`, `HttpResponse`, `RequestBody`, `ResponseBody`, `HttpHeaders`, `HeaderPatch`, `HttpError`, `HttpErrorCode`, `ProxyConfig`, `HostPatternSet`, `IpRange`, `RetryConfig`, `SseStream`, `Form`, `Part`, `HttpTransport`, `NtexHttpTransport`, `SsrfDnsCache`, `HttpTlsConfig`, etc.).
  - Compatibility aliases: `pub use self as config;` (`L141`) and `pub use security as ssrf;` (`L160`).
- **`config_schema()`** (`L171-208`): `LazyLock<cordis_spec::SchemaType>` describing `HttpConfig` for `cordis-cli`'s manifest/config validation (`crates/cordis-cli/src/wasm_host/manifest.rs:177`). Covers `base_url`, `headers`, `timeout_ms`, `connect_timeout_ms`, `headers_timeout_ms`, `body_timeout_ms`, `keep_alive`, `pool_idle_timeout_ms`, `pool_max_idle_per_host`, `max_redirects`, `max_body_bytes`, `max_decompression_ratio`, `auto_decompress`, `https_only`, `block_private_ips`, `allow_loopback`, `capture_trailers`, `http_version`, `unix_socket`, `tcp_nodelay`, `local_address`, `tcp_keepalive`, `proxy`, `retry`, `tls`.

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### Complete Directory & File Tree (43 Files)

```text
crates/cordis-http/
├── Cargo.toml                              # Crate manifest & feature gates (tls, compression, json)
├── README.md                               # High-level crate summary
├── src/
│   ├── lib.rs                              # #![forbid(unsafe_code)], internal macros, module tree, re-exports, config_schema()
│   ├── addr.rs                             # Zero-alloc IPv4/IPv6/port parsers & host:port splitter
│   ├── error.rs                            # ConfigValidationError, HttpErrorCode (18 variants), HttpErrorMeta, HttpError
│   ├── url.rs                              # MIME table, lenient percent decode, postcard helpers, URL resolution & credential/query redaction, TlsSlotCache
│   ├── headers.rs                          # HttpHeaders (ntex HeaderMap on native / HashMap on wasm32), HeaderPatch, HeaderReplay, validators
│   ├── settings.rs                         # HttpConfig, RequestConfig, RedirectMode/Hop/Action/Hook, HttpVersionPolicy, TcpKeepaliveConfig, validators
│   ├── multipart.rs                        # Multipart Form & Part builders, buffered/streaming MultipartStream
│   ├── sse.rs                              # WHATWG EventSource parser (SseConfig, SseEvent, SseStream)
│   ├── client.rs                           # Http service (std:http), RequestBuilder, HttpFetchEvent cascade, HopCtx, redirect & retry loops
│   ├── retry.rs                            # RetryConfig, ResolvedRetryPolicy, RetryClassifier, sharded RetryBudgetMap, Retry-After & jittered backoff
│   ├── proxy.rs                            # ProxyConfig, ProxyScheme, ResolvedProxy (zeroized), IpRange, HostPatternSet, CompiledProxy
│   ├── body/
│   │   ├── mod.rs                          # HttpVersion, CompressionEncoding, BoxByteStream, TrailersFuture, ChunkBatch, bytes↔ntex zero-copy, maybe_decompress_response
│   │   ├── request.rs                      # RequestBody (Empty/Bytes/NativeBytes/Stream/NativeStream + optional trailers)
│   │   └── response.rs                     # ResponseBody (cancel/deadline/size-budget/trailers) & HttpResponse
│   ├── security/
│   │   ├── mod.rs                          # Re-exports ssrf, dns, tls
│   │   ├── ssrf.rs                         # SsrfError, SSRF_BLOCKED_PREFIX, hostname normalization & policy checks (wrapping cordis-integrity)
│   │   ├── dns.rs                          # DnsResolver trait, SharedDnsResolver, DnsCacheConfig, singleflight SsrfDnsCache
│   │   └── tls.rs                          # SecretBytes, TlsVersion, ClientIdentity, HttpTlsConfig, PQ CryptoProvider, multi-tier validated TLS cache
│   ├── codec/                              # #[cfg(feature = "compression")]
│   │   ├── mod.rs                          # decompress_bytes, decompress_bytes_layers, decompress_stream, wrap_response, offload helpers
│   │   ├── compress.rs                     # Pooled gzip/deflate/brotli/zstd compress_bytes* and compress_stream*
│   │   └── decoders.rs                     # PooledCodec, Budget, FrameStats, GzParser, StreamDecoder, single/multi-frame zstd & deflate
│   └── transport/
│       ├── mod.rs                          # FetchInit, FetchFuture, HttpTransport trait, WasmStubTransport, default_transport()
│       ├── h1_wire.rs                      # CursorBuf, H1Framing, WriteBufs/ReadBufs, H1Phase, drive_h1_framing state machine
│       ├── proxy_wire.rs                   # WireTypedError, ProxyOriginPrefix, ConnectCodec, ProxyBase, HttpProxy/ProxyConnect/SocksProxy connectors
│       ├── trailer_wire/
│       │   ├── mod.rs                      # TrailerRegistry (SipHash-2-4 slab), TrailerWireFilter (H1/H2 req+resp trailers), TrailerWireConnector
│       │   └── framing.rs                  # INTERNAL_TRAILER_ID_HEADER, HPACK literal trailer encoder, H2/H1 trailer framing, anti-spoof head writer
│       └── native/                         # #[cfg(not(target_arch = "wasm32"))]
│           ├── mod.rs                      # NtexTransportConfig, NtexHttpTransport, lazy worker pool, backpressure, graceful shutdown
│           ├── connect.rs                  # interleave_addrs, happy_eyeballs_race, connect_tcp_with_options, HappyEyeballs/UDS/H2PriorKnowledge/RequireHttp2 connectors
│           ├── errors.rs                   # Rustls/DecodeError/io::Error/ClientError/PayloadError → typed HttpErrorCode classifiers
│           ├── fetch.rs                    # execute_fetch: DNS/SSRF/proxy/pin resolution, client lookup, H1/H2 body & trailer streaming, stale-retry
│           └── pool.rs                     # TcpSocketOptions, ClientPoolKey, AuthorityTargets (min-heap LRU), WorkerEnv, active_dns L1/L2 cache
└── tests/
    ├── perf_bench.rs                       # Microbenchmarks & regression guards (headers, proxy, URL, TLS cache, codecs, H1 framing, pooling)
    └── suite/
        ├── main.rs                         # Single integration test binary entry point declaring 8 test modules
        ├── common.rs                       # RouteServer, TestServer, KeepAliveServer, ForwardProxy, CONNECT proxy, PKI/compression helpers, macros
        ├── core.rs                         # Unit/integration tests for errors, headers, URL, retries, config, codecs, TLS bounds, DNS
        ├── insights_regression.rs          # 20 targeted regression tests for past security/perf/correctness findings
        ├── security_and_proxy.rs           # SSRF, DNS singleflight/rebinding, HTTP/HTTPS proxy, CONNECT, framing floods, custom DnsResolver
        ├── socks_and_perf.rs               # SOCKS4/4a/5/5h handshakes, TLS SNI over SOCKS5, lazy HeaderReplay redirects
        ├── sse.rs                          # SSE framing, 1-byte splits, BOM, limits, JSON, TCP streaming, compressed SSE budget exemption
        ├── trailers.rs                     # H1/H2 request+response trailers, anti-spoof, keep-alive isolation, HTTP/1.0 gating, capture_trailers(false)
        └── transport.rs                    # Worker pool, timeouts, aborts, redirects, streaming uploads, mTLS/PQ, H2/h2c, UDS, backpressure, TCP options, L1 DNS
```

### Intra-Crate Request Lifecycle & Module Communication

```text
Caller (Http::get/post/request / RequestBuilder::send)
  │
  ▼
client.rs (Http::request_inner)
  ├─ 1. Merge HttpConfig (compiled base + cordis-core intercepts + per-request overrides)
  ├─ 2. Validate config (settings::validate_http_config_full, unix_socket, tcp_keepalive, TLS)
  ├─ 3. Resolve URL (url::resolve_url_with_base) & assemble HttpHeaders + lazy HeaderReplay
  ├─ 4. Outer Retry Loop (retry::resolve_retry_policy, RetryBudgetMap::record, parse_retry_after, compute_backoff_delay)
  │     │
  │     ▼
  │   client.rs (Http::run_fetch_hops) — Redirect Loop (RedirectMode::Follow/Manual/Error + RedirectHook)
  │     ├─ Check scheme (http/https), https_only, unix_socket cross-origin confinement
  │     ├─ Strip sensitive headers (Authorization/Cookie/Proxy-Authorization) on cross-origin hops
  │     ├─ Resolve proxy (proxy::CompiledProxy::resolve_for / ProxyConfig::resolve_for)
  │     ├─ Emit cordis-core HttpFetchEvent ("http/fetch", AsyncCascadeMode) if listeners exist
  │     │   └─ Default handler invokes transport::HttpTransport::fetch (or NtexHttpTransport::fetch_with_replay)
  │     ▼
  │   transport/native/mod.rs (NtexHttpTransport)
  │     ├─ Lazily spawn N single-threaded ntex worker threads (mpsc bounded queue + Semaphore in-flight cap)
  │     ├─ Route by authority hash (sticky per-host worker affinity for pool locality)
  │     ├─ Acquire worker permit & enqueue WorkerCmd::Fetch (honoring AbortSignal & headers_timeout)
  │     ▼
  │   transport/native/fetch.rs (execute_fetch on ntex worker thread)
  │     ├─ Active DNS cache lookup (pool::WorkerEnv::active_dns: worker-local L1 → shared L2 CustomDnsCacheMap)
  │     ├─ Resolve target & proxy IPs via security::SsrfDnsCache (singleflight + SSRF IP/hostname filtering)
  │     ├─ Pin authority IP in pool::AuthorityTargets (min-heap LRU with pin_ttl)
  │     ├─ Get or build pooled ntex::client::Client (pool::get_or_build_client keyed by ClientPoolKey)
  │     │   └─ Connector stack (connect.rs / proxy_wire.rs / trailer_wire/):
  │     │        TCP (socket2 options + Happy Eyeballs) or UDS
  │     │        → Proxy (HttpProxyConnector / ProxyConnectConnector / SocksProxyConnector)
  │     │        → TLS (security::tls cached rustls::ClientConfig, PQ provider, ALPN)
  │     │        → HttpVersionPolicy (H2PriorKnowledgeConnector / RequireHttp2Connector)
  │     │        → TrailerWireConnector (H1/H2 trailer capture & injection + anti-spoof)
  │     ├─ Send request (with 1 stale-keepalive retry for replayable bodies)
  │     └─ Return HttpResponse (inline ≤64 KiB buffered fast path OR bounded channel streaming ResponseBody + TrailersRx)
  │
  ▼
client.rs (HopCtx::finalize)
  ├─ Attach overall deadline guard (ResponseBody::wrap_deadline)
  ├─ Exempt implicit default max_body_bytes for text/event-stream (SSE)
  └─ Wrap response with codec::wrap_response (body::maybe_decompress_response) if auto_decompress enabled
```

### Cross-Crate Workspace Consumers (Read-Only Audit)

| Consumer Crate | Integration Points | Symbols Consumed from `cordis-http` |
| --- | --- | --- |
| **`crates/cordis-server`** | `Cargo.toml` (`default-features = false`, forwards `tls` & `compression`), `src/lib.rs`, `src/protocol.rs`, `src/tls.rs`, `src/http/{mod,accept,cookie,sse}.rs`, `src/middleware/{acl,forwarded,static_files}.rs`, `src/request/{mod,body}.rs`, `src/response/{mod,body}.rs`, `src/server/{mod,ntex,dispatch/mod}.rs` | `HttpHeaders`, `CompressionEncoding`, `TlsVersion`, `pq_crypto_provider`, `parse_pem_certs`, `HostPatternSet`, `IpRange`, `parse_ip`, `normalize_ip`, `mime_type_for_path`, `is_valid_http_token`, `is_valid_http_field_value`, `sanitize_header_value`, `decode_percent_lenient`, `decode_percent_strict`, `parse_port_bytes`, `iter_content_encoding_tokens`, `bytes_to_native`, `native_to_bytes`, `NativeBytesWriter`, `ChunkBatch`, `codec::{compress_bytes_offload_native, compress_stream_native, decompress_bytes_layers, decompress_stream}` |
| **`crates/cordis-package-wasm`** | `Cargo.toml` (optional `dep:cordis-http` via `bridge-http`/`wasi-http`), `src/bridges/net/{http.rs,server/routing.rs}`, `src/runtime/{http_policy.rs,store/policy.rs}`, `src/runtime/wasi_http/{mod,body,fields,lift,outbound,resources}.rs` | `Http`, `HttpConfig`, `RequestConfig`, `HttpResponse`, `RequestBody`, `ResponseBody`, `BoxByteStream`, `Bytes`, `HttpHeaders`, `HeaderPatch`, `HttpError`, `HttpErrorCode`, `TrailersFuture`, `ready_trailers`, `RedirectAction`, `RedirectMode`, `is_valid_http_token`, `is_blocked_ip_for_policy`, `is_blocked_hostname_for_policy` |
| **`crates/cordis-cli`** | `Cargo.toml` (optional `dep:cordis-http` via `http` feature; forwards `json`), `src/runtime/mod.rs`, `src/wasm_host/manifest.rs` | `Http`, `HttpConfig`, `config_schema()` (for `@cordisjs/http` / `http` service config validation) |

---

## Part 3 — Consolidated Exaggerated, Over-Engineered, Duplicated & Redundant Code Findings

Every finding below was verified directly against `crates/cordis-http/` source lines. No source files were modified.

### 1. Dual-State Configuration Fields on `RequestConfig`
- **Locations**: `crates/cordis-http/src/settings.rs:284-296, 301, 315, 332-334` and `crates/cordis-http/src/client.rs:254-257`
- **Observation**: `RequestConfig` embeds `pub config: HttpConfig` yet also declares four separate top-level fields (`redirect`, `block_private_ips`, `allow_loopback`, `https_only`) that duplicate fields inside `HttpConfig`. This requires a special `dual:` macro arm (`settings.rs:301`), manual setter duplication (`https_only` at `settings.rs:332-334`), and runtime reconciliation via `.or(...)` in `Http::request_inner` (`client.rs:254-257`).
- **Recommendation**: Store these four options solely inside `RequestConfig.config` (exposing setters that mutate `self.config.*`) or remove them from `HttpConfig` if they are request-only, eliminating the dual-write synchronization hazard.

### 2. Triplicated HTTP/1.1 Chunked Framing State Machine
- **Locations**:
  - `crates/cordis-http/src/transport/h1_wire.rs:310-353` (`scan_chunked_run`)
  - `crates/cordis-http/src/transport/h1_wire.rs:415-440` (chunked phase inside `drive_h1_framing`)
  - `crates/cordis-http/src/transport/trailer_wire/mod.rs:196-244` (`scan_single_read_chunked`)
- **Observation**: Hex chunk-size parsing, chunk-extension skipping, `0`-chunk detection, CRLF validation, and trailer-end scanning are implemented three separate times across two files with subtle differences in edge-case handling.
- **Recommendation**: Extract a single reusable `parse_chunk_size_line` + chunk-body scanner helper in `h1_wire.rs` shared by `scan_chunked_run`, `drive_h1_framing`, and `scan_single_read_chunked`.

### 3. Duplicated Header-Processing Logic in `TrailerWireFilter`
- **Locations**: `crates/cordis-http/src/transport/trailer_wire/mod.rs:391-426` (`H1ReadHooks::on_head`) vs `crates/cordis-http/src/transport/trailer_wire/mod.rs:591-696` (fast-path loop in `TrailerWireFilter::process_read_buf`)
- **Observation**: `process_read_buf` duplicates `parse_h1_response_head`, 1xx skipping, HTTP/1.0 gating, `Content-Length` handling, `capture_trailers` bypass, and `write_head_with_trailer_id` logic from `H1ReadHooks::on_head` solely to avoid copying into `CursorBuf` when the entire response arrives in one read buffer.
- **Recommendation**: Refactor `parse_h1_response_head` + head-dispatch into one shared helper taking a slice and `ReadBufs`, letting both the zero-copy fast path and `H1ReadHooks::on_head` call it.

### 4. Duplicate Timeout + Abort Racing Helpers
- **Locations**: `crates/cordis-http/src/transport/native/mod.rs:336-340` (`race_caller`) vs `crates/cordis-http/src/transport/native/fetch.rs:36-40` (`run_with_timeout_and_abort`)
- **Observation**: Both functions implement the identical pattern of racing a future against an optional timeout and an optional `AbortSignal`, differing only in `tokio::time::timeout` vs `ntex::time::timeout`.
- **Recommendation**: Consolidate into one helper (or parameterize over the timer) to prevent subtle divergence in abort-vs-timeout precedence.

### 5. Duplicated `HeaderPatch::apply_to` vs `HeaderPatch::apply_to_unique`
- **Locations**: `crates/cordis-http/src/headers.rs:455-496` (`apply_to_unique`) vs `crates/cordis-http/src/headers.rs:497-559` (`apply_to`)
- **Observation**: Both methods compile/apply `HeaderPatchOp::{Set, Append, Omit}` against `HttpHeaders` with nearly identical native (`ntex::http::HeaderMap`) and non-native (`HashMap`) branches. `apply_to_unique` exists only as a micro-optimization to avoid checking `Arc::make_mut` twice when the target `HttpHeaders` is already uniquely owned.
- **Recommendation**: Unify into a single internal `apply_to_map(&self, map: &mut HeaderMapInner)` called by both `apply_to` (after `Arc::make_mut`) and `apply_to_unique`.

### 6. Duplicated `run_batch` `!eof` vs `eof` Branches in `DecompressWork`
- **Locations**: `crates/cordis-http/src/codec/mod.rs:59-91`
- **Observation**: Both branches iterate through `self.decoders` layers, swap `cur`/`next` buffers, and call `push_into` / `finish_into` with duplicated slab-allocation and error-handling boilerplate.
- **Recommendation**: Combine into a single loop that runs `push_into` when `!cur.is_empty()` and `finish_into` when `eof`, shrinking `run_batch` by ~40%.

### 7. Redundant `Bytes`/`NativeBytes` and `Stream`/`NativeStream` Dual-Variant Boilerplate
- **Locations**: `crates/cordis-http/src/body/request.rs:13-38, 97-149, 187-224` and `crates/cordis-http/src/transport/native/fetch.rs:175-248, 306-310`
- **Observation**: Because `bytes::Bytes` and `ntex::util::Bytes` are distinct types (despite `bytes_to_native` / `native_to_bytes` already providing O(1)/zero-copy conversion in `body/mod.rs:15-31`), `RequestBody` maintains 4 non-empty variants (`Bytes`, `NativeBytes`, `Stream`, `NativeStream`), duplicating every match arm in `with_trailers`, `has_trailers`, `take_trailers`, `take_stream`, `take_native_stream`, `content_length`, `as_bytes`, `default_content_type`, and `execute_fetch`.
- **Recommendation**: Normalize buffered payloads to a single internal representation on construction (or collapse the trailer-handling helpers via a shared internal struct `{ payload, trailers }`).

### 8. Hand-Rolled Fast-Path URL Parsers Duplicating `url::Url::parse`
- **Locations**:
  - `crates/cordis-http/src/proxy.rs:144-228` (`ResolvedProxy::from_url_fast` vs `from_url_slow`)
  - `crates/cordis-http/src/url.rs:238-280` (`try_fast_sanitize_http_url` vs `Url::parse` fallback in `sanitize_url`)
- **Observation**: Over 120 lines of manual scheme/userinfo/host/port/bracketed-IPv6 byte scanning exist solely to avoid `url::Url::parse` on common HTTP(S) URLs, requiring dedicated parity regression tests (`tests/suite/insights_regression.rs`) to catch divergence on edge cases (percent-encoded userinfo, trailing dots, port defaults, IPv6 brackets).
- **Recommendation**: Benchmark whether `url::Url::parse` is actually on any hot path (proxy configs are already compiled once into `CompiledProxy`, and `sanitize_url` is primarily on error/logging paths); remove `from_url_fast` / `try_fast_sanitize_http_url` if the microbenchmark delta is negligible.

### 9. Over-Engineered Multi-Tier TLS Cache with Custom `DigestHasher` and 16-Stripe Hit Counters
- **Locations**: `crates/cordis-http/src/security/tls.rs:254-447`
- **Observation**: Caching at most 64 `Arc<rustls::ClientConfig>` entries uses: (a) a custom `DigestHasher` (`L259-282`), (b) 16 cache-line-padded `PaddedAtomicU64` hit stripes (`L255-285`), (c) a global `SNAP_EPOCH` + `Arc<TlsSnapshot>` cloned into thread-local `TlTlsCache` (`L298-305`), (d) a `Mutex<TlsCacheState>` with manual LRU eviction, and (e) a second per-`HttpTlsConfig` `OnceLock<[u8; 32]>` `DigestCache` (`L112-126`).
- **Recommendation**: Since `rustls::ClientConfig` is only looked up on cold TLS handshakes (rare relative to pooled requests), a single `RwLock<LruCache<TlsCacheKey, Arc<RustlsClientConfig>>>` with one `AtomicU64` hit counter would eliminate ~150 lines of subtle epoch/snapshot synchronization.

### 10. Manual SipHash-2-4 Implementation in `TrailerRegistry`
- **Locations**: `crates/cordis-http/src/transport/trailer_wire/mod.rs:42-73` (`sipround`, `siphash24_u64`)
- **Observation**: `TrailerRegistry` hand-implements SipHash-2-4 to MAC 64-bit `(slot_idx, generation)` tokens into 128-bit anti-spoof header IDs, even though `cordis-integrity` (BLAKE3) and `std::collections::hash_map::RandomState` (which is SipHash-1-3) are already in the dependency tree.
- **Recommendation**: Replace the hand-rolled SipHash-2-4 with `cordis_integrity::blake3_hash` (truncated to 8 bytes with a keyed 16-byte secret) or `std::hash::BuildHasher` on a `RandomState`, removing 32 lines of custom crypto primitives.

### 11. Redundant Zeroization Layers on `ResolvedProxy`
- **Locations**: `crates/cordis-http/src/proxy.rs:91-125`
- **Observation**: `ResolvedProxy` stores `auth_header: Option<Zeroizing<String>>`, `socks_username: Option<Zeroizing<String>>`, and `socks_password: Option<Zeroizing<String>>` — all of which already zeroize on drop via `Zeroizing<T>`. Yet `ResolvedProxy` additionally implements `Zeroize`, `ZeroizeOnDrop`, an inherent `pub fn zeroize(&mut self)`, AND a manual `impl Drop` calling `self.zeroize()`.
- **Recommendation**: Keep only `Zeroizing<String>` fields (plus `Zeroize`/`ZeroizeOnDrop` if an explicit `zeroize()` method is desired for `host` too, without the redundant inherent wrapper).

### 12. Redundant Module, Builder, and Method Aliases
- **Locations**:
  - `crates/cordis-http/src/lib.rs:141, 160`: `pub use self as config;` and `pub use security as ssrf;`
  - `crates/cordis-http/src/headers.rs:129, 144-146`: `has` (alias for `contains`), `get_first` (alias for `get`), `delete` (alias for `remove_discard`)
  - `crates/cordis-http/src/settings.rs:215`: `with_tls` and `with_proxy` duplicating `tls` and `proxy`
- **Recommendation**: Deprecate and consolidate onto one canonical name per operation in a future minor release.

### 13. Unreachable / Dead / Redundant Code & Validation Paths
- **`crates/cordis-http/src/codec/decoders.rs:526`**: `Self::DeflateInit(_) => Ok((0, false))` inside the `_ =>` arm of `StreamDecoder::push_into` is unreachable because `Self::DeflateInit(_)` is already matched at `L497`.
- **`crates/cordis-http/src/transport/proxy_wire.rs:448`**: `_ => return Err(...)` in `SocksProxyConnector::call` is unreachable because `SocksProxyConnector` is only constructed for `ProxyScheme::Socks4 | Socks4a | Socks5 | Socks5h`.
- **`crates/cordis-http/src/client.rs:409`**: `Err(HttpError::config_error("request state exhausted"))` after `for attempt in 0..=max_retries` is unreachable because the loop always returns on `attempt == max_retries` or earlier.
- **`crates/cordis-http/src/transport/native/fetch.rs:145`**: `no_ka` checks `has_req_trailers` even though `force_close` at `L144` already includes `has_req_trailers` and `no_ka` is OR'd with `force_close`.
- **`crates/cordis-http/src/transport/native/connect.rs:268-270`**: `H2PriorKnowledgeFilter::process_read_buf` re-implements `h1_wire::move_read_bytes` inline instead of calling it.
- **`crates/cordis-http/src/security/tls.rs:451-507` vs `crates/cordis-http/src/settings.rs:395-407`**: `validate_http_config_full` duplicates empty CA/client-cert/key checks that `build_rustls_client_config` performs immediately afterward (and only matters when `tls` feature is disabled).
- **`crates/cordis-http/src/headers.rs:574-601` (`HeaderReplay::rebuild`) vs `crates/cordis-http/src/client.rs:274-345`**: `HeaderReplay` duplicates the initial header-layering sequence (base headers + `HeaderPatch` + default `Content-Type` + `Accept-Encoding` + `Host`) for redirect replays.
- **`crates/cordis-http/tests/suite/trailers.rs:13-74` (`read_h1_request_with_trailers`) vs `crates/cordis-http/tests/suite/common.rs:954-972` (`read_http_request` + `read_chunked_wire_step`)**: Test helper duplicates chunked HTTP/1.1 request reading already provided in `common.rs`.

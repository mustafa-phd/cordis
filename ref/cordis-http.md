# `crates/cordis-http` — Line-by-Line Reference Documentation

> **Crate**: `cordis-http` (`crates/cordis-http/`)
> **Safety**: `#![forbid(unsafe_code)]` (`crates/cordis-http/src/lib.rs:1`)
> **Role**: Asynchronous HTTP/1.1 & HTTP/2 client service (`std:http`) built on `ntex`, providing SSRF-protected DNS/IP pinning, post-quantum-ready `rustls` TLS/mTLS (with `TlsPinScope` SPKI pinning), HTTP/HTTPS/SOCKS4/SOCKS4a/SOCKS5/SOCKS5h proxies, Unix domain sockets, RFC 9111 HTTP caching, HTTP 101 connection upgrades (releasing worker permits on handoff), synchronous 1xx `on_informational` hooks, optional `HttpTiming` phase breakdown, `data:`/`file:` URLs, streaming request/response bodies and trailers, bounded compression/decompression, retries with sharded budgets, SSE parsing, and `wasm32` compilation compatibility.

---

## Submodule Documentation Index

| Document                                                                       | Covered Files                                                                                                                                                   | Scope                                                                                                                                                                                                                                                           |
| ------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`ref/cordis-http/primitives.md`](./cordis-http/primitives.md)                 | `src/addr.rs`, `src/error.rs`, `src/url.rs`, `src/headers.rs`, `src/settings.rs`                                                                                | Zero-alloc IP/port parsing, typed error taxonomy, URL resolution & redaction, `HttpHeaders`/`HeaderPatch`/`HeaderReplay`, `HttpConfig`/`RequestConfig` & validation                                                                                             |
| [`ref/cordis-http/body-multipart-sse.md`](./cordis-http/body-multipart-sse.md) | `src/body/{mod,charset,request,response,upgrade}.rs`, `src/multipart.rs`, `src/sse.rs`                                                                                                                                                                  | `RequestBody`, `ResponseBody`, `HttpResponse` (with opt-in `TlsInfo` and `HttpTiming` phase breakdown), `Upgraded` (101 bidirectional `AsyncRead`/`AsyncWrite`), charset decoding, `ChunkBatch`, zero-copy `bytes`↔`ntex::util::Bytes`, multipart builder/streamer (`Part::file`/`Form::file`), WHATWG SSE parser |
| [`ref/cordis-http/client-retry-proxy.md`](./cordis-http/client-retry-proxy.md) | `src/client.rs`, `src/cache/{mod,policy,store}.rs`, `src/local.rs`, `src/retry.rs`, `src/proxy.rs`                                                                                                                                                      | `Http` service (`std:http`), `RequestBuilder`, `HttpFetchEvent` cascade (with core admission epoch revalidation), RFC 9111 cache pipeline (`MemoryCacheStore`/`SharedCacheStore`), `data:`/`file:` URLs, redirects, retries/backoff/sharded budget, dynamic proxy routing, CIDR & `HostPatternSet`                |
| [`ref/cordis-http/security.md`](./cordis-http/security.md)                     | `src/security/{mod,ssrf,dns,tls}.rs`                                                                                                                                                                                                                    | SSRF policy/hostname checks, singleflight `SsrfDnsCache` & custom `DnsResolver`, `HttpTlsConfig`, `TlsInfo`, `TlsPinScope`, `SecretBytes`, PQ `rustls` provider & bounded TLS cache                                                                                                                            |
| [`ref/cordis-http/codec.md`](./cordis-http/codec.md)                           | `src/codec/{mod,compress,decoders}.rs`                                                                                                                                                                                                                  | Pooled gzip/deflate/brotli/zstd compression & decompression, multi-layer streaming, bomb/ratio/frame budgets, `spawn_blocking` offload                                                                                                                                                                         |
| [`ref/cordis-http/transport.md`](./cordis-http/transport.md)                   | `src/transport/{mod,h1_wire,proxy_wire}.rs`, `src/transport/trailer_wire/{mod,framing,h2_info}.rs`, `src/transport/native/{mod,connect,errors,fetch,pool}.rs`                                                                                           | `HttpTransport` trait, `WasmStubTransport`, unified zero-copy H1 framing & 1xx/101 upgrade handoff (releasing worker permits on 101), HTTP/CONNECT/SOCKS wire connectors, H1/H2 trailer & H2 info wire filter, ntex worker pool (`Rc<WorkerEnv>`, `LocalPermits`), `ConnectTimingStore`, Happy Eyeballs, UDS, h2c |
| [`ref/cordis-http/tests.md`](./cordis-http/tests.md)                           | `tests/perf_bench.rs`, `tests/suite/{main,cache,common,core,h2_conformance,informational,insights_regression,parity_regression,security_and_proxy,socks_and_perf,sse,timing,tls_info,trailers,transport,upgrade}.rs`                                    | Test harnesses, mock servers/proxies, PKI fixtures, RFC 9111 cache, 1xx informational, 101 upgrade, `HttpTiming`, RFC 9113 HTTP/2 conformance, `TlsInfo` capture, parity regressions, performance benchmarks, and full coverage map across all 16 integration suite files                                        |

---

## Crate Manifest, README, and Entry Point

### `crates/cordis-http/Cargo.toml`

- **Package**: `cordis-http` v0.1.0, edition 2024.
- **Features**:
  - `default = ["tls", "compression"]`
  - `tls = ["dep:rustls", "dep:rustls-native-certs", "dep:rustls-webpki", "dep:webpki-roots", "ntex/rustls"]`
  - `compression = ["dep:brotli", "dep:flate2", "dep:zstd"]`
  - `json = ["dep:serde_json"]`
- **Core dependencies (all targets)**: `base64`, `bytes` (`serde`), `cordis-core`, `cordis-integrity`, `cordis-spec`, `futures-util`, `httpdate`, `memchr`, `serde`, `serde_urlencoded`, `url`, `zeroize`, plus optional `serde_json` (`std`). (`percent-encoding` was dropped in favor of internal `decode_percent_*` helpers.)
- **Native-only dependencies (`[target.'cfg(not(target_arch = "wasm32"))'.dependencies]`)**: `cordis-integrity` (`fs-confinement`), `getrandom`, `ntex` (`tokio`), `ntex-httparse`, `socket2`, `tokio` (`fs`, `io-util`, `net`, `rt`, `sync`, `time`), plus optional `brotli`, `flate2`, `zstd`, `rustls`, `rustls-native-certs`, `rustls-webpki`, `webpki-roots`.
- **Dev-dependencies (native)**: `tokio` (`macros`, `test-util`).
- **Rationale**: Keeping `ntex`, `tokio`, `socket2`, `brotli`/`flate2`/`zstd`, and `rustls` under `not(target_arch = "wasm32")` allows `cordis-package-wasm` and guest WASM crates to reuse `HttpHeaders`, `HttpConfig`, `HttpError`, `RequestBody`, `ResponseBody`, `CacheControl`, `ProxyConfig`, and URL/SSRF helpers without pulling native networking into `wasm32`.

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
- **Module tree**: `addr`, `body`, `cache`, `client`, `pub mod codec` (`cfg(feature = "compression")`), `error`, `headers`, `local`, `pub mod multipart`, `proxy`, `retry`, `pub mod security`, `settings`, `sse`, `transport`, `url`.
- **Re-exports**:
  - Flattens the public API at crate root (`Http`, `HttpConfig`, `RequestConfig`, `RequestBuilder`, `HttpResponse`, `HttpTiming`, `RequestBody`, `ResponseBody`, `Upgraded`, `WireBytes`, `HttpHeaders`, `HeaderPatch`, `HttpError`, `HttpErrorCode`, `CacheConfig`, `CacheControl`, `CacheKey`, `CachedResponse`, `CacheMode`, `FreshnessDecision`, `HttpCacheStore`, `MemoryCacheStore`, `SharedCacheStore`, `ProxyConfig`, `ProxyResolver`, `HostPatternSet`, `IpRange`, `RetryConfig`, `SseStream`, `Form`, `Part`, `HttpTransport`, `NtexHttpTransport`, `SsrfDnsCache`, `HttpTlsConfig`, `IdentityHasher`, `IdentityBuildHasher`, etc.).
- **`config_schema()`**: `LazyLock<cordis_spec::SchemaType>` describing `HttpConfig` for `cordis-cli`'s manifest/config validation. Covers `base_url`, `headers`, `timeout_ms`, `connect_timeout_ms`, `headers_timeout_ms`, `body_timeout_ms`, `keep_alive`, `pool_idle_timeout_ms`, `pool_max_idle_per_host`, `max_redirects`, `max_body_bytes`, `max_decompression_ratio`, `auto_decompress`, `https_only`, `block_private_ips`, `allow_loopback`, `capture_trailers`, `capture_timing`, `http_version`, `unix_socket`, `tcp_nodelay`, `local_address`, `tcp_keepalive`, `proxy`, `retry`, `tls`.

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### Complete Directory & File Tree (57 Files)

```text
crates/cordis-http/
├── Cargo.toml                              # Crate manifest & feature gates (tls, compression, json)
├── README.md                               # High-level crate summary
├── src/
│   ├── lib.rs                              # #![forbid(unsafe_code)], internal macros, IdentityHasher, module tree, re-exports, config_schema()
│   ├── addr.rs                             # Zero-alloc IPv4/IPv6/port parsers & host:port splitter
│   ├── error.rs                            # ConfigValidationError, HttpErrorCode, HttpErrorMeta, HttpError
│   ├── url.rs                              # MIME table, lenient/strict percent decode, postcard helpers, URL resolution & credential/query redaction
│   ├── headers.rs                          # HttpHeaders (ntex HeaderMap on native / HashMap on wasm32), HeaderPatch, HeaderReplay, validators
│   ├── settings.rs                         # HttpConfig, RequestConfig, RedirectMode/Hop/Action/Hook, InformationalHook, capture_timing, HttpVersionPolicy, TcpKeepaliveConfig
│   ├── local.rs                            # Local URL handlers: fetch_data_url (data:) and confined non-blocking fetch_file_url (file: with FIFO/symlink guards)
│   ├── multipart.rs                        # Multipart Form & Part builders (zero-copy Part::file/Form::file with dir/length bounds), MultipartStream
│   ├── sse.rs                              # WHATWG EventSource parser (SseConfig, SseEvent, SseStream)
│   ├── client.rs                           # Http service (std:http), RequestBuilder, HttpFetchEvent cascade, RFC 9111 cache integration, redirect & retry loops
│   ├── retry.rs                            # RetryConfig, ResolvedRetryPolicy, RetryClassifier, sharded RetryBudgetMap, Retry-After & jittered backoff
│   ├── proxy.rs                            # ProxyConfig, ProxyResolver, ProxyScheme, ResolvedProxy (Arc-backed, zeroized), IpRange, HostPatternSet, CompiledProxy
│   ├── body/
│   │   ├── mod.rs                          # HttpVersion, HttpTiming, CompressionEncoding, WireBytes, BoxByteStream, TrailersFuture, ChunkBatch, bytes↔ntex zero-copy
│   │   ├── charset.rs                      # Content-Type charset decoding helpers for text responses
│   │   ├── request.rs                      # RequestBody (unified on WireBytes + streaming + optional trailers)
│   │   ├── response.rs                     # ResponseBody (cancel/deadline/size-budget/trailers) & HttpResponse (opt-in TlsInfo, HttpTiming, Upgraded)
│   │   └── upgrade.rs                      # Upgraded bidirectional AsyncRead/AsyncWrite handle for HTTP 101 Switching Protocols
│   ├── cache/
│   │   ├── mod.rs                          # CacheMode, CacheConfig, default cache bounds, public cache re-exports
│   │   ├── policy.rs                       # RFC 9111 CacheControl parser & FreshnessDecision (max-age, max-stale, Vary, 304 revalidation)
│   │   └── store.rs                        # CacheKey, CachedResponse, HttpCacheStore trait, SharedCacheStore, MemoryCacheStore (Vary variant eviction)
│   ├── security/
│   │   ├── mod.rs                          # Re-exports ssrf, dns, tls (including TlsInfo, TlsPinScope)
│   │   ├── ssrf.rs                         # SsrfError, SSRF_BLOCKED_PREFIX, hostname normalization & policy checks (wrapping cordis-integrity)
│   │   ├── dns.rs                          # DnsResolver trait, SharedDnsResolver, DnsCacheConfig, singleflight SsrfDnsCache
│   │   └── tls.rs                          # SecretBytes, TlsVersion, TlsInfo, TlsPinScope (verified-chain SPKI pinning), ClientIdentity, HttpTlsConfig, PQ CryptoProvider, bounded TLS cache
│   ├── codec/                              # #[cfg(feature = "compression")]
│   │   ├── mod.rs                          # decompress_bytes, decompress_bytes_layers, decompress_stream, wrap_response, offload helpers
│   │   ├── compress.rs                     # Pooled gzip/deflate/brotli/zstd compress_bytes* and compress_stream*
│   │   └── decoders.rs                     # PooledCodec, Budget, FrameStats, GzParser, StreamDecoder, single/multi-frame zstd & deflate
│   └── transport/
│       ├── mod.rs                          # FetchInit (with capture_timing), FetchFuture, HttpTransport trait, WasmStubTransport, default_transport()
│       ├── h1_wire.rs                      # CursorBuf, H1Framing, WriteBufs/ReadBufs, H1Phase, unified zero-copy drive_h1_framing state machine + 1xx/101 framing
│       ├── proxy_wire.rs                   # WireTypedError, ProxyOriginPrefix, ConnectCodec, ProxyBase, HttpProxy/ProxyConnect/SocksProxy connectors
│       ├── trailer_wire/
│       │   ├── mod.rs                      # TrailerRegistry, TrailerWireFilter (H1/H2 req+resp trailers, 1xx on_informational, 101 upgrade), TrailerWireConnector
│       │   ├── framing.rs                  # INTERNAL_TRAILER_ID_HEADER, HPACK literal trailer encoder, H2/H1 trailer framing, anti-spoof head writer
│       │   └── h2_info.rs                  # HTTP/2 informational/status frame helpers & conformance state
│       └── native/                         # #[cfg(not(target_arch = "wasm32"))]
│           ├── mod.rs                      # NtexTransportConfig, NtexHttpTransport, lazy worker pool (LocalPermits), backpressure, graceful shutdown
│           ├── connect.rs                  # interleave_addrs, happy_eyeballs_race, connect_tcp_with_options, TlsInfoStore, ConnectTimingStore, HappyEyeballs/UDS/H2 connectors
│           ├── errors.rs                   # Rustls/DecodeError/io::Error/ClientError/PayloadError → typed HttpErrorCode classifiers
│           ├── fetch.rs                    # execute_fetch: DNS/SSRF/proxy/pin resolution, client lookup, HttpTiming phase capture, 101 upgrade permit release, H1/H2 streaming
│           └── pool.rs                     # TcpSocketOptions, ClientPoolKey, AuthorityTargets (min-heap LRU), Rc<WorkerEnv>, active_dns L1/L2 cache
└── tests/
    ├── perf_bench.rs                       # Microbenchmarks & regression guards (headers, proxy, URL, TLS cache, codecs, H1 framing, pooling)
    └── suite/
        ├── main.rs                         # Single integration test binary entry point declaring 15 test modules
        ├── cache.rs                        # RFC 9111 cache hits, 304 revalidation, Vary selection/eviction, isolation, max-stale
        ├── common.rs                       # RouteServer, TestServer, KeepAliveServer, ForwardProxy, CONNECT proxy, PKI/compression helpers, macros
        ├── core.rs                         # Unit/integration tests for errors, headers, URL, retries, config, codecs, TLS bounds, DNS, data:/file: URLs
        ├── h2_conformance.rs               # RFC 9113 HTTP/2 protocol-error, framing, and GOAWAY conformance suite
        ├── informational.rs                # Synchronous 1xx on_informational hook tests over H1/H2
        ├── insights_regression.rs          # Targeted regression tests for past security/perf/correctness findings
        ├── parity_regression.rs            # HTTP client parity regression tests
        ├── security_and_proxy.rs           # SSRF, DNS singleflight/rebinding, HTTP/HTTPS proxy, CONNECT, custom proxy headers, framing floods
        ├── socks_and_perf.rs               # SOCKS4/4a/5/5h handshakes, TLS SNI over SOCKS5, lazy HeaderReplay redirects
        ├── sse.rs                          # SSE framing, 1-byte splits, BOM, limits, JSON, TCP streaming, compressed SSE budget exemption
        ├── timing.rs                       # Opt-in HttpTiming phase breakdown (dns_lookup, tcp_connect, tls_handshake, ttfb, total) tests
        ├── tls_info.rs                     # Opt-in TlsInfo capture & TlsPinScope::Chain SPKI pinning tests
        ├── trailers.rs                     # H1/H2 request+response trailers, anti-spoof, keep-alive isolation, HTTP/1.0 gating, capture_trailers(false)
        ├── transport.rs                    # Worker pool, timeouts, aborts, redirects, streaming uploads, mTLS/PQ, H2/h2c, UDS, backpressure, TCP options
        └── upgrade.rs                      # HTTP 101 Switching Protocols upgrade, proxy 101 framing, and worker permit release on handoff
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

| Consumer Crate                   | Integration Points                                                                                                                                                                                                                                                                                                    | Symbols Consumed from `cordis-http`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`crates/cordis-server`**       | `Cargo.toml` (`default-features = false`, forwards `tls` & `compression`), `src/lib.rs`, `src/protocol.rs`, `src/tls.rs`, `src/http/{mod,accept,cookie,sse}.rs`, `src/middleware/{acl,forwarded,static_files}.rs`, `src/request/{mod,body}.rs`, `src/response/{mod,body}.rs`, `src/server/{mod,ntex,dispatch/mod}.rs` | `HttpHeaders`, `CompressionEncoding`, `TlsVersion`, `pq_crypto_provider`, `parse_pem_certs`, `HostPatternSet`, `IpRange`, `parse_ip`, `normalize_ip`, `mime_type_for_path`, `is_valid_http_token`, `is_valid_http_field_value`, `sanitize_header_value`, `decode_percent_lenient`, `decode_percent_strict`, `parse_port_bytes`, `iter_content_encoding_tokens`, `bytes_to_native`, `native_to_bytes`, `NativeBytesWriter`, `ChunkBatch`, `codec::{compress_bytes_offload_native, compress_stream_native, decompress_bytes_layers, decompress_stream}` |
| **`crates/cordis-package-wasm`** | `Cargo.toml` (optional `dep:cordis-http` via `bridge-http`/`wasi-http`), `src/bridges/net/{http.rs,server/routing.rs}`, `src/runtime/{http_policy.rs,store/policy.rs}`, `src/runtime/wasi_http/{mod,body,fields,lift,outbound,resources}.rs`                                                                          | `Http`, `HttpConfig`, `RequestConfig`, `HttpResponse`, `RequestBody`, `ResponseBody`, `BoxByteStream`, `Bytes`, `HttpHeaders`, `HeaderPatch`, `HttpError`, `HttpErrorCode`, `TrailersFuture`, `ready_trailers`, `RedirectAction`, `RedirectMode`, `is_valid_http_token`, `is_blocked_ip_for_policy`, `is_blocked_hostname_for_policy`                                                                                                                                                                                                                 |
| **`crates/cordis-cli`**          | `Cargo.toml` (optional `dep:cordis-http` via `http` feature; forwards `json`), `src/runtime/mod.rs`, `src/wasm_host/manifest.rs`                                                                                                                                                                                      | `Http`, `HttpConfig`, `config_schema()` (for `@cordisjs/http` / `http` service config validation)                                                                                                                                                                                                                                                                                                                                                                                                                                                     |

---

## Part 3 — Consolidated Exaggerated, Over-Engineered, Duplicated & Redundant Code Findings

Most prior audit findings (dual-state `RequestConfig` fields, triplicated H1 chunked framing, duplicated `TrailerWireFilter` head processing, duplicate `race_caller` timeout helper, `HeaderPatch::apply_to` duplication, `DecompressWork::run_batch` `!eof`/`eof` duplication, hand-rolled URL fast paths `from_url_fast`/`try_fast_sanitize_http_url`, over-engineered 5-tier TLS cache, manual SipHash-2-4 in `TrailerRegistry`, redundant `ResolvedProxy` zeroization layers, unreachable `DeflateInit`/`request state exhausted` arms, `H2PriorKnowledgeFilter` inline read move, and duplicated `read_h1_request_with_trailers` test helper) have been **resolved** on `origin/main` (PRs `#2546`, `#2554`, `#2567`, `#2574`, `#2579`, `#2596`, `#2615`). Only the following minor/compatibility items remain open:

### 1. Unified `WireBytes` in `RequestBody` (Resolved)

- **Locations**: `crates/cordis-http/src/body/request.rs` and `crates/cordis-http/src/transport/native/fetch.rs`
- **Resolution**: Buffered `RequestBody` payloads are unified on `WireBytes` (while keeping `Stream`/`NativeStream` for zero-copy streaming compatibility).

### 2. Compatibility Module, Builder, and Method Aliases (Resolved)

- **Resolution**: Removed `pub use self as config` and `pub use security as ssrf` in `crates/cordis-http/src/lib.rs`, `HttpHeaders::{has, get_first, delete}` in `crates/cordis-http/src/headers.rs`, and `HttpConfig::{with_tls, with_proxy}` in `crates/cordis-http/src/settings.rs`, migrating all workspace callers and tests onto the canonical `security`, `contains`, `get`, `remove_discard`, `tls`, and `proxy` APIs.

### 3. Key Wave 15–22 Enhancements Verified at `HEAD`

- **101 Upgrade Worker Permit Release (`src/transport/native/fetch.rs`, `src/body/upgrade.rs`)**: When a request completes an HTTP `101 Switching Protocols` upgrade handoff into an `Upgraded` bidirectional stream, the worker's `LocalPermits` slot is released immediately so long-lived upgraded connections (e.g. WebSocket/tunnel) cannot starve the HTTP worker pool's `max_in_flight` concurrency cap.
- **Optional `HttpTiming` Phase Breakdown (`src/body/mod.rs`, `src/settings.rs`, `src/transport/native/fetch.rs`, `src/transport/native/pool.rs`)**: Opt-in `capture_timing(true)` records `HttpTiming { dns_lookup, tcp_connect, tls_handshake, ttfb, total }` via per-worker `ConnectTimingStore` without overhead when disabled.
- **RFC 9111 Cache, 1xx Informational Hooks & Local URLs**: Full `cache/{mod,policy,store}.rs` pipeline (Vary selection/eviction, 304 revalidation, max-stale), synchronous `on_informational` 1xx wire hook, and `local.rs` `data:` / confined non-blocking `file:` URL support.

# `crates/cordis-http` — Transport Layer (`transport/*`)

Part 2 line-by-line reference for `HttpTransport`, `WasmStubTransport`, HTTP/1.1 wire framing (`h1_wire`), proxy connectors (`proxy_wire`), H1/H2 trailer wire filter & anti-spoof registry (`trailer_wire/*`), and the native `ntex` worker-pool transport (`native/*`).

---

## 1. `crates/cordis-http/src/transport/mod.rs` (89 lines)

Transport trait boundary decoupling `client.rs` from `ntex` so unit tests can inject mock transports and `wasm32` targets compile cleanly.

### Submodules & Exports (`L14-22`)

- `mod h1_wire; mod native; mod proxy_wire; mod trailer_wire;` (all `#[cfg(not(target_arch = "wasm32"))]`).
- Re-exports `HAPPY_EYEBALLS_DELAY`, `NtexHttpTransport`, `NtexTransportConfig`, `happy_eyeballs_race`, `interleave_addrs`.

### Core Types (`L24-89`)

- **`FetchInit`** (`L24-49`): Complete per-hop execution parameters passed from `client.rs` to `HttpTransport::fetch`: `method`, `headers`, `body`, `timeout_ms`, `connect_timeout_ms`, `headers_timeout_ms`, `body_timeout_ms`, `signal`, `keep_alive`, `pool_idle_timeout_ms`, `pool_max_idle_per_host`, `max_body_bytes`, `block_private_ips`, `allow_loopback`, `capture_trailers`, `http_version`, `unix_socket`, `tcp_nodelay`, `local_address`, `tcp_keepalive`, `proxy`, `tls`, `pinned_addrs`, `resolve_overrides`, `dns_resolver`.
- **`FetchFuture`** (`L51`): `Pin<Box<dyn Future<Output = Result<HttpResponse, HttpError>> + Send>>`.
- **`HttpTransport`** (`L52-61`): `Send + Sync + 'static` trait with `fetch(url, init)`, `close()`, `close_async()`, and `as_any()` (used by `client.rs` to downcast to `NtexHttpTransport` for the `fetch_with_replay` fast path).
- **`WasmStubTransport`** (`L63-82`): Returns `HttpError::config_error` on `wasm32` (or when used directly in tests).
- **`default_transport()`** (`L84-89`): Returns `Arc::new(NtexHttpTransport::new())` on native, `Arc::new(WasmStubTransport)` on `wasm32`.

---

## 2. `crates/cordis-http/src/transport/h1_wire.rs` (472 lines)

Shared HTTP/1.1 framing parser and generic streaming state machine used by both `proxy_wire.rs` (forward-proxy origin rewriting) and `trailer_wire/mod.rs` (H1 request/response trailer interception).

### Buffer & Header Primitives (`L6-186`)

- **`CursorBuf`** (`L6-46`): Sliding-window `Vec<u8>` with read offset `pos`; `compact_before_refill()` shifts unread bytes to index 0 only when `pos > 0` and buffer space is needed (avoids O(N²) `drain` on 1-byte chunks).
- **`trim_ows(b: &[u8])`** (`L48-57`): Trims RFC 9110 optional whitespace (SP / HTAB) only — deliberately rejects VT/FF/CR/LF.
- **`parse_content_length(value: &[u8]) -> Option<u64>`** (`L59-61`): Strict ASCII-digits-only parser (no signs, no whitespace, overflow-checked).
- **`H1Framing`, `FramingError`, `HeadParseError`, `has_bare_lf`** (`L63-92`): Strict RFC 9112 smuggling defenses:
  - Rejects bare `\n` without `\r` (`has_bare_lf`).
  - Rejects conflicting `Transfer-Encoding` + `Content-Length`, duplicate differing `Content-Length`, unsupported `Transfer-Encoding` (anything other than `chunked`), and >`max_headers` headers (`HEADER_BATCH_SIZE = 32` stack-allocated `MaybeUninit<httparse::Header>` batches in `scan_headers_framing`, `L108-148`).
- **`parse_h1_request_head`** (`L149-163`) & **`parse_h1_response_head`** (`L165-180`): Parse request/response heads via `ntex_httparse`, returning framing metadata (`content_length`, `chunked`, `is_1xx`, `version`, `has_spoof` for `INTERNAL_TRAILER_ID_HEADER`).
- **`move_read_bytes`** (`L182-185`): Zero-copy fast path replacing empty `dst` with `src` directly instead of `extend_from_slice`.

### Generic Streaming State Machine (`L187-472`)

- **`WireBufs`** (`L187-194`): Abstracts `WriteBufs<'a>(&mut BytePages, &mut BytePages)` (`L196-228`) and `ReadBufs<'a>(&mut NtexBytesMut, &mut NtexBytesMut)` (`L230-263`) so one framing engine drives both outbound writes and inbound reads.
- **`H1Phase<T>`** (`L265-280`): `Head`, `Fixed(u64)`, `ChunkSize(T)`, `ChunkData(u64, T)`, `ChunkCrLf(u8, T)`, `Trailers(T, usize)`, `Passthrough`.
- **`HeadStep<T>`** (`L282-287`), **`H1FramingError`** (`L289-294`), **`H1FramingHooks<T, B, E>`** (`L296-308`): Callback interface for head completion, trailer line capture, trailer section end, and framing errors.
- **`scan_chunked_run`** (`L310-353`) & **`drive_h1_framing`** (`L355-472`): Loops advancing `H1Phase` over zero-copy front slices (`src_front_slice`) when possible and refilling `CursorBuf` only across chunk/header boundaries. Enforces `MAX_HEAD_BYTES` and `MAX_TRAILER_BYTES` to bound memory against slowloris/trailer floods.

---

## 3. `crates/cordis-http/src/transport/proxy_wire.rs` (452 lines)

Wire-level connectors for HTTP forward proxies, HTTPS `CONNECT` tunnels (including TLS-in-TLS HTTPS proxies), and SOCKS4/4a/5/5h proxies.

### Error & Wire Helpers (`L10-63`)

- `TlsArg` (`L10-12`): `Arc<rustls::ClientConfig>` (`feature = "tls"`) or `()`.
- `WireTypedError` (`L15-30`): Wraps `(HttpErrorCode, Cow<'static, str>)` inside `io::Error` / `NtexError<ConnectError>` so `native/errors.rs` can recover exact `HttpErrorCode` (`PolicyDenied`, `ProtocolError`, `HeaderSectionTooLarge`, etc.) after ntex erases the connector error type.
- `write_flush`, `recv_or_eof`, `fmt_host`, `proxy_target`, `framing_err_to_io` (`L34-63`): Shared handshake I/O and SSRF target-host validation (`proxy_target` rejects private/loopback IP literals when `block_private_ips` is set).

### HTTP Forward Proxy (`L65-210`)

- **`ProxyWriteHooks` & `ProxyOriginPrefix`** (`L65-120`): `ntex::io::FilterLayer` that intercepts outbound HTTP/1.1 request lines (`GET /path HTTP/1.1`) and rewrites origin-form targets to absolute-form (`GET http://host:port/path HTTP/1.1`) per RFC 9110 §9.3, while validating framing via `drive_h1_framing` (rejecting bare LF, smuggling, oversized heads) so keep-alive proxy connections stay synchronized across pipelined/reused requests.
- **`ProxyBase`** (`L147-198`): Holds proxy host, pinned `proxy_addrs`, `block_private_ips`, `proxy_https`, TLS config, and `TcpSocketOptions`. `connect_tcp()` filters addresses for `local_address`, interleaves via Happy Eyeballs, and races `connect_tcp_with_options`; `wrap_io()` wraps in `rustls` TLS when `proxy_https` is true (HTTPS proxy).
- **`HttpProxyConnector`** (`L200-209`): Connects via `ProxyBase` and layers `ProxyOriginPrefix`.

### HTTPS `CONNECT` Tunnel (`L122-145, 211-238`)

- **`ConnectCodec`** (`L122-145`): `ntex::codec::Decoder` parsing the proxy's `HTTP/1.x 200 ...` status line + headers up to `\r\n\r\n`, rejecting bare LF (`has_bare_lf`), oversized heads (`MAX_HEAD_BYTES = 16 KiB`), and non-2xx statuses.
- **`ProxyConnectConnector`** (`L211-238`): Opens `ProxyBase` connection (TCP or TLS-to-HTTPS-proxy), sends `CONNECT host:port HTTP/1.1\r\nHost: host:port\r\n[Proxy-Authorization: ...]\r\n\r\n`, validates `2xx` via `ConnectCodec`, and returns the tunneled `Io<Sealed>` (which `connect.rs` then wraps in the target's TLS handshake for TLS-in-TLS).

### SOCKS4 / SOCKS4a / SOCKS5 / SOCKS5h (`L240-452`)

- `FixedBytesCodec<N>` (`L240-252`) & `Socks5ReplyCodec` (`L254-279`): Decode exact fixed-size SOCKS4 8-byte replies and variable-length SOCKS5 replies (IPv4/IPv6/domain `ATYP`).
- `socks5_reply_reason` (`L281-293`) & `socks4_reply_reason` (`L295-302`): Human-readable RFC 1928 / SOCKS4 error descriptions.
- **`SocksProxyConnector`** (`L310-452`):
  - `resolve_target` (`L319-351`): Selects IP vs domain target based on `ProxyScheme::is_remote_dns()` (`Socks4a` / `Socks5h` send domain names to the proxy; `Socks4` / `Socks5` require resolved IPs, filtering to IPv4 for `Socks4` and enforcing SSRF checks).
  - `handshake_socks5` (`L353-408`): Negotiates `0x00` (no auth) or `0x02` (RFC 1929 username/password using `Zeroizing<String>` credentials), sends `CONNECT` command with `ATYP` (IPv4/IPv6/Domain), verifies `REP == 0x00`.
  - `handshake_socks4` (`L410-437`): Sends SOCKS4/4a `0x04 0x01` request (using `0.0.0.1` + trailing NUL-terminated domain for SOCKS4a), verifies `CD == 0x5A` (request granted).

---

## 4. `crates/cordis-http/src/transport/trailer_wire/` (`framing.rs` & `mod.rs`)

Wire-level `ntex::io::FilterLayer` enabling HTTP/1.1 chunked and HTTP/2 request & response trailers on top of `ntex::client` (which does not natively expose trailers), with cryptographic anti-spoofing.

### `framing.rs` (121 lines)

- **Constants (`L4-9`)**: `INTERNAL_TRAILER_ID_HEADER = "x-cordis-internal-trailer-id"`, `H2_PREFACE`, `MAX_HEAD_BYTES = 64 KiB`, `MAX_TRAILER_HEADERS = 256`, `MAX_TRAILER_SECTION_BYTES = 64 KiB`, `H2_MAX_FRAME_SIZE = 16_384`.
- `parse_trailer_id(raw: &str) -> Option<u128>` (`L11-17`): Parses 32-char lowercase hex token.
- `encode_hpack_len` (`L19-31`) & `encode_h2_trailers_block` (`L33-47`): Encodes literal-without-indexing HPACK header blocks (`0x00` prefix, RFC 7541 §6.2.2) skipping invalid tokens/values and pseudo-headers (`:`).
- `write_h2_trailer_frames` (`L49-68`): Splits encoded trailer block into ≤16 KiB HTTP/2 `HEADERS` (`0x01`, `END_STREAM`) + `CONTINUATION` (`0x09`) frames with `END_HEADERS` (`0x04`) on the last frame.
- `write_h1_trailers` (`L70-77`): Formats `name: value\r\n` lines followed by terminating `\r\n`.
- `format_trailer_id_line` (`L79-89`) & `write_head_with_trailer_id` (`L91-121`): Injects `x-cordis-internal-trailer-id: <32-hex>\r\n` into the response head handed to `ntex`, stripping any server-spoofed `x-cordis-internal-trailer-id` headers when `has_spoof` is true!

### `mod.rs` (733 lines)

- **`TrailerRegistry`** (`L30-168`):
  - Fixed-capacity slab (`MAX_HEADER_SLOTS = 1024`) with per-slot 32-bit `generation` counter and random 128-bit key (`getrandom`).
  - Encodes `(slot_idx, generation)` in the upper 64 bits and a SipHash-2-4 MAC (`siphash24_u64`, `L43-74`) in the lower 64 bits → `u128` token. Even if a malicious server guesses a slot index, it cannot forge the 64-bit MAC to steal another concurrent request's trailers.
  - `register()` allocates a `Pending(TrailersRx)` slot and returns `(id, TrailersTx)`; `register_ready()` stores `Ready(Option<HttpHeaders>)` inline (zero oneshot allocation on single-read fast path); `take(id)` verifies MAC + generation and reclaims the slot; `Drop` decrements the shared `pending_trailers` counter.
- **`TrailerWireFilter`** (`L169-714`):
  - **Write path (`process_write_buf`, `L448-579`)**:
    - **HTTP/1.1**: Tracks request framing via `H1WriteHooks` (`L345-377`); when `PendingReqTrailers` is present, intercepts the terminating `0\r\n\r\n` of a chunked request and injects `write_h1_trailers(...)` before `\r\n`.
    - **HTTP/2**: Scans past `H2_PREFACE`, watches outbound `DATA` frames with `END_STREAM` (`0x01`) when `PendingReqTrailers` is set: clears `END_STREAM` on the `DATA` frame and appends `write_h2_trailer_frames(...)` with `END_STREAM` on the same `stream_id`.
  - **Read path (`process_read_buf`, `L580-714`)**:
    - **HTTP/2**: Passthrough (ntex's H2 decoder already delivers trailers via `ClientResponse::trailers` or filter-bypass).
    - **HTTP/1.1**:
      - When `capture_trailers == false`: strips any spoofed `x-cordis-internal-trailer-id` headers and immediately switches to zero-overhead passthrough for the response body.
      - Single-read fast path (`scan_single_read_chunked`, `L196-244`): When an entire chunked response + trailers arrive in one `NtexBytesMut`, parses trailers inline and registers `SlotState::Ready` without touching `CursorBuf` or allocating a `oneshot`.
      - Streaming path (`H1ReadHooks`, `L379-445`): Allocates `SlotState::Pending`, injects the signed `x-cordis-internal-trailer-id` into the response head, streams chunks through `drive_h1_framing`, collects up to `MAX_TRAILER_HEADERS` / `MAX_TRAILER_SECTION_BYTES` trailer lines, and sends them on `TrailersTx` at `on_trailers_end`. On `Drop` or framing error, sends an error/cleans up the registry slot so waiters never hang.
      - **HTTP/1.0 gating**: HTTP/1.0 responses cannot have chunked trailers; switches directly to `Passthrough` without leaking a registry slot.
- **`TrailerWireConnector<S>`** (`L716-733`): Wraps any `ntex` connector, queries `HttpProtocol::Http2` on the connected `Io`, and seals it with `TrailerWireFilter`.

---

## 5. `crates/cordis-http/src/transport/native/` (`mod.rs`, `connect.rs`, `errors.rs`, `fetch.rs`, `pool.rs`)

### `native/mod.rs` (393 lines) — Worker Pool & Lifecycle

- **Defaults (`L37-39`)**: `DEFAULT_WORKER_QUEUE_CAPACITY = 1024`, `DEFAULT_MAX_IN_FLIGHT_PER_WORKER = 256`, `CUSTOM_DNS_CACHE_CAPACITY = 64`.
- **`NtexTransportConfig`** (`L52-96`): Configures `workers`, `pool_limit`, `worker_queue_capacity`, `max_in_flight_per_worker`, `connect_timeout_ms`, `keep_alive_timeout_ms`, `dns_cache`, `dns_resolver`, `pin_ttl_ms`, `tls`, `local_address`, `tcp_nodelay`, `tcp_keepalive`.
- **`NtexHttpTransport`** (`L98-393`):
  - **Lazy worker spawning (`ensure_workers`, `L170-264`)**: Spawns `N` OS threads (`cordis-http-w{i}`), each running a dedicated single-threaded `ntex::rt::System` (`!Send` local `Rc<RefCell<...>>` client pools with zero cross-thread lock contention!).
  - **Authority-sticky routing (`fetch_with_replay`, `L287-377`)**: Hashes `(scheme, host, port)` (or `unix_socket`) to pick worker `idx % workers.len()` so keep-alive pools stay warm on the same thread.
  - **Backpressure & cancellation**: Each worker has a bounded `tokio::sync::mpsc::Sender<WorkerCmd>` (`worker_queue_capacity`) and an `Arc<Semaphore>` (`max_in_flight_per_worker`). Both permit acquisition and response receipt race against `AbortSignal` and `headers_timeout` (`race_caller`, `L336-340`).
  - **Graceful shutdown (`initiate_shutdown`, `close`, `close_async`, `Drop`, `L266-284, 383-389`)**: Sets `closed = true`, sends `WorkerCmd::Shutdown` to all workers (causing active streaming responses to emit `NetworkError("transport closed")` rather than silent clean EOF), and joins worker threads (offloading `join_handles` to `spawn_blocking` inside `close_async` so `current_thread` Tokio runtimes never deadlock).

### `native/connect.rs` (345 lines) — Happy Eyeballs, TCP Options, UDS, HTTP/2 Connectors

- `HAPPY_EYEBALLS_DELAY = 250ms` (`L18`).
- `interleave_addrs(addrs)` (`L19-48`): RFC 8305 address interleaving (alternates IPv6 and IPv4 starting with the first address family).
- `happy_eyeballs_race` (`L50-105`): Races staggered connection attempts (`FuturesUnordered` + `delay` timer), returning the first winner and dropping losers immediately.
- `PreconnectMap` / `PreconnectGuard` (`L107-120`): Passes a pre-raced `Io<Base>` socket from `execute_fetch` into `HappyEyeballsConnector` without dialing twice; `Drop` removes unconsumed sockets to prevent leaks.
- `filter_addrs_for_local_address` (`L122-127`): Drops mismatched address families when `local_address` (IPv4 or IPv6) is configured.
- `build_socket2_keepalive` (`L129-159`) & `connect_tcp_with_options` (`L161-188`): Uses `socket2::Socket` to bind `local_address`, set `TCP_NODELAY` and `SO_KEEPALIVE` (`idle`/`interval`/`retries`), then performs non-blocking `tokio::net::TcpSocket::connect` and wraps into `ntex::io::Io<Base>`.
- Connectors:
  - `TimeoutConnector<S>` (`L190-200`): Enforces per-connection `connect_timeout_ms`.
  - `HappyEyeballsConnector` (`L202-249`): Pops preconnected socket if present, else runs `happy_eyeballs_race` with `connect_tcp_with_options` + SSRF re-check.
  - `UnixSocketConnector` (`L251-261`, `cfg(unix)`): Connects `tokio::net::UnixStream` into `ntex::io::Io<Base>`.
  - `H2PriorKnowledgeFilter` & `H2PriorKnowledgeConnector` (`L263-288`): Responds `HttpProtocol::Http2` to `FilterLayer::query` so `ntex::client` initiates cleartext HTTP/2 (`h2c`) immediately without TLS ALPN.
  - `RequireHttp2Connector` (`L290-302`): Post-handshake check rejecting connections where TLS ALPN did not negotiate `HttpProtocol::Http2` (`ProtocolError`).
  - `build_ntex_client` (`L304-345`): Assembles the full connector pipeline (`Connector → Timeout → TLS → HttpVersionPolicy → TrailerWireConnector`) into an `ntex::client::Client` with configured `pool_limit`, `keep_alive_timeout`, and `max_idle_per_host`.

### `native/errors.rs` (119 lines) — Typed Error Classification

- `classify_rustls_error` (`L16-34`): Maps `InvalidCertificate`, `NoCertificatesPresented`, `AlertReceived(BadCertificate | UnsupportedCertificate | CertificateRevoked | CertificateExpired | CertificateUnknown | UnknownCA | BadCertificateStatusResponse | BadCertificateHashValue | CertificateRequired)` → `TlsCertificateError`; all other `rustls::Error` → `TlsProtocolError`.
- `classify_decode_error` (`L36-40`): `TooLarge` → `HeaderSectionTooLarge`; all other decode errors → `ProtocolError`.
- `classify_io_error` (`L42-64`): Unwraps `WireTypedError` first, then `rustls::Error`, then `io::ErrorKind::{TimedOut, ConnectionRefused}` and SSRF prefix → exact `HttpErrorCode`.
- `classify_dns_error` (`L66-70`), `classify_ssrf_error` (`L72-79`, always `PolicyDenied`), `classify_client_error` (`L81-109`), `classify_payload_error` (`L111-119`).

### `native/pool.rs` (356 lines) — Pool Keys, Authority Pinning & Worker-Local L1 DNS Cache

- `AUTHORITY_TARGET_CAP: usize = 4096` (`L19`).
- `TcpSocketOptions` (`L22-33`): `{ local_address, nodelay, keepalive }` — included in `ClientPoolKey` so connections with different socket options never share a pool.
- `PoolKeyBase`, `PoolTarget`, `ClientPoolKey`, `ClientPoolKeyRef` (`L35-100`): Zero-alloc lookup key (via `define_key_lookup!`) isolating pooled `ntex::client::Client` instances by `(target/proxy/UDS, tls_digest, http_version, tcp_opts, connect_timeout, keep_alive_timeout, max_idle_per_host, capture_trailers, pool_isolation_ip)`.
- `AuthorityTargets` (`L102-260`): Min-heap-indexed LRU map (`HashMap<SharedAuthorityKey, AuthoritySlot>` + `Vec<SharedAuthorityKey>` binary heap ordered by `expires_at`) pinning each `(scheme, host, port)` to a single resolved `SocketAddr` for `pin_ttl` so keep-alive pools stay warm across multi-A-record DNS rotations while evicting the soonest-expiring entry in O(log N) at `AUTHORITY_TARGET_CAP`.
- `WorkerEnv` (`L262-306`): Per-worker state (`clients: LruCache`, `preconnect: PreconnectMap`, `authority_targets: AuthorityTargets`, `trailers: TrailerRegistry`, `default_dns`, `custom_dns_l1` worker-local 64-entry cache keyed by `(Arc::as_ptr, generation)` → shared L2 `CustomDnsCacheMap`). `active_dns()` checks worker-local L1 first (lock-free), verifies ABA-safe `generation`, and falls back to shared L2 `Mutex<LruCache>`.
- `build_client_for_key` / `build_dedicated_client` / `get_or_build_client` (`L308-356`): Dedicated unpooled clients are built for `keep_alive == false` or requests with `PendingReqTrailers`; otherwise pooled by `ClientPoolKey`.

### `native/fetch.rs` (565 lines) — Request Execution & Streaming

- `INLINE_BODY_LIMIT: usize = 64 * 1024` (`L22`): Responses with known `Content-Length <= 64 KiB` (or small inline payloads) are read directly into a buffered `ResponseBody::from_bytes` on the worker thread without spawning a streaming channel task.
- `execute_fetch` (`L42-479`):
  1. Validates `HttpVersionPolicy` (`Http2Only` rejected on plaintext `http://`; `Http2PriorKnowledge` rejected on non-CONNECT HTTP proxy) and `tcp_keepalive`.
  2. Resolves target & proxy addresses: precedence `pinned_addrs → resolve_overrides → active_dns (SsrfDnsCache)`, enforcing SSRF IP/hostname checks and `filter_addrs_for_local_address`.
  3. Pins authority IP in `AuthorityTargets` (if multi-IP and not already warm, runs Happy Eyeballs preconnect into `PreconnectMap`).
  4. Resolves TLS config via `cached_http_rustls_client_config_for_version` (ALPN `h2`+`http/1.1` for `Auto`, `http/1.1` for `Http1Only`, `h2` for `Http2Only`/`Http2PriorKnowledge`).
  5. Acquires pooled or dedicated `ntex::client::Client`, writes headers (rejecting duplicate/malformed `Host`), attaches buffered or streaming `RequestBody` (and `PendingReqTrailers` if present), and sends the request raced against `headers_timeout` and `AbortSignal`.
  6. **Stale keep-alive retry**: If a pooled connection returns `ClientError::Connect` / unexpected EOF before response headers on a replayable body, evicts the stale client and retries once on a fresh connection.
  7. Extracts response status, version (`HttpVersion`), headers, `Content-Length`, `remote_addr`, and `TrailerRegistry` slot (stripping `INTERNAL_TRAILER_ID_HEADER` from visible headers).
  8. Returns buffered `HttpResponse` (inline ≤64 KiB fast path) or spawns a worker-local streaming pump feeding a bounded `tokio::sync::mpsc::channel(16)` with `body_timeout`, `AbortSignal`, `StreamFinishGuard` (`L481-565`, ensuring `NetworkError("transport closed")` on worker shutdown instead of clean EOF), and H1/H2 trailer forwarding.

# `cordis-package-wasm` — Runtime Capabilities, HTTP Policy & WASI Subsystems

Detailed line-by-line reference for `crates/cordis-package-wasm/src/runtime/{capability/*, http_policy.rs, wasi_meter.rs, wasi_cloud.rs, wasi_http/*}`.

---

## 1. `src/runtime/capability/mod.rs` (248 lines)

### Imports & Constants

- `mod outbound;` re-exports `OutboundHostMatcher` (line 4); `pub(super) use crate::dot_suffixes;` (line 3).
- `MAX_HOST_IDENT_BYTES: usize = 256` (line 12): caps target identifiers in error diagnostics and WASI DNS lookups.

### Types & Functions

- `CapabilitySource` (`Loader` | `Manifest`, lines 14–19): distinguishes whether a capability denial should instruct the operator to edit the manifest or the `WasmPluginLoader` builder.
- `format_capability_denial(plugin, kind, target, field)` (lines 21–23) & `format_capability_denial_with_source(..., source)` (lines 25–42): truncates `target` at UTF-8 char boundary `MAX_HOST_IDENT_BYTES` and formats actionable remediation hints (e.g., `grant via WasmPluginLoader::with_allowed_events` or `add to manifest ...`).
- `CapStringSet(Arc<HashSet<String>>)` (lines 44–101): COW `Arc`-wrapped string set with O(1) empty/pointer-equality fast paths for `union` (lines 77–87), `intersect` (lines 88–97, iterates smaller set), and `extend` via `Arc::make_mut` (lines 98–100).
- `WasmCapabilitySet` (lines 47–56, impl lines 112–184): holds 7 deny-by-default capability sets: `allowed_inject`, `allowed_events`, `allowed_outbound_hosts: Arc<OutboundHostMatcher>`, `allowed_env`, `allowed_kv_stores`, `allowed_variables`, `allowed_provides`.
  - `cap_set_accessors!` macro (lines 103–110) generates `with_allowed_*` builders and `allowed_*` getters for all 6 string sets (lines 166–173).
  - `from_manifest(&WasmPluginManifest)` (lines 140–150): compiles `OutboundHostMatcher` and clones manifest sets.
  - `clamp_to(&self, ceiling)` (lines 151–153): intersects all 6 `CapStringSet`s and clamps `OutboundHostMatcher`.
  - `merge(&self, other)` (lines 154–165): unions all sets with `Arc::ptr_eq` and empty-set fast paths.
  - `clamp_to_policy` / `clamp_to_policy_for_plugin` (lines 123–128): bypasses clamping only for `TrustGatedPassthrough` when `trust_verified == true`.
  - `with_allowed_outbound_hosts` (lines 174–183): compiles patterns and merges into `allowed_outbound_hosts`.
- `WasmCapabilityCeilingPolicy` (lines 186–247):
  - Variants: `Allowlist(WasmCapabilitySet)`, `PerPlugin { ceilings: Arc<HashMap<String, WasmCapabilitySet>>, default }`, `TrustGatedPassthrough { fallback }`.
  - Constructors: `deny_all`, `allowlist`, `per_plugin`, `per_plugin_with_default`, `trust_gated_passthrough`, `trust_gated_passthrough_with_fallback` (lines 200–217).
  - Accessors: `as_allowlist`, `as_allowlist_mut`, `is_per_plugin`, `per_plugin_ceilings`, `ceiling_for_plugin` (lines 218–246, trims `plugin_name` and falls back to `default` if empty or absent).

---

## 2. `src/runtime/capability/outbound.rs` (595 lines)

Zero-allocation-oriented outbound URL host/scheme/port allowlist compiler, matcher, and set-intersection engine.

### Internal Representation

- Bitmask constants (lines 25–30): `SCHEME_HTTP = 0b01`, `SCHEME_HTTPS = 0b10`, `SCHEME_ANY = 0b11`, `DEFAULT_PORT_HTTP = 0b01`, `DEFAULT_PORT_HTTPS = 0b10`, `SMALL_HOST_TABLE_CAP = 16`.
- `SchemeFilter` (`Any` | `Http` | `Https`, lines 5–10, 32–49): converts scheme string and returns 2-bit mask.
- `SchemePortRules` (lines 51–59, impl lines 74–220): compact per-host rule representation avoiding heap allocations for common cases:
  - `any_port_mask` (bare hostname without port), `default_port_mask` (port 80 for HTTP / 443 for HTTPS), `inline_port` + `inline_mask` (one custom port inline), and `extra_ports: Option<Box<Vec<(u16, u8)>>>` (spillover for >1 custom port).
  - Methods: `is_empty`, `insert`, `port_mask`, `matches`, `merge_from`, `insert_port_bits`, `for_each_port`, `intersect` (lines 207–219).
- `SmallHostArena` & `HostRuleTable` (lines 12–16, 61–65, 222–336): stores up to `SMALL_HOST_TABLE_CAP` (16) hostnames in a single contiguous `String` arena (`entries: Vec<(u32, u32, SchemePortRules)>`) for cache-friendly linear scan without hashing; automatically promotes to `HostRuleTable::Large(FxHashMap<String, SchemePortRules>)` once >16 entries or arena exceeds `u32::MAX` bytes (lines 283–290).

### Fast-Path Parser & `OutboundHostMatcher`

- `try_fast_parse_pattern(trimmed)` (lines 345–425): hand-rolled byte scanner handling standard ASCII hostnames, optional `http://`/`https://`, leading `*.`, trailing `/`, and `:port` without constructing a `url::Url` or allocating. Falls back to `FastPatternOutcome::Fallback` for punycode (`xn--`), IP literals, non-ASCII, or malformed inputs; immediately rejects whitespace (`Whitespace`) and `@` (`Userinfo`).
- `OutboundHostMatcher` (lines 67–72, impl lines 427–594):
  - `compile` (lines 431–439) & `insert_pattern` (lines 440–505): runs fast path first, then `url::Url::parse` fallback enforcing no userinfo, no path/query/fragment, valid `http`/`https` scheme, no empty port, and wildcard only as leading `*.` with non-empty DNS labels.
  - `is_allowed(&self, url: &Url)` (lines 538–556): O(1) rejection when `rule_count == 0`, checks `exact` table then `wildcards` (byte-suffix scan on `SmallHostArena` or `dot_suffixes` hash lookup on `Large`).
  - `clamp_to(&self, ceiling)` (lines 557–573): computes full exact∩exact, exact∩wildcard, wildcard∩exact, and wildcard∩wildcard intersections via `intersect_against_wildcards` (lines 515–529).
  - `merge` (lines 530–536): merges `exact` and `wildcards` tables.

---

## 3. `src/runtime/http_policy.rs` (171 lines)

Shared outbound HTTP SSRF, redirect, and timeout policy used by both `bridges/net/http.rs` and `wasi_http/outbound.rs`.

- `WasmHttpPolicy` (lines 9–29): `block_private_ips: true`, `allow_loopback: false`, `max_redirects: 5`, `default_timeout_ms: 10_000`, `max_timeout_ms: 60_000`, plus `opt_builders!` setters.
- `UrlPolicyError` (lines 30–48): `InvalidScheme`, `UserinfoNotAllowed`, `MissingHost`, `HostDenied`, `BlockedAddress`, with `into_message`.
- `is_blocked_host_for_policy` (lines 49–58): strips IPv6 brackets and trailing dots, parses `IpAddr` to call `cordis_http::is_blocked_ip_for_policy`, else calls `cordis_http::is_blocked_hostname_for_policy`.
- `check_target_url_policy` / `check_target_url_policy_with_local` (lines 59–75): enforces `http`/`https` scheme, forbids userinfo, checks `caller.check_outbound_host(url)`, and (unless `allow_local_service`) enforces private-IP/loopback blocking.
- `OutboundHttpTimeouts` (lines 76–106): `from_overall` (bridge-http) and `from_wasi_ns` (wasi-http, converts nanosecond `connect`/`first_byte`/`between_bytes` options to clamped ms with `overall_ms = (connect + first_byte).clamp(1, host_cap_ms)`).
- `resolve_timeout_ms` (lines 108–111): clamps requested timeout to `policy.max_timeout_ms.min(caller.max_outbound_http_timeout_ms()).max(1)`.
- `build_outbound_request_config` (lines 112–146): constructs `cordis_http::RequestConfig` with `on_redirect` async callback enforcing `max_redirects` and re-running `check_target_url_policy` on every redirect hop to prevent redirect-based SSRF bypasses.
- `build_validated_request_config` (lines 148–163, `bridge-http`): validates method/headers/URL, injects child W3C `traceparent`/`tracestate` headers from `current_trace_context()`, and builds `RequestConfig`.
- `check_response_content_length` (lines 164–170): early-cancels `HttpResponse` if `Content-Length` header exceeds `max_bytes`.

---

## 4. `src/runtime/wasi_meter.rs` (758 lines)

Meters every WASI Preview 2 (`0.2.12`) host import against `max_host_calls` and fuel budgets, enforces payload/path/datagram/DNS caps, and tracks transient WASI handles in `WasiTransientResourceTracker`.

### Constants & Wrapper Types

- `MAX_WASI_BLOCKING_WRITE_BYTES = 4096` (line 20), `MAX_WASI_FS_PATH_BYTES = 4096` (line 21), `MAX_UDP_DATAGRAMS = 16` (line 22), `MAX_UDP_DATAGRAM_BYTES = 65_507` (line 23), `MAX_DNS_SKIPPED_IPS_PER_CALL = 64` (line 24).
- `MeteredWasi<'a>(&'a mut WasmStoreState)` + `MeteredWasiData: HasData` (lines 25–54): provides `charge`, `charge_socket`, `check_random_len` (caps random bytes to `max_payload_bytes`), and `track_pollable`.
- `charge_wasi_store` (lines 56–59): calls `charge_wasi_host_call` and immediately calls `reconcile_wasi_fuel(store)`.
- Helper converters: `wasi_ip_to_std` (lines 61–66), `is_implicit_ephemeral_bind` (lines 68–73, checks `0.0.0.0:0` / `[::]:0`), `lift_fs_path` (lines 75–81, bounds path length to `min(4096, max_payload_bytes)`), `map_wasi_err`, `map_fs_result`, `map_socket_result`, `map_stream_result` (lines 83–106, tracks `IoError` handles on `LastOperationFailed`).
- `BorrowedOutgoingDatagram` (lines 107–113): zero-copy `WasmList<u8>` lift struct so oversized datagrams are rejected before copying into host heap.

### Macro Infrastructure & Trait Implementations

- `wasi_view!` (lines 114–133), `meter_methods!` (lines 134–165), `wrap_wasi!` (lines 166–229): eliminate boilerplate across sync/async/clamped/subscribe/drop bindings.
- Standard metered traits on `MeteredWasi<'_>` (lines 231–362): `io::error`, `clocks::{wall_clock, monotonic_clock}`, `random::{random, insecure, insecure_seed}`, `cli::{stdin, stdout, stderr, environment, exit, terminal_*}`, `filesystem::preopens`, `sockets::{network, instance_network, tcp_create_socket, tcp, udp_create_socket}`.
  - `tcp::HostTcpSocket::start_bind` (lines 303–310): denies bind unless `has_bind_addrs` or (`allow_outbound_tcp && is_implicit_ephemeral_bind`).
  - `finish_connect` / `accept` / `create_tcp_socket` / `create_udp_socket`: track created handles in `wasi_transient_resources`.

### Custom Borrowed-Lift Linker Bindings

To prevent DoS via huge guest-supplied lists/strings before allocation, 5 interfaces are manually linked with `WasmList`/`WasmStr` borrowed lifting:

1. `add_borrowed_io_poll` (lines 364–395): bounds `poll` handle count to `wasi_table.max_capacity()`.
2. `add_borrowed_io_streams` (lines 397–469): clamps `read`/`skip`/`write-zeroes`/`splice` lengths to `max_payload_bytes`; bounds `blocking-write-*` to `min(4096, max_payload_bytes)`; checks `check_write()` permit before copying `output-stream.write` bytes.
3. `add_borrowed_filesystem_types` (lines 471–584): clamps `descriptor.read`, bounds `descriptor.write` to `max_payload_bytes`, tracks `Descriptor`/`DirStream`/`InputStream`/`OutputStream`, and lifts all path args through `lift_fs_path`.
4. `add_borrowed_ip_name_lookup` (lines 586–631): validates hostname length (`<= 256`) and `wasi_dns_policy.is_host_allowed` on `resolve-addresses`; filters returned IPs via `wasi_dns_policy.is_resolved_ip_allowed` in `resolve-next-address`, failing with `AccessDenied` after `MAX_DNS_SKIPPED_IPS_PER_CALL` (64) blocked IPs.
5. `add_borrowed_udp` (lines 633–721): enforces `start-bind` policy (`has_bind_addrs || (allow_outbound_udp && ephemeral)`), tracks `UdpIn`/`UdpOut`, clamps `receive` to `MAX_UDP_DATAGRAMS`, and validates per-datagram (`<= 65_507`) and total (`<= max_payload_bytes`) sizes on `send` before copying.

- `add_metered_wasi_p2_to_linker_async` (lines 723–757): wires all standard and custom-borrowed WASI P2 interfaces into `Linker<WasmStoreState>`.

---

## 5. `src/runtime/wasi_cloud/` (`mod.rs`, `keyvalue.rs`, `config_logging.rs`, `otel.rs`, plus `wasi_cloud_secrets.rs` & `wasi_cloud_sql.rs`)

Implements WASI Cloud interfaces via `wasmtime::component::bindgen!` over `wit/wasi-cloud` (lines 13–23):

- `wasi:config/store@0.2.0-draft-2024-09-27` and `@0.2.0-rc.1`
- `wasi:keyvalue/{store,atomics,batch}@0.2.0-draft` and `@0.2.0-draft2`
- `wasi:logging/logging@0.1.0-draft`
- `wasi:otel/{tracing,metrics,logs}@0.2.0-rc.2`

### Resources & Accounting

- `WasiKvBucket` (lines 26–29) and `WasiKvCas` (lines 31–37): hold `HostHeapReservation` so leaked KV/CAS handles count against `HostHeapBudget`.
- `WasiCloudResourceTracker` (lines 38–61): counts `live_handles` so `LivePluginInstance::should_recycle_on_checkin` detects WASI HTTP proxies leaking WASI Cloud handles.
- `run_wasi_kv_write` (lines 75–86): runs in-memory KV ops inline, or offloads WAL-backed stores to `kv.run_blocking_write` wrapped in `max_call_duration` timeout.

### Config, KV, Logging & OTel Implementations

- **Config** (`config_get_str`, `config_get_all`, `link_config_store!`, lines 152–174, 316–334): enforces `allowed_variables` via `caller_context.check_variable`, checks `max_payload_bytes` on keys/values and cumulative `get-all` payload, backed by `VariablesStore`.
- **KeyValue** (`kv_open`, `kv_bucket_get_str`, `kv_bucket_list_keys`, `kv_cas_swap`, `lift_bounded_kv_keys`, `lift_bounded_kv_set_many`, `link_keyvalue_pkg!`, lines 119–151, 175–223, 247–294, 336–470):
  - Enforces `KvStore::check_caller_store`, `max_batch_items`, `max_payload_bytes`, and `charge_host_call`.
  - Handles the WIT return-type difference between `0.2.0-draft` (`list<option<tuple<string, list<u8>>>>`) and `0.2.0-draft2` (`list<tuple<string, option<list<u8>>>>`) via the `$map_get_many` closure parameter (lines 758–759).
  - On `atomics.swap`, deletes the consumed `WasiKvCas` handle even when `charge_host_call` or payload validation fails (lines 435–439).
- **Logging** (`wasi_log_str`, lines 224–246, 760–770): maps WASI `Level` to `WasmLogLevel` (`Critical` -> `Error`), truncates context/message to `min(max_stdio_line_bytes, max_payload_bytes)`, and forwards to `state.log_sink`.
- **OpenTelemetry** (lines 471–754, 771–806):
  - Lazy borrowed lift structs (`LazyOtelKeyValue`, `LazyOtelSpanContext`, `LazyOtelEvent`, `LazyOtelLink`, `LazyOtelStatus`, `LazyOtelInstrumentationScope`, `LazyOtelSpanData`, lines 473–566) avoid allocating unbounded guest attributes/events/strings when no span hook is registered or limits are exceeded.
  - `decode_json_string_bounded` (lines 594–662): bounded JSON string unescaper (including UTF-16 surrogate pairs) for OTel `value` strings (which WASI OTel encodes as JSON).
  - `active_otel_span_context` (lines 696–708): surfaces `current_trace_context()` as a remote `SpanContext`.
  - `build_bounded_guest_span_record` (lines 709–754): validates W3C hex trace/span IDs (`validate_w3c_hex_id`), falls back to active trace/parent span IDs, caps attributes (`max_span_attributes`), events (`max_span_events`), and strings (`max_span_string_bytes`), and enforces `max_guest_spans_per_invocation` in `on-end` (lines 783–804).
- `add_to_linker` (lines 755–807): registers all 4 WASI Cloud subsystems.

---

## 6. `src/runtime/wasi_http/` (7 Files, 3,004 Lines Total)

Full custom WASI HTTP `0.2.12` implementation (both `incoming-handler` and `outgoing-handler`) with host-heap budgeting, streaming backpressure, HTTP trailers, local `.cordis.internal` plugin-to-plugin chaining, outbound hook interception, and deterministic per-call resource cleanup.

### 6.1 `mod.rs` (296 lines)

- **Constants** (lines 30–42): `MAX_WASI_HTTP_METHOD_BYTES = 32`, `MAX_WASI_HTTP_PATH_WITH_QUERY_BYTES = 8 KiB`, `MAX_WASI_HTTP_AUTHORITY_BYTES = 256`, `MAX_WASI_HTTP_SCHEME_BYTES = 16`, `WASI_HTTP_WRITE_CHUNK_LIMIT = 64 KiB`, `WASI_HTTP_REQ_BODY_CHANNEL_CAPACITY = 4`, `WASI_HTTP_RESP_BODY_CHANNEL_CAPACITY = 8`, `MAX_CONSECUTIVE_EMPTY_CHUNKS = 8`, `DEFAULT_WASI_HTTP_INBOUND_BETWEEN_BYTES_TIMEOUT = 30s`, `LOCAL_HTTP_SERVICE_DOMAIN = ".cordis.internal"`, `DEFAULT_MAX_HTTP_CHAIN_DEPTH = 8`, `MAX_HTTP_CHAIN_DEPTH_CAP = 32`.
- **Chain Depth TLS**: `ACTIVE_HTTP_CHAIN_DEPTH` task-local (lines 44–51) tracks recursive `.cordis.internal` HTTP hops.
- **Local Service Naming**: `normalize_local_service_name` (lines 59–65, DNS label rules) and `parse_local_service_host` (lines 67–81, matches `<label>.cordis.internal`).
- **Public Types**: `WasiHttpTrailersReceiver`, `WasiHttpOutboundHookRequest`, `WasiHttpOutboundHookResponse` (+ `buffered`, `with_trailers`), `WasiHttpOutboundHookOutcome` (`Handled` | `Passthrough`), `WasiHttpOutboundHook`, `WasiHttpIncomingRequestData`, `WasiHttpOutgoingResponseData`, `WasiHttpStreamingIncomingRequest`, `WasiHttpStreamingOutgoingResponse` (+ `trailers()`, `take_trailers_receiver()`), and re-exports `ErrorCode`, `HeaderError`, `Method`, `Scheme` from `bindgen!` over `wit/wasi-http` (lines 129–153).
- **`WasiHttpHostState`** (lines 207–293): holds lazily-initialized isolated `cordis_http::Http` client (`resolve_isolated_client`, lines 280–292, double-checked `OnceLock` + `Mutex` on a dedicated `cordis_core::Context`), per-plugin outbound concurrency `Semaphore` (`for_plugin`, `outbound_semaphore`), policy fields, `local_services: RwLock<FxHashMap<String, WasmPluginHandle>>`, and `outbound_hook` guarded by a fast-path `has_outbound_hook: AtomicBool` (lines 257–263).

### 6.2 `body.rs` (448 lines)

- `BodyChannelKind` (`Request` | `Response`, lines 25–43): maps to timeout/aborted `ErrorCode`s.
- `BodyChannel` (lines 52–126): switches between `BodyChannelTransport::Buffered(Vec<u8>)` and `Streaming(BoundedAsyncQueue<BudgetedChunk, HttpError>)`, tracking `HostHeapReservation`, `ByteCapTracker`, `finished`, `aborted`, and `trailers` / `trailers_tx`.
- `BoundedWasiInputStream` (lines 141–157): zero-copy `Bytes::slice` `InputStream` for buffered incoming bodies.
- `StreamingWasiInputStream` + `StreamingBodyInner` (lines 191–276): async `Pollable` + `InputStream` reading from `BoxByteStream` with `between_bytes_timeout`, `MAX_CONSECUTIVE_EMPTY_CHUNKS` protocol-error protection, `max_bytes` overflow detection (setting optional `overflowed: Arc<AtomicBool>`), and RAII `Drop` cancelling upstream `ResponseBody` and releasing the outbound `OwnedSemaphorePermit`.
- `BoundedWasiOutputStream` (lines 277–364): `Pollable` + `OutputStream` enforcing `WASI_HTTP_WRITE_CHUNK_LIMIT`, `ByteCapTracker`, and `HostHeapBudget` reservation for both buffered and streaming transports.
- `ClientCancelGuard` (lines 365–380): fires `oneshot::Sender<()>` on drop if the HTTP client disconnects before the response stream finishes, allowing `handle_wasi_http_request_streaming` to abort the guest execution.
- `BodyChannelStream` (lines 381–447): `futures_util::Stream<Item = Result<Bytes, HttpError>>` draining optional buffered `prefix` then `BoundedAsyncQueue`, marking receiver dropped on `Drop` to wake blocked guest writers.

### 6.3 `fields.rs` (374 lines)

- Header & request-component validators (lines 26–64): `validate_header_name`, `validate_header_value`, `is_valid_header_value_within_limit`, `is_valid_method_other`, `is_valid_scheme_str`, `is_valid_path_with_query`, `is_valid_authority`.
- `FieldsInner` (lines 19–24, 66–250): case-insensitive `FxHashMap<String, FieldBucket>` with `entry_count`, `total_bytes`, and `HostHeapReservation`. Supports two-phase reserve-then-mutate (`prepare_append_validated_lower`/`push_reserved_lower`, `prepare_set_validated_lower`/`set_validated_lower`), `clone_exact`, `clone_sanitized`, `into_entries`, `snapshot_entries`, and `drain_entries`.
- `FieldsStorage` (`Owned(FieldsInner)` | `Shared(Arc<FieldsInner>)`, lines 252–264) & `WasiHttpFields` (lines 268–335): enables zero-copy immutable header sharing (`share_immutable`, lines 306–317) when guests call `incoming-request.headers` / `incoming-response.headers` / `outgoing-*.headers`, and `into_sanitized_entries` (lines 318–334) reclaiming excess reservation after filtering.
- `sanitize_inbound_trailers` / `sanitize_inbound_http_headers_trailers` (lines 337–373): strips invalid or forbidden HTTP trailers (per `is_forbidden_http_trailer`), enforces header section limits and `HostHeapBudget`.

### 6.4 `lift.rs` (357 lines)

- `WasiHttpStreamError` (lines 12–43): wraps `ErrorCode` inside `wasmtime::Error` so `wasi:http/types.http-error-code` can downcast `IoError` back to structured `ErrorCode`.
- `map_policy_error` (lines 44–49) & `map_http_error` (lines 50–67): map `UrlPolicyError` and `cordis_http::HttpError` into WASI HTTP `ErrorCode`.
- Borrowed lift enums/structs (`BorrowedMethod`, `BorrowedScheme`, `BorrowedErrorCode`, `BorrowedDnsErrorPayload`, `BorrowedTlsAlertReceivedPayload`, `BorrowedFieldSizePayload`, lines 69–256): validate custom methods/schemes and format guest-supplied `response-outparam.set(Err(...))` errors into `BoundedErrorWriter` capped at `MAX_GUEST_ERROR_BYTES` (lines 258–356) without unbounded host allocations.

### 6.5 `linker.rs` (424 lines)

- Macros `wasi_http_resources!`, `wasi_http_fn!`, `wasi_http_field_ops!` (lines 14–94) and `charge_http` (lines 24–29): meter every WASI HTTP import and route resource drops through `delete_http`.
- `find_incoming_handler_export`, `WasiHttpProxyPre`, `WasiHttpProxy` (lines 96–136): locate and invoke `wasi:http/incoming-handler[@0.2.x].handle`.
- `collect_response_headers` (lines 140–161): bounds response header sizes/counts and reserves host heap.
- `add_to_linker` (lines 163–423): links all 11 resource types and methods of `wasi:http/types@0.2.12` (with borrowed `WasmStr`/`WasmList` lifting for `fields.*`, `response-outparam.set`, and `outgoing-request.set-*`, plus stack-allocated `LowerName` for <=128-byte header names at lines 221–253) and `wasi:http/outgoing-handler@0.2.12.handle`.

### 6.6 `outbound.rs` (594 lines)

- Outbound header/trailer validators & converters (`validate_outgoing_header`, `validate_passthrough_headers`, `validate_and_convert_outgoing_trailers`, `map_request_trailers`, lines 46–97).
- `resolve_outbound_target` (lines 98–111): checks `check_target_url_policy_with_local`, resolves `.cordis.internal` handles, and enforces `max_chain_depth` (`ErrorCode::LoopDetected`).
- `extract_outgoing_headers_common<T>` (lines 112–147) shared by `extract_outgoing_headers_direct` (lines 148–171) & `extract_outgoing_headers_raw` (lines 172–195): drains/copies `WasiHttpFields` with reservation transfer and automatic child W3C `traceparent`/`tracestate` injection.
- `execute_outbound_request` (lines 233–361): 3-stage async dispatch pipeline:
  1. **Outbound hook** (lines 258–285): runs `WasiHttpOutboundHook` with `overall()` timeout; handles `Handled` directly or re-validates method/headers/URL/local-target on `Passthrough`.
  2. **Local `.cordis.internal` service** (lines 286–321): invokes `target_handle.handle_wasi_http_request_streaming` under `with_inherited_plugin_stack` and `ACTIVE_HTTP_CHAIN_DEPTH.scope(next_depth, ...)`, mapping reentrancy to `LoopDetected` and body overflow to `HttpRequestBodySize`.
  3. **External HTTP via `cordis_http::Http`** (lines 322–360): attaches trailers/body/headers, executes `http_client.request`, checks `Content-Length`, and wraps response stream in `IncomingResponseData`.
- `WasmStoreState` HTTP methods (lines 362–593):
  - `http_outgoing_request_new` / `http_outgoing_request_body`: fail-fast check `has_outbound_http_capability()`.
  - `http_future_trailers_get` / `http_outgoing_body_finish` / `http_future_incoming_response_get`.
  - `http_outgoing_handle` (lines 467–592): validates URL, resolves target, acquires `outbound_semaphore` permit (`ConnectionLimitReached` if full), upgrades unfinished request `BodyChannel` from `Buffered` to `Streaming` preserving any already-written prefix bytes (lines 514–548), reserves a `WasiHttpTaskTracker` slot, spawns `execute_outbound_request`, and returns `WasiHttpFutureIncomingResponse`.

### 6.7 `resources.rs` (519 lines) & `tracker.rs` (316 lines)

- **`resources.rs`**:
  - Cancel-safe state machines `OneShotFuture<T>` (lines 28–63) and `FutureTrailersState` (lines 73–116): borrow inner `oneshot::Receiver` / `TrailersFuture` in place during `wasi:io/poll` so cancellation never drops a ready result.
  - All 11 WASI HTTP resource structs (`WasiHttpIncomingBody`, `WasiHttpFutureTrailers`, `WasiHttpOutgoingBody`, `WasiHttpIncomingRequest`, `WasiHttpOutgoingRequest` with `string_reservation`, `WasiHttpRequestOptions`, `WasiHttpOutgoingResponse`, `WasiHttpResponseOutparam`, `WasiHttpIncomingResponse`, `WasiHttpFutureIncomingResponse`) plus `CapturedOutgoingResponse`, `CapturedResponseError`, `StreamingOutparamSlot`.
  - `Drop` on `WasiHttpOutgoingBody` (lines 208–219) fails unfinished channels; `Drop` on `WasiHttpFutureIncomingResponse` (lines 278–287) aborts unconsumed outbound tasks and releases semaphore permits.
  - Request injection & response extraction: `push_incoming_request_and_outparam` (lines 356–364), `push_streaming_incoming_request_and_outparam` (lines 365–384), `finalize_captured_response` (lines 497–511), `into_streaming_response` (lines 512–518).
- **`tracker.rs`**:
  - `WasiHttpTaskTracker` (lines 78–315): manages `TaskSlab` (in-flight outbound `AbortHandle`s + semaphore permits), `child_pollables`, `streams` (tracked via `Weak<()>` liveness tokens), and `resources`, bounded by `max_resources` and `WASI_HTTP_HANDLE_META_BYTES = 64` per handle in `HostHeapBudget`.
  - `reset(&mut self, table)` (lines 262–289): aborts all in-flight tasks, then deletes transient per-call HTTP resources in strict topological order (child pollables -> streams, including any dynamically discovered pollable children of streams -> parent resources), leaving persistent WASI stdio and preopen handles untouched.

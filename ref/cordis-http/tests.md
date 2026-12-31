# `crates/cordis-http` — Test Suite & Benchmarks (`tests/*`)

Part 2 reference for the performance benchmark suite (`tests/perf_bench.rs`) and the unified integration test binary (`tests/suite/*`).

---

## 1. `crates/cordis-http/tests/perf_bench.rs` (958 lines)

Standalone benchmark/regression test binary (`#[ignore]`-able or runnable directly) measuring hot-path latency and verifying zero-regression performance invariants across:

- `HttpHeaders` / `HeaderPatch` construction, overlay compilation, and `Http::get` header assembly.
- `ProxyConfig` / `CompiledProxy` / `HostPatternSet` `no_proxy` matching (fast-path URL parsing, CIDR binary search, thread-local cache hits).
- `sanitize_url` / `resolve_url_with_base` fast paths.
- `cached_http_rustls_client_config` thread-local snapshot hit rate and contention.
- `codec::{compress_bytes, decompress_bytes, decompress_stream}` throughput and pool reuse across gzip, deflate, brotli, zstd.
- `NtexHttpTransport` keep-alive connection pooling, HTTP/2 multiplexing, inline ≤64 KiB body fast path, and H1 trailer wire filter overhead.

---

## 2. `crates/cordis-http/tests/suite/main.rs` (24 lines)

Single integration test entry point (`cargo test -p cordis-http --test suite`) declaring 8 submodules so Cargo links only one test binary instead of 8:

- `mod common;`
- `mod core;`
- `mod insights_regression;`
- `mod security_and_proxy;`
- `mod socks_and_perf;`
- `mod sse;`
- `mod trailers;`
- `mod transport;`

---

## 3. `crates/cordis-http/tests/suite/common.rs` (1,174 lines)

Shared test harness, mock servers, proxies, compression/PKI fixtures, and macros:

- **Locks**: `HIGH_FD_TEST_LOCK` (serializes high-FD pooling tests), `TLS_CACHE_LOCK` (serializes global TLS cache counter assertions).
- **Macros**: `http_test!` (wraps `#[tokio::test]` with standard multi-thread or `current_thread` flavor + timeout safety), `drive_until!` (polls an async future until condition/deadline).
- **Client factories**: `http_client`, `single_worker_http`, `single_worker_transport`, `http_with_ntex`, `req()`, `get_text`, `timed`, `assert_err_code`, `expect_err_code`, `assert_ssrf_blocked`, `TempDir`.
- **Mock servers**:
  - `RouteServer` / `RouteAction` (`ok`, `ok_close`, `status`, `redirect`, `custom`, `accepted_conns()`): Lightweight async TCP HTTP/1.1 test server with keep-alive support and connection counting.
  - `TestServer` (`spawn_raw_server`, `spawn_raw_loop_server`, `closed_ephemeral_port`): Raw TCP servers for malformed framing, slow-drip bodies, stalling, and connection-refused tests.
  - `KeepAliveServer`, `ForwardProxy` (HTTP forward proxy with optional Basic auth & keep-alive), `spawn_connect_proxy` (HTTPS `CONNECT` tunnel proxy with optional auth, custom status, and TLS-in-TLS support).
  - HTTP/1.1 wire helpers: `read_http_request`, `read_chunked_wire_step`, `http_ok_response`, `write_http_ok`, `request_path`.
- **`compression` submodule**: Helper encoders for gzip, deflate (zlib + raw), brotli, zstd, concatenated multi-frame payloads, and decompression bombs.
- **`tls_pki` submodule** (`cfg(feature = "tls")`): Embedded/generated test CA, server cert/key (`localhost`, `127.0.0.1`), `test_tls_config()`, `build_default_tls_server_config()`, `spawn_tls_raw_server`, `read_sync_http_head`.

---

## 4. Integration Test Modules (`tests/suite/*.rs`)

### `tests/suite/core.rs` (3,024 lines — 27 tests)

Covers core non-transport and end-to-end API behavior:

- `HttpErrorCode` serialization/predicates/postcard roundtrips; `RetryConfig` / `ResolvedRetryPolicy` / jitter / backoff / `Retry-After` HTTP-date.
- SSRF IP blocklists and `cordis_integrity` interoperability; `SsrfDnsCache` loopback handling.
- `HttpHeaders` (`override_from`, `extend_from`, `HeaderPatch` overlay/deserialize case normalization, `retain_keys`, validators, sanitization, MIME types).
- `ResponseBody` (`content_length`, `error_for_status_ref`, `chunk()`, `into_stream()`, consumer body limit, borrowed config view).
- Feature-gated tests when `tls` or `compression` are disabled; non-HTTP scheme rejection; all HTTP verbs, JSON, postcard, forms, deferred builder errors, `try_clone`.
- `Http::extend`, `cordis-core` intercepts, inherited headers/proxy/retry, config validation & `config_schema()`, redirect `Host` stripping & unified redirect state machine.
- Codec unit/integration coverage: multi-frame/stacked encodings, bombs, forged Zstd content-size headers, deflate raw/zlib fallback, `compress_stream` inline/coalescing, `decompress_bytes_layers`, `bytes_to_native` zero-copy.
- `parse_port_bytes`, `resolve_overrides`, `TlsVersion` bounds, `HttpVersionPolicy`, `TcpKeepaliveConfig`, `DnsResolver` config & `WasmStubTransport`.

### `tests/suite/insights_regression.rs` (1,975 lines — 20 tests)

Targeted regression tests pinning past security, correctness, and performance fixes:

- `HeaderPatch` duplicate values; proxy URL fast-path vs slow-path parity; deflate inline cap & bomb enforcement.
- Happy Eyeballs interleaving & race cancellation; non-replayable stream failover; pooled streaming codecs & offload threshold boundary.
- Owned headers & redirect replay; `HttpTlsConfig::digest` & `SecretBytes` `Arc` sharing/`PartialEq`/`Hash`; TLS cache isolation & concurrent eviction.
- Consumed stream error; multipart buffered/streaming/escaping/faults; TLS DER & proxy zeroization + CONNECT auth.
- `RequestBody::take_stream` adapting `NativeStream`/multipart; `resolve_url` credential redaction; retry final-attempt headers.
- Strict H1 framing; SOCKS4 dual-stack IPv4 filtering; native roots & native root load error propagation; IPv6 special-purpose SSRF ranges.
- Retry budget sharding/overflow/port isolation; `Debug` secret redaction across all config/header/proxy/TLS types; sensitive query parameter redaction on redirects.

### `tests/suite/security_and_proxy.rs` (2,516 lines — 17 tests)

Deep security, DNS, and proxy protocol verification:

- `ProxyConfig`, `IpRange`, `HostPatternSet` CIDR/wildcard/port edge cases.
- Pinned direct, HTTPS, and forward-proxy connection pooling & isolation; high-FD 128-host pool reuse.
- SSRF DNS rotation, pin TTL, single lookup; SSRF loopback, scheme, redirect, and hostname blocking.
- DNS singleflight coalescing, leader cancellation cleanup, DNS rebinding protection, concurrency cap, timeout, and seeded HashDoS defense.
- HTTPS→HTTP downgrade rejection; `https_only`.
- Forward proxy Basic auth, IPv6 host formatting, `no_proxy`, proxy SSRF pinning, proxy chunked streaming/keep-alive/stale retry, strict framing & header floods, streaming upload + `100-Continue`.
- HTTPS `CONNECT` errors, bare LF rejection, wire limits, TLS-in-TLS HTTPS proxy, cross-origin redirect proxy reset, proxy TCP socket options, dual-stack proxy `local_address` filtering, ASCII OWS framing, and async custom `DnsResolver` precedence/cache/singleflight/SSRF.

### `tests/suite/socks_and_perf.rs` (535 lines — 4 tests + mock SOCKS4/5 servers)

- `spawn_mock_socks5` (`L168`) & `spawn_mock_socks4` (`L281`).
- `socks5_no_auth_rfc1929_auth_socks5h_and_errors` (`L341`): No-auth, RFC 1929 username/password, remote DNS (`socks5h`), auth/reply error codes.
- `socks4_and_socks4a_roundtrip_and_rejection` (`L424`): IPv4 SOCKS4, remote-DNS SOCKS4a, rejection codes.
- `socks5_https_tunnel_preserves_target_tls_sni` (`L450`): Verifies target TLS SNI over SOCKS5 tunnel.
- `lazy_header_replay_redirects_and_cross_origin_stripping` (`L479`): Verifies `HeaderReplay` lazy reconstruction and cross-origin credential stripping.

### `tests/suite/sse.rs` (392 lines — 7 tests)

- `sse_basic_framing_multiline_event_id_retry_comments_and_bom` (`L16`).
- `sse_chunked_1byte_splits_utf8_bom_and_crlf_boundaries` (`L64`).
- `sse_enforces_line_and_event_buffer_limits_and_propagates_errors` (`L93`).
- `sse_event_json_decoding` (`L122`).
- `sse_real_http_streaming_over_tcp` (`L138`).
- `sse_exempts_implicit_default_max_body_bytes_and_honors_explicit_limit` (`L190`).
- `sse_compressed_event_stream_exempts_default_limit_and_enforces_ratio` (`L299`).

### `tests/suite/trailers.rs` (1,154 lines — 10 tests + H2 raw frame helpers)

- `http1_chunked_request_and_response_trailers_roundtrip` (`L77`).
- `http1_keepalive_chunked_response_trailers_no_cross_request_leak` (`L154`).
- `http1_gzip_chunked_response_preserves_trailers_across_decompression` (`L185`).
- `http2_prior_knowledge_request_and_response_trailers_roundtrip` (`L315`).
- `spoofed_internal_trailer_header_cannot_steal_concurrent_victim_trailers` (`L403`): Verifies SipHash-MAC anti-spoofing and `x-cordis-internal-trailer-id` stripping.
- `dropped_streaming_trailers_propagate_transport_error_and_clean_eof_returns_none` (`L537`).
- `http10_gating_and_malformed_or_aborted_chunked_responses_reclaim_trailer_registry` (`L657`).
- `h1_wire_64kib_one_byte_chunks_and_1xx_head_and_proxy_origin_rewrite` (`L742`).
- `h2_streaming_request_trailers_and_h1_passthrough_sync` (`L835`).
- `single_read_chunked_fast_path_inline_trailers_spoof_and_slab_reuse` (`L919`).
- `capture_trailers_false_bypasses_h1_wire_while_preserving_anti_spoof_req_trailers_and_h2` (`L1054`).

### `tests/suite/transport.rs` (4,165 lines — 40 tests + mTLS/H2/h2c/UDS harnesses)

- Unit/signal/fast-path tests: `transport_unit_config_ip_percent_proxy_and_connect_deadlines` (`L57`), `signals_aborts_and_streaming_cancellation_leave_zero_listeners` (`L131`), `inline_buffered_fast_path_handles_empty_small_boundary_timeout_abort_and_limits` (`L213`), `http_fetch_hooks_fast_path_schemes_and_init_mutations` (`L273`).
- Timeouts, retries & streaming: `overall_timeout_enforced_across_redirect_hops_and_cancelled_on_guard_drop` (`L375`), `slow_drip_drop_and_backpressured_streaming_body_timeouts_and_aborts` (`L406`), `ntex_transport_spawns_fallback_workers_lazily` (`L523`), `retry_after_clamping_overall_timeout_and_deterministic_zero_retries` (`L541`), `body_headers_and_connect_timeouts_enforce_independently` (`L655`), `redirects_modes_pinning_hooks_loops_and_headers` (`L741`), `streaming_body_redirect_follow_stop_manual_and_downgrade_boundaries` (`L929`), `direct_streaming_upload_delivers_first_chunk_before_stream_ends` (`L1014`).
- Shutdown & runtime safety: `fiber_disposal_and_drop_do_not_stall_current_thread_runtime` (`L1074`), `sync_close_and_sync_drop_work_outside_tokio_runtime` (`L1115`), `streaming_transport_close_close_async_and_drop_report_network_error_instead_of_clean_eof` (`L3853`).
- Decompression & response ergonomics: `direct_transport_decompression_opt_out_bombs_and_edge_cases` (`L1139`), `decompression_bombs_ratios_zstd_window_and_concatenated_frames` (`L1268`), `compressed_sse_and_stream_limit_drop_cleanup` (`L1359`), `streaming_decompression_offload_coalescing_and_high_expansion` (`L1411`), `response_content_length_status_ref_chunk_version_and_options_end_to_end` (`L1485`), `decompress_stream_supports_more_than_four_layers_enforces_ratio_and_preserves_errors` (`L2967`).
- TLS, mTLS, PQ & HTTP/2: `tls_unit_pq_digest_cache_validation_and_mtls_redaction` (`L1703`), `cached_tls_config_contention_and_lru_eviction` (`L1797`), `mtls_identities_strict_pq_and_rejection` (`L1858`), `tls_propagation_overrides_pool_isolation_redirects_and_invalid_fail_closed` (`L1918`), `tls_config_and_shared_validated_caches_hit_across_overrides_and_validation` (`L1980`), `h2_alpn_multiplexing_errors_cancellation_timeout_and_h1_fallback` (`L2155`), `tls_version_bounds_enforce_negotiated_protocol_and_reject_mismatches` (`L3078`), `http_version_policy_h1_only_strict_h2_h2c_tcp_uds_overrides_and_pool_isolation` (`L3481`).
- Pooling, pinning, backpressure, UDS, TCP options & L1 DNS: `pooling_pinned_ips_worker_eviction_connect_timeout_reuse_and_shared_budget` (`L2215`), `dynamic_connect_timeout_and_concurrent_deadline_isolation` (`L2308`), `same_uri_and_mixed_timeout_warm_cold_connect_deadlines_do_not_steal` (`L2381`), `expired_authority_pin_refresh_and_hot_eviction_at_cap` (`L2483`), `duration_auth_native_body_final_timeout_retry_budget_classifier_and_pool_tuning` (`L2536`), `pooled_concurrent_keepalive_and_cold_connect_never_abort_or_swap_timeouts` (`L2805`), `outbound_request_rejects_duplicate_and_malformed_host_headers` (`L2945`), `resolve_overrides_single_multi_redirect_port0_precedence_extend_and_ssrf` (`L3016`), `typed_error_codes_cover_all_variants_and_wire_paths` (`L3164`), `unix_domain_socket_get_post_keepalive_isolation_validation_ssrf_and_redirects` (`L3301`), `worker_backpressure_bounds_in_flight_and_honors_abort_and_timeout` (`L3699`), `replayable_bytes_body_normalized_once_across_failover_and_stale_retry` (`L3786`), `tcp_socket_options_local_address_binding_and_family_mismatch` (`L3957`), `tcp_socket_options_nodelay_keepalive_and_per_request_validation` (`L4014`), `tcp_socket_options_pool_isolation` (`L4044`), `worker_local_l1_custom_dns_sharing_aba_reuse_and_eviction` (`L4105`).

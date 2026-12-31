# `cordis-package-sdk` — Test Suite & Benchmarks (`tests/`)

This document provides the reference for all integration tests and performance benchmarks under `crates/cordis-package-sdk/tests/`.

Files covered:

- `crates/cordis-package-sdk/tests/perf_bench.rs`
- `crates/cordis-package-sdk/tests/suite/main.rs`
- `crates/cordis-package-sdk/tests/suite/wire_and_config.rs`
- `crates/cordis-package-sdk/tests/suite/runtime_and_rpc.rs`
- `crates/cordis-package-sdk/tests/suite/wasi_wrappers.rs`

---

## `tests/perf_bench.rs`

- `#![forbid(unsafe_code)]`, `#![cfg(all(feature = "runtime", feature = "std"))]`.
- Includes workspace harness `../../../tests/common_bench.rs` (`bench_pipe_compact`).
- Single `#[ignore]` benchmark test `cordis_package_sdk_perf_suite` (`tests/perf_bench.rs:90-298`) covering 19 hot-path microbenchmarks:
  1. `dispatch_call_local_hit_small` (16 callbacks)
  2. `dispatch_call_local_hit_256` (256 callbacks across 2 services)
  3. `dispatch_call_typed_rpc` (decode + encode)
  4. `dispatch_call_miss`
  5. `dispatch_event_miss` (`HAS_EVENTS` fast-path)
  6. `service_router_dispatch_raw` (64 methods)
  7. `service_router_dispatch_typed` (64 methods)
  8. `rpc_http_route_roundtrip` (`HttpRequestEnvelope` -> `HttpResponseEnvelope`)
  9. `rpc_encode_kv_set` (`with_encoded` + `BorrowedBytes`)
  10. `rpc_encode_logger_with_fields`
  11. `apply_trait_plugin_raw`
  12. `apply_trait_plugin_wire_config` (`FlatArena` zero-copy config decode)
  13. `apply_trait_plugin_empty` (`EmptyObj` fast-path)
  14. `wasi_http_method_parse`
  15. `wasi_http_dispatch_headers_inline`
  16. `wasi_http_dispatch_headers_indexed_trailers`
  17. `wasi_http_streaming_send_headers_trailers`
  18. `wasi_http_validate_headers_inline_6`
  19. `wasi_http_validate_headers_indexed_16`

---

## `tests/suite/main.rs`

- `#![forbid(unsafe_code)]`.
- Defines `IntoWireVal` trait (`main.rs:2-19`) and `cfg_val!` declarative macro (`main.rs:20-59`) for ergonomic `WireConfigValue` construction in tests.
- `#[cfg(all(feature = "runtime", feature = "std", not(target_arch = "wasm32")))] pub(crate) mod common` (`main.rs:60-107`):
  - `UNSUPPORTED_HOST_MSG` constant matching `src/host.rs:21`.
  - `ResetGuard` RAII mutex guard (`RUNTIME_LOCK`) that calls `runtime::run_disposers()` on creation and drop so parallel test threads do not pollute the thread-local `RUNTIME`.
  - Helpers: `make_http_request`, `dispatch_typed`, `dispatch_http`, `open_stream`, `pull_chunk`, `close_stream`, `assert_unsupported`.
- Declares submodules: `runtime_and_rpc`, `wasi_wrappers`, `wire_and_config`.

---

## `tests/suite/wire_and_config.rs`

Tests codec bounds, wire DTO round-trips, RFC 9110 header validation, WIT/example sync, and `WireConfigValue` / `flat_wire` deserialization:

- `codec_bounds_presizing_and_service_constants`: verifies all 9 `SERVICE_*` constants, trailing-byte rejection, `encode_bounded`/`decode_bounded` limits, and partial serialization failure handling.
- `http_builders_envelopes_headers_and_bounds`: verifies `HttpRequest`, `HttpStreamRequestOpenRequest`, `HttpResponse`, `HttpRequestEnvelope`, `HttpResponseEnvelope`, `HttpStreamRouteResponse`, and `HttpResponseStream` builders, header case-insensitivity, postcard round-trips, and 1 MiB bounds.
- `wire_dtos_log_levels_and_ssr_head_elements_round_trip`: round-trips all FS, Env, HTTP, KV, Timer, ConfigSchema, LogLevel/HostLogLevel/LogEntry, and (with `ssr`) SSR Fragment/HeadElement/TemplateValue DTOs, plus a 50,000-deep `HtmlNode` drop test (verifying iterative drop does not stack-overflow).
- `http_token_and_header_validation_matches_rfc9110`: exhaustively tests all 128 ASCII bytes against RFC 9110 `tchar` (77 valid) and field value (96 valid), plus CRLF/NUL/DEL injection rejection.
- `wit_contract_and_polyglot_examples_stay_synced`: enforces byte-for-byte parity between `crates/cordis-package-wasm/wit/plugin.wit` and `examples/wit/cordis-plugin.wit`, and ensures no polyglot example references stale `0.2.0` / `lifecycle.on-event` symbols.
- `apply_trait_plugin_decodes_postcard_entries_wire_falsy_and_defaults`: verifies `ConfigEncoding::Wire` vs `ConfigEncoding::Raw` (including `0x00..=0x06` leading-byte parity), empty config fallback, and `plugin!(raw ...)` macro expansion.
- `wire_config_deserializer_rejects_depth_and_overflow`, `apply_trait_plugin_decodes_deeply_nested_wire_config_and_surfaces_limit_errors`, `wire_config_lazy_depth_enforcement_on_unconsumed_container_tails`, `streaming_wire_de_drains_unread_seq_and_map_tails_and_enforces_depth_bounds`: verifies `MAX_CONFIG_DECODE_DEPTH` (32), `DEFAULT_MAX_WIRE_DEPTH` (128), `IgnoredAny`/partial map/seq tail draining, and depth enforcement on skipped subtrees.
- `wire_config_parity_map_null_unit_enum_u128_narrowing_and_non_finite_floats`: verifies parity between `decode_wire_config` and `flat_wire` for unit/newtype enums, `u128` widening/negative rejection, and `NaN`/`±Inf` rejection.
- `wire_cursor_and_config_reject_oversized_varint_lengths` and `flat_wire_arena_bounds_untrusted_lengths_and_decodes_large_valid_configs`: verifies `FlatArena::consume_budget` rejects forged length prefixes and nested length-amplification bombs while still decoding large valid configs.

---

## `tests/suite/runtime_and_rpc.rs`

Tests guest runtime dispatch, RPC framing parity, native stubs, and plugin macros:

- `local_callbacks_o1_routing_reentrancy_and_disposers`: tests 256-callback routing across services, overwrite, self-unregistering callbacks, nested cross-callback calls, LIFO disposer order, and table clearing on dispose.
- `typed_server_and_ssr_callbacks_streaming_and_cleanup`: tests `rpc::server` route/streaming/chunk/close callbacks and `rpc::ssr` head-hook/slot/fragment/helper callbacks.
- `borrowed_rpc_request_tuples_match_owned_wire_structs`: verifies byte-for-byte postcard parity between every zero-copy borrowed tuple / `*RequestRef` in `src/rpc/` and its corresponding owned wire struct in `cordis-package-wasm::wire`.
- `native_stubs_rpc_clients_logger_kv_and_stream_guards`: verifies all native stubs return `UNSUPPORTED_HOST_MSG`, payload-limit enforcement before host calls, and `HttpResponseStream` / `HttpRequestStream` state transitions.
- `cordis_plugin_macros_and_service_router_contract` and `dx_helpers_plugin_macros_responses_timers_kv_and_http`: tests `CordisPlugin`, `export_plugin!`, `plugin!`, `ServiceRouter`, and custom dispose + `on_dispose` ordering.
- `round3_*` regression tests: event buckets, reentrant callback error reporting, `HeapTable`/`PairKey` collision-chain removal, `Logger::log_with_fields` dishonest `size_hint` protection, `HttpResponseStream::read_all` auto-close, 128B inline vs 129B heap spill boundary, `on_route` response limit enforcement, and HTTP header/status-text validation across all 4 route modes (plus SSR fragment tests at lines 736-811).

---

## `tests/suite/wasi_wrappers.rs`

Tests `wasi_http` and `wasi_cloud` wrappers on native targets:

- `wasi_http_request_and_response_builders_headers_and_body_helpers`, `wasi_http_into_response_handler_trait_and_declarative_macros`, `wasi_http_outgoing_native_validation_and_options`, `wasi_http_request_constructors_parse_full_urls_and_edge_cases`.
- `wasi_http_forbidden_headers_shared_predicate`, `wasi_http_headers_inline_indexed_spill_and_postcard_compat`, `wasi_http_headers_logical_equality_across_inline_and_indexed_modes`.
- `wasi_http_error_direction_and_typed_size_errors`, `wasi_http_into_error_response_status_mapping_sanitization_and_custom_errors`, `wasi_http_error_to_response_sanitizes_internal_details`.
- `wasi_http_incoming_and_outgoing_trailers`, `wasi_http_response_writer_send_validates_trailers_before_committing`, `wasi_http_streaming_head_suppresses_body_and_trailers_across_all_paths`, `wasi_http_dispatch_handler_strips_body_and_trailers_on_head`.
- `wasi_http_and_kv_json_helpers_round_trips_and_error_paths` (`#[cfg(feature = "json")]`).
- `wasi_http_native_parity_response_validation_outbound_headers_and_dropped_writer`.
- `wasi_cloud_native_unsupported_and_types`, plus `wasi_http::__wait_all_with` fan-in ordering/error tests and `wasi_cloud::tracing` (`Datetime`, `KeyValue` JSON escaping, `SpanContext::is_valid`, `SpanGuard` lifecycle/clock-skew clamping) in lines 800-1116.

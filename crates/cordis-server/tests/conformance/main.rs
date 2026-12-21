#![forbid(unsafe_code)]

//! Comprehensive conformance integration test suite for `crates/cordis-server`,
//! covering all behavioral scenarios from `packages/server/core/tests/index.spec.ts`,
//! plus `postcard` serialization round-trips and WASM-only plugin envelope routes.

mod compression_workers_and_ids;
mod error_cascade_and_shutdown;
mod harness;
mod health_head_and_cookies;
mod intercept_accept_and_limits;
mod lifecycle_and_routing;
mod middleware_and_bodies;
mod rate_limit_and_schema;
mod ssr_and_hardening;
mod streams_disposal_and_errors;
mod wasm_route_index_and_head;
mod websocket_close_and_compression;
mod websocket_protocol;

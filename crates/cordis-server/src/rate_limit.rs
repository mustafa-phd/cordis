//! O(1) Generic Cell Rate Algorithm (GCRA) HTTP rate-limiting middleware (`server:rate-limit`)
//! for `cordis-server` and `ntex`.
//!
//! Features:
//! - Pure-Rust, zero-regex, zero-`unsafe` O(1) GCRA algorithm with sharded `HashMap` buckets and
//!   bounded O(1) FIFO eviction (`max_entries`) using `cordis_core::lock`
//! - Binary `postcard` serialization for [`RateLimitConfig`] and [`RateLimitRouteOverride`]
//! - Full `wasm32-unknown-unknown` compatibility for configuration, allowlist matching, and GCRA evaluation
//! - Trusted client IP extraction via [`crate::forwarded::evaluate`] and exact/CIDR allowlists via
//!   [`crate::forwarded::CidrTrie`]
//! - Optional consecutive-violation ban thresholds
//! - Standard `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, and `Retry-After` headers
//! - Native `cordis-server` lifecycle integration (`ServerRequestEvent` / `ServerRouteRequestEvent`)
//!   and `ntex` middleware adapter ([`RateLimitMiddleware`]) gated behind `#[cfg(not(target_arch = "wasm32"))]`

pub mod config;
pub mod core;

#[cfg(not(target_arch = "wasm32"))]
pub mod cordis_integration;
#[cfg(not(target_arch = "wasm32"))]
pub mod ntex_middleware;

pub use config::{
    DEFAULT_MAX_ENTRIES, DEFAULT_MAX_REQUESTS, DEFAULT_SHARDS, DEFAULT_WINDOW_MS,
    ROUTE_OPTION_RATE_LIMIT, RateLimitConfig, RateLimitError, RateLimitRouteOverride,
};
pub use core::{
    CompiledAllowlist, CompiledRateLimitPolicy, GcraParams, RateLimitDecision, RateLimitStore,
};

#[cfg(not(target_arch = "wasm32"))]
pub use cordis_integration::{
    KeyExtractor, RateLimitHandle, register, register_with_key_extractor,
};
#[cfg(not(target_arch = "wasm32"))]
pub use ntex_middleware::{NtexKeyExtractor, RateLimitMiddleware, RateLimitMiddlewareService};

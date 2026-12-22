//! CORS and preflight `OPTIONS` middleware (`server:cors`) for `cordis-server` and `ntex`.
//!
//! Features:
//! - Pure-Rust, zero-regex CORS configuration, validation, header evaluation, and `Vary` merging
//! - Binary `postcard` serialization for [`CorsConfig`], [`OriginPolicy`], and [`CorsRouteOverride`]
//! - Full `wasm32-unknown-unknown` compatibility for all config and policy evaluation logic
//! - Native `ntex` HTTP middleware ([`CorsMiddleware`]) and `cordis-server` integration ([`register`])
//!   gated behind `#[cfg(not(target_arch = "wasm32"))]`, preserving CORS headers on error responses

pub mod config;
pub mod core;

#[cfg(not(target_arch = "wasm32"))]
pub mod cordis_integration;
#[cfg(not(target_arch = "wasm32"))]
pub mod ntex_middleware;

pub use config::{
    CorsConfig, CorsError, CorsRouteOverride, DEFAULT_CORS_METHODS, DEFAULT_OPTIONS_SUCCESS_STATUS,
    OriginPolicy, ROUTE_OPTION_CORS, is_valid_header_value,
};
pub use core::{CompiledCorsPolicy, CorsDecision, CorsRequestInfo, merge_vary};

#[cfg(not(target_arch = "wasm32"))]
pub use cordis_integration::{CorsHandle, register};
#[cfg(not(target_arch = "wasm32"))]
pub use ntex_middleware::{CorsMiddleware, CorsMiddlewareService};

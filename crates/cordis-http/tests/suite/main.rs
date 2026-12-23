#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
mod common;

#[cfg(not(target_arch = "wasm32"))]
mod abort_lifecycle;
#[cfg(not(target_arch = "wasm32"))]
mod buffered_fast_path;
#[cfg(not(target_arch = "wasm32"))]
mod cookie_jar;
#[cfg(not(target_arch = "wasm32"))]
mod deadlines_and_streaming;
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
mod decompression_parity;
#[cfg(not(target_arch = "wasm32"))]
mod delta_config_compile;
#[cfg(all(not(target_arch = "wasm32"), any(not(feature = "tls"), not(feature = "compression"))))]
mod feature_disabled;
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
mod h2_client;
#[cfg(not(target_arch = "wasm32"))]
mod http_parity_core;
#[cfg(not(target_arch = "wasm32"))]
mod http_parity_errors;
#[cfg(not(target_arch = "wasm32"))]
mod http_parity_headers;
#[cfg(not(target_arch = "wasm32"))]
mod http_parity_protocols;
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
mod mtls;
#[cfg(not(target_arch = "wasm32"))]
mod pinned_direct_pool;
#[cfg(not(target_arch = "wasm32"))]
mod proxy;
#[cfg(not(target_arch = "wasm32"))]
mod proxy_framing_security;
#[cfg(not(target_arch = "wasm32"))]
mod proxy_security_perf;
#[cfg(not(target_arch = "wasm32"))]
mod request_builder;
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
mod security_redirects_and_rebinding;
#[cfg(not(target_arch = "wasm32"))]
mod sse;
#[cfg(not(target_arch = "wasm32"))]
mod ssrf_policy;
#[cfg(not(target_arch = "wasm32"))]
mod ssrf_pooling_and_sharding;
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
mod tls_cache_concurrency;
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
mod tls_propagation;
#[cfg(not(target_arch = "wasm32"))]
mod transport_async_close;
mod unit_error_and_retry;
#[cfg(not(target_arch = "wasm32"))]
mod unit_lru;
mod unit_ssrf;
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
mod unit_tls;
#[cfg(not(target_arch = "wasm32"))]
mod wave1_enhancements;

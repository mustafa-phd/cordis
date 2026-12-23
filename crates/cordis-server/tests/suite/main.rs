#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
mod common;

#[cfg(not(target_arch = "wasm32"))]
mod core_server;
#[cfg(not(target_arch = "wasm32"))]
mod h2_streaming;
#[cfg(not(target_arch = "wasm32"))]
mod headermap_and_routes;
#[cfg(not(target_arch = "wasm32"))]
mod http_refactor_and_hotpaths;
#[cfg(not(target_arch = "wasm32"))]
mod insights_verification;
#[cfg(not(target_arch = "wasm32"))]
mod middleware_and_protocols;
#[cfg(not(target_arch = "wasm32"))]
mod perf_compression_and_static_cache;
#[cfg(not(target_arch = "wasm32"))]
mod request_extensions;
#[cfg(not(target_arch = "wasm32"))]
mod security_protocols;
#[cfg(all(not(target_arch = "wasm32"), feature = "ssr"))]
mod ssr_streaming;
#[cfg(not(target_arch = "wasm32"))]
mod typed_extractors;

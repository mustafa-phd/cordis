#![forbid(unsafe_code)]

#[cfg(feature = "json")]
#[path = "../../../../tests/common_cfg_val.rs"]
pub(crate) mod common_cfg_val;
#[cfg(not(target_arch = "wasm32"))]
#[path = "../../../../tests/common_temp_dir.rs"]
mod common_temp_dir;

#[cfg(not(target_arch = "wasm32"))]
mod common;

#[cfg(not(target_arch = "wasm32"))]
mod arch_pass;
#[cfg(not(target_arch = "wasm32"))]
mod compression_and_streaming;
#[cfg(not(target_arch = "wasm32"))]
mod csrf_and_actions;
#[cfg(not(target_arch = "wasm32"))]
mod early_hints;
#[cfg(not(target_arch = "wasm32"))]
mod extractors_and_routing;
#[cfg(not(target_arch = "wasm32"))]
mod fixes_and_features;
#[cfg(not(target_arch = "wasm32"))]
mod hotpath_zero_alloc;
#[cfg(not(target_arch = "wasm32"))]
mod http_conformance;
#[cfg(not(target_arch = "wasm32"))]
mod oracles_and_concurrency;
#[cfg(not(target_arch = "wasm32"))]
mod params_cookies_tracing;
#[cfg(not(target_arch = "wasm32"))]
mod parity_regression;
#[cfg(not(target_arch = "wasm32"))]
mod payload_slab;
#[cfg(not(target_arch = "wasm32"))]
mod perf_and_file_responder;
#[cfg(not(target_arch = "wasm32"))]
mod routing_and_middleware;
#[cfg(not(target_arch = "wasm32"))]
mod scoped_error_hooks;
#[cfg(not(target_arch = "wasm32"))]
mod security_and_routing_fixes;
#[cfg(all(not(target_arch = "wasm32"), feature = "ssr"))]
mod server_islands;
#[cfg(not(target_arch = "wasm32"))]
mod typed_middleware;
#[cfg(not(target_arch = "wasm32"))]
mod unix_socket;

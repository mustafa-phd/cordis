#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

mod pool_and_routing;
mod redirect_headers;
mod redirects_and_timeouts;
mod streaming_and_lifecycle;
mod validation_and_limits;

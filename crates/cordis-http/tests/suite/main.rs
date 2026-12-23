#[cfg(not(target_arch = "wasm32"))]
mod common;

#[cfg(not(target_arch = "wasm32"))]
mod client_and_requests;
#[cfg(all(not(target_arch = "wasm32"), any(not(feature = "tls"), not(feature = "compression"))))]
mod feature_disabled;
#[cfg(not(target_arch = "wasm32"))]
mod proxy;
#[cfg(not(target_arch = "wasm32"))]
mod ssrf_and_security;
#[cfg(not(target_arch = "wasm32"))]
mod streaming_and_lifecycle;
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
mod tls_and_h2;
mod unit;

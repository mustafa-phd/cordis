#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
mod common;

#[cfg(not(target_arch = "wasm32"))]
mod compression_and_streaming;
#[cfg(not(target_arch = "wasm32"))]
mod extractors_and_routing;
#[cfg(not(target_arch = "wasm32"))]
mod routing_and_middleware;

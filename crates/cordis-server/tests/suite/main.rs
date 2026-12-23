#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
mod common;

#[cfg(not(target_arch = "wasm32"))]
mod compression_and_streaming;
#[cfg(not(target_arch = "wasm32"))]
mod extractors_and_handlers;
#[cfg(not(target_arch = "wasm32"))]
mod middleware_and_security;
#[cfg(not(target_arch = "wasm32"))]
mod routing_and_core;
#[cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
mod static_files;

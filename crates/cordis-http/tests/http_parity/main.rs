#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

mod core_methods;
mod errors_and_timeouts;
mod harness;
mod headers_and_keepalive;
mod protocols_and_sse;
mod websocket_frames;
mod websocket_lifecycle;

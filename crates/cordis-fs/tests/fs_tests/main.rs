#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

mod local_policy;
mod policy;
mod routing_and_write;
mod watch;
mod watch_walk;

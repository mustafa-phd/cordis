#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

mod cookies_tls;
mod forms;
mod harness;
mod limits;

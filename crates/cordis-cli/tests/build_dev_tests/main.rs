#![forbid(unsafe_code)]

mod cli_and_config;
#[cfg(not(target_arch = "wasm32"))]
mod native_build;
#[cfg(not(target_arch = "wasm32"))]
mod native_dev;
#[cfg(not(target_arch = "wasm32"))]
mod shortcuts;

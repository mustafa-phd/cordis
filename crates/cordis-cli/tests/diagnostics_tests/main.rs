#![forbid(unsafe_code)]

mod cli_and_yaml;
#[cfg(not(target_arch = "wasm32"))]
mod native_checks;
#[cfg(not(target_arch = "wasm32"))]
mod phase2_checks;

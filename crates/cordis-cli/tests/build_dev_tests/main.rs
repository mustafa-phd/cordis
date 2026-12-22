#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
mod cargo_gate_security;
mod cli_and_config;
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
mod hmr_control;
#[cfg(not(target_arch = "wasm32"))]
mod native_build;
#[cfg(not(target_arch = "wasm32"))]
mod native_dev;
#[cfg(not(target_arch = "wasm32"))]
mod polyglot_and_tooling;
#[cfg(not(target_arch = "wasm32"))]
mod polyglot_gate_security;
#[cfg(not(target_arch = "wasm32"))]
mod shortcuts;
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr", feature = "template"))]
mod template_hmr;

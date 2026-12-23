#![cfg(not(target_arch = "wasm32"))]

#[path = "../common/mod.rs"]
mod common;

#[cfg(feature = "ssr-bridge")]
mod bridges_and_ssr;
mod harness;
mod server_and_fs;
mod wat_fixture;
mod wit_v2;
mod wit_v2_typed;

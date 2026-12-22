#![cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]

mod containment;
mod helpers;
mod inject_merge;
mod lifecycle;
mod manifest_and_integrity;
mod offlock_validation;
mod wasi_policy;

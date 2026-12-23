#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
mod common;
#[cfg(all(any(feature = "local", feature = "memory"), not(target_arch = "wasm32")))]
#[macro_use]
mod conformance;

mod core_tests;
mod filter_glob_tests;

#[cfg(not(target_arch = "wasm32"))]
mod fs_tests;

#[cfg(all(feature = "local", not(target_arch = "wasm32")))]
mod local_ops_tests;
#[cfg(all(feature = "local", unix, not(target_arch = "wasm32")))]
mod local_security_tests;
#[cfg(all(feature = "local", not(target_arch = "wasm32")))]
mod local_watcher_tests;

#[cfg(all(feature = "memory", not(target_arch = "wasm32")))]
mod memory_tests;

#[cfg(not(target_arch = "wasm32"))]
mod walk_glob_tests;

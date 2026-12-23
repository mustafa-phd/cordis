#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
#[macro_use]
mod common;

mod core_unit_tests;
mod filter_tests;
mod glob_tests;
mod watcher_tests;

#[cfg(not(target_arch = "wasm32"))]
mod fs_tests;
#[cfg(not(target_arch = "wasm32"))]
mod metadata_ops_tests;
#[cfg(not(target_arch = "wasm32"))]
mod write_tests;

#[cfg(all(feature = "local", not(target_arch = "wasm32")))]
mod local_conformance;
#[cfg(all(feature = "local", not(target_arch = "wasm32")))]
mod local_ops_tests;
#[cfg(all(feature = "local", unix, not(target_arch = "wasm32")))]
mod local_realpath_confinement_tests;
#[cfg(all(feature = "local", unix, not(target_arch = "wasm32")))]
mod local_security_tests;
#[cfg(all(feature = "local", not(target_arch = "wasm32")))]
mod local_watcher_tests;

#[cfg(all(feature = "memory", not(target_arch = "wasm32")))]
mod memory_conformance;
#[cfg(all(feature = "memory", not(target_arch = "wasm32")))]
mod memory_quota_tests;
#[cfg(all(feature = "memory", not(target_arch = "wasm32")))]
mod memory_tests;

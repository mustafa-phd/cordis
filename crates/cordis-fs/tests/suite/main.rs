#![forbid(unsafe_code)]

mod async_io;
mod common;
#[cfg(feature = "local")]
#[path = "../../../../tests/common_temp_dir.rs"]
mod common_temp_dir;
mod core_memory;
#[cfg(all(feature = "local", feature = "memory", not(target_arch = "wasm32")))]
mod differential_fs;
mod differential_glob;
mod hardening_and_perf;
#[cfg(feature = "local")]
mod local_and_security;
mod open_temp_file;
mod seeded_rng;
mod slice;
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
mod spooled_temp_file;
#[cfg(feature = "memory")]
mod walk_ignores;
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
mod watch_boundary_races;
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
mod watch_cache_regression;
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
mod watch_hub;
#[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
mod watch_polling;

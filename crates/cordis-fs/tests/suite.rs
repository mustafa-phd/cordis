#![forbid(unsafe_code)]

#[macro_use]
#[path = "suite/common.rs"]
mod common;

#[path = "suite/core_and_memory.rs"]
mod core_and_memory;

#[path = "suite/env_and_confine_security.rs"]
mod env_and_confine_security;

#[cfg(all(feature = "local", not(target_arch = "wasm32")))]
#[path = "suite/local_ops_and_watcher.rs"]
mod local_ops_and_watcher;

#[cfg(all(feature = "local", unix, not(target_arch = "wasm32")))]
#[path = "suite/local_security.rs"]
mod local_security;

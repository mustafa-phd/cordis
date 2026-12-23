#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
#[path = "suite/common.rs"]
mod common;

#[path = "suite/abi_and_signatures.rs"]
mod abi_and_signatures;
#[cfg(not(target_arch = "wasm32"))]
#[path = "suite/byte_bus_e2e.rs"]
mod byte_bus_e2e;
#[cfg(not(target_arch = "wasm32"))]
#[path = "suite/fault_isolation.rs"]
mod fault_isolation;
#[cfg(not(target_arch = "wasm32"))]
#[path = "suite/host_and_runtime.rs"]
mod host_and_runtime;
#[cfg(not(target_arch = "wasm32"))]
#[path = "suite/loader_and_cache.rs"]
mod loader_and_cache;
#[cfg(not(target_arch = "wasm32"))]
#[path = "suite/manifest_and_profiles.rs"]
mod manifest_and_profiles;
#[cfg(not(target_arch = "wasm32"))]
#[path = "suite/security_hardening.rs"]
mod security_hardening;

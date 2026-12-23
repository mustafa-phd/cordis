#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
mod common;

#[cfg(not(target_arch = "wasm32"))]
mod abi_linker_isolation;
mod abi_policy_and_signature;
#[cfg(not(target_arch = "wasm32"))]
mod byte_bus_e2e;
#[cfg(not(target_arch = "wasm32"))]
mod disk_cache;
#[cfg(not(target_arch = "wasm32"))]
mod fault_isolation;
#[cfg(not(target_arch = "wasm32"))]
mod hardening_invariants;
#[cfg(not(target_arch = "wasm32"))]
mod host_unit;
#[cfg(not(target_arch = "wasm32"))]
mod integration;
#[cfg(not(target_arch = "wasm32"))]
mod limits_polyglot_module_size;
#[cfg(not(target_arch = "wasm32"))]
mod loader_unit;
#[cfg(not(target_arch = "wasm32"))]
mod manifest;
#[cfg(not(target_arch = "wasm32"))]
mod resource_profiles;
#[cfg(not(target_arch = "wasm32"))]
mod security_hardening;
#[cfg(not(target_arch = "wasm32"))]
mod sidecar_manifest_confinement;
#[cfg(not(target_arch = "wasm32"))]
mod signature_ledger;

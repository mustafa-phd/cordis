#![forbid(unsafe_code)]

#[cfg(all(not(target_arch = "wasm32"), any(all(unix, feature = "std"), feature = "fs-confinement", feature = "ledger", feature = "c2sp")))]
#[path = "../../../../tests/common_temp_dir.rs"]
pub(crate) mod common_temp_dir;

mod common;

#[cfg(feature = "attestation")]
mod attestation;
#[cfg(all(feature = "fs-confinement", not(target_arch = "wasm32")))]
mod fs_confinement;
mod integrity;
#[cfg(feature = "pqc")]
mod mldsa65_acvp;
#[cfg(feature = "pqc")]
mod mlkem768_acvp;
mod perf_boundaries;
mod shared_primitives;
mod ssrf;
#[cfg(feature = "hash")]
mod symmetric_key;
#[cfg(feature = "ledger")]
mod tile_reader;
#[cfg(feature = "ledger")]
mod tile_store;
#[cfg(feature = "pqc")]
mod tuf_metadata;
#[cfg(all(unix, feature = "std"))]
mod unix_socket;
mod wire_and_depth;
#[cfg(feature = "c2sp")]
mod witness;

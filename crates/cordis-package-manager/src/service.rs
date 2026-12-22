//! Native async `PackageManager` service managing a cached in-memory [`PackageIndex`](crate::PackageIndex).

mod cargo_lock;
mod cargo_manifest;
mod error;
mod manager;

pub use cargo_lock::{
    CARGO_LOCK_FILENAME, DEFAULT_MAX_LOCKFILE_BYTES, load_cargo_lock, load_cargo_lock_with_limit,
    load_cargo_lock_with_manifests, lockfile_to_install_graph,
    lockfile_to_install_graph_with_manifests,
};
pub use cargo_manifest::{
    CARGO_TOML_FILENAME, DEFAULT_MAX_MANIFEST_BYTES, load_workspace_manifests,
    load_workspace_manifests_with_limit,
};
pub use error::PackageManagerError;
pub use manager::{AgentInfo, DEFAULT_TIMEOUT, PackageManager, PackageManagerConfig};

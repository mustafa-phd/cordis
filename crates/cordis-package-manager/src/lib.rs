#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
pub mod service;
pub mod state;

pub use state::{InstallGraph, InstallState, PackageIndex, PackageState};

#[cfg(not(target_arch = "wasm32"))]
pub use service::{
    AgentInfo, DEFAULT_MAX_FILE_BYTES, PackageManager, PackageManagerConfig, PackageManagerError,
    load_cargo_lock, load_workspace_manifests, lockfile_to_install_graph,
};

pub mod state;
pub mod version;
pub mod wire;

#[cfg(not(target_arch = "wasm32"))]
pub mod service;

pub use state::{
    DependencyTreeNode, DuplicatePackage, InstallGraph, InstallState, PackageIndex, PackageRef,
    PackageState, StateDiff, WhyChain,
};

#[cfg(not(target_arch = "wasm32"))]
pub use service::{
    AgentInfo, CARGO_LOCK_FILENAME, CARGO_TOML_FILENAME, DEFAULT_MAX_LOCKFILE_BYTES,
    DEFAULT_MAX_MANIFEST_BYTES, PackageManager, PackageManagerConfig, PackageManagerError,
    load_cargo_lock, load_cargo_lock_with_limit, load_cargo_lock_with_manifests,
    load_workspace_manifests, load_workspace_manifests_with_limit, lockfile_to_install_graph,
    lockfile_to_install_graph_with_manifests,
};

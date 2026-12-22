pub mod state;
pub mod version;
pub mod wire;

#[cfg(not(target_arch = "wasm32"))]
pub mod service;

pub use state::{InstallGraph, InstallState, PackageIndex, PackageState, StateDiff};

#[cfg(not(target_arch = "wasm32"))]
pub use service::{
    AgentInfo, CARGO_LOCK_FILENAME, DEFAULT_MAX_LOCKFILE_BYTES, DEFAULT_TIMEOUT, PackageManager,
    PackageManagerConfig, PackageManagerError, load_cargo_lock, load_cargo_lock_with_limit,
    lockfile_to_install_graph,
};

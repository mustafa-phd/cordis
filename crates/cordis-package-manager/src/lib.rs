pub mod state;
pub mod version;
pub mod wire;

#[cfg(not(target_arch = "wasm32"))]
pub mod service;

pub use state::{InstallGraph, InstallState, PackageIndex, PackageState, StateDiff};

#[cfg(not(target_arch = "wasm32"))]
pub use service::{
    AgentInfo, DEFAULT_TIMEOUT, PackageManager, PackageManagerConfig, PackageManagerError,
};

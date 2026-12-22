//! Native async `PackageManager` service managing a cached in-memory [`PackageIndex`](crate::PackageIndex).

mod cargo_lock;
mod error;
mod manager;

pub use cargo_lock::{
    CARGO_LOCK_FILENAME, DEFAULT_MAX_LOCKFILE_BYTES, load_cargo_lock, load_cargo_lock_with_limit,
    lockfile_to_install_graph,
};
pub use error::PackageManagerError;
pub use manager::{AgentInfo, DEFAULT_TIMEOUT, PackageManager, PackageManagerConfig};

//! Native async `PackageManager` service managing a cached in-memory [`PackageIndex`](crate::PackageIndex).

mod error;
mod manager;

pub use error::PackageManagerError;
pub use manager::{AgentInfo, DEFAULT_TIMEOUT, PackageManager, PackageManagerConfig};

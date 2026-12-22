use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::state::{InstallGraph, InstallState, PackageIndex};

use super::PackageManagerError;

/// Default operation timeout for [`PackageManager`] (10 minutes).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

/// Metadata describing the active package manager agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    pub name: String,
    pub version: String,
}

impl Default for AgentInfo {
    fn default() -> Self {
        Self {
            name: "cordis".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Configuration for [`PackageManager`].
#[derive(Debug, Clone)]
pub struct PackageManagerConfig {
    /// Operation timeout.
    pub timeout: Duration,
}

impl Default for PackageManagerConfig {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

/// Native async package manager service backed by an in-memory O(1) [`PackageIndex`].
pub struct PackageManager {
    root: PathBuf,
    config: PackageManagerConfig,
    index: RwLock<Arc<PackageIndex>>,
}

impl PackageManager {
    /// Canonicalize `root`, verify it is a directory, and construct a [`PackageManager`].
    pub async fn new(
        root: impl AsRef<Path>,
        config: PackageManagerConfig,
    ) -> Result<Self, PackageManagerError> {
        let root_ref = root.as_ref();
        let canonical = tokio::fs::canonicalize(root_ref).await?;
        let meta = tokio::fs::metadata(&canonical).await?;
        if !meta.is_dir() {
            return Err(PackageManagerError::InvalidRoot(root_ref.to_path_buf()));
        }
        Ok(Self {
            root: canonical,
            config,
            index: RwLock::new(Arc::new(PackageIndex::default())),
        })
    }

    /// Return the canonical workspace root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the active [`PackageManagerConfig`].
    pub fn config(&self) -> &PackageManagerConfig {
        &self.config
    }

    /// Return the cached [`PackageIndex`] in O(1) time.
    pub async fn package_index(&self) -> Result<Arc<PackageIndex>, PackageManagerError> {
        Ok(Arc::clone(&*self.index.read().await))
    }

    /// Replace the cached [`PackageIndex`] from an [`InstallState`].
    pub async fn set_state(&self, state: InstallState) {
        *self.index.write().await = Arc::new(PackageIndex::from_state(state));
    }

    /// Replace the cached [`PackageIndex`] from an [`InstallGraph`].
    pub async fn set_graph(&self, graph: InstallGraph) {
        *self.index.write().await = Arc::new(PackageIndex::from_graph(graph));
    }

    /// Clear the cached [`PackageIndex`].
    pub async fn invalidate_cache(&self) {
        *self.index.write().await = Arc::new(PackageIndex::default());
    }

    /// Return metadata for the active package manager agent.
    pub async fn agent(&self) -> Result<AgentInfo, PackageManagerError> {
        Ok(AgentInfo::default())
    }
}

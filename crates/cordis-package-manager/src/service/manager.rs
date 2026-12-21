use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::{Mutex, RwLock};

use crate::agent::{Agent, AgentInfo, detect_agent};
use crate::files::realpath;
use crate::process::{create_env, invalidate_which_cache};
use crate::state::PackageIndex;

use super::{PackageManagerConfig, PackageManagerError};

/// Discover the real path of the nearest ancestor directory containing `package.json`.
pub async fn find_workspace_root(start: &Path) -> Result<PathBuf, PackageManagerError> {
    let mut current = realpath(start).await?;
    loop {
        if tokio::fs::try_exists(current.join("package.json"))
            .await
            .unwrap_or(false)
        {
            return Ok(current);
        }
        let Some(parent) = current.parent() else {
            return Err(PackageManagerError::RootNotFound(start.to_path_buf()));
        };
        if parent == current {
            return Err(PackageManagerError::RootNotFound(start.to_path_buf()));
        }
        current = parent.to_path_buf();
    }
}

/// Native async service that detects the project package manager and executes
/// serialized, transactional dependency installations.
pub struct PackageManager {
    pub(super) root: PathBuf,
    pub(super) config: PackageManagerConfig,
    pub(super) cached_agent: Mutex<Option<Agent>>,
    pub(super) cached_index: RwLock<Option<Arc<PackageIndex>>>,
    pub(super) install_queue: Mutex<()>,
}

impl PackageManager {
    /// Discover the workspace root from `start` and construct a [`PackageManager`].
    pub async fn new(
        start: impl AsRef<Path>,
        config: PackageManagerConfig,
    ) -> Result<Self, PackageManagerError> {
        let root = find_workspace_root(start.as_ref()).await?;
        Ok(Self {
            root,
            config,
            cached_agent: Mutex::new(None),
            cached_index: RwLock::new(None),
            install_queue: Mutex::new(()),
        })
    }

    /// Return the discovered real path of the workspace root containing `package.json`.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Invalidate cached agent detection, package index, and `which` lookup caches.
    pub async fn invalidate_cache(&self) {
        *self.cached_agent.lock().await = None;
        *self.cached_index.write().await = None;
        invalidate_which_cache();
    }

    pub(super) async fn resolve_agent(
        &self,
        env: &crate::process::Env,
    ) -> Result<Agent, PackageManagerError> {
        let mut guard = self.cached_agent.lock().await;
        if let Some(ref agent) = *guard {
            return Ok(agent.clone());
        }
        let detected = detect_agent(&self.root, env, Some(self.config.timeout)).await?;
        *guard = Some(detected.clone());
        Ok(detected)
    }

    /// Detect (or return cached) metadata for the active package manager at `root`.
    pub async fn agent(&self) -> Result<AgentInfo, PackageManagerError> {
        let env = create_env(self.config.env.as_ref());
        Ok(self.resolve_agent(&env).await?.info)
    }
}

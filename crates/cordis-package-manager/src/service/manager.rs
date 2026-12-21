use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::{Mutex, RwLock, watch};

use crate::agent::{Agent, AgentInfo, detect_agent};
use crate::files::realpath;
use crate::process::{create_env, invalidate_which_cache};
use crate::state::PackageIndex;

use super::{PackageManagerConfig, PackageManagerError};

pub(super) struct InflightLoad {
    pub(super) epoch: u64,
    pub(super) tx: Arc<watch::Sender<bool>>,
}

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
    pub(super) cache_epoch: AtomicU64,
    pub(super) index_inflight: std::sync::Mutex<Option<InflightLoad>>,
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
            cache_epoch: AtomicU64::new(0),
            index_inflight: std::sync::Mutex::new(None),
            install_queue: Mutex::new(()),
        })
    }

    /// Return the discovered real path of the workspace root containing `package.json`.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Invalidate cached agent detection, package index, and `which` lookup caches.
    pub async fn invalidate_cache(&self) {
        self.cache_epoch.fetch_add(1, Ordering::AcqRel);
        *self.cached_agent.lock().await = None;
        *self.cached_index.write().await = None;
        let prev = {
            let mut guard = self
                .index_inflight
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.take()
        };
        if let Some(active) = prev {
            let _ = active.tx.send(true);
        }
        invalidate_which_cache();
    }

    pub(super) async fn set_cached_index(&self, index: Option<Arc<PackageIndex>>) {
        {
            let mut cache_guard = self.cached_index.write().await;
            self.cache_epoch.fetch_add(1, Ordering::AcqRel);
            *cache_guard = index;
        }
        let prev = {
            let mut guard = self
                .index_inflight
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.take()
        };
        if let Some(active) = prev {
            let _ = active.tx.send(true);
        }
    }

    pub(super) async fn resolve_agent(
        &self,
        env: &crate::process::Env,
    ) -> Result<Agent, PackageManagerError> {
        let start_epoch = self.cache_epoch.load(Ordering::Acquire);
        {
            let guard = self.cached_agent.lock().await;
            if let Some(ref agent) = *guard {
                return Ok(agent.clone());
            }
        }
        let detected = detect_agent(&self.root, env, Some(self.config.timeout)).await?;
        let mut guard = self.cached_agent.lock().await;
        if self.cache_epoch.load(Ordering::Acquire) == start_epoch {
            *guard = Some(detected.clone());
        }
        Ok(detected)
    }

    /// Detect (or return cached) metadata for the active package manager at `root`.
    pub async fn agent(&self) -> Result<AgentInfo, PackageManagerError> {
        let env = create_env(self.config.env.as_ref());
        Ok(self.resolve_agent(&env).await?.info)
    }
}

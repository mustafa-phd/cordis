use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::sync::watch;

use crate::agent::{Agent, AgentError};
use crate::files::resolve_path;
use crate::process::create_env;
use crate::readers::{ReaderError, read_npm_graph};
use crate::state::{InstallGraph, InstallState, PackageIndex};
use crate::wire::{DuplicatesReport, TreeOptions, TreeReport, WhyReport};

use super::manager::InflightLoad;
use super::retry::{READ_STATE_MAX_RETRIES, READ_STATE_RETRY_BASE_DELAY, retry_transient_lock};
use super::{PackageManager, PackageManagerError};

struct LeaderGuard<'a> {
    inflight: &'a std::sync::Mutex<Option<InflightLoad>>,
    tx: Arc<watch::Sender<bool>>,
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        {
            let mut guard = self
                .inflight
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(active) = guard.as_ref()
                && Arc::ptr_eq(&active.tx, &self.tx)
            {
                *guard = None;
            }
        }
        let _ = self.tx.send(true);
    }
}

enum InflightRole<'a> {
    Leader {
        guard: LeaderGuard<'a>,
        start_epoch: u64,
    },
    Follower(watch::Receiver<bool>),
}

impl PackageManager {
    /// Return the cached [`PackageIndex`] for this workspace, loading and indexing lockfile state
    /// and dependency edges on cache misses via epoch-checked singleflight coordination.
    pub async fn package_index(&self) -> Result<Arc<PackageIndex>, PackageManagerError> {
        self.package_index_graph_with(
            READ_STATE_MAX_RETRIES,
            READ_STATE_RETRY_BASE_DELAY,
            |agent| async move { agent.read_graph().await },
        )
        .await
    }

    #[doc(hidden)]
    pub async fn cached_index_snapshot(&self) -> Option<Arc<PackageIndex>> {
        self.cached_index.read().await.clone()
    }

    #[doc(hidden)]
    pub fn inflight_index_followers(&self) -> usize {
        let guard = self
            .index_inflight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .as_ref()
            .map_or(0, |active| active.tx.receiver_count())
    }

    #[doc(hidden)]
    pub async fn package_index_with<F, Fut>(
        &self,
        max_retries: usize,
        base_delay: Duration,
        mut read_agent_state: F,
    ) -> Result<Arc<PackageIndex>, PackageManagerError>
    where
        F: FnMut(Agent) -> Fut,
        Fut: std::future::Future<Output = Result<InstallState, ReaderError>>,
    {
        self.package_index_graph_with(max_retries, base_delay, |agent| {
            let fut = read_agent_state(agent);
            async move {
                Ok(InstallGraph {
                    state: fut.await?,
                    root_dependencies: Vec::new(),
                    edges: Vec::new(),
                })
            }
        })
        .await
    }

    fn acquire_inflight_role(&self) -> InflightRole<'_> {
        let mut guard = self
            .index_inflight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let epoch = self.cache_epoch.load(Ordering::Acquire);
        if let Some(active) = guard.as_ref()
            && active.epoch == epoch
        {
            return InflightRole::Follower(active.tx.subscribe());
        }
        let (tx, _rx) = watch::channel(false);
        let tx = Arc::new(tx);
        let replaced = guard.replace(InflightLoad {
            epoch,
            tx: Arc::clone(&tx),
        });
        drop(guard);
        if let Some(old) = replaced {
            let _ = old.tx.send(true);
        }
        InflightRole::Leader {
            guard: LeaderGuard {
                inflight: &self.index_inflight,
                tx,
            },
            start_epoch: epoch,
        }
    }

    async fn load_package_index<F, Fut>(
        &self,
        max_retries: usize,
        base_delay: Duration,
        read_agent_graph: &mut F,
    ) -> Result<Arc<PackageIndex>, PackageManagerError>
    where
        F: FnMut(Agent) -> Fut,
        Fut: std::future::Future<Output = Result<InstallGraph, ReaderError>>,
    {
        let env = create_env(self.config.env.as_ref());
        let graph = match self.resolve_agent(&env).await {
            Ok(agent) => {
                retry_transient_lock(max_retries, base_delay, || read_agent_graph(agent.clone()))
                    .await?
            }
            Err(
                err @ PackageManagerError::Agent(
                    AgentError::NotFound(_) | AgentError::InvalidSpec(_),
                ),
            ) => {
                let npm_lock = resolve_path(self.root(), "node_modules/.package-lock.json");
                if tokio::fs::try_exists(&npm_lock).await.unwrap_or(false) {
                    retry_transient_lock(max_retries, base_delay, || read_npm_graph(self.root()))
                        .await?
                } else {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        };
        Ok(Arc::new(PackageIndex::from_graph(graph)))
    }

    async fn package_index_graph_with<F, Fut>(
        &self,
        max_retries: usize,
        base_delay: Duration,
        mut read_agent_graph: F,
    ) -> Result<Arc<PackageIndex>, PackageManagerError>
    where
        F: FnMut(Agent) -> Fut,
        Fut: std::future::Future<Output = Result<InstallGraph, ReaderError>>,
    {
        loop {
            if let Some(index) = self.cached_index.read().await.as_ref() {
                return Ok(Arc::clone(index));
            }

            match self.acquire_inflight_role() {
                InflightRole::Follower(mut rx) => {
                    let _ = rx.wait_for(|&done| done).await;
                }
                InflightRole::Leader { guard, start_epoch } => {
                    if let Some(index) = self.cached_index.read().await.as_ref() {
                        drop(guard);
                        return Ok(Arc::clone(index));
                    }

                    let index = self
                        .load_package_index(max_retries, base_delay, &mut read_agent_graph)
                        .await?;

                    {
                        let mut cache_guard = self.cached_index.write().await;
                        if self.cache_epoch.load(Ordering::Acquire) == start_epoch {
                            *cache_guard = Some(Arc::clone(&index));
                        }
                    }

                    drop(guard);
                    return Ok(index);
                }
            }
        }
    }

    /// Trace reverse dependency chains explaining why `name` is installed, backed by
    /// the cached in-memory [`PackageIndex`] without spawning a subprocess.
    pub async fn why(&self, name: &str) -> Result<WhyReport, PackageManagerError> {
        let index = self.package_index().await?;
        Ok(index.why(name))
    }

    /// Build a depth-capped, cycle-safe forward dependency tree backed by
    /// the cached in-memory [`PackageIndex`] without spawning a subprocess.
    pub async fn tree(&self, options: TreeOptions) -> Result<TreeReport, PackageManagerError> {
        let index = self.package_index().await?;
        Ok(index.tree(&options))
    }

    /// Report packages installed with two or more distinct versions or physical instances,
    /// backed by the cached in-memory [`PackageIndex`] without spawning a subprocess.
    pub async fn duplicates(&self) -> Result<DuplicatesReport, PackageManagerError> {
        let index = self.package_index().await?;
        Ok(index.duplicates())
    }
}

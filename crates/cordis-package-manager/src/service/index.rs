use std::sync::Arc;
use std::time::Duration;

use crate::agent::{Agent, AgentError};
use crate::files::resolve_path;
use crate::process::create_env;
use crate::readers::{ReaderError, read_npm_graph};
#[cfg(test)]
use crate::state::InstallState;
use crate::state::{InstallGraph, PackageIndex};
use crate::wire::WhyReport;

use super::retry::{READ_STATE_MAX_RETRIES, READ_STATE_RETRY_BASE_DELAY, retry_transient_lock};
use super::{PackageManager, PackageManagerError};

impl PackageManager {
    /// Return the cached [`PackageIndex`] for this workspace, loading and indexing lockfile state
    /// and dependency edges on cache misses via double-checked locking.
    pub async fn package_index(&self) -> Result<Arc<PackageIndex>, PackageManagerError> {
        self.package_index_graph_with(
            READ_STATE_MAX_RETRIES,
            READ_STATE_RETRY_BASE_DELAY,
            |agent| async move { agent.read_graph().await },
        )
        .await
    }

    #[cfg(test)]
    pub(super) async fn package_index_with<F, Fut>(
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
        if let Some(index) = self.cached_index.read().await.as_ref() {
            return Ok(Arc::clone(index));
        }

        let mut guard = self.cached_index.write().await;
        if let Some(index) = guard.as_ref() {
            return Ok(Arc::clone(index));
        }

        let env = create_env(self.config.env.as_ref());
        match self.resolve_agent(&env).await {
            Ok(agent) => {
                let graph = retry_transient_lock(max_retries, base_delay, || {
                    read_agent_graph(agent.clone())
                })
                .await?;
                let index = Arc::new(PackageIndex::from_graph(graph));
                *guard = Some(Arc::clone(&index));
                Ok(index)
            }
            Err(
                err @ PackageManagerError::Agent(
                    AgentError::NotFound(_) | AgentError::InvalidSpec(_),
                ),
            ) => {
                let npm_lock = resolve_path(self.root(), "node_modules/.package-lock.json");
                if tokio::fs::try_exists(&npm_lock).await.unwrap_or(false) {
                    let graph = retry_transient_lock(max_retries, base_delay, || {
                        read_npm_graph(self.root())
                    })
                    .await?;
                    Ok(Arc::new(PackageIndex::from_graph(graph)))
                } else {
                    Err(err)
                }
            }
            Err(err) => Err(err),
        }
    }

    /// Trace reverse dependency chains explaining why `name` is installed, backed by
    /// the cached in-memory [`PackageIndex`] without spawning a subprocess.
    pub async fn why(&self, name: &str) -> Result<WhyReport, PackageManagerError> {
        let index = self.package_index().await?;
        Ok(index.why(name))
    }
}

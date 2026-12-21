//! Native async `PackageManager` service with workspace root discovery, cached agent
//! detection + invalidation, serialized `tokio::sync::Mutex` install queue, and
//! transactional `FileBackup` rollback.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use cordis_core::integrity::blake3_hash;
use tokio::sync::{Mutex, RwLock};

use crate::agent::{Agent, AgentError, AgentInfo, detect_agent};
use crate::backup::FileBackup;
use crate::files::{is_missing, realpath, resolve_path};
use crate::manifest::{
    ManifestError, ManifestValue, apply_changes, normalize_changes, stringify_manifest,
};
use crate::outdated::{OutdatedParseError, parse_outdated_output};
use crate::process::{
    CancellationToken, DEFAULT_OUTPUT_LIMIT, OutputCallback, RunError, RunOptions, create_env,
    invalidate_which_cache, run, run_with_status,
};
use crate::readers::{ReaderError, read_npm_graph};
#[cfg(test)]
use crate::state::InstallState;
use crate::state::{InstallGraph, PackageIndex, StateDiff, diff_state_with_root};
pub use crate::wire::{LockfileMode, NetworkMode, OutdatedEntry, WhyReport};

/// Default inactivity timeout for package manager install subprocesses (10 minutes).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

/// Default maximum bytes retained for `outdated` stdout/stderr capture (1 MiB).
pub const DEFAULT_OUTDATED_OUTPUT_LIMIT: usize = 1_048_576;

const READ_STATE_MAX_RETRIES: usize = 5;
const READ_STATE_RETRY_BASE_DELAY: Duration = Duration::from_millis(50);

fn is_transient_lock_error(err: &ReaderError) -> bool {
    let ReaderError::Io(io_err) = err else {
        return false;
    };
    if io_err.kind() == std::io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        io_err.raw_os_error(),
        Some(libc::EBUSY | libc::EAGAIN | libc::ETXTBSY)
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(io_err.raw_os_error(), Some(32 | 33 | 170)) {
        return true;
    }
    false
}

async fn retry_transient_lock<T, F, Fut>(
    max_retries: usize,
    base_delay: Duration,
    mut op: F,
) -> Result<T, ReaderError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, ReaderError>>,
{
    let mut attempt = 0;
    loop {
        match op().await {
            Ok(val) => return Ok(val),
            Err(err) if attempt < max_retries && is_transient_lock_error(&err) => {
                attempt += 1;
                let delay = base_delay.saturating_mul(attempt as u32);
                tokio::time::sleep(delay).await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Configuration for [`PackageManager`].
#[derive(Clone)]
pub struct PackageManagerConfig {
    /// Inactivity timeout before terminating the package manager process tree.
    pub timeout: Duration,
    /// Optional callback receiving stdout/stderr output chunks during installs.
    pub on_output: Option<OutputCallback>,
    /// Optional base environment override (defaults to current process environment).
    pub env: Option<crate::process::Env>,
}

impl Default for PackageManagerConfig {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            on_output: None,
            env: None,
        }
    }
}

impl fmt::Debug for PackageManagerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackageManagerConfig")
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Options for [`PackageManager::install`].
#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    pub cancel: Option<CancellationToken>,
    pub lockfile_mode: LockfileMode,
    pub network_mode: NetworkMode,
}

impl InstallOptions {
    /// Create install options with [`LockfileMode::Frozen`] and [`NetworkMode::Online`].
    pub fn frozen() -> Self {
        Self {
            cancel: None,
            lockfile_mode: LockfileMode::Frozen,
            network_mode: NetworkMode::Online,
        }
    }

    /// Create install options with [`LockfileMode::Mutable`] and [`NetworkMode::Offline`].
    pub fn offline() -> Self {
        Self {
            cancel: None,
            lockfile_mode: LockfileMode::Mutable,
            network_mode: NetworkMode::Offline,
        }
    }

    /// Create install options with [`LockfileMode::Frozen`] and [`NetworkMode::Offline`].
    pub fn frozen_offline() -> Self {
        Self {
            cancel: None,
            lockfile_mode: LockfileMode::Frozen,
            network_mode: NetworkMode::Offline,
        }
    }
}

/// Options for [`PackageManager::outdated`].
#[derive(Debug, Clone)]
pub struct OutdatedOptions {
    pub cancel: Option<CancellationToken>,
    /// Optional inactivity timeout override (defaults to `PackageManagerConfig::timeout`).
    pub timeout: Option<Duration>,
    /// Maximum number of bytes retained from subprocess `stdout` and `stderr`.
    pub output_limit: usize,
}

impl Default for OutdatedOptions {
    fn default() -> Self {
        Self {
            cancel: None,
            timeout: None,
            output_limit: DEFAULT_OUTDATED_OUTPUT_LIMIT,
        }
    }
}

/// Result of a successful [`PackageManager::install`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallResult {
    pub agent: AgentInfo,
    pub diff: StateDiff,
}

/// Error returned by [`PackageManager`] operations.
#[derive(Debug)]
pub enum PackageManagerError {
    RootNotFound(PathBuf),
    InvalidChanges(String),
    MissingLockfile {
        root: PathBuf,
        expected: Vec<String>,
    },
    LockfileModified(PathBuf),
    UnsupportedOutdated(String),
    InvalidOutdatedOutput(String),
    Cancelled(String),
    Io(std::io::Error),
    Manifest(ManifestError),
    Agent(AgentError),
    Reader(ReaderError),
    Run(RunError),
    RecoveryFailed {
        install_error: Box<PackageManagerError>,
        recovery_error: String,
    },
}

impl fmt::Display for PackageManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootNotFound(start) => {
                write!(f, "no package.json is found from {}", start.display())
            }
            Self::InvalidChanges(msg) => f.write_str(msg),
            Self::MissingLockfile { root, expected } => write!(
                f,
                "{} has no lockfile, expected {}",
                root.display(),
                expected.join(" or ")
            ),
            Self::LockfileModified(path) => write!(
                f,
                "lockfile {} was modified during frozen install",
                path.display()
            ),
            Self::UnsupportedOutdated(msg) | Self::InvalidOutdatedOutput(msg) => f.write_str(msg),
            Self::Cancelled(reason) => f.write_str(reason),
            Self::Io(err) => err.fmt(f),
            Self::Manifest(err) => err.fmt(f),
            Self::Agent(err) => err.fmt(f),
            Self::Reader(err) => err.fmt(f),
            Self::Run(err) => err.fmt(f),
            Self::RecoveryFailed {
                install_error,
                recovery_error,
            } => write!(
                f,
                "installation failed ({install_error}), and node_modules could not be restored from the lockfile ({recovery_error})"
            ),
        }
    }
}

impl std::error::Error for PackageManagerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Manifest(err) => Some(err),
            Self::Agent(err) => Some(err),
            Self::Reader(err) => Some(err),
            Self::Run(err) => Some(err),
            Self::RecoveryFailed { install_error, .. } => Some(install_error.as_ref()),
            _ => None,
        }
    }
}

impl From<std::io::Error> for PackageManagerError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<ManifestError> for PackageManagerError {
    fn from(err: ManifestError) -> Self {
        Self::Manifest(err)
    }
}

impl From<AgentError> for PackageManagerError {
    fn from(err: AgentError) -> Self {
        Self::Agent(err)
    }
}

impl From<ReaderError> for PackageManagerError {
    fn from(err: ReaderError) -> Self {
        Self::Reader(err)
    }
}

impl From<RunError> for PackageManagerError {
    fn from(err: RunError) -> Self {
        Self::Run(err)
    }
}

impl From<OutdatedParseError> for PackageManagerError {
    fn from(err: OutdatedParseError) -> Self {
        Self::InvalidOutdatedOutput(err.message)
    }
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
    root: PathBuf,
    config: PackageManagerConfig,
    cached_agent: Mutex<Option<Agent>>,
    cached_index: RwLock<Option<Arc<PackageIndex>>>,
    install_queue: Mutex<()>,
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

    async fn resolve_agent(&self, env: &crate::process::Env) -> Result<Agent, PackageManagerError> {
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
    async fn package_index_with<F, Fut>(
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

    /// Check for outdated packages using the detected package manager adapter CLI and
    /// return a deterministically sorted list of [`OutdatedEntry`] records.
    ///
    /// Tolerates exit code 1 when structured JSON/NDJSON stdout is returned (the standard
    /// convention for `npm`, `pnpm`, and `yarn-classic` when updates exist), enforces the
    /// configured inactivity timeout and [`CancellationToken`], and returns
    /// [`PackageManagerError::UnsupportedOutdated`] for `yarn-berry`.
    pub async fn outdated(
        &self,
        options: OutdatedOptions,
    ) -> Result<Vec<OutdatedEntry>, PackageManagerError> {
        if let Some(ref cancel) = options.cancel
            && let Some(reason) = cancel.reason()
        {
            return Err(PackageManagerError::Cancelled(reason));
        }

        let env = create_env(self.config.env.as_ref());
        let agent = self.resolve_agent(&env).await?;
        let Some(args) = agent.adapter.outdated_args else {
            return Err(PackageManagerError::UnsupportedOutdated(format!(
                "outdated is not supported for {} without an outdated plugin",
                agent.info.kind.as_str()
            )));
        };

        let run_opts = RunOptions {
            cwd: self.root.clone(),
            env,
            cancel: options.cancel,
            timeout: Some(options.timeout.unwrap_or(self.config.timeout)),
            limit: options.output_limit,
            on_output: None,
        };

        let out = run_with_status(&agent.info.executable, args, &run_opts)
            .await
            .map_err(|err| {
                if err.cancelled {
                    PackageManagerError::Cancelled(err.message)
                } else {
                    PackageManagerError::Run(err)
                }
            })?;

        match out.code {
            Some(code @ (0 | 1)) => {
                let parsed = parse_outdated_output(agent.info.kind, &out.stdout, code)?;
                Ok(parsed)
            }
            other => {
                let status_desc = match other {
                    Some(code) => format!("code {code}"),
                    None => "signal".to_string(),
                };
                Err(PackageManagerError::Run(RunError {
                    message: format!(
                        "{} {} exited with {status_desc}\n{}",
                        agent.info.executable.display(),
                        args.join(" "),
                        out.output
                    ),
                    output: out.output,
                    code: other,
                    cancelled: false,
                    timed_out: false,
                }))
            }
        }
    }

    /// Apply dependency changes to `package.json` and run the package manager install.
    /// Concurrent calls are serialized via a `tokio::sync::Mutex` queue, and failures
    /// restore `package.json`, lockfiles, and `node_modules`.
    pub async fn install(
        &self,
        changes: Vec<(String, Option<String>)>,
        options: InstallOptions,
    ) -> Result<InstallResult, PackageManagerError> {
        let entries = normalize_changes(changes).map_err(PackageManagerError::InvalidChanges)?;
        let _queue_guard = self.install_queue.lock().await;
        self.install_locked(&entries, &options).await
    }

    async fn install_locked(
        &self,
        changes: &[(String, Option<String>)],
        options: &InstallOptions,
    ) -> Result<InstallResult, PackageManagerError> {
        if let Some(ref cancel) = options.cancel
            && let Some(reason) = cancel.reason()
        {
            return Err(PackageManagerError::Cancelled(reason));
        }

        if options.lockfile_mode == LockfileMode::Frozen && !changes.is_empty() {
            return Err(PackageManagerError::InvalidChanges(
                "cannot apply dependency changes in frozen lockfile mode".to_string(),
            ));
        }

        let env = create_env(self.config.env.as_ref());
        let agent = self.resolve_agent(&env).await?;

        let mut has_lockfile = false;
        for file in agent.adapter.lockfiles {
            if tokio::fs::try_exists(resolve_path(&self.root, file))
                .await
                .unwrap_or(false)
            {
                has_lockfile = true;
                break;
            }
        }
        if !has_lockfile {
            return Err(PackageManagerError::MissingLockfile {
                root: self.root.clone(),
                expected: agent
                    .adapter
                    .lockfiles
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            });
        }

        let manifest_path = resolve_path(&self.root, "package.json");
        let prepared_manifest = if changes.is_empty() {
            None
        } else {
            let original = tokio::fs::read_to_string(&manifest_path).await?;
            let manifest = ManifestValue::parse_json(&original)?;
            Some((original, manifest))
        };
        let before = agent.read_state().await?;

        let mut backup_paths = Vec::with_capacity(
            1 + agent.adapter.lockfiles.len() + agent.adapter.restored_files.len(),
        );
        backup_paths.push(manifest_path.clone());
        for file in agent.adapter.lockfiles {
            backup_paths.push(resolve_path(&self.root, file));
        }
        for file in agent.adapter.restored_files {
            backup_paths.push(resolve_path(&self.root, file));
        }
        let backup = FileBackup::create(&backup_paths).await?;

        if let Some(ref cancel) = options.cancel
            && let Some(reason) = cancel.reason()
        {
            return Err(PackageManagerError::Cancelled(reason));
        }

        let (install_args, install_env_overrides) = agent
            .adapter
            .resolve_install_args(options.lockfile_mode, options.network_mode);
        let mut install_env = env.clone();
        for &(key, value) in install_env_overrides {
            install_env.insert(key.to_string(), value.to_string());
        }

        let run_opts = RunOptions {
            cwd: self.root.clone(),
            env: install_env,
            cancel: options.cancel.clone(),
            timeout: Some(self.config.timeout),
            limit: DEFAULT_OUTPUT_LIMIT,
            on_output: self.config.on_output.clone(),
        };

        let install_attempt: Result<(InstallResult, InstallGraph), PackageManagerError> = async {
            if let Some((original, mut manifest)) = prepared_manifest {
                apply_changes(&mut manifest, changes);
                let updated_text = stringify_manifest(&manifest, &original)?;
                tokio::fs::write(&manifest_path, updated_text).await?;
            }
            run(&agent.info.executable, install_args, &run_opts).await?;
            if options.lockfile_mode == LockfileMode::Frozen {
                for file in agent.adapter.lockfiles {
                    let lockfile_path = resolve_path(&self.root, file);
                    match backup.digest_for(&lockfile_path) {
                        Some(expected) => match tokio::fs::read(&lockfile_path).await {
                            Ok(bytes) => {
                                if blake3_hash(&bytes) != expected {
                                    return Err(PackageManagerError::LockfileModified(
                                        lockfile_path,
                                    ));
                                }
                            }
                            Err(err) if is_missing(&err) => {
                                return Err(PackageManagerError::LockfileModified(lockfile_path));
                            }
                            Err(err) => return Err(err.into()),
                        },
                        None => {
                            if tokio::fs::try_exists(&lockfile_path).await.unwrap_or(false) {
                                return Err(PackageManagerError::LockfileModified(lockfile_path));
                            }
                        }
                    }
                }
            }
            let after =
                retry_transient_lock(READ_STATE_MAX_RETRIES, READ_STATE_RETRY_BASE_DELAY, || {
                    agent.read_graph()
                })
                .await?;
            let diff = diff_state_with_root(&self.root, &before, &after.state);
            Ok((
                InstallResult {
                    agent: agent.info.clone(),
                    diff,
                },
                after,
            ))
        }
        .await;

        match install_attempt {
            Ok((res, after)) => {
                *self.cached_index.write().await = Some(Arc::new(PackageIndex::from_graph(after)));
                Ok(res)
            }
            Err(install_err) => {
                *self.cached_index.write().await = None;
                let (recover_args, recover_env_overrides) =
                    agent.adapter.resolve_recover_args(options.network_mode);
                let mut recover_env = env;
                for &(key, value) in recover_env_overrides {
                    recover_env.insert(key.to_string(), value.to_string());
                }
                let recover_opts = RunOptions {
                    cwd: self.root.clone(),
                    env: recover_env,
                    cancel: None,
                    timeout: Some(self.config.timeout),
                    limit: DEFAULT_OUTPUT_LIMIT,
                    on_output: self.config.on_output.clone(),
                };
                if let Err(err) = backup.restore().await {
                    return Err(PackageManagerError::RecoveryFailed {
                        install_error: Box::new(install_err),
                        recovery_error: err.to_string(),
                    });
                }
                if let Err(err) = run(&agent.info.executable, recover_args, &recover_opts).await {
                    return Err(PackageManagerError::RecoveryFailed {
                        install_error: Box::new(install_err),
                        recovery_error: err.to_string(),
                    });
                }
                Err(install_err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[tokio::test]
    async fn discovers_workspace_root_from_nested_directory() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cordis-pm-root-{}-{seq}", std::process::id()));
        let nested = dir.join("packages/sub/src");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(dir.join("package.json"), r#"{"name":"root"}"#).unwrap();

        let pm = PackageManager::new(&nested, PackageManagerConfig::default())
            .await
            .unwrap();
        assert_eq!(pm.root(), std::fs::canonicalize(&dir).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rolls_back_manifest_and_lockfile_when_install_fails() {
        use std::os::unix::fs::PermissionsExt;

        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("cordis-pm-rollback-{}-{seq}", std::process::id()));
        let bin_dir = dir.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let original_pkg = "{\n  \"name\": \"demo\",\n  \"packageManager\": \"npm@10.9.0\",\n  \"dependencies\": {\n    \"a\": \"1.0.0\"\n  }\n}\n";
        std::fs::write(dir.join("package.json"), original_pkg).unwrap();
        std::fs::write(dir.join("package-lock.json"), "{\"lockfileVersion\":3}\n").unwrap();

        // Mock npm: succeeds on --version, config get, and recover (--prefer-offline); fails on normal install
        let mock_npm = bin_dir.join("npm");
        std::fs::write(
            &mock_npm,
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ]; then echo 'hoisted'; exit 0; fi\n\
             for arg in \"$@\"; do\n\
               if [ \"$arg\" = \"--prefer-offline\" ]; then exit 0; fi\n\
             done\n\
             echo 'corrupted' > package-lock.json\n\
             echo 'simulated install error' >&2\n\
             exit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&mock_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = create_env(None);
        let old_path = env.get("PATH").cloned().unwrap_or_default();
        env.insert("PATH".into(), format!("{}:{old_path}", bin_dir.display()));

        let config = PackageManagerConfig {
            env: Some(env),
            ..PackageManagerConfig::default()
        };
        let pm = PackageManager::new(&dir, config).await.unwrap();
        let info = pm.agent().await.unwrap();
        assert_eq!(info.version, "10.9.0");

        let err = pm
            .install(
                vec![("b".into(), Some("2.0.0".into()))],
                InstallOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("simulated install error"));

        // Verify rollback restored both package.json and package-lock.json
        assert_eq!(
            std::fs::read_to_string(dir.join("package.json")).unwrap(),
            original_pkg
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("package-lock.json")).unwrap(),
            "{\"lockfileVersion\":3}\n"
        );

        // Verify cache invalidation works
        pm.invalidate_cache().await;

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn retries_transient_lock_errors_and_fails_fast_on_permanent_errors() {
        // Succeeds after transient WouldBlock / EBUSY errors
        let mut attempts = 0usize;
        let res = retry_transient_lock(3, Duration::from_millis(1), || {
            attempts += 1;
            async move {
                if attempts < 3 {
                    #[cfg(unix)]
                    let err = std::io::Error::from_raw_os_error(libc::EBUSY);
                    #[cfg(not(unix))]
                    let err = std::io::Error::from(std::io::ErrorKind::WouldBlock);
                    Err(ReaderError::Io(err))
                } else {
                    Ok(42usize)
                }
            }
        })
        .await;
        assert_eq!(res.unwrap(), 42);
        assert_eq!(attempts, 3);

        // Fails fast on JSON parse error without retrying
        let mut parse_attempts = 0usize;
        let parse_err = retry_transient_lock(3, Duration::from_millis(1), || {
            parse_attempts += 1;
            async move {
                let err = crate::json::from_str::<String>("{bad").unwrap_err();
                Err::<(), ReaderError>(ReaderError::Json(err))
            }
        })
        .await
        .unwrap_err();
        assert!(matches!(parse_err, ReaderError::Json(_)));
        assert_eq!(parse_attempts, 1);

        // Fails fast on permanent PermissionDenied error without retrying
        let mut perm_attempts = 0usize;
        let perm_err = retry_transient_lock(3, Duration::from_millis(1), || {
            perm_attempts += 1;
            async move {
                Err::<(), ReaderError>(ReaderError::Io(std::io::Error::from(
                    std::io::ErrorKind::PermissionDenied,
                )))
            }
        })
        .await
        .unwrap_err();
        assert!(matches!(perm_err, ReaderError::Io(_)));
        assert_eq!(perm_attempts, 1);

        // Stops after max_retries on persistent transient error
        let mut busy_attempts = 0usize;
        let busy_err = retry_transient_lock(2, Duration::from_millis(1), || {
            busy_attempts += 1;
            async move {
                Err::<(), ReaderError>(ReaderError::Io(std::io::Error::from(
                    std::io::ErrorKind::WouldBlock,
                )))
            }
        })
        .await
        .unwrap_err();
        assert!(matches!(busy_err, ReaderError::Io(_)));
        assert_eq!(busy_attempts, 3);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn propagates_configured_timeout_to_agent_probes() {
        use std::os::unix::fs::PermissionsExt;

        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-probe-timeout-{}-{seq}",
            std::process::id()
        ));
        let bin_dir = dir.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"demo","packageManager":"npm@10.9.0"}"#,
        )
        .unwrap();

        let mock_npm = bin_dir.join("npm");
        std::fs::write(&mock_npm, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&mock_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = create_env(None);
        let old_path = env.get("PATH").cloned().unwrap_or_default();
        env.insert("PATH".into(), format!("{}:{old_path}", bin_dir.display()));
        invalidate_which_cache();

        let config = PackageManagerConfig {
            timeout: Duration::from_millis(150),
            env: Some(env),
            ..PackageManagerConfig::default()
        };
        let pm = PackageManager::new(&dir, config).await.unwrap();
        let err = pm.agent().await.unwrap_err();
        match err {
            PackageManagerError::Agent(AgentError::Run(run_err)) => {
                assert!(run_err.timed_out);
                assert!(run_err.message.contains("--version"));
            }
            other => panic!("expected AgentError::Run timeout, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn caches_package_index_and_refreshes_on_invalidate_and_install() {
        use std::os::unix::fs::PermissionsExt;

        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-index-cache-{}-{seq}",
            std::process::id()
        ));
        let bin_dir = dir.join("bin");
        let nm_dir = dir.join("node_modules");
        let pkg_a_dir = nm_dir.join("alpha");
        let pkg_b_dir = nm_dir.join("beta");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&pkg_a_dir).unwrap();
        std::fs::create_dir_all(&pkg_b_dir).unwrap();

        std::fs::write(
            dir.join("package.json"),
            "{\n  \"name\": \"demo\",\n  \"packageManager\": \"npm@10.9.0\",\n  \"dependencies\": {\n    \"alpha\": \"1.0.0\"\n  }\n}\n",
        )
        .unwrap();
        std::fs::write(dir.join("package-lock.json"), "{\"lockfileVersion\":3}\n").unwrap();
        std::fs::write(
            pkg_a_dir.join("package.json"),
            r#"{"name":"alpha","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_b_dir.join("package.json"),
            r#"{"name":"beta","version":"2.0.0"}"#,
        )
        .unwrap();

        let lock_v1 = r#"{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/alpha": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/alpha/-/alpha-1.0.0.tgz",
      "integrity": "sha512-alpha1"
    }
  }
}"#;
        let lock_v2 = r#"{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/alpha": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/alpha/-/alpha-1.0.0.tgz",
      "integrity": "sha512-alpha1"
    },
    "node_modules/beta": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/beta/-/beta-2.0.0.tgz",
      "integrity": "sha512-beta2"
    }
  }
}"#;
        std::fs::write(nm_dir.join(".package-lock.json"), lock_v1).unwrap();

        let fail_flag = dir.join("fail-install");
        let mock_npm = bin_dir.join("npm");
        std::fs::write(
            &mock_npm,
            format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
                 if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ]; then echo 'hoisted'; exit 0; fi\n\
                 for arg in \"$@\"; do\n\
                   if [ \"$arg\" = \"--prefer-offline\" ]; then exit 0; fi\n\
                 done\n\
                 if [ -f \"{}\" ]; then echo 'forced failure' >&2; exit 1; fi\n\
                 cat <<'EOF' > node_modules/.package-lock.json\n{}\nEOF\n\
                 exit 0\n",
                fail_flag.display(),
                lock_v2
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = create_env(None);
        let old_path = env.get("PATH").cloned().unwrap_or_default();
        env.insert("PATH".into(), format!("{}:{old_path}", bin_dir.display()));
        invalidate_which_cache();

        let config = PackageManagerConfig {
            env: Some(env),
            ..PackageManagerConfig::default()
        };
        let pm = PackageManager::new(&dir, config).await.unwrap();

        // 1. First load populates cache; second call reuses exact same Arc<PackageIndex>.
        let idx1 = pm.package_index().await.unwrap();
        assert!(idx1.get_by_name("alpha").is_some());
        assert!(idx1.get_by_name("beta").is_none());

        let idx2 = pm.package_index().await.unwrap();
        assert!(Arc::ptr_eq(&idx1, &idx2));

        // 2. invalidate_cache clears cached_index so the next call rebuilds it.
        pm.invalidate_cache().await;
        let idx3 = pm.package_index().await.unwrap();
        assert!(!Arc::ptr_eq(&idx1, &idx3));
        assert!(idx3.get_by_name("alpha").is_some());

        // 3. Successful install updates cached_index directly from `after`.
        pm.install(
            vec![("beta".into(), Some("2.0.0".into()))],
            InstallOptions::default(),
        )
        .await
        .unwrap();
        let idx_after_install = pm.package_index().await.unwrap();
        assert!(!Arc::ptr_eq(&idx3, &idx_after_install));
        assert!(idx_after_install.get_by_name("alpha").is_some());
        let beta = idx_after_install
            .get_by_name("beta")
            .expect("beta should be present in cached index after install");
        assert_eq!(beta.version.as_deref(), Some("2.0.0"));

        // 4. Failed install clears cached_index so subsequent read reloads from disk.
        std::fs::write(&fail_flag, "1").unwrap();
        let err = pm
            .install(
                vec![("gamma".into(), Some("1.0.0".into()))],
                InstallOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("forced failure"));
        let idx_after_fail = pm.package_index().await.unwrap();
        assert!(!Arc::ptr_eq(&idx_after_install, &idx_after_fail));
        assert!(idx_after_fail.get_by_name("beta").is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn package_index_falls_back_to_npm_state_when_agent_detection_fails() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-index-fallback-{}-{seq}",
            std::process::id()
        ));
        let nm_dir = dir.join("node_modules");
        let pkg_a_dir = nm_dir.join("alpha");
        std::fs::create_dir_all(&pkg_a_dir).unwrap();

        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"demo","packageManager":"npm@10.9.0"}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_a_dir.join("package.json"),
            r#"{"name":"alpha","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            nm_dir.join(".package-lock.json"),
            r#"{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/alpha": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/alpha/-/alpha-1.0.0.tgz",
      "integrity": "sha512-alpha1"
    }
  }
}"#,
        )
        .unwrap();

        // Empty PATH forces agent detection to fail, exercising the npm state fallback.
        let mut env = create_env(None);
        env.insert("PATH".into(), String::new());
        invalidate_which_cache();

        let config = PackageManagerConfig {
            env: Some(env),
            ..PackageManagerConfig::default()
        };
        let pm = PackageManager::new(&dir, config).await.unwrap();
        let idx = pm.package_index().await.unwrap();
        let alpha = idx
            .get_by_name("alpha")
            .expect("alpha should be loaded via npm fallback");
        assert_eq!(alpha.version.as_deref(), Some("1.0.0"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn package_index_propagates_pnpm_reader_error_without_poisoning_cache() {
        use std::os::unix::fs::PermissionsExt;

        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-pnpm-reader-err-{}-{seq}",
            std::process::id()
        ));
        let bin_dir = dir.join("bin");
        let nm_dir = dir.join("node_modules");
        let pkg_a_dir = nm_dir.join("alpha");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&pkg_a_dir).unwrap();

        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"demo","packageManager":"pnpm@10.33.0"}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_a_dir.join("package.json"),
            r#"{"name":"alpha","version":"1.0.0"}"#,
        )
        .unwrap();
        // Malformed YAML forces read_pnpm_hoisted_state to return ReaderError::Yaml.
        std::fs::write(nm_dir.join(".modules.yaml"), "hoistedLocations: [\n").unwrap();

        let mock_pnpm = bin_dir.join("pnpm");
        std::fs::write(
            &mock_pnpm,
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo '10.33.0'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"node-linker\" ]; then echo 'hoisted'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"enable-global-virtual-store\" ]; then echo 'false'; exit 0; fi\n\
             exit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&mock_pnpm, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = create_env(None);
        env.insert("PATH".into(), bin_dir.to_string_lossy().into_owned());
        invalidate_which_cache();

        let config = PackageManagerConfig {
            env: Some(env),
            ..PackageManagerConfig::default()
        };
        let pm = PackageManager::new(&dir, config).await.unwrap();

        let err = pm.package_index().await.unwrap_err();
        assert!(
            matches!(err, PackageManagerError::Reader(ReaderError::Yaml(_))),
            "expected ReaderError::Yaml, got {err:?}"
        );
        assert!(
            pm.cached_index.read().await.is_none(),
            "failed pnpm read must not poison cached_index"
        );

        // Once the lockfile is repaired, the next call succeeds without needing invalidate_cache().
        std::fs::write(
            nm_dir.join(".modules.yaml"),
            "hoistedLocations:\n  alpha@1.0.0:\n    - node_modules/alpha\n",
        )
        .unwrap();
        let idx = pm.package_index().await.unwrap();
        let alpha = idx
            .get_by_name("alpha")
            .expect("alpha should load once .modules.yaml is valid");
        assert_eq!(alpha.version.as_deref(), Some("1.0.0"));
        assert!(pm.cached_index.read().await.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn package_index_propagates_yarn_reader_error_without_poisoning_cache() {
        use std::os::unix::fs::PermissionsExt;

        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-yarn-reader-err-{}-{seq}",
            std::process::id()
        ));
        let bin_dir = dir.join("bin");
        let nm_dir = dir.join("node_modules");
        let pkg_a_dir = nm_dir.join("alpha");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&pkg_a_dir).unwrap();

        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"demo","packageManager":"yarn@4.14.1"}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_a_dir.join("package.json"),
            r#"{"name":"alpha","version":"1.0.0"}"#,
        )
        .unwrap();
        // Malformed YAML forces read_yarn_berry_hoisted_state to return ReaderError::Yaml.
        std::fs::write(nm_dir.join(".yarn-state.yml"), "\"alpha@npm:1.0.0\": [\n").unwrap();

        let mock_yarn = bin_dir.join("yarn");
        std::fs::write(
            &mock_yarn,
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo '4.14.1'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"nodeLinker\" ]; then echo 'node-modules'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"installStatePath\" ]; then echo '.yarn/install-state.gz'; exit 0; fi\n\
             exit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&mock_yarn, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = create_env(None);
        env.insert("PATH".into(), bin_dir.to_string_lossy().into_owned());
        invalidate_which_cache();

        let config = PackageManagerConfig {
            env: Some(env),
            ..PackageManagerConfig::default()
        };
        let pm = PackageManager::new(&dir, config).await.unwrap();

        let err = pm.package_index().await.unwrap_err();
        assert!(
            matches!(err, PackageManagerError::Reader(ReaderError::Yaml(_))),
            "expected ReaderError::Yaml, got {err:?}"
        );
        assert!(
            pm.cached_index.read().await.is_none(),
            "failed yarn read must not poison cached_index"
        );

        // Once the state file is valid, the next call succeeds without needing invalidate_cache().
        std::fs::write(
            nm_dir.join(".yarn-state.yml"),
            "\"alpha@npm:1.0.0\":\n  locations:\n    - \"node_modules/alpha\"\n",
        )
        .unwrap();
        let idx = pm.package_index().await.unwrap();
        let alpha = idx
            .get_by_name("alpha")
            .expect("alpha should load once .yarn-state.yml is valid");
        assert_eq!(alpha.version.as_deref(), Some("1.0.0"));
        assert!(pm.cached_index.read().await.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn package_index_retries_transient_lock_and_recovers_without_poisoning_cache() {
        use std::os::unix::fs::PermissionsExt;

        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-index-retry-{}-{seq}",
            std::process::id()
        ));
        let bin_dir = dir.join("bin");
        let nm_dir = dir.join("node_modules");
        let pkg_a_dir = nm_dir.join("alpha");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&pkg_a_dir).unwrap();

        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"demo","packageManager":"pnpm@10.33.0"}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_a_dir.join("package.json"),
            r#"{"name":"alpha","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            nm_dir.join(".modules.yaml"),
            "hoistedLocations:\n  alpha@1.0.0:\n    - node_modules/alpha\n",
        )
        .unwrap();

        let mock_pnpm = bin_dir.join("pnpm");
        std::fs::write(
            &mock_pnpm,
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo '10.33.0'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"node-linker\" ]; then echo 'hoisted'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"enable-global-virtual-store\" ]; then echo 'false'; exit 0; fi\n\
             exit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&mock_pnpm, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = create_env(None);
        env.insert("PATH".into(), bin_dir.to_string_lossy().into_owned());
        invalidate_which_cache();

        let config = PackageManagerConfig {
            env: Some(env),
            ..PackageManagerConfig::default()
        };
        let pm = PackageManager::new(&dir, config).await.unwrap();

        // 1. Exhausted transient lock errors return PackageManagerError::Reader and leave cache empty.
        let mut exhausted_attempts = 0usize;
        let err = pm
            .package_index_with(2, Duration::from_millis(1), |_agent| {
                exhausted_attempts += 1;
                async move {
                    Err(ReaderError::Io(std::io::Error::from_raw_os_error(
                        libc::EBUSY,
                    )))
                }
            })
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            PackageManagerError::Reader(ReaderError::Io(_))
        ));
        assert_eq!(exhausted_attempts, 3);
        assert!(
            pm.cached_index.read().await.is_none(),
            "exhausted retries must not poison cached_index"
        );

        // 2. Transient lock that clears within retry budget succeeds and caches the real index.
        let mut recovery_attempts = 0usize;
        let idx = pm
            .package_index_with(3, Duration::from_millis(1), |agent| {
                recovery_attempts += 1;
                let should_fail = recovery_attempts < 3;
                async move {
                    if should_fail {
                        Err(ReaderError::Io(std::io::Error::from_raw_os_error(
                            libc::EBUSY,
                        )))
                    } else {
                        agent.read_state().await
                    }
                }
            })
            .await
            .unwrap();
        assert_eq!(recovery_attempts, 3);
        let alpha = idx
            .get_by_name("alpha")
            .expect("alpha should load after transient lock clears");
        assert_eq!(alpha.version.as_deref(), Some("1.0.0"));

        // Cached index is now served directly on subsequent calls.
        let idx_cached = pm.package_index().await.unwrap();
        assert!(Arc::ptr_eq(&idx, &idx_cached));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn package_index_fails_closed_when_agent_missing_without_npm_lockfile() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-fail-closed-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(dir.join("node_modules")).unwrap();

        // 1. Missing binary in a pnpm workspace without node_modules/.package-lock.json.
        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"demo","packageManager":"pnpm@10.33.0"}"#,
        )
        .unwrap();

        let mut env = create_env(None);
        env.insert("PATH".into(), String::new());
        invalidate_which_cache();

        let pm = PackageManager::new(
            &dir,
            PackageManagerConfig {
                env: Some(env.clone()),
                ..PackageManagerConfig::default()
            },
        )
        .await
        .unwrap();
        let err = pm.package_index().await.unwrap_err();
        assert!(
            matches!(err, PackageManagerError::Agent(AgentError::NotFound(_))),
            "expected AgentError::NotFound, got {err:?}"
        );
        assert!(pm.cached_index.read().await.is_none());

        // 2. Missing packageManager spec without node_modules/.package-lock.json.
        std::fs::write(dir.join("package.json"), r#"{"name":"demo"}"#).unwrap();
        let pm_no_spec = PackageManager::new(
            &dir,
            PackageManagerConfig {
                env: Some(env),
                ..PackageManagerConfig::default()
            },
        )
        .await
        .unwrap();
        let err = pm_no_spec.package_index().await.unwrap_err();
        assert!(
            matches!(err, PackageManagerError::Agent(AgentError::InvalidSpec(_))),
            "expected AgentError::InvalidSpec, got {err:?}"
        );
        assert!(pm_no_spec.cached_index.read().await.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn package_index_npm_fallback_does_not_cache_degraded_result() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-fallback-nocache-{}-{seq}",
            std::process::id()
        ));
        let nm_dir = dir.join("node_modules");
        let pkg_a_dir = nm_dir.join("alpha");
        std::fs::create_dir_all(&pkg_a_dir).unwrap();

        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"demo","packageManager":"npm@10.9.0"}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_a_dir.join("package.json"),
            r#"{"name":"alpha","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            nm_dir.join(".package-lock.json"),
            r#"{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/alpha": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/alpha/-/alpha-1.0.0.tgz",
      "integrity": "sha512-alpha1"
    }
  }
}"#,
        )
        .unwrap();

        let mut env = create_env(None);
        env.insert("PATH".into(), String::new());
        invalidate_which_cache();

        let pm = PackageManager::new(
            &dir,
            PackageManagerConfig {
                env: Some(env),
                ..PackageManagerConfig::default()
            },
        )
        .await
        .unwrap();

        let idx1 = pm.package_index().await.unwrap();
        assert_eq!(
            idx1.get_by_name("alpha").and_then(|p| p.version.as_deref()),
            Some("1.0.0")
        );
        assert!(
            pm.cached_index.read().await.is_none(),
            "degraded npm fallback result must not be cached"
        );

        let idx2 = pm.package_index().await.unwrap();
        assert!(!Arc::ptr_eq(&idx1, &idx2));
        assert!(pm.cached_index.read().await.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn frozen_mode_rejects_non_empty_changes_before_touching_files() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-frozen-reject-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let original_pkg = r#"{"name":"demo","packageManager":"npm@10.9.0"}"#;
        std::fs::write(dir.join("package.json"), original_pkg).unwrap();

        // Empty PATH proves rejection happens before agent detection, lockfile checks, or backups.
        let mut env = create_env(None);
        env.insert("PATH".into(), String::new());
        invalidate_which_cache();

        let pm = PackageManager::new(
            &dir,
            PackageManagerConfig {
                env: Some(env),
                ..PackageManagerConfig::default()
            },
        )
        .await
        .unwrap();

        let err = pm
            .install(
                vec![("alpha".into(), Some("^1.0.0".into()))],
                InstallOptions::frozen(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, PackageManagerError::InvalidChanges(_)),
            "expected InvalidChanges, got {err:?}"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("package.json")).unwrap(),
            original_pkg
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn frozen_mode_skips_rewriting_manifest_and_runs_frozen_install() {
        use std::os::unix::fs::PermissionsExt;

        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-frozen-empty-{}-{seq}",
            std::process::id()
        ));
        let bin_dir = dir.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        // Deliberately non-canonical formatting to prove package.json is not rewritten.
        let original_pkg =
            "{\n\"name\":   \"demo\",\n\"packageManager\":\"npm@10.9.0\",\"dependencies\":{}\n}";
        let pkg_path = dir.join("package.json");
        std::fs::write(&pkg_path, original_pkg).unwrap();
        // Make package.json read-only so any write attempt would fail with PermissionDenied.
        std::fs::set_permissions(&pkg_path, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::write(dir.join("package-lock.json"), "{\"lockfileVersion\":3}\n").unwrap();

        let args_log = dir.join("args.log");
        let mock_npm = bin_dir.join("npm");
        std::fs::write(
            &mock_npm,
            format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
                 if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ]; then echo 'hoisted'; exit 0; fi\n\
                 echo \"$*\" >> \"{}\"\n\
                 exit 0\n",
                args_log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = create_env(None);
        let old_path = env.get("PATH").cloned().unwrap_or_default();
        env.insert("PATH".into(), format!("{}:{old_path}", bin_dir.display()));
        invalidate_which_cache();

        let pm = PackageManager::new(
            &dir,
            PackageManagerConfig {
                env: Some(env),
                ..PackageManagerConfig::default()
            },
        )
        .await
        .unwrap();

        pm.install(Vec::new(), InstallOptions::frozen())
            .await
            .unwrap();

        assert_eq!(std::fs::read_to_string(&pkg_path).unwrap(), original_pkg);
        assert_eq!(
            std::fs::read_to_string(&args_log).unwrap().trim(),
            "ci --no-audit --no-fund"
        );

        let _ = std::fs::set_permissions(&pkg_path, std::fs::Permissions::from_mode(0o644));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn frozen_mode_detects_lockfile_mutation_via_blake3_and_rolls_back() {
        use std::os::unix::fs::PermissionsExt;

        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-frozen-mutate-{}-{seq}",
            std::process::id()
        ));
        let bin_dir = dir.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"demo","packageManager":"npm@10.9.0"}"#,
        )
        .unwrap();
        let original_lock = "{\"lockfileVersion\":3,\"packages\":{}}\n";
        std::fs::write(dir.join("package-lock.json"), original_lock).unwrap();

        let args_log = dir.join("args.log");
        let mock_npm = bin_dir.join("npm");
        std::fs::write(
            &mock_npm,
            format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
                 if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ]; then echo 'hoisted'; exit 0; fi\n\
                 echo \"$*\" >> \"{}\"\n\
                 if [ \"$1\" = \"ci\" ]; then\n\
                   echo '{{\"lockfileVersion\":3,\"mutated\":true}}' > package-lock.json\n\
                 fi\n\
                 exit 0\n",
                args_log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = create_env(None);
        let old_path = env.get("PATH").cloned().unwrap_or_default();
        env.insert("PATH".into(), format!("{}:{old_path}", bin_dir.display()));
        invalidate_which_cache();

        let pm = PackageManager::new(
            &dir,
            PackageManagerConfig {
                env: Some(env),
                ..PackageManagerConfig::default()
            },
        )
        .await
        .unwrap();

        let err = pm
            .install(Vec::new(), InstallOptions::frozen())
            .await
            .unwrap_err();
        match err {
            PackageManagerError::LockfileModified(path) => {
                assert_eq!(
                    path.file_name().and_then(|s| s.to_str()),
                    Some("package-lock.json")
                );
            }
            other => panic!("expected LockfileModified, got {other:?}"),
        }

        // Rollback must have restored the original lockfile and run recovery.
        assert_eq!(
            std::fs::read_to_string(dir.join("package-lock.json")).unwrap(),
            original_lock
        );
        let calls: Vec<String> = std::fs::read_to_string(&args_log)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            calls,
            vec![
                "ci --no-audit --no-fund",
                "install --no-audit --no-fund --prefer-offline",
            ]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn offline_mode_passes_offline_flag_to_install_and_rollback_subprocesses() {
        use std::os::unix::fs::PermissionsExt;

        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-offline-npm-{}-{seq}",
            std::process::id()
        ));
        let bin_dir = dir.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"demo","packageManager":"npm@10.9.0"}"#,
        )
        .unwrap();
        std::fs::write(dir.join("package-lock.json"), "{\"lockfileVersion\":3}\n").unwrap();

        let args_log = dir.join("args.log");
        let mock_npm = bin_dir.join("npm");
        std::fs::write(
            &mock_npm,
            format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
                 if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ]; then echo 'hoisted'; exit 0; fi\n\
                 echo \"$*\" >> \"{}\"\n\
                 if [ \"$1\" = \"ci\" ]; then echo 'offline cache miss' >&2; exit 1; fi\n\
                 exit 0\n",
                args_log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = create_env(None);
        let old_path = env.get("PATH").cloned().unwrap_or_default();
        env.insert("PATH".into(), format!("{}:{old_path}", bin_dir.display()));
        invalidate_which_cache();

        let pm = PackageManager::new(
            &dir,
            PackageManagerConfig {
                env: Some(env),
                ..PackageManagerConfig::default()
            },
        )
        .await
        .unwrap();

        let err = pm
            .install(Vec::new(), InstallOptions::frozen_offline())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("offline cache miss"));

        let calls: Vec<String> = std::fs::read_to_string(&args_log)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            calls,
            vec![
                "ci --no-audit --no-fund --offline",
                "install --no-audit --no-fund --offline",
            ]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn offline_mode_sets_yarn_enable_network_false_for_yarn_berry_install_and_rollback() {
        use std::os::unix::fs::PermissionsExt;

        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-offline-berry-{}-{seq}",
            std::process::id()
        ));
        let bin_dir = dir.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"demo","packageManager":"yarn@4.14.1"}"#,
        )
        .unwrap();
        std::fs::write(dir.join("yarn.lock"), "# yarn lockfile\n").unwrap();

        let call_log = dir.join("calls.log");
        let mock_yarn = bin_dir.join("yarn");
        std::fs::write(
            &mock_yarn,
            format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = \"--version\" ]; then echo '4.14.1'; exit 0; fi\n\
                 if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"nodeLinker\" ]; then echo 'node-modules'; exit 0; fi\n\
                 if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"installStatePath\" ]; then echo '.yarn/install-state.gz'; exit 0; fi\n\
                 echo \"args=$* env=$YARN_ENABLE_NETWORK\" >> \"{}\"\n\
                 if [ \"$2\" = \"--no-immutable\" ]; then echo 'berry offline fail' >&2; exit 1; fi\n\
                 exit 0\n",
                call_log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_yarn, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = create_env(None);
        let old_path = env.get("PATH").cloned().unwrap_or_default();
        env.insert("PATH".into(), format!("{}:{old_path}", bin_dir.display()));
        invalidate_which_cache();

        let pm = PackageManager::new(
            &dir,
            PackageManagerConfig {
                env: Some(env),
                ..PackageManagerConfig::default()
            },
        )
        .await
        .unwrap();

        let err = pm
            .install(
                vec![("alpha".into(), Some("^1.0.0".into()))],
                InstallOptions::offline(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("berry offline fail"));

        let calls: Vec<String> = std::fs::read_to_string(&call_log)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            calls,
            vec![
                "args=install --no-immutable env=false",
                "args=install --immutable env=false",
            ]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn why_traces_cached_graph_and_works_offline_via_npm_fallback() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-why-offline-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(dir.join("node_modules")).unwrap();
        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"demo","packageManager":"npm@10.9.0","dependencies":{"alpha":"^1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("node_modules/.package-lock.json"),
            r#"{
              "lockfileVersion": 3,
              "packages": {
                "node_modules/alpha": {
                  "version": "1.0.0",
                  "integrity": "sha512-a",
                  "dependencies": { "beta": "^2.0.0" }
                },
                "node_modules/beta": {
                  "version": "2.0.0",
                  "integrity": "sha512-b"
                }
              }
            }"#,
        )
        .unwrap();

        let mut env = create_env(None);
        env.insert("PATH".into(), String::new());
        invalidate_which_cache();

        let pm = PackageManager::new(
            &dir,
            PackageManagerConfig {
                env: Some(env),
                ..PackageManagerConfig::default()
            },
        )
        .await
        .unwrap();

        let report = pm.why("beta").await.unwrap();
        assert_eq!(report.target, "beta");
        assert_eq!(report.paths.len(), 1);
        assert!(report.paths[0].reaches_root);
        let names: Vec<&str> = report.paths[0]
            .nodes
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        assert_eq!(names, vec!["beta", "alpha"]);

        assert!(pm.why("unknown-pkg").await.unwrap().paths.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn outdated_supports_npm_pnpm_yarn_classic_and_rejects_yarn_berry_and_malformed() {
        use std::os::unix::fs::PermissionsExt;

        // 1. npm outdated: exit code 1 with JSON + stderr warning, and exit code 0 empty
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let npm_dir = std::env::temp_dir().join(format!(
            "cordis-pm-outdated-npm-{}-{seq}",
            std::process::id()
        ));
        let npm_bin = npm_dir.join("bin");
        std::fs::create_dir_all(&npm_bin).unwrap();
        std::fs::write(
            npm_dir.join("package.json"),
            r#"{"name":"demo","packageManager":"npm@10.9.0"}"#,
        )
        .unwrap();
        let mock_npm = npm_bin.join("npm");
        std::fs::write(
            &mock_npm,
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ]; then echo 'hoisted'; exit 0; fi\n\
             if [ \"$1\" = \"outdated\" ] && [ \"$2\" = \"--json\" ]; then\n\
               echo 'npm warn something' >&2\n\
               printf '{\"lodash\":{\"current\":\"4.17.20\",\"wanted\":\"4.17.21\",\"latest\":\"4.17.21\",\"type\":\"dependencies\"}}'\n\
               exit 1\n\
             fi\n\
             exit 2\n",
        )
        .unwrap();
        std::fs::set_permissions(&mock_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = create_env(None);
        let old_path = env.get("PATH").cloned().unwrap_or_default();
        env.insert("PATH".into(), format!("{}:{old_path}", npm_bin.display()));
        invalidate_which_cache();

        let pm = PackageManager::new(
            &npm_dir,
            PackageManagerConfig {
                env: Some(env),
                ..PackageManagerConfig::default()
            },
        )
        .await
        .unwrap();

        let entries = pm.outdated(OutdatedOptions::default()).await.unwrap();
        assert_eq!(
            entries,
            vec![OutdatedEntry {
                name: "lodash".into(),
                current: Some("4.17.20".into()),
                wanted: Some("4.17.21".into()),
                latest: Some("4.17.21".into()),
                dependency_type: Some("dependencies".into()),
            }]
        );

        // Pre-cancelled token short-circuits before spawning
        let cancel = CancellationToken::new();
        cancel.cancel("user aborted");
        let cancel_err = pm
            .outdated(OutdatedOptions {
                cancel: Some(cancel),
                ..OutdatedOptions::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(cancel_err, PackageManagerError::Cancelled(_)));

        // Malformed JSON returns typed InvalidOutdatedOutput
        std::fs::write(
            &mock_npm,
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ]; then echo 'hoisted'; exit 0; fi\n\
             printf '{not-json'\n\
             exit 1\n",
        )
        .unwrap();
        let bad_err = pm.outdated(OutdatedOptions::default()).await.unwrap_err();
        assert!(matches!(
            bad_err,
            PackageManagerError::InvalidOutdatedOutput(_)
        ));
        let _ = std::fs::remove_dir_all(&npm_dir);

        // 2. pnpm outdated: uses `--format json`
        let pnpm_dir = std::env::temp_dir().join(format!(
            "cordis-pm-outdated-pnpm-{}-{seq}",
            std::process::id()
        ));
        let pnpm_bin = pnpm_dir.join("bin");
        std::fs::create_dir_all(&pnpm_bin).unwrap();
        std::fs::write(
            pnpm_dir.join("package.json"),
            r#"{"name":"demo","packageManager":"pnpm@10.33.0"}"#,
        )
        .unwrap();
        let mock_pnpm = pnpm_bin.join("pnpm");
        std::fs::write(
            &mock_pnpm,
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo '10.33.0'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"node-linker\" ]; then echo 'hoisted'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"enable-global-virtual-store\" ]; then echo 'false'; exit 0; fi\n\
             if [ \"$1\" = \"outdated\" ] && [ \"$2\" = \"--format\" ] && [ \"$3\" = \"json\" ]; then\n\
               printf '{\"alpha\":{\"current\":\"1.0.0\",\"wanted\":\"1.1.0\",\"latest\":\"2.0.0\",\"dependencyType\":\"dependencies\"}}'\n\
               exit 1\n\
             fi\n\
             exit 2\n",
        )
        .unwrap();
        std::fs::set_permissions(&mock_pnpm, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = create_env(None);
        let old_path = env.get("PATH").cloned().unwrap_or_default();
        env.insert("PATH".into(), format!("{}:{old_path}", pnpm_bin.display()));
        invalidate_which_cache();

        let pm = PackageManager::new(
            &pnpm_dir,
            PackageManagerConfig {
                env: Some(env),
                ..PackageManagerConfig::default()
            },
        )
        .await
        .unwrap();
        let entries = pm.outdated(OutdatedOptions::default()).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "alpha");
        assert_eq!(entries[0].latest.as_deref(), Some("2.0.0"));
        let _ = std::fs::remove_dir_all(&pnpm_dir);

        // 3. yarn-classic outdated: NDJSON table output
        let yc_dir = std::env::temp_dir().join(format!(
            "cordis-pm-outdated-yc-{}-{seq}",
            std::process::id()
        ));
        let yc_bin = yc_dir.join("bin");
        std::fs::create_dir_all(&yc_bin).unwrap();
        std::fs::write(
            yc_dir.join("package.json"),
            r#"{"name":"demo","packageManager":"yarn@1.22.22"}"#,
        )
        .unwrap();
        let mock_yc = yc_bin.join("yarn");
        std::fs::write(
            &mock_yc,
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo '1.22.22'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"list\" ]; then echo '{\"type\":\"inspect\",\"data\":{}}'; exit 0; fi\n\
             if [ \"$1\" = \"outdated\" ] && [ \"$2\" = \"--json\" ]; then\n\
               printf '{\"type\":\"info\",\"data\":\"legend\"}\\n{\"type\":\"table\",\"data\":{\"head\":[\"Package\",\"Current\",\"Wanted\",\"Latest\",\"Package Type\"],\"body\":[[\"beta\",\"1.0.0\",\"1.2.0\",\"2.0.0\",\"devDependencies\"]]}}\\n'\n\
               exit 1\n\
             fi\n\
             exit 2\n",
        )
        .unwrap();
        std::fs::set_permissions(&mock_yc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = create_env(None);
        let old_path = env.get("PATH").cloned().unwrap_or_default();
        env.insert("PATH".into(), format!("{}:{old_path}", yc_bin.display()));
        invalidate_which_cache();

        let pm = PackageManager::new(
            &yc_dir,
            PackageManagerConfig {
                env: Some(env),
                ..PackageManagerConfig::default()
            },
        )
        .await
        .unwrap();
        let entries = pm.outdated(OutdatedOptions::default()).await.unwrap();
        assert_eq!(
            entries,
            vec![OutdatedEntry {
                name: "beta".into(),
                current: Some("1.0.0".into()),
                wanted: Some("1.2.0".into()),
                latest: Some("2.0.0".into()),
                dependency_type: Some("devDependencies".into()),
            }]
        );
        let _ = std::fs::remove_dir_all(&yc_dir);

        // 4. yarn-berry returns clear UnsupportedOutdated error
        let yb_dir = std::env::temp_dir().join(format!(
            "cordis-pm-outdated-yb-{}-{seq}",
            std::process::id()
        ));
        let yb_bin = yb_dir.join("bin");
        std::fs::create_dir_all(&yb_bin).unwrap();
        std::fs::write(
            yb_dir.join("package.json"),
            r#"{"name":"demo","packageManager":"yarn@4.14.1"}"#,
        )
        .unwrap();
        let mock_yb = yb_bin.join("yarn");
        std::fs::write(
            &mock_yb,
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo '4.14.1'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"nodeLinker\" ]; then echo 'node-modules'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"installStatePath\" ]; then echo '.yarn/install-state.gz'; exit 0; fi\n\
             exit 2\n",
        )
        .unwrap();
        std::fs::set_permissions(&mock_yb, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = create_env(None);
        let old_path = env.get("PATH").cloned().unwrap_or_default();
        env.insert("PATH".into(), format!("{}:{old_path}", yb_bin.display()));
        invalidate_which_cache();

        let pm = PackageManager::new(
            &yb_dir,
            PackageManagerConfig {
                env: Some(env),
                ..PackageManagerConfig::default()
            },
        )
        .await
        .unwrap();
        let err = pm.outdated(OutdatedOptions::default()).await.unwrap_err();
        assert!(matches!(err, PackageManagerError::UnsupportedOutdated(_)));
        assert!(err.to_string().contains("yarn-berry"));
        let _ = std::fs::remove_dir_all(&yb_dir);
    }
}

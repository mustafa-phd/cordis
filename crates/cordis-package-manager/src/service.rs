//! Native async `PackageManager` service with workspace root discovery, cached agent
//! detection + invalidation, serialized `tokio::sync::Mutex` install queue, and
//! transactional `FileBackup` rollback.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::sync::Mutex;

use crate::agent::{detect_agent, Agent, AgentError, AgentInfo};
use crate::backup::FileBackup;
use crate::files::{realpath, resolve_path};
use crate::manifest::{
    apply_changes, normalize_changes, stringify_manifest, ManifestError, ManifestValue,
};
use crate::process::{
    create_env, invalidate_which_cache, run, CancellationToken, OutputCallback, RunError,
    RunOptions, DEFAULT_OUTPUT_LIMIT,
};
use crate::readers::ReaderError;
use crate::state::{diff_state_with_root, StateDiff};

/// Default inactivity timeout for package manager install subprocesses (10 minutes).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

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
            install_queue: Mutex::new(()),
        })
    }

    /// Return the discovered real path of the workspace root containing `package.json`.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Invalidate cached agent detection and `which` lookup caches.
    pub async fn invalidate_cache(&self) {
        let mut guard = self.cached_agent.lock().await;
        *guard = None;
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
        if let Some(ref cancel) = options.cancel {
            if let Some(reason) = cancel.reason() {
                return Err(PackageManagerError::Cancelled(reason));
            }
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
        let original = tokio::fs::read_to_string(&manifest_path).await?;
        let mut manifest = ManifestValue::parse_json(&original)?;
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

        if let Some(ref cancel) = options.cancel {
            if let Some(reason) = cancel.reason() {
                return Err(PackageManagerError::Cancelled(reason));
            }
        }

        let run_opts = RunOptions {
            cwd: self.root.clone(),
            env: env.clone(),
            cancel: options.cancel.clone(),
            timeout: Some(self.config.timeout),
            limit: DEFAULT_OUTPUT_LIMIT,
            on_output: self.config.on_output.clone(),
        };

        let install_attempt: Result<InstallResult, PackageManagerError> = async {
            apply_changes(&mut manifest, changes);
            let updated_text = stringify_manifest(&manifest, &original)?;
            tokio::fs::write(&manifest_path, updated_text).await?;
            run(
                &agent.info.executable,
                agent.adapter.install_args,
                &run_opts,
            )
            .await?;
            let after =
                retry_transient_lock(READ_STATE_MAX_RETRIES, READ_STATE_RETRY_BASE_DELAY, || {
                    agent.read_state()
                })
                .await?;
            let diff = diff_state_with_root(&self.root, &before, &after);
            Ok(InstallResult {
                agent: agent.info.clone(),
                diff,
            })
        }
        .await;

        match install_attempt {
            Ok(res) => Ok(res),
            Err(install_err) => {
                let recover_opts = RunOptions {
                    cwd: self.root.clone(),
                    env,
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
                if let Err(err) = run(
                    &agent.info.executable,
                    agent.adapter.recover_args,
                    &recover_opts,
                )
                .await
                {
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
}

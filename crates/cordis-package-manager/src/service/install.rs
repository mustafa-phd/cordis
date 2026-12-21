use std::sync::Arc;

use cordis_core::integrity::blake3_hash;

use crate::backup::FileBackup;
use crate::files::{is_missing, resolve_path};
use crate::manifest::{
    DependencyChange, ManifestValue, apply_changes_with_default_section, apply_sectioned_changes,
    normalize_changes, normalize_sectioned_changes, stringify_manifest,
};
use crate::process::{DEFAULT_OUTPUT_LIMIT, RunOptions, create_env, run};
use crate::state::{InstallGraph, PackageIndex, diff_state_with_root};
use crate::wire::LockfileMode;

use super::retry::{READ_STATE_MAX_RETRIES, READ_STATE_RETRY_BASE_DELAY, retry_transient_lock};
use super::{InstallOptions, InstallResult, PackageManager, PackageManagerError};

impl PackageManager {
    /// Apply dependency changes to `package.json` and run the package manager install.
    /// Concurrent calls are serialized via a `tokio::sync::Mutex` queue, and failures
    /// restore `package.json`, lockfiles, and `node_modules`.
    ///
    /// Newly added packages not already declared in `package.json` are written to
    /// `options.default_section` (`dependencies` by default).
    pub async fn install(
        &self,
        changes: Vec<(String, Option<String>)>,
        options: InstallOptions,
    ) -> Result<InstallResult, PackageManagerError> {
        let entries = normalize_changes(changes).map_err(PackageManagerError::InvalidChanges)?;
        let _queue_guard = self.install_queue.lock().await;
        let has_changes = !entries.is_empty();
        let default_section = options.default_section;
        self.install_locked(has_changes, &options, |manifest| {
            apply_changes_with_default_section(manifest, &entries, default_section);
        })
        .await
    }

    /// Apply section-targeted dependency changes to `package.json` and run the package manager
    /// install in a single serialized, rollback-protected transaction.
    pub async fn install_sectioned(
        &self,
        changes: Vec<DependencyChange>,
        options: InstallOptions,
    ) -> Result<InstallResult, PackageManagerError> {
        let entries =
            normalize_sectioned_changes(changes).map_err(PackageManagerError::InvalidChanges)?;
        let _queue_guard = self.install_queue.lock().await;
        let has_changes = !entries.is_empty();
        self.install_locked(has_changes, &options, |manifest| {
            apply_sectioned_changes(manifest, &entries);
        })
        .await
    }

    async fn install_locked<F>(
        &self,
        has_changes: bool,
        options: &InstallOptions,
        apply: F,
    ) -> Result<InstallResult, PackageManagerError>
    where
        F: FnOnce(&mut ManifestValue),
    {
        if let Some(ref cancel) = options.cancel
            && let Some(reason) = cancel.reason()
        {
            return Err(PackageManagerError::Cancelled(reason));
        }

        if options.lockfile_mode == LockfileMode::Frozen && has_changes {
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
        let prepared_manifest = if !has_changes {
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
                apply(&mut manifest);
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
                self.set_cached_index(Some(Arc::new(PackageIndex::from_graph(after))))
                    .await;
                Ok(res)
            }
            Err(install_err) => {
                self.set_cached_index(None).await;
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
                let recovery_result: Result<(), String> = async {
                    backup.restore().await.map_err(|err| err.to_string())?;
                    run(&agent.info.executable, recover_args, &recover_opts)
                        .await
                        .map_err(|err| err.to_string())?;
                    Ok(())
                }
                .await;
                self.set_cached_index(None).await;
                if let Err(recovery_error) = recovery_result {
                    return Err(PackageManagerError::RecoveryFailed {
                        install_error: Box::new(install_err),
                        recovery_error,
                    });
                }
                Err(install_err)
            }
        }
    }
}

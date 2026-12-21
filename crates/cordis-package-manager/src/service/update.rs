use std::sync::Arc;

use crate::backup::FileBackup;
use crate::files::resolve_path;
use crate::manifest::is_valid_package_name;
use crate::process::{DEFAULT_OUTPUT_LIMIT, RunOptions, create_env, run};
use crate::state::{InstallGraph, PackageIndex, diff_state_with_root};

use super::retry::{READ_STATE_MAX_RETRIES, READ_STATE_RETRY_BASE_DELAY, retry_transient_lock};
use super::{InstallResult, PackageManager, PackageManagerError, UpdateOptions};

impl PackageManager {
    /// Upgrade lockfile-pinned dependencies using the detected package manager's native
    /// update command.
    ///
    /// Pass specific package names to narrow the upgrade, or an empty `Vec` to upgrade all
    /// dependencies according to `options.mode`. Concurrent mutations are serialized on
    /// `install_queue`, and failures restore `package.json`, lockfiles, and `node_modules`
    /// through [`FileBackup`] rollback and adapter recovery.
    pub async fn update(
        &self,
        packages: Vec<String>,
        options: UpdateOptions,
    ) -> Result<InstallResult, PackageManagerError> {
        for name in &packages {
            if !is_valid_package_name(name) {
                return Err(PackageManagerError::InvalidChanges(format!(
                    "invalid package name \"{name}\""
                )));
            }
        }
        let _queue_guard = self.install_queue.lock().await;
        self.update_locked(&packages, &options).await
    }

    async fn update_locked(
        &self,
        packages: &[String],
        options: &UpdateOptions,
    ) -> Result<InstallResult, PackageManagerError> {
        if let Some(ref cancel) = options.cancel
            && let Some(reason) = cancel.reason()
        {
            return Err(PackageManagerError::Cancelled(reason));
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
        let before = agent.read_state().await?;

        let mut backup_paths = Vec::with_capacity(
            1 + agent.adapter.lockfiles.len() + agent.adapter.restored_files.len(),
        );
        backup_paths.push(manifest_path);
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

        let (base_args, update_env_overrides) = agent
            .adapter
            .resolve_update_args(options.mode, options.network_mode);
        let mut update_env = env.clone();
        for &(key, value) in update_env_overrides {
            update_env.insert(key.to_string(), value.to_string());
        }

        let mut args: Vec<&str> = Vec::with_capacity(base_args.len() + packages.len());
        args.extend_from_slice(base_args);
        for pkg in packages {
            args.push(pkg.as_str());
        }

        let run_opts = RunOptions {
            cwd: self.root.clone(),
            env: update_env,
            cancel: options.cancel.clone(),
            timeout: Some(self.config.timeout),
            limit: DEFAULT_OUTPUT_LIMIT,
            on_output: self.config.on_output.clone(),
        };

        let update_attempt: Result<(InstallResult, InstallGraph), PackageManagerError> = async {
            run(&agent.info.executable, &args, &run_opts).await?;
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

        match update_attempt {
            Ok((res, after)) => {
                self.set_cached_index(Some(Arc::new(PackageIndex::from_graph(after))))
                    .await;
                Ok(res)
            }
            Err(update_err) => {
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
                        install_error: Box::new(update_err),
                        recovery_error,
                    });
                }
                Err(update_err)
            }
        }
    }
}

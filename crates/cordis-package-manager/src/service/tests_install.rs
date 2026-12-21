use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use crate::agent::AgentError;
use crate::process::{create_env, invalidate_which_cache};

use super::{InstallOptions, PackageManager, PackageManagerConfig, PackageManagerError};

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
    let dir = std::env::temp_dir().join(format!("cordis-pm-rollback-{}-{seq}", std::process::id()));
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
fn setup_mock_npm_lock_workspace(
    label: &str,
    packages: &[(&str, &str)],
    initial_lock: &str,
    mock_npm_script: &str,
) -> (std::path::PathBuf, PackageManagerConfig) {
    use std::os::unix::fs::PermissionsExt;

    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("cordis-pm-{label}-{}-{seq}", std::process::id()));
    let bin_dir = dir.join("bin");
    let nm_dir = dir.join("node_modules");
    std::fs::create_dir_all(&bin_dir).unwrap();
    for &(name, version) in packages {
        let pkg_dir = nm_dir.join(name);
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("package.json"),
            format!(r#"{{"name":"{name}","version":"{version}"}}"#),
        )
        .unwrap();
    }

    std::fs::write(
        dir.join("package.json"),
        "{\n  \"name\": \"demo\",\n  \"packageManager\": \"npm@10.9.0\",\n  \"dependencies\": {\n    \"alpha\": \"1.0.0\"\n  }\n}\n",
    )
    .unwrap();
    std::fs::write(dir.join("package-lock.json"), "{\"lockfileVersion\":3}\n").unwrap();
    std::fs::write(nm_dir.join(".package-lock.json"), initial_lock).unwrap();

    let mock_npm = bin_dir.join("npm");
    std::fs::write(&mock_npm, mock_npm_script).unwrap();
    std::fs::set_permissions(&mock_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut env = create_env(None);
    let old_path = env.get("PATH").cloned().unwrap_or_default();
    env.insert("PATH".into(), format!("{}:{old_path}", bin_dir.display()));
    invalidate_which_cache();

    (
        dir,
        PackageManagerConfig {
            env: Some(env),
            ..PackageManagerConfig::default()
        },
    )
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_package_index_leader_does_not_overwrite_successful_install_cache() {
    use std::sync::Arc;
    use tokio::sync::Notify;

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
    let mock_script = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
         if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ]; then echo 'hoisted'; exit 0; fi\n\
         cat <<'EOF' > node_modules/.package-lock.json\n{lock_v2}\nEOF\n\
         exit 0\n"
    );
    let (dir, config) = setup_mock_npm_lock_workspace(
        "install-epoch-success",
        &[("alpha", "1.0.0"), ("beta", "2.0.0")],
        lock_v1,
        &mock_script,
    );

    let pm = Arc::new(PackageManager::new(&dir, config).await.unwrap());
    // Warm up agent cache while leaving cached_index cold.
    let _ = pm.agent().await.unwrap();

    let leader_read_pre_install = Arc::new(Notify::new());
    let release_leader = Arc::new(Notify::new());

    let pm_leader = Arc::clone(&pm);
    let leader_read_task = Arc::clone(&leader_read_pre_install);
    let release_leader_task = Arc::clone(&release_leader);
    let stale_leader = tokio::spawn(async move {
        pm_leader
            .package_index_with(1, Duration::from_millis(1), |agent| {
                let leader_read_task = Arc::clone(&leader_read_task);
                let release_leader_task = Arc::clone(&release_leader_task);
                async move {
                    let pre_install_state = agent.read_state().await?;
                    leader_read_task.notify_one();
                    release_leader_task.notified().await;
                    Ok(pre_install_state)
                }
            })
            .await
    });

    leader_read_pre_install.notified().await;

    // Spawn a follower that subscribes to the in-flight leader's waiter channel.
    let pm_follower = Arc::clone(&pm);
    let follower = tokio::spawn(async move { pm_follower.package_index().await });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let count = {
                let guard = pm
                    .index_inflight
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard
                    .as_ref()
                    .map_or(0, |active| active.tx.receiver_count())
            };
            if count >= 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("timed out waiting for follower to subscribe");

    // Successful install updates cached_index, bumps cache_epoch, and wakes the follower.
    pm.install(
        vec![("beta".into(), Some("2.0.0".into()))],
        InstallOptions::default(),
    )
    .await
    .unwrap();

    let follower_idx = tokio::time::timeout(Duration::from_secs(5), follower)
        .await
        .expect("follower must wake when install updates cached_index")
        .unwrap()
        .unwrap();
    assert_eq!(
        follower_idx
            .get_by_name("beta")
            .and_then(|p| p.version.as_deref()),
        Some("2.0.0")
    );

    // Release the stale pre-install leader; it must not overwrite the post-install cache.
    release_leader.notify_one();
    let stale_idx = stale_leader.await.unwrap().unwrap();
    assert!(stale_idx.get_by_name("alpha").is_some());
    assert!(stale_idx.get_by_name("beta").is_none());

    let post_install_idx = pm.package_index().await.unwrap();
    assert!(post_install_idx.get_by_name("alpha").is_some());
    assert_eq!(
        post_install_idx
            .get_by_name("beta")
            .and_then(|p| p.version.as_deref()),
        Some("2.0.0"),
        "stale pre-install leader must not overwrite post-install cached_index"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_package_index_leader_does_not_retain_stale_data_after_failed_install_rollback()
{
    use std::sync::Arc;
    use tokio::sync::Notify;

    let lock_clean = r#"{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/alpha": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/alpha/-/alpha-1.0.0.tgz",
      "integrity": "sha512-alpha1"
    }
  }
}"#;
    let lock_corrupt = r#"{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/corrupt": {
      "version": "9.9.9",
      "resolved": "https://registry.npmjs.org/corrupt/-/corrupt-9.9.9.tgz",
      "integrity": "sha512-corrupt9"
    }
  }
}"#;
    let mock_script = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
         if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ]; then echo 'hoisted'; exit 0; fi\n\
         for arg in \"$@\"; do\n\
           if [ \"$arg\" = \"--prefer-offline\" ]; then\n\
             touch recover-started\n\
             while [ ! -f recover-release ]; do sleep 0.01; done\n\
             cat <<'EOF' > node_modules/.package-lock.json\n{lock_clean}\nEOF\n\
             exit 0\n\
           fi\n\
         done\n\
         cat <<'EOF' > node_modules/.package-lock.json\n{lock_corrupt}\nEOF\n\
         echo 'simulated install error' >&2\n\
         exit 1\n"
    );
    let (dir, config) = setup_mock_npm_lock_workspace(
        "install-epoch-rollback",
        &[("alpha", "1.0.0"), ("corrupt", "9.9.9")],
        lock_clean,
        &mock_script,
    );
    let recover_started = dir.join("recover-started");
    let recover_release = dir.join("recover-release");

    let pm = Arc::new(PackageManager::new(&dir, config).await.unwrap());
    let _ = pm.agent().await.unwrap();

    // 1. Start a pre-install leader that pauses before finishing.
    let pre_leader_entered = Arc::new(Notify::new());
    let release_pre_leader = Arc::new(Notify::new());
    let pm_pre = Arc::clone(&pm);
    let pre_entered_task = Arc::clone(&pre_leader_entered);
    let release_pre_task = Arc::clone(&release_pre_leader);
    let pre_leader = tokio::spawn(async move {
        pm_pre
            .package_index_with(1, Duration::from_millis(1), |agent| {
                let pre_entered_task = Arc::clone(&pre_entered_task);
                let release_pre_task = Arc::clone(&release_pre_task);
                async move {
                    let pre_state = agent.read_state().await?;
                    pre_entered_task.notify_one();
                    release_pre_task.notified().await;
                    Ok(pre_state)
                }
            })
            .await
    });
    pre_leader_entered.notified().await;

    // 2. Start a failing install that corrupts the lockfile and pauses inside rollback recovery.
    let pm_install = Arc::clone(&pm);
    let install_task = tokio::spawn(async move {
        pm_install
            .install(
                vec![("corrupt".into(), Some("9.9.9".into()))],
                InstallOptions::default(),
            )
            .await
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        while !recover_started.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("timed out waiting for rollback recovery to start");

    // 3. While rollback is in progress (after the initial invalidation), start a second leader
    //    that reads the corrupted mid-install lockfile and pauses before finishing.
    let mid_leader_read = Arc::new(Notify::new());
    let release_mid_leader = Arc::new(Notify::new());
    let pm_mid = Arc::clone(&pm);
    let mid_read_task = Arc::clone(&mid_leader_read);
    let release_mid_task = Arc::clone(&release_mid_leader);
    let mid_leader = tokio::spawn(async move {
        pm_mid
            .package_index_with(1, Duration::from_millis(1), |agent| {
                let mid_read_task = Arc::clone(&mid_read_task);
                let release_mid_task = Arc::clone(&release_mid_task);
                async move {
                    let corrupt_state = agent.read_state().await?;
                    mid_read_task.notify_one();
                    release_mid_task.notified().await;
                    Ok(corrupt_state)
                }
            })
            .await
    });
    mid_leader_read.notified().await;

    // 4. Allow rollback recovery to finish restoring the clean lockfile and complete install.
    std::fs::write(&recover_release, "1").unwrap();
    let install_err = install_task.await.unwrap().unwrap_err();
    assert!(install_err.to_string().contains("simulated install error"));

    // 5. Release both stale leaders; neither may populate cached_index.
    release_pre_leader.notify_one();
    release_mid_leader.notify_one();

    let pre_idx = pre_leader.await.unwrap().unwrap();
    assert!(pre_idx.get_by_name("alpha").is_some());
    let mid_idx = mid_leader.await.unwrap().unwrap();
    assert!(mid_idx.get_by_name("corrupt").is_some());

    assert!(
        pm.cached_index.read().await.is_none(),
        "stale pre-install and mid-rollback leaders must not populate cached_index"
    );

    // 6. Subsequent package_index() loads the clean post-rollback state from disk.
    let fresh_idx = pm.package_index().await.unwrap();
    assert_eq!(
        fresh_idx
            .get_by_name("alpha")
            .and_then(|p| p.version.as_deref()),
        Some("1.0.0")
    );
    assert!(
        fresh_idx.get_by_name("corrupt").is_none(),
        "corrupted mid-install data must never be retained after rollback"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

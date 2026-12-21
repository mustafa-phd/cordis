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

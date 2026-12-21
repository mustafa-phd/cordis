#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(unix)]
use crate::agent::AgentError;
#[cfg(unix)]
use crate::process::{create_env, invalidate_which_cache};
use crate::readers::ReaderError;

use super::retry::retry_transient_lock;
#[cfg(unix)]
use super::{InstallOptions, PackageManager, PackageManagerConfig, PackageManagerError};

#[cfg(unix)]
static SEQ: AtomicU64 = AtomicU64::new(0);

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

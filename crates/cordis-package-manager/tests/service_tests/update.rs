use std::sync::atomic::{AtomicU64, Ordering};

use cordis_package_manager::manifest::{DependencyChange, DependencySection};
use cordis_package_manager::process::{create_env, invalidate_which_cache};
use cordis_package_manager::wire::{NetworkMode, UpdateMode};

use cordis_package_manager::service::{
    InstallOptions, PackageManager, PackageManagerConfig, PackageManagerError, UpdateOptions,
};

static SEQ: AtomicU64 = AtomicU64::new(0);

#[tokio::test]
async fn update_rejects_invalid_package_names_before_touching_disk() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-update-invalid-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("package.json"),
        r#"{"name":"demo","packageManager":"npm@10.9.0"}"#,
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

    let err = pm
        .update(vec!["../escape".into()], UpdateOptions::default())
        .await
        .unwrap_err();
    assert!(
        matches!(err, PackageManagerError::InvalidChanges(_)),
        "expected InvalidChanges, got {err:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn update_rejects_missing_lockfile() {
    use std::os::unix::fs::PermissionsExt;

    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-update-nolock-{}-{seq}",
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
    std::fs::write(
        &mock_npm,
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
         if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ]; then echo 'hoisted'; exit 0; fi\n\
         exit 0\n",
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
        .update(vec!["alpha".into()], UpdateOptions::default())
        .await
        .unwrap_err();
    assert!(
        matches!(err, PackageManagerError::MissingLockfile { .. }),
        "expected MissingLockfile, got {err:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn install_sectioned_and_default_section_write_sections_and_rollback_on_failure() {
    use std::os::unix::fs::PermissionsExt;

    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-sectioned-install-{}-{seq}",
        std::process::id()
    ));
    let bin_dir = dir.join("bin");
    let nm_dir = dir.join("node_modules");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&nm_dir).unwrap();

    let original_pkg = "{\n  \"name\": \"demo\",\n  \"packageManager\": \"npm@10.9.0\",\n  \"dependencies\": {\n    \"alpha\": \"^1.0.0\"\n  }\n}\n";
    std::fs::write(dir.join("package.json"), original_pkg).unwrap();
    std::fs::write(dir.join("package-lock.json"), "{\"lockfileVersion\":3}\n").unwrap();
    std::fs::write(
        nm_dir.join(".package-lock.json"),
        "{\"lockfileVersion\":3,\"packages\":{}}\n",
    )
    .unwrap();

    let fail_flag = dir.join("fail");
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
             if [ -f \"{}\" ]; then echo 'boom' >&2; exit 1; fi\n\
             exit 0\n",
            fail_flag.display()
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

    // 1. install() with default_section = DevDependencies
    pm.install(
        vec![("vitest".into(), Some("^3.0.0".into()))],
        InstallOptions {
            default_section: DependencySection::DevDependencies,
            ..InstallOptions::default()
        },
    )
    .await
    .unwrap();
    let after_default = std::fs::read_to_string(dir.join("package.json")).unwrap();
    assert!(after_default.contains("\"devDependencies\""));
    assert!(after_default.contains("\"vitest\": \"^3.0.0\""));

    // 2. install_sectioned() writes across multiple sections in one transaction
    pm.install_sectioned(
        vec![
            DependencyChange::add("zod", "^3.23.0", DependencySection::Dependencies),
            DependencyChange::add(
                "fsevents",
                "^2.3.0",
                DependencySection::OptionalDependencies,
            ),
        ],
        InstallOptions::default(),
    )
    .await
    .unwrap();
    let after_sectioned = std::fs::read_to_string(dir.join("package.json")).unwrap();
    assert!(after_sectioned.contains("\"zod\": \"^3.23.0\""));
    assert!(after_sectioned.contains("\"optionalDependencies\""));
    assert!(after_sectioned.contains("\"fsevents\": \"^2.3.0\""));

    // 3. Failure in install_sectioned() rolls back package.json
    std::fs::write(&fail_flag, "1").unwrap();
    let err = pm
        .install_sectioned(
            vec![DependencyChange::add(
                "broken",
                "^1.0.0",
                DependencySection::DevDependencies,
            )],
            InstallOptions::default(),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("boom"));
    assert_eq!(
        std::fs::read_to_string(dir.join("package.json")).unwrap(),
        after_sectioned
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn update_upgrades_refreshes_index_and_rolls_back_on_failure() {
    use std::os::unix::fs::PermissionsExt;

    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("cordis-pm-update-tx-{}-{seq}", std::process::id()));
    let bin_dir = dir.join("bin");
    let nm_dir = dir.join("node_modules");
    let alpha_dir = nm_dir.join("alpha");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&alpha_dir).unwrap();

    let original_pkg = "{\n  \"name\": \"demo\",\n  \"packageManager\": \"npm@10.9.0\",\n  \"dependencies\": {\n    \"alpha\": \"^1.0.0\"\n  }\n}\n";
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
      "version": "1.2.0",
      "resolved": "https://registry.npmjs.org/alpha/-/alpha-1.2.0.tgz",
      "integrity": "sha512-alpha2"
    }
  }
}"#;

    std::fs::write(dir.join("package.json"), original_pkg).unwrap();
    std::fs::write(
        dir.join("package-lock.json"),
        "{\"lockfileVersion\":3,\"v\":1}\n",
    )
    .unwrap();
    std::fs::write(nm_dir.join(".package-lock.json"), lock_v1).unwrap();
    std::fs::write(
        alpha_dir.join("package.json"),
        r#"{"name":"alpha","version":"1.0.0"}"#,
    )
    .unwrap();

    let args_log = dir.join("args.log");
    let fail_flag = dir.join("fail");
    let mock_npm = bin_dir.join("npm");
    std::fs::write(
        &mock_npm,
        format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ]; then echo 'hoisted'; exit 0; fi\n\
             echo \"$*\" >> \"{}\"\n\
             if [ \"$1\" = \"install\" ]; then exit 0; fi\n\
             if [ -f \"{}\" ]; then\n\
               echo 'corrupted' > package-lock.json\n\
               echo 'simulated update failure' >&2\n\
               exit 1\n\
             fi\n\
             echo '{{\"lockfileVersion\":3,\"v\":2}}' > package-lock.json\n\
             cat <<'EOF' > node_modules/.package-lock.json\n{}\nEOF\n\
             exit 0\n",
            args_log.display(),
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

    let pm = PackageManager::new(
        &dir,
        PackageManagerConfig {
            env: Some(env),
            ..PackageManagerConfig::default()
        },
    )
    .await
    .unwrap();

    // 1. Successful update refreshes cached PackageIndex and returns StateDiff
    let idx_before = pm.package_index().await.unwrap();
    assert_eq!(
        idx_before
            .get_by_name("alpha")
            .and_then(|p| p.version.as_deref()),
        Some("1.0.0")
    );

    let res = pm
        .update(
            vec!["alpha".into()],
            UpdateOptions {
                cancel: None,
                mode: UpdateMode::Latest,
                network_mode: NetworkMode::Online,
            },
        )
        .await
        .unwrap();
    assert_eq!(res.diff.updated.len(), 1);
    assert_eq!(res.diff.updated[0].name, "alpha");

    let idx_after = pm.package_index().await.unwrap();
    assert_eq!(
        idx_after
            .get_by_name("alpha")
            .and_then(|p| p.version.as_deref()),
        Some("1.2.0")
    );
    let logged = std::fs::read_to_string(&args_log).unwrap();
    assert!(logged.contains("update --no-audit --no-fund --save alpha"));

    // 2. Failed update restores lockfile via FileBackup and runs recovery
    std::fs::write(&fail_flag, "1").unwrap();
    let err = pm
        .update(Vec::new(), UpdateOptions::default())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("simulated update failure"));
    assert_eq!(
        std::fs::read_to_string(dir.join("package-lock.json")).unwrap(),
        "{\"lockfileVersion\":3,\"v\":2}\n"
    );
    let logged_after = std::fs::read_to_string(&args_log).unwrap();
    assert!(logged_after.contains("install --no-audit --no-fund --prefer-offline"));

    let _ = std::fs::remove_dir_all(&dir);
}

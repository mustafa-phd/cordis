#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use crate::process::{CancellationToken, create_env, invalidate_which_cache};

#[cfg(unix)]
use super::{
    OutdatedEntry, OutdatedOptions, PackageManager, PackageManagerConfig, PackageManagerError,
};

#[cfg(unix)]
static SEQ: AtomicU64 = AtomicU64::new(0);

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

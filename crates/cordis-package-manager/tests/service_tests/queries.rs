#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use cordis_package_manager::process::{CancellationToken, create_env, invalidate_which_cache};

#[cfg(unix)]
use cordis_package_manager::service::{
    AuditOptions, AuditScope, AuditSeverity, OutdatedEntry, OutdatedOptions, PackageManager,
    PackageManagerConfig, PackageManagerError,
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

#[cfg(unix)]
#[tokio::test]
async fn audit_handles_exit_codes_scopes_and_severity_thresholds_across_all_adapters() {
    use std::os::unix::fs::PermissionsExt;

    let seq = SEQ.fetch_add(1, Ordering::Relaxed);

    // 1. npm audit: exit code 1 with vulnerabilities, --omit=dev for Prod, min_severity filtering,
    //    unexpected exit code 2 -> RunError, malformed JSON -> InvalidAuditOutput
    let npm_dir =
        std::env::temp_dir().join(format!("cordis-pm-audit-npm-{}-{seq}", std::process::id()));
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
         if [ \"$1\" = \"audit\" ] && [ \"$2\" = \"--json\" ] && [ \"$3\" = \"--omit=dev\" ]; then\n\
           printf '{\"auditReportVersion\":2,\"vulnerabilities\":{\"lodash\":{\"name\":\"lodash\",\"severity\":\"high\",\"via\":[{\"source\":10,\"name\":\"lodash\",\"title\":\"High issue\",\"severity\":\"high\",\"range\":\"<4.17.21\"}],\"nodes\":[\"node_modules/lodash\"],\"fixAvailable\":true}}}'\n\
           exit 1\n\
         fi\n\
         if [ \"$1\" = \"audit\" ] && [ \"$2\" = \"--json\" ]; then\n\
           printf '{\"auditReportVersion\":2,\"vulnerabilities\":{\"lodash\":{\"name\":\"lodash\",\"severity\":\"high\",\"via\":[{\"source\":10,\"name\":\"lodash\",\"title\":\"High issue\",\"severity\":\"high\",\"range\":\"<4.17.21\"}],\"nodes\":[\"node_modules/lodash\"],\"fixAvailable\":true},\"tiny\":{\"name\":\"tiny\",\"severity\":\"low\",\"via\":[{\"source\":11,\"name\":\"tiny\",\"title\":\"Low issue\",\"severity\":\"low\",\"range\":\"<1.0.0\"}],\"nodes\":[\"node_modules/tiny\"],\"fixAvailable\":false}}}'\n\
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

    let full = pm.audit(AuditOptions::default()).await.unwrap();
    assert!(full.threshold_exceeded);
    assert_eq!(full.advisories.len(), 2);
    assert_eq!(full.summary.high, 1);
    assert_eq!(full.summary.low, 1);
    assert_eq!(full.summary.total, 2);

    // Filter with min_severity = Critical -> threshold not exceeded
    let crit = pm
        .audit(AuditOptions {
            min_severity: Some(AuditSeverity::Critical),
            ..AuditOptions::default()
        })
        .await
        .unwrap();
    assert!(!crit.threshold_exceeded);
    assert!(crit.advisories.is_empty());
    assert_eq!(crit.summary.total, 0);

    // Prod scope passes --omit=dev
    let prod = pm
        .audit(AuditOptions {
            scope: AuditScope::Prod,
            min_severity: Some(AuditSeverity::Moderate),
            ..AuditOptions::default()
        })
        .await
        .unwrap();
    assert!(prod.threshold_exceeded);
    assert_eq!(prod.scope, AuditScope::Prod);
    assert_eq!(prod.advisories.len(), 1);
    assert_eq!(prod.advisories[0].package, "lodash");

    // Unexpected exit code 2 returns PackageManagerError::Run
    std::fs::write(
        &mock_npm,
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
         if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ]; then echo 'hoisted'; exit 0; fi\n\
         echo 'fatal registry error' >&2\n\
         exit 2\n",
    )
    .unwrap();
    let run_err = pm.audit(AuditOptions::default()).await.unwrap_err();
    assert!(matches!(
        run_err,
        PackageManagerError::Run(ref err) if err.code == Some(2)
    ));

    // Malformed JSON returns InvalidAuditOutput
    std::fs::write(
        &mock_npm,
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
         if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ]; then echo 'hoisted'; exit 0; fi\n\
         printf '{broken'\n\
         exit 1\n",
    )
    .unwrap();
    let bad_err = pm.audit(AuditOptions::default()).await.unwrap_err();
    assert!(matches!(
        bad_err,
        PackageManagerError::InvalidAuditOutput(_)
    ));
    let _ = std::fs::remove_dir_all(&npm_dir);

    // 2. pnpm audit: --json --prod
    let pnpm_dir =
        std::env::temp_dir().join(format!("cordis-pm-audit-pnpm-{}-{seq}", std::process::id()));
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
         if [ \"$1\" = \"audit\" ] && [ \"$2\" = \"--json\" ] && [ \"$3\" = \"--prod\" ]; then\n\
           printf '{\"advisories\":{\"1\":{\"id\":1,\"module_name\":\"minimist\",\"title\":\"Proto\",\"severity\":\"critical\",\"patched_versions\":\">=1.2.6\",\"cves\":[],\"findings\":[]}}}'\n\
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
    let report = pm
        .audit(AuditOptions {
            scope: AuditScope::Prod,
            ..AuditOptions::default()
        })
        .await
        .unwrap();
    assert_eq!(report.summary.critical, 1);
    assert_eq!(report.advisories[0].package, "minimist");
    let _ = std::fs::remove_dir_all(&pnpm_dir);

    // 3. yarn-classic audit: bitmask exit code 12 (moderate=4 | high=8) succeeds, exit 32 fails
    let yc_dir =
        std::env::temp_dir().join(format!("cordis-pm-audit-yc-{}-{seq}", std::process::id()));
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
         if [ \"$1\" = \"audit\" ] && [ \"$2\" = \"--json\" ]; then\n\
           printf '{\"type\":\"auditAdvisory\",\"data\":{\"resolution\":{\"path\":\"app>axios\"},\"advisory\":{\"id\":42,\"module_name\":\"axios\",\"title\":\"SSRF\",\"severity\":\"high\",\"patched_versions\":\">=1.6.0\",\"cves\":[],\"findings\":[]}}}\\n'\n\
           exit 12\n\
         fi\n\
         exit 32\n",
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
    let report = pm.audit(AuditOptions::default()).await.unwrap();
    assert_eq!(report.summary.high, 1);
    assert_eq!(report.advisories[0].package, "axios");

    // Exit code 32 is outside 0..=31 bitmask
    std::fs::write(
        &mock_yc,
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo '1.22.22'; exit 0; fi\n\
         if [ \"$1\" = \"config\" ] && [ \"$2\" = \"list\" ]; then echo '{\"type\":\"inspect\",\"data\":{}}'; exit 0; fi\n\
         exit 32\n",
    )
    .unwrap();
    let err = pm.audit(AuditOptions::default()).await.unwrap_err();
    assert!(matches!(
        err,
        PackageManagerError::Run(ref run_err) if run_err.code == Some(32)
    ));
    let _ = std::fs::remove_dir_all(&yc_dir);

    // 4. yarn-berry audit: `npm audit --json --environment production`
    let yb_dir =
        std::env::temp_dir().join(format!("cordis-pm-audit-yb-{}-{seq}", std::process::id()));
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
         if [ \"$1\" = \"npm\" ] && [ \"$2\" = \"audit\" ] && [ \"$3\" = \"--json\" ] && [ \"$4\" = \"--environment\" ] && [ \"$5\" = \"production\" ]; then\n\
           printf '{\"advisories\":{\"99\":{\"id\":99,\"module_name\":\"semver\",\"title\":\"ReDoS\",\"severity\":\"moderate\",\"patched_versions\":\">=7.5.2\",\"cves\":[],\"findings\":[]}}}'\n\
           exit 1\n\
         fi\n\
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
    let report = pm
        .audit(AuditOptions {
            scope: AuditScope::Prod,
            ..AuditOptions::default()
        })
        .await
        .unwrap();
    assert_eq!(report.summary.moderate, 1);
    assert_eq!(report.advisories[0].package, "semver");
    let _ = std::fs::remove_dir_all(&yb_dir);
}

#[cfg(unix)]
#[tokio::test]
async fn audit_enforces_cancellation_timeout_and_output_limit() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-audit-guards-{}-{seq}",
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
         exec sleep 30\n",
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

    // 1. Pre-cancelled token short-circuits before spawning
    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel("aborted before start");
    let err = pm
        .audit(AuditOptions {
            cancel: Some(pre_cancel),
            ..AuditOptions::default()
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, PackageManagerError::Cancelled(ref msg) if msg == "aborted before start")
    );

    // 2. In-flight cancellation terminates running audit subprocess
    let inflight_cancel = CancellationToken::new();
    let cancel_trigger = inflight_cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        cancel_trigger.cancel("cancelled mid-audit");
    });
    let err = pm
        .audit(AuditOptions {
            cancel: Some(inflight_cancel),
            timeout: Some(Duration::from_secs(10)),
            ..AuditOptions::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(err, PackageManagerError::Cancelled(ref msg) if msg == "cancelled mid-audit"));

    // 3. Inactivity timeout terminates hanging audit subprocess
    let err = pm
        .audit(AuditOptions {
            timeout: Some(Duration::from_millis(120)),
            ..AuditOptions::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(err, PackageManagerError::Run(ref run_err) if run_err.timed_out));

    // 4. Bounded output limit truncates oversized stdout and prevents unbounded buffering
    std::fs::write(
        &mock_npm,
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
         if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ]; then echo 'hoisted'; exit 0; fi\n\
         printf '{\"auditReportVersion\":2,\"vulnerabilities\":{\"lodash\":{\"name\":\"lodash\",\"severity\":\"high\",\"via\":[{\"source\":10,\"name\":\"lodash\",\"title\":\"A very long advisory title that exceeds the tiny configured output byte limit\",\"severity\":\"high\"}]}}}'\n\
         exit 1\n",
    )
    .unwrap();
    let err = pm
        .audit(AuditOptions {
            output_limit: 48,
            ..AuditOptions::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(err, PackageManagerError::InvalidAuditOutput(_)));

    let _ = std::fs::remove_dir_all(&dir);
}

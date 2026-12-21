#![cfg(not(target_arch = "wasm32"))]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cordis_package_manager::manifest::ManifestValue;
use cordis_package_manager::wire::{
    ApplyChangesRequest, StringifyManifestRequest, apply_changes_bytes, stringify_manifest_bytes,
};
use cordis_package_manager::{
    AgentError, AgentKind, AgentLayout, InstallOptions, PackageManager, PackageManagerConfig,
    create_env, detect_agent,
};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-int-{label}-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
fn write_executable(path: &std::path::Path, script: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, script).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
fn env_with_bin(bin_dir: &std::path::Path) -> cordis_package_manager::Env {
    let mut env = create_env(None);
    let old = env.get("PATH").cloned().unwrap_or_default();
    env.insert("PATH".into(), format!("{}:{old}", bin_dir.display()));
    env
}

#[test]
fn postcard_manifest_value_roundtrips_complex_tree_without_json_value() {
    let manifest = ManifestValue::Object(vec![
        ("name".into(), ManifestValue::String("demo".into())),
        ("private".into(), ManifestValue::Bool(true)),
        ("count".into(), ManifestValue::Int(42)),
        ("ratio".into(), ManifestValue::Float(2.5)),
        ("wholeFloat".into(), ManifestValue::Float(10.0)),
        ("empty".into(), ManifestValue::Null),
        (
            "keywords".into(),
            ManifestValue::Array(vec![
                ManifestValue::String("cordis".into()),
                ManifestValue::String("rust".into()),
            ]),
        ),
        (
            "dependencies".into(),
            ManifestValue::Object(vec![
                ("b".into(), ManifestValue::String("^1.0.0".into())),
                ("d".into(), ManifestValue::String("^2.0.0".into())),
            ]),
        ),
    ]);

    let req = ApplyChangesRequest {
        manifest,
        changes: vec![
            ("c".into(), Some("^3.0.0".into())),
            ("a".into(), Some("^0.1.0".into())),
            ("d".into(), None),
        ],
    };
    let applied_bytes = apply_changes_bytes(&postcard::to_allocvec(&req).unwrap()).unwrap();
    let applied: ManifestValue = postcard::from_bytes(&applied_bytes).unwrap();

    let deps = applied
        .get("dependencies")
        .unwrap()
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>();
    assert_eq!(deps, vec!["a", "b", "c"]);

    let original = "{\n  \"name\": \"demo\"\n}\n";
    let str_req = StringifyManifestRequest {
        manifest: applied,
        original: original.into(),
    };
    let str_bytes = stringify_manifest_bytes(&postcard::to_allocvec(&str_req).unwrap()).unwrap();
    let formatted: String = postcard::from_bytes(&str_bytes).unwrap();
    assert!(formatted.contains("\"wholeFloat\": 10,"));
    assert!(formatted.contains("\"ratio\": 2.5,"));
    assert!(formatted.ends_with('\n'));
}

#[cfg(unix)]
#[tokio::test]
async fn detects_yarn_classic_yarn_berry_and_rejects_pnp_and_version_mismatch() {
    // 1. Yarn Classic (hoisted)
    let dir1 = temp_dir("yarn-classic");
    let bin1 = dir1.join("bin");
    std::fs::create_dir_all(&bin1).unwrap();
    std::fs::write(
        dir1.join("package.json"),
        r#"{"name":"yc","packageManager":"yarn@1.22.22"}"#,
    )
    .unwrap();
    write_executable(
        &bin1.join("yarn"),
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo '1.22.22'; exit 0; fi\n\
         if [ \"$1\" = \"config\" ] && [ \"$2\" = \"list\" ]; then echo '{\"type\":\"inspect\",\"data\":{}}'; exit 0; fi\n\
         exit 1\n",
    );
    let agent1 = detect_agent(&dir1, &env_with_bin(&bin1), Some(Duration::from_secs(60)))
        .await
        .unwrap();
    assert_eq!(agent1.info.kind, AgentKind::YarnClassic);
    assert_eq!(agent1.info.layout, AgentLayout::Hoisted);

    // 2. Yarn Classic with PnP enabled is rejected
    std::fs::write(
        dir1.join("package.json"),
        r#"{"name":"yc","packageManager":"yarn@1.22.22","installConfig":{"pnp":true}}"#,
    )
    .unwrap();
    let err = detect_agent(&dir1, &env_with_bin(&bin1), Some(Duration::from_secs(60)))
        .await
        .unwrap_err();
    assert!(matches!(err, AgentError::UnsupportedLayout(_)));
    let _ = std::fs::remove_dir_all(&dir1);

    // 3. Yarn Berry (isolated pnpm linker)
    let dir2 = temp_dir("yarn-berry");
    let bin2 = dir2.join("bin");
    std::fs::create_dir_all(&bin2).unwrap();
    std::fs::write(
        dir2.join("package.json"),
        r#"{"name":"yb","packageManager":"yarn@4.5.0"}"#,
    )
    .unwrap();
    write_executable(
        &bin2.join("yarn"),
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo '4.5.0'; exit 0; fi\n\
         if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"nodeLinker\" ]; then echo 'pnpm'; exit 0; fi\n\
         if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"installStatePath\" ]; then echo '.yarn/install-state.gz'; exit 0; fi\n\
         exit 1\n",
    );
    let agent2 = detect_agent(&dir2, &env_with_bin(&bin2), Some(Duration::from_secs(60)))
        .await
        .unwrap();
    assert_eq!(agent2.info.kind, AgentKind::YarnBerry);
    assert_eq!(agent2.info.layout, AgentLayout::Isolated);

    // 4. Version mismatch is surfaced before layout errors
    std::fs::write(
        dir2.join("package.json"),
        r#"{"name":"yb","packageManager":"yarn@3.6.0"}"#,
    )
    .unwrap();
    let err2 = detect_agent(&dir2, &env_with_bin(&bin2), Some(Duration::from_secs(60)))
        .await
        .unwrap_err();
    assert!(matches!(err2, AgentError::VersionMismatch(_)));
    let _ = std::fs::remove_dir_all(&dir2);
}

#[cfg(unix)]
#[tokio::test]
async fn serializes_concurrent_installs_and_computes_state_diff() {
    let dir = temp_dir("queue");
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(dir.join("node_modules")).unwrap();
    std::fs::write(
        dir.join("package.json"),
        "{\n  \"name\": \"demo\",\n  \"packageManager\": \"npm@10.9.0\",\n  \"dependencies\": {}\n}\n",
    )
    .unwrap();
    std::fs::write(dir.join("package-lock.json"), "{}\n").unwrap();
    std::fs::write(
        dir.join("node_modules/.package-lock.json"),
        r#"{"packages":{}}"#,
    )
    .unwrap();

    let log_file = dir.join("install.log");
    let mock_npm = bin.join("npm");
    write_executable(
        &mock_npm,
        &format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
             if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ]; then echo 'hoisted'; exit 0; fi\n\
             echo start >> \"{}\"\n\
             sleep 0.15\n\
             if grep -q '\"beta\"' package.json; then\n\
               printf '{{\"packages\":{{\"node_modules/alpha\":{{\"version\":\"1.0.0\",\"integrity\":\"sha512-a\"}},\"node_modules/beta\":{{\"version\":\"2.0.0\",\"integrity\":\"sha512-b\"}}}}}}' > node_modules/.package-lock.json\n\
             else\n\
               printf '{{\"packages\":{{\"node_modules/alpha\":{{\"version\":\"1.0.0\",\"integrity\":\"sha512-a\"}}}}}}' > node_modules/.package-lock.json\n\
             fi\n\
             echo end >> \"{}\"\n\
             exit 0\n",
            log_file.display(),
            log_file.display(),
        ),
    );

    let config = PackageManagerConfig {
        env: Some(env_with_bin(&bin)),
        ..PackageManagerConfig::default()
    };
    let pm = Arc::new(PackageManager::new(&dir, config).await.unwrap());

    let pm1 = Arc::clone(&pm);
    let pm2 = Arc::clone(&pm);
    let (res1, res2) = tokio::join!(
        pm1.install(
            vec![("alpha".into(), Some("1.0.0".into()))],
            InstallOptions::default()
        ),
        pm2.install(
            vec![("beta".into(), Some("2.0.0".into()))],
            InstallOptions::default()
        ),
    );

    let r1 = res1.unwrap();
    let r2 = res2.unwrap();
    assert_eq!(r1.diff.added.len(), 1);
    assert_eq!(r2.diff.added.len(), 1);

    // Strictly serialized: log must be start, end, start, end (never start, start)
    let log = std::fs::read_to_string(&log_file).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines, vec!["start", "end", "start", "end"]);

    let _ = std::fs::remove_dir_all(&dir);
}

#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::time::Duration;

use cordis_package_manager::{
    InstallGraph, InstallState, PackageManager, PackageManagerConfig, PackageManagerError,
    PackageState,
};

#[tokio::test]
async fn package_manager_initializes_on_any_directory_and_serves_cached_index() {
    let tmp = std::env::temp_dir().join(format!(
        "cordis-pm-service-test-{}-{}",
        std::process::id(),
        "basic"
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let cfg = PackageManagerConfig {
        timeout: Duration::from_secs(30),
    };
    let pm = PackageManager::new(&tmp, cfg).await.unwrap();
    assert_eq!(pm.root(), tmp.canonicalize().unwrap().as_path());
    assert_eq!(pm.config().timeout, Duration::from_secs(30));

    let agent = pm.agent().await.unwrap();
    assert_eq!(agent.name, "cordis");
    assert!(!agent.version.is_empty());

    let empty = pm.package_index().await.unwrap();
    assert!(empty.packages().is_empty());

    let mut state: InstallState = BTreeMap::new();
    state.insert(
        "plugins/demo".to_owned(),
        PackageState {
            name: "demo".to_owned(),
            version: Some("1.2.3".to_owned()),
            resolution: "demo@1.2.3".to_owned(),
            local: true,
            realpath: tmp.join("plugins/demo").to_string_lossy().into_owned(),
        },
    );
    pm.set_state(state).await;

    let idx = pm.package_index().await.unwrap();
    assert_eq!(idx.packages().len(), 1);
    assert_eq!(
        idx.get_by_name("demo").unwrap().version.as_deref(),
        Some("1.2.3")
    );

    pm.invalidate_cache().await;
    let cleared = pm.package_index().await.unwrap();
    assert!(cleared.packages().is_empty());

    pm.set_graph(InstallGraph::default()).await;
    assert!(pm.package_index().await.unwrap().packages().is_empty());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn package_manager_rejects_file_or_missing_root() {
    let tmp = std::env::temp_dir().join(format!(
        "cordis-pm-service-test-{}-{}",
        std::process::id(),
        "invalid"
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let file_path = tmp.join("not-a-dir.txt");
    std::fs::write(&file_path, "hello").unwrap();

    let file_err = PackageManager::new(&file_path, PackageManagerConfig::default())
        .await
        .err()
        .expect("file root must fail");
    assert!(matches!(file_err, PackageManagerError::InvalidRoot(_)));

    let missing_err =
        PackageManager::new(tmp.join("does-not-exist"), PackageManagerConfig::default())
            .await
            .err()
            .expect("missing root must fail");
    assert!(matches!(missing_err, PackageManagerError::Io(_)));

    let _ = std::fs::remove_dir_all(&tmp);
}

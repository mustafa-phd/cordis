use cordis_package_manager::readers::ReaderError;
use cordis_package_manager::readers::npm::*;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

#[tokio::test]
async fn reads_npm_hoisted_bundled_and_linked_packages() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("cordis-pm-npm-reader-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(dir.join("node_modules")).unwrap();
    std::fs::create_dir_all(dir.join("local-pkg")).unwrap();
    std::fs::write(
        dir.join("local-pkg/package.json"),
        r#"{"name":"real-local","version":"0.1.0"}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/.package-lock.json"),
        r#"{
          "packages": {
            "node_modules/alpha": {
              "version": "1.0.0",
              "integrity": "sha512-alpha"
            },
            "node_modules/alpha/node_modules/bundled": {
              "version": "0.5.0",
              "inBundle": true
            },
            "node_modules/linked": {
              "resolved": "local-pkg",
              "link": true
            }
          }
        }"#,
    )
    .unwrap();

    let state = read_npm_state(&dir).await.unwrap();
    assert_eq!(state["node_modules/alpha"].name, "alpha");
    assert_eq!(state["node_modules/alpha"].resolution, "sha512-alpha");
    assert!(!state["node_modules/alpha"].local);

    assert_eq!(
        state["node_modules/alpha/node_modules/bundled"].resolution,
        "bundled@0.5.0 sha512-alpha"
    );
    assert!(!state["node_modules/alpha/node_modules/bundled"].local);

    assert_eq!(state["node_modules/linked"].name, "real-local");
    assert_eq!(state["node_modules/linked"].resolution, "link:local-pkg");
    assert!(state["node_modules/linked"].local);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reads_npm_dependency_graph_including_nested_versions() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("cordis-pm-npm-graph-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(dir.join("node_modules")).unwrap();
    std::fs::write(
        dir.join("package.json"),
        r#"{"name":"demo","dependencies":{"alpha":"^1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/.package-lock.json"),
        r#"{
          "packages": {
            "node_modules/alpha": {
              "version": "1.0.0",
              "integrity": "sha512-alpha",
              "dependencies": {
                "beta": "^2.0.0"
              }
            },
            "node_modules/beta": {
              "version": "2.0.0",
              "integrity": "sha512-beta",
              "dependencies": {
                "leaf": "^1.0.0"
              }
            },
            "node_modules/beta/node_modules/leaf": {
              "version": "1.2.3",
              "integrity": "sha512-leaf"
            }
          }
        }"#,
    )
    .unwrap();

    let state = read_npm_state(&dir).await.unwrap();
    let graph = read_npm_graph(&dir).await.unwrap();
    assert_eq!(state, graph.state);

    let index = cordis_package_manager::state::PackageIndex::from_graph(graph);
    let why = index.why("leaf");
    assert_eq!(why.paths.len(), 1);
    assert!(why.paths[0].reaches_root);
    let names: Vec<&str> = why.paths[0].nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, vec!["leaf", "beta", "alpha"]);

    // State reader must not open or parse root package.json.
    std::fs::write(dir.join("package.json"), "{invalid root json").unwrap();
    let state_with_bad_root = read_npm_state(&dir).await.unwrap();
    assert_eq!(state_with_bad_root, state);
    assert!(matches!(
        read_npm_graph(&dir).await,
        Err(ReaderError::Json(_))
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_package_manager::readers::pnpm::*;

static SEQ: AtomicU64 = AtomicU64::new(0);

#[test]
fn matches_pnpm_hoist_patterns_without_regex() {
    // Positive patterns
    assert!(matches_hoist_patterns(&["*".into()], "eslint"));
    assert!(matches_hoist_patterns(
        &["*eslint*".into()],
        "@scope/eslint-plugin"
    ));
    assert!(!matches_hoist_patterns(&["*eslint*".into()], "lodash"));
    assert!(matches_hoist_patterns(
        &["foo".into(), "bar*".into()],
        "bar-baz"
    ));
    assert!(!matches_hoist_patterns(
        &["foo".into(), "bar*".into()],
        "qux"
    ));

    // Mixed positive and negative patterns (order-sensitive)
    assert!(!matches_hoist_patterns(
        &["*".into(), "!@types/*".into()],
        "@types/node"
    ));
    assert!(matches_hoist_patterns(
        &["*".into(), "!@types/*".into()],
        "react"
    ));
    // Re-inclusion after negation
    assert!(matches_hoist_patterns(
        &["*".into(), "!@types/*".into(), "@types/node".into()],
        "@types/node"
    ));
    assert!(!matches_hoist_patterns(
        &["*".into(), "!@types/*".into(), "@types/node".into()],
        "@types/react"
    ));
    // Leading negation before positive match is skipped when unmatched
    assert!(matches_hoist_patterns(
        &["!@types/*".into(), "*".into()],
        "@types/node"
    ));
    // Negation when no positive pattern matched stays false
    assert!(!matches_hoist_patterns(
        &["*eslint*".into(), "!lodash".into()],
        "lodash"
    ));

    // Negation-only patterns match everything except ignored
    assert!(matches_hoist_patterns(&["!foo".into()], "bar"));
    assert!(!matches_hoist_patterns(&["!foo".into()], "foo"));
    assert!(!matches_hoist_patterns(
        &["!foo".into(), "!bar*".into()],
        "bar-baz"
    ));
    assert!(matches_hoist_patterns(
        &["!foo".into(), "!bar*".into()],
        "qux"
    ));

    // Empty patterns match nothing
    assert!(!matches_hoist_patterns(&[], "bar"));
}

#[tokio::test]
async fn reads_pnpm_hoisted_and_isolated_states() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let hoisted_dir = std::env::temp_dir().join(format!(
        "cordis-pm-pnpm-hoisted-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(hoisted_dir.join("node_modules/.pnpm")).unwrap();
    std::fs::write(
        hoisted_dir.join("node_modules/.modules.yaml"),
        "hoistedLocations:\n  alpha@1.0.0:\n    - node_modules/alpha\n",
    )
    .unwrap();
    std::fs::write(
        hoisted_dir.join("node_modules/.pnpm/lock.yaml"),
        "packages:\n  alpha@1.0.0:\n    resolution:\n      integrity: sha512-a\n",
    )
    .unwrap();

    let hoisted = read_pnpm_hoisted_state(&hoisted_dir).await.unwrap();
    assert_eq!(hoisted["node_modules/alpha"].name, "alpha");
    assert_eq!(
        hoisted["node_modules/alpha"].version.as_deref(),
        Some("1.0.0")
    );
    assert!(!hoisted["node_modules/alpha"].local);
    let _ = std::fs::remove_dir_all(&hoisted_dir);

    let isolated_dir = std::env::temp_dir().join(format!(
        "cordis-pm-pnpm-isolated-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(isolated_dir.join("node_modules/.pnpm")).unwrap();
    std::fs::write(
        isolated_dir.join("node_modules/.modules.yaml"),
        "packageManager: pnpm@10.33.0\nvirtualStoreDirMaxLength: 120\n",
    )
    .unwrap();
    std::fs::write(
        isolated_dir.join("node_modules/.pnpm/lock.yaml"),
        "importers:\n  '.':\n    dependencies:\n      alpha:\n        version: 1.0.0\nsnapshots:\n  alpha@1.0.0: {}\n",
    )
    .unwrap();

    let isolated = read_pnpm_isolated_state(&isolated_dir).await.unwrap();
    assert_eq!(isolated["node_modules/alpha"].name, "alpha");
    assert_eq!(
        isolated["node_modules/alpha"].version.as_deref(),
        Some("1.0.0")
    );
    assert!(!isolated["node_modules/alpha"].local);
    assert!(isolated.contains_key("node_modules/.pnpm/alpha@1.0.0/node_modules/alpha"));
    let _ = std::fs::remove_dir_all(&isolated_dir);
}

#[tokio::test]
async fn reads_pnpm_hoisted_and_isolated_dependency_graphs() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);

    // 1. Hoisted graph
    let hoisted_dir = std::env::temp_dir().join(format!(
        "cordis-pm-pnpm-hoisted-graph-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(hoisted_dir.join("node_modules/.pnpm")).unwrap();
    std::fs::write(
        hoisted_dir.join("package.json"),
        r#"{"name":"demo","dependencies":{"alpha":"^1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        hoisted_dir.join("node_modules/.modules.yaml"),
        "hoistedLocations:\n  alpha@1.0.0:\n    - node_modules/alpha\n  beta@2.0.0:\n    - node_modules/beta\n",
    )
    .unwrap();
    std::fs::write(
        hoisted_dir.join("node_modules/.pnpm/lock.yaml"),
        "importers:\n  '.':\n    dependencies:\n      alpha:\n        version: 1.0.0\npackages:\n  alpha@1.0.0:\n    resolution:\n      integrity: sha512-a\n  beta@2.0.0:\n    resolution:\n      integrity: sha512-b\nsnapshots:\n  alpha@1.0.0:\n    dependencies:\n      beta: 2.0.0\n  beta@2.0.0: {}\n",
    )
    .unwrap();

    let hoisted_state = read_pnpm_hoisted_state(&hoisted_dir).await.unwrap();
    let hoisted_graph = read_pnpm_hoisted_graph(&hoisted_dir).await.unwrap();
    assert_eq!(hoisted_state, hoisted_graph.state);
    let hoisted_idx = cordis_package_manager::state::PackageIndex::from_graph(hoisted_graph);
    let hoisted_why = hoisted_idx.why("beta");
    assert_eq!(hoisted_why.paths.len(), 1);
    assert!(hoisted_why.paths[0].reaches_root);
    let hoisted_names: Vec<&str> = hoisted_why.paths[0]
        .nodes
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(hoisted_names, vec!["beta", "alpha"]);

    // State reader must not open or parse root package.json.
    std::fs::write(hoisted_dir.join("package.json"), "{invalid root json").unwrap();
    let hoisted_state_bad_root = read_pnpm_hoisted_state(&hoisted_dir).await.unwrap();
    assert_eq!(hoisted_state_bad_root, hoisted_state);
    assert!(matches!(
        read_pnpm_hoisted_graph(&hoisted_dir).await,
        Err(cordis_package_manager::readers::ReaderError::Json(_))
    ));
    let _ = std::fs::remove_dir_all(&hoisted_dir);

    // 2. Isolated graph
    let isolated_dir = std::env::temp_dir().join(format!(
        "cordis-pm-pnpm-isolated-graph-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(isolated_dir.join("node_modules/.pnpm")).unwrap();
    std::fs::write(
        isolated_dir.join("package.json"),
        r#"{"name":"demo","dependencies":{"alpha":"^1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        isolated_dir.join("node_modules/.modules.yaml"),
        "packageManager: pnpm@10.33.0\nvirtualStoreDirMaxLength: 120\n",
    )
    .unwrap();
    std::fs::write(
        isolated_dir.join("node_modules/.pnpm/lock.yaml"),
        "importers:\n  '.':\n    dependencies:\n      alpha:\n        version: 1.0.0\nsnapshots:\n  alpha@1.0.0:\n    dependencies:\n      beta: 2.0.0\n  beta@2.0.0: {}\n",
    )
    .unwrap();

    let isolated_state = read_pnpm_isolated_state(&isolated_dir).await.unwrap();
    let isolated_graph = read_pnpm_isolated_graph(&isolated_dir).await.unwrap();
    assert_eq!(isolated_state, isolated_graph.state);
    let isolated_idx = cordis_package_manager::state::PackageIndex::from_graph(isolated_graph);
    let isolated_why = isolated_idx.why("beta");
    assert_eq!(isolated_why.paths.len(), 1);
    assert!(isolated_why.paths[0].reaches_root);
    let isolated_names: Vec<&str> = isolated_why.paths[0]
        .nodes
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(isolated_names, vec!["beta", "alpha"]);

    // When importers lacks root '.', graph falls back to root package.json while state skips it.
    std::fs::write(
        isolated_dir.join("node_modules/.pnpm/lock.yaml"),
        "snapshots:\n  alpha@1.0.0:\n    dependencies:\n      beta: 2.0.0\n  beta@2.0.0: {}\n",
    )
    .unwrap();
    std::fs::write(isolated_dir.join("package.json"), "{invalid root json").unwrap();
    let isolated_state_no_importers = read_pnpm_isolated_state(&isolated_dir).await.unwrap();
    assert!(
        isolated_state_no_importers
            .contains_key("node_modules/.pnpm/alpha@1.0.0/node_modules/alpha")
    );
    assert!(matches!(
        read_pnpm_isolated_graph(&isolated_dir).await,
        Err(cordis_package_manager::readers::ReaderError::Json(_))
    ));
    let _ = std::fs::remove_dir_all(&isolated_dir);
}

async fn create_dir_symlink(original: &Path, link: &Path) {
    #[cfg(unix)]
    tokio::fs::symlink(original, link).await.unwrap();
    #[cfg(windows)]
    tokio::fs::symlink_dir(original, link).await.unwrap();
}

#[tokio::test]
async fn remaps_filtered_pnpm_root_dependencies_to_canonical_store_locations() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-pnpm-filtered-graph-{}-{seq}",
        std::process::id()
    ));

    let alpha_store = dir.join("node_modules/.pnpm/alpha@1.0.0/node_modules/alpha");
    let beta_store = dir.join("node_modules/.pnpm/beta@2.0.0/node_modules/beta");
    let local_pkg_dir = dir.join("packages/local-pkg");
    std::fs::create_dir_all(&alpha_store).unwrap();
    std::fs::create_dir_all(&beta_store).unwrap();
    std::fs::create_dir_all(&local_pkg_dir).unwrap();

    std::fs::write(
        dir.join("package.json"),
        r#"{"name":"demo","dependencies":{"alpha":"^1.0.0","alpha-alias":"npm:alpha@^1.0.0","gamma":"^1.0.0","local-pkg":"workspace:*"}}"#,
    )
    .unwrap();
    std::fs::write(
        alpha_store.join("package.json"),
        r#"{"name":"alpha","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        beta_store.join("package.json"),
        r#"{"name":"beta","version":"2.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        local_pkg_dir.join("package.json"),
        r#"{"name":"local-pkg","version":"0.1.0"}"#,
    )
    .unwrap();

    std::fs::write(
        dir.join("node_modules/.modules.yaml"),
        "packageManager: pnpm@10.33.0\nvirtualStoreDirMaxLength: 120\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/.pnpm-workspace-state-v1.json"),
        r#"{"filteredInstall":true}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/.pnpm/lock.yaml"),
        concat!(
            "importers:\n",
            "  '.':\n",
            "    dependencies:\n",
            "      alpha:\n",
            "        version: 1.0.0\n",
            "      alpha-alias:\n",
            "        version: alpha@1.0.0\n",
            "      gamma:\n",
            "        version: 1.0.0\n",
            "      local-pkg:\n",
            "        version: link:packages/local-pkg\n",
            "snapshots:\n",
            "  alpha@1.0.0:\n",
            "    dependencies:\n",
            "      beta: 2.0.0\n",
            "  beta@2.0.0: {}\n",
            "  gamma@1.0.0: {}\n",
        ),
    )
    .unwrap();

    // Create real symlinks for alpha, duplicate alias alpha-alias, and local-pkg;
    // intentionally omit node_modules/gamma to simulate a filtered-out root symlink.
    create_dir_symlink(
        Path::new(".pnpm/alpha@1.0.0/node_modules/alpha"),
        &dir.join("node_modules/alpha"),
    )
    .await;
    create_dir_symlink(
        Path::new(".pnpm/alpha@1.0.0/node_modules/alpha"),
        &dir.join("node_modules/alpha-alias"),
    )
    .await;
    create_dir_symlink(
        Path::new("../packages/local-pkg"),
        &dir.join("node_modules/local-pkg"),
    )
    .await;

    let graph = read_pnpm_isolated_graph(&dir).await.unwrap();

    // Canonical store location appears once (deduplicated across alpha and alpha-alias),
    // missing filtered-out symlink and link: workspace dep preserve fallback locations.
    assert_eq!(
        graph.root_dependencies,
        vec![
            "node_modules/.pnpm/alpha@1.0.0/node_modules/alpha",
            "node_modules/gamma",
            "node_modules/local-pkg",
        ]
    );
    assert!(!graph.state.contains_key("node_modules/gamma"));
    assert!(graph.state.contains_key("node_modules/local-pkg"));

    let idx = cordis_package_manager::state::PackageIndex::from_graph(graph);

    // Transitive dependency beta traces back to canonical root dependency alpha.
    let beta_why = idx.why("beta");
    assert_eq!(beta_why.paths.len(), 1);
    assert!(beta_why.paths[0].reaches_root);
    let beta_names: Vec<&str> = beta_why.paths[0]
        .nodes
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(beta_names, vec!["beta", "alpha"]);

    // Local link: workspace dependency remains a valid root dependency.
    let local_why = idx.why("local-pkg");
    assert_eq!(local_why.paths.len(), 1);
    assert!(local_why.paths[0].reaches_root);
    let local_names: Vec<&str> = local_why.paths[0]
        .nodes
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(local_names, vec!["local-pkg"]);

    // Filtered-out root symlink gamma is safely ignored (not marked as a root node).
    let gamma_why = idx.why("gamma");
    assert_eq!(gamma_why.paths.len(), 1);
    assert!(!gamma_why.paths[0].reaches_root);

    let _ = std::fs::remove_dir_all(&dir);
}

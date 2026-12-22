use std::collections::BTreeMap;

use cordis_package_manager::state::{
    DependencyTreeNode, DuplicatePackage, InstallGraph, InstallState, PackageIndex, PackageRef,
    PackageState, WhyChain,
};

fn pkg(
    name: &str,
    version: Option<&str>,
    resolution: &str,
    local: bool,
    realpath: &str,
) -> PackageState {
    PackageState {
        name: name.to_owned(),
        version: version.map(str::to_owned),
        resolution: resolution.to_owned(),
        local,
        realpath: realpath.to_owned(),
    }
}

fn postcard_roundtrip<T>(value: &T) -> T
where
    T: serde::Serialize + for<'de> serde::Deserialize<'de>,
{
    let bytes = postcard::to_allocvec(value).expect("postcard serialize must succeed");
    let (decoded, trailing) =
        postcard::take_from_bytes::<T>(&bytes).expect("postcard deserialize must succeed");
    assert!(
        trailing.is_empty(),
        "postcard roundtrip must consume all bytes"
    );
    decoded
}

#[test]
fn duplicates_precomputes_multi_version_crates_in_sorted_order() {
    let mut state: InstallState = BTreeMap::new();
    state.insert(
        "cargo/zeta@2.0.0".to_owned(),
        pkg(
            "zeta",
            Some("2.0.0"),
            "zeta@2.0.0",
            false,
            "cargo/zeta@2.0.0",
        ),
    );
    state.insert(
        "cargo/zeta@1.0.0".to_owned(),
        pkg(
            "zeta",
            Some("1.0.0"),
            "zeta@1.0.0",
            false,
            "cargo/zeta@1.0.0",
        ),
    );
    state.insert(
        "cargo/alpha@1.2.0".to_owned(),
        pkg(
            "alpha",
            Some("1.2.0"),
            "alpha@1.2.0",
            false,
            "cargo/alpha@1.2.0",
        ),
    );
    state.insert(
        "cargo/alpha@0.9.0".to_owned(),
        pkg(
            "alpha",
            Some("0.9.0"),
            "alpha@0.9.0",
            false,
            "cargo/alpha@0.9.0",
        ),
    );
    // Same version twice (e.g., different sources) must NOT count as multi-version duplicate.
    state.insert(
        "cargo/same@1.0.0@a".to_owned(),
        pkg(
            "same",
            Some("1.0.0"),
            "same@1.0.0 (a)",
            false,
            "cargo/same@1.0.0@a",
        ),
    );
    state.insert(
        "cargo/same@1.0.0@b".to_owned(),
        pkg(
            "same",
            Some("1.0.0"),
            "same@1.0.0 (b)",
            false,
            "cargo/same@1.0.0@b",
        ),
    );
    // Single version crate must NOT appear in duplicates.
    state.insert(
        "local/app@0.1.0".to_owned(),
        pkg("app", Some("0.1.0"), "app@0.1.0 (local)", true, "/ws/app"),
    );

    let index = PackageIndex::from_state(state);
    let dups = index.duplicates();
    assert_eq!(dups.len(), 2);

    assert_eq!(dups[0].name, "alpha");
    assert_eq!(dups[0].versions, vec!["0.9.0", "1.2.0"]);
    assert_eq!(dups[0].package_ids, index.indices_by_name("alpha"));

    assert_eq!(dups[1].name, "zeta");
    assert_eq!(dups[1].versions, vec!["1.0.0", "2.0.0"]);
    assert_eq!(dups[1].package_ids, index.indices_by_name("zeta"));

    // Postcard round-trip on DuplicatePackage list.
    let decoded: Vec<DuplicatePackage> = postcard_roundtrip(&dups.to_vec());
    assert_eq!(decoded, dups);
}

#[test]
fn tree_respects_max_depth_handles_diamonds_and_terminates_on_cycles() {
    let mut state: InstallState = BTreeMap::new();
    state.insert(
        "local/root".to_owned(),
        pkg("root", Some("0.1.0"), "root@0.1.0", true, "/ws/root"),
    );
    state.insert(
        "cargo/a".to_owned(),
        pkg("a", Some("1.0.0"), "a@1.0.0", false, "cargo/a"),
    );
    state.insert(
        "cargo/b".to_owned(),
        pkg("b", Some("1.0.0"), "b@1.0.0", false, "cargo/b"),
    );
    state.insert(
        "cargo/shared".to_owned(),
        pkg("shared", None, "shared", false, "cargo/shared"),
    );

    // Diamond + cycle: root -> a, root -> b, a -> shared, b -> shared, a -> b -> a
    let graph = InstallGraph {
        state,
        root_dependencies: vec!["local/root".to_owned()],
        edges: vec![
            ("local/root".to_owned(), "cargo/a".to_owned()),
            ("local/root".to_owned(), "cargo/b".to_owned()),
            ("cargo/a".to_owned(), "cargo/b".to_owned()),
            ("cargo/b".to_owned(), "cargo/a".to_owned()),
            ("cargo/a".to_owned(), "cargo/shared".to_owned()),
            ("cargo/b".to_owned(), "cargo/shared".to_owned()),
        ],
    };

    let index = PackageIndex::from_graph(graph);
    let root_id = index.indices_by_name("root")[0];
    let shared_id = index.indices_by_name("shared")[0];

    // Out-of-bounds root_id returns None.
    assert!(index.tree(index.packages().len(), 5).is_none());

    // max_depth = 0 truncates root (has deps) and does not truncate leaf.
    let root_d0 = index.tree(root_id, 0).unwrap();
    assert!(root_d0.truncated);
    assert!(!root_d0.cycle);
    assert!(root_d0.dependencies.is_empty());

    let leaf_d0 = index.tree(shared_id, 0).unwrap();
    assert!(!leaf_d0.truncated);
    assert!(!leaf_d0.cycle);
    assert!(leaf_d0.dependencies.is_empty());

    // max_depth = 1 expands immediate children and marks them truncated.
    let root_d1 = index.tree(root_id, 1).unwrap();
    assert!(!root_d1.truncated);
    assert_eq!(root_d1.dependencies.len(), 2);
    assert_eq!(root_d1.dependencies[0].name, "a");
    assert!(root_d1.dependencies[0].truncated);
    assert_eq!(root_d1.dependencies[1].name, "b");
    assert!(root_d1.dependencies[1].truncated);

    // Deep max_depth terminates safely on a <-> b cycle and expands shared on both branches.
    let full = index.tree(root_id, 16).unwrap();
    assert!(!full.cycle);
    let node_a = &full.dependencies[0];
    assert_eq!(node_a.name, "a");
    let node_a_b = node_a.dependencies.iter().find(|n| n.name == "b").unwrap();
    assert!(!node_a_b.cycle);
    let node_a_b_a = node_a_b
        .dependencies
        .iter()
        .find(|n| n.name == "a")
        .unwrap();
    assert!(
        node_a_b_a.cycle,
        "back-edge a -> b -> a must be marked cycle"
    );
    assert!(node_a_b_a.dependencies.is_empty());

    // Shared leaf under both a and b is NOT marked as a cycle.
    let shared_under_a = node_a
        .dependencies
        .iter()
        .find(|n| n.name == "shared")
        .unwrap();
    assert!(!shared_under_a.cycle);
    assert_eq!(shared_under_a.version, None);

    // Postcard round-trip including None version and nested cycle nodes.
    let decoded: DependencyTreeNode = postcard_roundtrip(&full);
    assert_eq!(decoded, full);
}

#[test]
fn why_traces_reverse_chains_to_roots_deterministically_and_handles_cycles() {
    let mut state: InstallState = BTreeMap::new();
    state.insert(
        "local/app-a".to_owned(),
        pkg("app-a", Some("0.1.0"), "app-a@0.1.0", true, "/ws/app-a"),
    );
    state.insert(
        "local/app-b".to_owned(),
        pkg("app-b", Some("0.1.0"), "app-b@0.1.0", true, "/ws/app-b"),
    );
    state.insert(
        "cargo/mid".to_owned(),
        pkg("mid", Some("1.0.0"), "mid@1.0.0", false, "cargo/mid"),
    );
    state.insert(
        "cargo/leaf@1.0.0".to_owned(),
        pkg(
            "leaf",
            Some("1.0.0"),
            "leaf@1.0.0",
            false,
            "cargo/leaf@1.0.0",
        ),
    );
    state.insert(
        "cargo/leaf@2.0.0".to_owned(),
        pkg(
            "leaf",
            Some("2.0.0"),
            "leaf@2.0.0",
            false,
            "cargo/leaf@2.0.0",
        ),
    );
    // Unreachable cyclic pair x <-> y.
    state.insert("cargo/x".to_owned(), pkg("x", None, "x", false, "cargo/x"));
    state.insert("cargo/y".to_owned(), pkg("y", None, "y", false, "cargo/y"));

    // app-a -> mid -> leaf@1.0.0; mid <-> leaf@1.0.0 (cycle); app-b -> leaf@1.0.0;
    // leaf@2.0.0 has no dependents; x <-> y is unreachable from roots.
    let graph = InstallGraph {
        state,
        root_dependencies: vec!["local/app-a".to_owned(), "local/app-b".to_owned()],
        edges: vec![
            ("local/app-a".to_owned(), "cargo/mid".to_owned()),
            ("cargo/mid".to_owned(), "cargo/leaf@1.0.0".to_owned()),
            ("cargo/leaf@1.0.0".to_owned(), "cargo/mid".to_owned()),
            ("local/app-b".to_owned(), "cargo/leaf@1.0.0".to_owned()),
            ("cargo/x".to_owned(), "cargo/y".to_owned()),
            ("cargo/y".to_owned(), "cargo/x".to_owned()),
        ],
    };

    let index = PackageIndex::from_graph(graph);
    let app_a_id = index.indices_by_name("app-a")[0];
    let app_b_id = index.indices_by_name("app-b")[0];
    let mid_id = index.indices_by_name("mid")[0];
    let leaf_v1_id = index.indices_by_name("leaf")[0];

    // why("leaf"): shortest path to app-b first (1 hop), then app-a (2 hops via mid);
    // leaf@2.0.0 has no path to any root so it produces no chain.
    let chains = index.why("leaf");
    assert_eq!(chains.len(), 2);

    assert_eq!(chains[0].target_id, leaf_v1_id);
    assert_eq!(chains[0].root_id, app_b_id);
    assert_eq!(
        chains[0].path,
        vec![
            PackageRef {
                package_id: leaf_v1_id,
                name: "leaf".to_owned(),
                version: Some("1.0.0".to_owned()),
            },
            PackageRef {
                package_id: app_b_id,
                name: "app-b".to_owned(),
                version: Some("0.1.0".to_owned()),
            },
        ]
    );

    assert_eq!(chains[1].target_id, leaf_v1_id);
    assert_eq!(chains[1].root_id, app_a_id);
    assert_eq!(
        chains[1].path,
        vec![
            PackageRef {
                package_id: leaf_v1_id,
                name: "leaf".to_owned(),
                version: Some("1.0.0".to_owned()),
            },
            PackageRef {
                package_id: mid_id,
                name: "mid".to_owned(),
                version: Some("1.0.0".to_owned()),
            },
            PackageRef {
                package_id: app_a_id,
                name: "app-a".to_owned(),
                version: Some("0.1.0".to_owned()),
            },
        ]
    );

    // Calling why on a root package returns a 1-element chain to itself.
    let root_chains = index.why("app-a");
    assert_eq!(root_chains.len(), 1);
    assert_eq!(root_chains[0].target_id, app_a_id);
    assert_eq!(root_chains[0].root_id, app_a_id);
    assert_eq!(root_chains[0].path.len(), 1);

    // Unreachable cycle terminates cleanly with empty result.
    assert!(index.why("x").is_empty());
    assert!(index.why("y").is_empty());
    assert!(index.why("nonexistent").is_empty());

    // Postcard round-trip on WhyChain list.
    let decoded: Vec<WhyChain> = postcard_roundtrip(&chains);
    assert_eq!(decoded, chains);
}

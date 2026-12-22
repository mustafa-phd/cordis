use cordis_package_manager::state::*;

fn pkg(name: &str, resolution: &str, realpath: &str, local: bool) -> PackageState {
    PackageState {
        name: name.into(),
        version: Some("1.0.0".into()),
        resolution: resolution.into(),
        local,
        realpath: realpath.into(),
    }
}

#[test]
fn splits_scoped_and_unscoped_specs() {
    assert_eq!(split_name("alpha@1.0.0"), ("alpha".into(), "1.0.0".into()));
    assert_eq!(
        split_name("@scope/alpha@1.0.0"),
        ("@scope/alpha".into(), "1.0.0".into())
    );
    assert_eq!(
        split_name("@scope/alpha"),
        ("@scope/alpha".into(), "".into())
    );
    assert_eq!(split_name("alpha"), ("alpha".into(), "".into()));
}

#[test]
fn extracts_name_of_location() {
    assert_eq!(name_of("node_modules/alpha"), "alpha");
    assert_eq!(name_of("node_modules/@scope/alpha"), "@scope/alpha");
    assert_eq!(name_of("node_modules/a/node_modules/@scope/b"), "@scope/b");
    assert_eq!(name_of("plain/path"), "plain/path");
}

#[test]
fn diffs_added_removed_updated_and_unchanged() {
    let before = vec![
        (
            "node_modules/unchanged".into(),
            pkg("unchanged", "sha-1", "/p/node_modules/unchanged", false),
        ),
        (
            "node_modules/removed".into(),
            pkg("removed", "sha-r", "/p/node_modules/removed", false),
        ),
        (
            "node_modules/moved".into(),
            pkg("moved", "sha-m", "/shared/moved", false),
        ),
        (
            "node_modules/local".into(),
            pkg("local", "link:/local", "/local", true),
        ),
    ];
    let after = vec![
        (
            "node_modules/unchanged".into(),
            pkg("unchanged", "sha-1", "/p/node_modules/unchanged", false),
        ),
        (
            "node_modules/added".into(),
            pkg("added", "sha-a", "/p/node_modules/added", false),
        ),
        (
            "node_modules/moved".into(),
            pkg("moved", "sha-m", "/p/node_modules/moved", false),
        ),
        (
            "node_modules/local".into(),
            pkg("local", "link:/local", "/local", true),
        ),
    ];

    let diff = diff_state(before, after);
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].name, "added");
    assert_eq!(diff.removed.len(), 1);
    assert_eq!(diff.removed[0].name, "removed");
    let updated_names: Vec<&str> = diff.updated.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(updated_names, vec!["local", "moved"]);
}

#[test]
fn preserves_lexicographical_order_and_last_value_for_duplicates() {
    let before = vec![
        (
            "node_modules/z-pkg".into(),
            pkg("z-pkg", "sha-z", "/p/node_modules/z-pkg", false),
        ),
        (
            "node_modules/@scope/a".into(),
            pkg("@scope/a", "sha-1", "/p/node_modules/@scope/a", false),
        ),
        (
            "node_modules/@scope/a".into(),
            pkg("@scope/a", "sha-2", "/p/node_modules/@scope/a", false),
        ),
        (
            "node_modules/parent/node_modules/bundled".into(),
            pkg(
                "bundled",
                "1.0.0 sha-p1",
                "/p/node_modules/parent/node_modules/bundled",
                false,
            ),
        ),
    ];
    let after = vec![
        (
            "node_modules/m-pkg".into(),
            pkg("m-pkg", "sha-m", "/p/node_modules/m-pkg", false),
        ),
        (
            "node_modules/@scope/a".into(),
            pkg("@scope/a", "sha-2", "/p/node_modules/@scope/a", false),
        ),
        (
            "node_modules/@scope/b".into(),
            pkg("@scope/b", "sha-b", "/p/node_modules/@scope/b", false),
        ),
        (
            "node_modules/parent/node_modules/bundled".into(),
            pkg(
                "bundled",
                "1.0.0 sha-p2",
                "/p/node_modules/parent/node_modules/bundled",
                false,
            ),
        ),
    ];

    let diff = diff_state(before, after);
    let added_locs: Vec<&str> = diff.added.iter().map(|c| c.location.as_str()).collect();
    assert_eq!(
        added_locs,
        vec!["node_modules/@scope/b", "node_modules/m-pkg"]
    );
    let removed_locs: Vec<&str> = diff.removed.iter().map(|c| c.location.as_str()).collect();
    assert_eq!(removed_locs, vec!["node_modules/z-pkg"]);
    // `@scope/a` last-wins value matches `after` so it must NOT be in `updated`.
    let updated_locs: Vec<&str> = diff.updated.iter().map(|c| c.location.as_str()).collect();
    assert_eq!(
        updated_locs,
        vec!["node_modules/parent/node_modules/bundled"]
    );
}

#[test]
fn handles_empty_states() {
    let empty = diff_state(Vec::new(), Vec::new());
    assert!(empty.added.is_empty());
    assert!(empty.removed.is_empty());
    assert!(empty.updated.is_empty());
}

#[test]
fn package_index_sorts_deterministically_and_picks_lowest_realpath_for_duplicates() {
    let mut state = InstallState::new();
    state.insert(
        "node_modules/zeta".into(),
        pkg("zeta", "sha-z", "/proj/node_modules/zeta", false),
    );
    state.insert(
        "node_modules/dup".into(),
        pkg("dup", "sha-2", "/proj/node_modules/b/dup", false),
    );
    state.insert(
        "node_modules/nested/node_modules/dup".into(),
        pkg("dup", "sha-1", "/proj/node_modules/a/dup", false),
    );
    state.insert(
        "node_modules/other/node_modules/dup".into(),
        pkg("dup", "sha-3", "/proj/node_modules/c/dup", false),
    );
    state.insert(
        "node_modules/@scope/alpha".into(),
        pkg(
            "@scope/alpha",
            "sha-a",
            "/proj/node_modules/@scope/alpha",
            false,
        ),
    );

    let index = PackageIndex::from_state(state);

    let ordered: Vec<(&str, &str)> = index
        .packages()
        .iter()
        .map(|p| (p.name.as_str(), p.realpath.as_str()))
        .collect();
    assert_eq!(
        ordered,
        vec![
            ("@scope/alpha", "/proj/node_modules/@scope/alpha"),
            ("dup", "/proj/node_modules/a/dup"),
            ("dup", "/proj/node_modules/b/dup"),
            ("dup", "/proj/node_modules/c/dup"),
            ("zeta", "/proj/node_modules/zeta"),
        ]
    );

    let dup = index.get_by_name("dup").expect("dup should be indexed");
    assert_eq!(dup.realpath, "/proj/node_modules/a/dup");
    assert_eq!(dup.resolution, "sha-1");

    let alpha = index
        .get_by_name("@scope/alpha")
        .expect("@scope/alpha should be indexed");
    assert_eq!(alpha.realpath, "/proj/node_modules/@scope/alpha");

    assert!(index.get_by_name("nonexistent").is_none());
}

fn pkg_ver(name: &str, version: &str, realpath: &str) -> PackageState {
    PackageState {
        name: name.into(),
        version: Some(version.into()),
        resolution: format!("{name}@{version}"),
        local: false,
        realpath: realpath.into(),
    }
}

#[test]
fn why_handles_direct_transitive_diamond_multi_version_cyclic_and_unknown() {
    let mut state = InstallState::new();
    state.insert(
        "node_modules/app-a".into(),
        pkg_ver("app-a", "1.0.0", "/proj/node_modules/app-a"),
    );
    state.insert(
        "node_modules/app-b".into(),
        pkg_ver("app-b", "1.0.0", "/proj/node_modules/app-b"),
    );
    state.insert(
        "node_modules/mid".into(),
        pkg_ver("mid", "2.0.0", "/proj/node_modules/mid"),
    );
    state.insert(
        "node_modules/leaf".into(),
        pkg_ver("leaf", "1.0.0", "/proj/node_modules/leaf"),
    );
    state.insert(
        "node_modules/app-b/node_modules/leaf".into(),
        pkg_ver(
            "leaf",
            "2.0.0",
            "/proj/node_modules/app-b/node_modules/leaf",
        ),
    );
    state.insert(
        "node_modules/cyc-a".into(),
        pkg_ver("cyc-a", "1.0.0", "/proj/node_modules/cyc-a"),
    );
    state.insert(
        "node_modules/cyc-b".into(),
        pkg_ver("cyc-b", "1.0.0", "/proj/node_modules/cyc-b"),
    );

    let graph = InstallGraph {
        state,
        root_dependencies: vec![
            "node_modules/app-a".into(),
            "node_modules/app-b".into(),
            "node_modules/cyc-a".into(),
        ],
        edges: vec![
            ("node_modules/app-a".into(), "node_modules/mid".into()),
            ("node_modules/app-b".into(), "node_modules/mid".into()),
            ("node_modules/mid".into(), "node_modules/leaf".into()),
            (
                "node_modules/app-b".into(),
                "node_modules/app-b/node_modules/leaf".into(),
            ),
            ("node_modules/cyc-a".into(), "node_modules/cyc-b".into()),
            ("node_modules/cyc-b".into(), "node_modules/cyc-a".into()),
        ],
    };

    let index = PackageIndex::from_graph(graph);

    // Unknown package returns empty report
    let unknown = index.why("missing");
    assert_eq!(unknown.target, "missing");
    assert!(unknown.paths.is_empty());

    // Direct dependency
    let direct = index.why("app-a");
    assert_eq!(direct.paths.len(), 1);
    assert!(direct.paths[0].reaches_root);
    let names: Vec<&str> = direct.paths[0]
        .nodes
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(names, vec!["app-a"]);

    // Transitive + multi-version + diamond
    let leaf = index.why("leaf");
    let chains: Vec<_> = leaf
        .paths
        .iter()
        .map(|p| {
            (
                p.nodes
                    .iter()
                    .map(|n| (n.name.as_str(), n.version.as_deref()))
                    .collect::<Vec<_>>(),
                p.reaches_root,
            )
        })
        .collect();
    assert_eq!(
        chains,
        vec![
            (
                vec![("leaf", Some("2.0.0")), ("app-b", Some("1.0.0"))],
                true
            ),
            (
                vec![
                    ("leaf", Some("1.0.0")),
                    ("mid", Some("2.0.0")),
                    ("app-a", Some("1.0.0")),
                ],
                true
            ),
            (
                vec![
                    ("leaf", Some("1.0.0")),
                    ("mid", Some("2.0.0")),
                    ("app-b", Some("1.0.0")),
                ],
                true
            ),
        ]
    );

    // Cyclic dependency terminates cleanly and reaches root
    let cyc = index.why("cyc-b");
    assert_eq!(cyc.paths.len(), 1);
    assert!(cyc.paths[0].reaches_root);
    let cyc_names: Vec<&str> = cyc.paths[0].nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(cyc_names, vec!["cyc-b", "cyc-a"]);

    // O(1) get_by_name still resolves lowest realpath for multi-version package
    let first_leaf = index.get_by_name("leaf").unwrap();
    assert_eq!(first_leaf.version.as_deref(), Some("2.0.0"));
    assert_eq!(index.indices_by_name("leaf").len(), 2);
}

#[test]
fn why_terminates_on_detached_cycle_without_root() {
    let mut state = InstallState::new();
    state.insert(
        "node_modules/x".into(),
        pkg_ver("x", "1.0.0", "/proj/node_modules/x"),
    );
    state.insert(
        "node_modules/y".into(),
        pkg_ver("y", "1.0.0", "/proj/node_modules/y"),
    );
    let index = PackageIndex::from_graph(InstallGraph {
        state,
        root_dependencies: Vec::new(),
        edges: vec![
            ("node_modules/x".into(), "node_modules/y".into()),
            ("node_modules/y".into(), "node_modules/x".into()),
        ],
    });

    let report = index.why("x");
    assert_eq!(report.paths.len(), 1);
    assert!(!report.paths[0].reaches_root);
    let names: Vec<&str> = report.paths[0]
        .nodes
        .iter()
        .map(|n| n.name.as_str())
        .collect();
    assert_eq!(names, vec!["x", "y"]);
}

#[test]
fn diff_state_with_root_handles_empty_maps() {
    let root = std::path::Path::new("/proj");
    let empty = InstallState::new();
    let diff = diff_state_with_root(root, &empty, &empty);
    assert!(diff.added.is_empty());
    assert!(diff.removed.is_empty());
    assert!(diff.updated.is_empty());
}

#[test]
fn diff_state_with_root_merges_directly_and_resolves_paths() {
    let root = std::path::Path::new("/proj");
    let mut before = InstallState::new();
    before.insert(
        "node_modules/unchanged".into(),
        pkg("unchanged", "sha-1", "/proj/node_modules/unchanged", false),
    );
    before.insert(
        "node_modules/removed-z".into(),
        pkg("removed-z", "sha-r", "/proj/node_modules/removed-z", false),
    );
    before.insert(
        "node_modules/@scope/removed-a".into(),
        pkg(
            "@scope/removed-a",
            "sha-ra",
            "/proj/node_modules/@scope/removed-a",
            false,
        ),
    );
    before.insert(
        "node_modules/res-changed".into(),
        pkg(
            "res-changed",
            "sha-old",
            "/proj/node_modules/res-changed",
            false,
        ),
    );
    before.insert(
        "node_modules/path-changed".into(),
        pkg("path-changed", "sha-p", "/store/old", false),
    );
    before.insert(
        "node_modules/local-pkg".into(),
        pkg("local-pkg", "link:/local", "/local", true),
    );

    let mut after = InstallState::new();
    after.insert(
        "node_modules/unchanged".into(),
        pkg("unchanged", "sha-1", "/proj/node_modules/unchanged", false),
    );
    after.insert(
        "node_modules/@scope/added-a".into(),
        pkg(
            "@scope/added-a",
            "sha-aa",
            "/proj/node_modules/@scope/added-a",
            false,
        ),
    );
    after.insert(
        "node_modules/parent/node_modules/added-nested".into(),
        pkg(
            "added-nested",
            "sha-an",
            "/proj/node_modules/parent/node_modules/added-nested",
            false,
        ),
    );
    after.insert(
        "node_modules/res-changed".into(),
        pkg(
            "res-changed",
            "sha-new",
            "/proj/node_modules/res-changed",
            false,
        ),
    );
    after.insert(
        "node_modules/path-changed".into(),
        pkg("path-changed", "sha-p", "/store/new", false),
    );
    after.insert(
        "node_modules/local-pkg".into(),
        pkg("local-pkg", "link:/local", "/local", true),
    );

    let diff = diff_state_with_root(root, &before, &after);

    let added: Vec<(&str, std::path::PathBuf)> = diff
        .added
        .iter()
        .map(|c| (c.name.as_str(), c.path.clone()))
        .collect();
    assert_eq!(
        added,
        vec![
            ("@scope/added-a", root.join("node_modules/@scope/added-a")),
            (
                "added-nested",
                root.join("node_modules/parent/node_modules/added-nested")
            ),
        ]
    );
    assert!(
        diff.added
            .iter()
            .all(|c| c.before.is_none() && c.after.is_some())
    );

    let removed: Vec<(&str, std::path::PathBuf)> = diff
        .removed
        .iter()
        .map(|c| (c.name.as_str(), c.path.clone()))
        .collect();
    assert_eq!(
        removed,
        vec![
            (
                "@scope/removed-a",
                root.join("node_modules/@scope/removed-a")
            ),
            ("removed-z", root.join("node_modules/removed-z")),
        ]
    );
    assert!(
        diff.removed
            .iter()
            .all(|c| c.before.is_some() && c.after.is_none())
    );

    let updated: Vec<(&str, std::path::PathBuf)> = diff
        .updated
        .iter()
        .map(|c| (c.name.as_str(), c.path.clone()))
        .collect();
    assert_eq!(
        updated,
        vec![
            ("local-pkg", root.join("node_modules/local-pkg")),
            ("path-changed", root.join("node_modules/path-changed")),
            ("res-changed", root.join("node_modules/res-changed")),
        ]
    );
    assert!(
        diff.updated
            .iter()
            .all(|c| c.before.is_some() && c.after.is_some())
    );
}

#[test]
fn tree_handles_depth_limits_diamonds_cycles_and_unknown_root() {
    use cordis_package_manager::wire::TreeOptions;

    let mut state = InstallState::new();
    state.insert(
        "node_modules/root-a".into(),
        pkg_ver("root-a", "1.0.0", "/proj/node_modules/root-a"),
    );
    state.insert(
        "node_modules/root-b".into(),
        pkg_ver("root-b", "1.0.0", "/proj/node_modules/root-b"),
    );
    state.insert(
        "node_modules/shared".into(),
        pkg_ver("shared", "2.0.0", "/proj/node_modules/shared"),
    );
    state.insert(
        "node_modules/leaf".into(),
        pkg_ver("leaf", "3.0.0", "/proj/node_modules/leaf"),
    );
    state.insert(
        "node_modules/cyc-a".into(),
        pkg_ver("cyc-a", "1.0.0", "/proj/node_modules/cyc-a"),
    );
    state.insert(
        "node_modules/cyc-b".into(),
        pkg_ver("cyc-b", "1.0.0", "/proj/node_modules/cyc-b"),
    );

    let graph = InstallGraph {
        state,
        root_dependencies: vec![
            "node_modules/root-a".into(),
            "node_modules/root-b".into(),
            "node_modules/cyc-a".into(),
        ],
        edges: vec![
            // Diamond: root-a -> shared -> leaf, root-b -> shared -> leaf
            ("node_modules/root-a".into(), "node_modules/shared".into()),
            ("node_modules/root-b".into(), "node_modules/shared".into()),
            ("node_modules/shared".into(), "node_modules/leaf".into()),
            // Cycle: cyc-a -> cyc-b -> cyc-a
            ("node_modules/cyc-a".into(), "node_modules/cyc-b".into()),
            ("node_modules/cyc-b".into(), "node_modules/cyc-a".into()),
        ],
    };

    let index = PackageIndex::from_graph(graph);

    // 1. max_depth: Some(0) returns roots with empty children
    let depth0 = index.tree(&TreeOptions {
        max_depth: Some(0),
        root_package: None,
    });
    assert_eq!(depth0.roots.len(), 3);
    assert!(depth0.roots.iter().all(|n| n.children.is_empty()));

    // 2. max_depth: Some(1) expands direct children only
    let depth1 = index.tree(&TreeOptions {
        max_depth: Some(1),
        root_package: None,
    });
    let root_a_d1 = depth1.roots.iter().find(|n| n.name == "root-a").unwrap();
    assert_eq!(root_a_d1.children.len(), 1);
    assert_eq!(root_a_d1.children[0].name, "shared");
    assert!(root_a_d1.children[0].children.is_empty());

    // 3. Full traversal: diamond deduplication and cycle termination
    let full = index.tree(&TreeOptions::default());
    let cyc_a = full.roots.iter().find(|n| n.name == "cyc-a").unwrap();
    assert!(!cyc_a.cycle);
    assert_eq!(cyc_a.children.len(), 1);
    let cyc_b = &cyc_a.children[0];
    assert_eq!(cyc_b.name, "cyc-b");
    assert_eq!(cyc_b.children.len(), 1);
    assert_eq!(cyc_b.children[0].name, "cyc-a");
    assert!(cyc_b.children[0].cycle);
    assert!(cyc_b.children[0].children.is_empty());

    let root_a = full.roots.iter().find(|n| n.name == "root-a").unwrap();
    let root_b = full.roots.iter().find(|n| n.name == "root-b").unwrap();
    // root-a visits shared first -> expanded with leaf child
    assert_eq!(root_a.children[0].name, "shared");
    assert!(!root_a.children[0].deduped);
    assert_eq!(root_a.children[0].children.len(), 1);
    assert_eq!(root_a.children[0].children[0].name, "leaf");
    // root-b visits shared second -> deduped: true with empty children
    assert_eq!(root_b.children[0].name, "shared");
    assert!(root_b.children[0].deduped);
    assert!(root_b.children[0].children.is_empty());

    // 4. root_package filtering and unknown root
    let sub = index.tree(&TreeOptions {
        max_depth: None,
        root_package: Some("shared".into()),
    });
    assert_eq!(sub.roots.len(), 1);
    assert_eq!(sub.roots[0].name, "shared");
    assert_eq!(sub.roots[0].children.len(), 1);
    assert_eq!(sub.roots[0].children[0].name, "leaf");

    let missing = index.tree(&TreeOptions {
        max_depth: None,
        root_package: Some("does-not-exist".into()),
    });
    assert!(missing.roots.is_empty());
}

#[test]
fn duplicates_reports_multi_version_packages_and_ignores_isolated_symlink_aliases() {
    let mut state = InstallState::new();
    // Isolated symlink aliases pointing to the SAME realpath -> NOT a duplicate
    state.insert(
        "node_modules/same".into(),
        pkg_ver(
            "same",
            "1.0.0",
            "/proj/node_modules/.pnpm/same@1.0.0/node_modules/same",
        ),
    );
    state.insert(
        "node_modules/.pnpm/app@1.0.0/node_modules/same".into(),
        pkg_ver(
            "same",
            "1.0.0",
            "/proj/node_modules/.pnpm/same@1.0.0/node_modules/same",
        ),
    );
    // Two distinct versions of `zlib`
    state.insert(
        "node_modules/zlib".into(),
        pkg_ver("zlib", "2.0.0", "/proj/node_modules/zlib"),
    );
    state.insert(
        "node_modules/a/node_modules/zlib".into(),
        pkg_ver("zlib", "1.0.0", "/proj/node_modules/a/node_modules/zlib"),
    );
    // Two distinct versions of `alpha` (should sort before `zlib`)
    state.insert(
        "node_modules/alpha".into(),
        pkg_ver("alpha", "1.0.0", "/proj/node_modules/alpha"),
    );
    state.insert(
        "node_modules/b/node_modules/alpha".into(),
        pkg_ver("alpha", "2.0.0", "/proj/node_modules/b/node_modules/alpha"),
    );

    let index = PackageIndex::from_graph(InstallGraph {
        state,
        root_dependencies: vec!["node_modules/same".into(), "node_modules/zlib".into()],
        edges: Vec::new(),
    });

    let report = index.duplicates();
    let names: Vec<&str> = report.duplicates.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, vec!["alpha", "zlib"]);

    let zlib = &report.duplicates[1];
    assert_eq!(zlib.instances.len(), 2);
    assert!(
        zlib.instances
            .iter()
            .any(|i| i.version.as_deref() == Some("2.0.0") && i.is_root)
    );
    assert!(
        zlib.instances
            .iter()
            .any(|i| i.version.as_deref() == Some("1.0.0") && !i.is_root)
    );
}

#[test]
fn tree_reexpands_shallower_shared_dependency_under_max_depth() {
    use cordis_package_manager::wire::TreeOptions;

    let mut state = InstallState::new();
    for name in ["a", "x", "y", "z"] {
        state.insert(
            format!("node_modules/{name}"),
            pkg_ver(name, "1.0.0", &format!("/proj/node_modules/{name}")),
        );
    }

    // Diamond with unequal depths: root `a` reaches `x` at depth 1 (`a -> x -> y -> z`),
    // then root `x` is visited at depth 0.
    let index = PackageIndex::from_graph(InstallGraph {
        state,
        root_dependencies: vec!["node_modules/a".into(), "node_modules/x".into()],
        edges: vec![
            ("node_modules/a".into(), "node_modules/x".into()),
            ("node_modules/x".into(), "node_modules/y".into()),
            ("node_modules/y".into(), "node_modules/z".into()),
        ],
    });

    // Under max_depth = Some(2):
    // - `a` (0) -> `x` (1) -> `y` (2, truncated)
    // - `x` (0) must NOT be deduped; it expands `y` (1) -> `z` (2, truncated)
    let bounded = index.tree(&TreeOptions {
        max_depth: Some(2),
        root_package: None,
    });
    assert_eq!(bounded.roots.len(), 2);

    let root_a = &bounded.roots[0];
    assert_eq!(root_a.name, "a");
    assert!(!root_a.deduped);
    assert_eq!(root_a.children.len(), 1);
    let x_under_a = &root_a.children[0];
    assert_eq!(x_under_a.name, "x");
    assert!(!x_under_a.deduped);
    assert_eq!(x_under_a.children.len(), 1);
    assert_eq!(x_under_a.children[0].name, "y");
    assert!(!x_under_a.children[0].deduped);
    assert!(x_under_a.children[0].children.is_empty());

    let root_x = &bounded.roots[1];
    assert_eq!(root_x.name, "x");
    assert!(!root_x.deduped);
    assert_eq!(root_x.children.len(), 1);
    let y_under_x = &root_x.children[0];
    assert_eq!(y_under_x.name, "y");
    assert!(!y_under_x.deduped);
    assert_eq!(y_under_x.children.len(), 1);
    assert_eq!(y_under_x.children[0].name, "z");
    assert!(!y_under_x.children[0].deduped);
    assert!(y_under_x.children[0].children.is_empty());

    // Under max_depth = None:
    // - `a` expands full chain `x -> y -> z`
    // - root `x` is deduplicated (`deduped: true`, empty children) in O(V + E)
    let unbounded = index.tree(&TreeOptions::default());
    assert_eq!(unbounded.roots.len(), 2);
    assert_eq!(
        unbounded.roots[0].children[0].children[0].children[0].name,
        "z"
    );
    let unbounded_x = &unbounded.roots[1];
    assert_eq!(unbounded_x.name, "x");
    assert!(unbounded_x.deduped);
    assert!(unbounded_x.children.is_empty());

    // Under max_depth = Some(0):
    // - both roots are returned as non-deduped leaves without recording expansion
    let depth0 = index.tree(&TreeOptions {
        max_depth: Some(0),
        root_package: None,
    });
    assert_eq!(depth0.roots.len(), 2);
    assert!(
        depth0
            .roots
            .iter()
            .all(|n| !n.deduped && !n.cycle && n.children.is_empty())
    );
}

#[test]
fn tree_preserves_cycle_detection_with_min_expanded_depth() {
    use cordis_package_manager::wire::TreeOptions;

    let mut state = InstallState::new();
    for name in ["a", "cyc-a", "cyc-b"] {
        state.insert(
            format!("node_modules/{name}"),
            pkg_ver(name, "1.0.0", &format!("/proj/node_modules/{name}")),
        );
    }

    // `a` reaches `cyc-a` at depth 1 before `cyc-a` is visited at depth 0.
    let index = PackageIndex::from_graph(InstallGraph {
        state,
        root_dependencies: vec!["node_modules/a".into(), "node_modules/cyc-a".into()],
        edges: vec![
            ("node_modules/a".into(), "node_modules/cyc-a".into()),
            ("node_modules/cyc-a".into(), "node_modules/cyc-b".into()),
            ("node_modules/cyc-b".into(), "node_modules/cyc-a".into()),
        ],
    });

    // Under max_depth = Some(2):
    // - `a` (0) -> `cyc-a` (1) -> `cyc-b` (2, truncated)
    // - `cyc-a` (0) re-expands `cyc-b` (1) -> `cyc-a` (2, cycle: true before depth truncation)
    let bounded = index.tree(&TreeOptions {
        max_depth: Some(2),
        root_package: None,
    });
    assert_eq!(bounded.roots.len(), 2);

    let cyc_a_under_a = &bounded.roots[0].children[0];
    assert_eq!(cyc_a_under_a.name, "cyc-a");
    assert!(!cyc_a_under_a.cycle);
    assert_eq!(cyc_a_under_a.children.len(), 1);
    assert_eq!(cyc_a_under_a.children[0].name, "cyc-b");
    assert!(cyc_a_under_a.children[0].children.is_empty());

    let root_cyc_a = &bounded.roots[1];
    assert_eq!(root_cyc_a.name, "cyc-a");
    assert!(!root_cyc_a.deduped);
    assert!(!root_cyc_a.cycle);
    assert_eq!(root_cyc_a.children.len(), 1);
    let cyc_b = &root_cyc_a.children[0];
    assert_eq!(cyc_b.name, "cyc-b");
    assert_eq!(cyc_b.children.len(), 1);
    assert_eq!(cyc_b.children[0].name, "cyc-a");
    assert!(cyc_b.children[0].cycle);
    assert!(cyc_b.children[0].children.is_empty());

    // Under max_depth = None:
    // - `a` expands `cyc-a -> cyc-b -> cyc-a (cycle: true)`
    // - root `cyc-a` is deduplicated
    let unbounded = index.tree(&TreeOptions::default());
    assert!(unbounded.roots[0].children[0].children[0].children[0].cycle);
    assert!(unbounded.roots[1].deduped);
    assert!(unbounded.roots[1].children.is_empty());
}

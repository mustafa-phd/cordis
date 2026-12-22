use std::collections::BTreeMap;
use std::path::Path;

use cordis_package_manager::state::{
    InstallGraph, InstallState, PackageIndex, PackageState, diff_state, diff_state_with_root,
};

fn pkg(name: &str, version: &str, resolution: &str, local: bool, realpath: &str) -> PackageState {
    PackageState {
        name: name.to_owned(),
        version: Some(version.to_owned()),
        resolution: resolution.to_owned(),
        local,
        realpath: realpath.to_owned(),
    }
}

#[test]
fn diff_state_detects_added_removed_updated_and_local() {
    let before = vec![
        (
            "packages/a".to_owned(),
            pkg("a", "1.0.0", "a@1.0.0", false, "/ws/packages/a"),
        ),
        (
            "packages/b".to_owned(),
            pkg("b", "1.0.0", "b@1.0.0", false, "/ws/packages/b"),
        ),
        (
            "packages/c".to_owned(),
            pkg("c", "1.0.0", "c@1.0.0", false, "/ws/packages/c"),
        ),
        (
            "packages/local".to_owned(),
            pkg("local", "0.1.0", "link:/ws/local", true, "/ws/local"),
        ),
    ];
    let after = vec![
        (
            "packages/a".to_owned(),
            pkg("a", "1.0.0", "a@1.0.0", false, "/ws/packages/a"),
        ),
        (
            "packages/b".to_owned(),
            pkg("b", "2.0.0", "b@2.0.0", false, "/ws/packages/b"),
        ),
        (
            "packages/d".to_owned(),
            pkg("d", "1.0.0", "d@1.0.0", false, "/ws/packages/d"),
        ),
        (
            "packages/local".to_owned(),
            pkg("local", "0.1.0", "link:/ws/local", true, "/ws/local"),
        ),
    ];

    let diff = diff_state(before, after);
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].name, "d");
    assert_eq!(diff.added[0].location, "packages/d");

    assert_eq!(diff.removed.len(), 1);
    assert_eq!(diff.removed[0].name, "c");
    assert_eq!(diff.removed[0].location, "packages/c");

    assert_eq!(diff.updated.len(), 2);
    assert_eq!(diff.updated[0].name, "b");
    assert_eq!(diff.updated[1].name, "local");
}

#[test]
fn diff_state_deduplicates_keys_keeping_last_value() {
    let before = vec![
        (
            "packages/a".to_owned(),
            pkg("a", "1.0.0", "a@1.0.0", false, "/ws/a1"),
        ),
        (
            "packages/a".to_owned(),
            pkg("a", "2.0.0", "a@2.0.0", false, "/ws/a2"),
        ),
    ];
    let after = vec![(
        "packages/a".to_owned(),
        pkg("a", "2.0.0", "a@2.0.0", false, "/ws/a2"),
    )];

    let diff = diff_state(before, after);
    assert!(diff.added.is_empty());
    assert!(diff.removed.is_empty());
    assert!(diff.updated.is_empty());
}

#[test]
fn diff_state_with_root_joins_absolute_paths() {
    let mut before: InstallState = BTreeMap::new();
    before.insert(
        "plugins/old".to_owned(),
        pkg("old", "1.0.0", "old@1.0.0", false, "/ws/plugins/old"),
    );

    let mut after: InstallState = BTreeMap::new();
    after.insert(
        "plugins/new".to_owned(),
        pkg("new", "1.0.0", "new@1.0.0", false, "/ws/plugins/new"),
    );

    let diff = diff_state_with_root(Path::new("/workspace"), &before, &after);
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].name, "new");
    assert_eq!(diff.added[0].path, Path::new("/workspace/plugins/new"));
    assert_eq!(diff.removed.len(), 1);
    assert_eq!(diff.removed[0].name, "old");
    assert_eq!(diff.removed[0].path, Path::new("/workspace/plugins/old"));
}

#[test]
fn package_index_supports_o1_lookup_and_adjacency() {
    let mut state: InstallState = BTreeMap::new();
    state.insert(
        "plugins/app".to_owned(),
        pkg("app", "1.0.0", "app@1.0.0", true, "/ws/plugins/app"),
    );
    state.insert(
        "plugins/core".to_owned(),
        pkg("core", "0.2.0", "core@0.2.0", false, "/ws/plugins/core"),
    );
    state.insert(
        "plugins/core-alt".to_owned(),
        pkg("core", "0.1.0", "core@0.1.0", false, "/ws/plugins/core-alt"),
    );

    let graph = InstallGraph {
        state,
        root_dependencies: vec!["plugins/app".to_owned()],
        edges: vec![("plugins/app".to_owned(), "plugins/core".to_owned())],
    };

    let index = PackageIndex::from_graph(graph);
    assert_eq!(index.packages().len(), 3);
    assert_eq!(
        index.get_by_name("app").unwrap().version.as_deref(),
        Some("1.0.0")
    );
    assert_eq!(
        index.get_by_name("core").unwrap().realpath,
        "/ws/plugins/core"
    );
    assert_eq!(index.indices_by_name("core").len(), 2);
    assert!(index.get_by_name("missing").is_none());

    let app_id = index.indices_by_name("app")[0];
    let core_id = index.indices_by_name("core")[0];
    assert_eq!(index.root_dependencies(), &[app_id]);
    assert_eq!(index.dependencies_of(app_id), &[core_id]);
    assert_eq!(index.dependents_of(core_id), &[app_id]);
}

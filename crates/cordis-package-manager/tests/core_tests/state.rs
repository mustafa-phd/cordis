use std::collections::BTreeMap;

use cordis_package_manager::state::{InstallGraph, InstallState, PackageIndex, PackageState};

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
fn package_index_supports_o1_lookup_adjacency_and_postcard_roundtrip() {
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
        root_dependencies: vec!["plugins/app".to_owned(), "plugins/app".to_owned()],
        edges: vec![
            ("plugins/app".to_owned(), "plugins/core".to_owned()),
            ("plugins/app".to_owned(), "plugins/app".to_owned()),
            ("plugins/app".to_owned(), "plugins/missing".to_owned()),
        ],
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
    assert!(index.dependencies_of(999).is_empty());

    let mut bytes = index.to_bytes().expect("postcard serialize");
    assert_eq!(
        PackageIndex::from_bytes(&bytes).expect("postcard deserialize"),
        index
    );
    bytes.push(0xff);
    assert!(PackageIndex::from_bytes(&bytes).is_err());
}

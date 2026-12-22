use cordis_package_manager::readers::*;
use cordis_package_manager::state::{InstallState, PackageState};

fn dummy_pkg(name: &str) -> PackageState {
    PackageState {
        name: name.to_string(),
        version: Some("1.0.0".to_string()),
        resolution: format!("{name}@1.0.0"),
        local: false,
        realpath: format!("/tmp/{name}"),
    }
}

#[test]
fn resolve_hoisted_dep_probes_nested_ancestor_and_root_locations() {
    let mut state = InstallState::new();
    for loc in [
        "node_modules/a",
        "node_modules/a/node_modules/b",
        "node_modules/a/node_modules/b/node_modules/direct",
        "node_modules/a/node_modules/mid",
        "node_modules/mid",
        "node_modules/root-only",
        "node_modules/@scope/pkg",
    ] {
        state.insert(loc.to_string(), dummy_pkg(loc));
    }

    let deep = "node_modules/a/node_modules/b";
    assert_eq!(
        resolve_hoisted_dep(deep, "direct", &state).as_deref(),
        Some("node_modules/a/node_modules/b/node_modules/direct")
    );
    // Closer ancestor shadows root package.
    assert_eq!(
        resolve_hoisted_dep(deep, "mid", &state).as_deref(),
        Some("node_modules/a/node_modules/mid")
    );
    // Falls back all the way to root node_modules.
    assert_eq!(
        resolve_hoisted_dep(deep, "root-only", &state).as_deref(),
        Some("node_modules/root-only")
    );
    // Scoped package resolution.
    assert_eq!(
        resolve_hoisted_dep(deep, "@scope/pkg", &state).as_deref(),
        Some("node_modules/@scope/pkg")
    );
    // Empty parent resolves directly under root node_modules.
    assert_eq!(
        resolve_hoisted_dep("", "root-only", &state).as_deref(),
        Some("node_modules/root-only")
    );
    // Missing dependency returns None.
    assert_eq!(resolve_hoisted_dep(deep, "missing", &state), None);
}

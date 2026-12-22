use cordis_package_manager::readers::ReaderError;
use cordis_package_manager::readers::yarn_classic::*;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

#[tokio::test]
async fn reads_yarn_classic_integrity_and_bundled_packages() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-classic-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(dir.join("node_modules/alpha/node_modules/bundled")).unwrap();
    std::fs::write(
        dir.join("node_modules/.yarn-integrity"),
        r#"{
          "modulesFolders": ["node_modules"],
          "lockfileEntries": {
            "alpha@^1.0.0": "https://registry.example/alpha-1.0.0.tgz#sha1-a"
          }
        }"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("yarn.lock"),
        "# yarn lockfile v1\n\nalpha@^1.0.0:\n  version \"1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/alpha/package.json"),
        r#"{"name":"alpha","version":"1.0.0","bundledDependencies":["bundled"]}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/alpha/node_modules/bundled/package.json"),
        r#"{"name":"bundled","version":"0.2.0"}"#,
    )
    .unwrap();

    let state = read_yarn_classic_state(&dir).await.unwrap();
    assert_eq!(state["node_modules/alpha"].name, "alpha");
    assert_eq!(
        state["node_modules/alpha"].resolution,
        "1.0.0 https://registry.example/alpha-1.0.0.tgz#sha1-a"
    );
    assert_eq!(
        state["node_modules/alpha/node_modules/bundled"].resolution,
        "bundled@0.2.0 1.0.0 https://registry.example/alpha-1.0.0.tgz#sha1-a"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn propagates_invalid_manifest_json_and_unreadable_manifest_errors() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-classic-err-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(dir.join("node_modules/broken")).unwrap();
    std::fs::write(
        dir.join("node_modules/.yarn-integrity"),
        r#"{"modulesFolders":["node_modules"],"lockfileEntries":{}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/broken/package.json"),
        "{invalid json",
    )
    .unwrap();

    let err = read_yarn_classic_state(&dir).await.unwrap_err();
    assert!(matches!(err, ReaderError::Json(_)));

    // Replace package.json with a directory to trigger an I/O read error (EISDIR).
    std::fs::remove_file(dir.join("node_modules/broken/package.json")).unwrap();
    std::fs::create_dir_all(dir.join("node_modules/broken/package.json")).unwrap();
    let err = read_yarn_classic_state(&dir).await.unwrap_err();
    assert!(matches!(err, ReaderError::Io(_)));

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn propagates_unreadable_scoped_directory_error() {
    use std::os::unix::fs::PermissionsExt;

    // Root bypasses directory read permission bits on Unix.
    #[allow(unsafe_code)]
    let is_root = {
        // SAFETY: `geteuid` has no preconditions.
        unsafe { libc::geteuid() == 0 }
    };
    if is_root {
        return;
    }

    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-classic-perm-{}-{seq}",
        std::process::id()
    ));
    let scope_dir = dir.join("node_modules/@scope");
    std::fs::create_dir_all(&scope_dir).unwrap();
    std::fs::write(
        dir.join("node_modules/.yarn-integrity"),
        r#"{"modulesFolders":["node_modules"],"lockfileEntries":{}}"#,
    )
    .unwrap();
    std::fs::set_permissions(&scope_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

    let res = read_yarn_classic_state(&dir).await;
    std::fs::set_permissions(&scope_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    let err = res.unwrap_err();
    assert!(matches!(err, ReaderError::Io(_)));
}

#[tokio::test]
async fn reads_yarn_classic_dependency_graph() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-classic-graph-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(dir.join("node_modules/alpha")).unwrap();
    std::fs::create_dir_all(dir.join("node_modules/beta")).unwrap();
    std::fs::write(
        dir.join("package.json"),
        r#"{"name":"demo","dependencies":{"alpha":"^1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/.yarn-integrity"),
        r#"{
          "modulesFolders": ["node_modules"],
          "lockfileEntries": {
            "alpha@^1.0.0": "https://registry.example/alpha-1.0.0.tgz#sha1-a",
            "beta@^2.0.0": "https://registry.example/beta-2.0.0.tgz#sha1-b"
          }
        }"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("yarn.lock"),
        "# yarn lockfile v1\n\nalpha@^1.0.0:\n  version \"1.0.0\"\n\nbeta@^2.0.0:\n  version \"2.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/alpha/package.json"),
        r#"{"name":"alpha","version":"1.0.0","dependencies":{"beta":"^2.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/beta/package.json"),
        r#"{"name":"beta","version":"2.0.0"}"#,
    )
    .unwrap();

    let state = read_yarn_classic_state(&dir).await.unwrap();
    let graph = read_yarn_classic_graph(&dir).await.unwrap();
    assert_eq!(state, graph.state);

    let index = cordis_package_manager::state::PackageIndex::from_graph(graph);
    let why = index.why("beta");
    assert_eq!(why.paths.len(), 1);
    assert!(why.paths[0].reaches_root);
    let names: Vec<&str> = why.paths[0].nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, vec!["beta", "alpha"]);

    // State reader must not open or parse root package.json.
    std::fs::write(dir.join("package.json"), "{invalid root json").unwrap();
    let state_with_bad_root = read_yarn_classic_state(&dir).await.unwrap();
    assert_eq!(state_with_bad_root, state);
    assert!(matches!(
        read_yarn_classic_graph(&dir).await,
        Err(ReaderError::Json(_))
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reads_scoped_packages_and_nested_bundler_inheritance() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-classic-scoped-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(dir.join("node_modules/.hidden")).unwrap();
    std::fs::create_dir_all(
        dir.join("node_modules/@scope/outer/node_modules/bundled/node_modules/deep"),
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("node_modules/@scope/outer/node_modules/unbundled")).unwrap();
    std::fs::create_dir_all(dir.join("node_modules/all-bundled/node_modules/@sub/pkg")).unwrap();

    std::fs::write(
        dir.join("node_modules/.hidden/package.json"),
        r#"{"name":"hidden","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/.yarn-integrity"),
        r#"{
          "modulesFolders": ["node_modules"],
          "lockfileEntries": {
            "@scope/outer@^1.0.0": "https://registry.example/outer-1.0.0.tgz#sha1-o",
            "unbundled@^3.0.0": "https://registry.example/unbundled-3.0.0.tgz#sha1-u",
            "all-bundled@^2.0.0": "https://registry.example/all-2.0.0.tgz#sha1-a"
          }
        }"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("yarn.lock"),
        "# yarn lockfile v1\n\n\"@scope/outer@^1.0.0\":\n  version \"1.0.0\"\n\nunbundled@^3.0.0:\n  version \"3.0.0\"\n\nall-bundled@^2.0.0:\n  version \"2.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/@scope/outer/package.json"),
        r#"{"name":"@scope/outer","version":"1.0.0","bundleDependencies":["bundled"]}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/@scope/outer/node_modules/bundled/package.json"),
        r#"{"name":"bundled","version":"0.2.0"}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/@scope/outer/node_modules/bundled/node_modules/deep/package.json"),
        r#"{"name":"deep","version":"0.3.0"}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/@scope/outer/node_modules/unbundled/package.json"),
        r#"{"name":"unbundled","version":"3.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/all-bundled/package.json"),
        r#"{"name":"all-bundled","version":"2.0.0","bundledDependencies":true}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/all-bundled/node_modules/@sub/pkg/package.json"),
        r#"{"name":"@sub/pkg","version":"0.4.0"}"#,
    )
    .unwrap();

    let state = read_yarn_classic_state(&dir).await.unwrap();
    assert!(!state.contains_key("node_modules/.hidden"));
    assert_eq!(
        state["node_modules/@scope/outer"].resolution,
        "1.0.0 https://registry.example/outer-1.0.0.tgz#sha1-o"
    );
    // Selected bundler rule applies to `bundled`...
    assert_eq!(
        state["node_modules/@scope/outer/node_modules/bundled"].resolution,
        "bundled@0.2.0 1.0.0 https://registry.example/outer-1.0.0.tgz#sha1-o"
    );
    // ...and upgrades to Always for transitive children of `bundled`.
    assert_eq!(
        state["node_modules/@scope/outer/node_modules/bundled/node_modules/deep"].resolution,
        "deep@0.3.0 1.0.0 https://registry.example/outer-1.0.0.tgz#sha1-o"
    );
    // Non-selected sibling uses normal lockfile resolution.
    assert_eq!(
        state["node_modules/@scope/outer/node_modules/unbundled"].resolution,
        "3.0.0 https://registry.example/unbundled-3.0.0.tgz#sha1-u"
    );
    // `bundledDependencies: true` selects all nested packages including scoped ones.
    assert_eq!(
        state["node_modules/all-bundled/node_modules/@sub/pkg"].resolution,
        "@sub/pkg@0.4.0 2.0.0 https://registry.example/all-2.0.0.tgz#sha1-a"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn handles_symlinked_packages_without_recursing() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-classic-symlink-{}-{seq}",
        std::process::id()
    ));
    let linked_target = dir.join("packages/linked");
    std::fs::create_dir_all(linked_target.join("node_modules/nested-inside-link")).unwrap();
    std::fs::create_dir_all(dir.join("node_modules")).unwrap();
    std::fs::write(
        dir.join("node_modules/.yarn-integrity"),
        r#"{"modulesFolders":["node_modules"],"lockfileEntries":{}}"#,
    )
    .unwrap();
    std::fs::write(
        linked_target.join("package.json"),
        r#"{"name":"linked","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        linked_target.join("node_modules/nested-inside-link/package.json"),
        r#"{"name":"nested-inside-link","version":"1.0.0"}"#,
    )
    .unwrap();
    std::os::unix::fs::symlink(&linked_target, dir.join("node_modules/linked")).unwrap();

    let state = read_yarn_classic_state(&dir).await.unwrap();
    let pkg = &state["node_modules/linked"];
    assert_eq!(pkg.name, "linked");
    assert_eq!(pkg.version, None);
    assert!(pkg.local);
    assert_eq!(pkg.resolution, format!("link:{}", linked_target.display()));
    assert!(!state.contains_key("node_modules/linked/node_modules/nested-inside-link"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn handles_empty_and_missing_modules_folders() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-classic-empty-folders-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(dir.join("node_modules")).unwrap();
    std::fs::write(
        dir.join("node_modules/.yarn-integrity"),
        r#"{"modulesFolders":[],"lockfileEntries":{}}"#,
    )
    .unwrap();

    let empty_state = read_yarn_classic_state(&dir).await.unwrap();
    assert!(empty_state.is_empty());

    std::fs::write(
        dir.join("node_modules/.yarn-integrity"),
        r#"{"modulesFolders":["nonexistent_modules"],"lockfileEntries":{}}"#,
    )
    .unwrap();
    let missing_state = read_yarn_classic_state(&dir).await.unwrap();
    assert!(missing_state.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rejects_relative_and_absolute_modules_folders_outside_root() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-classic-containment-{}-{seq}",
        std::process::id()
    ));
    let project_root = base.join("project");
    let sibling_prefix = base.join("project-evil");
    let outside_rel = base.join("outside-rel");
    let outside_abs = base.join("outside-abs");

    std::fs::create_dir_all(project_root.join("node_modules/in-root-pkg")).unwrap();
    std::fs::create_dir_all(project_root.join("packages/a/node_modules/workspace-pkg")).unwrap();
    std::fs::create_dir_all(sibling_prefix.join("canary-prefix-pkg")).unwrap();
    std::fs::create_dir_all(outside_rel.join("canary-rel-pkg")).unwrap();
    std::fs::create_dir_all(outside_abs.join("canary-abs-pkg")).unwrap();

    std::fs::write(
        project_root.join("node_modules/in-root-pkg/package.json"),
        r#"{"name":"in-root-pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        project_root.join("packages/a/node_modules/workspace-pkg/package.json"),
        r#"{"name":"workspace-pkg","version":"2.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        sibling_prefix.join("canary-prefix-pkg/package.json"),
        r#"{"name":"canary-prefix-pkg","version":"9.9.0"}"#,
    )
    .unwrap();
    std::fs::write(
        outside_rel.join("canary-rel-pkg/package.json"),
        r#"{"name":"canary-rel-pkg","version":"9.9.1"}"#,
    )
    .unwrap();
    std::fs::write(
        outside_abs.join("canary-abs-pkg/package.json"),
        r#"{"name":"canary-abs-pkg","version":"9.9.2"}"#,
    )
    .unwrap();

    let outside_abs_str = outside_abs.to_string_lossy().replace('\\', "/");
    let integrity = format!(
        r#"{{
          "modulesFolders": [
            "",
            ".",
            "node_modules",
            "packages/a/../a/node_modules",
            "../outside-rel",
            "../project-evil",
            "packages/a/../../../outside-rel",
            "{outside_abs_str}",
            "C:\\outside-win"
          ],
          "lockfileEntries": {{}}
        }}"#
    );
    std::fs::write(project_root.join("node_modules/.yarn-integrity"), integrity).unwrap();

    let state = read_yarn_classic_state(&project_root).await.unwrap();
    assert!(!state.values().any(|p| matches!(
        p.name.as_str(),
        "canary-rel-pkg" | "canary-abs-pkg" | "canary-prefix-pkg"
    )));
    assert!(state.contains_key("node_modules/in-root-pkg"));
    assert!(state.contains_key("packages/a/node_modules/workspace-pkg"));

    let graph = read_yarn_classic_graph(&project_root).await.unwrap();
    assert_eq!(graph.state, state);

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[tokio::test]
async fn rejects_symlinked_modules_folder_outside_root_and_allows_symlinked_root() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-classic-symlink-containment-{}-{seq}",
        std::process::id()
    ));
    let real_project_root = base.join("real-project");
    let symlinked_project_root = base.join("link-project");
    let outside_dir = base.join("outside-symlink-target");
    let sibling_prefix_dir = base.join("real-project-evil");
    let linked_pkg_target = real_project_root.join("packages/linked-pkg");

    std::fs::create_dir_all(real_project_root.join("node_modules/in-root-pkg")).unwrap();
    std::fs::create_dir_all(real_project_root.join("packages/a/node_modules/workspace-pkg"))
        .unwrap();
    std::fs::create_dir_all(&linked_pkg_target).unwrap();
    std::fs::create_dir_all(outside_dir.join("canary-symlink-pkg")).unwrap();
    std::fs::create_dir_all(sibling_prefix_dir.join("canary-prefix-symlink-pkg")).unwrap();

    std::fs::write(
        real_project_root.join("node_modules/in-root-pkg/package.json"),
        r#"{"name":"in-root-pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        real_project_root.join("packages/a/node_modules/workspace-pkg/package.json"),
        r#"{"name":"workspace-pkg","version":"2.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        linked_pkg_target.join("package.json"),
        r#"{"name":"linked-pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        outside_dir.join("canary-symlink-pkg/package.json"),
        r#"{"name":"canary-symlink-pkg","version":"9.9.3"}"#,
    )
    .unwrap();
    std::fs::write(
        sibling_prefix_dir.join("canary-prefix-symlink-pkg/package.json"),
        r#"{"name":"canary-prefix-symlink-pkg","version":"9.9.4"}"#,
    )
    .unwrap();

    // Symlinked modulesFolders pointing outside project root (including sibling prefix).
    std::os::unix::fs::symlink(&outside_dir, real_project_root.join("escaped_modules")).unwrap();
    std::os::unix::fs::symlink(
        &sibling_prefix_dir,
        real_project_root.join("prefix_escaped_modules"),
    )
    .unwrap();
    // Legitimate symlinked package inside node_modules.
    std::os::unix::fs::symlink(
        &linked_pkg_target,
        real_project_root.join("node_modules/linked-pkg"),
    )
    .unwrap();
    // Symlink pointing to the project root itself (simulates e.g. /var -> /private/var).
    std::os::unix::fs::symlink(&real_project_root, &symlinked_project_root).unwrap();

    std::fs::write(
        real_project_root.join("node_modules/.yarn-integrity"),
        r#"{
          "modulesFolders": [
            "node_modules",
            "packages/a/node_modules",
            "escaped_modules",
            "prefix_escaped_modules"
          ],
          "lockfileEntries": {}
        }"#,
    )
    .unwrap();

    // Verify both direct root and symlinked project root.
    for root in [&real_project_root, &symlinked_project_root] {
        let state = read_yarn_classic_state(root).await.unwrap();
        assert!(!state.values().any(|p| matches!(
            p.name.as_str(),
            "canary-symlink-pkg" | "canary-prefix-symlink-pkg"
        )));
        assert!(state.contains_key("node_modules/in-root-pkg"));
        assert!(state.contains_key("packages/a/node_modules/workspace-pkg"));
        let linked = &state["node_modules/linked-pkg"];
        assert_eq!(linked.name, "linked-pkg");
        assert!(linked.local);
        assert_eq!(
            linked.resolution,
            format!("link:{}", linked_pkg_target.display())
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

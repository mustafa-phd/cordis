#![cfg(not(target_arch = "wasm32"))]

use std::path::{Path, PathBuf};
use std::time::Duration;

use cordis_package_manager::{
    PackageManager, PackageManagerConfig, PackageManagerError, load_workspace_manifests,
    load_workspace_manifests_with_limit,
};

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-manifest-test-{}-{label}",
        std::process::id(),
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn normalize_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    if raw.len() > 1 {
        raw.trim_end_matches('/').to_owned()
    } else {
        raw
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

#[tokio::test]
async fn real_repo_root_workspace_resolves_canonical_member_paths_and_diagnostics() {
    let root = repo_root();
    let canonical_root = root.canonicalize().unwrap();
    let pm = PackageManager::new(&root, PackageManagerConfig::default())
        .await
        .expect("PackageManager::new must load repo root workspace");

    let index = pm.package_index().await.unwrap();
    let pm_pkg = index
        .get_by_name("cordis-package-manager")
        .expect("cordis-package-manager must be indexed");
    let expected_pm_dir = normalize_path(&canonical_root.join("crates/cordis-package-manager"));
    assert_eq!(
        pm_pkg.realpath, expected_pm_dir,
        "local workspace crate realpath must be its canonical member directory"
    );

    let core_pkg = index
        .get_by_name("cordis-core")
        .expect("cordis-core must be indexed");
    let expected_core_dir = normalize_path(&canonical_root.join("crates/cordis-core"));
    assert_eq!(core_pkg.realpath, expected_core_dir);

    // Verify diagnostics work on the real workspace graph.
    let pm_id = index.indices_by_name("cordis-package-manager")[0];
    let tree = index.tree(pm_id, 2).expect("tree must exist for valid id");
    assert_eq!(tree.name, "cordis-package-manager");
    assert!(!tree.cycle);
    assert!(
        tree.dependencies.iter().any(|d| d.name == "toml"),
        "cordis-package-manager tree must include toml dependency"
    );

    let why_postcard = index.why("postcard");
    assert!(
        why_postcard.iter().any(|chain| {
            chain.path.first().map(|p| p.name.as_str()) == Some("postcard")
                && chain.path.last().map(|p| p.name.as_str()) == Some("cordis-package-manager")
        }),
        "why(postcard) must trace back to cordis-package-manager root"
    );

    // Verify duplicates() entries are sorted and each has >= 2 distinct versions.
    let dups = index.duplicates();
    for pair in dups.windows(2) {
        assert!(pair[0].name < pair[1].name);
    }
    for dup in dups {
        assert!(dup.versions.len() >= 2);
        assert!(dup.package_ids.len() >= 2);
    }
}

#[tokio::test]
async fn single_package_manifest_sets_root_as_realpath() {
    let tmp = unique_temp_dir("single-pkg");
    std::fs::write(
        tmp.join("Cargo.toml"),
        r#"[package]
name = "solo-app"
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.join("Cargo.lock"),
        r#"version = 4

[[package]]
name = "solo-app"
version = "0.1.0"
"#,
    )
    .unwrap();

    let pm = PackageManager::new(&tmp, PackageManagerConfig::default())
        .await
        .unwrap();
    let index = pm.package_index().await.unwrap();
    let pkg = index.get_by_name("solo-app").unwrap();
    assert_eq!(pkg.realpath, normalize_path(&tmp.canonicalize().unwrap()));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn virtual_workspace_with_globs_and_excludes_resolves_real_member_paths() {
    let tmp = unique_temp_dir("virtual-glob");
    let canonical_tmp = tmp.canonicalize().unwrap();

    // Root virtual workspace with glob patterns and excludes.
    std::fs::write(
        tmp.join("Cargo.toml"),
        r#"[workspace]
resolver = "3"
members = ["crates/*", "tools/tool-?", "nested/**"]
exclude = ["crates/ignored", "nested/skip-dir"]
"#,
    )
    .unwrap();

    // Regular member under crates/alpha
    std::fs::create_dir_all(tmp.join("crates/alpha")).unwrap();
    std::fs::write(
        tmp.join("crates/alpha/Cargo.toml"),
        r#"[package]
name = "alpha-crate"
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();

    // Excluded member under crates/ignored (even with invalid TOML — must not be read!)
    std::fs::create_dir_all(tmp.join("crates/ignored")).unwrap();
    std::fs::write(tmp.join("crates/ignored/Cargo.toml"), "not = [valid toml").unwrap();

    // Non-directory file and non-crate directory under crates/ — must be skipped cleanly.
    std::fs::write(tmp.join("crates/README.md"), "# crates").unwrap();
    std::fs::create_dir_all(tmp.join("crates/empty-dir")).unwrap();

    // Single-char glob match tools/tool-1 vs non-matching tools/tool-10.
    std::fs::create_dir_all(tmp.join("tools/tool-1")).unwrap();
    std::fs::write(
        tmp.join("tools/tool-1/Cargo.toml"),
        r#"[package]
name = "tool-one"
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();
    std::fs::create_dir_all(tmp.join("tools/tool-10")).unwrap();
    std::fs::write(
        tmp.join("tools/tool-10/Cargo.toml"),
        r#"[package]
name = "tool-ten"
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();

    // Nested ** glob match and excluded subtree.
    std::fs::create_dir_all(tmp.join("nested/deep/sub")).unwrap();
    std::fs::write(
        tmp.join("nested/deep/sub/Cargo.toml"),
        r#"[package]
name = "deep-sub"
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();
    std::fs::create_dir_all(tmp.join("nested/skip-dir/inner")).unwrap();
    std::fs::write(
        tmp.join("nested/skip-dir/inner/Cargo.toml"),
        "broken = [toml",
    )
    .unwrap();

    // Lockfile containing matched crates plus an unlisted local crate for fallback verification.
    std::fs::write(
        tmp.join("Cargo.lock"),
        r#"version = 4

[[package]]
name = "alpha-crate"
version = "0.1.0"

[[package]]
name = "tool-one"
version = "0.1.0"

[[package]]
name = "deep-sub"
version = "0.1.0"

[[package]]
name = "unlisted-local"
version = "0.3.0"
"#,
    )
    .unwrap();

    let pm = PackageManager::new(&tmp, PackageManagerConfig::default())
        .await
        .unwrap();
    let index = pm.package_index().await.unwrap();

    assert_eq!(
        index.get_by_name("alpha-crate").unwrap().realpath,
        normalize_path(&canonical_tmp.join("crates/alpha"))
    );
    assert_eq!(
        index.get_by_name("tool-one").unwrap().realpath,
        normalize_path(&canonical_tmp.join("tools/tool-1"))
    );
    assert_eq!(
        index.get_by_name("deep-sub").unwrap().realpath,
        normalize_path(&canonical_tmp.join("nested/deep/sub"))
    );
    // Unlisted local crate falls back cleanly to {root}/{name}@{version}.
    assert_eq!(
        index.get_by_name("unlisted-local").unwrap().realpath,
        format!("{}/unlisted-local@0.3.0", normalize_path(&canonical_tmp))
    );

    // Verify tool-ten was NOT matched by `tools/tool-?`.
    let manifests = load_workspace_manifests(&tmp, Duration::from_secs(5))
        .await
        .unwrap()
        .unwrap();
    assert!(!manifests.contains_key("tool-ten"));
    assert_eq!(manifests.len(), 3);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn mixed_root_package_and_workspace_resolves_both_root_and_members() {
    let tmp = unique_temp_dir("mixed-root");
    let canonical_tmp = tmp.canonicalize().unwrap();

    std::fs::write(
        tmp.join("Cargo.toml"),
        r#"[package]
name = "root-pkg"
version = "0.1.0"
edition = "2024"

[workspace]
members = [".", "crates/child"]
"#,
    )
    .unwrap();
    std::fs::create_dir_all(tmp.join("crates/child")).unwrap();
    std::fs::write(
        tmp.join("crates/child/Cargo.toml"),
        r#"[package]
name = "child-pkg"
version = "0.2.0"
edition = "2024"
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.join("Cargo.lock"),
        r#"version = 4

[[package]]
name = "root-pkg"
version = "0.1.0"
dependencies = ["child-pkg"]

[[package]]
name = "child-pkg"
version = "0.2.0"
"#,
    )
    .unwrap();

    let pm = PackageManager::new(&tmp, PackageManagerConfig::default())
        .await
        .unwrap();
    let index = pm.package_index().await.unwrap();

    assert_eq!(
        index.get_by_name("root-pkg").unwrap().realpath,
        normalize_path(&canonical_tmp)
    );
    assert_eq!(
        index.get_by_name("child-pkg").unwrap().realpath,
        normalize_path(&canonical_tmp.join("crates/child"))
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn missing_cargo_toml_falls_back_cleanly_and_reload_picks_up_new_manifest() {
    let tmp = unique_temp_dir("missing-toml-fallback");
    let canonical_tmp = tmp.canonicalize().unwrap();

    std::fs::write(
        tmp.join("Cargo.lock"),
        r#"version = 4

[[package]]
name = "app"
version = "0.1.0"
"#,
    )
    .unwrap();

    let manifests = load_workspace_manifests(&tmp, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(manifests.is_none());

    let pm = PackageManager::new(&tmp, PackageManagerConfig::default())
        .await
        .unwrap();
    let before = pm.package_index().await.unwrap();
    assert_eq!(
        before.get_by_name("app").unwrap().realpath,
        format!("{}/app@0.1.0", normalize_path(&canonical_tmp))
    );

    // Add Cargo.toml and a workspace member directory, then reload.
    std::fs::create_dir_all(tmp.join("crates/app-dir")).unwrap();
    std::fs::write(
        tmp.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/app-dir"]
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.join("crates/app-dir/Cargo.toml"),
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();

    let after = pm.reload().await.unwrap();
    assert_eq!(
        after.get_by_name("app").unwrap().realpath,
        normalize_path(&canonical_tmp.join("crates/app-dir"))
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn malformed_root_and_member_toml_return_manifest_parse_error() {
    let tmp_root = unique_temp_dir("malformed-root");
    std::fs::write(tmp_root.join("Cargo.toml"), "not valid = [toml\n").unwrap();

    let err = PackageManager::new(&tmp_root, PackageManagerConfig::default())
        .await
        .err()
        .expect("malformed root Cargo.toml must fail");
    assert!(
        matches!(err, PackageManagerError::ManifestParse { .. }),
        "expected ManifestParse, got: {err:?}"
    );

    let tmp_member = unique_temp_dir("malformed-member");
    std::fs::write(
        tmp_member.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/bad"]
"#,
    )
    .unwrap();
    std::fs::create_dir_all(tmp_member.join("crates/bad")).unwrap();
    std::fs::write(tmp_member.join("crates/bad/Cargo.toml"), "[package\n").unwrap();

    let member_err = PackageManager::new(&tmp_member, PackageManagerConfig::default())
        .await
        .err()
        .expect("malformed member Cargo.toml must fail");
    assert!(
        matches!(member_err, PackageManagerError::ManifestParse { .. }),
        "expected ManifestParse, got: {member_err:?}"
    );

    let _ = std::fs::remove_dir_all(&tmp_root);
    let _ = std::fs::remove_dir_all(&tmp_member);
}

#[tokio::test]
async fn oversized_manifest_returns_too_large_error() {
    let tmp = unique_temp_dir("oversized-manifest");
    std::fs::write(
        tmp.join("Cargo.toml"),
        r#"[package]
name = "oversized-crate"
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();

    let err = load_workspace_manifests_with_limit(&tmp, Duration::from_secs(5), 16)
        .await
        .expect_err("oversized Cargo.toml must fail");
    assert!(
        matches!(
            err,
            PackageManagerError::ManifestTooLarge {
                size,
                limit: 16,
                ..
            } if size > 16
        ),
        "expected ManifestTooLarge, got: {err:?}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn path_traversal_and_directory_manifest_are_rejected() {
    let tmp_traversal = unique_temp_dir("path-traversal");
    std::fs::write(
        tmp_traversal.join("Cargo.toml"),
        r#"[workspace]
members = ["../outside"]
"#,
    )
    .unwrap();

    let err = PackageManager::new(&tmp_traversal, PackageManagerConfig::default())
        .await
        .err()
        .expect("path traversal in workspace members must fail");
    assert!(
        matches!(err, PackageManagerError::InvalidManifestPath(_)),
        "expected InvalidManifestPath, got: {err:?}"
    );

    let tmp_dir_toml = unique_temp_dir("dir-manifest");
    std::fs::create_dir(tmp_dir_toml.join("Cargo.toml")).unwrap();
    let dir_err = PackageManager::new(&tmp_dir_toml, PackageManagerConfig::default())
        .await
        .err()
        .expect("directory Cargo.toml must fail");
    assert!(
        matches!(dir_err, PackageManagerError::InvalidManifestPath(_)),
        "expected InvalidManifestPath, got: {dir_err:?}"
    );

    let _ = std::fs::remove_dir_all(&tmp_traversal);
    let _ = std::fs::remove_dir_all(&tmp_dir_toml);
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_escapes_in_root_member_dir_and_member_manifest_are_rejected() {
    use std::os::unix::fs::symlink;

    let outside = unique_temp_dir("manifest-outside");
    let outside_toml = outside.join("Cargo.toml");
    std::fs::write(
        &outside_toml,
        r#"[package]
name = "escaped"
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();

    // 1. Root Cargo.toml symlink escaping workspace root.
    let tmp_root_sym = unique_temp_dir("root-toml-symlink");
    symlink(&outside_toml, tmp_root_sym.join("Cargo.toml")).unwrap();
    let err1 = PackageManager::new(&tmp_root_sym, PackageManagerConfig::default())
        .await
        .err()
        .expect("root Cargo.toml symlink escape must fail");
    assert!(
        matches!(err1, PackageManagerError::InvalidManifestPath(_)),
        "expected InvalidManifestPath, got: {err1:?}"
    );

    // 2. Member directory symlink escaping workspace root via glob.
    let tmp_dir_sym = unique_temp_dir("member-dir-symlink");
    std::fs::write(
        tmp_dir_sym.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/*"]
"#,
    )
    .unwrap();
    std::fs::create_dir_all(tmp_dir_sym.join("crates")).unwrap();
    symlink(&outside, tmp_dir_sym.join("crates/escape")).unwrap();
    let err2 = PackageManager::new(&tmp_dir_sym, PackageManagerConfig::default())
        .await
        .err()
        .expect("member directory symlink escape must fail");
    assert!(
        matches!(err2, PackageManagerError::InvalidManifestPath(_)),
        "expected InvalidManifestPath, got: {err2:?}"
    );

    // 3. Member Cargo.toml symlink escaping workspace root.
    let tmp_file_sym = unique_temp_dir("member-file-symlink");
    std::fs::write(
        tmp_file_sym.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/local"]
"#,
    )
    .unwrap();
    std::fs::create_dir_all(tmp_file_sym.join("crates/local")).unwrap();
    symlink(&outside_toml, tmp_file_sym.join("crates/local/Cargo.toml")).unwrap();
    let err3 = PackageManager::new(&tmp_file_sym, PackageManagerConfig::default())
        .await
        .err()
        .expect("member Cargo.toml symlink escape must fail");
    assert!(
        matches!(err3, PackageManagerError::InvalidManifestPath(_)),
        "expected InvalidManifestPath, got: {err3:?}"
    );

    let _ = std::fs::remove_dir_all(&outside);
    let _ = std::fs::remove_dir_all(&tmp_root_sym);
    let _ = std::fs::remove_dir_all(&tmp_dir_sym);
    let _ = std::fs::remove_dir_all(&tmp_file_sym);
}

#[tokio::test]
async fn zero_timeout_returns_timeout_error_when_cargo_toml_exists() {
    let tmp = unique_temp_dir("zero-timeout-toml");
    std::fs::write(
        tmp.join("Cargo.toml"),
        r#"[package]
name = "timed-out"
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();

    let err = PackageManager::new(
        &tmp,
        PackageManagerConfig {
            timeout: Duration::ZERO,
        },
    )
    .await
    .err()
    .expect("zero timeout must fail when Cargo.toml exists");
    assert!(
        matches!(err, PackageManagerError::Timeout(d) if d.is_zero()),
        "expected Timeout(0), got: {err:?}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

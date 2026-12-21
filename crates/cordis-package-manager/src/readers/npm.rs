//! npm hoisted install-state reader (`node_modules/.package-lock.json`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;

use crate::files::{
    CONCURRENCY_LIMIT, Locator, ManifestReader, posix_join, read_text, resolve_path,
    run_bounded_map,
};
use crate::readers::{ReaderError, read_root_dependency_names, resolve_hoisted_dep};
use crate::state::{InstallGraph, InstallState, PackageState, name_of};

#[derive(Debug, Deserialize)]
struct NpmHiddenLockfile {
    #[serde(default)]
    packages: BTreeMap<String, NpmLockEntry>,
}

#[derive(Debug, Deserialize)]
struct NpmLockEntry {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    resolved: Option<String>,
    #[serde(default)]
    integrity: Option<String>,
    #[serde(default)]
    link: bool,
    #[serde(default, rename = "inBundle")]
    in_bundle: bool,
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
    #[serde(default, rename = "devDependencies")]
    dev_dependencies: BTreeMap<String, String>,
    #[serde(default, rename = "optionalDependencies")]
    optional_dependencies: BTreeMap<String, String>,
    #[serde(default, rename = "peerDependencies")]
    peer_dependencies: BTreeMap<String, String>,
}

fn identify(location: &str, packages: &BTreeMap<String, NpmLockEntry>) -> (String, bool) {
    let entry = &packages[location];
    let own = entry
        .integrity
        .clone()
        .or_else(|| entry.resolved.clone())
        .unwrap_or_else(|| {
            let pkg_name = entry
                .name
                .as_deref()
                .map(str::to_string)
                .unwrap_or_else(|| name_of(location));
            let ver = entry.version.as_deref().unwrap_or("undefined");
            format!("{pkg_name}@{ver}")
        });
    let local = entry.integrity.is_none()
        && entry
            .resolved
            .as_deref()
            .is_some_and(|r| r.starts_with("file:"));

    if !entry.in_bundle {
        return (own, local);
    }
    let Some(index) = location.rfind("/node_modules/") else {
        return (own, local);
    };
    let bundler = &location[..index];
    if !bundler.contains("node_modules/") || !packages.contains_key(bundler) {
        return (own, true);
    }
    let (outer_res, outer_local) = identify(bundler, packages);
    (format!("{own} {outer_res}"), local || outer_local)
}

/// Read the install state of a hoisted layout from npm's hidden lockfile `node_modules/.package-lock.json`.
pub async fn read_npm_state(root: &Path) -> Result<InstallState, ReaderError> {
    Ok(read_npm_graph(root).await?.state)
}

/// Read the install state and dependency graph from npm's hidden lockfile `node_modules/.package-lock.json`
/// and root `package.json`.
pub async fn read_npm_graph(root: &Path) -> Result<InstallGraph, ReaderError> {
    let mut state = InstallState::new();
    let Some(text) = read_text(&resolve_path(root, "node_modules/.package-lock.json")).await?
    else {
        return Ok(InstallGraph::default());
    };

    let parsed: NpmHiddenLockfile = crate::json::from_str(&text)?;
    let packages = parsed.packages;
    let locate = Locator::new(root).await;
    let manifests = ManifestReader::new();

    enum NpmWorkItem {
        Link {
            location: String,
            resolved: String,
            target_name: Option<String>,
        },
        Package {
            location: String,
            name: String,
            version: Option<String>,
            resolution: String,
            local: bool,
        },
    }

    let mut items = Vec::new();
    for (location, entry) in &packages {
        if !location.contains("node_modules/") {
            continue;
        }
        if entry.link {
            let resolved = entry.resolved.clone().unwrap_or_default();
            let target_name = packages.get(&resolved).and_then(|e| e.name.clone());
            items.push(NpmWorkItem::Link {
                location: location.clone(),
                resolved,
                target_name,
            });
        } else {
            let (resolution, local) = identify(location, &packages);
            let name = entry.name.clone().unwrap_or_else(|| name_of(location));
            let version = entry.version.clone();
            items.push(NpmWorkItem::Package {
                location: location.clone(),
                name,
                version,
                resolution,
                local,
            });
        }
    }

    let results = run_bounded_map(CONCURRENCY_LIMIT, items, |item| {
        let locate = &locate;
        let manifests = &manifests;
        async move {
            match item {
                NpmWorkItem::Link {
                    location,
                    resolved,
                    target_name,
                } => {
                    let name = match target_name {
                        Some(n) => n,
                        None => {
                            let target_path = resolve_path(root, &resolved);
                            manifests
                                .read_name(&target_path)
                                .await
                                .unwrap_or_else(|| name_of(&location))
                        }
                    };
                    let realpath = locate.locate(&location, true).await;
                    (
                        location,
                        PackageState {
                            name,
                            version: None,
                            resolution: format!("link:{resolved}"),
                            local: true,
                            realpath,
                        },
                    )
                }
                NpmWorkItem::Package {
                    location,
                    name,
                    version,
                    resolution,
                    local,
                } => {
                    let realpath = locate.locate(&location, local).await;
                    (
                        location,
                        PackageState {
                            name,
                            version,
                            resolution,
                            local,
                            realpath,
                        },
                    )
                }
            }
        }
    })
    .await;
    for (location, pkg) in results {
        state.insert(location, pkg);
    }

    let mut root_dep_names = read_root_dependency_names(root).await?;
    if let Some(root_entry) = packages.get("") {
        root_dep_names.extend(root_entry.dependencies.keys().cloned());
        root_dep_names.extend(root_entry.dev_dependencies.keys().cloned());
        root_dep_names.extend(root_entry.optional_dependencies.keys().cloned());
        root_dep_names.extend(root_entry.peer_dependencies.keys().cloned());
    }

    let mut root_dependencies = Vec::new();
    for dep_name in root_dep_names {
        let candidate = posix_join("node_modules", &dep_name);
        if state.contains_key(&candidate) {
            root_dependencies.push(candidate);
        }
    }

    let mut edges = Vec::new();
    for (location, entry) in &packages {
        if !state.contains_key(location) {
            continue;
        }
        let dep_names: BTreeSet<&str> = entry
            .dependencies
            .keys()
            .chain(entry.optional_dependencies.keys())
            .chain(entry.peer_dependencies.keys())
            .map(String::as_str)
            .collect();
        for dep_name in dep_names {
            if let Some(child_loc) = resolve_hoisted_dep(location, dep_name, &state) {
                edges.push((location.clone(), child_loc));
            }
        }
    }

    Ok(InstallGraph {
        state,
        root_dependencies,
        edges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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

        let graph = read_npm_graph(&dir).await.unwrap();
        let index = crate::state::PackageIndex::from_graph(graph);
        let why = index.why("leaf");
        assert_eq!(why.paths.len(), 1);
        assert!(why.paths[0].reaches_root);
        let names: Vec<&str> = why.paths[0].nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec!["leaf", "beta", "alpha"]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! npm hoisted install-state reader (`node_modules/.package-lock.json`).

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use crate::files::{
    read_text, resolve_path, run_bounded, Locator, ManifestReader, CONCURRENCY_LIMIT,
};
use crate::readers::ReaderError;
use crate::state::{name_of, InstallState, PackageState};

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
    let mut state = InstallState::new();
    let Some(text) = read_text(&resolve_path(root, "node_modules/.package-lock.json")).await?
    else {
        return Ok(state);
    };

    let parsed: NpmHiddenLockfile = crate::json::from_str(&text)?;
    let packages = parsed.packages;
    let locate = Locator::new(root).await;
    let manifests = ManifestReader::new();

    let mut tasks = Vec::new();
    for (location, entry) in &packages {
        if !location.contains("node_modules/") {
            continue;
        }
        if entry.link {
            let resolved = entry.resolved.clone().unwrap_or_default();
            let target_name = packages.get(&resolved).and_then(|e| e.name.clone());
            let loc = location.clone();
            let locate = locate.clone();
            let manifests = manifests.clone();
            let target_path = resolve_path(root, &resolved);
            tasks.push(tokio::spawn(async move {
                let name = match target_name {
                    Some(n) => n,
                    None => manifests
                        .read_name(&target_path)
                        .await
                        .unwrap_or_else(|| name_of(&loc)),
                };
                let realpath = locate.locate(&loc, true).await;
                (
                    loc,
                    PackageState {
                        name,
                        version: None,
                        resolution: format!("link:{resolved}"),
                        local: true,
                        realpath,
                    },
                )
            }));
        } else {
            let (resolution, local) = identify(location, &packages);
            let name = entry.name.clone().unwrap_or_else(|| name_of(location));
            let version = entry.version.clone();
            let loc = location.clone();
            let locate = locate.clone();
            tasks.push(tokio::spawn(async move {
                let realpath = locate.locate(&loc, local).await;
                (
                    loc,
                    PackageState {
                        name,
                        version,
                        resolution,
                        local,
                        realpath,
                    },
                )
            }));
        }
    }

    let results = run_bounded(CONCURRENCY_LIMIT, tasks).await;
    for (location, pkg) in results.into_iter().flatten() {
        state.insert(location, pkg);
    }

    Ok(state)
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
}

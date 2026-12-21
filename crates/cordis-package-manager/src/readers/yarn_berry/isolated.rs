use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::{Mutex, OnceCell};

use crate::files::{
    CONCURRENCY_LIMIT, ManifestReader, is_missing, normalize_lexical, realpath, run_bounded,
};
use crate::readers::ReaderError;
use crate::state::{InstallGraph, InstallState, Target, insert_isolated_target, relative_posix};
use crate::v8_decode::decode_gzip_v8;

use super::hoisted::devirtualize;
use super::v8_state::{
    YarnPackage, extract_pnpm_linker_data, from_portable_path, parse_accessible_locators,
    parse_stored_packages, parse_stored_resolutions,
};

/// Supported Yarn Berry version range `[min, max)` for the pnpm linker.
pub const YARN_PNPM_LINKER_VERSIONS: (&str, &str) = ("3.2.0", "5.0.0");

struct YarnBerryIsolatedCore {
    state: InstallState,
    canonical_loc_by_hash: HashMap<String, String>,
    raw_root_deps: Vec<(String, String)>,
    raw_edges: Vec<(String, String, String)>,
}

async fn read_yarn_berry_isolated_core(
    root: &Path,
    install_state_path: &Path,
    collect_graph: bool,
) -> Result<Option<YarnBerryIsolatedCore>, ReaderError> {
    let real_root = realpath(root)
        .await
        .unwrap_or_else(|_| normalize_lexical(root));
    let mut state = InstallState::new();

    let bytes = match tokio::fs::read(install_state_path).await {
        Ok(b) => b,
        Err(err) if is_missing(&err) => return Ok(None),
        Err(err) => return Err(ReaderError::Io(err)),
    };

    let doc = decode_gzip_v8(&bytes)?;
    let (paths, links_store_entries) = extract_pnpm_linker_data(&doc, install_state_path)?;
    let packages = parse_stored_packages(&doc);
    let resolutions = parse_stored_resolutions(&doc);
    let accessible = parse_accessible_locators(&doc);

    let mut by_reference: HashMap<String, String> = HashMap::new();
    for pkg in packages.values() {
        by_reference.insert(
            format!("{}#{}", pkg.ident_hash, pkg.reference),
            pkg.locator_hash.clone(),
        );
    }

    let manifests = ManifestReader::new();
    let target_cache: Arc<Mutex<HashMap<String, Arc<OnceCell<Target>>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let get_target =
        |pkg: YarnPackage,
         pkg_location: PathBuf,
         manifests: ManifestReader,
         cache: Arc<Mutex<HashMap<String, Arc<OnceCell<Target>>>>>| async move {
            let cell = {
                let mut guard = cache.lock().await;
                guard
                    .entry(pkg.locator_hash.clone())
                    .or_insert_with(|| Arc::new(OnceCell::new()))
                    .clone()
            };
            cell.get_or_init(|| async move {
                let local = pkg.soft;
                let real_dir = if local {
                    realpath(&pkg_location).await.unwrap_or(pkg_location)
                } else {
                    pkg_location
                };
                let ident = pkg.stringify_ident();
                let name = if devirtualize(&pkg.reference).starts_with("npm:") {
                    ident
                } else {
                    manifests.read_name(&real_dir).await.unwrap_or(ident)
                };
                Target {
                    name,
                    version: pkg.version,
                    realpath: real_dir.to_string_lossy().into_owned(),
                    local,
                }
            })
            .await
            .clone()
        };

    let mut pending: Vec<(PathBuf, YarnPackage, PathBuf)> = Vec::new();
    let mut direct_hard: Vec<(YarnPackage, PathBuf)> = Vec::new();
    let mut canonical_loc_by_hash: HashMap<String, String> = HashMap::new();
    let mut raw_root_deps: Vec<(String, String)> = Vec::new();
    let mut raw_edges: Vec<(String, String, String)> = Vec::new();

    for locator_hash in accessible {
        let Some(pkg) = packages.get(&locator_hash) else {
            continue;
        };
        let Some(loc_info) = paths.get(&locator_hash) else {
            continue;
        };
        let Some(ref deps_loc_str) = loc_info.dependencies_location else {
            continue;
        };
        if pkg.reference.starts_with("virtual:") && pkg.is_workspace() {
            continue;
        }

        let pkg_loc = from_portable_path(&loc_info.package_location);
        let deps_loc = from_portable_path(deps_loc_str);
        let folder = if pkg.soft {
            let target = get_target(
                pkg.clone(),
                pkg_loc.clone(),
                manifests.clone(),
                Arc::clone(&target_cache),
            )
            .await;
            let rel = deps_loc
                .strip_prefix(&pkg_loc)
                .map(Path::to_path_buf)
                .unwrap_or_else(|_| PathBuf::from("node_modules"));
            PathBuf::from(&target.realpath).join(rel)
        } else {
            deps_loc
        };

        let mut links_itself = false;
        let is_workspace = pkg.is_workspace();
        for desc in &pkg.dependencies {
            let Some(dep_hash) = resolutions.get(&desc.descriptor_hash) else {
                continue;
            };
            let Some(mut dep) = packages.get(dep_hash) else {
                continue;
            };
            if dep.reference.starts_with("virtual:") && dep.is_workspace() {
                let ref_key = format!("{}#{}", dep.ident_hash, devirtualize(&dep.reference));
                let Some(real_hash) = by_reference.get(&ref_key) else {
                    continue;
                };
                let Some(real_dep) = packages.get(real_hash) else {
                    continue;
                };
                dep = real_dep;
            }
            let Some(dep_paths) = paths.get(&dep.locator_hash) else {
                continue;
            };
            if desc.ident_hash == pkg.ident_hash {
                links_itself = true;
            }
            let link_loc = folder.join(desc.stringify_ident());
            if collect_graph {
                let link_rel = relative_posix(&real_root, &link_loc);
                if is_workspace {
                    raw_root_deps.push((dep.locator_hash.clone(), link_rel));
                } else if dep.locator_hash != pkg.locator_hash {
                    raw_edges.push((pkg.locator_hash.clone(), dep.locator_hash.clone(), link_rel));
                }
            }
            pending.push((
                link_loc,
                dep.clone(),
                from_portable_path(&dep_paths.package_location),
            ));
        }

        if is_workspace {
            continue;
        }
        if links_store_entries {
            if !links_itself {
                let self_link = folder.join(pkg.stringify_ident());
                if collect_graph {
                    canonical_loc_by_hash.insert(
                        pkg.locator_hash.clone(),
                        relative_posix(&real_root, &self_link),
                    );
                }
                pending.push((self_link, pkg.clone(), pkg_loc));
            } else if collect_graph {
                canonical_loc_by_hash.insert(
                    pkg.locator_hash.clone(),
                    relative_posix(&real_root, &folder.join(pkg.stringify_ident())),
                );
            }
        } else if !pkg.soft {
            if collect_graph {
                canonical_loc_by_hash.insert(
                    pkg.locator_hash.clone(),
                    relative_posix(&real_root, &pkg_loc),
                );
            }
            direct_hard.push((pkg.clone(), pkg_loc));
        }
    }

    let pending_futs = pending.into_iter().map(|(link_loc, pkg, pkg_loc)| {
        let manifests = manifests.clone();
        let cache = Arc::clone(&target_cache);
        async move {
            let target = get_target(pkg, pkg_loc, manifests, cache).await;
            (link_loc, target)
        }
    });
    for (link_loc, target) in run_bounded(CONCURRENCY_LIMIT, pending_futs).await {
        insert_isolated_target(&mut state, &real_root, &link_loc, target);
    }

    let hard_futs = direct_hard.into_iter().map(|(pkg, pkg_loc)| {
        let manifests = manifests.clone();
        let cache = Arc::clone(&target_cache);
        async move { get_target(pkg, pkg_loc, manifests, cache).await }
    });
    for target in run_bounded(CONCURRENCY_LIMIT, hard_futs).await {
        let path = PathBuf::from(&target.realpath);
        insert_isolated_target(&mut state, &real_root, &path, target);
    }

    Ok(Some(YarnBerryIsolatedCore {
        state,
        canonical_loc_by_hash,
        raw_root_deps,
        raw_edges,
    }))
}

/// Read the install state of Yarn Berry's `pnpm` linker from `.yarn/install-state.gz`.
pub async fn read_yarn_berry_isolated_state(
    root: &Path,
    install_state_path: &Path,
) -> Result<InstallState, ReaderError> {
    Ok(
        read_yarn_berry_isolated_core(root, install_state_path, false)
            .await?
            .map(|core| core.state)
            .unwrap_or_default(),
    )
}

/// Read the install state and dependency graph of Yarn Berry's `pnpm` linker from
/// `.yarn/install-state.gz` and root `package.json`.
pub async fn read_yarn_berry_isolated_graph(
    root: &Path,
    install_state_path: &Path,
) -> Result<InstallGraph, ReaderError> {
    let Some(YarnBerryIsolatedCore {
        state,
        canonical_loc_by_hash,
        raw_root_deps,
        raw_edges,
    }) = read_yarn_berry_isolated_core(root, install_state_path, true).await?
    else {
        return Ok(InstallGraph::default());
    };

    let resolve_loc = |hash: &str, fallback: &str| -> String {
        if let Some(canon) = canonical_loc_by_hash.get(hash)
            && state.contains_key(canon)
        {
            return canon.clone();
        }
        fallback.to_string()
    };

    let mut root_dependencies = Vec::new();
    for (dep_hash, fallback) in raw_root_deps {
        let loc = resolve_loc(&dep_hash, &fallback);
        if state.contains_key(&loc) {
            root_dependencies.push(loc);
        }
    }

    let mut edges = Vec::new();
    for (parent_hash, dep_hash, fallback) in raw_edges {
        let Some(parent_loc) = canonical_loc_by_hash.get(&parent_hash) else {
            continue;
        };
        if !state.contains_key(parent_loc) {
            continue;
        }
        let child_loc = resolve_loc(&dep_hash, &fallback);
        if state.contains_key(&child_loc) {
            edges.push((parent_loc.clone(), child_loc));
        }
    }

    Ok(InstallGraph {
        state,
        root_dependencies,
        edges,
    })
}

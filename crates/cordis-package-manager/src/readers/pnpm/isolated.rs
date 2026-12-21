use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::{Mutex, OnceCell};

use crate::files::{
    CONCURRENCY_LIMIT, ManifestReader, RootSpelling, normalize_lexical, posix_join, read_text,
    realpath, resolve_path, run_bounded,
};
use crate::pnpm_path::ref_to_relative;
use crate::readers::{ReaderError, read_root_dependency_names};
use crate::state::{InstallGraph, InstallState, Target, insert_isolated_target, relative_posix};
use crate::version::{compare_versions, is_in_range};
use crate::yaml::YamlValue;

use super::patterns::{
    DEPENDENCY_FIELDS, HoistType, SNAPSHOT_FIELDS, hoist_type_for,
    parse_pnpm_package_manager_version, read_records, reference_of, string_vec,
};
#[cfg(windows)]
use super::store::resolve_windows_store_target;
use super::store::{PnpmWorkspaceState, VirtualStore};

/// Supported pnpm version range `[min, max)` for isolated layout reading.
pub const PNPM_ISOLATED_VERSIONS: (&str, &str) = ("10.0.0", "12.0.0");

enum LinkSpec {
    Direct(Target),
    FromLink {
        alias: String,
    },
    Linked {
        target_path: PathBuf,
        alias: String,
    },
    #[cfg_attr(not(windows), allow(dead_code))]
    StoreTarget {
        target: Target,
    },
}

struct PnpmIsolatedCore {
    real_root: PathBuf,
    state: InstallState,
    root_dependencies: Vec<String>,
    edges: Vec<(String, String)>,
}

async fn read_pnpm_isolated_core(
    root: &Path,
    collect_graph: bool,
) -> Result<Option<PnpmIsolatedCore>, ReaderError> {
    let real_root = realpath(root)
        .await
        .unwrap_or_else(|_| normalize_lexical(root));
    let mut state = InstallState::new();
    let modules_dir = real_root.join("node_modules");

    let ((modules, lock), workspace_state_text) =
        tokio::try_join!(read_records(&real_root), async {
            read_text(&modules_dir.join(".pnpm-workspace-state-v1.json"))
                .await
                .map_err(ReaderError::from)
        },)?;

    let Some(lock) = lock else {
        return Ok(None);
    };

    let version: Option<String> = if let Some(ref m) = modules {
        let pm = m.get("packageManager").and_then(YamlValue::as_str);
        let parsed = pm.and_then(parse_pnpm_package_manager_version);
        match parsed {
            Some(v) if is_in_range(v, PNPM_ISOLATED_VERSIONS.0, PNPM_ISOLATED_VERSIONS.1) => {
                Some(v.to_string())
            }
            _ => {
                let writer = pm.unwrap_or("an unknown agent");
                return Err(ReaderError::Unsupported(format!(
                    "{} is written by {writer}, only pnpm >={} <{} is supported",
                    modules_dir.join(".modules.yaml").display(),
                    PNPM_ISOLATED_VERSIONS.0,
                    PNPM_ISOLATED_VERSIONS.1,
                )));
            }
        }
    } else {
        None
    };

    let settings = modules.unwrap_or(YamlValue::Null);
    let workspace_state: PnpmWorkspaceState = match workspace_state_text {
        Some(text) => crate::json::from_str(&text)?,
        None => PnpmWorkspaceState::default(),
    };

    let root_spelling = RootSpelling::new(real_root.clone()).await;
    let virtual_store_rel = settings
        .get("virtualStoreDir")
        .and_then(YamlValue::as_str)
        .unwrap_or(".pnpm");
    let virtual_store_dir = resolve_path(&modules_dir, virtual_store_rel);
    let resolved_vs = realpath(&virtual_store_dir)
        .await
        .unwrap_or(virtual_store_dir);
    let store_dir = root_spelling.to_root(&resolved_vs);

    let mut store = VirtualStore::new(store_dir.clone(), version.clone(), &settings, &lock);
    let manifests = ManifestReader::new();

    let includes_optional = settings
        .get("included")
        .and_then(|v| v.get("optionalDependencies"))
        .and_then(YamlValue::as_bool)
        != Some(false);

    let importer_fields: Vec<&str> = DEPENDENCY_FIELDS
        .iter()
        .copied()
        .filter(|&f| includes_optional || f != "optionalDependencies")
        .collect();
    let snapshot_fields: Vec<&str> = SNAPSHOT_FIELDS
        .iter()
        .copied()
        .filter(|&f| includes_optional || f != "optionalDependencies")
        .collect();

    let mut projects: HashMap<PathBuf, String> = HashMap::new();
    for (dir, proj) in &workspace_state.projects {
        if let Some(ref name) = proj.name {
            projects.insert(
                root_spelling.to_root(&normalize_lexical(Path::new(dir))),
                name.clone(),
            );
        }
    }

    let filtered = workspace_state.filtered_install;
    let mut pending: Vec<(PathBuf, LinkSpec)> = Vec::new();
    let mut root_dependencies: Vec<String> = Vec::new();
    let mut edges: Vec<(String, String)> = Vec::new();

    let enqueue_from_records = |pending: &mut Vec<(PathBuf, LinkSpec)>,
                                location: PathBuf,
                                dir: &Path,
                                alias: &str,
                                reference: Option<&str>,
                                store: &mut VirtualStore,
                                need_loc: bool|
     -> Option<String> {
        let reference = reference?;
        if let Some(rel) = reference.strip_prefix("link:") {
            let loc_rel = need_loc.then(|| relative_posix(&real_root, &location));
            pending.push((
                location,
                LinkSpec::Linked {
                    target_path: resolve_path(dir, rel),
                    alias: alias.to_string(),
                },
            ));
            loc_rel
        } else {
            let dep_path = ref_to_relative(reference, alias);
            if let Some(entry) = store.get_entry(&dep_path) {
                let target_rel =
                    need_loc.then(|| relative_posix(&real_root, Path::new(&entry.target.realpath)));
                pending.push((
                    location,
                    LinkSpec::StoreTarget {
                        target: entry.target,
                    },
                ));
                target_rel
            } else {
                None
            }
        }
    };

    let importers = lock
        .get("importers")
        .and_then(YamlValue::as_map)
        .unwrap_or(&[]);

    for (id, importer) in importers {
        let dir = resolve_path(&real_root, id);
        let track_root = collect_graph && id == ".";
        for &field in &importer_fields {
            let Some(deps) = importer.get(field).and_then(YamlValue::as_map) else {
                continue;
            };
            for (alias, dep_val) in deps {
                let location = dir.join("node_modules").join(alias);
                if filtered {
                    if track_root {
                        root_dependencies.push(relative_posix(&real_root, &location));
                    }
                    pending.push((
                        location,
                        LinkSpec::FromLink {
                            alias: alias.clone(),
                        },
                    ));
                } else if let Some(target_loc) = enqueue_from_records(
                    &mut pending,
                    location,
                    &dir,
                    alias,
                    reference_of(dep_val),
                    &mut store,
                    track_root,
                ) {
                    root_dependencies.push(target_loc);
                }
            }
        }
    }

    if let Some(snapshots) = lock.get("snapshots").and_then(YamlValue::as_map) {
        for (dep_path, snapshot) in snapshots {
            let Some(entry) = store.get_entry(dep_path) else {
                continue;
            };
            let self_path = PathBuf::from(&entry.target.realpath);
            let parent_loc = collect_graph.then(|| relative_posix(&real_root, &self_path));
            pending.push((self_path, LinkSpec::Direct(entry.target.clone())));
            for &field in &snapshot_fields {
                let Some(deps) = snapshot.get(field).and_then(YamlValue::as_map) else {
                    continue;
                };
                for (alias, ref_val) in deps {
                    if alias == &entry.target.name {
                        continue;
                    }
                    let location = entry.dependencies_location.join(alias);
                    if let Some(child_loc) = enqueue_from_records(
                        &mut pending,
                        location,
                        &real_root,
                        alias,
                        ref_val.as_str(),
                        &mut store,
                        collect_graph,
                    ) && let Some(ref parent_loc) = parent_loc
                    {
                        edges.push((parent_loc.clone(), child_loc));
                    }
                }
            }
        }
    }

    let hoist_folder = |ht: HoistType| match ht {
        HoistType::Public => modules_dir.clone(),
        HoistType::Private => store_dir.join("node_modules"),
    };

    if let Some(ref ver) = version
        && compare_versions(ver, "11.0.0") < 0.0
        && workspace_state.settings.hoist_workspace_packages
    {
        let public_patterns = string_vec(settings.get("publicHoistPattern"));
        let private_patterns = string_vec(settings.get("hoistPattern"));

        let mut taken: HashSet<String> = HashSet::new();
        if let Some((_, root_importer)) = importers.iter().find(|(id, _)| id == ".") {
            for field in DEPENDENCY_FIELDS {
                if let Some(deps) = root_importer.get(field).and_then(YamlValue::as_map) {
                    for (alias, dep_val) in deps {
                        if !reference_of(dep_val).is_some_and(|r| r.starts_with("link:")) {
                            taken.insert(alias.to_lowercase());
                        }
                    }
                }
            }
        }
        if let Some(hd) = settings
            .get("hoistedDependencies")
            .and_then(YamlValue::as_map)
        {
            for (_, aliases) in hd {
                if let Some(alias_map) = aliases.as_map() {
                    for (alias, _) in alias_map {
                        taken.insert(alias.to_lowercase());
                    }
                }
            }
        }

        for (dir, name) in &projects {
            if dir == &real_root || taken.contains(&name.to_lowercase()) {
                continue;
            }
            let Some(ht) = hoist_type_for(&public_patterns, &private_patterns, name) else {
                continue;
            };
            let location = hoist_folder(ht).join(name);
            if filtered {
                pending.push((
                    location,
                    LinkSpec::FromLink {
                        alias: name.clone(),
                    },
                ));
            } else {
                pending.push((
                    location,
                    LinkSpec::Linked {
                        target_path: dir.clone(),
                        alias: name.clone(),
                    },
                ));
            }
        }
    }

    let importer_keys: HashSet<&str> = importers.iter().map(|(id, _)| id.as_str()).collect();
    if let Some(hd) = settings
        .get("hoistedDependencies")
        .and_then(YamlValue::as_map)
    {
        for (key, aliases) in hd {
            let Some(alias_map) = aliases.as_map() else {
                continue;
            };
            for (alias, type_val) in alias_map {
                let ht = match type_val.as_str() {
                    Some("public") => HoistType::Public,
                    Some("private") => HoistType::Private,
                    _ => continue,
                };
                let location = hoist_folder(ht).join(alias);
                if importer_keys.contains(key.as_str()) {
                    pending.push((
                        location,
                        LinkSpec::Linked {
                            target_path: resolve_path(&real_root, key),
                            alias: alias.clone(),
                        },
                    ));
                } else if let Some(entry) = store.get_entry(key) {
                    pending.push((
                        location,
                        LinkSpec::StoreTarget {
                            target: entry.target,
                        },
                    ));
                }
            }
        }
    }

    let store = Arc::new(store);
    let projects = Arc::new(projects);
    let root_spelling = Arc::new(root_spelling);
    let resolved_stores: Arc<Mutex<HashMap<PathBuf, Arc<OnceCell<PathBuf>>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let futs = pending.into_iter().map(|(location, spec)| {
        let store = Arc::clone(&store);
        let projects = Arc::clone(&projects);
        let root_spelling = Arc::clone(&root_spelling);
        let manifests = manifests.clone();
        let resolved_stores = Arc::clone(&resolved_stores);
        async move {
            let target = match spec {
                LinkSpec::Direct(t) => Some(t),
                LinkSpec::FromLink { alias } => {
                    let real_dir = realpath(&location).await.ok()?;
                    let manifest = manifests.read_manifest(&real_dir).await;
                    let local = store.is_local(&root_spelling.to_root(&real_dir));
                    Some(Target {
                        name: manifest
                            .as_ref()
                            .and_then(|m| m.name.clone())
                            .unwrap_or(alias),
                        version: manifest.and_then(|m| m.version),
                        realpath: real_dir.to_string_lossy().into_owned(),
                        local,
                    })
                }
                LinkSpec::Linked { target_path, alias } => {
                    let real_dir = match realpath(&location).await {
                        Ok(p) => p,
                        Err(_) => realpath(&target_path).await.unwrap_or(target_path),
                    };
                    let name = match projects.get(&root_spelling.to_root(&real_dir)) {
                        Some(n) => n.clone(),
                        None => manifests.read_name(&real_dir).await.unwrap_or(alias),
                    };
                    Some(Target {
                        name,
                        version: None,
                        realpath: real_dir.to_string_lossy().into_owned(),
                        local: true,
                    })
                }
                LinkSpec::StoreTarget { target } => {
                    #[cfg(windows)]
                    {
                        resolve_windows_store_target(
                            &location,
                            target,
                            &store.store_dir,
                            &root_spelling,
                            &resolved_stores,
                        )
                        .await
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = &resolved_stores;
                        Some(target)
                    }
                }
            };
            target.map(|t| (location, t))
        }
    });

    for item in run_bounded(CONCURRENCY_LIMIT, futs)
        .await
        .into_iter()
        .flatten()
    {
        let (location, target) = item;
        insert_isolated_target(&mut state, &real_root, &location, target);
    }

    Ok(Some(PnpmIsolatedCore {
        real_root,
        state,
        root_dependencies,
        edges,
    }))
}

/// Read the install state of a pnpm isolated layout from `node_modules/.modules.yaml`,
/// `node_modules/.pnpm/lock.yaml`, and `node_modules/.pnpm-workspace-state-v1.json`.
pub async fn read_pnpm_isolated_state(root: &Path) -> Result<InstallState, ReaderError> {
    Ok(read_pnpm_isolated_core(root, false)
        .await?
        .map(|core| core.state)
        .unwrap_or_default())
}

/// Read the install state and dependency graph of a pnpm isolated layout from
/// `node_modules/.modules.yaml`, `node_modules/.pnpm/lock.yaml`,
/// `node_modules/.pnpm-workspace-state-v1.json`, and root `package.json`.
pub async fn read_pnpm_isolated_graph(root: &Path) -> Result<InstallGraph, ReaderError> {
    let Some(PnpmIsolatedCore {
        real_root,
        state,
        mut root_dependencies,
        edges,
    }) = read_pnpm_isolated_core(root, true).await?
    else {
        return Ok(InstallGraph::default());
    };

    // Merge root package.json direct dependencies as fallback when importers lacks entries.
    if root_dependencies.is_empty() {
        for dep_name in read_root_dependency_names(&real_root).await? {
            let candidate = posix_join("node_modules", &dep_name);
            if let Some(pkg) = state.get(&candidate) {
                let canonical = relative_posix(&real_root, Path::new(&pkg.realpath));
                if state.contains_key(&canonical) {
                    root_dependencies.push(canonical);
                } else {
                    root_dependencies.push(candidate);
                }
            }
        }
    }

    // Remap root dependencies (e.g. raw symlinks from `filteredInstall: true`) to canonical
    // `.pnpm` store keys when present in `state`, preserving fallback locations for `link:`
    // workspace deps and missing filtered-out symlinks, and deduplicate in O(1) amortized time.
    let mut seen_roots: HashSet<String> = HashSet::with_capacity(root_dependencies.len());
    let mut canonical_roots: Vec<String> = Vec::with_capacity(root_dependencies.len());
    for loc in root_dependencies {
        let resolved = state
            .get(&loc)
            .map(|pkg| relative_posix(&real_root, Path::new(&pkg.realpath)))
            .filter(|canonical| state.contains_key(canonical))
            .unwrap_or(loc);
        if seen_roots.insert(resolved.clone()) {
            canonical_roots.push(resolved);
        }
    }
    let root_dependencies = canonical_roots;

    Ok(InstallGraph {
        state,
        root_dependencies,
        edges,
    })
}

use std::path::{Path, PathBuf};

use crate::files::{
    CONCURRENCY_LIMIT, Locator, ManifestReader, posix_join, resolve_path, run_bounded_map,
};
use crate::readers::{ReaderError, read_root_dependency_names, resolve_hoisted_dep};
use crate::state::{InstallGraph, InstallState, PackageState, split_name};
use crate::yaml::YamlValue;

use super::patterns::{DEPENDENCY_FIELDS, SNAPSHOT_FIELDS, read_records, reference_of};

struct PnpmHoistedCore {
    state: InstallState,
    lock: YamlValue,
    hoisted_dep_paths: Vec<(String, String)>,
}

async fn read_pnpm_hoisted_core(
    root: &Path,
    collect_graph_inputs: bool,
) -> Result<Option<PnpmHoistedCore>, ReaderError> {
    let mut state = InstallState::new();
    let (modules, lock) = read_records(root).await?;
    let Some(modules) = modules else {
        return Ok(None);
    };
    let lock = lock.unwrap_or(YamlValue::Null);
    let locate = Locator::new(root).await;
    let manifests = ManifestReader::new();

    enum PnpmHoistedItem {
        Hoisted {
            location: String,
            name: String,
            version: Option<String>,
            resolution: String,
            local: bool,
        },
        Link {
            location: String,
            dep_name: String,
            reference: String,
            target: PathBuf,
        },
    }

    let mut items = Vec::new();
    let mut hoisted_dep_paths: Vec<(String, String)> = Vec::new();

    if let Some(hoisted_locations) = modules.get("hoistedLocations").and_then(YamlValue::as_map) {
        let packages = lock.get("packages");
        for (dep_path, locs_val) in hoisted_locations {
            let key = dep_path.split('(').next().unwrap_or(dep_path.as_str());
            let (name, version) = split_name(key);
            let resolution_val = packages
                .and_then(|p| p.get(key))
                .and_then(|p| p.get("resolution"));
            let is_dir = resolution_val
                .and_then(|r| r.get("type"))
                .and_then(YamlValue::as_str)
                == Some("directory");
            let local = is_dir || version.starts_with("file:") || version.starts_with("link:");
            let res_json = match resolution_val {
                Some(v) => v.to_json_string(),
                None => "null".to_string(),
            };
            let resolution = format!("{dep_path} {res_json}");
            let ver = if version.contains(':') {
                None
            } else {
                Some(version)
            };

            if let Some(locs) = locs_val.as_seq() {
                for loc_val in locs {
                    let Some(location) = loc_val.as_str() else {
                        continue;
                    };
                    if collect_graph_inputs {
                        hoisted_dep_paths.push((dep_path.clone(), location.to_string()));
                    }
                    items.push(PnpmHoistedItem::Hoisted {
                        location: location.to_string(),
                        name: name.clone(),
                        version: ver.clone(),
                        resolution: resolution.clone(),
                        local,
                    });
                }
            }
        }
    }

    if let Some(importers) = lock.get("importers").and_then(YamlValue::as_map) {
        for (importer, data) in importers {
            for field in DEPENDENCY_FIELDS {
                let Some(deps) = data.get(field).and_then(YamlValue::as_map) else {
                    continue;
                };
                for (dep_name, dep_val) in deps {
                    let Some(reference) = reference_of(dep_val) else {
                        continue;
                    };
                    let Some(rel_target) = reference.strip_prefix("link:") else {
                        continue;
                    };
                    let location = posix_join(&posix_join(importer, "node_modules"), dep_name);
                    let target = resolve_path(&resolve_path(root, importer), rel_target);
                    items.push(PnpmHoistedItem::Link {
                        location,
                        dep_name: dep_name.clone(),
                        reference: reference.to_string(),
                        target,
                    });
                }
            }
        }
    }

    for (location, pkg) in run_bounded_map(CONCURRENCY_LIMIT, items, |item| {
        let locate = &locate;
        let manifests = &manifests;
        async move {
            match item {
                PnpmHoistedItem::Hoisted {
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
                PnpmHoistedItem::Link {
                    location,
                    dep_name,
                    reference,
                    target,
                } => {
                    let name = manifests.read_name(&target).await.unwrap_or(dep_name);
                    let realpath = locate.locate(&location, true).await;
                    (
                        location,
                        PackageState {
                            name,
                            version: None,
                            resolution: reference,
                            local: true,
                            realpath,
                        },
                    )
                }
            }
        }
    })
    .await
    {
        state.insert(location, pkg);
    }

    Ok(Some(PnpmHoistedCore {
        state,
        lock,
        hoisted_dep_paths,
    }))
}

/// Read the install state of a pnpm hoisted layout from `node_modules/.modules.yaml`.
pub async fn read_pnpm_hoisted_state(root: &Path) -> Result<InstallState, ReaderError> {
    Ok(read_pnpm_hoisted_core(root, false)
        .await?
        .map(|core| core.state)
        .unwrap_or_default())
}

/// Read the install state and dependency graph of a pnpm hoisted layout from
/// `node_modules/.modules.yaml`, `node_modules/.pnpm/lock.yaml`, and root `package.json`.
pub async fn read_pnpm_hoisted_graph(root: &Path) -> Result<InstallGraph, ReaderError> {
    let Some(PnpmHoistedCore {
        state,
        lock,
        hoisted_dep_paths,
    }) = read_pnpm_hoisted_core(root, true).await?
    else {
        return Ok(InstallGraph::default());
    };

    let mut root_dep_names = read_root_dependency_names(root).await?;
    if let Some(importers) = lock.get("importers").and_then(YamlValue::as_map)
        && let Some((_, root_importer)) = importers.iter().find(|(id, _)| id == ".")
    {
        for field in DEPENDENCY_FIELDS {
            if let Some(deps) = root_importer.get(field).and_then(YamlValue::as_map) {
                for (dep_name, _) in deps {
                    root_dep_names.insert(dep_name.clone());
                }
            }
        }
    }

    let mut root_dependencies = Vec::new();
    for dep_name in root_dep_names {
        let candidate = posix_join("node_modules", &dep_name);
        if state.contains_key(&candidate) {
            root_dependencies.push(candidate);
        }
    }

    let snapshots = lock.get("snapshots");
    let packages = lock.get("packages");
    let mut edges = Vec::new();
    for (dep_path, parent_loc) in hoisted_dep_paths {
        if !state.contains_key(&parent_loc) {
            continue;
        }
        let base_key = dep_path.split('(').next().unwrap_or(dep_path.as_str());
        let record = snapshots
            .and_then(|s| s.get(&dep_path))
            .or_else(|| packages.and_then(|p| p.get(&dep_path)))
            .or_else(|| packages.and_then(|p| p.get(base_key)));
        let Some(record) = record else {
            continue;
        };
        for field in SNAPSHOT_FIELDS {
            let Some(deps) = record.get(field).and_then(YamlValue::as_map) else {
                continue;
            };
            for (alias, _) in deps {
                if let Some(child_loc) = resolve_hoisted_dep(&parent_loc, alias, &state) {
                    edges.push((parent_loc.clone(), child_loc));
                }
            }
        }
    }

    Ok(InstallGraph {
        state,
        root_dependencies,
        edges,
    })
}

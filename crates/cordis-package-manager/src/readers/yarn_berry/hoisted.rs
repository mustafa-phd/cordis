use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use crate::files::{
    CONCURRENCY_LIMIT, Locator, ManifestReader, posix_join, read_text, resolve_path,
    run_bounded_map,
};
use crate::readers::{
    PackageDepsManifest, ReaderError, read_root_dependency_names, resolve_hoisted_dep,
};
use crate::state::{InstallGraph, InstallState, PackageState, split_name};
use crate::yaml::{YamlValue, parse_yaml};

/// Strip `virtual:<hash>#` prefix from a Yarn virtual reference without regex.
pub(super) fn devirtualize(reference: &str) -> &str {
    if let Some(rest) = reference.strip_prefix("virtual:")
        && let Some(hash_idx) = rest.find('#')
    {
        return &rest[hash_idx + 1..];
    }
    reference
}

fn is_local_reference(reference: &str) -> bool {
    reference.starts_with("workspace:")
        || reference.starts_with("file:")
        || reference.starts_with("link:")
        || reference.starts_with("portal:")
}

struct YarnBerryHoistedCore {
    state: InstallState,
    loc_to_locator: Vec<(String, String)>,
}

async fn read_yarn_berry_hoisted_core(
    root: &Path,
    collect_locators: bool,
) -> Result<Option<YarnBerryHoistedCore>, ReaderError> {
    let mut state = InstallState::new();
    let Some(text) = read_text(&resolve_path(root, "node_modules/.yarn-state.yml")).await? else {
        return Ok(None);
    };
    let doc = parse_yaml(&text)?;
    let Some(entries) = doc.as_map() else {
        return Ok(None);
    };

    struct YarnHoistedItem {
        location: String,
        locator: String,
        ident: String,
        version: Option<String>,
        local: bool,
    }

    let locate = Locator::new(root).await;
    let manifests = ManifestReader::new();
    let mut items = Vec::new();
    let mut loc_to_locator: Vec<(String, String)> = Vec::new();

    for (locator, entry) in entries {
        if locator == "__metadata" {
            continue;
        }
        let (ident, raw) = split_name(locator);
        let reference = devirtualize(&raw);
        let local = is_local_reference(reference);
        let version = reference
            .strip_prefix("npm:")
            .map(|rest| rest.split("::").next().unwrap_or(rest).to_string());

        let Some(locs) = entry.get("locations").and_then(YamlValue::as_seq) else {
            continue;
        };
        for loc_val in locs {
            let Some(location) = loc_val.as_str() else {
                continue;
            };
            if location.is_empty() {
                continue;
            }
            if collect_locators {
                loc_to_locator.push((location.to_string(), locator.clone()));
            }
            items.push(YarnHoistedItem {
                location: location.to_string(),
                locator: locator.clone(),
                ident: ident.clone(),
                version: version.clone(),
                local,
            });
        }
    }

    for (location, pkg) in run_bounded_map(CONCURRENCY_LIMIT, items, |item| {
        let locate = &locate;
        let manifests = &manifests;
        async move {
            let name = if item.local {
                let abs_loc = resolve_path(root, &item.location);
                manifests.read_name(&abs_loc).await.unwrap_or(item.ident)
            } else {
                item.ident
            };
            let realpath = locate.locate(&item.location, item.local).await;
            (
                item.location,
                PackageState {
                    name,
                    version: item.version,
                    resolution: item.locator,
                    local: item.local,
                    realpath,
                },
            )
        }
    })
    .await
    {
        state.insert(location, pkg);
    }

    Ok(Some(YarnBerryHoistedCore {
        state,
        loc_to_locator,
    }))
}

/// Read the install state of Yarn Berry's `node-modules` linker from `node_modules/.yarn-state.yml`.
pub async fn read_yarn_berry_hoisted_state(root: &Path) -> Result<InstallState, ReaderError> {
    Ok(read_yarn_berry_hoisted_core(root, false)
        .await?
        .map(|core| core.state)
        .unwrap_or_default())
}

/// Read the install state and dependency graph of Yarn Berry's `node-modules` linker from
/// `node_modules/.yarn-state.yml`, `yarn.lock`, and `package.json`.
pub async fn read_yarn_berry_hoisted_graph(root: &Path) -> Result<InstallGraph, ReaderError> {
    let Some(YarnBerryHoistedCore {
        state,
        loc_to_locator,
    }) = read_yarn_berry_hoisted_core(root, true).await?
    else {
        return Ok(InstallGraph::default());
    };

    let mut lock_deps: HashMap<String, Vec<String>> = HashMap::new();
    if let Some(lock_text) = read_text(&resolve_path(root, "yarn.lock")).await?
        && let Ok(lock_doc) = parse_yaml(&lock_text)
        && let Some(lock_entries) = lock_doc.as_map()
    {
        for (key, entry) in lock_entries {
            if key == "__metadata" {
                continue;
            }
            let Some(resolution) = entry.get("resolution").and_then(YamlValue::as_str) else {
                continue;
            };
            let mut dep_names = BTreeSet::new();
            for field in ["dependencies", "optionalDependencies", "peerDependencies"] {
                if let Some(deps) = entry.get(field).and_then(YamlValue::as_map) {
                    for (dep_name, _) in deps {
                        dep_names.insert(dep_name.clone());
                    }
                }
            }
            if !dep_names.is_empty() {
                lock_deps.insert(resolution.to_string(), dep_names.into_iter().collect());
            }
        }
    }

    let root_dep_names = read_root_dependency_names(root).await?;
    let mut root_dependencies = Vec::new();
    for dep_name in root_dep_names {
        let candidate = posix_join("node_modules", &dep_name);
        if state.contains_key(&candidate) {
            root_dependencies.push(candidate);
        }
    }

    let mut dep_lists: Vec<Vec<String>> = vec![Vec::new(); loc_to_locator.len()];
    let mut fallback_items: Vec<(usize, String)> = Vec::new();
    for (idx, (parent_loc, locator)) in loc_to_locator.iter().enumerate() {
        let (ident, raw) = split_name(locator);
        let devirt_locator = format!("{ident}@{}", devirtualize(&raw));
        if let Some(deps) = lock_deps
            .get(locator)
            .or_else(|| lock_deps.get(&devirt_locator))
        {
            dep_lists[idx] = deps.clone();
        } else {
            fallback_items.push((idx, parent_loc.clone()));
        }
    }

    if !fallback_items.is_empty() {
        let fallback_results = run_bounded_map(
            CONCURRENCY_LIMIT,
            fallback_items,
            |(idx, parent_loc)| async move {
                let path = resolve_path(root, &parent_loc).join("package.json");
                let res = match read_text(&path).await {
                    Ok(Some(pkg_json)) => {
                        Ok(crate::json::from_str::<PackageDepsManifest>(&pkg_json)
                            .map(PackageDepsManifest::runtime_dependency_names)
                            .unwrap_or_default())
                    }
                    Ok(None) => Ok(Vec::new()),
                    Err(err) => Err(ReaderError::Io(err)),
                };
                (idx, res)
            },
        )
        .await;

        let mut first_err: Option<(usize, ReaderError)> = None;
        for (idx, res) in fallback_results {
            match res {
                Ok(deps) => dep_lists[idx] = deps,
                Err(err) => {
                    if first_err
                        .as_ref()
                        .is_none_or(|(prev_idx, _)| idx < *prev_idx)
                    {
                        first_err = Some((idx, err));
                    }
                }
            }
        }
        if let Some((_, err)) = first_err {
            return Err(err);
        }
    }

    let mut edges = Vec::new();
    for ((parent_loc, _), dep_names) in loc_to_locator.into_iter().zip(dep_lists) {
        for dep_name in dep_names {
            if let Some(child_loc) = resolve_hoisted_dep(&parent_loc, &dep_name, &state) {
                edges.push((parent_loc.clone(), child_loc));
            }
        }
    }

    Ok(InstallGraph {
        state,
        root_dependencies,
        edges,
    })
}

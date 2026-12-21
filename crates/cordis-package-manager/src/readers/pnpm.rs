//! pnpm hoisted and isolated install-state readers (`.modules.yaml`, `.pnpm/lock.yaml`,
//! and `.pnpm-workspace-state-v1.json`), using linear-time wildcard matching without regex.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;
use tokio::sync::{Mutex, OnceCell};

use crate::files::{
    CONCURRENCY_LIMIT, Locator, ManifestReader, RootSpelling, is_within, normalize_lexical,
    posix_join, read_text, realpath, resolve_path, run_bounded, run_bounded_map,
};
use crate::pnpm_path::{
    dep_path_to_filename, may_be_file_directory, parse_dep_path, ref_to_relative,
};
use crate::readers::{ReaderError, read_root_dependency_names, resolve_hoisted_dep};
use crate::state::{
    InstallGraph, InstallState, PackageState, Target, insert_isolated_target, relative_posix,
    split_name,
};
use crate::version::{compare_versions, is_in_range};
use crate::yaml::{YamlValue, parse_yaml};

/// Supported pnpm version range `[min, max)` for isolated layout reading.
pub const PNPM_ISOLATED_VERSIONS: (&str, &str) = ("10.0.0", "12.0.0");

const DEPENDENCY_FIELDS: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];
const SNAPSHOT_FIELDS: [&str; 2] = ["dependencies", "optionalDependencies"];

/// Linear-time wildcard glob matcher where `*` matches any sequence of bytes
/// and all other characters match literally (replaces `new RegExp(...)` without regex).
pub fn wildcard_match(pattern: &str, input: &str) -> bool {
    let p = pattern.as_bytes();
    let s = input.as_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si: usize = 0;

    while si < s.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_si = si;
        } else if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Match an alias against pnpm hoist patterns (matching `@pnpm/config.matcher` without regex).
pub fn matches_hoist_patterns(patterns: &[String], input: &str) -> bool {
    if patterns.is_empty() {
        return false;
    }

    if !patterns.iter().any(|p| !p.starts_with('!')) {
        return !patterns.iter().any(|p| {
            p.strip_prefix('!')
                .is_some_and(|neg| wildcard_match(neg, input))
        });
    }

    let mut matched = false;
    for pat in patterns {
        if let Some(neg) = pat.strip_prefix('!') {
            if matched && wildcard_match(neg, input) {
                matched = false;
            }
        } else if !matched && wildcard_match(pat, input) {
            matched = true;
        }
    }
    matched
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoistType {
    Public,
    Private,
}

fn hoist_type_for(
    public_patterns: &[String],
    private_patterns: &[String],
    alias: &str,
) -> Option<HoistType> {
    if matches_hoist_patterns(public_patterns, alias) {
        Some(HoistType::Public)
    } else if matches_hoist_patterns(private_patterns, alias) {
        Some(HoistType::Private)
    } else {
        None
    }
}

/// Extract leading `major.minor.patch` from `pnpm@<major>.<minor>.<patch>...` without regex.
fn parse_pnpm_package_manager_version(spec: &str) -> Option<&str> {
    let rest = spec.strip_prefix("pnpm@")?;
    let bytes = rest.as_bytes();
    let mut i = 0;
    for seg in 0..3 {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return None;
        }
        if seg < 2 {
            if bytes.get(i) != Some(&b'.') {
                return None;
            }
            i += 1;
        }
    }
    Some(&rest[..i])
}

fn reference_of(value: &YamlValue) -> Option<&str> {
    match value {
        YamlValue::String(s) => Some(s.as_str()),
        YamlValue::Map(_) => value.get("version").and_then(YamlValue::as_str),
        _ => None,
    }
}

async fn read_records(root: &Path) -> Result<(Option<YamlValue>, Option<YamlValue>), ReaderError> {
    let modules_path = root.join("node_modules/.modules.yaml");
    let lock_path = root.join("node_modules/.pnpm/lock.yaml");
    let (modules_text, lock_text) =
        tokio::try_join!(read_text(&modules_path), read_text(&lock_path),)?;
    let modules = match modules_text {
        Some(text) => Some(parse_yaml(&text)?),
        None => None,
    };
    let lock = match lock_text {
        Some(text) => Some(parse_yaml(&text)?),
        None => None,
    };
    Ok((modules, lock))
}

/// Read the install state of a pnpm hoisted layout from `node_modules/.modules.yaml`.
pub async fn read_pnpm_hoisted_state(root: &Path) -> Result<InstallState, ReaderError> {
    Ok(read_pnpm_hoisted_graph(root).await?.state)
}

/// Read the install state and dependency graph of a pnpm hoisted layout from
/// `node_modules/.modules.yaml`, `node_modules/.pnpm/lock.yaml`, and root `package.json`.
pub async fn read_pnpm_hoisted_graph(root: &Path) -> Result<InstallGraph, ReaderError> {
    let mut state = InstallState::new();
    let (modules, lock) = read_records(root).await?;
    let Some(modules) = modules else {
        return Ok(InstallGraph::default());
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
                    hoisted_dep_paths.push((dep_path.clone(), location.to_string()));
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

#[derive(Debug, Default, Deserialize)]
struct PnpmWorkspaceState {
    #[serde(default, rename = "filteredInstall")]
    filtered_install: bool,
    #[serde(default)]
    settings: PnpmWorkspaceSettings,
    #[serde(default)]
    projects: HashMap<String, PnpmWorkspaceProject>,
}

#[derive(Debug, Default, Deserialize)]
struct PnpmWorkspaceSettings {
    #[serde(default, rename = "hoistWorkspacePackages")]
    hoist_workspace_packages: bool,
}

#[derive(Debug, Default, Deserialize)]
struct PnpmWorkspaceProject {
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Clone)]
struct StoreEntry {
    directory: String,
    target: Target,
    dependencies_location: PathBuf,
}

struct VirtualStore {
    store_dir: PathBuf,
    version: Option<String>,
    max_length: usize,
    skipped: HashSet<String>,
    entries: HashMap<String, Option<StoreEntry>>,
    local_by_directory: HashMap<String, bool>,
}

impl VirtualStore {
    fn new(
        store_dir: PathBuf,
        version: Option<String>,
        modules: &YamlValue,
        lock: &YamlValue,
    ) -> Self {
        let max_length = modules
            .get("virtualStoreDirMaxLength")
            .and_then(YamlValue::as_usize)
            .unwrap_or(120);
        let skipped: HashSet<String> = modules
            .get("skipped")
            .and_then(YamlValue::as_seq)
            .map(|seq| {
                seq.iter()
                    .filter_map(YamlValue::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let mut store = Self {
            store_dir,
            version,
            max_length,
            skipped,
            entries: HashMap::new(),
            local_by_directory: HashMap::new(),
        };

        let mut all_dep_paths: Vec<String> = Vec::new();
        if let Some(snaps) = lock.get("snapshots").and_then(YamlValue::as_map) {
            all_dep_paths.extend(snaps.iter().map(|(k, _)| k.clone()));
        }
        if let Some(pkgs) = lock.get("packages").and_then(YamlValue::as_map) {
            all_dep_paths.extend(pkgs.iter().map(|(k, _)| k.clone()));
        }
        for dep_path in all_dep_paths {
            if let Some(entry) = store.describe(&dep_path) {
                store
                    .local_by_directory
                    .insert(entry.directory.clone(), entry.target.local);
            }
        }
        store
    }

    fn describe(&mut self, dep_path: &str) -> Option<StoreEntry> {
        if let Some(existing) = self.entries.get(dep_path) {
            return existing.clone();
        }
        let entry = self.version.as_deref().and_then(|ver| {
            let parsed = parse_dep_path(dep_path)?;
            let directory = dep_path_to_filename(ver, dep_path, self.max_length);
            let dependencies_location = self.store_dir.join(&directory).join("node_modules");
            let realpath = dependencies_location
                .join(&parsed.name)
                .to_string_lossy()
                .into_owned();
            Some(StoreEntry {
                directory,
                dependencies_location,
                target: Target {
                    name: parsed.name,
                    version: parsed.version,
                    realpath,
                    local: parsed.local,
                },
            })
        });
        self.entries.insert(dep_path.to_string(), entry.clone());
        entry
    }

    fn get_entry(&mut self, dep_path: &str) -> Option<StoreEntry> {
        if self.skipped.contains(dep_path) {
            return None;
        }
        self.describe(dep_path)
    }

    fn is_local(&self, real_dir: &Path) -> bool {
        if !is_within(real_dir, &self.store_dir) {
            return true;
        }
        let norm = normalize_lexical(real_dir);
        let Ok(rel) = norm.strip_prefix(&self.store_dir) else {
            return true;
        };
        let Some(first) = rel.components().next() else {
            return true;
        };
        let directory = first.as_os_str().to_string_lossy();
        if let Some(&local) = self.local_by_directory.get(directory.as_ref()) {
            return local;
        }
        may_be_file_directory(&directory, self.max_length)
    }
}

fn string_vec(value: Option<&YamlValue>) -> Vec<String> {
    value
        .and_then(YamlValue::as_seq)
        .map(|seq| {
            seq.iter()
                .filter_map(YamlValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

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

/// Read the install state of a pnpm isolated layout from `node_modules/.modules.yaml`,
/// `node_modules/.pnpm/lock.yaml`, and `node_modules/.pnpm-workspace-state-v1.json`.
pub async fn read_pnpm_isolated_state(root: &Path) -> Result<InstallState, ReaderError> {
    Ok(read_pnpm_isolated_graph(root).await?.state)
}

/// Read the install state and dependency graph of a pnpm isolated layout from
/// `node_modules/.modules.yaml`, `node_modules/.pnpm/lock.yaml`,
/// `node_modules/.pnpm-workspace-state-v1.json`, and root `package.json`.
pub async fn read_pnpm_isolated_graph(root: &Path) -> Result<InstallGraph, ReaderError> {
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
        return Ok(InstallGraph::default());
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
                                store: &mut VirtualStore|
     -> Option<String> {
        let reference = reference?;
        if let Some(rel) = reference.strip_prefix("link:") {
            let loc_rel = relative_posix(&real_root, &location);
            pending.push((
                location,
                LinkSpec::Linked {
                    target_path: resolve_path(dir, rel),
                    alias: alias.to_string(),
                },
            ));
            Some(loc_rel)
        } else {
            let dep_path = ref_to_relative(reference, alias);
            if let Some(entry) = store.get_entry(&dep_path) {
                let target_rel = relative_posix(&real_root, Path::new(&entry.target.realpath));
                pending.push((
                    location,
                    LinkSpec::StoreTarget {
                        target: entry.target,
                    },
                ));
                Some(target_rel)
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
        let is_root_importer = id == ".";
        for &field in &importer_fields {
            let Some(deps) = importer.get(field).and_then(YamlValue::as_map) else {
                continue;
            };
            for (alias, dep_val) in deps {
                let location = dir.join("node_modules").join(alias);
                if filtered {
                    if is_root_importer {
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
                ) && is_root_importer
                {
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
            let parent_loc = relative_posix(&real_root, &self_path);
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
                    ) {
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

#[cfg(windows)]
async fn resolve_windows_store_target(
    location: &Path,
    mut target: Target,
    store_dir: &Path,
    root_spelling: &RootSpelling,
    resolved_stores: &Arc<Mutex<HashMap<PathBuf, Arc<OnceCell<PathBuf>>>>>,
) -> Option<Target> {
    let Ok(link_target) = tokio::fs::read_link(location).await else {
        return Some(target);
    };
    if !link_target.is_absolute() {
        return Some(target);
    }
    let path = normalize_lexical(&link_target);
    let target_real = Path::new(&target.realpath);
    if root_spelling.to_root(&path) != normalize_lexical(target_real) {
        let resolved = realpath(location).await.unwrap_or(path);
        target.realpath = resolved.to_string_lossy().into_owned();
        return Some(target);
    }
    if let Ok(rel_within_store) = normalize_lexical(target_real).strip_prefix(store_dir) {
        let mut prefix = path.clone();
        for _ in rel_within_store.components() {
            prefix.pop();
        }
        let cell = {
            let mut guard = resolved_stores.lock().await;
            guard
                .entry(prefix.clone())
                .or_insert_with(|| Arc::new(OnceCell::new()))
                .clone()
        };
        let real_store = cell
            .get_or_init(|| async move { realpath(&prefix).await.unwrap_or(prefix) })
            .await;
        target.realpath = real_store
            .join(rel_within_store)
            .to_string_lossy()
            .into_owned();
    }
    Some(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn matches_pnpm_hoist_patterns_without_regex() {
        // Positive patterns
        assert!(matches_hoist_patterns(&["*".into()], "eslint"));
        assert!(matches_hoist_patterns(
            &["*eslint*".into()],
            "@scope/eslint-plugin"
        ));
        assert!(!matches_hoist_patterns(&["*eslint*".into()], "lodash"));
        assert!(matches_hoist_patterns(
            &["foo".into(), "bar*".into()],
            "bar-baz"
        ));
        assert!(!matches_hoist_patterns(
            &["foo".into(), "bar*".into()],
            "qux"
        ));

        // Mixed positive and negative patterns (order-sensitive)
        assert!(!matches_hoist_patterns(
            &["*".into(), "!@types/*".into()],
            "@types/node"
        ));
        assert!(matches_hoist_patterns(
            &["*".into(), "!@types/*".into()],
            "react"
        ));
        // Re-inclusion after negation
        assert!(matches_hoist_patterns(
            &["*".into(), "!@types/*".into(), "@types/node".into()],
            "@types/node"
        ));
        assert!(!matches_hoist_patterns(
            &["*".into(), "!@types/*".into(), "@types/node".into()],
            "@types/react"
        ));
        // Leading negation before positive match is skipped when unmatched
        assert!(matches_hoist_patterns(
            &["!@types/*".into(), "*".into()],
            "@types/node"
        ));
        // Negation when no positive pattern matched stays false
        assert!(!matches_hoist_patterns(
            &["*eslint*".into(), "!lodash".into()],
            "lodash"
        ));

        // Negation-only patterns match everything except ignored
        assert!(matches_hoist_patterns(&["!foo".into()], "bar"));
        assert!(!matches_hoist_patterns(&["!foo".into()], "foo"));
        assert!(!matches_hoist_patterns(
            &["!foo".into(), "!bar*".into()],
            "bar-baz"
        ));
        assert!(matches_hoist_patterns(
            &["!foo".into(), "!bar*".into()],
            "qux"
        ));

        // Empty patterns match nothing
        assert!(!matches_hoist_patterns(&[], "bar"));
    }

    #[tokio::test]
    async fn reads_pnpm_hoisted_and_isolated_states() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let hoisted_dir = std::env::temp_dir().join(format!(
            "cordis-pm-pnpm-hoisted-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(hoisted_dir.join("node_modules/.pnpm")).unwrap();
        std::fs::write(
            hoisted_dir.join("node_modules/.modules.yaml"),
            "hoistedLocations:\n  alpha@1.0.0:\n    - node_modules/alpha\n",
        )
        .unwrap();
        std::fs::write(
            hoisted_dir.join("node_modules/.pnpm/lock.yaml"),
            "packages:\n  alpha@1.0.0:\n    resolution:\n      integrity: sha512-a\n",
        )
        .unwrap();

        let hoisted = read_pnpm_hoisted_state(&hoisted_dir).await.unwrap();
        assert_eq!(hoisted["node_modules/alpha"].name, "alpha");
        assert_eq!(
            hoisted["node_modules/alpha"].version.as_deref(),
            Some("1.0.0")
        );
        assert!(!hoisted["node_modules/alpha"].local);
        let _ = std::fs::remove_dir_all(&hoisted_dir);

        let isolated_dir = std::env::temp_dir().join(format!(
            "cordis-pm-pnpm-isolated-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(isolated_dir.join("node_modules/.pnpm")).unwrap();
        std::fs::write(
            isolated_dir.join("node_modules/.modules.yaml"),
            "packageManager: pnpm@10.33.0\nvirtualStoreDirMaxLength: 120\n",
        )
        .unwrap();
        std::fs::write(
            isolated_dir.join("node_modules/.pnpm/lock.yaml"),
            "importers:\n  '.':\n    dependencies:\n      alpha:\n        version: 1.0.0\nsnapshots:\n  alpha@1.0.0: {}\n",
        )
        .unwrap();

        let isolated = read_pnpm_isolated_state(&isolated_dir).await.unwrap();
        assert_eq!(isolated["node_modules/alpha"].name, "alpha");
        assert_eq!(
            isolated["node_modules/alpha"].version.as_deref(),
            Some("1.0.0")
        );
        assert!(!isolated["node_modules/alpha"].local);
        assert!(isolated.contains_key("node_modules/.pnpm/alpha@1.0.0/node_modules/alpha"));
        let _ = std::fs::remove_dir_all(&isolated_dir);
    }

    #[tokio::test]
    async fn reads_pnpm_hoisted_and_isolated_dependency_graphs() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);

        // 1. Hoisted graph
        let hoisted_dir = std::env::temp_dir().join(format!(
            "cordis-pm-pnpm-hoisted-graph-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(hoisted_dir.join("node_modules/.pnpm")).unwrap();
        std::fs::write(
            hoisted_dir.join("package.json"),
            r#"{"name":"demo","dependencies":{"alpha":"^1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            hoisted_dir.join("node_modules/.modules.yaml"),
            "hoistedLocations:\n  alpha@1.0.0:\n    - node_modules/alpha\n  beta@2.0.0:\n    - node_modules/beta\n",
        )
        .unwrap();
        std::fs::write(
            hoisted_dir.join("node_modules/.pnpm/lock.yaml"),
            "importers:\n  '.':\n    dependencies:\n      alpha:\n        version: 1.0.0\npackages:\n  alpha@1.0.0:\n    resolution:\n      integrity: sha512-a\n  beta@2.0.0:\n    resolution:\n      integrity: sha512-b\nsnapshots:\n  alpha@1.0.0:\n    dependencies:\n      beta: 2.0.0\n  beta@2.0.0: {}\n",
        )
        .unwrap();

        let hoisted_graph = read_pnpm_hoisted_graph(&hoisted_dir).await.unwrap();
        let hoisted_idx = crate::state::PackageIndex::from_graph(hoisted_graph);
        let hoisted_why = hoisted_idx.why("beta");
        assert_eq!(hoisted_why.paths.len(), 1);
        assert!(hoisted_why.paths[0].reaches_root);
        let hoisted_names: Vec<&str> = hoisted_why.paths[0]
            .nodes
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        assert_eq!(hoisted_names, vec!["beta", "alpha"]);
        let _ = std::fs::remove_dir_all(&hoisted_dir);

        // 2. Isolated graph
        let isolated_dir = std::env::temp_dir().join(format!(
            "cordis-pm-pnpm-isolated-graph-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(isolated_dir.join("node_modules/.pnpm")).unwrap();
        std::fs::write(
            isolated_dir.join("package.json"),
            r#"{"name":"demo","dependencies":{"alpha":"^1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            isolated_dir.join("node_modules/.modules.yaml"),
            "packageManager: pnpm@10.33.0\nvirtualStoreDirMaxLength: 120\n",
        )
        .unwrap();
        std::fs::write(
            isolated_dir.join("node_modules/.pnpm/lock.yaml"),
            "importers:\n  '.':\n    dependencies:\n      alpha:\n        version: 1.0.0\nsnapshots:\n  alpha@1.0.0:\n    dependencies:\n      beta: 2.0.0\n  beta@2.0.0: {}\n",
        )
        .unwrap();

        let isolated_graph = read_pnpm_isolated_graph(&isolated_dir).await.unwrap();
        let isolated_idx = crate::state::PackageIndex::from_graph(isolated_graph);
        let isolated_why = isolated_idx.why("beta");
        assert_eq!(isolated_why.paths.len(), 1);
        assert!(isolated_why.paths[0].reaches_root);
        let isolated_names: Vec<&str> = isolated_why.paths[0]
            .nodes
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        assert_eq!(isolated_names, vec!["beta", "alpha"]);
        let _ = std::fs::remove_dir_all(&isolated_dir);
    }

    async fn create_dir_symlink(original: &Path, link: &Path) {
        #[cfg(unix)]
        tokio::fs::symlink(original, link).await.unwrap();
        #[cfg(windows)]
        tokio::fs::symlink_dir(original, link).await.unwrap();
    }

    #[tokio::test]
    async fn remaps_filtered_pnpm_root_dependencies_to_canonical_store_locations() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-pnpm-filtered-graph-{}-{seq}",
            std::process::id()
        ));

        let alpha_store = dir.join("node_modules/.pnpm/alpha@1.0.0/node_modules/alpha");
        let beta_store = dir.join("node_modules/.pnpm/beta@2.0.0/node_modules/beta");
        let local_pkg_dir = dir.join("packages/local-pkg");
        std::fs::create_dir_all(&alpha_store).unwrap();
        std::fs::create_dir_all(&beta_store).unwrap();
        std::fs::create_dir_all(&local_pkg_dir).unwrap();

        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"demo","dependencies":{"alpha":"^1.0.0","alpha-alias":"npm:alpha@^1.0.0","gamma":"^1.0.0","local-pkg":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(
            alpha_store.join("package.json"),
            r#"{"name":"alpha","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            beta_store.join("package.json"),
            r#"{"name":"beta","version":"2.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            local_pkg_dir.join("package.json"),
            r#"{"name":"local-pkg","version":"0.1.0"}"#,
        )
        .unwrap();

        std::fs::write(
            dir.join("node_modules/.modules.yaml"),
            "packageManager: pnpm@10.33.0\nvirtualStoreDirMaxLength: 120\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("node_modules/.pnpm-workspace-state-v1.json"),
            r#"{"filteredInstall":true}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("node_modules/.pnpm/lock.yaml"),
            concat!(
                "importers:\n",
                "  '.':\n",
                "    dependencies:\n",
                "      alpha:\n",
                "        version: 1.0.0\n",
                "      alpha-alias:\n",
                "        version: alpha@1.0.0\n",
                "      gamma:\n",
                "        version: 1.0.0\n",
                "      local-pkg:\n",
                "        version: link:packages/local-pkg\n",
                "snapshots:\n",
                "  alpha@1.0.0:\n",
                "    dependencies:\n",
                "      beta: 2.0.0\n",
                "  beta@2.0.0: {}\n",
                "  gamma@1.0.0: {}\n",
            ),
        )
        .unwrap();

        // Create real symlinks for alpha, duplicate alias alpha-alias, and local-pkg;
        // intentionally omit node_modules/gamma to simulate a filtered-out root symlink.
        create_dir_symlink(
            Path::new(".pnpm/alpha@1.0.0/node_modules/alpha"),
            &dir.join("node_modules/alpha"),
        )
        .await;
        create_dir_symlink(
            Path::new(".pnpm/alpha@1.0.0/node_modules/alpha"),
            &dir.join("node_modules/alpha-alias"),
        )
        .await;
        create_dir_symlink(
            Path::new("../packages/local-pkg"),
            &dir.join("node_modules/local-pkg"),
        )
        .await;

        let graph = read_pnpm_isolated_graph(&dir).await.unwrap();

        // Canonical store location appears once (deduplicated across alpha and alpha-alias),
        // missing filtered-out symlink and link: workspace dep preserve fallback locations.
        assert_eq!(
            graph.root_dependencies,
            vec![
                "node_modules/.pnpm/alpha@1.0.0/node_modules/alpha",
                "node_modules/gamma",
                "node_modules/local-pkg",
            ]
        );
        assert!(!graph.state.contains_key("node_modules/gamma"));
        assert!(graph.state.contains_key("node_modules/local-pkg"));

        let idx = crate::state::PackageIndex::from_graph(graph);

        // Transitive dependency beta traces back to canonical root dependency alpha.
        let beta_why = idx.why("beta");
        assert_eq!(beta_why.paths.len(), 1);
        assert!(beta_why.paths[0].reaches_root);
        let beta_names: Vec<&str> = beta_why.paths[0]
            .nodes
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        assert_eq!(beta_names, vec!["beta", "alpha"]);

        // Local link: workspace dependency remains a valid root dependency.
        let local_why = idx.why("local-pkg");
        assert_eq!(local_why.paths.len(), 1);
        assert!(local_why.paths[0].reaches_root);
        let local_names: Vec<&str> = local_why.paths[0]
            .nodes
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        assert_eq!(local_names, vec!["local-pkg"]);

        // Filtered-out root symlink gamma is safely ignored (not marked as a root node).
        let gamma_why = idx.why("gamma");
        assert_eq!(gamma_why.paths.len(), 1);
        assert!(!gamma_why.paths[0].reaches_root);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

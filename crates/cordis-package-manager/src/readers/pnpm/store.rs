use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::sync::Arc;

use serde::Deserialize;
#[cfg(windows)]
use tokio::sync::{Mutex, OnceCell};

#[cfg(windows)]
use crate::files::{RootSpelling, realpath};
use crate::files::{is_within, normalize_lexical};
use crate::pnpm_path::{dep_path_to_filename, may_be_file_directory, parse_dep_path};
use crate::state::Target;
use crate::yaml::YamlValue;

#[derive(Debug, Default, Deserialize)]
pub(super) struct PnpmWorkspaceState {
    #[serde(default, rename = "filteredInstall")]
    pub(super) filtered_install: bool,
    #[serde(default)]
    pub(super) settings: PnpmWorkspaceSettings,
    #[serde(default)]
    pub(super) projects: HashMap<String, PnpmWorkspaceProject>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct PnpmWorkspaceSettings {
    #[serde(default, rename = "hoistWorkspacePackages")]
    pub(super) hoist_workspace_packages: bool,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct PnpmWorkspaceProject {
    #[serde(default)]
    pub(super) name: Option<String>,
}

#[derive(Debug, Clone)]
pub(super) struct StoreEntry {
    pub(super) directory: String,
    pub(super) target: Target,
    pub(super) dependencies_location: PathBuf,
}

pub(super) struct VirtualStore {
    pub(super) store_dir: PathBuf,
    version: Option<String>,
    max_length: usize,
    skipped: HashSet<String>,
    entries: HashMap<String, Option<StoreEntry>>,
    local_by_directory: HashMap<String, bool>,
}

impl VirtualStore {
    pub(super) fn new(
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

    pub(super) fn get_entry(&mut self, dep_path: &str) -> Option<StoreEntry> {
        if self.skipped.contains(dep_path) {
            return None;
        }
        self.describe(dep_path)
    }

    pub(super) fn is_local(&self, real_dir: &Path) -> bool {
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

#[cfg(windows)]
pub(super) async fn resolve_windows_store_target(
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

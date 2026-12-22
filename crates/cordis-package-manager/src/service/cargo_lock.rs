use std::collections::{BTreeMap, HashMap};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use cargo_lock::{Lockfile, Package, SourceId};
use tokio::io::AsyncReadExt;

use crate::state::{InstallGraph, InstallState, PackageState};

use super::PackageManagerError;

/// Standard filename for Cargo lockfiles.
pub const CARGO_LOCK_FILENAME: &str = "Cargo.lock";

/// Default maximum `Cargo.lock` size allowed before reading (16 MiB).
pub const DEFAULT_MAX_LOCKFILE_BYTES: u64 = 16 * 1024 * 1024;

/// Normalize a path string to forward slashes without trailing separators.
fn normalize_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    if raw.len() > 1 {
        raw.trim_end_matches('/').to_owned()
    } else {
        raw
    }
}

/// Build a deterministic `resolution` identifier from package metadata, source, and checksum.
fn format_resolution(pkg: &Package) -> String {
    match (&pkg.source, &pkg.checksum) {
        (Some(source), Some(checksum)) => {
            format!("{}@{} ({source}#{checksum})", pkg.name, pkg.version)
        }
        (Some(source), None) => format!("{}@{} ({source})", pkg.name, pkg.version),
        (None, Some(checksum)) => format!("{}@{} (local#{checksum})", pkg.name, pkg.version),
        (None, None) => format!("{}@{} (local)", pkg.name, pkg.version),
    }
}

/// Convert a parsed [`cargo_lock::Lockfile`] into a deterministic [`InstallGraph`].
///
/// - Each [`cargo_lock::Package`] becomes a [`PackageState`] entry with `local = source.is_none()`,
///   deterministic `resolution` derived from `source` and `checksum`, and normalized `realpath`.
/// - Local workspace packages (`source.is_none()`) are recorded in `InstallGraph::root_dependencies`.
/// - Every dependency entry is mapped to a directed `(parent_location, child_location)` edge in
///   `InstallGraph::edges`.
pub fn lockfile_to_install_graph(lockfile: &Lockfile, workspace_root: &Path) -> InstallGraph {
    lockfile_to_install_graph_with_manifests(lockfile, workspace_root, &BTreeMap::new())
}

/// Convert a parsed [`cargo_lock::Lockfile`] into a deterministic [`InstallGraph`], resolving
/// local workspace package `realpath` values from `member_paths` when available.
///
/// Falls back cleanly to `{workspace_root}/{name}@{version}` for any local crate absent from
/// `member_paths`.
pub fn lockfile_to_install_graph_with_manifests(
    lockfile: &Lockfile,
    workspace_root: &Path,
    member_paths: &BTreeMap<String, PathBuf>,
) -> InstallGraph {
    let root_norm = normalize_path(workspace_root);

    let mut all_packages: Vec<&Package> = lockfile.packages.iter().collect();
    if let Some(root_pkg) = lockfile.root.as_ref()
        && !all_packages.iter().any(|pkg| {
            pkg.name == root_pkg.name
                && pkg.version == root_pkg.version
                && pkg.source == root_pkg.source
        })
    {
        all_packages.push(root_pkg);
    }

    let mut name_ver_counts: HashMap<(&str, String), usize> =
        HashMap::with_capacity(all_packages.len());
    for pkg in &all_packages {
        *name_ver_counts
            .entry((pkg.name.as_str(), pkg.version.to_string()))
            .or_insert(0) += 1;
    }

    let mut state: InstallState = BTreeMap::new();
    let mut root_dependencies: Vec<String> = Vec::new();
    let mut exact_lookup: HashMap<(String, String, Option<SourceId>), String> =
        HashMap::with_capacity(all_packages.len());
    let mut fallback_lookup: HashMap<(String, String), String> =
        HashMap::with_capacity(all_packages.len());
    let mut package_locations: Vec<(&Package, String)> = Vec::with_capacity(all_packages.len());

    for pkg in all_packages {
        let name = pkg.name.as_str().to_owned();
        let version_str = pkg.version.to_string();
        let local = pkg.source.is_none();
        let duplicate = name_ver_counts
            .get(&(pkg.name.as_str(), version_str.clone()))
            .copied()
            .unwrap_or(0)
            > 1;

        let location = if local {
            format!("local/{name}@{version_str}")
        } else if duplicate {
            let source_suffix = pkg
                .source
                .as_ref()
                .map_or_else(String::new, ToString::to_string);
            format!("cargo/{name}@{version_str}@{source_suffix}")
        } else {
            format!("cargo/{name}@{version_str}")
        };

        let realpath = if local {
            member_paths
                .get(&name)
                .map(|dir| normalize_path(dir))
                .unwrap_or_else(|| format!("{root_norm}/{name}@{version_str}"))
        } else {
            location.clone()
        };

        let pkg_state = PackageState {
            name: name.clone(),
            version: Some(version_str.clone()),
            resolution: format_resolution(pkg),
            local,
            realpath,
        };

        state.insert(location.clone(), pkg_state);
        if local {
            root_dependencies.push(location.clone());
        }

        exact_lookup.insert(
            (name.clone(), version_str.clone(), pkg.source.clone()),
            location.clone(),
        );
        fallback_lookup
            .entry((name, version_str))
            .or_insert_with(|| location.clone());
        package_locations.push((pkg, location));
    }

    let mut edges: Vec<(String, String)> = Vec::new();
    for (pkg, parent_loc) in &package_locations {
        for dep in &pkg.dependencies {
            let dep_name = dep.name.as_str().to_owned();
            let dep_version = dep.version.to_string();
            let child_loc = exact_lookup
                .get(&(dep_name.clone(), dep_version.clone(), dep.source.clone()))
                .or_else(|| {
                    if dep.source.is_none() {
                        fallback_lookup.get(&(dep_name, dep_version))
                    } else {
                        None
                    }
                });

            if let Some(child_loc) = child_loc {
                edges.push((parent_loc.clone(), child_loc.clone()));
            }
        }
    }

    root_dependencies.sort();
    root_dependencies.dedup();
    edges.sort();
    edges.dedup();

    InstallGraph {
        state,
        root_dependencies,
        edges,
    }
}

/// Load and parse `<workspace_root>/Cargo.lock` into an [`InstallGraph`] using
/// [`DEFAULT_MAX_LOCKFILE_BYTES`] and the provided `timeout`.
///
/// Returns `Ok(None)` if `Cargo.lock` does not exist at `workspace_root`.
pub async fn load_cargo_lock(
    workspace_root: impl AsRef<Path>,
    timeout: Duration,
) -> Result<Option<InstallGraph>, PackageManagerError> {
    load_cargo_lock_with_limit(workspace_root, timeout, DEFAULT_MAX_LOCKFILE_BYTES).await
}

/// Load and parse `<workspace_root>/Cargo.lock` into an [`InstallGraph`], enforcing `timeout`,
/// canonical root containment, and a strict maximum byte size `max_bytes` before reading.
///
/// Returns `Ok(None)` if `Cargo.lock` does not exist at `workspace_root`.
pub async fn load_cargo_lock_with_limit(
    workspace_root: impl AsRef<Path>,
    timeout: Duration,
    max_bytes: u64,
) -> Result<Option<InstallGraph>, PackageManagerError> {
    load_cargo_lock_with_manifests(workspace_root, timeout, max_bytes, &BTreeMap::new()).await
}

/// Load and parse `<workspace_root>/Cargo.lock` into an [`InstallGraph`], populating local
/// workspace crate `realpath` entries from `member_paths` when present.
///
/// Returns `Ok(None)` if `Cargo.lock` does not exist at `workspace_root`.
pub async fn load_cargo_lock_with_manifests(
    workspace_root: impl AsRef<Path>,
    timeout: Duration,
    max_bytes: u64,
    member_paths: &BTreeMap<String, PathBuf>,
) -> Result<Option<InstallGraph>, PackageManagerError> {
    let root_ref = workspace_root.as_ref();
    let canonical_root = tokio::fs::canonicalize(root_ref).await?;
    let root_meta = tokio::fs::metadata(&canonical_root).await?;
    if !root_meta.is_dir() {
        return Err(PackageManagerError::InvalidRoot(root_ref.to_path_buf()));
    }

    let lock_path = canonical_root.join(CARGO_LOCK_FILENAME);
    let symlink_meta = match tokio::fs::symlink_metadata(&lock_path).await {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(PackageManagerError::Io(err)),
    };

    if timeout.is_zero() {
        return Err(PackageManagerError::Timeout(timeout));
    }

    let is_symlink = symlink_meta.file_type().is_symlink();
    let canonical_root_for_task = canonical_root.clone();
    let lock_path_for_task = lock_path.clone();

    let graph = tokio::time::timeout(timeout, async move {
        let canonical_lock = match tokio::fs::canonicalize(&lock_path_for_task).await {
            Ok(path) => path,
            Err(_) if is_symlink => {
                return Err(PackageManagerError::InvalidLockfilePath(lock_path_for_task));
            }
            Err(err) => return Err(PackageManagerError::Io(err)),
        };

        if !canonical_lock.starts_with(&canonical_root_for_task) {
            return Err(PackageManagerError::InvalidLockfilePath(lock_path_for_task));
        }

        let meta = tokio::fs::metadata(&canonical_lock).await?;
        if !meta.is_file() {
            return Err(PackageManagerError::InvalidLockfilePath(lock_path_for_task));
        }

        let reported_size = meta.len();
        if reported_size > max_bytes {
            return Err(PackageManagerError::LockfileTooLarge {
                path: lock_path_for_task,
                size: reported_size,
                limit: max_bytes,
            });
        }

        let file = tokio::fs::File::open(&canonical_lock).await?;
        let mut reader = file.take(max_bytes.saturating_add(1));
        let mut bytes = Vec::with_capacity(usize::try_from(reported_size).unwrap_or(0));
        reader.read_to_end(&mut bytes).await?;

        let actual_size = bytes.len() as u64;
        if actual_size > max_bytes {
            return Err(PackageManagerError::LockfileTooLarge {
                path: lock_path_for_task,
                size: actual_size,
                limit: max_bytes,
            });
        }

        let raw = String::from_utf8(bytes).map_err(|err| PackageManagerError::LockfileParse {
            path: lock_path_for_task.clone(),
            message: format!("invalid UTF-8: {err}"),
        })?;

        let lockfile =
            Lockfile::from_str(&raw).map_err(|err| PackageManagerError::LockfileParse {
                path: lock_path_for_task,
                message: err.to_string(),
            })?;

        Ok(lockfile_to_install_graph_with_manifests(
            &lockfile,
            &canonical_root_for_task,
            member_paths,
        ))
    })
    .await
    .map_err(|_| PackageManagerError::Timeout(timeout))??;

    Ok(Some(graph))
}

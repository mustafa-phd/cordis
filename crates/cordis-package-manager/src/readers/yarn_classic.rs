//! Yarn Classic install-state reader (`node_modules/.yarn-integrity`, `yarn.lock`,
//! and bounded concurrent `node_modules` traversal).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use serde::Deserialize;
use tokio::sync::{Mutex, Semaphore};

use crate::files::{CONCURRENCY_LIMIT, Locator, is_missing, posix_join, read_text, resolve_path};
use crate::readers::{ReaderError, read_root_dependency_names, resolve_hoisted_dep};
use crate::state::{InstallGraph, InstallState, PackageState, name_of, split_name};
use crate::yarn_classic::parse_lock_versions;

#[derive(Debug, Deserialize)]
struct YarnIntegrity {
    #[serde(default, rename = "modulesFolders")]
    modules_folders: Option<Vec<String>>,
    #[serde(default, rename = "linkedModules")]
    linked_modules: Vec<String>,
    #[serde(default, rename = "lockfileEntries")]
    lockfile_entries: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct StatePackageManifest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default, rename = "bundleDependencies")]
    bundle_dependencies: Option<BundledDeps>,
    #[serde(default, rename = "bundledDependencies")]
    bundled_dependencies: Option<BundledDeps>,
}

#[derive(Debug, Deserialize)]
struct PackageManifest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default, rename = "bundleDependencies")]
    bundle_dependencies: Option<BundledDeps>,
    #[serde(default, rename = "bundledDependencies")]
    bundled_dependencies: Option<BundledDeps>,
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
    #[serde(default, rename = "optionalDependencies")]
    optional_dependencies: BTreeMap<String, String>,
    #[serde(default, rename = "peerDependencies")]
    peer_dependencies: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum BundledDeps {
    Bool(bool),
    List(Vec<String>),
}

impl BundledDeps {
    fn includes(&self, name: &str) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::List(items) => items.iter().any(|item| item == name),
        }
    }
}

#[derive(Clone)]
enum BundlerRule {
    None,
    Always(String, bool),
    Selected {
        resolution: String,
        local: bool,
        all: bool,
        names: Arc<HashSet<String>>,
    },
}

impl BundlerRule {
    fn resolve(&self, name: &str) -> Option<(String, bool)> {
        match self {
            Self::None => None,
            Self::Always(res, local) => Some((res.clone(), *local)),
            Self::Selected {
                resolution,
                local,
                all,
                names,
            } => {
                if *all || names.contains(name) {
                    Some((resolution.clone(), *local))
                } else {
                    None
                }
            }
        }
    }
}

type RawDepsList = Vec<(String, Vec<String>)>;

struct WalkContext {
    root: std::path::PathBuf,
    locate: Locator,
    resolved: HashMap<String, HashMap<Option<String>, BTreeSet<String>>>,
    local_names: HashSet<String>,
    state: Mutex<InstallState>,
    raw_deps: Option<Mutex<RawDepsList>>,
    sem: Semaphore,
}

async fn read_yarn_classic_core(
    root: &Path,
    collect_deps: bool,
) -> Result<Option<(InstallState, RawDepsList)>, ReaderError> {
    let integrity_path = resolve_path(root, "node_modules/.yarn-integrity");
    let lock_path = resolve_path(root, "yarn.lock");
    let (integrity_text, lock_text) =
        tokio::try_join!(read_text(&integrity_path), read_text(&lock_path),)?;

    let Some(integrity_text) = integrity_text else {
        return Ok(None);
    };

    let integrity: YarnIntegrity = crate::json::from_str(&integrity_text)?;
    let versions = parse_lock_versions(lock_text.as_deref().unwrap_or(""));
    let locate = Locator::new(root).await;

    let mut resolved: HashMap<String, HashMap<Option<String>, BTreeSet<String>>> = HashMap::new();
    let mut local_names: HashSet<String> = integrity.linked_modules.into_iter().collect();

    for (pattern, url) in integrity.lockfile_entries {
        let (name, range) = split_name(&pattern);
        if url.is_empty() || range.starts_with("file:") || range.starts_with("link:") {
            local_names.insert(name.clone());
        }
        let version = versions.get(&pattern).cloned();
        resolved
            .entry(name)
            .or_default()
            .entry(version)
            .or_default()
            .insert(url);
    }

    let ctx = Arc::new(WalkContext {
        root: root.to_path_buf(),
        locate,
        resolved,
        local_names,
        state: Mutex::new(InstallState::new()),
        raw_deps: collect_deps.then(|| Mutex::new(Vec::new())),
        sem: Semaphore::new(CONCURRENCY_LIMIT),
    });

    let folders: BTreeSet<String> = integrity
        .modules_folders
        .unwrap_or_else(|| vec!["node_modules".to_string()])
        .into_iter()
        .map(|f| f.replace('\\', "/"))
        .collect();

    let mut handles = Vec::new();
    for folder in folders {
        let ctx = Arc::clone(&ctx);
        handles.push(tokio::spawn(async move {
            walk_folder(ctx, folder, BundlerRule::None).await
        }));
    }
    join_all_tasks(handles).await?;

    let state = std::mem::take(&mut *ctx.state.lock().await);
    let raw_deps = match ctx.raw_deps {
        Some(ref deps) => std::mem::take(&mut *deps.lock().await),
        None => Vec::new(),
    };

    Ok(Some((state, raw_deps)))
}

/// Read the install state of Yarn Classic from `node_modules/.yarn-integrity`, `yarn.lock`,
/// and the `node_modules` directory tree.
pub async fn read_yarn_classic_state(root: &Path) -> Result<InstallState, ReaderError> {
    Ok(read_yarn_classic_core(root, false)
        .await?
        .map(|(state, _)| state)
        .unwrap_or_default())
}

/// Read the install state and dependency graph of Yarn Classic from `node_modules/.yarn-integrity`,
/// `yarn.lock`, `package.json`, and the `node_modules` directory tree.
pub async fn read_yarn_classic_graph(root: &Path) -> Result<InstallGraph, ReaderError> {
    let Some((state, raw_deps)) = read_yarn_classic_core(root, true).await? else {
        return Ok(InstallGraph::default());
    };

    let root_dep_names = read_root_dependency_names(root).await?;
    let mut root_dependencies = Vec::new();
    for dep_name in root_dep_names {
        let candidate = posix_join("node_modules", &dep_name);
        if state.contains_key(&candidate) {
            root_dependencies.push(candidate);
        }
    }

    let mut edges = Vec::new();
    for (parent_loc, dep_names) in raw_deps {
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

async fn join_all_tasks(
    handles: Vec<tokio::task::JoinHandle<Result<(), ReaderError>>>,
) -> Result<(), ReaderError> {
    let mut first_err: Option<ReaderError> = None;
    for h in handles {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
            Err(join_err) => {
                if first_err.is_none() {
                    first_err = Some(ReaderError::Io(std::io::Error::other(join_err)));
                }
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

async fn read_dir_entries(
    ctx: &WalkContext,
    dir_path: &Path,
) -> Result<Option<Vec<(String, bool)>>, ReaderError> {
    let _permit = ctx
        .sem
        .acquire()
        .await
        .map_err(|err| ReaderError::Io(std::io::Error::other(err)))?;
    let mut rd = match tokio::fs::read_dir(dir_path).await {
        Ok(rd) => rd,
        Err(err) if is_missing(&err) => return Ok(None),
        Err(err) => return Err(ReaderError::Io(err)),
    };
    let mut list = Vec::new();
    while let Some(entry) = rd.next_entry().await? {
        let ft = match entry.file_type().await {
            Ok(ft) => ft,
            Err(err) if is_missing(&err) => continue,
            Err(err) => return Err(ReaderError::Io(err)),
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        list.push((name, ft.is_symlink()));
    }
    Ok(Some(list))
}

fn walk_folder(
    ctx: Arc<WalkContext>,
    folder: String,
    bundler: BundlerRule,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), ReaderError>> + Send>> {
    Box::pin(async move {
        let dir_path = resolve_path(&ctx.root, &folder);
        let Some(entries) = read_dir_entries(&ctx, &dir_path).await? else {
            return Ok(());
        };

        let mut handles = Vec::new();
        for (name, is_symlink) in entries {
            if name.starts_with('.') {
                continue;
            }
            let location = posix_join(&folder, &name);
            if !name.starts_with('@') {
                let ctx = Arc::clone(&ctx);
                let bundler = bundler.clone();
                handles.push(tokio::spawn(async move {
                    visit_package(ctx, location, is_symlink, bundler).await
                }));
            } else {
                let ctx = Arc::clone(&ctx);
                let bundler = bundler.clone();
                handles.push(tokio::spawn(async move {
                    let scope_dir = resolve_path(&ctx.root, &location);
                    let Some(scoped) = read_dir_entries(&ctx, &scope_dir).await? else {
                        return Ok(());
                    };
                    let mut sub = Vec::new();
                    for (child, child_symlink) in scoped {
                        let child_loc = posix_join(&location, &child);
                        let ctx = Arc::clone(&ctx);
                        let bundler = bundler.clone();
                        sub.push(tokio::spawn(async move {
                            visit_package(ctx, child_loc, child_symlink, bundler).await
                        }));
                    }
                    join_all_tasks(sub).await
                }));
            }
        }

        join_all_tasks(handles).await
    })
}

async fn visit_package(
    ctx: Arc<WalkContext>,
    location: String,
    is_symlink: bool,
    bundler: BundlerRule,
) -> Result<(), ReaderError> {
    let dir = resolve_path(&ctx.root, &location);
    let manifest_text = {
        let _permit = ctx
            .sem
            .acquire()
            .await
            .map_err(|err| ReaderError::Io(std::io::Error::other(err)))?;
        match read_text(&dir.join("package.json")).await? {
            Some(text) => text,
            None => return Ok(()),
        }
    };
    let key = name_of(&location);
    let (manifest_name, manifest_version, bundle_dependencies, bundled_dependencies) =
        if let Some(ref raw_deps) = ctx.raw_deps {
            let manifest: PackageManifest = crate::json::from_str(&manifest_text)?;
            let dep_names: Vec<String> = {
                let mut set = BTreeSet::new();
                set.extend(manifest.dependencies.keys().cloned());
                set.extend(manifest.optional_dependencies.keys().cloned());
                set.extend(manifest.peer_dependencies.keys().cloned());
                set.into_iter().collect()
            };
            if !dep_names.is_empty() {
                raw_deps.lock().await.push((location.clone(), dep_names));
            }
            (
                manifest.name,
                manifest.version,
                manifest.bundle_dependencies,
                manifest.bundled_dependencies,
            )
        } else {
            let manifest: StatePackageManifest = crate::json::from_str(&manifest_text)?;
            (
                manifest.name,
                manifest.version,
                manifest.bundle_dependencies,
                manifest.bundled_dependencies,
            )
        };

    if is_symlink {
        let link_target = {
            let _permit = ctx
                .sem
                .acquire()
                .await
                .map_err(|err| ReaderError::Io(std::io::Error::other(err)))?;
            tokio::fs::read_link(&dir)
                .await?
                .to_string_lossy()
                .into_owned()
        };
        let realpath = ctx.locate.locate(&location, true).await;
        ctx.state.lock().await.insert(
            location,
            PackageState {
                name: manifest_name.unwrap_or(key),
                version: None,
                resolution: format!("link:{link_target}"),
                local: true,
                realpath,
            },
        );
        return Ok(());
    }

    let outer = bundler.resolve(&key);
    let (resolution, local) = if let Some((ref outer_res, outer_local)) = outer {
        let ver = manifest_version.as_deref().unwrap_or("undefined");
        (format!("{key}@{ver} {outer_res}"), outer_local)
    } else {
        let mut sources = BTreeSet::new();
        if let Some(by_version) = ctx.resolved.get(&key) {
            if let Some(set) = by_version.get(&manifest_version) {
                sources.extend(set.iter().cloned());
            }
            if let Some(set) = by_version.get(&None) {
                sources.extend(set.iter().cloned());
            }
        }
        let mut parts = Vec::with_capacity(1 + sources.len());
        parts.push(manifest_version.clone().unwrap_or_default());
        parts.extend(sources.iter().cloned());
        let resolution = parts.join(" ");
        let local = ctx.local_names.contains(&key) || sources.len() > 1;
        (resolution, local)
    };

    let realpath = ctx.locate.locate(&location, local).await;
    ctx.state.lock().await.insert(
        location.clone(),
        PackageState {
            name: manifest_name.unwrap_or(key),
            version: manifest_version,
            resolution: resolution.clone(),
            local,
            realpath,
        },
    );

    let next_bundler = if let Some((outer_res, outer_local)) = outer {
        BundlerRule::Always(outer_res, outer_local)
    } else {
        let bundled = bundle_dependencies.or(bundled_dependencies);
        match bundled {
            Some(BundledDeps::Bool(true)) => BundlerRule::Selected {
                resolution,
                local,
                all: true,
                names: Arc::new(HashSet::new()),
            },
            Some(BundledDeps::List(list)) if !list.is_empty() => BundlerRule::Selected {
                resolution,
                local,
                all: false,
                names: Arc::new(list.into_iter().collect()),
            },
            _ => BundlerRule::None,
        }
    };

    let _ = BundledDeps::includes;
    walk_folder(ctx, posix_join(&location, "node_modules"), next_bundler).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[tokio::test]
    async fn reads_yarn_classic_integrity_and_bundled_packages() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-yarn-classic-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(dir.join("node_modules/alpha/node_modules/bundled")).unwrap();
        std::fs::write(
            dir.join("node_modules/.yarn-integrity"),
            r#"{
              "modulesFolders": ["node_modules"],
              "lockfileEntries": {
                "alpha@^1.0.0": "https://registry.example/alpha-1.0.0.tgz#sha1-a"
              }
            }"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("yarn.lock"),
            "# yarn lockfile v1\n\nalpha@^1.0.0:\n  version \"1.0.0\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("node_modules/alpha/package.json"),
            r#"{"name":"alpha","version":"1.0.0","bundledDependencies":["bundled"]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("node_modules/alpha/node_modules/bundled/package.json"),
            r#"{"name":"bundled","version":"0.2.0"}"#,
        )
        .unwrap();

        let state = read_yarn_classic_state(&dir).await.unwrap();
        assert_eq!(state["node_modules/alpha"].name, "alpha");
        assert_eq!(
            state["node_modules/alpha"].resolution,
            "1.0.0 https://registry.example/alpha-1.0.0.tgz#sha1-a"
        );
        assert_eq!(
            state["node_modules/alpha/node_modules/bundled"].resolution,
            "bundled@0.2.0 1.0.0 https://registry.example/alpha-1.0.0.tgz#sha1-a"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn propagates_invalid_manifest_json_and_unreadable_manifest_errors() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-yarn-classic-err-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(dir.join("node_modules/broken")).unwrap();
        std::fs::write(
            dir.join("node_modules/.yarn-integrity"),
            r#"{"modulesFolders":["node_modules"],"lockfileEntries":{}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("node_modules/broken/package.json"),
            "{invalid json",
        )
        .unwrap();

        let err = read_yarn_classic_state(&dir).await.unwrap_err();
        assert!(matches!(err, ReaderError::Json(_)));

        // Replace package.json with a directory to trigger an I/O read error (EISDIR).
        std::fs::remove_file(dir.join("node_modules/broken/package.json")).unwrap();
        std::fs::create_dir_all(dir.join("node_modules/broken/package.json")).unwrap();
        let err = read_yarn_classic_state(&dir).await.unwrap_err();
        assert!(matches!(err, ReaderError::Io(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn propagates_unreadable_scoped_directory_error() {
        use std::os::unix::fs::PermissionsExt;

        // Root bypasses directory read permission bits on Unix.
        #[allow(unsafe_code)]
        let is_root = {
            // SAFETY: `geteuid` has no preconditions.
            unsafe { libc::geteuid() == 0 }
        };
        if is_root {
            return;
        }

        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-yarn-classic-perm-{}-{seq}",
            std::process::id()
        ));
        let scope_dir = dir.join("node_modules/@scope");
        std::fs::create_dir_all(&scope_dir).unwrap();
        std::fs::write(
            dir.join("node_modules/.yarn-integrity"),
            r#"{"modulesFolders":["node_modules"],"lockfileEntries":{}}"#,
        )
        .unwrap();
        std::fs::set_permissions(&scope_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

        let res = read_yarn_classic_state(&dir).await;
        std::fs::set_permissions(&scope_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        let err = res.unwrap_err();
        assert!(matches!(err, ReaderError::Io(_)));
    }

    #[tokio::test]
    async fn reads_yarn_classic_dependency_graph() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-yarn-classic-graph-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(dir.join("node_modules/alpha")).unwrap();
        std::fs::create_dir_all(dir.join("node_modules/beta")).unwrap();
        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"demo","dependencies":{"alpha":"^1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("node_modules/.yarn-integrity"),
            r#"{
              "modulesFolders": ["node_modules"],
              "lockfileEntries": {
                "alpha@^1.0.0": "https://registry.example/alpha-1.0.0.tgz#sha1-a",
                "beta@^2.0.0": "https://registry.example/beta-2.0.0.tgz#sha1-b"
              }
            }"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("yarn.lock"),
            "# yarn lockfile v1\n\nalpha@^1.0.0:\n  version \"1.0.0\"\n\nbeta@^2.0.0:\n  version \"2.0.0\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("node_modules/alpha/package.json"),
            r#"{"name":"alpha","version":"1.0.0","dependencies":{"beta":"^2.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("node_modules/beta/package.json"),
            r#"{"name":"beta","version":"2.0.0"}"#,
        )
        .unwrap();

        let state = read_yarn_classic_state(&dir).await.unwrap();
        let graph = read_yarn_classic_graph(&dir).await.unwrap();
        assert_eq!(state, graph.state);

        let index = crate::state::PackageIndex::from_graph(graph);
        let why = index.why("beta");
        assert_eq!(why.paths.len(), 1);
        assert!(why.paths[0].reaches_root);
        let names: Vec<&str> = why.paths[0].nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec!["beta", "alpha"]);

        // State reader must not open or parse root package.json.
        std::fs::write(dir.join("package.json"), "{invalid root json").unwrap();
        let state_with_bad_root = read_yarn_classic_state(&dir).await.unwrap();
        assert_eq!(state_with_bad_root, state);
        assert!(matches!(
            read_yarn_classic_graph(&dir).await,
            Err(ReaderError::Json(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

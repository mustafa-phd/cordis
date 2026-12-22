//! Yarn Classic install-state reader (`node_modules/.yarn-integrity`, `yarn.lock`,
//! and bounded concurrent `node_modules` traversal).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use tokio::sync::Notify;

use crate::files::{
    CONCURRENCY_LIMIT, Locator, is_missing, is_within, normalize_lexical, posix_join, read_text,
    realpath, resolve_path,
};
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
    real_root: std::path::PathBuf,
    locate: Locator,
    resolved: HashMap<String, HashMap<Option<String>, BTreeSet<String>>>,
    local_names: HashSet<String>,
    collect_deps: bool,
}

fn has_windows_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn sanitize_modules_folder(root: &Path, raw: &str) -> Option<String> {
    let folder = raw.replace('\\', "/");
    if folder.is_empty()
        || folder.starts_with('/')
        || has_windows_drive_prefix(&folder)
        || Path::new(&folder).is_absolute()
    {
        return None;
    }
    if !is_within(&resolve_path(root, &folder), root) {
        return None;
    }
    let normalized = posix_join("", &folder);
    if normalized.is_empty() || normalized == ".." || normalized.starts_with("../") {
        return None;
    }
    Some(normalized)
}

enum WorkItem {
    Folder {
        folder: String,
        bundler: BundlerRule,
    },
    Scope {
        location: String,
        bundler: BundlerRule,
    },
    Package {
        location: String,
        is_symlink: bool,
        bundler: BundlerRule,
    },
}

struct WorkQueue {
    items: Mutex<VecDeque<WorkItem>>,
    notify: Notify,
    active: AtomicUsize,
    cancelled: AtomicBool,
}

impl WorkQueue {
    fn new(initial: VecDeque<WorkItem>) -> Self {
        Self {
            items: Mutex::new(initial),
            notify: Notify::new(),
            active: AtomicUsize::new(0),
            cancelled: AtomicBool::new(false),
        }
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
}

type WorkerOutput = (Vec<(String, PackageState)>, RawDepsList);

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

    let integrity: YarnIntegrity = sonic_rs::from_str(&integrity_text)?;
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

    let folders: BTreeSet<String> = integrity
        .modules_folders
        .unwrap_or_else(|| vec!["node_modules".to_string()])
        .into_iter()
        .filter_map(|f| sanitize_modules_folder(root, &f))
        .collect();

    if folders.is_empty() {
        return Ok(Some((InstallState::new(), Vec::new())));
    }

    let root_norm = normalize_lexical(root);
    let real_root = realpath(&root_norm).await.unwrap_or(root_norm);

    let ctx = Arc::new(WalkContext {
        root: root.to_path_buf(),
        real_root,
        locate,
        resolved,
        local_names,
        collect_deps,
    });

    let initial: VecDeque<WorkItem> = folders
        .into_iter()
        .map(|folder| WorkItem::Folder {
            folder,
            bundler: BundlerRule::None,
        })
        .collect();
    let queue = Arc::new(WorkQueue::new(initial));

    let worker_count = CONCURRENCY_LIMIT.max(1);
    let mut handles = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let ctx = Arc::clone(&ctx);
        let queue = Arc::clone(&queue);
        handles.push(tokio::spawn(async move { run_worker(ctx, queue).await }));
    }

    let mut first_err: Option<ReaderError> = None;
    let mut outputs = Vec::with_capacity(handles.len());
    for handle in handles {
        match handle.await {
            Ok(Ok(out)) => outputs.push(out),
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
    if let Some(err) = first_err {
        return Err(err);
    }

    let mut state = InstallState::new();
    let mut raw_deps = RawDepsList::new();
    for (local_state, local_deps) in outputs {
        for (location, pkg) in local_state {
            state.insert(location, pkg);
        }
        raw_deps.extend(local_deps);
    }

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

async fn run_worker(
    ctx: Arc<WalkContext>,
    queue: Arc<WorkQueue>,
) -> Result<WorkerOutput, ReaderError> {
    let mut local_state: Vec<(String, PackageState)> = Vec::new();
    let mut local_deps: RawDepsList = Vec::new();

    loop {
        if queue.cancelled.load(Ordering::Acquire) {
            break;
        }

        // Register waiter before inspecting queue + active count to avoid missed wakeups.
        let notified = queue.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let next_item = {
            let mut guard = queue.items.lock().unwrap_or_else(|e| e.into_inner());
            if queue.cancelled.load(Ordering::Acquire) {
                break;
            }
            if let Some(item) = guard.pop_front() {
                queue.active.fetch_add(1, Ordering::AcqRel);
                Some(item)
            } else if queue.active.load(Ordering::Acquire) == 0 {
                break;
            } else {
                None
            }
        };

        let Some(item) = next_item else {
            notified.await;
            continue;
        };

        let result = process_item(&ctx, item, &mut local_state, &mut local_deps).await;
        match result {
            Ok(children) => {
                let pushed = children.len();
                let should_wake_all = {
                    let mut guard = queue.items.lock().unwrap_or_else(|e| e.into_inner());
                    guard.extend(children);
                    let remaining_active = queue.active.fetch_sub(1, Ordering::AcqRel) - 1;
                    guard.is_empty() && remaining_active == 0
                };
                if pushed == 1 {
                    queue.notify.notify_one();
                } else if pushed > 1 || should_wake_all {
                    queue.notify.notify_waiters();
                }
            }
            Err(err) => {
                queue.active.fetch_sub(1, Ordering::AcqRel);
                queue.cancel();
                return Err(err);
            }
        }
    }

    Ok((local_state, local_deps))
}

async fn read_dir_entries(dir_path: &Path) -> Result<Option<Vec<(String, bool)>>, ReaderError> {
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

async fn process_item(
    ctx: &WalkContext,
    item: WorkItem,
    local_state: &mut Vec<(String, PackageState)>,
    local_deps: &mut RawDepsList,
) -> Result<Vec<WorkItem>, ReaderError> {
    match item {
        WorkItem::Folder { folder, bundler } => {
            let dir_path = resolve_path(&ctx.root, &folder);
            let canonical_dir = match realpath(&dir_path).await {
                Ok(path) => path,
                Err(err) if is_missing(&err) => return Ok(Vec::new()),
                Err(err) => return Err(ReaderError::Io(err)),
            };
            if !canonical_dir.starts_with(&ctx.real_root) {
                return Ok(Vec::new());
            }
            let Some(entries) = read_dir_entries(&canonical_dir).await? else {
                return Ok(Vec::new());
            };
            let mut children = Vec::with_capacity(entries.len());
            for (name, is_symlink) in entries {
                if name.starts_with('.') {
                    continue;
                }
                let location = posix_join(&folder, &name);
                if !name.starts_with('@') {
                    children.push(WorkItem::Package {
                        location,
                        is_symlink,
                        bundler: bundler.clone(),
                    });
                } else {
                    children.push(WorkItem::Scope {
                        location,
                        bundler: bundler.clone(),
                    });
                }
            }
            Ok(children)
        }
        WorkItem::Scope { location, bundler } => {
            let scope_dir = resolve_path(&ctx.root, &location);
            let Some(scoped) = read_dir_entries(&scope_dir).await? else {
                return Ok(Vec::new());
            };
            let mut children = Vec::with_capacity(scoped.len());
            for (child, child_symlink) in scoped {
                children.push(WorkItem::Package {
                    location: posix_join(&location, &child),
                    is_symlink: child_symlink,
                    bundler: bundler.clone(),
                });
            }
            Ok(children)
        }
        WorkItem::Package {
            location,
            is_symlink,
            bundler,
        } => visit_package(ctx, location, is_symlink, bundler, local_state, local_deps).await,
    }
}

async fn visit_package(
    ctx: &WalkContext,
    location: String,
    is_symlink: bool,
    bundler: BundlerRule,
    local_state: &mut Vec<(String, PackageState)>,
    local_deps: &mut RawDepsList,
) -> Result<Vec<WorkItem>, ReaderError> {
    let dir = resolve_path(&ctx.root, &location);
    let Some(manifest_text) = read_text(&dir.join("package.json")).await? else {
        return Ok(Vec::new());
    };
    let key = name_of(&location);
    let (manifest_name, manifest_version, bundle_dependencies, bundled_dependencies) =
        if ctx.collect_deps {
            let manifest: PackageManifest = sonic_rs::from_str(&manifest_text)?;
            let dep_names: Vec<String> = {
                let mut set = BTreeSet::new();
                set.extend(manifest.dependencies.keys().cloned());
                set.extend(manifest.optional_dependencies.keys().cloned());
                set.extend(manifest.peer_dependencies.keys().cloned());
                set.into_iter().collect()
            };
            if !dep_names.is_empty() {
                local_deps.push((location.clone(), dep_names));
            }
            (
                manifest.name,
                manifest.version,
                manifest.bundle_dependencies,
                manifest.bundled_dependencies,
            )
        } else {
            let manifest: StatePackageManifest = sonic_rs::from_str(&manifest_text)?;
            (
                manifest.name,
                manifest.version,
                manifest.bundle_dependencies,
                manifest.bundled_dependencies,
            )
        };

    if is_symlink {
        let link_target = tokio::fs::read_link(&dir)
            .await?
            .to_string_lossy()
            .into_owned();
        let realpath = ctx.locate.locate(&location, true).await;
        local_state.push((
            location,
            PackageState {
                name: manifest_name.unwrap_or(key),
                version: None,
                resolution: format!("link:{link_target}"),
                local: true,
                realpath,
            },
        ));
        return Ok(Vec::new());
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
    local_state.push((
        location.clone(),
        PackageState {
            name: manifest_name.unwrap_or(key),
            version: manifest_version,
            resolution: resolution.clone(),
            local,
            realpath,
        },
    ));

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

    Ok(vec![WorkItem::Folder {
        folder: posix_join(&location, "node_modules"),
        bundler: next_bundler,
    }])
}
